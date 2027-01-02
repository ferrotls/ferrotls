// Independent ECH server for interop tests (Go crypto/tls, Go >= 1.25). Dev-only.
//   gen <dir> <public_name> <config_id> [max_name_len]   writes <dir>/config.bin (one ECHConfig), list.bin (ECHConfigList), key.bin
//   serve <addr> <chain.pem> <key.pem> <accepts> <config.bin> <key.bin> [retry]   [no ECH keys when config.bin is "-"]
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
)

func u16(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }

func main() {
	switch os.Args[1] {
	case "gen":
		dir, pub := os.Args[2], os.Args[3]
		id, _ := strconv.Atoi(os.Args[4])
		maxn := 32
		if len(os.Args) > 5 {
			maxn, _ = strconv.Atoi(os.Args[5])
		}
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil { panic(err) }
		var c []byte
		c = append(c, byte(id))
		c = u16(c, 0x0020)
		c = u16(c, 32)
		c = append(c, k.PublicKey().Bytes()...)
		c = u16(c, 12) // three suites: HKDF-SHA256 with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
		c = u16(c, 1); c = u16(c, 1)
		c = u16(c, 1); c = u16(c, 2)
		c = u16(c, 1); c = u16(c, 3)
		c = append(c, byte(maxn))
		c = append(c, byte(len(pub)))
		c = append(c, pub...)
		c = u16(c, 0)
		cfg := u16(nil, 0xfe0d)
		cfg = u16(cfg, len(c))
		cfg = append(cfg, c...)
		list := u16(nil, len(cfg))
		list = append(list, cfg...)
		os.WriteFile(dir+"/config.bin", cfg, 0o644)
		os.WriteFile(dir+"/list.bin", list, 0o644)
		os.WriteFile(dir+"/key.bin", k.Bytes(), 0o644)
	case "client":
		// client <addr> <ca.pem> <server_name> <list.bin|-> [retry_out]  : one request, prints GO-CLIENT ech=<bool> or the rejection
		ca, _ := os.ReadFile(os.Args[3])
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(ca)
		cfg := &tls.Config{RootCAs: pool, ServerName: os.Args[4], MinVersion: tls.VersionTLS13}
		if os.Args[5] != "-" {
			l, _ := os.ReadFile(os.Args[5])
			cfg.EncryptedClientHelloConfigList = l
		}
		if len(os.Getenv("GO_P256_ONLY")) > 0 {
			cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		}
		c, err := tls.Dial("tcp", os.Args[2], cfg)
		if err != nil {
			var rej *tls.ECHRejectionError
			if errors.As(err, &rej) {
				fmt.Printf("GO-CLIENT rejected retry=%v\n", len(rej.RetryConfigList) > 0)
				if len(os.Args) > 6 {
					os.WriteFile(os.Args[6], rej.RetryConfigList, 0o644)
				}
				return
			}
			fmt.Println("GO-CLIENT FAIL", err)
			os.Exit(1)
		}
		c.Write([]byte("hello"))
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		fmt.Printf("GO-CLIENT ech=%v echo=%s curve=%v\n", c.ConnectionState().ECHAccepted, buf[:n], c.ConnectionState().CurveID)
		c.Close()
	case "serve":
		addr, chain, key := os.Args[2], os.Args[3], os.Args[4]
		accepts, _ := strconv.Atoi(os.Args[5])
		cert, err := tls.LoadX509KeyPair(chain, key)
		if err != nil { panic(err) }
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		if os.Args[6] != "-" {
			c, _ := os.ReadFile(os.Args[6])
			k, _ := os.ReadFile(os.Args[7])
			cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: c, PrivateKey: k, SendAsRetry: len(os.Args) > 8}}
		}
		if len(os.Getenv("GO_TLS12_ONLY")) > 0 {
			cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		}
		if len(os.Getenv("GO_P256_ONLY")) > 0 {
			cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		}
		l, err := tls.Listen("tcp", addr, cfg)
		if err != nil { panic(err) }
		fmt.Println("listening")
		for i := 0; i < accepts; i++ {
			c, err := l.Accept()
			if err != nil { panic(err) }
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err != nil { fmt.Println("HANDSHAKE FAIL", err); c.Close(); continue }
			st := tc.ConnectionState()
			fmt.Printf("GO-SERVER sni=%s ech=%v curve=%v\n", st.ServerName, st.ECHAccepted, st.CurveID)
			buf := make([]byte, 64)
			n, _ := c.Read(buf)
			c.Write(buf[:n])
			c.Close()
		}
	}
}
