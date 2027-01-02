// Go crypto/tls as an independent peer for FerroTLS (dev only, see scripts/interop_go.sh).
// Usage: gomatrix server|client <addr>; configuration through environment variables:
//   GO_TLS=12|13 (restrict to one version), GO_CIPHERS12=<comma list of TLS 1.2 suite names>, GO_CURVES=x25519,p256,p384,mlkem,
//   GO_ALPN=h2,http/1.1, GO_CHAIN/GO_KEY (server identity), GO_ROOT (client trust), GO_NAME (client server name),
//   server: GO_CLIENT_CA=<pem> [GO_CLIENT_REQUIRED=1], GO_ACCEPTS=<n>; client: GO_CLIENT_CERT/GO_CLIENT_KEY, GO_RESUME=1 (two connections)
// Each connection prints one line: GO-<role> version=<v> suite=<s> alpn=<a> resumed=<bool> peercerts=<n>, then echoes. (The negotiated group is not printed: ConnectionState.CurveID needs Go 1.25.)
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func env(k, d string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return d
}

var curves = map[string]tls.CurveID{"x25519": tls.X25519, "p256": tls.CurveP256, "p384": tls.CurveP384, "mlkem": tls.X25519MLKEM768}

func common(c *tls.Config) {
	switch env("GO_TLS", "") {
	case "12":
		c.MaxVersion = tls.VersionTLS12
		c.MinVersion = tls.VersionTLS12
	case "13":
		c.MinVersion = tls.VersionTLS13
	default:
		c.MinVersion = tls.VersionTLS12
	}
	if v := env("GO_CIPHERS12", ""); v != "" {
		var ids []uint16
		for _, n := range strings.Split(v, ",") {
			found := false
			for _, s := range tls.CipherSuites() {
				if s.Name == n {
					ids = append(ids, s.ID)
					found = true
				}
			}
			if !found {
				panic("unknown suite " + n)
			}
		}
		c.CipherSuites = ids
	}
	if v := env("GO_CURVES", ""); v != "" {
		for _, n := range strings.Split(v, ",") {
			id, ok := curves[n]
			if !ok {
				panic("unknown curve " + n)
			}
			c.CurvePreferences = append(c.CurvePreferences, id)
		}
	}
}

func report(role string, st tls.ConnectionState) {
	fmt.Printf("GO-%s version=%s suite=%s alpn=%q resumed=%v peercerts=%d\n", role,
		tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol, st.DidResume, len(st.PeerCertificates))
}

func main() {
	mode, addr := os.Args[1], os.Args[2]
	if v := env("GO_ALPN", ""); v != "" {
		_ = v
	}
	if mode == "server" {
		cert, err := tls.LoadX509KeyPair(env("GO_CHAIN", "chain.pem"), env("GO_KEY", "key.pem"))
		if err != nil {
			panic(err)
		}
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
		common(cfg)
		if v := env("GO_ALPN", ""); v != "" {
			cfg.NextProtos = strings.Split(v, ",")
		}
		if ca := env("GO_CLIENT_CA", ""); ca != "" {
			pem, err := os.ReadFile(ca)
			if err != nil {
				panic(err)
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			cfg.ClientCAs = pool
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
			if env("GO_CLIENT_REQUIRED", "") != "" {
				cfg.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}
		n, _ := strconv.Atoi(env("GO_ACCEPTS", "1"))
		l, err := tls.Listen("tcp", addr, cfg)
		if err != nil {
			panic(err)
		}
		fmt.Println("listening")
		for i := 0; i < n; i++ {
			c, err := l.Accept()
			if err != nil {
				panic(err)
			}
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err != nil {
				fmt.Println("HANDSHAKE FAIL", err)
				c.Close()
				continue
			}
			report("SERVER", tc.ConnectionState())
			buf := make([]byte, 4096)
			m, _ := tc.Read(buf)
			tc.Write(buf[:m])
			tc.Close()
		}
		return
	}
	pem, err := os.ReadFile(env("GO_ROOT", "root.pem"))
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cfg := &tls.Config{RootCAs: pool, ServerName: env("GO_NAME", "ferro.test")}
	common(cfg)
	if v := env("GO_ALPN", ""); v != "" {
		cfg.NextProtos = strings.Split(v, ",")
	}
	if cc := env("GO_CLIENT_CERT", ""); cc != "" {
		cert, err := tls.LoadX509KeyPair(cc, env("GO_CLIENT_KEY", ""))
		if err != nil {
			panic(err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	rounds := 1
	if env("GO_RESUME", "") != "" {
		rounds = 2
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	}
	code := 0
	for i := 0; i < rounds; i++ {
		c, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			fmt.Println("DIAL FAIL", err)
			os.Exit(2)
		}
		report("CLIENT", c.ConnectionState())
		c.Write([]byte("ping"))
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			fmt.Println("READ FAIL", err)
			code = 3
		} else {
			fmt.Println("echo", string(b))
		}
		c.Close()
	}
	os.Exit(code)
}
