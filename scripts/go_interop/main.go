package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
)

func main() {
	mode, addr := os.Args[1], os.Args[2]
	if mode == "server" {
		cert, err := tls.LoadX509KeyPair("chain.pem", "key.pem")
		if err != nil { panic(err) }
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		l, err := tls.Listen("tcp", addr, cfg)
		if err != nil { panic(err) }
		fmt.Println("listening")
		c, err := l.Accept()
		if err != nil { panic(err) }
		if err := c.(*tls.Conn).Handshake(); err != nil { fmt.Println("HANDSHAKE FAIL", err); os.Exit(2) }
		st := c.(*tls.Conn).ConnectionState()
		fmt.Printf("GO-SERVER curve=%v\n", st.CurveID)
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		c.Write(buf[:n])
		c.Close()
		return
	}
	pem, _ := os.ReadFile("root.pem")
	pool := x509.NewCertPool(); pool.AppendCertsFromPEM(pem)
	cfg := &tls.Config{RootCAs: pool, ServerName: "ferro.test", MinVersion: tls.VersionTLS12}
	if os.Getenv("GOTLS12") != "" { cfg.MaxVersion = tls.VersionTLS12 } else { cfg.MinVersion = tls.VersionTLS13 }
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil { fmt.Println("DIAL FAIL", err); os.Exit(2) }
	st := c.ConnectionState()
	fmt.Printf("GO-CLIENT curve=%v\n", st.CurveID)
	if lbl := os.Getenv("EXPORT_LABEL"); lbl != "" {
		var ctx []byte
		if v, ok := os.LookupEnv("EXPORT_CTX"); ok {
			ctx = []byte(v)
		}
		km, err := st.ExportKeyingMaterial(lbl, ctx, 32)
		if err != nil { fmt.Println("GO-EXPORT FAIL", err) } else { fmt.Printf("GO-EXPORT %x\n", km) }
	}
	c.Write([]byte("ping"))
	b := make([]byte, 4); io.ReadFull(c, b); fmt.Println("echo", string(b))
}
