// A QUIC-TLS peer built on Go's crypto/tls QUICConn (an independent implementation), for interop tests of FerroTLS's QUIC hook.
// Wire framing over TCP: [level u8][len u32 BE][data]; level 255 ends a flight. Usage:
//   goquic server ADDR CERT KEY ALPN    |    goquic client ADDR CA SERVERNAME ALPN
// It prints `SECRET <level> <c2s|s2c> <suite> <hex>`, `ALPN ..`, `PEERTP ..`, `DONE` on stdout.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

var role string

func lvl(l tls.QUICEncryptionLevel) (string, uint8) {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return "initial", 0
	case tls.QUICEncryptionLevelEarly:
		return "early", 9
	case tls.QUICEncryptionLevelHandshake:
		return "handshake", 1
	case tls.QUICEncryptionLevelApplication:
		return "onertt", 2
	}
	return "early", 9
}

func send(c net.Conn, level uint8, data []byte) {
	h := make([]byte, 5)
	h[0] = level
	binary.BigEndian.PutUint32(h[1:], uint32(len(data)))
	c.Write(h)
	c.Write(data)
}

// pump drains the QUICConn's events, sending outgoing data; returns whether the handshake finished.
func pump(q *tls.QUICConn, c net.Conn, tp []byte) bool {
	done := false
	for {
		ev := q.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			send(c, 255, nil)
			return done
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			name, _ := lvl(ev.Level)
			dir := "s2c"
			if (ev.Kind == tls.QUICSetReadSecret) == (role == "server") {
				dir = "c2s"
			}
			fmt.Printf("SECRET %s %s %04x %s\n", name, dir, ev.Suite, hex.EncodeToString(ev.Data))
		case tls.QUICWriteData:
			_, n := lvl(ev.Level)
			send(c, n, ev.Data)
		case tls.QUICTransportParameters:
			fmt.Printf("PEERTP %s\n", hex.EncodeToString(ev.Data))
		case tls.QUICTransportParametersRequired:
			q.SetTransportParameters(tp)
		case tls.QUICHandshakeDone:
			done = true
			if role == "server" && os.Getenv("GOQUIC_TICKETS") != "" {
				q.SendSessionTicket(tls.QUICSessionTicketOptions{EarlyData: true})
			}
		case tls.QUICStoreSession:
			q.StoreSession(ev.SessionState)
		case tls.QUICRejectedEarlyData:
			fmt.Println("EARLY-REJECTED")
		}
	}
}

func readFlight(q *tls.QUICConn, c net.Conn) error {
	for {
		h := make([]byte, 5)
		if _, err := io.ReadFull(c, h); err != nil {
			return err
		}
		if h[0] == 255 {
			return nil
		}
		n := binary.BigEndian.Uint32(h[1:])
		d := make([]byte, n)
		if _, err := io.ReadFull(c, d); err != nil {
			return err
		}
		l := tls.QUICEncryptionLevelInitial
		if h[0] == 1 {
			l = tls.QUICEncryptionLevelHandshake
		} else if h[0] == 2 {
			l = tls.QUICEncryptionLevelApplication
		}
		if err := q.HandleData(l, d); err != nil {
			return err
		}
	}
}

func one(role string, addr string, l net.Listener, sc *tls.Config, cc *tls.Config, tp []byte) {
	var q *tls.QUICConn
	var c net.Conn
	if role == "server" {
		c, _ = l.Accept()
		q = tls.QUICServer(&tls.QUICConfig{TLSConfig: sc, EnableSessionEvents: false})
	} else {
		var err error
		c, err = net.Dial("tcp", addr)
		if err != nil {
			panic(err)
		}
		q = tls.QUICClient(&tls.QUICConfig{TLSConfig: cc, EnableSessionEvents: true})
	}
	q.SetTransportParameters(tp)
	if err := q.Start(context.Background()); err != nil {
		fmt.Println("ERR start", err)
		os.Exit(1)
	}
	done := false
	if role == "client" {
		pump(q, c, tp)
	}
	for !done {
		if err := readFlight(q, c); err != nil {
			fmt.Println("ERR", err)
			os.Exit(1)
		}
		done = pump(q, c, tp)
	}
	if role == "client" {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		readFlight(q, c) // NewSessionTicket at the 1-RTT level
		pump(q, c, tp)   // StoreSession events
	}
	st := q.ConnectionState()
	fmt.Printf("ECH %v\n", st.ECHAccepted)
	if role == "server" {
		fmt.Printf("SNI %s\n", st.ServerName)
	}
	fmt.Printf("RESUMED %v\n", st.DidResume)
	fmt.Printf("ALPN %s\nDONE\n", st.NegotiatedProtocol)
	c.Close()
}

func main() {
	role = os.Args[1]
	addr := os.Args[2]
	conns := 1
	if v := os.Getenv("GOQUIC_CONNS"); v != "" {
		fmt.Sscanf(v, "%d", &conns)
	}
	tp := []byte{0x04, 0x01, 0xcc}
	var sc, cc *tls.Config
	var l net.Listener
	if role == "server" {
		cert, err := tls.LoadX509KeyPair(os.Args[3], os.Args[4])
		if err != nil {
			panic(err)
		}
		l, err = net.Listen("tcp", addr)
		if err != nil {
			panic(err)
		}
		fmt.Println("LISTENING")
		sc = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{os.Args[5]}, MinVersion: tls.VersionTLS13}
		if cf := os.Getenv("GOQUIC_ECH_CONFIG"); cf != "" {
			cb, _ := os.ReadFile(cf)
			kb, _ := os.ReadFile(os.Getenv("GOQUIC_ECH_KEY"))
			sc.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: cb, PrivateKey: kb, SendAsRetry: true}}
		}
	} else {
		pem, _ := os.ReadFile(os.Args[3])
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		tp = []byte{0x01, 0x02, 0xaa, 0xbb}
		cc = &tls.Config{ServerName: os.Args[4], RootCAs: pool, NextProtos: []string{os.Args[5]}, MinVersion: tls.VersionTLS13, ClientSessionCache: tls.NewLRUClientSessionCache(4)}
		if lf := os.Getenv("GOQUIC_ECH_LIST"); lf != "" {
			cc.EncryptedClientHelloConfigList, _ = os.ReadFile(lf)
		}
	}
	for i := 1; i <= conns; i++ {
		if conns > 1 {
			fmt.Printf("CONN %d\n", i)
		}
		one(role, addr, l, sc, cc, tp)
	}
}
