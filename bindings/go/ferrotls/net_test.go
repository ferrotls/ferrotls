package ferrotls

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type netEnv struct {
	ca     *CertificateAuthority
	caPEM  []byte
	roots  *Roots
	client *ClientConfig
}

func newNetEnv(t *testing.T) *netEnv {
	ca, err := NewCertificateAuthority("go net test CA", 30)
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := ca.CertPEM()
	roots, _ := NewRoots()
	if n, err := roots.AddPEM(pem); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	cc, err := NewClientConfig(roots)
	if err != nil {
		t.Fatal(err)
	}
	return &netEnv{ca, pem, roots, cc}
}

func (e *netEnv) server(t *testing.T, names ...string) *ServerConfig {
	c, k, err := e.ca.IssueLeaf(3, names...)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := NewServerConfig(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func echoServer(t *testing.T, l net.Listener) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
}

func TestNetEchoAndLargeTransfer(t *testing.T) {
	e := newNetEnv(t)
	sc := e.server(t, "localhost")
	sc.SetALPN("h2", "http/1.1")
	e.client.SetALPN("http/1.1")
	l, err := Listen("tcp", "127.0.0.1:0", sc)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	echoServer(t, l)
	c, err := Dial("tcp", fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port), e.client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	nc := c.(*NetConn)
	if nc.Protocol() != "TLS 1.3" || nc.ALPN() != "http/1.1" {
		t.Fatal(nc.Protocol(), nc.ALPN())
	}
	big := make([]byte, 3<<20)
	rand.Read(big)
	go func() { // a reader and a writer at the same time
		if _, err := c.Write(big); err != nil {
			t.Error(err)
		}
	}()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, big) {
		t.Fatal("echo differs")
	}
	if err := nc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Fatalf("expected clean EOF after the peer's close_notify, got %d %v", n, err)
	}
}

func TestNetRefusesWrongNameAndUnknownCA(t *testing.T) {
	e := newNetEnv(t)
	l, err := Listen("tcp", "127.0.0.1:0", e.server(t, "localhost"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	echoServer(t, l)
	addr := l.Addr().String()
	d := &Dialer{Config: e.client, ServerName: "other.test"}
	if _, err := d.DialContext(t.Context(), "tcp", addr); err == nil {
		t.Fatal("a certificate for another name was accepted")
	} else {
		var fe *Error
		if !errors.As(err, &fe) {
			t.Fatalf("unexpected error type %T %v", err, err)
		}
	}
	other, _ := NewCertificateAuthority("someone else", 30)
	opem, _ := other.CertPEM()
	r2, _ := NewRoots()
	r2.AddPEM(opem)
	cc2, _ := NewClientConfig(r2)
	if _, err := (&Dialer{Config: cc2, ServerName: "localhost"}).DialContext(t.Context(), "tcp", addr); err == nil {
		t.Fatal("an unknown CA was accepted")
	}
}

func TestNetTruncationIsNotEOF(t *testing.T) {
	e := newNetEnv(t)
	l, _ := Listen("tcp", "127.0.0.1:0", e.server(t, "localhost"))
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Write([]byte("partial"))
		c.(*NetConn).raw.Close() // TCP close without close_notify
	}()
	c, err := (&Dialer{Config: e.client}).DialContext(t.Context(), "tcp", fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err != nil || string(b[:n]) != "partial" {
		t.Fatal(n, err)
	}
	if _, err := c.Read(b); err == nil || err == io.EOF {
		t.Fatalf("a truncated stream must not look like a clean EOF, got %v", err)
	}
}

func TestNetDeadlines(t *testing.T) {
	e := newNetEnv(t)
	l, _ := Listen("tcp", "127.0.0.1:0", e.server(t, "localhost"))
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.(*NetConn).Handshake()
			time.Sleep(2 * time.Second) // never sends anything
			c.Close()
		}
	}()
	c, err := Dial("tcp", fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port), e.client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, err = c.Read(make([]byte, 10))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected a timeout, got %v", err)
	}
	// after a timeout the connection still works
	c.SetReadDeadline(time.Time{})
}

func TestNetSilentServerHandshakeTimeout(t *testing.T) {
	raw, _ := net.Listen("tcp", "127.0.0.1:0")
	defer raw.Close()
	e := newNetEnv(t)
	start := time.Now()
	_, err := DialTimeout("tcp", fmt.Sprintf("localhost:%d", raw.Addr().(*net.TCPAddr).Port), e.client, 300*time.Millisecond)
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatal("expected a timeout", err, time.Since(start))
	}
}

func TestNetSNIChooserAndServerName(t *testing.T) {
	e := newNetEnv(t)
	mk := func(n string) *ServerIdentity {
		c, k, _ := e.ca.IssueLeaf(3, n)
		id, err := NewServerIdentity(c, k)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ids := map[string]*ServerIdentity{"a.example.test": mk("a.example.test"), "b.example.test": mk("b.example.test")}
	sc := e.server(t, "fallback.example.test")
	if err := sc.SetCertResolver(func(name string, alpn [][]byte) *ServerIdentity { return ids[name] }); err != nil {
		t.Fatal(err)
	}
	l, _ := Listen("tcp", "127.0.0.1:0", sc)
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				n, _ := c.(*NetConn).ServerName()
				c.Write([]byte(n))
			}()
		}
	}()
	for _, n := range []string{"a.example.test", "b.example.test"} {
		c, err := (&Dialer{Config: e.client, ServerName: n}).DialContext(t.Context(), "tcp", l.Addr().String())
		if err != nil {
			t.Fatal(n, err)
		}
		b := make([]byte, 100)
		k, _ := c.Read(b)
		if string(b[:k]) != n {
			t.Fatalf("%s: server saw %q", n, b[:k])
		}
		c.Close()
	}
}

func TestNetHTTPClientAndServer(t *testing.T) {
	e := newNetEnv(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello over FerroTLS") })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { w.Write(bytes.Repeat([]byte("hello "), 200000)) })
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) { // chunked, flushed pieces
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "part%d;", i)
			w.(http.Flusher).Flush()
		}
	})
	l, err := Listen("tcp", "127.0.0.1:0", e.server(t, "localhost"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	defer srv.Close()
	hc := NewHTTPClient(e.client)
	base := fmt.Sprintf("https://localhost:%d", l.Addr().(*net.TCPAddr).Port)
	get := func(p string) string {
		r, err := hc.Get(base + p)
		if err != nil {
			t.Fatal(p, err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	if get("/hello") != "hello over FerroTLS" {
		t.Fatal("hello")
	}
	if len(get("/big")) != 1200000 {
		t.Fatal("big")
	}
	if get("/stream") != "part0;part1;part2;" {
		t.Fatal("stream")
	}
	r, err := hc.Post(base+"/echo", "text/plain", strings.NewReader("round trip"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "round trip" {
		t.Fatal(string(b))
	}
	// keep-alive: several requests, many goroutines
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if get("/hello") != "hello over FerroTLS" {
					t.Error("concurrent get")
				}
			}
		}()
	}
	wg.Wait()
	// a name the certificate does not cover is refused
	bad := strings.Replace(base, "localhost", "127.0.0.1", 1)
	if _, err := hc.Get(bad + "/hello"); err == nil {
		t.Fatal("IP address not in the certificate was accepted")
	}
}
