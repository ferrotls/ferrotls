package ferrotls

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"
)

func files(t *testing.T) (ca, cert, key []byte, name string) {
	dir := os.Getenv("FERROTLS_TEST_PKI")
	if dir == "" {
		t.Skip("FERROTLS_TEST_PKI not set (scripts/test_go_binding.sh sets it)")
	}
	rd := func(n string) []byte {
		b, err := os.ReadFile(dir + "/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return rd("ca.pem"), rd("cert.pem"), rd("key.pem"), "ferro.test"
}

// tcpPair returns two connected loopback sockets (net.Pipe is synchronous: both sides writing at once would deadlock, which real
// sockets with buffers do not).
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return a, <-ch
}

func configs(t *testing.T) (*ClientConfig, *ServerConfig, string) {
	ca, cert, key, name := files(t)
	roots, err := NewRoots()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := roots.AddPEM(ca); err != nil || n != 1 {
		t.Fatalf("AddPEM: %d %v", n, err)
	}
	cc, err := NewClientConfig(roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.SetALPN("h2", "http/1.1"); err != nil {
		t.Fatal(err)
	}
	sc, err := NewServerConfig(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.SetALPN("http/1.1"); err != nil {
		t.Fatal(err)
	}
	if err := sc.EnableSessionTickets(0); err != nil {
		t.Fatal(err)
	}
	return cc, sc, name
}

func TestVersion(t *testing.T) {
	if ABIVersion() != 1 || Version() == "" {
		t.Fatalf("abi %d version %q", ABIVersion(), Version())
	}
}

// A TLS connection over loopback TCP between two Go goroutines, both ends FerroTLS through cgo.
func TestConnOverTCP(t *testing.T) {
	cc, sc, name := configs(t)
	for round := 0; round < 2; round++ {
		cs, err := NewClientSession(cc, name)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := NewServerSession(sc)
		if err != nil {
			t.Fatal(err)
		}
		a, b := tcpPair(t)
		client, server := NewConn(cs, a), NewConn(ss, b)
		done := make(chan error, 1)
		go func() {
			buf := make([]byte, 100)
			n, err := server.Read(buf)
			if err != nil {
				done <- err
				return
			}
			if _, err := server.Write(bytes.ToUpper(buf[:n])); err != nil {
				done <- err
				return
			}
			// wait for the client's close_notify
			if _, err := server.Read(buf); err != io.EOF {
				done <- err
				return
			}
			done <- nil
		}()
		if _, err := client.Write([]byte("hello from go")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		n, err := client.Read(buf)
		if err != nil || string(buf[:n]) != "HELLO FROM GO" {
			t.Fatalf("got %q err %v", buf[:n], err)
		}
		if string(cs.ALPN()) != "http/1.1" || cs.Protocol() != "TLS 1.3" || cs.PeerCertificateCount() < 1 {
			t.Fatalf("alpn %q proto %q certs %d", cs.ALPN(), cs.Protocol(), cs.PeerCertificateCount())
		}
		e1, err1 := cs.ExportKeyingMaterial("EXPERIMENTAL-go", 32)
		e2, err2 := ss.ExportKeyingMaterial("EXPERIMENTAL-go", 32)
		if err1 != nil || err2 != nil || !bytes.Equal(e1, e2) {
			t.Fatalf("exporter %v %v", err1, err2)
		}
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("server: %v", err)
		}
		// the ticket arrives with the first read; the second connection resumes
		if round == 1 && !cs.Resumed() {
			t.Fatal("second connection did not resume")
		}
		a.Close()
		b.Close()
		cs.Close()
		ss.Close()
	}
}

func TestErrorsCarryStatusAndMessage(t *testing.T) {
	cc, _, _ := configs(t)
	if _, err := NewClientSession(cc, "ferro.test"); err != nil {
		t.Fatal(err)
	}
	err := cc.SetTLS13Only() // frozen by the session above
	e, ok := err.(*Error)
	if !ok || e.Status != ErrState || e.Message == "" {
		t.Fatalf("want ErrState, got %#v", err)
	}
	if _, err := NewServerConfig([]byte("junk"), []byte("junk")); err == nil {
		t.Fatal("junk PEM accepted")
	}
}

func TestWrongNameIsACertificateError(t *testing.T) {
	cc, sc, _ := configs(t)
	cs, _ := NewClientSession(cc, "wrong.example")
	ss, _ := NewServerSession(sc)
	a, b := tcpPair(t)
	go func() { _ = NewConn(ss, b).Handshake(); b.Close() }()
	err := NewConn(cs, a).Handshake()
	a.Close()
	e, ok := err.(*Error)
	if !ok || e.Status != ErrCertificate {
		t.Fatalf("want ErrCertificate, got %#v", err)
	}
}

func pumpSessions(t *testing.T, a, b *Session) error {
	for i := 0; i < 16; i++ {
		moved := false
		for _, p := range [][2]*Session{{a, b}, {b, a}} {
			out, err := p[0].TakeOutput()
			if err != nil {
				return err
			}
			if len(out) > 0 {
				if err := p[1].Feed(out); err != nil {
					return err
				}
				if err := p[1].Advance(); err != nil {
					return err
				}
				moved = true
			}
		}
		if !moved {
			break
		}
	}
	return nil
}

// mtls runs one handshake against a server that requires a client certificate.
func mtls(t *testing.T, setup func(cc *ClientConfig)) (*ClientConfig, *Session, bool) {
	ca, cert, key, name := files(t)
	roots, _ := NewRoots()
	roots.AddPEM(ca)
	cc, err := NewClientConfig(roots)
	if err != nil {
		t.Fatal(err)
	}
	setup(cc)
	sc, err := NewServerConfig(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.SetClientAuth(roots, false); err != nil {
		t.Fatal(err)
	}
	cs, err := NewClientSession(cc, name)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := NewServerSession(sc)
	if err != nil {
		t.Fatal(err)
	}
	cs.Advance()
	err = pumpSessions(t, cs, ss)
	return cc, ss, err == nil && !ss.Handshaking()
}

func TestClientCertResolver(t *testing.T) {
	_, cert, key, _ := files(t)
	id, err := NewIdentity(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	calls, nsig := 0, 0
	cc, ss, ok := mtls(t, func(cc *ClientConfig) {
		if err := cc.SetCertResolver(func(sigs []uint16, auths [][]byte) *Identity { calls++; nsig = len(sigs); return id }); err != nil {
			t.Fatal(err)
		}
	})
	if !ok || calls != 1 || nsig == 0 || ss.PeerCertificateCount() < 1 || cc.ResolverError() != nil {
		t.Fatalf("identity not presented: ok=%v calls=%d nsig=%d certs=%d err=%v", ok, calls, nsig, ss.PeerCertificateCount(), cc.ResolverError())
	}
	if _, _, ok := mtls(t, func(cc *ClientConfig) {
		cc.SetCertResolver(func([]uint16, [][]byte) *Identity { return nil })
	}); ok {
		t.Fatal("a required client certificate that was not sent must fail the handshake")
	}
	cc, _, ok = mtls(t, func(cc *ClientConfig) {
		cc.SetCertResolver(func([]uint16, [][]byte) *Identity { panic("resolver bug") })
	})
	if ok || cc.ResolverError() == nil {
		t.Fatalf("panic in resolver: ok=%v err=%v", ok, cc.ResolverError())
	}
	if _, err := NewIdentity(cert, []byte("not a key")); err == nil {
		t.Fatal("bad identity accepted")
	}
}

func TestAddIdentityAndSessionCache(t *testing.T) {
	ca, cert, key, name := files(t)
	if _, _, ok := mtls(t, func(cc *ClientConfig) {
		if err := cc.AddIdentity(cert, key); err != nil {
			t.Fatal(err)
		}
	}); !ok {
		t.Fatal("AddIdentity: client certificate not presented")
	}
	roots, _ := NewRoots()
	roots.AddPEM(ca)
	cc, _ := NewClientConfig(roots)
	sc, _ := NewServerConfig(cert, key)
	if err := sc.EnableSessionCache(16, true, 600); err != nil {
		t.Fatal(err)
	}
	for round, want := range []bool{false, true} {
		cs, _ := NewClientSession(cc, name)
		ss, _ := NewServerSession(sc)
		cs.Advance()
		if err := pumpSessions(t, cs, ss); err != nil {
			t.Fatal(err)
		}
		cs.Write([]byte("x"))
		pumpSessions(t, cs, ss)
		ss.Write([]byte("y"))
		pumpSessions(t, cs, ss)
		buf := make([]byte, 16)
		cs.Read(buf)
		if cs.Resumed() != want {
			t.Fatalf("round %d: resumed=%v want %v", round, cs.Resumed(), want)
		}
	}
	sc2, _ := NewServerConfig(cert, key)
	if err := sc2.EnableSessionCache(0, false, 0); err == nil {
		t.Fatal("capacity 0 accepted")
	}
}

func TestPostHandshakeAuthOverTCP(t *testing.T) {
	ca, cert, key, name := files(t)
	roots, _ := NewRoots()
	roots.AddPEM(ca)
	sc, _ := NewServerConfig(cert, key)
	if err := sc.SetClientAuthPostHandshake(roots); err != nil {
		t.Fatal(err)
	}
	cc, _ := NewClientConfig(roots)
	if err := cc.AddIdentity(cert, key); err != nil {
		t.Fatal(err)
	}
	cs, _ := NewClientSession(cc, name)
	ss, _ := NewServerSession(sc)
	cs.Advance()
	if err := pumpSessions(t, cs, ss); err != nil {
		t.Fatal(err)
	}
	if ss.PostAuthState() != "none" || cs.PostAuthState() != "" || ss.PeerCertificateCount() != 0 {
		t.Fatalf("states %q %q certs %d", ss.PostAuthState(), cs.PostAuthState(), ss.PeerCertificateCount())
	}
	if err := cs.RequestClientAuth(); statusOf(err) != ErrArgument {
		t.Fatalf("client request: %v", err)
	}
	if err := ss.RequestClientAuth(); err != nil {
		t.Fatal(err)
	}
	if ss.PostAuthState() != "requested" {
		t.Fatal(ss.PostAuthState())
	}
	if err := pumpSessions(t, cs, ss); err != nil {
		t.Fatal(err)
	}
	if ss.PostAuthState() != "authenticated" || ss.PeerCertificateCount() < 1 {
		t.Fatalf("state %q certs %d", ss.PostAuthState(), ss.PeerCertificateCount())
	}
	// a client without an identity never offers the extension
	cc2, _ := NewClientConfig(roots)
	cs2, _ := NewClientSession(cc2, name)
	ss2, _ := NewServerSession(sc)
	cs2.Advance()
	pumpSessions(t, cs2, ss2)
	if err := ss2.RequestClientAuth(); statusOf(err) != ErrPeerIncompatible {
		t.Fatalf("no extension offered: %v", err)
	}
}

func TestTicketReplayProtectionAndRetryCookies(t *testing.T) {
	ca, cert, key, name := files(t)
	roots, _ := NewRoots()
	roots.AddPEM(ca)
	bad, _ := NewServerConfig(cert, key)
	if err := bad.EnableTicketReplayProtection(0); err == nil {
		t.Fatal("capacity 0 accepted")
	}
	sc, _ := NewServerConfig(cert, key)
	sc.EnableSessionTickets(0)
	if err := sc.EnableTicketReplayProtection(64); err != nil {
		t.Fatal(err)
	}
	cc, _ := NewClientConfig(roots)
	for round, want := range []bool{false, true} {
		cs, _ := NewClientSession(cc, name)
		ss, _ := NewServerSession(sc)
		cs.Advance()
		pumpSessions(t, cs, ss)
		if cs.Resumed() != want {
			t.Fatalf("round %d: resumed=%v", round, cs.Resumed())
		}
	}
	for _, c := range []struct {
		secret []byte
		life   uint32
	}{{[]byte("short"), 60}, {make([]byte, 32), 0}} {
		x, _ := NewServerConfig(cert, key)
		if err := x.EnableRetryCookies(c.secret, c.life, false); err == nil {
			t.Fatal("bad cookie settings accepted")
		}
	}
	cks, _ := NewServerConfig(cert, key)
	if err := cks.EnableRetryCookies([]byte("0123456789abcdef0123456789abcdef"), 60, true); err != nil {
		t.Fatal(err)
	}
	cc2, _ := NewClientConfig(roots)
	cs, _ := NewClientSession(cc2, name)
	cs.Advance()
	ch1, _ := cs.TakeOutput()
	hrr, err := cks.StatelessHelloRetry(ch1)
	if err != nil || hrr == nil {
		t.Fatalf("front-end: %v %v", hrr, err)
	}
	cs.Feed(hrr)
	cs.Advance()
	ss, _ := NewServerSession(cks) // a NEW session: nothing was kept
	ch2, _ := cs.TakeOutput()
	ss.Feed(ch2)
	if err := ss.Advance(); err != nil {
		t.Fatal(err)
	}
	if err := pumpSessions(t, cs, ss); err != nil || cs.Handshaking() || ss.Handshaking() {
		t.Fatalf("handshake after the stateless retry: %v", err)
	}
	plain, _ := NewServerConfig(cert, key)
	cs3, _ := NewClientSession(cc2, name)
	cs3.Advance()
	ch, _ := cs3.TakeOutput()
	if out, err := plain.StatelessHelloRetry(ch); err != nil || out != nil {
		t.Fatalf("no cookies configured: %v %v", out, err)
	}
}
