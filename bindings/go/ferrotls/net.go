package ferrotls

// High-level, standard-library style API: net.Conn, net.Listener, Dial, Listen and an *http.Client / http.Server that speak TLS through FerroTLS.
//
//	cfg, _ := ferrotls.NewClientConfig(roots)           // roots from ferrotls.SystemRoots() or NewRoots()+AddPEM
//	conn, err := ferrotls.Dial("tcp", "example.org:443", cfg)
//	client := ferrotls.NewHTTPClient(cfg)                // net/http over FerroTLS (HTTP/1.1)
//
// Certificate verification cannot be turned off here (the C ABI has no such switch). Unlike the bare Conn, a NetConn is safe for one reader and one
// writer goroutine at the same time (what net/http does), and it implements net.Conn including deadlines.
// Status: Implemented; Test-verified on Linux x86-64 (net_test.go). Not Security-reviewed.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// NetConn is a TLS connection over a net.Conn.
type NetConn struct {
	raw net.Conn
	s   *Session

	mu        sync.Mutex // protects s (never held while blocking on the socket)
	wmu       sync.Mutex // serialises socket writes; always taken before mu
	hs        sync.Mutex // serialises the handshake
	hsDone    bool
	hsErr     error
	eof       bool
	server    bool
	closeOnce sync.Once
}

func newNetConn(raw net.Conn, s *Session, server bool) *NetConn {
	return &NetConn{raw: raw, s: s, server: server}
}

// Client starts TLS as a client over an established connection. The handshake runs on the first Read or Write, or when Handshake is called.
func Client(raw net.Conn, cfg *ClientConfig, serverName string) (*NetConn, error) {
	s, err := NewClientSession(cfg, serverName)
	if err != nil {
		return nil, err
	}
	return newNetConn(raw, s, false), nil
}

// Server starts TLS as a server over an accepted connection (handshake on first use).
func Server(raw net.Conn, cfg *ServerConfig) (*NetConn, error) {
	s, err := NewServerSession(cfg)
	if err != nil {
		return nil, err
	}
	return newNetConn(raw, s, true), nil
}

// flush sends whatever the session wants to send (also the alert after an error).
func (c *NetConn) flush() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	out, err := c.s.TakeOutput()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	for len(out) > 0 {
		n, werr := c.raw.Write(out)
		if werr != nil {
			return werr
		}
		out = out[n:]
	}
	return nil
}

// advance runs the engine under the lock and sends the result.
func (c *NetConn) advance() error {
	c.mu.Lock()
	err := c.s.Advance()
	c.mu.Unlock()
	if ferr := c.flush(); err == nil {
		err = ferr
	}
	return err
}

// fill reads from the socket (without holding any lock) and gives the bytes to the engine.
func (c *NetConn) fill() error {
	buf := make([]byte, 16384+256)
	n, rerr := c.raw.Read(buf)
	if n > 0 {
		c.mu.Lock()
		ferr := c.s.Feed(buf[:n])
		c.mu.Unlock()
		if ferr != nil {
			return ferr
		}
	}
	if rerr == io.EOF {
		c.mu.Lock()
		c.eof = true
		ferr := c.s.FeedEOF()
		c.mu.Unlock()
		if ferr != nil {
			return ferr
		}
		return nil
	}
	return rerr
}

func (c *NetConn) handshaking() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.Handshaking()
}

// Handshake runs the TLS handshake (once; later calls return the first result).
func (c *NetConn) Handshake() error {
	c.hs.Lock()
	defer c.hs.Unlock()
	if c.hsDone {
		return c.hsErr
	}
	c.hsErr = c.handshake()
	if c.hsErr == nil {
		c.hsDone = true
	}
	return c.hsErr
}

func (c *NetConn) handshake() error {
	if !c.server {
		if err := c.advance(); err != nil {
			return err
		}
	}
	for c.handshaking() {
		c.mu.Lock()
		eof := c.eof
		c.mu.Unlock()
		if eof {
			return io.ErrUnexpectedEOF
		}
		if err := c.fill(); err != nil {
			if isDeadline(err) {
				return err // retry-able: the handshake continues on the next call
			}
			_ = c.flush()
			return err
		}
		if err := c.advance(); err != nil {
			return err
		}
	}
	return c.flush()
}

func isDeadline(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Read returns application data; io.EOF only after the peer's close_notify (a cut TCP connection is an error, not EOF).
func (c *NetConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	for {
		c.mu.Lock()
		n, st, err := c.s.Read(b)
		eof := c.eof
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		switch st {
		case ReadData:
			return n, nil
		case ReadCleanEOF:
			return 0, io.EOF
		}
		if eof {
			return 0, io.ErrUnexpectedEOF
		}
		if err := c.fill(); err != nil {
			return 0, err
		}
		if err := c.advance(); err != nil { // also sends KeyUpdate replies
			return 0, err
		}
	}
}

// Write encrypts and sends b.
func (c *NetConn) Write(b []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	err := c.s.Write(b)
	var out []byte
	if err == nil {
		out, err = c.s.TakeOutput()
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	for len(out) > 0 {
		n, werr := c.raw.Write(out)
		if werr != nil {
			return 0, werr
		}
		out = out[n:]
	}
	return len(b), nil
}

// CloseWrite sends close_notify; the connection stays open for reading.
func (c *NetConn) CloseWrite() error {
	c.mu.Lock()
	err := c.s.CloseNotify()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.flush()
}

// Close sends close_notify (best effort, with a short deadline) and closes the connection.
func (c *NetConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.raw.SetWriteDeadline(time.Now().Add(time.Second))
		_ = c.CloseWrite()
		err = c.raw.Close()
		c.mu.Lock()
		c.s.Close()
		c.mu.Unlock()
	})
	return err
}

func (c *NetConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *NetConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *NetConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *NetConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *NetConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// Protocol is "TLS 1.3", "TLS 1.2", ...
func (c *NetConn) Protocol() string { c.mu.Lock(); defer c.mu.Unlock(); return c.s.Protocol() }

// ALPN is the negotiated application protocol, "" when none.
func (c *NetConn) ALPN() string { c.mu.Lock(); defer c.mu.Unlock(); return string(c.s.ALPN()) }

// Resumed reports whether the session was resumed.
func (c *NetConn) Resumed() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.s.Resumed() }

// ServerName (server side) is the name the client asked for (SNI), "" when none. It completes the handshake first.
func (c *NetConn) ServerName() (string, error) {
	if err := c.Handshake(); err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.ServerName()
}

// Session gives the sans-IO object (exporters, post-handshake auth ...). Do not use it while another goroutine is reading or writing.
func (c *NetConn) Session() *Session { return c.s }

// Dialer settings for Dial.
type Dialer struct {
	Config     *ClientConfig
	NetDialer  net.Dialer
	ServerName string // default: the host part of the address
}

// DialContext connects, runs the handshake and returns the TLS connection.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	raw, err := d.NetDialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	name := d.ServerName
	if name == "" {
		host, _, serr := net.SplitHostPort(addr)
		if serr != nil {
			host = addr
		}
		name = host
	}
	c, err := Client(raw, d.Config, name)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	if err := c.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return c, nil
}

// Dial is net.Dial with TLS; the certificate is checked against the host in addr.
func Dial(network, addr string, cfg *ClientConfig) (net.Conn, error) {
	return (&Dialer{Config: cfg}).DialContext(context.Background(), network, addr)
}

// DialTimeout is Dial with a limit on connecting and handshaking.
func DialTimeout(network, addr string, cfg *ClientConfig, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return (&Dialer{Config: cfg}).DialContext(ctx, network, addr)
}

type listener struct {
	net.Listener
	cfg *ServerConfig
}

// Accept returns the next connection; its handshake runs on first use, so a slow client does not block Accept.
func (l *listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c, err := Server(raw, l.cfg)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// NewListener wraps an existing listener.
func NewListener(inner net.Listener, cfg *ServerConfig) net.Listener { return &listener{inner, cfg} }

// Listen is net.Listen with TLS: usable with http.Server.Serve and anything else that takes a net.Listener.
func Listen(network, addr string, cfg *ServerConfig) (net.Listener, error) {
	l, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	return NewListener(l, cfg), nil
}

// NewHTTPClient returns an *http.Client whose HTTPS connections are made by FerroTLS (HTTP/1.1; http:// URLs still work, unencrypted).
func NewHTTPClient(cfg *ClientConfig) *http.Client {
	d := &Dialer{Config: cfg}
	return &http.Client{Transport: &http.Transport{
		DialTLSContext:      d.DialContext,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}}
}

// ListenAndServeHTTPS serves handler on addr over FerroTLS (blocking).
func ListenAndServeHTTPS(addr string, cfg *ServerConfig, handler http.Handler) error {
	l, err := Listen("tcp", addr, cfg)
	if err != nil {
		return err
	}
	return (&http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}).Serve(l)
}

var _ = strings.TrimSpace
