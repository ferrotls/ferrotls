// Package ferrotls is a cgo binding of the FerroTLS C ABI (include/ferrotls.h). It needs target/release/libferrotls.a
// (cargo build --release --lib). Not Security-reviewed; see docs/BINDINGS.md for the rules and limits.
//
// Session is the sans-IO object; Conn drives a Session over any net.Conn.
package ferrotls

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#cgo LDFLAGS: ${SRCDIR}/../../../target/release/libferrotls.a -lpthread -ldl -lm
#include <stdlib.h>
#include <stdint.h>
#include "ferrotls.h"

// Trampoline: the C library calls this; it forwards to the exported Go function with the registry id passed as the user pointer.
extern ferrotls_identity_t *goCertResolver(size_t id, uint16_t *sigs, size_t n_sig, uint8_t **auths, size_t *lens, size_t n_auth);
static const ferrotls_identity_t *ft_cert_trampoline(void *user, const uint16_t *sigs, size_t n_sig, const uint8_t *const *auths, const size_t *lens, size_t n_auth) {
	return goCertResolver((size_t)user, (uint16_t *)sigs, n_sig, (uint8_t **)auths, (size_t *)lens, n_auth);
}
static int ft_set_resolver(ferrotls_client_config_t *c, size_t id) {
	return ferrotls_client_config_set_cert_resolver(c, ft_cert_trampoline, (void *)id);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"unsafe"
)

// Status codes of the C ABI.
const (
	ErrArgument         = int(C.FERROTLS_ERR_ARGUMENT)
	ErrState            = int(C.FERROTLS_ERR_STATE)
	ErrConfig           = int(C.FERROTLS_ERR_CONFIG)
	ErrCertificate      = int(C.FERROTLS_ERR_CERTIFICATE)
	ErrPeerMisbehaved   = int(C.FERROTLS_ERR_PEER_MISBEHAVED)
	ErrPeerIncompatible = int(C.FERROTLS_ERR_PEER_INCOMPATIBLE)
	ErrAlertReceived    = int(C.FERROTLS_ERR_ALERT_RECEIVED)
	ErrIO               = int(C.FERROTLS_ERR_IO)
	ErrECHRejected      = int(C.FERROTLS_ERR_ECH_REJECTED)
	ErrBufferTooSmall   = int(C.FERROTLS_ERR_BUFFER_TOO_SMALL)
)

// Error carries the C status and the message.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("ferrotls: %s (status %d)", e.Message, e.Status) }

func lastMessage() string {
	var need C.size_t
	C.ferrotls_last_error_message(nil, 0, &need)
	if need == 0 {
		return ""
	}
	buf := make([]byte, int(need))
	C.ferrotls_last_error_message((*C.uint8_t)(unsafe.Pointer(&buf[0])), need, &need)
	return string(buf)
}

func check(st C.int) (int, error) {
	if st < 0 {
		return int(st), &Error{Status: int(st), Message: lastMessage()}
	}
	return int(st), nil
}

// ABIVersion is the C ABI version of the linked library.
func ABIVersion() uint32 { return uint32(C.ferrotls_abi_version()) }

// Version is the library version.
func Version() string { return C.GoString(C.ferrotls_version()) }

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// Roots is a set of trusted certificates.
type Roots struct{ h *C.ferrotls_roots_t }

func NewRoots() (*Roots, error) {
	r := &Roots{}
	if _, err := check(C.ferrotls_roots_new(&r.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(r, (*Roots).Close)
	return r, nil
}

func SystemRoots() (*Roots, error) {
	r := &Roots{}
	if _, err := check(C.ferrotls_roots_from_system(&r.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(r, (*Roots).Close)
	return r, nil
}

// AddPEM adds the certificates of a PEM text and returns how many were added.
func (r *Roots) AddPEM(pem []byte) (int, error) {
	var added, skipped C.size_t
	if _, err := check(C.ferrotls_roots_add_pem(r.h, ptr(pem), C.size_t(len(pem)), &added, &skipped)); err != nil {
		return 0, err
	}
	runtime.KeepAlive(pem)
	return int(added), nil
}

func (r *Roots) Close() {
	if r.h != nil {
		C.ferrotls_roots_free(r.h)
		r.h = nil
	}
}

// withProtos calls f with a C array of protocol pointers and lengths that lives only during the call.
func withProtos(protos []string, f func(**C.uint8_t, *C.size_t, C.size_t) C.int) C.int {
	n := len(protos)
	if n == 0 {
		return f(nil, nil, 0)
	}
	ptrs := C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(uintptr(0))))
	lens := C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(C.size_t(0))))
	defer C.free(ptrs)
	defer C.free(lens)
	var cs []unsafe.Pointer
	for i, p := range protos {
		c := C.CBytes([]byte(p))
		cs = append(cs, c)
		*(**C.uint8_t)(unsafe.Add(ptrs, uintptr(i)*unsafe.Sizeof(uintptr(0)))) = (*C.uint8_t)(c)
		*(*C.size_t)(unsafe.Add(lens, uintptr(i)*unsafe.Sizeof(C.size_t(0)))) = C.size_t(len(p))
	}
	defer func() {
		for _, c := range cs {
			C.free(c)
		}
	}()
	return f((**C.uint8_t)(ptrs), (*C.size_t)(lens), C.size_t(n))
}

// Identity is a client certificate chain and private key (PEM), checked when loaded. Keep it reachable while a resolver may return it.
type Identity struct{ h *C.ferrotls_identity_t }

func NewIdentity(certPEM, keyPEM []byte) (*Identity, error) {
	i := &Identity{}
	_, err := check(C.ferrotls_identity_from_pem(ptr(certPEM), C.size_t(len(certPEM)), ptr(keyPEM), C.size_t(len(keyPEM)), &i.h))
	runtime.KeepAlive(certPEM)
	runtime.KeepAlive(keyPEM)
	if err != nil {
		return nil, err
	}
	runtime.SetFinalizer(i, (*Identity).Close)
	return i, nil
}

func (i *Identity) Close() {
	if i.h != nil {
		C.ferrotls_identity_free(i.h)
		i.h = nil
	}
}

// CertResolver chooses the client certificate: return an Identity, or nil to send no certificate (final). It runs during a handshake,
// possibly on any goroutine driving a session of that configuration: keep it quick and safe for concurrent use. A panic inside it is
// recovered (a panic must not unwind into C), counts as nil, and is kept in ClientConfig.ResolverError.
type CertResolver func(sigAlgs []uint16, authorities [][]byte) *Identity

type errBox struct {
	mu  sync.Mutex
	err error
}

// resolverEntry deliberately does not point at the ClientConfig, so an unclosed configuration can still be garbage collected
// (its finalizer then removes the entry).
type resolverEntry struct {
	fn  CertResolver
	box *errBox
}

var (
	resolvers   = map[uintptr]*resolverEntry{}
	resolversMu sync.Mutex
	nextResolve uintptr = 1
)

//export goCertResolver
func goCertResolver(id C.size_t, sigs *C.uint16_t, nSig C.size_t, auths **C.uint8_t, lens *C.size_t, nAuth C.size_t) *C.ferrotls_identity_t {
	resolversMu.Lock()
	e := resolvers[uintptr(id)]
	resolversMu.Unlock()
	if e == nil {
		return nil // configuration closed: no certificate
	}
	var out *C.ferrotls_identity_t
	func() {
		defer func() {
			if r := recover(); r != nil {
				e.box.mu.Lock()
				e.box.err = fmt.Errorf("resolver panicked: %v", r)
				e.box.mu.Unlock()
				out = nil
			}
		}()
		var sl []uint16
		if nSig > 0 {
			for _, v := range unsafe.Slice((*uint16)(unsafe.Pointer(sigs)), int(nSig)) {
				sl = append(sl, v)
			}
		}
		var al [][]byte
		if nAuth > 0 {
			ap := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(auths)), int(nAuth))
			lp := unsafe.Slice((*C.size_t)(unsafe.Pointer(lens)), int(nAuth))
			for i := range ap {
				al = append(al, C.GoBytes(unsafe.Pointer(ap[i]), C.int(lp[i])))
			}
		}
		if id := e.fn(sl, al); id != nil {
			out = id.h
		}
	}()
	return out
}

// ClientConfig is frozen by the first session made from it.
type ClientConfig struct {
	h         *C.ferrotls_client_config_t
	resolveID uintptr
	box       *errBox
}

// ResolverError is the last panic recovered inside the resolver, if any.
func (c *ClientConfig) ResolverError() error {
	c.box.mu.Lock()
	defer c.box.mu.Unlock()
	return c.box.err
}

// AddIdentity adds one more client identity; with several, the library picks by the server's signature schemes and CA hint.
func (c *ClientConfig) AddIdentity(certPEM, keyPEM []byte) error {
	_, err := check(C.ferrotls_client_config_add_identity_pem(c.h, ptr(certPEM), C.size_t(len(certPEM)), ptr(keyPEM), C.size_t(len(keyPEM))))
	runtime.KeepAlive(certPEM)
	runtime.KeepAlive(keyPEM)
	return err
}

// SetCertResolver installs a callback that chooses the client certificate for each CertificateRequest.
func (c *ClientConfig) SetCertResolver(fn CertResolver) error {
	if fn == nil {
		return &Error{Status: ErrArgument, Message: "nil resolver"}
	}
	resolversMu.Lock()
	id := nextResolve
	nextResolve++
	resolvers[id] = &resolverEntry{fn: fn, box: c.box}
	resolversMu.Unlock()
	if _, err := check(C.ft_set_resolver(c.h, C.size_t(id))); err != nil {
		resolversMu.Lock()
		delete(resolvers, id)
		resolversMu.Unlock()
		return err
	}
	c.resolveID = id
	return nil
}

func NewClientConfig(roots *Roots) (*ClientConfig, error) {
	c := &ClientConfig{box: &errBox{}}
	if _, err := check(C.ferrotls_client_config_new(roots.h, &c.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(c, (*ClientConfig).Close)
	return c, nil
}

// PskMode says which PSK key-exchange modes are offered (client) or accepted (server). PskKeOnly and PskDheOrKe use psk_ke, which has NO
// forward secrecy: whoever gets the PSK later can read every recorded session that used it.
type PskMode int

const (
	PskDhe     PskMode = 0 // psk_dhe_ke only (default)
	PskDheOrKe PskMode = 1 // client: offer both; server: also accept psk_ke from a client that offers nothing better
	PskKeOnly  PskMode = 2 // client: offer psk_ke only; server: as PskDheOrKe
)

func b2i(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// NewClientConfigPskOnly makes a client with no trust roots, for a server reached by a pre-shared key only (SetExternalPsk): a server that does
// not take the key cannot be verified and is refused.
func NewClientConfigPskOnly() (*ClientConfig, error) {
	c := &ClientConfig{box: &errBox{}}
	if _, err := check(C.ferrotls_client_config_new_psk_only(&c.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(c, (*ClientConfig).Close)
	return c, nil
}

// SetExternalPsk offers a DTLS 1.3 external pre-shared key (secret of at least 16 bytes; sha384 binds it to SHA-384). A server that does not
// take it runs the certificate handshake. DTLS 1.2 and TLS ignore it.
func (c *ClientConfig) SetExternalPsk(identity, secret []byte, sha384 bool, mode PskMode) error {
	_, err := check(C.ferrotls_client_config_set_external_psk_ke(c.h, ptr(identity), C.size_t(len(identity)), ptr(secret), C.size_t(len(secret)), b2i(sha384), C.int(mode)))
	runtime.KeepAlive(identity)
	runtime.KeepAlive(secret)
	return err
}

func (c *ClientConfig) SetALPN(protos ...string) error {
	_, err := check(withProtos(protos, func(p **C.uint8_t, l *C.size_t, n C.size_t) C.int {
		return C.ferrotls_client_config_set_alpn(c.h, p, l, n)
	}))
	return err
}

func (c *ClientConfig) SetTLS13Only() error {
	_, err := check(C.ferrotls_client_config_set_tls13_only(c.h))
	return err
}

func (c *ClientConfig) Close() {
	if c.resolveID != 0 {
		resolversMu.Lock()
		delete(resolvers, c.resolveID) // a handshake still running on a session of this config then gets "no certificate"
		resolversMu.Unlock()
		c.resolveID = 0
	}
	if c.h != nil {
		C.ferrotls_client_config_free(c.h)
		c.h = nil
	}
}

type ServerConfig struct {
	h         *C.ferrotls_server_config_t
	resolveID uintptr
	box       *errBox
}

func NewServerConfig(certPEM, keyPEM []byte) (*ServerConfig, error) {
	c := &ServerConfig{}
	if _, err := check(C.ferrotls_server_config_new(ptr(certPEM), C.size_t(len(certPEM)), ptr(keyPEM), C.size_t(len(keyPEM)), &c.h)); err != nil {
		return nil, err
	}
	runtime.KeepAlive(certPEM)
	runtime.KeepAlive(keyPEM)
	runtime.SetFinalizer(c, (*ServerConfig).Close)
	return c, nil
}

// NewServerConfigPskOnly makes a server with NO certificate: only clients that prove a PSK added with AddExternalPsk are served (DTLS 1.3).
func NewServerConfigPskOnly() (*ServerConfig, error) {
	c := &ServerConfig{}
	if _, err := check(C.ferrotls_server_config_new_psk_only(&c.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(c, (*ServerConfig).Close)
	return c, nil
}

// AddExternalPsk accepts a DTLS 1.3 external PSK, once per identity. With PskDheOrKe or PskKeOnly it is also accepted in psk_ke mode from a
// client that offers nothing better.
func (c *ServerConfig) AddExternalPsk(identity, secret []byte, sha384 bool, mode PskMode) error {
	_, err := check(C.ferrotls_server_config_add_external_psk_ke(c.h, ptr(identity), C.size_t(len(identity)), ptr(secret), C.size_t(len(secret)), b2i(sha384), C.int(mode)))
	runtime.KeepAlive(identity)
	runtime.KeepAlive(secret)
	return err
}

func (c *ServerConfig) SetALPN(protos ...string) error {
	_, err := check(withProtos(protos, func(p **C.uint8_t, l *C.size_t, n C.size_t) C.int {
		return C.ferrotls_server_config_set_alpn(c.h, p, l, n)
	}))
	return err
}

func (c *ServerConfig) EnableSessionTickets(lifetimeSecs uint32) error {
	_, err := check(C.ferrotls_server_config_enable_session_tickets(c.h, C.uint32_t(lifetimeSecs)))
	return err
}

// EnableEarlyData accepts up to maxSize bytes of 0-RTT data per resumed connection (TLS 1.3 / DTLS 1.3; needs session tickets).
// 0-RTT data is REPLAYABLE.
func (c *ServerConfig) EnableEarlyData(maxSize uint32) error {
	_, err := check(C.ferrotls_server_config_enable_early_data(c.h, C.uint32_t(maxSize)))
	return err
}

// EnableSessionCache turns on a bounded server-side session cache (1..10,000,000 entries, this process only); singleUse makes
// TLS 1.3 tickets redeemable once. lifetimeSecs 0 means the default.
func (c *ServerConfig) EnableSessionCache(capacity int, singleUse bool, lifetimeSecs uint32) error {
	su := C.int(0)
	if singleUse {
		su = 1
	}
	_, err := check(C.ferrotls_server_config_enable_session_cache(c.h, C.size_t(capacity), su, C.uint32_t(lifetimeSecs)))
	return err
}

// SetClientAuth makes the server ask for a client certificate checked against roots (optional: the client may send none).
func (c *ServerConfig) SetClientAuth(roots *Roots, optional bool) error {
	o := C.int(0)
	if optional {
		o = 1
	}
	_, err := check(C.ferrotls_server_config_set_client_auth(c.h, roots.h, o))
	return err
}

// SetClientAuthPostHandshake asks nothing in the handshake; a TLS 1.3 server asks later with Session.RequestClientAuth, a DTLS 1.3 server with
// DtlsSession.RequestClientAuth. A client that cannot do it (TLS 1.2, no post_handshake_auth extension) is asked in the handshake as optional.
func (c *ServerConfig) SetClientAuthPostHandshake(roots *Roots) error {
	_, err := check(C.ferrotls_server_config_set_client_auth(c.h, roots.h, 2))
	return err
}

// EnableTicketReplayProtection makes TLS 1.3 sealed tickets single-use (call EnableSessionTickets first): a ticket redeemed once gets a full
// handshake the second time. In memory, per process, bounded to capacity (1..10,000,000), fails closed when full. TLS 1.2 tickets stay reusable.
func (c *ServerConfig) EnableTicketReplayProtection(capacity int) error {
	_, err := check(C.ferrotls_server_config_enable_ticket_replay_protection(c.h, C.size_t(capacity)))
	return err
}

// EnableRetryCookies turns on TLS 1.3 HelloRetryRequest cookies: secret at least 16 bytes, lifetimeSecs at least 1; always forces a cookie-only
// round. Not bound to the client's address; not used with ECH. A failed call leaves the configuration unusable (as every failed edit).
func (c *ServerConfig) EnableRetryCookies(secret []byte, lifetimeSecs uint32, always bool) error {
	a := C.int(0)
	if always {
		a = 1
	}
	var p *C.uint8_t
	if len(secret) > 0 {
		p = (*C.uint8_t)(unsafe.Pointer(&secret[0]))
	}
	_, err := check(C.ferrotls_server_config_enable_retry_cookies(c.h, p, C.size_t(len(secret)), C.uint32_t(lifetimeSecs), a))
	return err
}

// StatelessHelloRetry is the stateless front-end for the cookies. It returns the bytes to send back (a HelloRetryRequest record, plus a
// ChangeCipherSpec record when needed; forget firstFlight, keep no state, give the client's NEXT flight to a new server session), or nil when the
// flight belongs to a session as usual. It freezes the configuration.
func (c *ServerConfig) StatelessHelloRetry(firstFlight []byte) ([]byte, error) {
	out := make([]byte, 1024)
	var n C.size_t
	var in *C.uint8_t
	if len(firstFlight) > 0 {
		in = (*C.uint8_t)(unsafe.Pointer(&firstFlight[0]))
	}
	r, err := check(C.ferrotls_server_config_stateless_hello_retry(c.h, in, C.size_t(len(firstFlight)), (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &n))
	if err != nil || r != 1 {
		return nil, err
	}
	return out[:int(n)], nil
}

func (c *ServerConfig) Close() {
	if c.resolveID != 0 {
		serverResolversMu.Lock()
		delete(serverResolvers, c.resolveID)
		serverResolversMu.Unlock()
		c.resolveID = 0
	}
	if c.h != nil {
		C.ferrotls_server_config_free(c.h)
		c.h = nil
	}
}

// ReadStatus is the non-error outcome of Session.Read.
type ReadStatus int

const (
	ReadData ReadStatus = iota
	ReadWantInput
	ReadCleanEOF
)

// Session is one sans-IO TLS connection. Use it from one goroutine at a time.
type Session struct {
	h   *C.ferrotls_session_t
	cfg *ClientConfig // keeps a client configuration (and its resolver registration) alive while the session exists
}

func NewClientSession(cfg *ClientConfig, serverName string) (*Session, error) {
	s := &Session{}
	name := C.CString(serverName)
	defer C.free(unsafe.Pointer(name))
	if _, err := check(C.ferrotls_client_session_new(cfg.h, name, &s.h)); err != nil {
		return nil, err
	}
	s.cfg = cfg
	runtime.SetFinalizer(s, (*Session).Close)
	return s, nil
}

func NewServerSession(cfg *ServerConfig) (*Session, error) {
	s := &Session{}
	if _, err := check(C.ferrotls_server_session_new(cfg.h, &s.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(s, (*Session).Close)
	return s, nil
}

func (s *Session) Close() {
	if s.h != nil {
		C.ferrotls_session_free(s.h)
		s.h = nil
	}
}

func (s *Session) Feed(b []byte) error {
	_, err := check(C.ferrotls_session_feed(s.h, ptr(b), C.size_t(len(b))))
	runtime.KeepAlive(b)
	return err
}

func (s *Session) FeedEOF() error { _, err := check(C.ferrotls_session_feed_eof(s.h)); return err }

func (s *Session) Advance() error { _, err := check(C.ferrotls_session_advance(s.h)); return err }

// TakeOutput returns the bytes to send to the peer (possibly none).
func (s *Session) TakeOutput() ([]byte, error) {
	n := int(C.ferrotls_session_output_len(s.h))
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	var w C.size_t
	if _, err := check(C.ferrotls_session_take_output(s.h, ptr(buf), C.size_t(n), &w)); err != nil {
		return nil, err
	}
	return buf[:int(w)], nil
}

// Write queues application data.
func (s *Session) Write(b []byte) error {
	_, err := check(C.ferrotls_session_write(s.h, ptr(b), C.size_t(len(b))))
	runtime.KeepAlive(b)
	return err
}

// Read copies available application data into b.
func (s *Session) Read(b []byte) (int, ReadStatus, error) {
	var n C.size_t
	st, err := check(C.ferrotls_session_read(s.h, ptr(b), C.size_t(len(b)), &n))
	if err != nil {
		return 0, 0, err
	}
	switch st {
	case int(C.FERROTLS_WANT_INPUT):
		return 0, ReadWantInput, nil
	case int(C.FERROTLS_CLEAN_EOF):
		return 0, ReadCleanEOF, nil
	}
	return int(n), ReadData, nil
}

func (s *Session) CloseNotify() error { _, err := check(C.ferrotls_session_close(s.h)); return err }

func (s *Session) Handshaking() bool { return C.ferrotls_session_is_handshaking(s.h) != 0 }

func (s *Session) Resumed() bool { return C.ferrotls_session_resumed(s.h) != 0 }

// RequestClientAuth (TLS 1.3 server) asks the client for a certificate after the handshake (server config SetClientAuthPostHandshake). Send the
// output, keep feeding; the answer is handled by Advance. Errors: ErrState before the handshake ends or while a request is open,
// ErrPeerIncompatible when the client did not offer post_handshake_auth (or on TLS 1.2), ErrArgument on a client.
func (s *Session) RequestClientAuth() error {
	_, err := check(C.ferrotls_session_request_client_auth(s.h))
	return err
}

// PostAuthState (server): "none", "requested", "authenticated" or "declined"; "" on a client.
func (s *Session) PostAuthState() string {
	switch C.ferrotls_session_post_auth_state(s.h) {
	case 0:
		return "none"
	case 1:
		return "requested"
	case 2:
		return "authenticated"
	case 3:
		return "declined"
	}
	return ""
}

// Protocol is "TLS 1.3" or "TLS 1.2" once the handshake has finished.
func (s *Session) Protocol() string {
	p := C.ferrotls_session_protocol(s.h)
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

func (s *Session) ALPN() []byte {
	var need C.size_t
	C.ferrotls_session_alpn(s.h, nil, 0, &need)
	if need == 0 {
		return nil
	}
	b := make([]byte, int(need))
	C.ferrotls_session_alpn(s.h, ptr(b), need, &need)
	return b
}

func (s *Session) PeerCertificateCount() int {
	return int(C.ferrotls_session_peer_certificate_count(s.h))
}

func (s *Session) ExportKeyingMaterial(label string, length int) ([]byte, error) {
	out := make([]byte, length)
	lb := []byte(label)
	_, err := check(C.ferrotls_session_export_keying_material(s.h, ptr(lb), C.size_t(len(lb)), nil, 0, ptr(out), C.size_t(length)))
	return out, err
}

// Conn drives a Session over a reader/writer pair (a net.Conn, for example): blocking Read, Write and Close.
type Conn struct {
	s  *Session
	rw io.ReadWriter
}

// NewConn wraps an already created session. Call Handshake (or just Read/Write) to run it.
func NewConn(s *Session, rw io.ReadWriter) *Conn { return &Conn{s: s, rw: rw} }

func (c *Conn) flush() error {
	out, err := c.s.TakeOutput()
	if err != nil {
		return err
	}
	for len(out) > 0 {
		n, err := c.rw.Write(out)
		if err != nil {
			return err
		}
		out = out[n:]
	}
	return nil
}

func (c *Conn) fill() error {
	buf := make([]byte, 16384+256)
	n, err := c.rw.Read(buf)
	if n > 0 {
		if ferr := c.s.Feed(buf[:n]); ferr != nil {
			return ferr
		}
	}
	if err == io.EOF {
		return c.s.FeedEOF()
	}
	return err
}

// Handshake runs the handshake to completion.
func (c *Conn) Handshake() error {
	for {
		if err := c.s.Advance(); err != nil {
			_ = c.flush() // deliver the alert
			return err
		}
		if err := c.flush(); err != nil {
			return err
		}
		if !c.s.Handshaking() {
			return nil
		}
		if err := c.fill(); err != nil {
			return err
		}
	}
}

// Read returns application data; io.EOF only after the peer's close_notify.
func (c *Conn) Read(b []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	for {
		n, st, err := c.s.Read(b)
		if err != nil {
			return 0, err
		}
		switch st {
		case ReadData:
			return n, nil
		case ReadCleanEOF:
			return 0, io.EOF
		}
		if err := c.fill(); err != nil {
			return 0, err
		}
		if err := c.s.Advance(); err != nil {
			_ = c.flush()
			return 0, err
		}
		if err := c.flush(); err != nil { // KeyUpdate replies, tickets acknowledgements
			return 0, err
		}
	}
}

func (c *Conn) Write(b []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	if err := c.s.Write(b); err != nil {
		return 0, err
	}
	return len(b), c.flush()
}

// CloseWrite sends close_notify (it does not close the underlying connection).
func (c *Conn) CloseWrite() error {
	if err := c.s.CloseNotify(); err != nil {
		return err
	}
	return c.flush()
}

// Session gives access to the sans-IO object (ALPN, certificates, exporter, ...).
func (c *Conn) Session() *Session { return c.s }

var _ = errors.New
