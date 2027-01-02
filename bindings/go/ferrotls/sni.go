package ferrotls

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#include <stdlib.h>
#include <stdint.h>
#include "ferrotls.h"

extern ferrotls_server_identity_t *goServerCertResolver(size_t id, char *name, uint8_t **alpn, size_t *lens, size_t n);
static const ferrotls_server_identity_t *ft_server_cert_trampoline(void *user, const char *name, const uint8_t *const *alpn, const size_t *lens, size_t n) {
	return goServerCertResolver((size_t)user, (char *)name, (uint8_t **)alpn, (size_t *)lens, n);
}
static int ft_set_server_resolver(ferrotls_server_config_t *c, size_t id) {
	return ferrotls_server_config_set_cert_resolver(c, ft_server_cert_trampoline, (void *)id);
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

// ServerIdentity is a server certificate chain and private key (PEM), checked when loaded; for ServerConfig.SetCertResolver.
// Keep it reachable while a resolver may return it.
type ServerIdentity struct{ h *C.ferrotls_server_identity_t }

func NewServerIdentity(certPEM, keyPEM []byte) (*ServerIdentity, error) {
	i := &ServerIdentity{}
	_, err := check(C.ferrotls_server_identity_from_pem(ptr(certPEM), C.size_t(len(certPEM)), ptr(keyPEM), C.size_t(len(keyPEM)), &i.h))
	runtime.KeepAlive(certPEM)
	runtime.KeepAlive(keyPEM)
	if err != nil {
		return nil, err
	}
	runtime.SetFinalizer(i, (*ServerIdentity).Close)
	return i, nil
}

func (i *ServerIdentity) Close() {
	if i.h != nil {
		C.ferrotls_server_identity_free(i.h)
		i.h = nil
	}
}

// ServerCertResolver chooses the server certificate from the ClientHello: serverName is the lower-case SNI name ("" when the client sent none or
// an IP literal), alpn the protocols it offered. Return nil for "no opinion": the certificate of the ServerConfig is served. It runs during the
// handshake, possibly on any goroutine driving a session of that configuration: quick and safe for concurrent use; build identities once and reuse
// them. A panic inside it is recovered, counts as nil, and is kept in ServerConfig.ResolverError.
type ServerCertResolver func(serverName string, alpn [][]byte) *ServerIdentity

type serverResolverEntry struct {
	fn  ServerCertResolver
	box *errBox
}

var (
	serverResolvers   = map[uintptr]*serverResolverEntry{}
	serverResolversMu sync.Mutex
	nextServerResolve uintptr = 1
)

//export goServerCertResolver
func goServerCertResolver(id C.size_t, name *C.char, alpn **C.uint8_t, lens *C.size_t, n C.size_t) *C.ferrotls_server_identity_t {
	serverResolversMu.Lock()
	e := serverResolvers[uintptr(id)]
	serverResolversMu.Unlock()
	if e == nil {
		return nil
	}
	var out *C.ferrotls_server_identity_t
	func() {
		defer func() {
			if r := recover(); r != nil {
				e.box.mu.Lock()
				e.box.err = fmt.Errorf("resolver panicked: %v", r)
				e.box.mu.Unlock()
				out = nil
			}
		}()
		sn := ""
		if name != nil {
			sn = C.GoString(name)
		}
		var al [][]byte
		if n > 0 {
			ap := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(alpn)), int(n))
			lp := unsafe.Slice((*C.size_t)(unsafe.Pointer(lens)), int(n))
			for i := range ap {
				al = append(al, C.GoBytes(unsafe.Pointer(ap[i]), C.int(lp[i])))
			}
		}
		if id := e.fn(sn, al); id != nil {
			out = id.h
		}
	}()
	return out
}

// SetCertResolver installs the callback that chooses the server certificate per connection (see ServerCertResolver).
func (c *ServerConfig) SetCertResolver(fn ServerCertResolver) error {
	if fn == nil {
		return &Error{Status: ErrArgument, Message: "nil resolver"}
	}
	if c.box == nil {
		c.box = &errBox{}
	}
	serverResolversMu.Lock()
	id := nextServerResolve
	nextServerResolve++
	serverResolvers[id] = &serverResolverEntry{fn: fn, box: c.box}
	serverResolversMu.Unlock()
	if _, err := check(C.ft_set_server_resolver(c.h, C.size_t(id))); err != nil {
		serverResolversMu.Lock()
		delete(serverResolvers, id)
		serverResolversMu.Unlock()
		return err
	}
	c.resolveID = id
	return nil
}

// ResolverError is the last panic recovered inside the resolver, if any.
func (c *ServerConfig) ResolverError() error {
	if c.box == nil {
		return nil
	}
	c.box.mu.Lock()
	defer c.box.mu.Unlock()
	return c.box.err
}

// ServerName is the SNI name the client asked for, on a server session ("" when none).
func (s *Session) ServerName() (string, error) {
	var need C.size_t
	st := C.ferrotls_session_server_name(s.h, nil, 0, &need)
	if st < 0 && int(st) != ErrBufferTooSmall {
		_, err := check(st)
		return "", err
	}
	if need == 0 {
		return "", nil
	}
	b := make([]byte, int(need))
	if _, err := check(C.ferrotls_session_server_name(s.h, ptr(b), need, &need)); err != nil {
		return "", err
	}
	return string(b), nil
}

// DelegatedCredential reports whether a delegated credential (RFC 9345) signed the server's CertificateVerify.
func (s *Session) DelegatedCredential() bool {
	return C.ferrotls_session_delegated_credential(s.h) == 1
}

// OfferDelegatedCredentials tells servers this client accepts a delegated credential (TLS 1.3, RFC 9345).
func (c *ClientConfig) OfferDelegatedCredentials() error {
	_, err := check(C.ferrotls_client_config_offer_delegated_credentials(c.h))
	return err
}

// SetDelegatedCredential serves a delegated credential (from IssueDelegatedCredential) to TLS 1.3 clients that offered the extension.
func (c *ServerConfig) SetDelegatedCredential(cred, keyPEM []byte) error {
	_, err := check(C.ferrotls_server_config_set_delegated_credential(c.h, ptr(cred), C.size_t(len(cred)), ptr(keyPEM), C.size_t(len(keyPEM))))
	runtime.KeepAlive(cred)
	runtime.KeepAlive(keyPEM)
	return err
}

// IssueDelegatedCredential (RFC 9345): for a certificate carrying the DelegationUsage extension, returns the credential and the delegated key (PEM).
// validSecs is at most 7 days.
func IssueDelegatedCredential(certPEM, certKeyPEM []byte, validSecs uint32) (cred, keyPEM []byte, err error) {
	var cl, kl C.size_t
	st := C.ferrotls_delegated_credential_issue(ptr(certPEM), C.size_t(len(certPEM)), ptr(certKeyPEM), C.size_t(len(certKeyPEM)), C.uint32_t(validSecs), nil, 0, &cl, nil, 0, &kl)
	if int(st) != ErrBufferTooSmall {
		if _, err := check(st); err != nil {
			return nil, nil, err
		}
	}
	cred, keyPEM = make([]byte, int(cl)), make([]byte, int(kl))
	if _, err := check(C.ferrotls_delegated_credential_issue(ptr(certPEM), C.size_t(len(certPEM)), ptr(certKeyPEM), C.size_t(len(certKeyPEM)), C.uint32_t(validSecs), ptr(cred), cl, &cl, ptr(keyPEM), kl, &kl)); err != nil {
		return nil, nil, err
	}
	runtime.KeepAlive(certPEM)
	runtime.KeepAlive(certKeyPEM)
	return cred[:cl], keyPEM[:kl], nil
}

// CertificateAuthority is a local P-256 certificate authority that signs TLS server certificates. It holds the private key: keep it secret.
type CertificateAuthority struct{ h *C.ferrotls_ca_t }

// NewCertificateAuthority makes an authority valid `days` days. permitted limits the names it may vouch for (critical nameConstraints): DNS names
// ("example.com" covers everything below it) and address ranges ("10.0.0.0/8"); none means no limit.
func NewCertificateAuthority(commonName string, days uint32, permitted ...string) (*CertificateAuthority, error) {
	cn := C.CString(commonName)
	defer C.free(unsafe.Pointer(cn))
	arr, free := cStrings(permitted)
	defer free()
	ca := &CertificateAuthority{}
	if _, err := check(C.ferrotls_ca_create(cn, C.uint32_t(days), arr, C.size_t(len(permitted)), &ca.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(ca, (*CertificateAuthority).Close)
	return ca, nil
}

// LoadCertificateAuthority reloads an authority from its certificate and PKCS#8 key (PEM).
func LoadCertificateAuthority(certPEM, keyPEM []byte) (*CertificateAuthority, error) {
	ca := &CertificateAuthority{}
	_, err := check(C.ferrotls_ca_from_pem(ptr(certPEM), C.size_t(len(certPEM)), ptr(keyPEM), C.size_t(len(keyPEM)), &ca.h))
	runtime.KeepAlive(certPEM)
	runtime.KeepAlive(keyPEM)
	if err != nil {
		return nil, err
	}
	runtime.SetFinalizer(ca, (*CertificateAuthority).Close)
	return ca, nil
}

func (ca *CertificateAuthority) Close() {
	if ca.h != nil {
		C.ferrotls_ca_free(ca.h)
		ca.h = nil
	}
}

func sizedPEM(f func(buf *C.uint8_t, cap C.size_t, need *C.size_t) C.int) ([]byte, error) {
	var need C.size_t
	st := f(nil, 0, &need)
	if st < 0 && int(st) != ErrBufferTooSmall {
		_, err := check(st)
		return nil, err
	}
	b := make([]byte, int(need))
	if _, err := check(f(ptr(b), need, &need)); err != nil {
		return nil, err
	}
	return b[:need], nil
}

// CertPEM is the authority certificate: what clients trust.
func (ca *CertificateAuthority) CertPEM() ([]byte, error) {
	return sizedPEM(func(b *C.uint8_t, c C.size_t, n *C.size_t) C.int { return C.ferrotls_ca_cert_pem(ca.h, b, c, n) })
}

// KeyPEM is the authority private key (PKCS#8 PEM). Secret.
func (ca *CertificateAuthority) KeyPEM() ([]byte, error) {
	return sizedPEM(func(b *C.uint8_t, c C.size_t, n *C.size_t) C.int { return C.ferrotls_ca_key_pem(ca.h, b, c, n) })
}

// IssueLeaf makes a server certificate for DNS names / IP literals; its validity ends inside the authority's. Returns certificate and key (PEM).
func (ca *CertificateAuthority) IssueLeaf(days uint32, names ...string) (certPEM, keyPEM []byte, err error) {
	arr, free := cStrings(names)
	defer free()
	var cl, kl C.size_t
	st := C.ferrotls_ca_issue_leaf(ca.h, arr, C.size_t(len(names)), C.uint32_t(days), nil, 0, &cl, nil, 0, &kl)
	if int(st) != ErrBufferTooSmall {
		if _, err := check(st); err != nil {
			return nil, nil, err
		}
	}
	certPEM, keyPEM = make([]byte, int(cl)), make([]byte, int(kl))
	if _, err := check(C.ferrotls_ca_issue_leaf(ca.h, arr, C.size_t(len(names)), C.uint32_t(days), ptr(certPEM), cl, &cl, ptr(keyPEM), kl, &kl)); err != nil {
		return nil, nil, err
	}
	return certPEM[:cl], keyPEM[:kl], nil
}

// cStrings makes a C array of C strings; the returned function frees it.
func cStrings(ss []string) (**C.char, func()) {
	if len(ss) == 0 {
		return nil, func() {}
	}
	arr := (**C.char)(C.malloc(C.size_t(len(ss)) * C.size_t(unsafe.Sizeof(uintptr(0)))))
	sl := unsafe.Slice(arr, len(ss))
	for i, s := range ss {
		sl[i] = C.CString(s)
	}
	return arr, func() {
		for _, p := range sl {
			C.free(unsafe.Pointer(p))
		}
		C.free(unsafe.Pointer(arr))
	}
}
