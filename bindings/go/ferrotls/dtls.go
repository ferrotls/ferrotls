package ferrotls

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#cgo LDFLAGS: ${SRCDIR}/../../../target/release/libferrotls.a -lpthread -ldl -lm
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "ferrotls.h"
*/
import "C"

import (
	"runtime"
	"time"
	"unsafe"
)

// DTLS (RFC 6347 and RFC 9147) over the datagram C API. Sans-IO: one datagram per call, no clock inside (the caller passes a
// millisecond counter). The version of a client is the caller's choice: 12, 13, or 0 for one ClientHello that offers both (the server decides; there is no retry-after-failure fallback).

var dtlsEpoch = time.Now()

// NowMs is a monotonic millisecond counter for the DTLS calls.
func NowMs() uint64 { return uint64(time.Since(dtlsEpoch) / time.Millisecond) }

// Statuses of the DTLS calls beyond the TLS ones.
const (
	ErrTimeout  = int(C.FERROTLS_ERR_TIMEOUT)
	ErrTooLarge = int(C.FERROTLS_ERR_TOO_LARGE)
)

// DtlsOptions: SrtpProfiles are RFC 5764/7714 numbers (1, 2, 7, 8), most preferred first. PeerFingerprint is "sha-256 AA:BB:.." (or
// sha-384/512): accept exactly that certificate and examine no chain; on a listener it also requires a client certificate.
type DtlsOptions struct {
	SrtpProfiles    []uint16
	SrtpRequired    bool
	PeerFingerprint string
	// ConnectionID: when UseConnectionID is set, ask the peer to put a random DTLS connection ID (RFC 9146) of ConnectionIDLen bytes
	// (0 to 32) in the records it sends us; 0 means "send yours, I need none back".
	UseConnectionID bool
	ConnectionIDLen int
	// RecordPadding: when above 1, pad every application-data record we send to a multiple of this many bytes (DTLS 1.3, and DTLS 1.2 with
	// a connection ID; never beyond the MTU).
	RecordPadding int
	// RecordPaddingRandom: add 0..this many random padding bytes to every application-data record, on top of RecordPadding.
	RecordPaddingRandom int
}

// withOptions builds the C struct for the duration of f.
func withOptions(o *DtlsOptions, f func(*C.ferrotls_dtls_options_t) C.int) C.int {
	if o == nil {
		return f(nil)
	}
	var c C.ferrotls_dtls_options_t
	var prof *C.uint16_t
	if n := len(o.SrtpProfiles); n > 0 {
		prof = (*C.uint16_t)(C.malloc(C.size_t(2 * n)))
		defer C.free(unsafe.Pointer(prof))
		for i, p := range o.SrtpProfiles {
			*(*C.uint16_t)(unsafe.Add(unsafe.Pointer(prof), 2*i)) = C.uint16_t(p)
		}
	}
	c.srtp_profiles = prof
	c.srtp_count = C.size_t(len(o.SrtpProfiles))
	if o.SrtpRequired {
		c.srtp_required = 1
	}
	c.record_padding = C.size_t(o.RecordPadding)
	c.record_padding_random = C.size_t(o.RecordPaddingRandom)
	if o.UseConnectionID {
		c.connection_id_enabled = 1
		c.connection_id_len = C.size_t(o.ConnectionIDLen)
	}
	if o.PeerFingerprint != "" {
		fp := C.CString(o.PeerFingerprint)
		defer C.free(unsafe.Pointer(fp))
		c.peer_fingerprint = fp
	}
	return f(&c)
}

// NewPinnedClientConfig is a client configuration with no trust roots, only for DTLS sessions that pin the server by fingerprint.
func NewPinnedClientConfig() (*ClientConfig, error) {
	c := &ClientConfig{box: &errBox{}}
	if _, err := check(C.ferrotls_client_config_new_for_pinned_peers(&c.h)); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(c, (*ClientConfig).Close)
	return c, nil
}

// SrtpKeys is the RFC 5764 section 4.2 keying material. Treat it as secret.
type SrtpKeys struct {
	Profile                                                       uint16
	ClientWriteKey, ServerWriteKey, ClientWriteSalt, ServerWriteSalt []byte
}

// String never prints key material.
func (k *SrtpKeys) String() string { return "SrtpKeys{profile " + string(rune('0'+k.Profile%10)) + "}" }

// DtlsSession is a DTLS session (client from NewDtlsClient, server from DtlsListener.Accept).
type DtlsSession struct {
	h     *C.ferrotls_dtls_t
	owner interface{}
}

// NewDtlsClient starts a client handshake; the first flight is ready for PollTransmit.
func NewDtlsClient(cfg *ClientConfig, serverName string, version int, opts *DtlsOptions, nowMs uint64) (*DtlsSession, error) {
	s := &DtlsSession{owner: cfg}
	name := C.CString(serverName)
	defer C.free(unsafe.Pointer(name))
	st := withOptions(opts, func(o *C.ferrotls_dtls_options_t) C.int {
		return C.ferrotls_dtls_client_new(cfg.h, name, C.int(version), o, C.uint64_t(nowMs), &s.h)
	})
	if _, err := check(st); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(s, (*DtlsSession).Close)
	return s, nil
}

// NewDtlsClientEarly starts a DTLS 1.3 client that sends early as 0-RTT data with its ClientHello when a ticket from an earlier connection
// (same ClientConfig) allows it. The data is REPLAYABLE: use it only for requests that are safe to repeat. Check EarlyDataOffered and
// EarlyDataAccepted; when the server did not take the data, send it again with Write.
func NewDtlsClientEarly(cfg *ClientConfig, serverName string, opts *DtlsOptions, early []byte, nowMs uint64) (*DtlsSession, error) {
	s := &DtlsSession{owner: cfg}
	name := C.CString(serverName)
	defer C.free(unsafe.Pointer(name))
	st := withOptions(opts, func(o *C.ferrotls_dtls_options_t) C.int {
		return C.ferrotls_dtls_client_new_early(cfg.h, name, o, ptr(early), C.size_t(len(early)), C.uint64_t(nowMs), &s.h)
	})
	runtime.KeepAlive(early)
	if _, err := check(st); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(s, (*DtlsSession).Close)
	return s, nil
}

// EarlyDataOffered (client): early data went out with the ClientHello.
func (s *DtlsSession) EarlyDataOffered() bool { return C.ferrotls_dtls_early_data_offered(s.h) == 1 }

// EarlyDataAccepted: client: (accepted, known) with known false until the server answered; server: whether this connection accepted early data.
func (s *DtlsSession) EarlyDataAccepted() (accepted, known bool) {
	v := int(C.ferrotls_dtls_early_data_accepted(s.h))
	return v == 1, v >= 0
}

// ReadEarly (server) returns the next 0-RTT datagram, or nil when none is waiting. REPLAYABLE data.
func (s *DtlsSession) ReadEarly() ([]byte, error) {
	cap := 2048
	for {
		buf := make([]byte, cap)
		var n C.size_t
		st := C.ferrotls_dtls_read_early(s.h, ptr(buf), C.size_t(cap), &n)
		if int(st) == int(C.FERROTLS_ERR_BUFFER_TOO_SMALL) {
			cap = int(n)
			continue
		}
		if _, err := check(st); err != nil {
			return nil, err
		}
		if int(st) == int(C.FERROTLS_WANT_INPUT) {
			return nil, nil
		}
		return buf[:int(n)], nil
	}
}

func (s *DtlsSession) Close() {
	if s.h != nil {
		C.ferrotls_dtls_free(s.h)
		s.h = nil
	}
}

func (s *DtlsSession) HandleDatagram(d []byte, nowMs uint64) error {
	_, err := check(C.ferrotls_dtls_handle_datagram(s.h, ptr(d), C.size_t(len(d)), C.uint64_t(nowMs)))
	runtime.KeepAlive(d)
	return err
}

// HandleTimeout is called when PollTimeout's deadline has passed: it retransmits, or fails with ErrTimeout after the last retry.
func (s *DtlsSession) HandleTimeout(nowMs uint64) error {
	_, err := check(C.ferrotls_dtls_handle_timeout(s.h, C.uint64_t(nowMs)))
	return err
}

// PollTransmit returns the next datagram to send, or nil when none is pending.
func (s *DtlsSession) PollTransmit() ([]byte, error) {
	cap := 2048
	for {
		buf := make([]byte, cap)
		var n C.size_t
		st := C.ferrotls_dtls_poll_transmit(s.h, ptr(buf), C.size_t(cap), &n)
		if st == C.FERROTLS_NONE {
			return nil, nil
		}
		if int(st) == int(C.FERROTLS_ERR_BUFFER_TOO_SMALL) {
			cap = int(n)
			continue
		}
		if _, err := check(st); err != nil {
			return nil, err
		}
		return buf[:int(n)], nil
	}
}

// TransmitAll drains PollTransmit.
func (s *DtlsSession) TransmitAll() ([][]byte, error) {
	var out [][]byte
	for {
		d, err := s.PollTransmit()
		if err != nil || d == nil {
			return out, err
		}
		out = append(out, d)
	}
}

// PollTimeout returns the deadline (same unit as nowMs) for HandleTimeout; ok is false when no timer is running.
func (s *DtlsSession) PollTimeout(nowMs uint64) (deadline uint64, ok bool, err error) {
	var dl C.uint64_t
	st, err := check(C.ferrotls_dtls_poll_timeout(s.h, C.uint64_t(nowMs), &dl))
	if err != nil || st == int(C.FERROTLS_NONE) {
		return 0, false, err
	}
	return uint64(dl), true, nil
}

func (s *DtlsSession) Write(b []byte) error {
	_, err := check(C.ferrotls_dtls_write(s.h, ptr(b), C.size_t(len(b))))
	runtime.KeepAlive(b)
	return err
}

// Read returns the next received datagram with its status (ReadData, ReadWantInput when nothing waits, ReadCleanEOF after close_notify).
func (s *DtlsSession) Read() ([]byte, ReadStatus, error) {
	cap := 2048
	for {
		buf := make([]byte, cap)
		var n C.size_t
		st := C.ferrotls_dtls_read(s.h, ptr(buf), C.size_t(cap), &n)
		if int(st) == int(C.FERROTLS_ERR_BUFFER_TOO_SMALL) {
			cap = int(n)
			continue
		}
		if _, err := check(st); err != nil {
			return nil, 0, err
		}
		switch int(st) {
		case int(C.FERROTLS_WANT_INPUT):
			return nil, ReadWantInput, nil
		case int(C.FERROTLS_CLEAN_EOF):
			return nil, ReadCleanEOF, nil
		}
		return buf[:int(n)], ReadData, nil
	}
}

func (s *DtlsSession) CloseNotify() error { _, err := check(C.ferrotls_dtls_close(s.h)); return err }

// KeyUpdate is DTLS 1.3 only (ErrPeerIncompatible on 1.2); it fails while a flight or an earlier KeyUpdate is still being delivered.
func (s *DtlsSession) KeyUpdate(requestPeer bool) error {
	r := C.int(0)
	if requestPeer {
		r = 1
	}
	_, err := check(C.ferrotls_dtls_key_update(s.h, r))
	return err
}

// RequestClientAuth (DTLS 1.3 server) asks the client for a certificate after the handshake. An error with ErrPeerIncompatible when the client did not
// offer post_handshake_auth (or on DTLS 1.2); ErrOther while a KeyUpdate or an earlier request is open.
func (s *DtlsSession) RequestClientAuth() error {
	_, err := check(C.ferrotls_dtls_request_client_auth(s.h))
	return err
}

// PostAuthState (server): "none", "requested", "authenticated" or "declined"; "" on a client.
func (s *DtlsSession) PostAuthState() string {
	switch C.ferrotls_dtls_post_auth_state(s.h) {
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

func (s *DtlsSession) Handshaking() bool { return C.ferrotls_dtls_is_handshaking(s.h) != 0 }

// Resumed reports whether the handshake resumed an earlier session from a ticket (DTLS 1.3).
func (s *DtlsSession) Resumed() bool { return C.ferrotls_dtls_resumed(s.h) == 1 }

// PeerAlert is the alert code of the peer after ErrAlertReceived, else -1.
func (s *DtlsSession) PeerAlert() int { return int(C.ferrotls_dtls_peer_alert(s.h)) }

// Protocol is "DTLS 1.2" or "DTLS 1.3" once the handshake has finished.
func (s *DtlsSession) Protocol() string {
	p := C.ferrotls_dtls_protocol(s.h)
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

func (s *DtlsSession) ALPN() []byte {
	var need C.size_t
	C.ferrotls_dtls_alpn(s.h, nil, 0, &need)
	if need == 0 {
		return nil
	}
	b := make([]byte, int(need))
	C.ferrotls_dtls_alpn(s.h, ptr(b), need, &need)
	return b
}

// PeerCertificates are the DER certificates of the peer, leaf first.
func (s *DtlsSession) PeerCertificates() ([][]byte, error) {
	n := int(C.ferrotls_dtls_peer_certificate_count(s.h))
	var out [][]byte
	for i := 0; i < n; i++ {
		var need C.size_t
		C.ferrotls_dtls_peer_certificate(s.h, C.size_t(i), nil, 0, &need)
		b := make([]byte, int(need))
		if _, err := check(C.ferrotls_dtls_peer_certificate(s.h, C.size_t(i), ptr(b), need, &need)); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (s *DtlsSession) ExportKeyingMaterial(label string, length int, context []byte) ([]byte, error) {
	out := make([]byte, length)
	lb := []byte(label)
	var ctx *C.uint8_t
	if context != nil {
		ctx = ptr(context)
		if len(context) == 0 {
			var z C.uint8_t
			ctx = &z
		}
	}
	_, err := check(C.ferrotls_dtls_export_keying_material(s.h, ptr(lb), C.size_t(len(lb)), ctx, C.size_t(len(context)), ptr(out), C.size_t(length)))
	runtime.KeepAlive(context)
	return out, err
}

// SrtpProfile is the negotiated DTLS-SRTP profile number, 0 for none.
func (s *DtlsSession) SrtpProfile() int { return int(C.ferrotls_dtls_srtp_profile(s.h)) }

// SrtpKeys returns the SRTP keying material, or nil when no profile was negotiated.
func (s *DtlsSession) SrtpKeys() (*SrtpKeys, error) {
	var k C.ferrotls_srtp_keys_t
	st, err := check(C.ferrotls_dtls_srtp_keys(s.h, &k))
	if err != nil || st == int(C.FERROTLS_NONE) {
		return nil, err
	}
	kl, sl := int(k.key_len), int(k.salt_len)
	out := &SrtpKeys{
		Profile:         uint16(k.profile),
		ClientWriteKey:  C.GoBytes(unsafe.Pointer(&k.client_key[0]), C.int(kl)),
		ServerWriteKey:  C.GoBytes(unsafe.Pointer(&k.server_key[0]), C.int(kl)),
		ClientWriteSalt: C.GoBytes(unsafe.Pointer(&k.client_salt[0]), C.int(sl)),
		ServerWriteSalt: C.GoBytes(unsafe.Pointer(&k.server_salt[0]), C.int(sl)),
	}
	C.ferrotls_srtp_keys_wipe(&k)
	return out, nil
}

// DtlsListener serves DTLS 1.2 and 1.3 clients. The first hello of each peer is answered statelessly (cookie bound to the peer id).
type DtlsListener struct {
	h   *C.ferrotls_dtls_listener_t
	cfg *ServerConfig
}

func NewDtlsListener(cfg *ServerConfig, opts *DtlsOptions, nowMs uint64) (*DtlsListener, error) {
	l := &DtlsListener{cfg: cfg}
	st := withOptions(opts, func(o *C.ferrotls_dtls_options_t) C.int {
		return C.ferrotls_dtls_listener_new(cfg.h, o, C.uint64_t(nowMs), &l.h)
	})
	if _, err := check(st); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(l, (*DtlsListener).Close)
	return l, nil
}

func (l *DtlsListener) Close() {
	if l.h != nil {
		C.ferrotls_dtls_listener_free(l.h)
		l.h = nil
	}
}

// AcceptKind says what Accept did with a datagram.
type AcceptKind int

const (
	AcceptDrop AcceptKind = iota
	AcceptReply
	AcceptSession
)

// Accept handles a datagram from a peer without a session. AcceptSession: the returned session consumed the datagram; route this peer's
// later datagrams to it. AcceptReply: send the returned bytes back to the peer. AcceptDrop: not a usable hello.
func (l *DtlsListener) Accept(peer, datagram []byte, nowMs uint64) (AcceptKind, []byte, *DtlsSession, error) {
	cap := 2048
	for {
		reply := make([]byte, cap)
		var rl C.size_t
		var out *C.ferrotls_dtls_t
		st := C.ferrotls_dtls_listener_accept(l.h, ptr(peer), C.size_t(len(peer)), ptr(datagram), C.size_t(len(datagram)), C.uint64_t(nowMs), ptr(reply), C.size_t(cap), &rl, &out)
		if int(st) == int(C.FERROTLS_ERR_BUFFER_TOO_SMALL) {
			cap = int(rl)
			continue
		}
		if _, err := check(st); err != nil {
			return AcceptDrop, nil, nil, err
		}
		switch int(st) {
		case int(C.FERROTLS_REPLY):
			return AcceptReply, reply[:int(rl)], nil, nil
		case int(C.FERROTLS_NONE):
			return AcceptDrop, nil, nil, nil
		}
		s := &DtlsSession{h: out, owner: l.cfg}
		runtime.SetFinalizer(s, (*DtlsSession).Close)
		return AcceptSession, nil, s, nil
	}
}

// cid runs a (buf, cap, needed) call where status NONE means "no such ID" (nil) and an empty ID is a non-nil empty slice.
func cid(f func(buf *C.uint8_t, need *C.size_t) C.int) ([]byte, error) {
	buf := make([]byte, 64)
	var n C.size_t
	st := f(ptr(buf), &n)
	if st == C.FERROTLS_NONE {
		return nil, nil
	}
	if _, err := check(st); err != nil {
		return nil, err
	}
	return buf[:int(n):int(n)], nil
}

// UsedExternalPsk (client): whether the server took our external PSK; no certificates were exchanged then.
func (s *DtlsSession) UsedExternalPsk() bool { return C.ferrotls_dtls_used_external_psk(s.h) != 0 }

// PskKe reports whether the PSK was taken in psk_ke mode: no key exchange ran, so there is no forward secrecy.
func (s *DtlsSession) PskKe() bool { return C.ferrotls_dtls_psk_ke(s.h) != 0 }

// PskIdentity (server) is the identity of the PSK that authenticated the client; nil when none did.
func (s *DtlsSession) PskIdentity() ([]byte, error) {
	return cid(func(b *C.uint8_t, n *C.size_t) C.int { return C.ferrotls_dtls_psk_identity(s.h, b, 64, n) })
}

// ConnectionID is the ID the peer puts in the records it sends us (route datagrams by it); nil when none was negotiated.
func (s *DtlsSession) ConnectionID() ([]byte, error) {
	return cid(func(b *C.uint8_t, n *C.size_t) C.int { return C.ferrotls_dtls_connection_id(s.h, b, 64, n) })
}

// PeerConnectionID is the ID we put in the records we send; nil when none.
func (s *DtlsSession) PeerConnectionID() ([]byte, error) {
	return cid(func(b *C.uint8_t, n *C.size_t) C.int { return C.ferrotls_dtls_peer_connection_id(s.h, b, 64, n) })
}

// RequestConnectionIDs asks the peer for 1..255 more IDs of ours to send with (DTLS 1.3 only; ErrPeerIncompatible on 1.2); it answers by itself.
func (s *DtlsSession) RequestConnectionIDs(num int) error {
	_, err := check(C.ferrotls_dtls_request_connection_ids(s.h, C.int(num)))
	return err
}

// ProvideConnectionIDs gives the peer 1..8 new IDs to send to us with (DTLS 1.3 only); immediate makes it switch to the first at once.
func (s *DtlsSession) ProvideConnectionIDs(count int, immediate bool) error {
	r := C.int(0)
	if immediate {
		r = 1
	}
	_, err := check(C.ferrotls_dtls_provide_connection_ids(s.h, C.size_t(count), r))
	return err
}

// SpareConnectionIDs is how many spare IDs the peer gave us that are not used yet.
func (s *DtlsSession) SpareConnectionIDs() int { return int(C.ferrotls_dtls_spare_connection_ids(s.h)) }

// UseNextConnectionID switches the ID we send with to the next spare (do it when sending from a new address); false when none is left.
func (s *DtlsSession) UseNextConnectionID() bool { return C.ferrotls_dtls_use_next_connection_id(s.h) == 1 }

// RetiredConnectionIDs is how many IDs we issued have been retired (the peer moved on and left them quiet for 30 s).
func (s *DtlsSession) RetiredConnectionIDs() int { return int(C.ferrotls_dtls_retired_connection_ids(s.h)) }

// ConnectionIDs lists every ID of ours accepted in incoming records (the first is ConnectionID()).
func (s *DtlsSession) ConnectionIDs() ([][]byte, error) {
	n := int(C.ferrotls_dtls_connection_id_count(s.h))
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		id, err := cid(func(b *C.uint8_t, need *C.size_t) C.int { return C.ferrotls_dtls_connection_id_at(s.h, C.size_t(i), b, 64, need) })
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// DatagramConnectionID is the connection ID of a DTLS datagram for a session whose IDs are cidLen bytes long (what a server routes by,
// whatever the source address); nil when the datagram carries none.
func DatagramConnectionID(datagram []byte, cidLen int) ([]byte, error) {
	r, err := cid(func(b *C.uint8_t, n *C.size_t) C.int {
		return C.ferrotls_dtls_datagram_connection_id(ptr(datagram), C.size_t(len(datagram)), C.size_t(cidLen), b, 64, n)
	})
	runtime.KeepAlive(datagram)
	return r, err
}
