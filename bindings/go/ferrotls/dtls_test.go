package ferrotls

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
)

// dtlsNet moves datagrams between a client session and a listener/session with a manual clock.
type dtlsNet struct {
	t      *testing.T
	now    uint64
	client *DtlsSession
	server *DtlsSession
	l      *DtlsListener
}

func newDtlsNet(t *testing.T, version int, copts, sopts *DtlsOptions, ccfg *ClientConfig, scfg *ServerConfig) *dtlsNet {
	n, err := tryDtlsNet(t, version, copts, sopts, ccfg, scfg)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func tryDtlsNet(t *testing.T, version int, copts, sopts *DtlsOptions, ccfg *ClientConfig, scfg *ServerConfig) (*dtlsNet, error) {
	c0, s0, name := configs(t)
	if ccfg == nil {
		ccfg = c0
	}
	if scfg == nil {
		scfg = s0
	}
	n := &dtlsNet{t: t, now: 1000}
	var err error
	if n.l, err = NewDtlsListener(scfg, sopts, n.now); err != nil {
		return nil, err
	}
	if n.client, err = NewDtlsClient(ccfg, name, version, copts, n.now); err != nil {
		return nil, err
	}
	return n, n.pump()
}

func (n *dtlsNet) pump() error {
	for i := 0; i < 60; i++ {
		moved := false
		ds, err := n.client.TransmitAll()
		if err != nil {
			return err
		}
		for _, d := range ds {
			moved = true
			if n.server == nil {
				kind, v, s, err := n.l.Accept([]byte("peer-1"), d, n.now)
				if err != nil {
					return err
				}
				switch kind {
				case AcceptReply:
					if err := n.client.HandleDatagram(v, n.now); err != nil {
						return err
					}
				case AcceptSession:
					n.server = s
				}
			} else if err := n.server.HandleDatagram(d, n.now); err != nil {
				return err
			}
		}
		if n.server != nil {
			ds, err := n.server.TransmitAll()
			if err != nil {
				return err
			}
			for _, d := range ds {
				moved = true
				if err := n.client.HandleDatagram(d, n.now); err != nil {
					return err
				}
			}
		}
		if !moved {
			return nil
		}
	}
	return fmt.Errorf("did not settle")
}

func statusOf(err error) int {
	if e, ok := err.(*Error); ok {
		return e.Status
	}
	return 1 << 30
}

func TestDtlsBothVersionsDataExportClose(t *testing.T) {
	for _, tc := range []struct {
		v    int
		text string
	}{{13, "DTLS 1.3"}, {12, "DTLS 1.2"}} {
		n := newDtlsNet(t, tc.v, nil, nil, nil, nil)
		if n.client.Handshaking() || n.server.Handshaking() || n.client.Protocol() != tc.text || n.server.Protocol() != tc.text {
			t.Fatalf("v%d: handshake state %v %v %q", tc.v, n.client.Handshaking(), n.server.Handshaking(), n.client.Protocol())
		}
		if certs, err := n.client.PeerCertificates(); err != nil || len(certs) == 0 || len(certs[0]) < 100 {
			t.Fatalf("peer certificates: %v", err)
		}
		if err := n.client.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		n.pump()
		if d, st, err := n.server.Read(); err != nil || st != ReadData || string(d) != "ping" {
			t.Fatalf("server read %q %v %v", d, st, err)
		}
		n.server.Write([]byte("pong"))
		n.pump()
		if d, st, _ := n.client.Read(); st != ReadData || string(d) != "pong" {
			t.Fatalf("client read %q %v", d, st)
		}
		if _, st, _ := n.client.Read(); st != ReadWantInput {
			t.Fatalf("expected nothing waiting, got %v", st)
		}
		a, _ := n.client.ExportKeyingMaterial("EXPERIMENTAL-go", 32, nil)
		b, _ := n.server.ExportKeyingMaterial("EXPERIMENTAL-go", 32, nil)
		if !bytes.Equal(a, b) || len(a) != 32 {
			t.Fatal("exporter outputs differ")
		}
		n.client.CloseNotify()
		n.pump()
		if _, st, _ := n.server.Read(); st != ReadCleanEOF {
			t.Fatalf("expected clean EOF, got %v", st)
		}
	}
}

func TestDtlsKeyUpdateIsVersion13Only(t *testing.T) {
	n := newDtlsNet(t, 13, nil, nil, nil, nil)
	if err := n.client.KeyUpdate(true); err != nil {
		t.Fatal(err)
	}
	n.pump()
	n.client.Write([]byte("after"))
	n.pump()
	if d, _, _ := n.server.Read(); string(d) != "after" {
		t.Fatalf("got %q", d)
	}
	if err := newDtlsNet(t, 12, nil, nil, nil, nil).client.KeyUpdate(false); statusOf(err) != ErrPeerIncompatible {
		t.Fatalf("expected PEER_INCOMPATIBLE, got %v", err)
	}
}

func TestDtlsSrtp(t *testing.T) {
	o := &DtlsOptions{SrtpProfiles: []uint16{7, 1}, SrtpRequired: true}
	n := newDtlsNet(t, 13, o, o, nil, nil)
	if n.client.SrtpProfile() != 7 || n.server.SrtpProfile() != 7 {
		t.Fatal("profile not agreed")
	}
	a, _ := n.client.SrtpKeys()
	b, _ := n.server.SrtpKeys()
	if len(a.ClientWriteKey) != 16 || len(a.ClientWriteSalt) != 12 {
		t.Fatalf("lengths %d %d", len(a.ClientWriteKey), len(a.ClientWriteSalt))
	}
	if !bytes.Equal(a.ClientWriteKey, b.ClientWriteKey) || !bytes.Equal(a.ServerWriteKey, b.ServerWriteKey) || !bytes.Equal(a.ClientWriteSalt, b.ClientWriteSalt) || !bytes.Equal(a.ServerWriteSalt, b.ServerWriteSalt) {
		t.Fatal("SRTP keys differ")
	}
	if strings.Contains(a.String(), fmt.Sprintf("%x", a.ClientWriteKey)) {
		t.Fatal("String prints key material")
	}
	if k, _ := newDtlsNet(t, 12, nil, nil, nil, nil).client.SrtpKeys(); k != nil {
		t.Fatal("keys without a profile")
	}
}

func TestDtlsTimerAndTimeout(t *testing.T) {
	cc, _, name := configs(t)
	c, err := NewDtlsClient(cc, name, 13, nil, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if ds, _ := c.TransmitAll(); len(ds) != 1 {
		t.Fatalf("first flight: %d datagrams", len(ds))
	}
	if d, _ := c.PollTransmit(); d != nil {
		t.Fatal("a second datagram without a timer")
	}
	dl, ok, _ := c.PollTimeout(5000)
	if !ok || dl < 5001 || dl > 6000 {
		t.Fatalf("deadline %d %v", dl, ok)
	}
	now := uint64(5000)
	var last error
	for i := 0; i < 30 && last == nil; i++ {
		dl, _, _ := c.PollTimeout(now)
		now = dl
		last = c.HandleTimeout(now)
		c.TransmitAll()
	}
	if statusOf(last) != ErrTimeout {
		t.Fatalf("expected TIMEOUT, got %v", last)
	}
}

func TestDtlsErrorsAndGarbage(t *testing.T) {
	cc, sc, name := configs(t)
	if _, err := NewDtlsClient(cc, name, 11, nil, 0); statusOf(err) != ErrArgument {
		t.Fatalf("bad version: %v", err)
	}
	l, _ := NewDtlsListener(sc, nil, 0)
	if k, _, _, err := l.Accept([]byte("x"), make([]byte, 80), 0); err != nil || k != AcceptDrop {
		t.Fatalf("garbage: %v %v", k, err)
	}
	if err := newDtlsNet(t, 13, nil, nil, nil, nil).client.Write(make([]byte, 4000)); statusOf(err) != ErrTooLarge {
		t.Fatalf("oversized datagram: %v", err)
	}
}

func TestDtlsFingerprintPinning(t *testing.T) {
	_, cert, _, _ := files(t)
	blk, _ := pem.Decode(cert)
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(blk.Bytes)
	parts := make([]string, 32)
	for i, b := range h {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	pc, err := NewPinnedClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	n := newDtlsNet(t, 13, &DtlsOptions{PeerFingerprint: "sha-256 " + strings.Join(parts, ":")}, nil, pc, nil)
	if n.client.Handshaking() {
		t.Fatal("pinned handshake did not finish")
	}
	bad := make([]string, 32)
	for i := range bad {
		bad[i] = "00"
	}
	pc2, _ := NewPinnedClientConfig()
	if _, err := tryDtlsNet(t, 13, &DtlsOptions{PeerFingerprint: "sha-256 " + strings.Join(bad, ":")}, nil, pc2, nil); err == nil {
		t.Fatal("a wrong pin was accepted")
	}
}

func TestDtls13ResumesFromATicketAndDtls12DoesNot(t *testing.T) {
	cc, sc, _ := configs(t)
	if err := sc.EnableSessionTickets(0); err != nil {
		t.Fatal(err)
	}
	first := newDtlsNet(t, 13, nil, nil, cc, sc)
	second := newDtlsNet(t, 13, nil, nil, cc, sc)
	old := newDtlsNet(t, 12, nil, nil, cc, sc)
	if first.client.Resumed() || first.server.Resumed() {
		t.Fatal("the first connection resumed")
	}
	if !second.client.Resumed() || !second.server.Resumed() {
		t.Fatal("the second connection did not resume")
	}
	if old.client.Resumed() || old.server.Resumed() {
		t.Fatal("DTLS 1.2 resumed")
	}
}

func TestDtls13ZeroRTTRidesOnTheClientHello(t *testing.T) {
	cc, sc, name := configs(t)
	if err := sc.EnableSessionTickets(0); err != nil {
		t.Fatal(err)
	}
	if err := sc.EnableEarlyData(4096); err != nil {
		t.Fatal(err)
	}
	early := []byte("GET /once")
	run := func() *dtlsNet {
		n := &dtlsNet{t: t, now: 1000}
		var err error
		if n.l, err = NewDtlsListener(sc, nil, n.now); err != nil {
			t.Fatal(err)
		}
		if n.client, err = NewDtlsClientEarly(cc, name, nil, early, n.now); err != nil {
			t.Fatal(err)
		}
		if err = n.pump(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	first := run()
	if first.client.EarlyDataOffered() {
		t.Fatal("early data offered without a ticket")
	}
	if d, err := first.server.ReadEarly(); err != nil || d != nil {
		t.Fatalf("early data on a first connection: %q %v", d, err)
	}
	if err := first.server.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := first.pump(); err != nil {
		t.Fatal(err)
	}
	second := run()
	if !second.client.EarlyDataOffered() || !second.client.Resumed() {
		t.Fatal("second connection did not offer early data on a resumption")
	}
	if a, k := second.client.EarlyDataAccepted(); !a || !k {
		t.Fatal("client: early data not accepted")
	}
	if a, _ := second.server.EarlyDataAccepted(); !a {
		t.Fatal("server: early data not accepted")
	}
	d, err := second.server.ReadEarly()
	if err != nil || !bytes.Equal(d, early) {
		t.Fatalf("read early: %q %v", d, err)
	}
	if d, _ := second.server.ReadEarly(); d != nil {
		t.Fatal("a second early datagram appeared")
	}
	old := newDtlsNet(t, 12, nil, nil, cc, sc)
	if old.client.EarlyDataOffered() {
		t.Fatal("DTLS 1.2 offered early data")
	}
	if _, k := old.client.EarlyDataAccepted(); k {
		t.Fatal("DTLS 1.2 knows an early-data answer")
	}
}

func TestDtlsRecordPaddingGrowsRecordsToWholeBlocks(t *testing.T) {
	length := func(version int, cid bool, block, n int) int {
		o := &DtlsOptions{UseConnectionID: cid, ConnectionIDLen: 4, RecordPadding: block}
		net := newDtlsNet(t, version, o, o, nil, nil)
		data := bytes.Repeat([]byte("x"), n)
		if err := net.client.Write(data); err != nil {
			t.Fatal(err)
		}
		d, err := net.client.PollTransmit()
		if err != nil || d == nil {
			t.Fatal("no datagram", err)
		}
		if err := net.server.HandleDatagram(d, net.now); err != nil {
			t.Fatal(err)
		}
		got, _, err := net.server.Read()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("data came back altered: %v", err)
		}
		return len(d)
	}
	for _, c := range []struct {
		v   int
		cid bool
	}{{13, false}, {13, true}, {12, true}} {
		a := length(c.v, c.cid, 0, 10)
		if b := length(c.v, c.cid, 64, 10); b != a+64-11 {
			t.Fatalf("v%d cid=%v: %d, want %d", c.v, c.cid, b, a+64-11)
		}
		if b := length(c.v, c.cid, 64, 100); b != a+64-11+64 {
			t.Fatalf("v%d cid=%v: %d, want %d", c.v, c.cid, b, a+64-11+64)
		}
	}
	if length(12, false, 64, 10) != length(12, false, 0, 10) {
		t.Fatal("plain DTLS 1.2 was padded")
	}
}

func TestDtlsRandomPaddingVariesLengths(t *testing.T) {
	o := &DtlsOptions{RecordPaddingRandom: 30}
	net := newDtlsNet(t, 13, o, o, nil, nil)
	seen := map[int]bool{}
	lo, hi := 1<<30, 0
	for i := 0; i < 60; i++ {
		if err := net.client.Write(bytes.Repeat([]byte("x"), 20)); err != nil {
			t.Fatal(err)
		}
		d, _ := net.client.PollTransmit()
		if err := net.server.HandleDatagram(d, net.now); err != nil {
			t.Fatal(err)
		}
		if got, _, err := net.server.Read(); err != nil || len(got) != 20 {
			t.Fatal("data altered", err)
		}
		seen[len(d)] = true
		lo, hi = min(lo, len(d)), max(hi, len(d))
	}
	if len(seen) < 8 || hi-lo > 30 {
		t.Fatalf("lengths: %d distinct, spread %d", len(seen), hi-lo)
	}
}

func TestDtlsConnectionIDUpdates(t *testing.T) {
	n := newDtlsNet(t, 13, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 4}, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 8}, nil, nil)
	if err := n.client.ProvideConnectionIDs(2, false); err != nil {
		t.Fatal(err)
	}
	n.pump()
	if n.server.SpareConnectionIDs() != 2 || n.client.RetiredConnectionIDs() != 0 {
		t.Fatal("spares did not arrive")
	}
	ids, _ := n.client.ConnectionIDs()
	first, _ := n.client.ConnectionID()
	if len(ids) != 3 || !bytes.Equal(ids[0], first) {
		t.Fatalf("ids %d", len(ids))
	}
	if !n.server.UseNextConnectionID() {
		t.Fatal("no switch")
	}
	n.server.Write([]byte("on the new id"))
	d, _ := n.server.PollTransmit()
	if got, _ := DatagramConnectionID(d, 4); !bytes.Equal(got, ids[1]) {
		t.Fatal("datagram does not name the second ID")
	}
	n.client.HandleDatagram(d, n.now)
	if r, st, _ := n.client.Read(); st != ReadData || string(r) != "on the new id" {
		t.Fatalf("read %q %v", r, st)
	}
	if err := n.server.RequestConnectionIDs(2); err != nil {
		t.Fatal(err)
	}
	n.pump()
	if n.server.SpareConnectionIDs() != 3 {
		t.Fatal("request not answered")
	}
	o12 := newDtlsNet(t, 12, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 4}, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 8}, nil, nil)
	if err := o12.client.ProvideConnectionIDs(1, true); err == nil {
		t.Fatal("DTLS 1.2 accepted an update")
	}
	if o12.client.UseNextConnectionID() {
		t.Fatal("DTLS 1.2 switched")
	}
}

func TestDtlsConnectionIDs(t *testing.T) {
	n := newDtlsNet(t, 13, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 4}, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 8}, nil, nil)
	cIn, _ := n.client.ConnectionID()
	sIn, _ := n.server.ConnectionID()
	if len(cIn) != 4 || len(sIn) != 8 {
		t.Fatalf("lengths %d %d", len(cIn), len(sIn))
	}
	if p, _ := n.client.PeerConnectionID(); !bytes.Equal(p, sIn) {
		t.Fatal("client does not send the server's ID")
	}
	if p, _ := n.server.PeerConnectionID(); !bytes.Equal(p, cIn) {
		t.Fatal("server does not send the client's ID")
	}
	n.client.Write([]byte("via id"))
	d, _ := n.client.PollTransmit()
	if got, _ := DatagramConnectionID(d, 8); !bytes.Equal(got, sIn) {
		t.Fatal("datagram does not name the server's ID")
	}
	if got, _ := DatagramConnectionID(d, 0); got != nil {
		t.Fatal("an ID with length 0")
	}
	n.server.HandleDatagram(d, n.now)
	if r, st, _ := n.server.Read(); st != ReadData || string(r) != "via id" {
		t.Fatalf("read %q %v", r, st)
	}
	if id, _ := newDtlsNet(t, 13, nil, nil, nil, nil).client.ConnectionID(); id != nil {
		t.Fatal("an ID nobody asked for")
	}
	o12 := newDtlsNet(t, 12, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 4}, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 8}, nil, nil)
	if a, _ := o12.client.ConnectionID(); len(a) != 4 { // DTLS 1.2 has them too (tls12_cid)
		t.Fatal("DTLS 1.2 has no connection ID")
	}
	if _, err := tryDtlsNet(t, 13, &DtlsOptions{UseConnectionID: true, ConnectionIDLen: 33}, nil, nil, nil); err == nil {
		t.Fatal("a 33-byte ID was accepted")
	}
}

func TestDtlsPostHandshakeClientAuth(t *testing.T) {
	ca, cert, key, _ := files(t)
	pair := func(version int, identity bool) *dtlsNet {
		roots, _ := NewRoots()
		roots.AddPEM(ca)
		cc, err := NewClientConfig(roots)
		if err != nil {
			t.Fatal(err)
		}
		if identity {
			if err := cc.AddIdentity(cert, key); err != nil {
				t.Fatal(err)
			}
		}
		sc, err := NewServerConfig(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := sc.SetClientAuthPostHandshake(roots); err != nil {
			t.Fatal(err)
		}
		return newDtlsNet(t, version, nil, nil, cc, sc)
	}
	n := pair(13, true)
	if n.server.PostAuthState() != "none" || n.client.PostAuthState() != "" {
		t.Fatalf("states %q %q", n.server.PostAuthState(), n.client.PostAuthState())
	}
	if err := n.server.RequestClientAuth(); err != nil {
		t.Fatal(err)
	}
	if n.server.PostAuthState() != "requested" {
		t.Fatal(n.server.PostAuthState())
	}
	n.pump()
	if n.server.PostAuthState() != "authenticated" {
		t.Fatal(n.server.PostAuthState())
	}
	if c, _ := n.server.PeerCertificates(); len(c) != 1 {
		t.Fatalf("%d certificates", len(c))
	}
	n = pair(13, false)
	if err := n.server.RequestClientAuth(); statusOf(err) != ErrPeerIncompatible {
		t.Fatalf("expected PEER_INCOMPATIBLE, got %v", err)
	}
}

func TestDtlsExternalPskAndCertificateLessEndpoints(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i)
	}
	for _, mode := range []PskMode{PskDhe, PskKeOnly} {
		sc, err := NewServerConfigPskOnly()
		if err != nil {
			t.Fatal(err)
		}
		if err := sc.AddExternalPsk([]byte("dev-1"), psk, false, mode); err != nil {
			t.Fatal(err)
		}
		cc, err := NewClientConfigPskOnly()
		if err != nil {
			t.Fatal(err)
		}
		if err := cc.SetExternalPsk([]byte("dev-1"), psk, false, mode); err != nil {
			t.Fatal(err)
		}
		n := newDtlsNet(t, 13, nil, nil, cc, sc)
		if !n.client.UsedExternalPsk() || n.client.PskKe() != (mode == PskKeOnly) || n.server.PskKe() != (mode == PskKeOnly) {
			t.Fatalf("mode %d: used=%v ke=%v/%v", mode, n.client.UsedExternalPsk(), n.client.PskKe(), n.server.PskKe())
		}
		if id, _ := n.server.PskIdentity(); string(id) != "dev-1" {
			t.Fatalf("identity %q", id)
		}
		n.client.Write([]byte("hi"))
		n.pump()
		if d, _, _ := n.server.Read(); string(d) != "hi" {
			t.Fatalf("got %q", d)
		}
	}
	cc, _ := NewClientConfigPskOnly()
	if err := cc.SetExternalPsk([]byte("id"), []byte("short"), false, PskDhe); err == nil {
		t.Fatal("a short secret must be refused")
	}
}
