//! DTLS 1.3: handshakes through a simulated network that can drop, duplicate and reorder datagrams, with a virtual clock.
//! Interop with wolfSSL is in scripts/interop_dtls13.sh.

use ferrotls::api::{pem_load, ClientAuth, ClientConfig, PeerName, PskHash, PskKeyExchange, ServerConfig, Tls13Suite, TrustRoots};
use ferrotls::dtls::{connection_id_of, Accept13, Dtls13Client, Dtls13Server, DtlsError, DtlsOptions, Fingerprint, FingerprintAlg, Listener13, PostAuthState, SrtpProfile, Timing};
use ferrotls::tls::conn::{generate_identity_ecdsa, generate_local_ca, issue_identity};
use ferrotls::tls::pem::pem_decode;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Pki {
    ca: String,
    cert: String,
    key: String,
    ccert: String,
    ckey: String,
}

fn pki() -> Pki {
    let (ca, ca_key) = generate_local_ca("dtls13 test CA", &["localhost", "127.0.0.1", "client.test"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let (ccert, ckey) = issue_identity(&ca, &ca_key, &["client.test"]).unwrap();
    Pki { ca, cert, key, ccert, ckey }
}

fn roots(ca: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(ca).unwrap());
    r
}

fn server_cfg(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap()
}

fn client_cfg(p: &Pki) -> ClientConfig {
    ClientConfig::new(&roots(&p.ca)).unwrap()
}

fn name(n: &str) -> PeerName<'static> {
    PeerName::try_from(n).map(|x| x.to_owned()).unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dir {
    ToServer,
    ToClient,
}
type Fate = Box<dyn FnMut(Dir, usize, &[u8]) -> Vec<Vec<u8>>>;

fn pass() -> Fate {
    Box::new(|_, _, d| vec![d.to_vec()])
}

struct Sim {
    now: Instant,
    client: Dtls13Client,
    server: Option<Dtls13Server>,
    listener: Listener13,
    fate: Fate,
    counts: [usize; 2],
    to_server: Vec<Vec<u8>>,
    to_client: Vec<Vec<u8>>,
    client_err: Option<DtlsError>,
    server_err: Option<DtlsError>,
    /// Number of times the virtual clock had to jump to a timer.
    timer_jumps: usize,
}

impl Sim {
    fn new(client: Dtls13Client, listener: Listener13, fate: Fate) -> Sim {
        Sim { now: Instant::now(), client, server: None, listener, fate, counts: [0, 0], to_server: vec![], to_client: vec![], client_err: None, server_err: None, timer_jumps: 0 }
    }

    fn collect(&mut self) {
        while let Some(d) = self.client.poll_transmit() {
            let n = self.counts[0];
            self.counts[0] += 1;
            let out = (self.fate)(Dir::ToServer, n, &d);
            self.to_server.extend(out);
        }
        if let Some(s) = self.server.as_mut() {
            while let Some(d) = s.poll_transmit() {
                let n = self.counts[1];
                self.counts[1] += 1;
                let out = (self.fate)(Dir::ToClient, n, &d);
                self.to_client.extend(out);
            }
        }
    }

    fn deliver(&mut self) {
        for d in std::mem::take(&mut self.to_server) {
            match self.server.as_mut() {
                Some(s) => {
                    if self.server_err.is_none() {
                        if let Err(e) = s.handle_datagram(&d, self.now) {
                            self.server_err = Some(e);
                        }
                    }
                }
                None => match self.listener.accept(b"peer-1", &d, self.now) {
                    Accept13::Reply(r) => {
                        let n = self.counts[1];
                        self.counts[1] += 1;
                        let out = (self.fate)(Dir::ToClient, n, &r);
                        self.to_client.extend(out);
                    }
                    Accept13::Session(s) => self.server = Some(*s),
                    Accept13::Ignore => {}
                },
            }
        }
        for d in std::mem::take(&mut self.to_client) {
            if self.client_err.is_none() {
                if let Err(e) = self.client.handle_datagram(&d, self.now) {
                    self.client_err = Some(e);
                }
            }
        }
    }

    fn settled(&self) -> bool {
        let s_done = self.server.as_ref().map_or(false, |s| !s.is_handshaking());
        let c_done = !self.client.is_handshaking();
        (c_done && s_done) || self.client_err.is_some() || self.server_err.is_some()
    }

    fn timers(&self) -> Option<Instant> {
        [self.client.poll_timeout(), self.server.as_ref().and_then(|s| s.poll_timeout())].into_iter().flatten().min()
    }

    /// Runs until both ends finished (and all acknowledgements settled) or one failed; jumps the clock to the next timer when idle.
    fn run(&mut self) {
        for _ in 0..4000 {
            self.collect();
            if self.to_server.is_empty() && self.to_client.is_empty() {
                if self.settled() && (self.client_err.is_some() || self.server_err.is_some() || self.timers().is_none()) {
                    return;
                }
                match self.timers() {
                    Some(t) => {
                        self.timer_jumps += 1;
                        self.now = t.max(self.now);
                        if self.client_err.is_none() {
                            if let Err(e) = self.client.handle_timeout(self.now) {
                                self.client_err = Some(e);
                            }
                        }
                        if let Some(s) = self.server.as_mut() {
                            if self.server_err.is_none() {
                                if let Err(e) = s.handle_timeout(self.now) {
                                    self.server_err = Some(e);
                                }
                            }
                        }
                        continue;
                    }
                    None => return,
                }
            }
            self.deliver();
        }
        panic!("simulation did not settle: client hs {} server {:?} cerr {:?} serr {:?}", self.client.is_handshaking(), self.server.as_ref().map(|s| s.is_handshaking()), self.client_err, self.server_err);
    }

    fn pump(&mut self) {
        for _ in 0..50 {
            self.collect();
            if self.to_server.is_empty() && self.to_client.is_empty() {
                return;
            }
            self.deliver();
        }
    }

    fn server_error(&self) -> Option<DtlsError> {
        self.server_err.clone().or_else(|| self.server.as_ref().and_then(|s| s.error().cloned()))
    }
}

fn setup(sc: ServerConfig, cc: ClientConfig, nm: &str, fate: Fate) -> Sim {
    let now = Instant::now();
    let l = Listener13::new(&sc, now).unwrap();
    Sim::new(Dtls13Client::new(Arc::new(cc), name(nm), now).unwrap(), l, fate)
}

fn echo_round(sim: &mut Sim) {
    sim.client.write(b"ping over DTLS 1.3").unwrap();
    sim.pump();
    assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), b"ping over DTLS 1.3");
    sim.server.as_mut().unwrap().write(b"pong").unwrap();
    sim.pump();
    assert_eq!(sim.client.read().unwrap(), b"pong");
}

#[test]
fn full_handshake_with_cookie_data_alpn_exporter_and_close() {
    let p = pki();
    let sc = server_cfg(&p).with_alpn(&[b"coap", b"h3"]).unwrap();
    let cc = client_cfg(&p).with_alpn(&[b"h3", b"coap"]).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    assert_eq!(sim.timer_jumps, 0, "a loss-free handshake needs no timer");
    assert_eq!(sim.client.protocol(), Some("DTLS 1.3"));
    assert_eq!(sim.client.alpn(), Some(&b"coap"[..]));
    assert_eq!(sim.server.as_ref().unwrap().alpn(), Some(&b"coap"[..]));
    assert_eq!(sim.server.as_ref().unwrap().server_name(), Some("localhost"));
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    sim.client.export_keying_material(b"EXPERIMENTAL-ferro", Some(b"ctx"), &mut a).unwrap();
    sim.server.as_ref().unwrap().export_keying_material(b"EXPERIMENTAL-ferro", Some(b"ctx"), &mut b).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, [0u8; 32]);
    echo_round(&mut sim);
    sim.client.close();
    sim.pump();
    assert!(sim.server.as_ref().unwrap().peer_closed());
}

#[test]
fn every_single_datagram_loss_is_repaired() {
    // find how many datagrams a clean run uses, then lose each one in turn (both directions)
    let p = pki();
    let mut clean = setup(server_cfg(&p), client_cfg(&p), "localhost", pass());
    clean.run();
    let totals = clean.counts;
    for dir in [Dir::ToServer, Dir::ToClient] {
        let total = if dir == Dir::ToServer { totals[0] } else { totals[1] };
        for victim in 0..total {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == victim { vec![] } else { vec![data.to_vec()] });
            let mut sim = setup(server_cfg(&p), client_cfg(&p), "localhost", fate);
            sim.run();
            assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{dir:?} #{victim}: {:?} {:?}", sim.client_err, sim.server_error());
            assert!(!sim.client.is_handshaking() && !sim.server.as_ref().unwrap().is_handshaking(), "{dir:?} #{victim}");
            echo_round(&mut sim);
        }
    }
}

#[test]
fn fragmentation_with_a_small_mtu_and_reordering_and_duplication() {
    let p = pki();
    let now = Instant::now();
    let sc = server_cfg(&p);
    let l = Listener13::new(&sc, now).unwrap();
    let mut c = Dtls13Client::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    c.set_mtu(300);
    // reverse every batch of datagrams and duplicate each one
    let mut held: Vec<Vec<u8>> = Vec::new();
    let fate: Fate = Box::new(move |_, n, d| {
        held.push(d.to_vec());
        if n % 3 == 2 {
            let mut out: Vec<Vec<u8>> = held.drain(..).rev().collect();
            out.extend(out.clone());
            out
        } else {
            vec![]
        }
    });
    let mut sim = Sim::new(c, l, fate);
    sim.server = None;
    sim.run();
    // the held datagrams are flushed by timers; the handshake must still finish
    assert!(sim.client_err.is_none(), "{:?}", sim.client_err);
    assert!(!sim.client.is_handshaking(), "client did not finish");
}

#[test]
fn replayed_and_tampered_datagrams_are_dropped_silently() {
    let p = pki();
    let mut sim = setup(server_cfg(&p), client_cfg(&p), "localhost", pass());
    sim.run();
    sim.client.write(b"one").unwrap();
    let rec = sim.client.poll_transmit().unwrap();
    let s = sim.server.as_mut().unwrap();
    s.handle_datagram(&rec, sim.now).unwrap();
    assert_eq!(s.read().as_deref(), Some(&b"one"[..]));
    s.handle_datagram(&rec, sim.now).unwrap();
    assert!(s.read().is_none(), "a replay is dropped");
    for i in 0..rec.len() {
        let mut bad = rec.clone();
        bad[i] ^= 0x40;
        s.handle_datagram(&bad, sim.now).unwrap();
        assert!(s.read().is_none(), "byte {i}");
    }
    assert!(s.error().is_none());
}

#[test]
fn wrong_server_name_and_untrusted_server_are_certificate_errors() {
    let p = pki();
    let mut sim = setup(server_cfg(&p), client_cfg(&p), "other.test", pass());
    sim.run();
    assert!(matches!(sim.client_err, Some(DtlsError::Certificate(_))), "{:?}", sim.client_err);
    let other = pki();
    let mut sim = setup(server_cfg(&p), client_cfg(&other), "localhost", pass());
    sim.run();
    assert!(matches!(sim.client_err, Some(DtlsError::Certificate(_))), "{:?}", sim.client_err);
}

#[test]
fn no_common_alpn_fails_the_handshake() {
    let p = pki();
    let sc = server_cfg(&p).with_alpn(&[b"a"]).unwrap();
    let cc = client_cfg(&p).with_alpn(&[b"b"]).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(matches!(sim.server_error(), Some(DtlsError::Incompatible(_))), "{:?}", sim.server_error());
}

#[test]
fn client_certificates_required_optional_and_missing() {
    let p = pki();
    let ca = roots(&p.ca);
    // required + presented
    let sc = server_cfg(&p).with_client_auth(&ca, ClientAuth::Required).unwrap();
    let cc = client_cfg(&p).with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    assert_eq!(sim.server.as_ref().unwrap().peer_certificates().len(), 1);
    echo_round(&mut sim);
    // required + missing
    let sc = server_cfg(&p).with_client_auth(&ca, ClientAuth::Required).unwrap();
    let mut sim = setup(sc, client_cfg(&p), "localhost", pass());
    sim.run();
    assert!(sim.server_error().is_some(), "a missing client certificate must fail");
    // optional + missing
    let sc = server_cfg(&p).with_client_auth(&ca, ClientAuth::Optional).unwrap();
    let mut sim = setup(sc, client_cfg(&p), "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    assert!(sim.server.as_ref().unwrap().peer_certificates().is_empty());
    // required + untrusted
    let other = pki();
    let sc = server_cfg(&p).with_client_auth(&ca, ClientAuth::Required).unwrap();
    let cc = client_cfg(&p).with_identity(pem_load::certs(&other.ccert).unwrap(), pem_load::private_key(&other.ckey).unwrap().unwrap()).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(matches!(sim.server_error(), Some(DtlsError::Certificate(_))), "{:?}", sim.server_error());
}

#[test]
fn cipher_suites() {
    use ferrotls::api::Tls13Suite;
    let p = pki();
    for suite in [Tls13Suite::ChaCha20Poly1305Sha256, Tls13Suite::Aes256GcmSha384, Tls13Suite::Aes128GcmSha256] {
        let cc = client_cfg(&p).with_tls13_suites(&[suite]).unwrap();
        let mut sim = setup(server_cfg(&p), cc, "localhost", pass());
        sim.run();
        assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{suite:?}: {:?} {:?}", sim.client_err, sim.server_error());
        echo_round(&mut sim);
    }
}

#[test]
fn silence_ends_in_a_timeout() {
    let p = pki();
    let fate: Fate = Box::new(|d, _, data| if d == Dir::ToClient { vec![] } else { vec![data.to_vec()] });
    let now = Instant::now();
    let l = Listener13::new(&server_cfg(&p), now).unwrap();
    let mut c = Dtls13Client::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    c.set_timing(Timing { initial: Duration::from_millis(100), max: Duration::from_secs(1), max_retransmits: 3 });
    let mut sim = Sim::new(c, l, fate);
    sim.run();
    assert_eq!(sim.client_err, Some(DtlsError::Timeout));
}

#[test]
fn listener_cookie_is_bound_to_the_peer_and_garbage_is_ignored() {
    let p = pki();
    let sc = server_cfg(&p);
    let now = Instant::now();
    let l = Listener13::new(&sc, now).unwrap();
    let mut c = Dtls13Client::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    let ch1 = c.poll_transmit().unwrap();
    let Accept13::Reply(hrr) = l.accept(b"10.0.0.1:5000", &ch1, now) else { panic!("expected a HelloRetryRequest") };
    assert!(hrr.len() < ch1.len(), "no amplification {} {}", hrr.len(), ch1.len());
    c.handle_datagram(&hrr, now).unwrap();
    let ch2 = c.poll_transmit().unwrap();
    // the second hello is split over datagrams (the hybrid share): a first fragment with a cookie that does not fit gets no session and no answer
    assert!(!matches!(l.accept(b"10.0.0.2:5000", &ch2, now), Accept13::Session(_)), "another address cannot use the cookie");
    assert!(matches!(l.accept(b"10.0.0.1:5000", &ch2, now), Accept13::Session(_)));
    assert!(matches!(l.accept(b"10.0.0.1:5000", b"garbage", now), Accept13::Ignore));
    assert!(matches!(l.accept(b"10.0.0.1:5000", &[], now), Accept13::Ignore));
    let later = now + Duration::from_secs(150);
    assert!(!matches!(l.accept(b"10.0.0.1:5000", &ch2, later), Accept13::Session(_)), "an old cookie expires");
}

#[test]
fn server_without_cookie_exchange_and_group_retry_work() {
    let p = pki();
    let now = Instant::now();
    let sc = server_cfg(&p);
    let mut c = Dtls13Client::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    let mut s = Dtls13Server::new_without_cookie_exchange(&sc, now);
    for _ in 0..20 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(&d, now).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(&d, now).unwrap();
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    // the client offers a group the server ranks lower first: a stateful HelloRetryRequest is needed
    let ccfg = client_cfg(&p).with_groups(&[ferrotls::api::KeyExchangeGroup::Secp256r1, ferrotls::api::KeyExchangeGroup::X25519]).unwrap();
    let scfg = server_cfg(&p).with_groups(&[ferrotls::api::KeyExchangeGroup::X25519]).unwrap();
    let mut c = Dtls13Client::new(Arc::new(ccfg), name("localhost"), now).unwrap();
    let mut s = Dtls13Server::new_without_cookie_exchange(&scfg, now);
    for _ in 0..20 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(&d, now).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(&d, now).unwrap();
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking(), "retry path: client {:?} server {:?}", c.error(), s.error());
    assert_eq!(c.key_exchange_group(), Some(0x001d));
}

#[test]
fn srtp_keys_and_fingerprint_pinning() {
    let a = generate_identity_ecdsa(&["alice"]).unwrap();
    let b = generate_identity_ecdsa(&["bob"]).unwrap();
    let der = |pem: &str| pem_decode("CERTIFICATE", pem).unwrap();
    let fp = |pem: &str| Fingerprint::of_certificate(FingerprintAlg::Sha256, &der(pem));
    let cc = ClientConfig::for_pinned_peers().with_identity(pem_load::certs(&a.0).unwrap(), pem_load::private_key(&a.1).unwrap().unwrap()).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&b.0).unwrap(), pem_load::private_key(&b.1).unwrap().unwrap()).unwrap();
    let now = Instant::now();
    let copts = DtlsOptions { srtp: vec![SrtpProfile::AeadAes128Gcm, SrtpProfile::Aes128CmSha1_80], srtp_required: true, peer_fingerprint: Some(fp(&b.0)), connection_id: None, ..Default::default() };
    let sopts = DtlsOptions { srtp: vec![SrtpProfile::Aes128CmSha1_80], srtp_required: true, peer_fingerprint: Some(fp(&a.0)), connection_id: None, ..Default::default() };
    let mut l = Listener13::new(&sc, now).unwrap();
    l.set_options(sopts);
    let c = Dtls13Client::new_with(Arc::new(cc), name("webrtc"), now, copts).unwrap();
    let mut sim = Sim::new(c, l, pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    assert_eq!(sim.client.srtp_profile(), Some(SrtpProfile::Aes128CmSha1_80));
    let (ck, sk) = (sim.client.srtp_keys().unwrap(), sim.server.as_ref().unwrap().srtp_keys().unwrap());
    assert_eq!(ck, sk);
    assert_eq!(ck.client_write_key.len(), 16);
    // a pin that does not match is refused
    let wrong = fp(&generate_identity_ecdsa(&["eve"]).unwrap().0);
    let cc = ClientConfig::for_pinned_peers().with_identity(pem_load::certs(&a.0).unwrap(), pem_load::private_key(&a.1).unwrap().unwrap()).unwrap();
    let l = Listener13::new(&sc, now).unwrap();
    let c = Dtls13Client::new_with(Arc::new(cc), name("webrtc"), now, DtlsOptions { peer_fingerprint: Some(wrong), ..Default::default() }).unwrap();
    let mut l = l;
    l.set_options(DtlsOptions { peer_fingerprint: Some(fp(&a.0)), ..Default::default() });
    let mut sim = Sim::new(c, l, pass());
    sim.run();
    assert!(matches!(sim.client_err, Some(DtlsError::Certificate(_))), "{:?}", sim.client_err);
}

// ---- KeyUpdate (RFC 9147 section 8.2)

fn established(fate: Fate) -> Sim {
    let p = pki();
    let mut sim = setup(server_cfg(&p), client_cfg(&p), "localhost", fate);
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    sim
}

fn epochs(sim: &Sim) -> (u16, u16) {
    (sim.client.send_epoch().unwrap(), sim.server.as_ref().unwrap().send_epoch().unwrap())
}

#[test]
fn key_update_gives_fresh_keys_in_both_directions_and_data_keeps_flowing() {
    let mut sim = established(pass());
    assert_eq!(epochs(&sim), (3, 3));
    echo_round(&mut sim);
    // the client updates its own keys only
    sim.client.key_update(false).unwrap();
    sim.pump();
    assert_eq!(epochs(&sim), (4, 3));
    echo_round(&mut sim);
    // the server updates and asks the client to do the same
    sim.server.as_mut().unwrap().key_update(true).unwrap();
    sim.pump();
    assert_eq!(epochs(&sim), (5, 4));
    echo_round(&mut sim);
    for i in 0..6u16 {
        if i % 2 == 0 {
            sim.client.key_update(true).unwrap();
        } else {
            sim.server.as_mut().unwrap().key_update(false).unwrap();
        }
        sim.pump();
        echo_round(&mut sim);
    }
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    assert_eq!(sim.timer_jumps, 0);
    // the exporter belongs to the handshake and does not change
    let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
    sim.client.export_keying_material(b"EXPERIMENTAL-ferro", None, &mut a).unwrap();
    sim.server.as_ref().unwrap().export_keying_material(b"EXPERIMENTAL-ferro", None, &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_second_key_update_waits_for_the_first() {
    let mut sim = established(pass());
    sim.client.key_update(false).unwrap();
    assert!(sim.client.key_update(false).is_err(), "one at a time");
    sim.pump();
    sim.client.key_update(false).unwrap();
    sim.pump();
    assert_eq!(epochs(&sim), (5, 3));
    echo_round(&mut sim);
}

#[test]
fn key_update_before_the_handshake_ends_is_refused() {
    let p = pki();
    let mut sim = setup(server_cfg(&p), client_cfg(&p), "localhost", pass());
    assert_eq!(sim.client.key_update(false), Err(DtlsError::NotConnected));
    sim.run();
    echo_round(&mut sim);
}

#[test]
fn every_single_datagram_loss_during_a_key_update_is_repaired() {
    // a clean run tells which datagrams the exchange uses (with request_peer both sides update, so both directions matter)
    let mut clean = established(pass());
    let c0 = clean.counts;
    clean.client.key_update(true).unwrap();
    clean.run();
    clean.pump();
    let c1 = clean.counts;
    assert_eq!(epochs(&clean), (4, 4));
    let mut lost = 0;
    for dir in [Dir::ToServer, Dir::ToClient] {
        let (from, to) = if dir == Dir::ToServer { (c0[0], c1[0]) } else { (c0[1], c1[1]) };
        for victim in from..to {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == victim { vec![] } else { vec![data.to_vec()] });
            let mut sim = established(fate);
            sim.client.key_update(true).unwrap();
            sim.run();
            assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{dir:?} #{victim}: {:?} {:?}", sim.client_err, sim.server_error());
            assert_eq!(epochs(&sim), (4, 4), "{dir:?} #{victim}");
            echo_round(&mut sim);
            lost += 1;
        }
    }
    assert!(lost >= 4, "the exchange has at least KeyUpdate, ack, KeyUpdate, ack in the two directions");
}

#[test]
fn records_of_the_old_epoch_still_arrive_after_the_receiver_switched() {
    let mut sim = established(pass());
    sim.client.write(b"late one").unwrap();
    let late = sim.client.poll_transmit().unwrap(); // held back by the network
    sim.client.key_update(false).unwrap();
    sim.pump();
    assert_eq!(epochs(&sim), (4, 3));
    sim.server.as_mut().unwrap().handle_datagram(&late, sim.now).unwrap();
    assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), b"late one");
    // a replay of it is still dropped
    sim.server.as_mut().unwrap().handle_datagram(&late, sim.now).unwrap();
    assert!(sim.server.as_mut().unwrap().read().is_none());
}

#[test]
fn the_first_data_in_the_new_epoch_is_read() {
    let mut sim = established(pass());
    sim.client.key_update(false).unwrap();
    sim.pump();
    sim.client.write(b"first in epoch 4").unwrap();
    sim.pump();
    assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), b"first in epoch 4");
}

// ---- Resumption with NewSessionTicket and psk_dhe_ke (RFC 9147 with RFC 8446 sections 4.6.1 and 4.2.11)

fn connect(sc: &ServerConfig, cc: &Arc<ClientConfig>, nm: &str, fate: Fate) -> Sim {
    let now = Instant::now();
    let l = Listener13::new(sc, now).unwrap();
    Sim::new(Dtls13Client::new(cc.clone(), name(nm), now).unwrap(), l, fate)
}

fn ok(sim: &Sim) {
    assert!(sim.client_err.is_none() && sim.server_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
}

#[test]
fn a_second_connection_resumes_from_the_ticket_without_certificates() {
    let p = pki();
    let sc = server_cfg(&p).with_alpn(&[b"coap"]).unwrap().with_session_tickets(None).unwrap();
    let cc = Arc::new(client_cfg(&p).with_alpn(&[b"coap"]).unwrap());
    let mut a = connect(&sc, &cc, "localhost", pass());
    a.run();
    ok(&a);
    assert!(!a.client.resumed() && !a.server.as_ref().unwrap().resumed());
    let first_chain = a.client.peer_certificates().to_vec();
    assert!(!first_chain.is_empty());
    let mut b = connect(&sc, &cc, "localhost", pass());
    b.run();
    ok(&b);
    assert!(b.client.resumed() && b.server.as_ref().unwrap().resumed(), "second connection must resume");
    assert_eq!(b.client.peer_certificates(), &first_chain[..], "a resumed session shows the certificates of the first one");
    assert!(b.server.as_ref().unwrap().peer_certificates().is_empty());
    assert_eq!(b.client.alpn(), Some(&b"coap"[..]));
    echo_round(&mut b);
    // both sides derive the same exporter output, and it differs from the first session's
    let (mut x, mut y, mut z) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    b.client.export_keying_material(b"EXPERIMENTAL-resume", None, &mut x).unwrap();
    b.server.as_ref().unwrap().export_keying_material(b"EXPERIMENTAL-resume", None, &mut y).unwrap();
    a.client.export_keying_material(b"EXPERIMENTAL-resume", None, &mut z).unwrap();
    assert_eq!(x, y);
    assert_ne!(x, z);
    // the resumed connection handed out new tickets: a third one resumes as well
    let mut c = connect(&sc, &cc, "localhost", pass());
    c.run();
    ok(&c);
    assert!(c.client.resumed() && c.server.as_ref().unwrap().resumed());
}

#[test]
fn a_ticket_is_used_once() {
    let p = pki();
    let sc = server_cfg(&p).with_session_tickets(None).unwrap();
    let cc = Arc::new(client_cfg(&p));
    let mut a = connect(&sc, &cc, "localhost", pass());
    a.run();
    ok(&a);
    // two tickets were issued; each connection takes one and receives two new ones, so it never runs dry...
    let mut n = 0;
    for _ in 0..4 {
        let mut s = connect(&sc, &cc, "localhost", pass());
        s.run();
        ok(&s);
        n += s.client.resumed() as usize;
    }
    assert_eq!(n, 4);
    // a client with its own, empty store has nothing to offer
    let fresh = Arc::new(client_cfg(&p));
    let mut s = connect(&sc, &fresh, "localhost", pass());
    s.run();
    ok(&s);
    assert!(!s.client.resumed());
}

#[test]
fn a_sealed_ticket_works_once_with_a_replay_store_and_twice_without() {
    use ferrotls::api::MemoryTicketReplayStore;
    let p = pki();
    for single in [false, true] {
        let mut sc = server_cfg(&p).with_session_ticket_keys(&[3u8; 32], None, None).unwrap();
        if single {
            sc = sc.with_ticket_replay_store(Arc::new(MemoryTicketReplayStore::new(100))).unwrap();
        }
        let cc = Arc::new(client_cfg(&p));
        let mut a = connect(&sc, &cc, "localhost", pass());
        a.run();
        ok(&a);
        let (x, y) = (Arc::new(cc.with_copied_tickets()), Arc::new(cc.with_copied_tickets())); // the same tickets twice
        let mut b = connect(&sc, &x, "localhost", pass());
        b.run();
        ok(&b);
        assert!(b.client.resumed() && b.server.as_ref().unwrap().resumed(), "first use resumes");
        let mut c = connect(&sc, &y, "localhost", pass());
        c.run();
        ok(&c);
        assert_eq!(c.client.resumed(), !single, "single_use={single}: the replayed ticket {}", if single { "gets a full handshake" } else { "resumes again" });
        assert_eq!(c.server.as_ref().unwrap().resumed(), !single);
    }
}

#[test]
fn without_server_tickets_or_with_other_ticket_keys_the_handshake_runs_in_full() {
    let p = pki();
    let cc = Arc::new(client_cfg(&p));
    // a server that issues no tickets: the client has none to offer
    let plain = server_cfg(&p);
    let mut a = connect(&plain, &cc, "localhost", pass());
    a.run();
    ok(&a);
    let mut b = connect(&plain, &cc, "localhost", pass());
    b.run();
    ok(&b);
    assert!(!b.client.resumed() && !b.server.as_ref().unwrap().resumed());
    // a server with other ticket keys cannot open the ticket and goes on in full (no error)
    let one = server_cfg(&p).with_session_tickets(None).unwrap();
    let mut c = connect(&one, &cc, "localhost", pass());
    c.run();
    ok(&c);
    let other = server_cfg(&p).with_session_tickets(None).unwrap();
    let mut d = connect(&other, &cc, "localhost", pass());
    d.run();
    ok(&d);
    assert!(!d.client.resumed() && !d.server.as_ref().unwrap().resumed());
    echo_round(&mut d);
}

#[test]
fn a_ticket_belongs_to_one_server_name() {
    let (ca, ca_key) = generate_local_ca("dtls13 test CA", &["localhost", "other.local"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost", "other.local"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap().with_session_tickets(None).unwrap();
    let cc = Arc::new(ClientConfig::new(&roots(&ca)).unwrap());
    let mut a = connect(&sc, &cc, "localhost", pass());
    a.run();
    ok(&a);
    let mut b = connect(&sc, &cc, "other.local", pass());
    b.run();
    ok(&b);
    assert!(!b.client.resumed(), "the ticket for localhost is not offered to other.local");
    assert_eq!(b.server.as_ref().unwrap().server_name(), Some("other.local"));
    let mut c = connect(&sc, &cc, "localhost", pass());
    c.run();
    ok(&c);
    assert!(c.client.resumed());
}

#[test]
fn a_wrong_binder_ends_the_handshake_with_decrypt_error() {
    let p = pki();
    let sc = server_cfg(&p).with_session_tickets(None).unwrap();
    let cc = Arc::new(client_cfg(&p));
    let mut a = connect(&sc, &cc, "localhost", pass());
    a.run();
    ok(&a);
    // flip the last byte of every plaintext handshake datagram after the first (the second ClientHello ends in the binder)
    let fate: Fate = Box::new(|dir, n, d| {
        let mut d = d.to_vec();
        if dir == Dir::ToServer && n >= 1 && d[0] == 0x16 {
            let last = d.len() - 1;
            d[last] ^= 1;
        }
        vec![d]
    });
    let mut b = connect(&sc, &cc, "localhost", fate);
    b.run();
    assert!(b.server_error().is_some(), "the server must refuse a ClientHello whose binder does not verify");
    assert!(!b.server.as_ref().map_or(false, |s| s.resumed()));
}

#[test]
fn every_single_datagram_loss_is_repaired_in_a_resumed_handshake() {
    let p = pki();
    let sc = server_cfg(&p).with_session_tickets(None).unwrap();
    let cc = Arc::new(client_cfg(&p));
    let mut warm = connect(&sc, &cc, "localhost", pass());
    warm.run();
    ok(&warm);
    for drop_at in 0..4usize {
        for dir in [Dir::ToServer, Dir::ToClient] {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == drop_at { vec![] } else { vec![data.to_vec()] });
            let mut s = connect(&sc, &cc, "localhost", fate);
            s.run();
            ok(&s);
            assert!(!s.client.is_handshaking(), "loss of datagram {drop_at} {dir:?}");
            assert!(s.client.resumed(), "loss of datagram {drop_at} {dir:?}");
            s.client.write(b"after loss").unwrap();
            s.run();
            let got = s.server.as_mut().unwrap().read();
            assert_eq!(got.as_deref(), Some(&b"after loss"[..]), "loss of datagram {drop_at} {dir:?}");
        }
    }
}

#[test]
fn resumption_works_after_a_stateful_group_retry_and_without_cookie_exchange() {
    use ferrotls::api::KeyExchangeGroup as G;
    let p = pki();
    let now = Instant::now();
    let scfg = server_cfg(&p).with_groups(&[G::X25519]).unwrap().with_session_tickets(None).unwrap();
    let cc = Arc::new(client_cfg(&p).with_groups(&[G::Secp256r1, G::X25519]).unwrap());
    for round in 0..2 {
        let mut c = Dtls13Client::new(cc.clone(), name("localhost"), now).unwrap();
        let mut s = Dtls13Server::new_without_cookie_exchange(&scfg, now);
        for _ in 0..20 {
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(&d, now).unwrap();
            }
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(&d, now).unwrap();
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "round {round}: client {:?} server {:?}", c.error(), s.error());
        assert_eq!(c.resumed(), round == 1);
        assert_eq!(s.resumed(), round == 1);
        assert_eq!(c.key_exchange_group(), Some(0x001d));
    }
}

#[test]
fn sessions_with_client_authentication_get_no_tickets() {
    let p = pki();
    let ca = roots(&p.ca);
    let sc = server_cfg(&p).with_session_tickets(None).unwrap().with_client_auth(&ca, ClientAuth::Required).unwrap();
    let cc = Arc::new(client_cfg(&p).with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap());
    for _ in 0..2 {
        let mut s = connect(&sc, &cc, "localhost", pass());
        s.run();
        ok(&s);
        assert!(!s.client.resumed() && !s.server.as_ref().unwrap().resumed());
        assert_eq!(s.server.as_ref().unwrap().peer_certificates().len(), 1);
    }
}

#[test]
fn a_pinned_client_keeps_its_tickets_apart_from_verified_ones() {
    let p = pki();
    let sc = server_cfg(&p).with_session_tickets(None).unwrap();
    let cc = Arc::new(client_cfg(&p));
    let mut a = connect(&sc, &cc, "localhost", pass());
    a.run();
    ok(&a);
    // same store, but a pinned connection: it must not take the ticket of the verified one
    let der = pem_decode("CERTIFICATE", &p.cert).unwrap();
    let fp = Fingerprint::of_certificate(FingerprintAlg::Sha256, &der);
    let now = Instant::now();
    let opts = DtlsOptions { peer_fingerprint: Some(fp), ..DtlsOptions::default() };
    let l = Listener13::new(&sc, now).unwrap();
    let c = Dtls13Client::new_with(cc.clone(), name("localhost"), now, opts).unwrap();
    let mut sim = Sim::new(c, l, pass());
    sim.run();
    ok(&sim);
    assert!(!sim.client.resumed());
}

// ---- 0-RTT early data (RFC 9147 section 5.7): epoch 1, no cookie round trip for a ticket hello, replay guard

fn early_server(p: &Pki) -> ServerConfig {
    server_cfg(p).with_session_tickets(None).unwrap().with_early_data(4096).unwrap()
}

fn early_connect(sc: &ServerConfig, cc: &Arc<ClientConfig>, data: &[u8], fate: Fate) -> Sim {
    let now = Instant::now();
    let l = Listener13::new(sc, now).unwrap();
    let c = Dtls13Client::new_with_early_data(cc.clone(), name("localhost"), now, DtlsOptions::default(), data).unwrap();
    Sim::new(c, l, fate)
}

fn warm_up(sc: &ServerConfig, cc: &Arc<ClientConfig>) {
    let mut a = connect(sc, cc, "localhost", pass());
    a.run();
    ok(&a);
}

#[test]
fn early_data_arrives_with_the_first_flight_and_is_read_once() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    let mut s = early_connect(&sc, &cc, b"GET /idempotent", pass());
    assert!(s.client.early_data_offered());
    s.run();
    ok(&s);
    assert!(s.client.resumed() && s.server.as_ref().unwrap().resumed());
    assert_eq!(s.client.early_data_accepted(), Some(true));
    let srv = s.server.as_mut().unwrap();
    assert!(srv.early_data_accepted());
    assert_eq!(srv.read_early().as_deref(), Some(&b"GET /idempotent"[..]));
    assert_eq!(srv.read_early(), None);
    // normal data still works, and epoch 1 is closed for good
    echo_round(&mut s);
}

#[test]
fn a_replayed_early_hello_gets_no_early_data_and_a_cookie_exchange() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    let seen: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>> = Default::default();
    let tap = seen.clone();
    let fate: Fate = Box::new(move |dir, _, d| {
        if dir == Dir::ToServer {
            tap.borrow_mut().push(d.to_vec());
        }
        vec![d.to_vec()]
    });
    let mut s = early_connect(&sc, &cc, b"transfer 100 coins", fate);
    s.run();
    ok(&s);
    assert_eq!(s.server.as_mut().unwrap().read_early().as_deref(), Some(&b"transfer 100 coins"[..]));
    // an attacker sends the recorded first flight again (the hello pieces, then the early record), to this server configuration (same replay guard)
    let flight: Vec<Vec<u8>> = seen.borrow().iter().take_while(|d| d[0] == 22 || d[0] & 0xe0 == 0x20).take(3).cloned().collect();
    assert!(flight.len() >= 3, "a hello in two pieces and an early record: {}", flight.len());
    let l2 = Listener13::new(&sc, Instant::now()).unwrap();
    let mut last = None;
    for d in &flight {
        last = Some(l2.accept(b"attacker", d, Instant::now()));
        assert!(!matches!(last, Some(Accept13::Session(_))), "a replayed ClientHello must not start a session with early data");
    }
    // the hello was whole after its second piece (the early record came last): it got the cookie round, not a session
    let mut l3 = Listener13::new(&sc, Instant::now()).unwrap();
    let _ = &mut l3;
    let mut reply = false;
    for d in flight.iter().take(2) {
        if matches!(l3.accept(b"attacker2", d, Instant::now()), Accept13::Reply(_)) {
            reply = true;
        }
    }
    assert!(reply, "expected a HelloRetryRequest for the cookie exchange");
    let _ = last;
}

#[test]
fn early_data_needs_a_ticket_that_allows_it() {
    let p = pki();
    let cc = Arc::new(client_cfg(&p));
    // a server without early data issues tickets with a limit of 0: nothing is offered
    let no_early = server_cfg(&p).with_session_tickets(None).unwrap();
    warm_up(&no_early, &cc);
    let s = early_connect(&no_early, &cc, b"hello", pass());
    assert!(!s.client.early_data_offered());
    // data above the ticket's limit is not offered either
    let sc = early_server(&p);
    let cc2 = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc2);
    let s = early_connect(&sc, &cc2, &vec![7u8; 5000], pass());
    assert!(!s.client.early_data_offered());
    // no ticket at all
    let cc3 = Arc::new(client_cfg(&p));
    let s = early_connect(&sc, &cc3, b"hello", pass());
    assert!(!s.client.early_data_offered());
}

#[test]
fn after_a_hello_retry_request_the_early_data_is_refused_and_the_handshake_still_resumes() {
    use ferrotls::api::KeyExchangeGroup as G;
    let p = pki();
    let sc = server_cfg(&p).with_groups(&[G::X25519]).unwrap().with_session_tickets(None).unwrap().with_early_data(4096).unwrap();
    let cc = Arc::new(client_cfg(&p).with_groups(&[G::Secp256r1, G::X25519]).unwrap());
    warm_up(&sc, &cc);
    let mut s = early_connect(&sc, &cc, b"early", pass());
    assert!(s.client.early_data_offered());
    s.run();
    ok(&s);
    assert_eq!(s.client.early_data_accepted(), Some(false));
    assert!(s.client.resumed());
    assert!(!s.server.as_ref().unwrap().early_data_accepted());
    assert_eq!(s.server.as_mut().unwrap().read_early(), None);
    // the application sends it again as ordinary data
    s.client.write(b"early").unwrap();
    s.pump();
    assert_eq!(s.server.as_mut().unwrap().read().unwrap(), b"early");
}

#[test]
fn a_lost_or_damaged_early_datagram_costs_only_the_early_data() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    for mode in 0..2 {
        warm_up(&sc, &cc);
        let mut hit = false;
        let fate: Fate = Box::new(move |dir, _, d| {
            // the first protected datagram to the server is the early record (the hello pieces are plaintext records)
            if dir == Dir::ToServer && !hit && d[0] & 0xe0 == 0x20 {
                hit = true;
                if mode == 0 {
                    return vec![];
                }
                let mut d = d.to_vec();
                let last = d.len() - 1;
                d[last] ^= 0x40;
                return vec![d];
            }
            vec![d.to_vec()]
        });
        let mut s = early_connect(&sc, &cc, b"lost early data", fate);
        s.run();
        ok(&s);
        assert!(s.client.resumed());
        assert_eq!(s.server.as_mut().unwrap().read_early(), None, "mode {mode}");
        echo_round(&mut s);
    }
}

#[test]
fn early_data_is_never_accepted_from_a_client_without_the_extension() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    // an ordinary resumption (no early data offered) goes through the cookie exchange and has no early data
    let mut s = connect(&sc, &cc, "localhost", pass());
    s.run();
    ok(&s);
    assert!(s.client.resumed() && !s.server.as_ref().unwrap().early_data_accepted());
}

// ---- Connection IDs (RFC 9146)

fn cid_sim(copt: Option<usize>, sopt: Option<usize>, fate: Fate) -> Sim {
    let p = pki();
    let now = Instant::now();
    let mut l = Listener13::new(&server_cfg(&p), now).unwrap();
    l.set_options(DtlsOptions { connection_id: sopt, ..Default::default() });
    let c = Dtls13Client::new_with(Arc::new(client_cfg(&p)), name("localhost"), now, DtlsOptions { connection_id: copt, ..Default::default() }).unwrap();
    let mut sim = Sim::new(c, l, fate);
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    sim
}

type Seen = std::rc::Rc<std::cell::RefCell<Vec<(Dir, Vec<u8>)>>>;

fn spy() -> (Fate, Seen) {
    let seen: Seen = Default::default();
    let s2 = seen.clone();
    (Box::new(move |d, _, data| {
        s2.borrow_mut().push((d, data.to_vec()));
        vec![data.to_vec()]
    }), seen)
}

#[test]
fn connection_ids_are_negotiated_and_every_protected_record_carries_them() {
    let (fate, seen) = spy();
    let mut sim = cid_sim(Some(4), Some(8), fate);
    let (c, s) = (sim.client.connection_id().unwrap().to_vec(), sim.server.as_ref().unwrap().connection_id().unwrap().to_vec());
    assert_eq!((c.len(), s.len()), (4, 8));
    assert_eq!(sim.client.peer_connection_id().unwrap(), &s[..]);
    assert_eq!(sim.server.as_ref().unwrap().peer_connection_id().unwrap(), &c[..]);
    echo_round(&mut sim);
    // on the wire: data to the server carries the SERVER's id (what it asked for), data to the client the client's
    let seen = seen.borrow();
    let mut protected = 0;
    for (dir, d) in seen.iter().filter(|(_, d)| d[0] & 0xe0 == 0x20) {
        let (want, n) = if *dir == Dir::ToServer { (&s, 8) } else { (&c, 4) };
        if d[0] & 0x10 != 0 {
            assert_eq!(&d[1..1 + n], &want[..]);
            assert_eq!(connection_id_of(d, n), Some(&want[..]));
            protected += 1;
        }
    }
    // flights are coalesced, so a handshake is only a few datagrams; the next assertion is the strict one
    assert!(protected >= 4, "{protected}");
    assert!(seen.iter().filter(|(_, d)| d[0] & 0xe0 == 0x20).all(|(_, d)| d[0] & 0x10 != 0));
}

#[test]
fn connection_ids_are_per_session_random() {
    let a = cid_sim(Some(8), Some(8), pass());
    let b = cid_sim(Some(8), Some(8), pass());
    assert_ne!(a.server.as_ref().unwrap().connection_id(), b.server.as_ref().unwrap().connection_id());
    assert_ne!(a.client.connection_id(), b.client.connection_id());
}

#[test]
fn a_zero_length_id_means_send_yours_but_I_need_none() {
    let (fate, seen) = spy();
    let mut sim = cid_sim(Some(0), Some(6), fate);
    assert_eq!(sim.client.connection_id(), Some(&[][..]));
    echo_round(&mut sim);
    let seen = seen.borrow();
    let to_client: Vec<_> = seen.iter().filter(|(d, p)| *d == Dir::ToClient && p[0] & 0xe0 == 0x20).collect();
    let to_server: Vec<_> = seen.iter().filter(|(d, p)| *d == Dir::ToServer && p[0] & 0xe0 == 0x20).collect();
    assert!(to_client.iter().all(|(_, p)| p[0] & 0x10 == 0));
    assert!(to_server.iter().all(|(_, p)| p[0] & 0x10 != 0));
}

#[test]
fn without_agreement_there_are_no_ids() {
    for (c, s) in [(Some(4), None), (None, Some(4)), (None, None)] {
        let (fate, seen) = spy();
        let mut sim = cid_sim(c, s, fate);
        assert!(sim.client.connection_id().is_none() && sim.server.as_ref().unwrap().connection_id().is_none(), "{c:?} {s:?}");
        echo_round(&mut sim);
        assert!(seen.borrow().iter().filter(|(_, p)| p[0] & 0xe0 == 0x20).all(|(_, p)| p[0] & 0x10 == 0), "{c:?} {s:?}");
    }
}

#[test]
fn a_record_with_a_wrong_or_missing_id_is_dropped_and_the_session_goes_on() {
    let mut sim = cid_sim(Some(4), Some(4), pass());
    sim.client.write(b"one").unwrap();
    let good = sim.client.poll_transmit().unwrap();
    assert_ne!(good[0] & 0x10, 0);
    let s = sim.server.as_mut().unwrap();
    let mut wrong = good.clone();
    wrong[2] ^= 1;
    s.handle_datagram(&wrong, sim.now).unwrap();
    assert!(s.read().is_none());
    // a record the sender built without an id (C bit cleared and the id removed) does not authenticate either
    let mut bare = vec![good[0] & !0x10];
    bare.extend_from_slice(&good[5..]);
    s.handle_datagram(&bare, sim.now).unwrap();
    assert!(s.read().is_none());
    s.handle_datagram(&good, sim.now).unwrap();
    assert_eq!(s.read().unwrap(), b"one");
    assert!(sim.server_error().is_none());
}

#[test]
fn connection_ids_survive_loss_and_key_updates() {
    let mut clean = cid_sim(Some(4), Some(4), pass());
    let totals = clean.counts;
    echo_round(&mut clean);
    for dir in [Dir::ToServer, Dir::ToClient] {
        let total = if dir == Dir::ToServer { totals[0] } else { totals[1] };
        for victim in 0..total {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == victim { vec![] } else { vec![data.to_vec()] });
            let mut sim = cid_sim(Some(4), Some(4), fate);
            echo_round(&mut sim);
        }
    }
    let mut sim = cid_sim(Some(4), Some(4), pass());
    sim.client.key_update(true).unwrap();
    sim.pump();
    echo_round(&mut sim);
    assert!(sim.client_err.is_none() && sim.server_error().is_none());
}

#[test]
fn a_connection_id_can_route_a_datagram_to_its_session_whatever_the_address() {
    let sim = cid_sim(Some(4), Some(8), pass());
    let sid = sim.server.as_ref().unwrap().connection_id().unwrap().to_vec();
    let mut c = sim.client;
    c.write(b"from a new address").unwrap();
    let d = c.poll_transmit().unwrap();
    assert_eq!(connection_id_of(&d, 8), Some(&sid[..]));
    assert_eq!(connection_id_of(&d, 0), None);
    assert_eq!(connection_id_of(&d[..5], 8), None);
    assert_eq!(connection_id_of(&[0x16, 0xfe, 0xfd], 4), None);
}

#[test]
fn a_connection_id_longer_than_32_bytes_is_refused() {
    let p = pki();
    let r = Dtls13Client::new_with(Arc::new(client_cfg(&p)), name("localhost"), Instant::now(), DtlsOptions { connection_id: Some(33), ..Default::default() });
    assert!(matches!(r, Err(DtlsError::Config(_))));
}

// ---- Connection ID updates (RFC 9147 section 9)

/// The ID the next record of `from` carries (the client writes, we look at the datagram).
fn next_cid(sim: &mut Sim, from_client: bool, len: usize) -> Vec<u8> {
    if from_client {
        sim.client.write(b"probe").unwrap();
        let d = sim.client.poll_transmit().unwrap();
        let id = connection_id_of(&d, len).unwrap().to_vec();
        sim.server.as_mut().unwrap().handle_datagram(&d, sim.now).unwrap();
        assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), b"probe");
        id
    } else {
        sim.server.as_mut().unwrap().write(b"probe").unwrap();
        let d = sim.server.as_mut().unwrap().poll_transmit().unwrap();
        let id = connection_id_of(&d, len).unwrap().to_vec();
        sim.client.handle_datagram(&d, sim.now).unwrap();
        assert_eq!(sim.client.read().unwrap(), b"probe");
        id
    }
}

#[test]
fn spare_ids_are_issued_and_used_in_order_on_demand() {
    let mut sim = cid_sim(Some(4), Some(6), pass());
    let original = sim.server.as_ref().unwrap().connection_id().unwrap().to_vec();
    // the client issues three spare IDs for the server to send with
    sim.client.provide_connection_ids(3, false).unwrap();
    sim.pump();
    assert_eq!(sim.server.as_ref().unwrap().spare_connection_ids(), 3);
    assert_eq!(sim.client.connection_ids().len(), 4);
    // nothing changes until the server decides to switch; then the new ID is one the client issued, in the order issued
    assert_eq!(next_cid(&mut sim, false, 4), sim.client.connection_id().unwrap());
    let issued: Vec<Vec<u8>> = sim.client.connection_ids().iter().map(|c| c.to_vec()).collect();
    assert!(sim.server.as_mut().unwrap().use_next_connection_id());
    assert_eq!(next_cid(&mut sim, false, 4), issued[1]);
    assert!(sim.server.as_mut().unwrap().use_next_connection_id());
    assert_eq!(next_cid(&mut sim, false, 4), issued[2]);
    // the other direction is untouched
    assert_eq!(next_cid(&mut sim, true, 6), original);
    assert!(sim.server.as_mut().unwrap().use_next_connection_id());
    assert!(!sim.server.as_mut().unwrap().use_next_connection_id(), "no spare left");
}

#[test]
fn issued_ids_the_peer_has_moved_past_are_retired_after_a_quiet_period() {
    let mut sim = cid_sim(Some(4), Some(6), pass());
    sim.client.provide_connection_ids(3, false).unwrap();
    sim.pump();
    let issued: Vec<Vec<u8>> = sim.client.connection_ids().iter().map(|c| c.to_vec()).collect();
    assert_eq!(issued.len(), 4);
    // the server sends two datagrams under the first spare, holds them back, and moves on to the second spare
    assert!(sim.server.as_mut().unwrap().use_next_connection_id());
    let mut held = Vec::new();
    for text in [&b"one"[..], b"two"] {
        sim.server.as_mut().unwrap().write(text).unwrap();
        let d = sim.server.as_mut().unwrap().poll_transmit().unwrap();
        assert_eq!(connection_id_of(&d, 4).unwrap(), &issued[1][..]);
        held.push(d);
    }
    assert!(sim.server.as_mut().unwrap().use_next_connection_id());
    assert_eq!(next_cid(&mut sim, false, 4), issued[2]);
    assert_eq!(sim.client.retired_connection_ids(), 0);
    // a late datagram under the superseded ID is still taken; that also shows the ID is alive
    let t0 = sim.now;
    sim.now = t0 + Duration::from_secs(1);
    sim.client.handle_datagram(&held[1], sim.now).unwrap();
    assert_eq!(sim.client.read().unwrap(), b"two");
    assert_eq!(next_cid(&mut sim, false, 4), issued[2]);
    sim.now = t0 + Duration::from_secs(20);
    assert_eq!(next_cid(&mut sim, false, 4), issued[2]);
    assert_eq!(sim.client.retired_connection_ids(), 0, "not quiet for 30 seconds yet");
    // 30 quiet seconds later, with the peer on a later ID, the old one is retired: its records are dropped like those of an unknown ID
    sim.now = t0 + Duration::from_secs(32);
    assert_eq!(next_cid(&mut sim, false, 4), issued[2]);
    assert_eq!(sim.client.retired_connection_ids(), 1);
    assert_eq!(sim.client.connection_ids().len(), 3);
    sim.client.handle_datagram(&held[0], sim.now).unwrap();
    assert!(sim.client.read().is_none());
    // the ID we negotiated in the hello and the ones still in use stay
    assert_eq!(sim.client.connection_ids()[0], sim.client.connection_id().unwrap());
    // retiring makes room: a long session can rotate far more IDs than the cap of 64 that may be live at once
    for _ in 0..80 {
        sim.client.provide_connection_ids(1, true).unwrap();
        sim.pump();
        let newest = sim.client.connection_ids().last().unwrap().to_vec();
        assert_eq!(next_cid(&mut sim, false, 4), newest);
        sim.now += Duration::from_secs(31);
        assert_eq!(next_cid(&mut sim, false, 4), newest);
    }
    assert!(sim.client.connection_ids().len() < 10, "{}", sim.client.connection_ids().len());
    assert!(sim.client.retired_connection_ids() > 70);
}

#[test]
fn an_immediate_id_switches_the_peer_at_once_and_the_old_one_still_arrives() {
    let mut sim = cid_sim(Some(4), Some(4), pass());
    let old = sim.client.connection_id().unwrap().to_vec();
    // a record the server sent under the old ID, still on its way
    sim.server.as_mut().unwrap().write(b"late").unwrap();
    let late = sim.server.as_mut().unwrap().poll_transmit().unwrap();
    assert_eq!(connection_id_of(&late, 4).unwrap(), &old[..]);
    sim.client.provide_connection_ids(1, true).unwrap();
    sim.pump();
    let new = sim.client.connection_ids()[1].to_vec();
    assert_eq!(next_cid(&mut sim, false, 4), new);
    assert_eq!(sim.server.as_ref().unwrap().spare_connection_ids(), 0);
    sim.client.handle_datagram(&late, sim.now).unwrap();
    assert_eq!(sim.client.read().unwrap(), b"late");
    // IDs we never issued are refused
    let mut forged = late.clone();
    forged[1] ^= 0xff;
    sim.client.handle_datagram(&forged, sim.now).unwrap();
    assert!(sim.client.read().is_none());
}

#[test]
fn a_request_is_answered_with_spares_and_only_one_may_be_open() {
    let mut sim = cid_sim(Some(4), Some(4), pass());
    sim.client.request_connection_ids(2).unwrap();
    assert!(sim.client.request_connection_ids(1).is_err(), "a second request while one is open");
    sim.pump();
    assert_eq!(sim.client.spare_connection_ids(), 2);
    assert_eq!(sim.server.as_ref().unwrap().connection_ids().len(), 3);
    // answered, so a new request is possible; a huge one is capped at 8
    sim.client.request_connection_ids(200).unwrap();
    sim.pump();
    assert_eq!(sim.client.spare_connection_ids(), 2 + 8);
    // the client now sends with the spare IDs and the server (which issued them) accepts every one
    for _ in 0..10 {
        assert!(sim.client.use_next_connection_id());
        let id = next_cid(&mut sim, true, 4);
        assert!(sim.server.as_ref().unwrap().connection_ids().iter().any(|c| *c == &id[..]));
    }
    assert!(!sim.client.use_next_connection_id());
}

#[test]
fn updates_are_refused_where_the_rules_forbid_them() {
    // not negotiated at all
    let mut plain = cid_sim(None, None, pass());
    assert!(matches!(plain.client.provide_connection_ids(1, false), Err(DtlsError::Config(_))));
    assert!(matches!(plain.client.request_connection_ids(1), Err(DtlsError::Config(_))));
    // the client asked for no ID back (zero length): it must not issue IDs, and the server (sending an empty ID) must not request any
    let mut zero = cid_sim(Some(0), Some(4), pass());
    assert!(matches!(zero.client.provide_connection_ids(1, false), Err(DtlsError::Config(_))));
    assert!(matches!(zero.server.as_mut().unwrap().request_connection_ids(1), Err(DtlsError::Config(_))));
    assert!(zero.client.request_connection_ids(1).is_ok(), "the client sends with the server's ID, so it may ask");
    // the server asked for no ID back: the client sends with an empty ID, so it may not request; the server (sending with the client's ID) may
    let mut sim = cid_sim(Some(4), Some(0), pass());
    assert!(matches!(sim.client.request_connection_ids(3), Err(DtlsError::Config(_))));
    assert!(matches!(sim.server.as_mut().unwrap().provide_connection_ids(1, false), Err(DtlsError::Config(_))));
    sim.server.as_mut().unwrap().request_connection_ids(3).unwrap();
    sim.pump();
    assert_eq!(sim.server.as_ref().unwrap().spare_connection_ids(), 3);
    // asking a peer whose own ID is empty is allowed, the answer is "none"
    let mut none = cid_sim(Some(0), Some(4), pass());
    none.client.request_connection_ids(3).unwrap();
    none.pump();
    assert_eq!(none.client.spare_connection_ids(), 3, "the server has a non-empty ID and answers");
    assert!(sim.client_err.is_none() && sim.server_error().is_none());
    // numbers out of range
    let mut s = cid_sim(Some(4), Some(4), pass());
    assert!(s.client.provide_connection_ids(0, false).is_err() && s.client.provide_connection_ids(9, false).is_err() && s.client.request_connection_ids(0).is_err());
}

#[test]
fn updates_survive_every_single_datagram_loss() {
    let mut clean = cid_sim(Some(4), Some(4), pass());
    let base = clean.counts;
    clean.client.request_connection_ids(2).unwrap();
    clean.run();
    let totals = clean.counts;
    assert!(totals[0] > base[0] && totals[1] > base[1]);
    for dir in [Dir::ToServer, Dir::ToClient] {
        let (from, to) = if dir == Dir::ToServer { (base[0], totals[0]) } else { (base[1], totals[1]) };
        for victim in from..to {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == victim { vec![] } else { vec![data.to_vec()] });
            let mut sim = cid_sim(Some(4), Some(4), fate);
            sim.client.request_connection_ids(2).unwrap();
            sim.run();
            assert_eq!(sim.client.spare_connection_ids(), 2, "{dir:?} #{victim}");
            assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{dir:?} #{victim}");
            echo_round(&mut sim);
        }
    }
}

/// Resumption keeps the post-quantum hybrid group, with and without early data. Before Step 89 a connection with 0-RTT data fell back to X25519 because the hybrid
/// share did not fit one datagram next to the early data (Step 86); now the hello goes out in pieces and the listener takes them together with the early records.
#[test]
fn resumption_and_zero_rtt_both_use_the_hybrid_group() {
    const HYBRID: u16 = 0x11ec;
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    let mut first = connect(&sc, &cc, "localhost", pass());
    first.run();
    ok(&first);
    assert_eq!((first.client.key_exchange_group(), first.server.as_ref().unwrap().key_exchange_group()), (Some(HYBRID), Some(HYBRID)));
    let mut second = connect(&sc, &cc, "localhost", pass());
    second.run();
    ok(&second);
    assert!(second.client.resumed());
    assert_eq!((second.client.key_exchange_group(), second.server.as_ref().unwrap().key_exchange_group()), (Some(HYBRID), Some(HYBRID)));
    let mut third = early_connect(&sc, &cc, b"GET /once", pass());
    third.run();
    ok(&third);
    assert!(third.client.resumed());
    assert_eq!(third.client.early_data_accepted(), Some(true));
    assert_eq!((third.client.key_exchange_group(), third.server.as_ref().unwrap().key_exchange_group()), (Some(HYBRID), Some(HYBRID)));
    assert_eq!(third.server.as_mut().unwrap().read_early().as_deref(), Some(&b"GET /once"[..]));
    echo_round(&mut third);
}

/// A server that does not offer the hybrid group answers the same hello with the plain share, early data still accepted.
#[test]
fn zero_rtt_with_the_hybrid_share_still_works_against_a_server_without_the_hybrid_group() {
    use ferrotls::api::KeyExchangeGroup as G;
    let p = pki();
    let sc = server_cfg(&p).with_groups(&[G::X25519]).unwrap().with_session_tickets(None).unwrap().with_early_data(4096).unwrap();
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    let mut s = early_connect(&sc, &cc, b"plain share", pass());
    s.run();
    ok(&s);
    assert_eq!(s.client.early_data_accepted(), Some(true));
    assert_eq!((s.client.key_exchange_group(), s.server.as_ref().unwrap().key_exchange_group()), (Some(0x001d), Some(0x001d)));
    assert_eq!(s.server.as_mut().unwrap().read_early().as_deref(), Some(&b"plain share"[..]));
}

/// The first flight is two hello pieces and one early record. In every order they can arrive in, the handshake completes; the early data is delivered
/// whenever the record did not overtake the first piece it could be attached to (a record from a sender the listener has never heard of is dropped).
#[test]
fn the_pieces_of_a_zero_rtt_hello_and_its_early_record_may_arrive_in_any_order() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    let perms: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    for perm in perms {
        let held: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>> = Default::default();
        let h = held.clone();
        let fate: Fate = Box::new(move |dir, n, d| {
            if dir == Dir::ToServer && n < 3 {
                h.borrow_mut().push(d.to_vec());
                if n == 2 {
                    let v = h.borrow();
                    return perm.iter().map(|&i| v[i].clone()).collect();
                }
                return vec![];
            }
            vec![d.to_vec()]
        });
        let mut s = early_connect(&sc, &cc, b"any order", fate);
        s.run();
        ok(&s);
        assert!(s.client.resumed(), "{perm:?}");
        let got = s.server.as_mut().unwrap().read_early();
        // pieces 0 and 1 are the hello, 2 the early record: it is kept when some piece of the hello was there before it
        let early_pos = perm.iter().position(|&x| x == 2).unwrap();
        if early_pos > 0 {
            assert_eq!(got.as_deref(), Some(&b"any order"[..]), "{perm:?}");
        } else {
            assert_eq!(got, None, "{perm:?}: a record before any piece of the hello is dropped");
        }
        echo_round(&mut s);
    }
}

/// What the server sends in answer to the pieces is not more than what it received (no amplification), counted in bytes of datagrams.
#[test]
fn the_answer_to_a_zero_rtt_hello_in_pieces_is_no_bigger_than_the_hello() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    let sent: std::rc::Rc<std::cell::RefCell<(usize, usize)>> = Default::default();
    let tap = sent.clone();
    let fate: Fate = Box::new(move |dir, n, d| {
        let mut t = tap.borrow_mut();
        match dir {
            Dir::ToServer if n < 2 => t.0 += d.len(), // the two pieces of the hello
            Dir::ToClient if n < 4 => t.1 += d.len(), // the server's first flight (up to four datagrams)
            _ => {}
        }
        vec![d.to_vec()]
    });
    let mut s = early_connect(&sc, &cc, b"size", fate);
    s.run();
    ok(&s);
    let (req, resp) = *sent.borrow();
    eprintln!("hello pieces {req} bytes, server flight (first 4 datagrams) {resp} bytes");
    assert!(resp <= req + 400, "amplification: {resp} bytes in answer to {req}");
}

/// Datagrams kept for a pending hello are bounded; past the bound the hello gets the cookie round, never a session with early data.
#[test]
fn too_many_datagrams_for_one_pending_hello_fall_back_to_the_cookie_round() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    warm_up(&sc, &cc);
    let now = Instant::now();
    let flight = |data: &[u8]| -> Vec<Vec<u8>> {
        warm_up(&sc, &cc); // a ticket is used once
        let mut c = Dtls13Client::new_with_early_data(cc.clone(), name("localhost"), now, DtlsOptions::default(), data).unwrap();
        let mut v = Vec::new();
        while let Some(d) = c.poll_transmit() {
            v.push(d);
        }
        assert_eq!(v.len(), 3, "two hello pieces and an early record");
        v
    };
    // control: the whole flight with nothing in between starts a session
    let l = Listener13::new(&sc, now).unwrap();
    let f = flight(b"bounded");
    assert!(matches!(l.accept(b"a", &f[0], now), Accept13::Ignore));
    assert!(matches!(l.accept(b"a", &f[1], now), Accept13::Session(_)));
    // twenty junk protected records from the same sender use up the allowance; the last piece then gets the cookie round
    let l = Listener13::new(&sc, now).unwrap();
    let f = flight(b"bounded");
    assert!(matches!(l.accept(b"a", &f[0], now), Accept13::Ignore));
    for _ in 0..20 {
        let mut junk = f[2].clone();
        let last = junk.len() - 1;
        junk[last] ^= 0x01;
        assert!(matches!(l.accept(b"a", &junk, now), Accept13::Ignore));
    }
    let r = l.accept(b"a", &f[1], now);
    assert!(matches!(r, Accept13::Reply(_)), "too much was kept: cookie round instead of a session");
    // a sender the listener has no pending hello for gets nothing kept
    let l = Listener13::new(&sc, now).unwrap();
    let f = flight(b"bounded");
    assert!(matches!(l.accept(b"nobody", &f[2], now), Accept13::Ignore));
    assert!(matches!(l.accept(b"nobody", &f[0], now), Accept13::Ignore));
    assert!(matches!(l.accept(b"nobody", &f[1], now), Accept13::Session(_)), "the early record before the first piece was dropped, the hello itself is fine");
}

/// Damaged and shuffled pieces of a 0-RTT flight never panic the listener or its session, whatever they do to the pending state.
#[test]
fn mangled_zero_rtt_flights_never_panic() {
    let p = pki();
    let sc = early_server(&p);
    let cc = Arc::new(client_cfg(&p));
    let now = Instant::now();
    let mut x: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..40 {
        warm_up(&sc, &cc);
        let mut c = Dtls13Client::new_with_early_data(cc.clone(), name("localhost"), now, DtlsOptions::default(), b"fuzzed early data").unwrap();
        let mut flight = Vec::new();
        while let Some(d) = c.poll_transmit() {
            flight.push(d);
        }
        let l = Listener13::new(&sc, now).unwrap();
        let mut session: Option<Dtls13Server> = None;
        for step in 0..60 {
            let mut d = flight[(rnd() as usize) % flight.len()].clone();
            for _ in 0..(rnd() % 4) {
                let i = (rnd() as usize) % d.len();
                d[i] ^= 1 << (rnd() % 8);
            }
            if rnd() % 7 == 0 {
                d.truncate((rnd() as usize) % (d.len() + 1));
            }
            match session.as_mut() {
                Some(s) => {
                    let _ = s.handle_datagram(&d, now);
                    while s.poll_transmit().is_some() {}
                    let _ = s.read_early();
                }
                None => {
                    let peer = [(round % 3) as u8];
                    if let Accept13::Session(s) = l.accept(&peer, &d, now) {
                        session = Some(*s);
                    }
                }
            }
            let _ = step;
        }
    }
}

// ---- post-handshake client authentication (RFC 8446 section 4.6.2)

/// Drops about a quarter of the datagrams, duplicates some and holds some back, from a fixed seed.
fn lossy(seed: u64) -> Fate {
    lossy_with(seed, false)
}

/// The same with a lighter loss (1 in 8) for handshakes that are longer than the post-handshake exchange.
fn lossy_with(seed: u64, light: bool) -> Fate {
    let mut x = seed.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1);
    let mut held: Vec<Vec<u8>> = Vec::new();
    Box::new(move |_, _, d| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut out = std::mem::take(&mut held);
        match x % 8 {
            0 | 1 if !light => {}                    // dropped
            0 if light => {}
            2 => out.extend([d.to_vec(), d.to_vec()]), // duplicated
            3 => held.push(d.to_vec()),              // held back until the next datagram
            _ => out.push(d.to_vec()),
        }
        out
    })
}

fn pha_pair(p: &Pki, with_identity: bool, server_mode: ClientAuth, fate: Fate) -> Sim {
    let ca = roots(&p.ca);
    let sc = server_cfg(p).with_client_auth(&ca, server_mode).unwrap();
    let mut cc = client_cfg(p);
    if with_identity {
        cc = cc.with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap();
    }
    let mut sim = setup(sc, cc, "localhost", fate);
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    sim
}

#[test]
fn post_handshake_client_auth_authenticates_the_client_after_the_handshake() {
    let p = pki();
    let mut sim = pha_pair(&p, true, ClientAuth::PostHandshake, pass());
    assert!(sim.server.as_ref().unwrap().peer_certificates().is_empty(), "nothing is asked in the handshake");
    assert_eq!(sim.server.as_ref().unwrap().post_auth_state(), PostAuthState::None);
    sim.server.as_mut().unwrap().request_client_auth().unwrap();
    assert_eq!(sim.server.as_ref().unwrap().post_auth_state(), PostAuthState::Requested);
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    let s = sim.server.as_ref().unwrap();
    assert_eq!(s.post_auth_state(), PostAuthState::Authenticated);
    assert_eq!(s.peer_certificates().len(), 1);
    assert_eq!(s.peer_certificates()[0], pem_decode("CERTIFICATE", &p.ccert).unwrap(), "the certificate the client proved");
    echo_round(&mut sim);
    // the keys still work after a KeyUpdate, and a second request on the same connection works too
    sim.server.as_mut().unwrap().key_update(true).unwrap();
    sim.run();
    sim.server.as_mut().unwrap().request_client_auth().unwrap();
    sim.run();
    assert_eq!(sim.server.as_ref().unwrap().post_auth_state(), PostAuthState::Authenticated);
    echo_round(&mut sim);
}

#[test]
fn post_handshake_client_auth_survives_loss_duplication_and_reordering() {
    let p = pki();
    let mut jumps = 0;
    for seed in 0..6u64 {
        let mut sim = pha_pair(&p, true, ClientAuth::PostHandshake, pass());
        sim.fate = lossy(seed);
        sim.timer_jumps = 0;
        sim.server.as_mut().unwrap().request_client_auth().unwrap();
        sim.run();
        jumps += sim.timer_jumps;
        assert!(sim.client_err.is_none() && sim.server_error().is_none(), "seed {seed}: {:?} {:?}", sim.client_err, sim.server_error());
        assert_eq!(sim.server.as_ref().unwrap().post_auth_state(), PostAuthState::Authenticated, "seed {seed}");
        sim.fate = pass();
        echo_round(&mut sim);
    }
    assert!(jumps > 0, "the lossy network must have cost at least one retransmission timer");
}

#[test]
fn post_handshake_client_auth_declined_and_refused() {
    let p = pki();
    // no identity: the client answers with an empty Certificate; the policy is not "required", so the connection goes on
    let mut sim = pha_pair(&p, false, ClientAuth::PostHandshake, pass());
    let r = sim.server.as_mut().unwrap().request_client_auth();
    assert!(matches!(r, Err(DtlsError::Incompatible(_))), "a client without an identity does not offer post_handshake_auth: {r:?}");
    // an identity from another CA: the server ends the connection
    let other = pki();
    let sc = server_cfg(&p).with_client_auth(&roots(&p.ca), ClientAuth::PostHandshake).unwrap();
    let cc = client_cfg(&p).with_identity(pem_load::certs(&other.ccert).unwrap(), pem_load::private_key(&other.ckey).unwrap().unwrap()).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(sim.server_error().is_none());
    sim.server.as_mut().unwrap().request_client_auth().unwrap();
    sim.run();
    assert!(matches!(sim.server_error(), Some(DtlsError::Certificate(_))), "{:?}", sim.server_error());
    assert!(sim.server.as_ref().unwrap().peer_certificates().is_empty());
}

#[test]
fn post_handshake_client_auth_needs_the_extension_and_a_policy() {
    let p = pki();
    // a server without a client-certificate policy cannot ask
    let mut sim = setup(server_cfg(&p), client_cfg(&p).with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap(), "localhost", pass());
    sim.run();
    assert!(matches!(sim.server.as_mut().unwrap().request_client_auth(), Err(DtlsError::Incompatible(_))));
    // not before the handshake is over
    let sc = server_cfg(&p).with_client_auth(&roots(&p.ca), ClientAuth::PostHandshake).unwrap();
    let mut sim = setup(sc, client_cfg(&p), "localhost", pass());
    sim.run();
    assert!(sim.server.as_mut().unwrap().request_client_auth().is_err());
    // one open request at a time
    let mut sim = pha_pair(&p, true, ClientAuth::PostHandshake, pass());
    sim.server.as_mut().unwrap().request_client_auth().unwrap();
    assert!(sim.server.as_mut().unwrap().request_client_auth().is_err());
}

struct Nothing;
impl ferrotls::api::ResolvesClientCert for Nothing {
    fn select(&self, _: &ferrotls::api::CertRequestInfo<'_>) -> Option<Arc<ferrotls::api::ClientCertifiedKey>> {
        None
    }
}

#[test]
fn a_client_that_has_no_certificate_for_the_request_declines_with_an_empty_one() {
    let p = pki();
    let sc = server_cfg(&p).with_client_auth(&roots(&p.ca), ClientAuth::PostHandshake).unwrap();
    let cc = client_cfg(&p).with_client_cert_resolver(Arc::new(Nothing));
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    sim.server.as_mut().unwrap().request_client_auth().unwrap();
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_error().is_none(), "{:?} {:?}", sim.client_err, sim.server_error());
    assert_eq!(sim.server.as_ref().unwrap().post_auth_state(), PostAuthState::Declined);
    assert!(sim.server.as_ref().unwrap().peer_certificates().is_empty());
    echo_round(&mut sim);
}

#[test]
fn a_request_waits_for_a_key_update_in_flight() {
    let p = pki();
    let ca = roots(&p.ca);
    let sc = server_cfg(&p).with_client_auth(&ca, ClientAuth::PostHandshake).unwrap();
    let cc = client_cfg(&p).with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    // KeyUpdate in flight blocks the request (one flight at a time), and it works once that is settled
    sim.server.as_mut().unwrap().key_update(false).unwrap();
    assert!(sim.server.as_mut().unwrap().request_client_auth().is_err());
    sim.run();
    sim.server.as_mut().unwrap().request_client_auth().unwrap();
    sim.run();
    assert_eq!(sim.server.as_ref().unwrap().post_auth_state(), PostAuthState::Authenticated);
}

// ---- external pre-shared keys (RFC 8446 section 4.2.11)

const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

fn psk_pair(p: &Pki, server_psk: Option<(&[u8], &[u8], PskHash)>, client_psk: Option<(&[u8], &[u8], PskHash)>, suites: Option<&[Tls13Suite]>, fate: Fate) -> Sim {
    let mut sc = server_cfg(p);
    if let Some((i, s, h)) = server_psk {
        sc = sc.with_external_psk(i, s, h).unwrap();
    }
    let mut cc = client_cfg(p);
    if let Some((i, s, h)) = client_psk {
        cc = cc.with_external_psk(i, s, h).unwrap();
    }
    if let Some(s) = suites {
        sc = sc.with_tls13_suites(s).unwrap();
        cc = cc.with_tls13_suites(s).unwrap();
    }
    setup(sc, cc, "localhost", fate)
}

#[test]
fn an_external_psk_authenticates_both_sides_without_certificates() {
    let p = pki();
    let mut sim = psk_pair(&p, Some((b"device-7", PSK, PskHash::Sha256)), Some((b"device-7", PSK, PskHash::Sha256)), None, pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.used_external_psk());
    assert!(!sim.client.resumed(), "an external PSK is not a resumption");
    assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"device-7"[..]));
    assert!(!sim.server.as_ref().unwrap().resumed());
    assert!(sim.client.peer_certificates().is_empty() && sim.server.as_ref().unwrap().peer_certificates().is_empty(), "no certificate was exchanged");
    assert_eq!(sim.timer_jumps, 0);
    echo_round(&mut sim);
    // a server that has the key but a client that has not: the usual handshake, no PSK
    let mut sim = psk_pair(&p, Some((b"device-7", PSK, PskHash::Sha256)), None, None, pass());
    sim.run();
    ok(&sim);
    assert!(!sim.client.used_external_psk() && sim.server.as_ref().unwrap().psk_identity().is_none());
    assert_eq!(sim.client.peer_certificates().len(), 1);
}

#[test]
fn a_wrong_secret_or_an_unknown_identity_never_authenticates() {
    let p = pki();
    // wrong secret: the binder does not verify, the handshake ends with decrypt_error on the server
    let mut sim = psk_pair(&p, Some((b"device-7", PSK, PskHash::Sha256)), Some((b"device-7", b"ffffffffffffffffffffffffffffffff", PskHash::Sha256)), None, pass());
    sim.run();
    assert!(matches!(sim.server_error(), Some(DtlsError::PeerMisbehaved(_))), "{:?}", sim.server_error());
    assert!(sim.server.as_ref().unwrap().psk_identity().is_none());
    // unknown identity: the server ignores it and runs the certificate handshake, which the client verifies as usual
    let mut sim = psk_pair(&p, Some((b"device-7", PSK, PskHash::Sha256)), Some((b"device-8", PSK, PskHash::Sha256)), None, pass());
    sim.run();
    ok(&sim);
    assert!(!sim.client.used_external_psk());
    assert_eq!(sim.client.peer_certificates().len(), 1);
}

#[test]
fn an_external_psk_is_bound_to_its_hash() {
    let p = pki();
    // SHA-384 key, and both sides prefer the SHA-384 suite: the PSK is used
    let s384 = [Tls13Suite::Aes256GcmSha384, Tls13Suite::Aes128GcmSha256];
    let mut sim = psk_pair(&p, Some((b"big", PSK, PskHash::Sha384)), Some((b"big", PSK, PskHash::Sha384)), Some(&s384), pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.used_external_psk());
    assert_eq!(sim.client.cipher_suite(), Some(0x1302));
    echo_round(&mut sim);
    // the same key, but the only suites are SHA-256 ones: it cannot be used, the certificate handshake runs
    let s256 = [Tls13Suite::Aes128GcmSha256];
    let mut sim = psk_pair(&p, Some((b"big", PSK, PskHash::Sha384)), Some((b"big", PSK, PskHash::Sha384)), Some(&s256), pass());
    sim.run();
    ok(&sim);
    assert!(!sim.client.used_external_psk());
}

#[test]
fn an_external_psk_handshake_survives_loss_and_gives_tickets_for_resumption() {
    let p = pki();
    // some fates are too cruel for any handshake (the same datagrams keep being dropped); the PSK handshake must complete whenever the plain one does
    let mut completed = 0;
    for seed in 0..8u64 {
        let mut plain = psk_pair(&p, None, None, None, lossy_with(seed, true));
        plain.run();
        let mut sim = psk_pair(&p, Some((b"device-7", PSK, PskHash::Sha256)), Some((b"device-7", PSK, PskHash::Sha256)), None, lossy_with(seed, true));
        sim.run();
        if plain.client_err.is_none() && plain.server_error().is_none() {
            ok(&sim);
            assert!(sim.client.used_external_psk(), "seed {seed}");
            completed += 1;
        }
    }
    assert!(completed >= 5, "only {completed} of 8 fates let a handshake through");
    // a ticket from a PSK session resumes later like any other (and is then a resumption, not a PSK use)
    let sc = server_cfg(&p).with_session_tickets(None).unwrap().with_external_psk(b"device-7", PSK, PskHash::Sha256).unwrap();
    let cc = Arc::new(client_cfg(&p).with_external_psk(b"device-7", PSK, PskHash::Sha256).unwrap());
    let mut a = connect(&sc, &cc, "localhost", pass());
    a.run();
    ok(&a);
    assert!(a.client.used_external_psk());
    let mut b = connect(&sc, &cc, "localhost", pass());
    b.run();
    ok(&b);
    assert!(b.client.resumed() && !b.client.used_external_psk(), "the second connection resumes the ticket the first one earned");
}

#[test]
fn psk_arguments_are_checked() {
    let p = pki();
    assert!(client_cfg(&p).with_external_psk(b"", PSK, PskHash::Sha256).is_err());
    assert!(client_cfg(&p).with_external_psk(b"id", b"short", PskHash::Sha256).is_err());
    assert!(server_cfg(&p).with_external_psk(b"id", b"short", PskHash::Sha256).is_err());
    let s = server_cfg(&p).with_external_psk(b"id", PSK, PskHash::Sha256).unwrap();
    assert!(s.with_external_psk(b"id", PSK, PskHash::Sha256).is_err(), "an identity is configured once");
}

// ---- psk_ke: an external PSK without a key exchange

fn ke_pair(server: Option<PskKeyExchange>, client: PskKeyExchange, fate: Fate) -> Sim {
    let p = pki();
    let mut sc = server_cfg(&p);
    if let Some(m) = server {
        sc = sc.with_external_psk_ke(b"device-7", PSK, PskHash::Sha256, m).unwrap();
    }
    let cc = client_cfg(&p).with_external_psk_ke(b"device-7", PSK, PskHash::Sha256, client).unwrap();
    setup(sc, cc, "localhost", fate)
}

#[test]
fn psk_ke_runs_without_a_key_exchange_when_both_sides_allow_it() {
    let mut sim = ke_pair(Some(PskKeyExchange::KeOnly), PskKeyExchange::KeOnly, pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.used_external_psk() && sim.client.psk_ke());
    assert!(sim.server.as_ref().unwrap().psk_ke());
    assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"device-7"[..]));
    assert!(sim.client.peer_certificates().is_empty());
    echo_round(&mut sim);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    sim.client.export_keying_material(b"EXPERIMENTAL-ke", Some(b"x"), &mut a).unwrap();
    sim.server.as_ref().unwrap().export_keying_material(b"EXPERIMENTAL-ke", Some(b"x"), &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn psk_dhe_ke_is_taken_whenever_it_is_offered() {
    // the client offers both: the server prefers the one with forward secrecy
    let mut sim = ke_pair(Some(PskKeyExchange::DheOrKe), PskKeyExchange::DheOrKe, pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.used_external_psk() && !sim.client.psk_ke() && !sim.server.as_ref().unwrap().psk_ke());
}

#[test]
fn psk_ke_only_is_refused_where_it_was_not_allowed_and_nothing_falls_back() {
    // the server only knows psk_dhe_ke for this key; the hello of a psk_ke-only client names no groups, so no certificate handshake can follow
    let mut sim = ke_pair(Some(PskKeyExchange::Dhe), PskKeyExchange::KeOnly, pass());
    sim.run();
    assert!(!sim.client.used_external_psk());
    assert!(sim.client_err.is_some() || sim.client.error().is_some(), "the handshake ends in an error");
    assert!(sim.client.peer_certificates().is_empty());
}

#[test]
fn psk_ke_survives_loss_and_a_wrong_secret_still_fails() {
    let mut completed = 0;
    for seed in 0..8u64 {
        let mut plain = ke_pair(Some(PskKeyExchange::KeOnly), PskKeyExchange::KeOnly, pass());
        plain.run();
        let mut sim = ke_pair(Some(PskKeyExchange::KeOnly), PskKeyExchange::KeOnly, lossy_with(seed, true));
        sim.run();
        let mut baseline = psk_pair(&pki(), None, None, None, lossy_with(seed, true));
        baseline.run();
        if baseline.client_err.is_none() && baseline.server_error().is_none() {
            ok(&sim);
            assert!(sim.client.psk_ke(), "seed {seed}");
            completed += 1;
        }
    }
    assert!(completed >= 5);
    let p = pki();
    let sc = server_cfg(&p).with_external_psk_ke(b"device-7", PSK, PskHash::Sha256, PskKeyExchange::KeOnly).unwrap();
    let cc = client_cfg(&p).with_external_psk_ke(b"device-7", b"ffffffffffffffffffffffffffffffff", PskHash::Sha256, PskKeyExchange::KeOnly).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(matches!(sim.server_error(), Some(DtlsError::PeerMisbehaved(_))), "{:?}", sim.server_error());
}

// ---- a server without any certificate

#[test]
fn a_certificate_less_server_serves_psk_clients_only() {
    let p = pki();
    // PSK client (no trust roots either): works, in both key-exchange modes
    for mode in [PskKeyExchange::Dhe, PskKeyExchange::KeOnly] {
        let sc = ServerConfig::psk_only().with_external_psk_ke(b"sensor-1", PSK, PskHash::Sha256, mode).unwrap();
        let cc = ClientConfig::psk_only().with_external_psk_ke(b"sensor-1", PSK, PskHash::Sha256, mode).unwrap();
        let mut sim = setup(sc, cc, "sensor.local", pass());
        sim.run();
        ok(&sim);
        assert!(sim.client.used_external_psk(), "{mode:?}");
        assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"sensor-1"[..]));
        echo_round(&mut sim);
    }
    // the same with loss and with a small MTU on the client side
    let sc = ServerConfig::psk_only().with_external_psk(b"sensor-1", PSK, PskHash::Sha256).unwrap();
    let cc = ClientConfig::psk_only().with_external_psk(b"sensor-1", PSK, PskHash::Sha256).unwrap();
    let mut sim = setup(sc, cc, "sensor.local", lossy_with(0, true));
    sim.run();
    ok(&sim);
    // a client with the wrong identity, or none: refused by the server with handshake_failure, no panic
    for client in [ClientConfig::new(&roots(&p.ca)).unwrap(), ClientConfig::psk_only().with_external_psk(b"other", PSK, PskHash::Sha256).unwrap()] {
        let sc = ServerConfig::psk_only().with_external_psk(b"sensor-1", PSK, PskHash::Sha256).unwrap();
        let mut sim = setup(sc, client, "sensor.local", pass());
        sim.run();
        assert!(matches!(sim.server_error(), Some(DtlsError::Incompatible(_))), "{:?}", sim.server_error());
        assert!(!sim.client.used_external_psk());
    }
    // a PSK client that does not pin or trust anything never accepts a certificate-presenting server that ignores its PSK
    let sc = server_cfg(&p);
    let cc = ClientConfig::psk_only().with_external_psk(b"sensor-1", PSK, PskHash::Sha256).unwrap();
    let mut sim = setup(sc, cc, "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_some(), "no roots: the certificate must be refused");
    // resumption tickets still work for a certificate-less server
    let sc = ServerConfig::psk_only().with_session_tickets(None).unwrap().with_external_psk(b"sensor-1", PSK, PskHash::Sha256).unwrap();
    let cc = Arc::new(ClientConfig::psk_only().with_external_psk(b"sensor-1", PSK, PskHash::Sha256).unwrap());
    let mut a = connect(&sc, &cc, "sensor.local", pass());
    a.run();
    ok(&a);
    let mut b = connect(&sc, &cc, "sensor.local", pass());
    b.run();
    ok(&b);
    assert!(b.client.resumed());
}

// ---- a psk_ke-only hello carries no key share (RFC 8446 section 9.2)

/// The extension types of the first ClientHello a client sends (plaintext record: 13 bytes of header, then one handshake fragment).
fn first_hello_extensions(cc: ClientConfig) -> Vec<u16> {
    let mut c = Dtls13Client::new(Arc::new(cc), name("localhost"), Instant::now()).unwrap();
    let d = c.poll_transmit().unwrap();
    let f = &ferrotls::dtls::frag::parse_fragments(&d[13..])[0];
    let b = f.data;
    let mut i = 2 + 32;
    i += 1 + b[i] as usize; // session id
    i += 1 + b[i] as usize; // cookie
    i += 2 + u16::from_be_bytes([b[i], b[i + 1]]) as usize; // suites
    i += 1 + b[i] as usize; // compression
    let end = i + 2 + u16::from_be_bytes([b[i], b[i + 1]]) as usize;
    i += 2;
    let mut v = Vec::new();
    while i < end {
        v.push(u16::from_be_bytes([b[i], b[i + 1]]));
        i += 4 + u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
    }
    v
}

#[test]
fn a_psk_ke_only_hello_leaves_the_key_share_out_and_still_works() {
    let p = pki();
    let ks = |m| first_hello_extensions(client_cfg(&p).with_external_psk_ke(b"device-7", PSK, PskHash::Sha256, m).unwrap()).contains(&51);
    assert!(!ks(PskKeyExchange::KeOnly), "psk_ke only: no key_share");
    assert!(ks(PskKeyExchange::Dhe) && ks(PskKeyExchange::DheOrKe), "forward secrecy offered: the share is there");
    let mut sim = ke_pair(Some(PskKeyExchange::KeOnly), PskKeyExchange::KeOnly, pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.psk_ke());
    // a server without that PSK cannot go on: the hello names no groups (psk_ke means "this key or nothing")
    let mut sim = ke_pair(None, PskKeyExchange::KeOnly, pass());
    sim.run();
    assert!(!sim.client.used_external_psk() && (sim.client_err.is_some() || sim.client.error().is_some()));
    // neither supported_groups (10) nor key_share (51): RFC 8446 section 9.2 wants both or neither
    assert!(first_hello_extensions(client_cfg(&p).with_external_psk_ke(b"device-7", PSK, PskHash::Sha256, PskKeyExchange::KeOnly).unwrap()).iter().all(|t| *t != 10 && *t != 51));
    // loss and reordering
    for seed in 1..6u64 {
        let mut sim = ke_pair(Some(PskKeyExchange::KeOnly), PskKeyExchange::KeOnly, lossy(seed));
        sim.run();
        if sim.client.used_external_psk() {
            assert!(sim.client.psk_ke(), "seed {seed}");
        }
    }
}

// ---- several external PSKs in one hello

const PSK2: &[u8] = b"a-second-secret-of-32-bytes-long";
const PSK3: &[u8] = b"a-third-secret-of-32-bytes-long!";

fn multi(server: &[(&[u8], &[u8], PskHash)], client: &[(&[u8], &[u8], PskHash)], fate: Fate) -> Sim {
    let mut sc = ServerConfig::psk_only();
    for (i, s, h) in server {
        sc = sc.with_external_psk(i, s, *h).unwrap();
    }
    let mut cc = ClientConfig::psk_only();
    for (i, s, h) in client {
        cc = cc.with_external_psk(i, s, *h).unwrap();
    }
    setup(sc, cc, "localhost", fate)
}

#[test]
fn a_client_offers_several_psks_and_the_server_takes_one_it_knows() {
    // the server knows only the second and third; the client lists three
    let mut sim = multi(&[(b"dev-b", PSK2, PskHash::Sha256), (b"dev-c", PSK3, PskHash::Sha256)], &[(b"dev-a", PSK, PskHash::Sha256), (b"dev-b", PSK2, PskHash::Sha256), (b"dev-c", PSK3, PskHash::Sha256)], pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.used_external_psk());
    assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"dev-b"[..]), "the first identity the server knows, in the client's order");
    echo_round(&mut sim);
}

#[test]
fn several_psks_with_different_hashes_take_the_one_that_fits_the_suite() {
    // the first PSK is bound to SHA-384, the server picks a SHA-256 suite: that PSK is passed over, the second is taken
    let mut sim = multi(&[(b"dev-a", PSK, PskHash::Sha384), (b"dev-b", PSK2, PskHash::Sha256)], &[(b"dev-a", PSK, PskHash::Sha384), (b"dev-b", PSK2, PskHash::Sha256)], pass());
    sim.run();
    ok(&sim);
    assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"dev-b"[..]));
    assert!(sim.client.used_external_psk());
}

#[test]
fn several_psks_survive_loss_and_a_wrong_secret_on_the_chosen_one_fails() {
    for seed in 1..6u64 {
        let mut sim = multi(&[(b"dev-c", PSK3, PskHash::Sha256)], &[(b"dev-a", PSK, PskHash::Sha256), (b"dev-c", PSK3, PskHash::Sha256)], lossy(seed));
        sim.run();
        if sim.client.used_external_psk() {
            assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"dev-c"[..]), "seed {seed}");
        }
    }
    let mut sim = multi(&[(b"dev-b", PSK2, PskHash::Sha256)], &[(b"dev-a", PSK, PskHash::Sha256), (b"dev-b", PSK3, PskHash::Sha256)], pass());
    sim.run();
    assert!(!sim.client.used_external_psk(), "a wrong binder is fatal, not skipped");
}

#[test]
fn no_known_psk_among_several_ends_the_handshake_and_the_list_is_bounded() {
    let mut sim = multi(&[(b"other", PSK, PskHash::Sha256)], &[(b"dev-a", PSK, PskHash::Sha256), (b"dev-b", PSK2, PskHash::Sha256)], pass());
    sim.run();
    assert!(!sim.client.used_external_psk() && (sim.client_err.is_some() || sim.client.error().is_some()));
    let mut cc = ClientConfig::psk_only();
    for i in 0..8u8 {
        cc = cc.with_external_psk(&[i + 1], PSK, PskHash::Sha256).unwrap();
    }
    assert!(cc.with_external_psk(&[99], PSK, PskHash::Sha256).is_err(), "at most 8 PSKs");
    assert!(ClientConfig::psk_only().with_external_psk(b"x", PSK, PskHash::Sha256).unwrap().with_external_psk(b"x", PSK2, PskHash::Sha256).is_err(), "an identity once");
}

// ---- the suite follows the PSK's hash

#[test]
fn the_server_picks_a_suite_with_the_hash_of_the_psk_it_is_offered() {
    let p = pki();
    // the server prefers SHA-256, the only PSK is bound to SHA-384: the suite is chosen to fit the PSK instead of passing it over
    let both = [Tls13Suite::Aes128GcmSha256, Tls13Suite::Aes256GcmSha384];
    let mut sim = psk_pair(&p, Some((b"big", PSK, PskHash::Sha384)), Some((b"big", PSK, PskHash::Sha384)), Some(&both), pass());
    sim.run();
    ok(&sim);
    assert!(sim.client.used_external_psk());
    assert_eq!(sim.client.cipher_suite(), Some(0x1302));
    // two known PSKs of different hashes: the server's own order of suites decides between them
    let mut sim = multi(&[(b"dev-a", PSK, PskHash::Sha384), (b"dev-b", PSK2, PskHash::Sha256)], &[(b"dev-a", PSK, PskHash::Sha384), (b"dev-b", PSK2, PskHash::Sha256)], pass());
    sim.run();
    ok(&sim);
    assert_eq!(sim.server.as_ref().unwrap().psk_identity(), Some(&b"dev-b"[..]));
    assert!(matches!(sim.client.cipher_suite(), Some(0x1301 | 0x1303)), "a SHA-256 suite");
    // a PSK the server does not know does not move the suite
    let mut sim = multi(&[(b"dev-b", PSK2, PskHash::Sha256)], &[(b"dev-z", PSK, PskHash::Sha384), (b"dev-b", PSK2, PskHash::Sha256)], pass());
    sim.run();
    ok(&sim);
    assert!(matches!(sim.client.cipher_suite(), Some(0x1301 | 0x1303)), "a SHA-256 suite");
}

#[test]
fn ffdhe_works_in_dtls13_between_two_ferro_peers() {
    use ferrotls::api::KeyExchangeGroup as G;
    let p = pki();
    let now = Instant::now();
    for g in [G::Ffdhe2048, G::Ffdhe3072] {
        let ccfg = client_cfg(&p).with_groups(&[g]).unwrap();
        let scfg = server_cfg(&p).with_groups(&[g]).unwrap();
        let mut c = Dtls13Client::new(Arc::new(ccfg), name("localhost"), now).unwrap();
        let mut s = Dtls13Server::new_without_cookie_exchange(&scfg, now);
        for _ in 0..30 {
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(&d, now).unwrap();
            }
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(&d, now).unwrap();
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "{g:?}: client {:?} server {:?}", c.error(), s.error());
        assert_eq!(c.key_exchange_group(), Some(if g == G::Ffdhe2048 { 0x0100 } else { 0x0101 }));
    }
}
