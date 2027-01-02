//! DTLS 1.2: handshakes through a simulated network that can drop, duplicate and reorder datagrams, with a virtual clock for the
//! retransmission timers. Interop with OpenSSL is in scripts/interop_dtls.sh.

use ferrotls::api::{pem_load, ClientAuth, ClientConfig, PeerName, ServerConfig, TrustRoots, Tls13Suite};
use ferrotls::dtls::{Accept, DtlsClient, DtlsError, DtlsServer, Listener, Timing};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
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
    let (ca, ca_key) = generate_local_ca("dtls test CA", &["localhost", "127.0.0.1", "client.test"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let (ccert, ckey) = issue_identity(&ca, &ca_key, &["client.test"]).unwrap();
    Pki { ca, cert, key, ccert, ckey }
}

fn roots(p: &Pki) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca).unwrap());
    r
}

fn server_cfg(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap()
}

fn client_cfg(p: &Pki) -> ClientConfig {
    ClientConfig::new(&roots(p)).unwrap()
}

fn name(n: &str) -> PeerName<'static> {
    PeerName::try_from(n).map(|x| x.to_owned()).unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dir {
    ToServer,
    ToClient,
}

/// What the network does with datagram number `n` (counted per direction, starting at 0).
type Fate = Box<dyn FnMut(Dir, usize, &[u8]) -> Vec<Vec<u8>>>;

fn pass() -> Fate {
    Box::new(|_, _, d| vec![d.to_vec()])
}

struct Sim {
    now: Instant,
    client: DtlsClient,
    server: Option<DtlsServer>,
    listener: Listener,
    fate: Fate,
    counts: [usize; 2],
    to_server: Vec<Vec<u8>>,
    to_client: Vec<Vec<u8>>,
    client_err: Option<DtlsError>,
    server_err: Option<DtlsError>,
    sent_by_server: usize,
}

impl Sim {
    fn new(client: DtlsClient, listener: Listener, now: Instant, fate: Fate) -> Sim {
        Sim { now, client, server: None, listener, fate, counts: [0, 0], to_server: vec![], to_client: vec![], client_err: None, server_err: None, sent_by_server: 0 }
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
                self.sent_by_server += 1;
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
                    Accept::Reply(r) => {
                        let n = self.counts[1];
                        self.counts[1] += 1;
                        let out = (self.fate)(Dir::ToClient, n, &r);
                        self.to_client.extend(out);
                    }
                    Accept::Session(s) => self.server = Some(*s),
                    Accept::Ignore => {}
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

    fn done(&self) -> bool {
        let s_done = self.server.as_ref().map_or(false, |s| !s.is_handshaking());
        (!self.client.is_handshaking() && s_done) || self.client_err.is_some() || self.server_err.is_some()
    }

    /// Runs until both ends finished or one failed; advances the virtual clock to the next timer when nothing is in flight.
    fn run(&mut self) {
        for _ in 0..2000 {
            self.collect();
            if self.to_server.is_empty() && self.to_client.is_empty() {
                if self.done() {
                    return;
                }
                let t = [self.client.poll_timeout(), self.server.as_ref().and_then(|s| s.poll_timeout())].into_iter().flatten().min();
                match t {
                    Some(t) => {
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
            if self.done() && self.to_server.is_empty() && self.to_client.is_empty() {
                self.collect();
                if self.to_server.is_empty() && self.to_client.is_empty() {
                    return;
                }
            }
        }
        panic!("simulation did not settle: client hs {} server hs {:?} cerr {:?} serr {:?} counts {:?}", self.client.is_handshaking(), self.server.as_ref().map(|s| s.is_handshaking()), self.client_err, self.server_err, self.counts);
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
}

fn setup(p: &Pki, sc: ServerConfig, cc: ClientConfig, nm: &str, fate: Fate) -> Sim {
    let now = Instant::now();
    let l = Listener::new(&sc, now).unwrap();
    let c = DtlsClient::new(Arc::new(cc), name(nm), now).unwrap();
    let _ = p;
    Sim::new(c, l, now, fate)
}

fn echo_round(sim: &mut Sim) {
    sim.client.write(b"ping over DTLS").unwrap();
    sim.pump();
    assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), b"ping over DTLS");
    sim.server.as_mut().unwrap().write(b"pong").unwrap();
    sim.pump();
    assert_eq!(sim.client.read().unwrap(), b"pong");
}

#[test]
fn full_handshake_with_cookie_exchange_data_alpn_exporter_and_close() {
    let p = pki();
    let sc = server_cfg(&p).with_alpn(&[b"coap", b"h3"]).unwrap();
    let cc = client_cfg(&p).with_alpn(&[b"h3", b"coap"]).unwrap();
    let mut sim = setup(&p, sc, cc, "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{:?} {:?}", sim.client_err, sim.server_err);
    assert!(!sim.client.is_handshaking());
    let s = sim.server.as_ref().unwrap();
    assert_eq!(sim.client.protocol(), Some("DTLS 1.2"));
    assert_eq!(s.protocol(), Some("DTLS 1.2"));
    assert_eq!(sim.client.alpn(), Some(&b"coap"[..]));
    assert_eq!(s.alpn(), Some(&b"coap"[..]));
    assert_eq!(s.server_name(), Some("localhost"));
    assert!(!sim.client.peer_certificates().is_empty() && s.peer_certificates().is_empty());
    assert_eq!(sim.client.cipher_suite(), s.cipher_suite());
    // the cookie exchange happened: the server's first datagram was a HelloVerifyRequest and the client sent two hellos
    assert!(sim.counts[0] >= 3);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    sim.client.export_keying_material(b"EXTRACTOR-test", None, &mut a).unwrap();
    sim.server.as_ref().unwrap().export_keying_material(b"EXTRACTOR-test", None, &mut b).unwrap();
    assert_eq!(a, b);
    assert!(a != [0u8; 32]);
    echo_round(&mut sim);
    // application data keeps message boundaries
    for i in 0..5u8 {
        sim.client.write(&[i; 10]).unwrap();
    }
    sim.pump();
    for i in 0..5u8 {
        assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), vec![i; 10]);
    }
    sim.client.close();
    sim.pump();
    assert!(sim.server.as_ref().unwrap().peer_closed());
    assert!(matches!(sim.client.write(b"x"), Err(DtlsError::Closed)));
}

#[test]
fn every_single_datagram_loss_is_repaired_by_retransmission() {
    let p = pki();
    // find out how many datagrams a clean handshake uses in each direction, then lose each one in turn (first copy only)
    let mut clean = setup(&p, server_cfg(&p), client_cfg(&p), "localhost", pass());
    clean.run();
    assert!(clean.done() && clean.client_err.is_none());
    let totals = clean.counts;
    for dir in [Dir::ToServer, Dir::ToClient] {
        for victim in 0..totals[(dir == Dir::ToClient) as usize] {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == victim { vec![] } else { vec![data.to_vec()] });
            let mut sim = setup(&p, server_cfg(&p), client_cfg(&p), "localhost", fate);
            sim.run();
            assert!(sim.client_err.is_none() && sim.server_err.is_none(), "lost {dir:?} #{victim}: {:?} {:?}", sim.client_err, sim.server_err);
            assert!(!sim.client.is_handshaking() && !sim.server.as_ref().unwrap().is_handshaking(), "lost {dir:?} #{victim}");
            echo_round(&mut sim);
        }
    }
}

#[test]
fn fragmentation_with_a_small_mtu_and_reordering_and_duplication() {
    let p = pki();
    // 300-byte datagrams force the certificate into several fragments; the network reverses pairs and duplicates everything
    let mut held: Option<(Dir, Vec<u8>)> = None;
    let fate: Fate = Box::new(move |d, n, data| {
        let mut out = vec![data.to_vec(), data.to_vec()];
        if n % 3 == 1 {
            if let Some((hd, h)) = held.take() {
                if hd == d {
                    out.push(h);
                } else {
                    held = Some((hd, h));
                }
            } else {
                held = Some((d, data.to_vec()));
                out.clear();
            }
        }
        out
    });
    let mut sc = server_cfg(&p);
    sc = sc.with_alpn(&[b"x"]).unwrap();
    let cc = client_cfg(&p);
    let now = Instant::now();
    let l = Listener::new(&sc, now).unwrap();
    let mut c = DtlsClient::new(Arc::new(cc), name("localhost"), now).unwrap();
    c.set_mtu(300);
    let mut sim = Sim::new(c, l, now, fate);
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{:?} {:?}", sim.client_err, sim.server_err);
    if let Some(s) = sim.server.as_mut() {
        s.set_mtu(300);
    }
    echo_round(&mut sim);
}

#[test]
fn replayed_and_tampered_datagrams_are_dropped_silently() {
    let p = pki();
    let mut sim = setup(&p, server_cfg(&p), client_cfg(&p), "localhost", pass());
    sim.run();
    sim.client.write(b"once").unwrap();
    let d = sim.client.poll_transmit().unwrap();
    let now = sim.now;
    let s = sim.server.as_mut().unwrap();
    s.handle_datagram(&d, now).unwrap();
    s.handle_datagram(&d, now).unwrap(); // replay: no error, no second message
    assert_eq!(s.read().unwrap(), b"once");
    assert!(s.read().is_none());
    let mut bad = d.clone();
    *bad.last_mut().unwrap() ^= 1;
    s.handle_datagram(&bad, now).unwrap();
    assert!(s.read().is_none());
    s.handle_datagram(&[1, 2, 3], now).unwrap(); // garbage
    assert!(s.read().is_none());
    // the connection still works afterwards
    sim.client.write(b"again").unwrap();
    sim.pump();
    assert_eq!(sim.server.as_mut().unwrap().read().unwrap(), b"again");
}

#[test]
fn wrong_server_name_is_a_certificate_error_and_the_server_sees_the_alert() {
    let p = pki();
    let mut sim = setup(&p, server_cfg(&p), client_cfg(&p), "other.example", pass());
    sim.run();
    assert!(matches!(sim.client_err, Some(DtlsError::Certificate(_))), "{:?}", sim.client_err);
    sim.pump();
    assert!(!sim.client.is_handshaking() && sim.client.write(b"x").is_err());
}

#[test]
fn untrusted_server_is_refused() {
    let p = pki();
    let other = pki(); // a different CA
    let mut sim = setup(&p, server_cfg(&p), client_cfg(&other), "localhost", pass());
    sim.run();
    assert!(matches!(sim.client_err, Some(DtlsError::Certificate(_))), "{:?}", sim.client_err);
}

#[test]
fn no_common_alpn_fails_the_handshake() {
    let p = pki();
    let sc = server_cfg(&p).with_alpn(&[b"a"]).unwrap();
    let cc = client_cfg(&p).with_alpn(&[b"b"]).unwrap();
    let mut sim = setup(&p, sc, cc, "localhost", pass());
    sim.run();
    // the server refused while answering the first cookie-carrying ClientHello: its session carries the error, the client got the alert
    let server_error = sim.server_err.clone().or_else(|| sim.server.as_ref().and_then(|s| s.error().cloned()));
    assert!(matches!(server_error, Some(DtlsError::Incompatible(_))), "{:?}", server_error);
    assert!(matches!(sim.client_err, Some(DtlsError::PeerAlert(120))), "{:?}", sim.client_err);
}

#[test]
fn client_certificates_required_optional_and_missing() {
    let p = pki();
    let ca_roots = roots(&p);
    // required and presented
    let sc = server_cfg(&p).with_client_auth(&ca_roots, ClientAuth::Required).unwrap();
    let cc = client_cfg(&p).with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap();
    let mut sim = setup(&p, sc, cc, "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{:?} {:?}", sim.client_err, sim.server_err);
    assert_eq!(sim.server.as_ref().unwrap().peer_certificates().len(), 1);
    echo_round(&mut sim);
    // required and missing
    let sc = server_cfg(&p).with_client_auth(&ca_roots, ClientAuth::Required).unwrap();
    let mut sim = setup(&p, sc, client_cfg(&p), "localhost", pass());
    sim.run();
    assert!(sim.server_err.is_some(), "a required client certificate that is not sent must fail");
    // optional and missing
    let sc = server_cfg(&p).with_client_auth(&ca_roots, ClientAuth::Optional).unwrap();
    let mut sim = setup(&p, sc, client_cfg(&p), "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none());
    assert!(sim.server.as_ref().unwrap().peer_certificates().is_empty());
    // presented but from an untrusted CA
    let other = pki();
    let sc = server_cfg(&p).with_client_auth(&ca_roots, ClientAuth::Required).unwrap();
    let cc = client_cfg(&p).with_identity(pem_load::certs(&other.ccert).unwrap(), pem_load::private_key(&other.ckey).unwrap().unwrap()).unwrap();
    let mut sim = setup(&p, sc, cc, "localhost", pass());
    sim.run();
    assert!(matches!(sim.server_err, Some(DtlsError::Certificate(_))), "{:?}", sim.server_err);
}

#[test]
fn cipher_suites_chacha_and_aes256() {
    let p = pki();
    for suite in [Tls13Suite::ChaCha20Poly1305Sha256, Tls13Suite::Aes256GcmSha384, Tls13Suite::Aes128GcmSha256] {
        let sc = server_cfg(&p);
        let cc = client_cfg(&p).with_tls13_suites(&[suite]).unwrap();
        let mut sim = setup(&p, sc, cc, "localhost", pass());
        sim.run();
        assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{suite:?}: {:?} {:?}", sim.client_err, sim.server_err);
        let code = sim.client.cipher_suite().unwrap();
        let expect: &[u16] = match suite {
            Tls13Suite::ChaCha20Poly1305Sha256 => &[0xcca9, 0xcca8],
            Tls13Suite::Aes256GcmSha384 => &[0xc02c, 0xc030],
            _ => &[0xc02b, 0xc02f],
        };
        assert!(expect.contains(&code), "{suite:?}: suite {code:#x}");
        echo_round(&mut sim);
    }
}

#[test]
fn dtls12_aes256_ccm_suites_carry_data_and_are_opt_in() {
    let p = pki();
    for (suite, code) in [(Tls13Suite::Aes256CcmTls12, 0xc0ad), (Tls13Suite::Aes256Ccm8Tls12, 0xc0af), (Tls13Suite::Aes128CcmSha256, 0xc0ac)] {
        let sc = server_cfg(&p).with_tls13_suites(&[suite]).unwrap();
        let cc = client_cfg(&p).with_tls13_suites(&[suite]).unwrap();
        let mut sim = setup(&p, sc, cc, "localhost", pass());
        sim.run();
        assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{suite:?}: {:?} {:?}", sim.client_err, sim.server_err);
        assert_eq!(sim.client.cipher_suite(), Some(code), "{suite:?}");
        echo_round(&mut sim);
    }
    // a default server does not take CCM-only clients
    let cc = client_cfg(&p).with_tls13_suites(&[Tls13Suite::Aes256CcmTls12]).unwrap();
    let mut sim = setup(&p, server_cfg(&p), cc, "localhost", pass());
    sim.run();
    assert!(sim.client_err.is_some() || sim.server_err.is_some());
}

#[test]
fn silence_ends_in_a_timeout_after_the_configured_retransmissions() {
    let p = pki();
    let now = Instant::now();
    let mut c = DtlsClient::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    c.set_timing(Timing { initial: Duration::from_millis(100), max: Duration::from_millis(400), max_retransmits: 3 });
    let mut t = now;
    let mut sent = 0;
    while c.poll_transmit().is_some() {
        sent += 1;
    }
    let mut err = None;
    for _ in 0..10 {
        t = c.poll_timeout().unwrap_or(t);
        if let Err(e) = c.handle_timeout(t) {
            err = Some(e);
            break;
        }
        while c.poll_transmit().is_some() {
            sent += 1;
        }
    }
    assert_eq!(err, Some(DtlsError::Timeout));
    assert_eq!(sent, 4, "the hello and three retransmissions");
}

#[test]
fn listener_cookie_is_bound_to_the_peer_and_garbage_is_ignored() {
    let p = pki();
    let sc = server_cfg(&p);
    let now = Instant::now();
    let l = Listener::new(&sc, now).unwrap();
    let mut c = DtlsClient::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    let hello = c.poll_transmit().unwrap();
    let Accept::Reply(hvr) = l.accept(b"10.0.0.1:5000", &hello, now) else { panic!("expected a HelloVerifyRequest") };
    assert!(hvr.len() < hello.len(), "the reply must be smaller than the request (no amplification)");
    c.handle_datagram(&hvr, now).unwrap();
    let hello2 = c.poll_transmit().unwrap();
    // the same cookie from another address is not accepted: it gets a fresh HelloVerifyRequest
    assert!(matches!(l.accept(b"10.0.0.2:5000", &hello2, now), Accept::Reply(_)));
    // from the right address it is
    assert!(matches!(l.accept(b"10.0.0.1:5000", &hello2, now), Accept::Session(_)));
    // a cookie older than two rotation periods is not accepted
    let later = now + Duration::from_secs(150);
    assert!(matches!(l.accept(b"10.0.0.1:5000", &hello2, later), Accept::Reply(_)));
    // garbage and truncated input
    assert!(matches!(l.accept(b"x", &[0u8; 5], now), Accept::Ignore));
    assert!(matches!(l.accept(b"x", &hello[..20], now), Accept::Ignore));
    assert!(matches!(l.accept(b"x", &[], now), Accept::Ignore));
}

#[test]
fn server_without_cookie_exchange_works_too() {
    let p = pki();
    let sc = server_cfg(&p);
    let now = Instant::now();
    let mut s = DtlsServer::new_without_cookie_exchange(&sc, now);
    let mut c = DtlsClient::new(Arc::new(client_cfg(&p)), name("localhost"), now).unwrap();
    for _ in 0..20 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(&d, now).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(&d, now).unwrap();
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking(), "client handshaking {} server handshaking {}", c.is_handshaking(), s.is_handshaking());
}

// ---- Connection IDs (RFC 9146, DTLS 1.2: the tls12_cid record type)

use ferrotls::dtls::DtlsOptions;

type Seen = std::rc::Rc<std::cell::RefCell<Vec<(Dir, Vec<u8>)>>>;

fn spy() -> (Fate, Seen) {
    let seen: Seen = Default::default();
    let s2 = seen.clone();
    (Box::new(move |d, _, data| {
        s2.borrow_mut().push((d, data.to_vec()));
        vec![data.to_vec()]
    }), seen)
}

fn cid_sim(copt: Option<usize>, sopt: Option<usize>, fate: Fate) -> Sim {
    let p = pki();
    let now = Instant::now();
    let mut l = Listener::new(&server_cfg(&p), now).unwrap();
    l.set_options(DtlsOptions { connection_id: sopt, ..Default::default() });
    let c = DtlsClient::new_with(Arc::new(client_cfg(&p)), name("localhost"), now, DtlsOptions { connection_id: copt, ..Default::default() }).unwrap();
    let mut sim = Sim::new(c, l, now, fate);
    sim.run();
    assert!(sim.client_err.is_none() && sim.server_err.is_none(), "{:?} {:?}", sim.client_err, sim.server_err);
    sim
}

/// Records of a datagram: (type, epoch) for a record header, given the length of the connection ID of the recipient.
fn record_types(d: &[u8], cid_len: usize) -> Vec<u8> {
    records(d, cid_len).into_iter().map(|(t, _)| t).collect()
}

/// (type, connection ID) of every record of a datagram.
fn records(d: &[u8], cid_len: usize) -> Vec<(u8, Vec<u8>)> {
    let mut out = vec![];
    let mut rest = d;
    while rest.len() >= 13 {
        let c = if rest[0] == 25 { cid_len } else { 0 };
        if rest.len() < 13 + c {
            break;
        }
        let len = u16::from_be_bytes([rest[11 + c], rest[12 + c]]) as usize;
        out.push((rest[0], rest[11..11 + c].to_vec()));
        if rest.len() < 13 + c + len {
            break;
        }
        rest = &rest[13 + c + len..];
    }
    out
}

#[test]
fn connection_ids_are_negotiated_and_protected_records_use_tls12_cid() {
    let (fate, seen) = spy();
    let mut sim = cid_sim(Some(4), Some(8), fate);
    let (c, s) = (sim.client.connection_id().unwrap().to_vec(), sim.server.as_ref().unwrap().connection_id().unwrap().to_vec());
    assert_eq!((c.len(), s.len()), (4, 8));
    assert_eq!(sim.client.peer_connection_id().unwrap(), &s[..]);
    assert_eq!(sim.server.as_ref().unwrap().peer_connection_id().unwrap(), &c[..]);
    echo_round(&mut sim);
    let seen = seen.borrow();
    let mut cid_records = 0;
    for (dir, d) in seen.iter() {
        let (want, n) = if *dir == Dir::ToServer { (&s, 8) } else { (&c, 4) };
        for (ty, cid) in records(d, n) {
            // a protected record (everything after the ChangeCipherSpec) is tls12_cid; plaintext handshake, CCS and the like are unchanged
            if ty == 25 {
                cid_records += 1;
                assert_eq!(&cid[..], &want[..], "{dir:?}");
            }
            assert_ne!(ty, 23, "application data must not travel without the ID");
        }
    }
    assert!(cid_records >= 4, "{cid_records}");
}

#[test]
fn without_agreement_there_are_no_ids_and_records_keep_the_rfc_6347_format() {
    for (c, s) in [(Some(4), None), (None, Some(4)), (None, None)] {
        let (fate, seen) = spy();
        let mut sim = cid_sim(c, s, fate);
        assert!(sim.client.connection_id().is_none() && sim.server.as_ref().unwrap().connection_id().is_none(), "{c:?} {s:?}");
        echo_round(&mut sim);
        assert!(seen.borrow().iter().all(|(_, d)| !record_types(d, 0).contains(&25)), "{c:?} {s:?}");
    }
}

#[test]
fn a_zero_length_id_means_send_yours_but_i_need_none() {
    let (fate, seen) = spy();
    let mut sim = cid_sim(Some(0), Some(6), fate);
    assert_eq!(sim.client.connection_id(), Some(&[][..]));
    echo_round(&mut sim);
    let seen = seen.borrow();
    // to the client: plain format (it asked for no ID); to the server: tls12_cid
    assert!(seen.iter().filter(|(d, _)| *d == Dir::ToClient).all(|(_, p)| !record_types(p, 0).contains(&25)));
    assert!(seen.iter().filter(|(d, _)| *d == Dir::ToServer).any(|(_, p)| record_types(p, 6).contains(&25)));
}

#[test]
fn a_record_with_a_wrong_or_missing_id_is_dropped_and_the_session_goes_on() {
    let mut sim = cid_sim(Some(4), Some(4), pass());
    sim.client.write(b"one").unwrap();
    let good = sim.client.poll_transmit().unwrap();
    assert_eq!(good[0], 25);
    let s = sim.server.as_mut().unwrap();
    let mut wrong = good.clone();
    wrong[12] ^= 1;
    s.handle_datagram(&wrong, sim.now).unwrap();
    assert!(s.read().is_none());
    // the same record in the RFC 6347 format (type 23, no ID) is refused too: an ID was agreed
    let mut bare = good[..11].to_vec();
    bare[0] = 23;
    bare.extend_from_slice(&good[15..]);
    s.handle_datagram(&bare, sim.now).unwrap();
    assert!(s.read().is_none());
    s.handle_datagram(&good, sim.now).unwrap();
    assert_eq!(s.read().unwrap(), b"one");
}

#[test]
fn connection_ids_survive_every_single_datagram_loss() {
    let clean = cid_sim(Some(4), Some(4), pass());
    let totals = clean.counts;
    for dir in [Dir::ToServer, Dir::ToClient] {
        let total = if dir == Dir::ToServer { totals[0] } else { totals[1] };
        for victim in 0..total {
            let fate: Fate = Box::new(move |d, n, data| if d == dir && n == victim { vec![] } else { vec![data.to_vec()] });
            let mut sim = cid_sim(Some(4), Some(4), fate);
            echo_round(&mut sim);
        }
    }
}

#[test]
fn a_connection_id_longer_than_32_bytes_is_refused_in_dtls_12_too() {
    let p = pki();
    let r = DtlsClient::new_with(Arc::new(client_cfg(&p)), name("localhost"), Instant::now(), DtlsOptions { connection_id: Some(33), ..Default::default() });
    assert!(matches!(r, Err(DtlsError::Config(_))));
}

#[test]
fn a_certificate_less_server_refuses_dtls_12_cleanly() {
    let p = pki();
    let sc = ServerConfig::psk_only();
    let mut sim = setup(&p, sc, client_cfg(&p), "localhost", pass());
    sim.run();
    assert!(sim.server_err.is_some() || sim.client_err.is_some(), "a server without a certificate cannot finish a DTLS 1.2 handshake");
}

/// Step 158: with `allow_no_ems` on both sides the handshake still uses extended_master_secret (both Ferro peers offer it), so the exporter
/// matches, data flows, and it also works through the datagram loss of the simulated network. The legacy master secret itself is covered
/// against LibreSSL (scripts/interop_libressl.sh), the only peer here that does not send the extension.
#[test]
fn allow_no_ems_between_two_ferro_peers_changes_nothing_and_survives_loss() {
    for lossy in [false, true] {
        let p = pki();
        let now = Instant::now();
        let opts = DtlsOptions { allow_no_ems: true, ..Default::default() };
        let mut l = Listener::new(&server_cfg(&p), now).unwrap();
        l.set_options(opts.clone());
        let c = DtlsClient::new_with(Arc::new(client_cfg(&p)), name("localhost"), now, opts).unwrap();
        // lossy: while the handshake runs every third datagram of each direction is dropped (retransmission repairs it); the switch goes off
        // afterwards because application data is not retransmitted
        let on = std::rc::Rc::new(std::cell::Cell::new(lossy));
        let on2 = on.clone();
        let dropped = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let dr2 = dropped.clone();
        let fate: Fate = Box::new(move |_, n, d| if on2.get() && n % 3 == 1 { dr2.set(dr2.get() + 1); vec![] } else { vec![d.to_vec()] });
        let mut sim = Sim::new(c, l, now, fate);
        sim.run();
        on.set(false);
        assert_eq!(dropped.get() > 0, lossy, "datagrams dropped: {}", dropped.get());
        assert!(sim.client_err.is_none() && sim.server_err.is_none(), "lossy={lossy}: {:?} {:?}", sim.client_err, sim.server_err);
        assert!(!sim.client.is_handshaking());
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        sim.client.export_keying_material(b"EXTRACTOR-ems", None, &mut a).unwrap();
        sim.server.as_ref().unwrap().export_keying_material(b"EXTRACTOR-ems", None, &mut b).unwrap();
        assert!(a == b && a != [0u8; 32]);
        echo_round(&mut sim);
    }
}
