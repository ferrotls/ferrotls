//! The QUIC TLS hook (RFC 9001) driven in memory: a client and a server exchange CRYPTO data per level, and both sides'
//! secrets must agree.

use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::quic::handshake::{ClientParams, ServerParams};
use ferrotls::quic::secrets::PacketKeys;
use ferrotls::quic::{Direction, Event, Level, QuicTls, Suite};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::sync::Arc;

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki() -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("quic test CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn roots(p: &Pki) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    r
}

fn server_cfg(p: &Pki, alpn: &[&[u8]]) -> Arc<ServerConfig> {
    let mut c = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    if !alpn.is_empty() {
        c = c.with_alpn(alpn).unwrap();
    }
    Arc::new(c.with_session_tickets(None).unwrap())
}

fn client_cfg(p: &Pki, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut c = ClientConfig::new(&roots(p)).unwrap().tls13_only();
    if !alpn.is_empty() {
        c = c.with_alpn(alpn).unwrap();
    }
    Arc::new(c)
}

fn name() -> PeerName<'static> {
    PeerName::try_from("localhost".to_string()).unwrap()
}

#[derive(Default, Debug)]
struct Got {
    secrets: Vec<(Level, Direction, Suite, Vec<u8>)>,
    complete: bool,
    early_rejected: bool,
}

fn drain(t: &mut QuicTls, got: &mut Got) -> Vec<(Level, Vec<u8>)> {
    while let Some(ev) = t.poll_event() {
        match ev {
            Event::Secret { level, direction, suite, secret } => got.secrets.push((level, direction, suite, secret.as_slice().to_vec())),
            Event::HandshakeComplete => got.complete = true,
            Event::EarlyDataRejected => got.early_rejected = true,
        }
    }
    t.take_handshake_data()
}

/// Runs both sides to completion or failure; returns (client got, server got, client result, server result).
fn run(c: &mut QuicTls, s: &mut QuicTls) -> (Got, Got, Result<(), String>, Result<(), String>) {
    let (mut cg, mut sg) = (Got::default(), Got::default());
    let (mut cr, mut sr) = (Ok(()), Ok(()));
    for _ in 0..20 {
        if cr.is_ok() {
            cr = c.advance().map_err(|e| e.to_string());
        }
        let co = drain(c, &mut cg);
        for (l, d) in co {
            if sr.is_ok() {
                sr = s.read_handshake(l, &d).map_err(|e| e.to_string());
            }
        }
        if sr.is_ok() {
            sr = s.advance().map_err(|e| e.to_string());
        }
        let so = drain(s, &mut sg);
        for (l, d) in so {
            if cr.is_ok() {
                cr = c.read_handshake(l, &d).map_err(|e| e.to_string());
            }
        }
        if cr.is_err() || sr.is_err() || (c.is_complete() && s.is_complete() && co_empty(c, s)) {
            break;
        }
    }
    if cr.is_ok() {
        cr = c.advance().map_err(|e| e.to_string());
        drain(c, &mut cg);
    }
    (cg, sg, cr, sr)
}

fn co_empty(_: &QuicTls, _: &QuicTls) -> bool {
    true
}

fn pair(p: &Pki, calpn: &[&[u8]], salpn: &[&[u8]]) -> (QuicTls, QuicTls) {
    let c = QuicTls::client(ClientParams { config: client_cfg(p, calpn), server_name: name(), early_data: false }, b"\x01\x02\xaa\xbb".to_vec());
    let s = QuicTls::server(ServerParams { config: server_cfg(p, salpn) }, b"\x04\x01\xcc".to_vec());
    (c.unwrap(), s.unwrap())
}

fn find(g: &Got, l: Level, d: Direction) -> Vec<u8> {
    g.secrets.iter().find(|x| x.0 == l && x.1 == d).unwrap_or_else(|| panic!("no secret {l:?} {d:?}")).3.clone()
}

#[test]
fn handshake_agrees_on_secrets_alpn_and_transport_parameters() {
    let p = pki();
    let (mut c, mut s) = pair(&p, &[b"h3", b"hq-interop"], &[b"hq-interop"]);
    let (cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert!(cg.complete && sg.complete);
    assert!(c.is_complete() && s.is_complete());
    for l in [Level::Handshake, Level::OneRtt] {
        assert_eq!(find(&cg, l, Direction::Read), find(&sg, l, Direction::Write), "{l:?} server->client");
        assert_eq!(find(&cg, l, Direction::Write), find(&sg, l, Direction::Read), "{l:?} client->server");
        assert_ne!(find(&cg, l, Direction::Read), find(&cg, l, Direction::Write));
    }
    assert_ne!(find(&cg, Level::Handshake, Direction::Read), find(&cg, Level::OneRtt, Direction::Read));
    assert_eq!(c.alpn_protocol(), Some(&b"hq-interop"[..]));
    assert_eq!(s.alpn_protocol(), Some(&b"hq-interop"[..]));
    assert_eq!(c.peer_transport_parameters().as_deref(), Some(&b"\x04\x01\xcc"[..]));
    assert_eq!(s.peer_transport_parameters().as_deref(), Some(&b"\x01\x02\xaa\xbb"[..]));
    assert_eq!(s.server_name(), Some("localhost"));
    assert!(!c.peer_certificates().is_empty());
    // both ends derive the same packet keys from agreeing secrets
    let suite = cg.secrets[0].2;
    let ts = ferrotls::quic::TrafficSecret::from_slice(&find(&cg, Level::OneRtt, Direction::Write)).unwrap();
    let ts2 = ferrotls::quic::TrafficSecret::from_slice(&find(&sg, Level::OneRtt, Direction::Read)).unwrap();
    assert_eq!(PacketKeys::derive(suite, &ts).key, PacketKeys::derive(suite, &ts2).key);
    // exporters agree
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.export_keying_material(b"EXPORTER-test", None, &mut a).unwrap();
    s.export_keying_material(b"EXPORTER-test", None, &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn handshake_flights_travel_at_the_right_levels() {
    let p = pki();
    let (mut c, mut s) = pair(&p, &[b"h3"], &[b"h3"]);
    c.advance().unwrap();
    let ch = c.take_handshake_data();
    assert_eq!(ch.len(), 1);
    assert_eq!(ch[0].0, Level::Initial);
    assert_eq!(ch[0].1[0], 1, "ClientHello");
    // no compatibility-mode session id, no CCS
    assert_eq!(ch[0].1[4 + 2 + 32], 0, "legacy_session_id is empty");
    s.read_handshake(Level::Initial, &ch[0].1).unwrap();
    s.advance().unwrap();
    let out = s.take_handshake_data();
    assert_eq!(out[0].0, Level::Initial);
    assert_eq!(out[0].1[0], 2, "ServerHello");
    assert!(out[1..].iter().all(|(l, _)| *l == Level::Handshake), "{:?}", out.iter().map(|x| x.0).collect::<Vec<_>>());
}

#[test]
fn no_alpn_is_refused_with_no_application_protocol() {
    let p = pki();
    // client config without ALPN cannot even start
    let c = QuicTls::client(ClientParams { config: client_cfg(&p, &[]), server_name: name(), early_data: false }, vec![]).unwrap();
    let mut c = c;
    assert!(c.advance().is_err());
    // server without ALPN
    let (mut c, mut s) = pair(&p, &[b"h3"], &[]);
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(sr.is_err(), "{sr:?} {cr:?}");
    assert_eq!(s.alert().map(|a| a.0), Some(120));
    assert_eq!(s.alert().unwrap().quic_error_code(), 0x0100 + 120);
    // no protocol in common
    let (mut c, mut s) = pair(&p, &[b"h3"], &[b"other"]);
    let (_, _, _, sr) = run(&mut c, &mut s);
    assert!(sr.is_err());
    assert_eq!(s.alert().map(|a| a.0), Some(120));
}

#[test]
fn a_client_hello_without_transport_parameters_is_missing_extension() {
    // an ordinary TLS client hello (no 0x39, a session id) reaches a QUIC server
    let p = pki();
    let mut cc = ferrotls::api::ClientSession::new(client_cfg(&p, &[b"h3"]), name()).unwrap();
    let mut rec = Vec::new();
    cc.send_to(&mut rec).unwrap();
    // strip the 5-byte record header: the handshake message
    let msg = rec[5..].to_vec();
    let mut s = QuicTls::server(ServerParams { config: server_cfg(&p, &[b"h3"]) }, vec![]).unwrap();
    s.read_handshake(Level::Initial, &msg).unwrap();
    assert!(s.advance().is_err());
    assert!(matches!(s.alert().map(|a| a.0), Some(109) | Some(47)), "{:?}", s.alert());
}

#[test]
fn data_at_a_finished_level_is_refused() {
    let p = pki();
    let (mut c, mut s) = pair(&p, &[b"h3"], &[b"h3"]);
    let mut cg = Got::default();
    let mut sg = Got::default();
    c.advance().unwrap();
    for (l, d) in drain(&mut c, &mut cg) {
        s.read_handshake(l, &d).unwrap();
    }
    s.advance().unwrap();
    let out = drain(&mut s, &mut sg);
    for (l, d) in out {
        c.read_handshake(l, &d).unwrap();
    }
    c.advance().unwrap();
    // the client now reads at the handshake level or higher: Initial data is a violation
    assert!(c.read_handshake(Level::Initial, &[2, 0, 0, 0]).is_err());
    assert!(c.is_failed());
    assert_eq!(c.alert().map(|a| a.0), Some(10));
}

#[test]
fn resumption_over_quic_without_early_data() {
    let p = pki();
    let ccfg = client_cfg(&p, &[b"h3"]);
    let scfg = server_cfg(&p, &[b"h3"]);
    for round in 0..2 {
        let mut c = QuicTls::client(ClientParams { config: ccfg.clone(), server_name: name(), early_data: false }, vec![1, 0]).unwrap();
        let mut s = QuicTls::server(ServerParams { config: scfg.clone() }, vec![2, 0]).unwrap();
        let (_, sg, cr, sr) = run(&mut c, &mut s);
        assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
        assert!(sg.complete);
        assert_eq!(c.resumed(), round == 1, "round {round}");
    }
}

#[test]
fn hello_retry_request_over_quic_keeps_levels_and_agrees() {
    let p = pki();
    let sc = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap())
        .unwrap()
        .with_alpn(&[b"h3"])
        .unwrap()
        .with_groups(&[ferrotls::api::KeyExchangeGroup::Secp256r1])
        .unwrap();
    let mut c = QuicTls::client(ClientParams { config: client_cfg(&p, &[b"h3"]), server_name: name(), early_data: false }, vec![1, 0]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: Arc::new(sc) }, vec![2, 0]).unwrap();
    let (cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert_eq!(find(&cg, Level::OneRtt, Direction::Write), find(&sg, Level::OneRtt, Direction::Read));
    assert_eq!(s.peer_transport_parameters().as_deref(), Some(&[1u8, 0][..]));
}

#[test]
fn key_update_and_ccs_are_not_used_over_quic() {
    // a post-handshake KeyUpdate at the 1-RTT level is an unexpected message (RFC 9001 section 6)
    let p = pki();
    let (mut c, mut s) = pair(&p, &[b"h3"], &[b"h3"]);
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok());
    let err = c.read_handshake(Level::OneRtt, &[24, 0, 0, 1, 0]);
    assert!(err.is_err());
    assert_eq!(c.alert().map(|a| a.0), Some(10));
}

#[test]
fn ordinary_tls_is_unchanged_by_the_hook_types() {
    // an ordinary session has no QUIC state: a full TLS handshake still produces records, not CRYPTO levels
    let p = pki();
    let mut cc = ferrotls::api::ClientSession::new(client_cfg(&p, &[b"h3"]), name()).unwrap();
    let mut rec = Vec::new();
    cc.send_to(&mut rec).unwrap();
    assert_eq!(rec[0], 22, "a TLS record");
    assert_eq!(rec[5], 1);
    assert!(rec[5 + 4 + 2 + 32] == 32, "compatibility-mode session id is still sent by ordinary TLS");
}

fn ech_pair(p: &Pki, public: bool) -> (QuicTls, QuicTls) {
    let (cfg, sk) = ferrotls::api::generate_ech_config("public.example", 7, 32).unwrap();
    let list = ferrotls::api::ech_config_list(&[&cfg]);
    let sc = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap())
        .unwrap()
        .with_alpn(&[b"h3"])
        .unwrap()
        .with_ech(&[(cfg, sk.to_vec(), true)])
        .unwrap();
    let mut cc = ClientConfig::new(&roots(p)).unwrap().tls13_only().with_alpn(&[b"h3"]).unwrap();
    cc = if public { cc.with_ech(&list).unwrap() } else { cc.with_ech_grease() };
    (
        QuicTls::client(ClientParams { config: Arc::new(cc), server_name: name(), early_data: false }, vec![1, 2, 0xaa, 0xbb]).unwrap(),
        QuicTls::server(ServerParams { config: Arc::new(sc) }, vec![4, 1, 0xcc]).unwrap(),
    )
}

#[test]
fn ech_over_quic_is_accepted_and_carries_transport_parameters_in_the_inner_hello() {
    let p = pki();
    let (mut c, mut s) = ech_pair(&p, true);
    let (cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert_eq!(find(&cg, Level::OneRtt, Direction::Write), find(&sg, Level::OneRtt, Direction::Read));
    assert_eq!(s.server_name(), Some("localhost"), "the server saw the inner name");
    assert_eq!(s.peer_transport_parameters().as_deref(), Some(&b"\x01\x02\xaa\xbb"[..]));
    assert_eq!(c.peer_transport_parameters().as_deref(), Some(&b"\x04\x01\xcc"[..]));
}

#[test]
fn ech_grease_over_quic_does_not_break_the_handshake() {
    let p = pki();
    let (mut c, mut s) = ech_pair(&p, false);
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
}

const TKEY: [u8; 32] = [7; 32];

fn early_server_cfg(p: &Pki, early: bool) -> Arc<ServerConfig> {
    let c = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap())
        .unwrap()
        .with_alpn(&[b"h3"])
        .unwrap()
        .with_session_ticket_keys(&TKEY, None, Some(600))
        .unwrap();
    Arc::new(if early { c.with_early_data(1).unwrap() } else { c })
}

#[test]
fn zero_rtt_over_quic_reports_early_secrets_and_no_end_of_early_data() {
    let p = pki();
    let ccfg = client_cfg(&p, &[b"h3"]);
    let scfg = early_server_cfg(&p, true);
    // connection 1: a full handshake that yields a ticket
    let mut c = QuicTls::client(ClientParams { config: ccfg.clone(), server_name: name(), early_data: true }, vec![1, 0]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: scfg.clone() }, vec![2, 0]).unwrap();
    let (cg, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok());
    assert!(cg.secrets.iter().all(|x| x.0 != Level::ZeroRtt), "no ticket yet: no early secret");
    // connection 2: resumption with early data
    let mut c = QuicTls::client(ClientParams { config: ccfg.clone(), server_name: name(), early_data: true }, vec![1, 0]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: scfg.clone() }, vec![2, 0]).unwrap();
    let (cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert!(c.resumed() && s.resumed());
    let cw = cg.secrets.iter().find(|x| x.0 == Level::ZeroRtt && x.1 == Direction::Write).expect("client early write secret");
    let sr_ = sg.secrets.iter().find(|x| x.0 == Level::ZeroRtt && x.1 == Direction::Read).expect("server early read secret");
    assert_eq!(cw.3, sr_.3);
    assert_ne!(cw.3, find(&cg, Level::OneRtt, Direction::Write), "the early secret is not the 1-RTT secret");
    assert!(!cg.early_rejected);
    assert_eq!(c.early_data_accepted(), Some(true));
    assert_eq!(s.early_data_accepted(), Some(true));
    // 1-RTT secrets still agree
    assert_eq!(find(&cg, Level::OneRtt, Direction::Write), find(&sg, Level::OneRtt, Direction::Read));
    // 0-RTT packets carry no CRYPTO data
    assert!(c.read_handshake(Level::ZeroRtt, &[1]).is_err());
}

#[test]
fn zero_rtt_over_quic_refused_by_the_server_is_reported_to_the_client() {
    let p = pki();
    let ccfg = client_cfg(&p, &[b"h3"]);
    let mut c = QuicTls::client(ClientParams { config: ccfg.clone(), server_name: name(), early_data: true }, vec![1, 0]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: early_server_cfg(&p, true) }, vec![2, 0]).unwrap();
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok());
    // the same ticket key, but this server does not accept early data
    let mut c = QuicTls::client(ClientParams { config: ccfg.clone(), server_name: name(), early_data: true }, vec![1, 0]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: early_server_cfg(&p, false) }, vec![2, 0]).unwrap();
    let (_cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert!(c.resumed());
    assert!(sg.secrets.iter().all(|x| x.0 != Level::ZeroRtt));
    assert_eq!(c.early_data_accepted(), Some(false));
}

#[test]
fn a_client_that_did_not_ask_for_early_data_never_offers_it() {
    let p = pki();
    let ccfg = client_cfg(&p, &[b"h3"]);
    let scfg = early_server_cfg(&p, true);
    for _ in 0..2 {
        let mut c = QuicTls::client(ClientParams { config: ccfg.clone(), server_name: name(), early_data: false }, vec![1, 0]).unwrap();
        let mut s = QuicTls::server(ServerParams { config: scfg.clone() }, vec![2, 0]).unwrap();
        let (cg, sg, cr, sr) = run(&mut c, &mut s);
        assert!(cr.is_ok() && sr.is_ok());
        assert!(cg.secrets.iter().chain(sg.secrets.iter()).all(|x| x.0 != Level::ZeroRtt));
    }
}

// ---- external PSK over QUIC (Step 109) ----

use ferrotls::api::{PskHash, PskKeyExchange};

const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

fn psk_server(alpn: &[&[u8]], ke: Option<PskKeyExchange>) -> Arc<ServerConfig> {
    let c = ServerConfig::psk_only().with_alpn(alpn).unwrap();
    Arc::new(match ke {
        None => c.with_external_psk(b"quic-id", PSK, PskHash::Sha256).unwrap(),
        Some(m) => c.with_external_psk_ke(b"quic-id", PSK, PskHash::Sha256, m).unwrap(),
    })
}
fn psk_client(alpn: &[&[u8]], secret: &[u8], ke: Option<PskKeyExchange>) -> Arc<ClientConfig> {
    let c = ClientConfig::psk_only().tls13_only().with_alpn(alpn).unwrap();
    Arc::new(match ke {
        None => c.with_external_psk(b"quic-id", secret, PskHash::Sha256).unwrap(),
        Some(m) => c.with_external_psk_ke(b"quic-id", secret, PskHash::Sha256, m).unwrap(),
    })
}
fn psk_pair(s: Arc<ServerConfig>, c: Arc<ClientConfig>) -> (QuicTls, QuicTls) {
    let c = QuicTls::client(ClientParams { config: c, server_name: name(), early_data: false }, b"\x01\x02\xaa\xbb".to_vec()).unwrap();
    let s = QuicTls::server(ServerParams { config: s }, b"\x04\x01\xcc".to_vec()).unwrap();
    (c, s)
}

#[test]
fn external_psk_over_quic_agrees_without_certificates() {
    let (mut c, mut s) = psk_pair(psk_server(&[b"hq-interop"], None), psk_client(&[b"hq-interop"], PSK, None));
    let (cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert!(cg.complete && sg.complete);
    for l in [Level::Handshake, Level::OneRtt] {
        assert_eq!(find(&cg, l, Direction::Read), find(&sg, l, Direction::Write));
        assert_eq!(find(&cg, l, Direction::Write), find(&sg, l, Direction::Read));
    }
    assert!(c.peer_certificates().is_empty() && s.peer_certificates().is_empty());
    assert_eq!(c.alpn_protocol(), Some(&b"hq-interop"[..]));
    assert_eq!(c.peer_transport_parameters().as_deref(), Some(&b"\x04\x01\xcc"[..]));
    assert_eq!(s.peer_transport_parameters().as_deref(), Some(&b"\x01\x02\xaa\xbb"[..]));
    assert!(!c.resumed());
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.export_keying_material(b"EXPORTER-psk-quic", None, &mut a).unwrap();
    s.export_keying_material(b"EXPORTER-psk-quic", None, &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_wrong_psk_secret_fails_over_quic() {
    let (mut c, mut s) = psk_pair(psk_server(&[b"hq-interop"], None), psk_client(&[b"hq-interop"], b"ffffffffffffffffffffffffffffffff", None));
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_err() || sr.is_err(), "a wrong secret must not complete");
    eprintln!("wrong-secret result: client {cr:?} server {sr:?}");
    assert!(s.alert().is_some() || c.alert().is_some(), "an alert is available for CONNECTION_CLOSE");
    assert!(!(c.is_complete() && s.is_complete()));
}

#[test]
fn psk_over_quic_still_requires_alpn() {
    let (mut c, mut s) = psk_pair(psk_server(&[b"hq-interop"], None), psk_client(&[b"h3"], PSK, None));
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_err() || sr.is_err(), "no common ALPN: no_application_protocol");
}

#[test]
fn psk_ke_over_quic_agrees() {
    let (mut c, mut s) = psk_pair(psk_server(&[b"hq-interop"], Some(PskKeyExchange::DheOrKe)), psk_client(&[b"hq-interop"], PSK, Some(PskKeyExchange::KeOnly)));
    let (cg, sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert_eq!(find(&cg, Level::OneRtt, Direction::Read), find(&sg, Level::OneRtt, Direction::Write));
    assert_eq!(find(&cg, Level::OneRtt, Direction::Write), find(&sg, Level::OneRtt, Direction::Read));
}

#[test]
fn a_certificate_server_falls_back_when_the_psk_is_unknown_over_quic() {
    let p = pki();
    let s = Arc::new(ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap().with_alpn(&[b"hq-interop"]).unwrap().with_external_psk(b"someone-else", PSK, PskHash::Sha256).unwrap());
    let c = Arc::new(ClientConfig::new(&roots(&p)).unwrap().tls13_only().with_alpn(&[b"hq-interop"]).unwrap().with_external_psk(b"quic-id", PSK, PskHash::Sha256).unwrap());
    let (mut c, mut s) = psk_pair(s, c);
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert!(!c.peer_certificates().is_empty(), "certificate handshake instead");
}

#[test]
fn psk_over_quic_never_offers_early_data() {
    let c = QuicTls::client(ClientParams { config: psk_client(&[b"hq-interop"], PSK, None), server_name: name(), early_data: true }, b"\x01\x02\xaa\xbb".to_vec()).unwrap();
    let s = QuicTls::server(ServerParams { config: psk_server(&[b"hq-interop"], None) }, b"\x04\x01\xcc".to_vec()).unwrap();
    let (mut c, mut s) = (c, s);
    let (cg, _sg, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok(), "{cr:?} {sr:?}");
    assert!(!cg.secrets.iter().any(|x| x.0 == Level::ZeroRtt), "an external PSK carries no 0-RTT");
    assert_eq!(c.early_data_accepted(), Some(false));
}

#[test]
fn what_the_embedder_sees_after_each_kind_of_failure() {
    let p = pki();
    // data at a level that is not current yet is accepted and waits: no error, no alert, not failed
    let mut s = QuicTls::server(ServerParams { config: server_cfg(&p, &[b"h3"]) }, vec![]).unwrap();
    assert!(s.read_handshake(Level::Handshake, &[1, 0, 0, 0]).is_ok());
    assert!(s.advance().is_ok());
    assert!(s.alert().is_none() && !s.is_failed());
    // a message that is not a ClientHello: advance() errs, alert is 10 (unexpected_message), the connection is failed
    let mut s = QuicTls::server(ServerParams { config: server_cfg(&p, &[b"h3"]) }, vec![]).unwrap();
    assert!(s.read_handshake(Level::Initial, &[0xff, 0, 0, 1, 0]).is_ok());
    assert!(s.advance().is_err());
    assert_eq!(s.alert().map(|a| a.0), Some(10));
    assert_eq!(s.alert().unwrap().quic_error_code(), 0x010a);
    assert!(s.is_failed());
}

#[test]
fn every_error_that_provide_returns_by_itself_carries_an_alert() {
    let p = pki();
    let fresh = || QuicTls::server(ServerParams { config: server_cfg(&p, &[b"h3"]) }, vec![]).unwrap();
    // handshake data at the 0-RTT level: alert 10
    let mut s = fresh();
    assert!(s.read_handshake(Level::ZeroRtt, &[1]).is_err());
    assert_eq!(s.alert().map(|a| a.0), Some(10));
    assert!(s.is_failed());
    // later calls keep failing (the connection is dead)
    assert!(s.read_handshake(Level::Initial, &[]).is_err());
    assert!(s.advance().is_err());
    // too much unprocessed data: alert 80 (internal_error)
    let mut s = fresh();
    let chunk = vec![0u8; 100 * 1024];
    let mut err = None;
    for _ in 0..4 {
        if let Err(e) = s.read_handshake(Level::Handshake, &chunk) {
            err = Some(e);
            break;
        }
    }
    assert!(err.is_some(), "the pending-data cap is enforced");
    assert_eq!(s.alert().map(|a| a.0), Some(80));
    // handshake data at an old level after the handshake finished: alert 10
    let (mut c, mut s) = pair(&p, &[b"h3"], &[b"h3"]);
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok());
    assert!(s.read_handshake(Level::Handshake, &[1, 0, 0, 0]).is_err());
    assert_eq!(s.alert().map(|a| a.0), Some(10));
}

#[test]
fn advance_errors_what_alert_the_embedder_gets() {
    let p = pki();
    // 1. the client does not trust the server's CA: advance() fails on the client, alert() is bad_certificate-family
    let other = pki();
    let mut c = QuicTls::client(ClientParams { config: client_cfg(&other, &[b"h3"]), server_name: name(), early_data: false }, vec![]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: server_cfg(&p, &[b"h3"]) }, vec![]).unwrap();
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(sr.is_ok() && s.alert().is_none(), "the server only sees nothing wrong yet");
    assert!(cr.is_err());
    assert!(c.is_failed());
    assert_eq!(c.alert().map(|a| a.0), Some(42), "bad_certificate");
    // 2. wrong server name
    let mut c = QuicTls::client(ClientParams { config: client_cfg(&p, &[b"h3"]), server_name: PeerName::try_from("wrong.test".to_string()).unwrap(), early_data: false }, vec![]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: server_cfg(&p, &[b"h3"]) }, vec![]).unwrap();
    let (_, _, cr, _) = run(&mut c, &mut s);
    assert!(cr.is_err() && c.is_failed());
    assert_eq!(c.alert().map(|a| a.0), Some(42));
    // 3. after failure further calls keep failing
    assert!(c.advance().is_err());
}

#[test]
fn certificate_compression_works_inside_quic() {
    let p = pki();
    let sc = Arc::new(ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
        .with_alpn(&[b"h3"]).unwrap().with_session_tickets(None).unwrap().with_certificate_compression());
    let cc = Arc::new(ClientConfig::new(&roots(&p)).unwrap().tls13_only().with_alpn(&[b"h3"]).unwrap().offer_certificate_compression());
    let mut c = QuicTls::client(ClientParams { config: cc, server_name: name(), early_data: false }, b"\x01".to_vec()).unwrap();
    let mut s = QuicTls::server(ServerParams { config: sc }, b"\x04".to_vec()).unwrap();
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok());
    assert!(c.certificate_compressed() && s.certificate_compressed());
    // without the opt-in nothing changes
    let (mut c, mut s) = pair(&p, &[b"h3"], &[b"h3"]);
    let (_, _, cr, sr) = run(&mut c, &mut s);
    assert!(cr.is_ok() && sr.is_ok());
    assert!(!c.certificate_compressed() && !s.certificate_compressed());
}

#[test]
fn client_certificate_compression_works_inside_quic() {
    let p = pki();
    let sc = |on: bool| {
        let c = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
            .with_alpn(&[b"h3"]).unwrap().with_client_auth(&roots(&p), ferrotls::api::ClientAuth::Required).unwrap();
        Arc::new(if on { c.with_certificate_compression() } else { c })
    };
    let cc = |on: bool| {
        let c = ClientConfig::new(&roots(&p)).unwrap().tls13_only().with_alpn(&[b"h3"]).unwrap()
            .with_identity(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
        Arc::new(if on { c.offer_certificate_compression() } else { c })
    };
    for (server_on, client_on, want) in [(true, true, true), (true, false, false), (false, true, false), (false, false, false)] {
        let mut c = QuicTls::client(ClientParams { config: cc(client_on), server_name: name(), early_data: false }, b"\x01".to_vec()).unwrap();
        let mut s = QuicTls::server(ServerParams { config: sc(server_on) }, b"\x04".to_vec()).unwrap();
        let (_, _, cr, sr) = run(&mut c, &mut s);
        assert!(cr.is_ok() && sr.is_ok(), "server {server_on} client {client_on}");
        assert_eq!((c.client_certificate_compressed(), s.client_certificate_compressed()), (want, want), "server {server_on} client {client_on}");
    }
}
