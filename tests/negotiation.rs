//! Cipher suite and key-exchange group negotiation, including HelloRetryRequest, between FerroTLS endpoints, plus
//! hostile peers for the retry path (RFC 8446 sections 4.1.4, 4.2.8).

use ferrotls::tls::aead::Alg;
use ferrotls::tls::conn::{
    accept, connect, generate_identity, ClientConfig, ServerConfig, SessionInfo, TlsError,
};
use ferrotls::tls::handshake::{self as hs, alert, msg};
use ferrotls::tls::kx::{Ephemeral, Group};
use ferrotls::tls::record::{read_record, MAX_PLAINTEXT};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

const SUITES: [Alg; 3] = [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm];
const GROUPS: [Group; 3] = [Group::X25519, Group::Secp256r1, Group::Secp384r1];

struct Outcome {
    client: Result<SessionInfo, TlsError>,
    server: Result<SessionInfo, TlsError>,
}

/// One full handshake plus an echo and a key update in each direction.
fn run(server_suites: &[Alg], server_groups: &[Group], client_suites: &[Alg], client_groups: &[Group]) -> Outcome {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    scfg.set_suites(server_suites).unwrap();
    scfg.set_groups(server_groups).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut t = accept(s, &scfg)?;
        let info = t.info().clone();
        let mut buf = [0u8; 64];
        let n = t.read(&mut buf)?;
        t.write_all(&buf[..n])?;
        t.writer().key_update(true)?;
        t.write_all(b"after server key update")?;
        let n = t.read(&mut buf)?;
        assert_eq!(&buf[..n], b"after client key update");
        Ok(info)
    });
    let ccfg = ClientConfig::new(pin)
        .with_suites(client_suites)
        .with_groups(client_groups);
    let c = TcpStream::connect(addr).unwrap();
    let client = connect(c, &ccfg).and_then(|mut t| {
        let info = t.info().clone();
        t.write_all(b"hello")?;
        let mut buf = [0u8; 64];
        let n = t.read(&mut buf)?;
        assert_eq!(&buf[..n], b"hello");
        let n = t.read(&mut buf)?;
        assert_eq!(&buf[..n], b"after server key update");
        t.writer().key_update(true)?;
        t.write_all(b"after client key update")?;
        Ok(info)
    });
    let server = srv.join().unwrap();
    Outcome { client, server }
}

fn alert_of(e: &TlsError) -> Option<u8> {
    match e {
        TlsError::Protocol(p) => Some(p.alert),
        TlsError::Alert(a) => Some(*a),
        _ => None,
    }
}

#[test]
fn every_suite_and_group_works_alone_and_without_retry() {
    for suite in SUITES {
        for group in GROUPS {
            let o = run(&[suite], &[group], &[suite], &[group]);
            let (c, s) = (o.client.unwrap(), o.server.unwrap());
            for i in [&c, &s] {
                assert_eq!(i.cipher_suite(), Some(suite), "{suite:?}/{group:?}");
                assert_eq!(i.key_exchange_group(), Some(group), "{suite:?}/{group:?}");
                assert!(!i.used_hello_retry_request(), "{suite:?}/{group:?}: the first share was acceptable");
            }
        }
    }
}

#[test]
fn hello_retry_request_for_every_suite_and_group() {
    // the client sends a share for its first group (x25519 here); the server accepts only another one
    for suite in SUITES {
        for want in [Group::Secp256r1, Group::Secp384r1] {
            let o = run(&[suite], &[want], &[suite], &[Group::X25519, Group::Secp256r1, Group::Secp384r1]);
            let (c, s) = (o.client.unwrap(), o.server.unwrap());
            for i in [&c, &s] {
                assert!(i.used_hello_retry_request(), "{suite:?}/{want:?}");
                assert_eq!(i.key_exchange_group(), Some(want));
                assert_eq!(i.cipher_suite(), Some(suite));
            }
        }
    }
    // and the other way round: the client leads with a NIST curve, the server insists on x25519
    let o = run(&[Alg::Aes256Gcm], &[Group::X25519], &[Alg::Aes256Gcm], &[Group::Secp256r1, Group::X25519]);
    let (c, s) = (o.client.unwrap(), o.server.unwrap());
    assert!(c.used_hello_retry_request() && s.used_hello_retry_request());
    assert_eq!(c.key_exchange_group(), Some(Group::X25519));
}

#[test]
fn server_uses_a_share_the_client_already_sent_instead_of_retrying() {
    // the client sends x25519 only but also lists P-384; the server prefers P-384 yet accepts x25519
    let o = run(&SUITES, &[Group::Secp384r1, Group::X25519], &SUITES, &[Group::X25519, Group::Secp384r1]);
    let (c, s) = (o.client.unwrap(), o.server.unwrap());
    assert_eq!(c.key_exchange_group(), Some(Group::X25519));
    assert!(!c.used_hello_retry_request() && !s.used_hello_retry_request());
}

#[test]
fn suite_follows_the_servers_preference() {
    let o = run(&[Alg::Aes256Gcm, Alg::ChaCha20Poly1305], &Group::ALL, &SUITES, &Group::ALL);
    assert_eq!(o.client.unwrap().cipher_suite(), Some(Alg::Aes256Gcm));
    let o = run(&[Alg::Aes128Gcm, Alg::Aes256Gcm], &Group::ALL, &[Alg::Aes256Gcm, Alg::Aes128Gcm], &Group::ALL);
    assert_eq!(o.client.unwrap().cipher_suite(), Some(Alg::Aes128Gcm));
}

#[test]
fn nothing_in_common_is_a_handshake_failure() {
    let o = run(&SUITES, &[Group::Secp256r1], &SUITES, &[Group::X25519]);
    assert_eq!(alert_of(&o.server.unwrap_err()), Some(alert::HANDSHAKE_FAILURE));
    assert_eq!(alert_of(&o.client.unwrap_err()), Some(alert::HANDSHAKE_FAILURE));
    let o = run(&[Alg::Aes256Gcm], &Group::ALL, &[Alg::Aes128Gcm], &Group::ALL);
    assert_eq!(alert_of(&o.server.unwrap_err()), Some(alert::HANDSHAKE_FAILURE));
    assert_eq!(alert_of(&o.client.unwrap_err()), Some(alert::HANDSHAKE_FAILURE));
}

#[test]
fn empty_preference_lists_are_configuration_errors() {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let mut s = ServerConfig::from_pem(&cert, &key).unwrap();
    assert!(s.set_suites(&[]).is_err());
    assert!(s.set_groups(&[]).is_err());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let cfg = ClientConfig::new(pin).with_suites(&[]);
    assert!(matches!(connect(c, &cfg), Err(TlsError::Config(_))));
}

// ---------------------------------------------------------------------------------------------
// hostile peers on the retry path
// ---------------------------------------------------------------------------------------------

fn send_msg(s: &mut TcpStream, version: [u8; 2], m: &[u8]) {
    let mut rec = vec![22, version[0], version[1]];
    rec.extend((m.len() as u16).to_be_bytes());
    rec.extend(m);
    s.write_all(&rec).unwrap();
}

/// The next record's (type, payload).
fn next(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let (h, p) = read_record(s, MAX_PLAINTEXT).unwrap();
    (h[0], p)
}

/// Like `next`, but passes over the client's middlebox-compatibility ChangeCipherSpec (RFC 8446 appendix D.4).
fn next_skip_ccs(s: &mut TcpStream) -> (u8, Vec<u8>) {
    loop {
        let (ty, p) = next(s);
        if ty != 20 {
            return (ty, p);
        }
        assert_eq!(p, [1]);
    }
}

/// The alert description a plaintext fatal alert record carries.
fn expect_alert(s: &mut TcpStream) -> u8 {
    let (ty, p) = next(s);
    assert_eq!(ty, 21, "an alert record");
    assert_eq!(p[0], 2, "fatal");
    p[1]
}

/// A hostile server: reads the ClientHello, lets `act` answer, and returns the alert the client sent last.
fn hostile_server(act: impl FnOnce(&mut TcpStream, hs::ClientHello) + Send + 'static) -> u8 {
    let (_, _, pin) = generate_identity("ferro.test").unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let (ty, p) = next(&mut s);
        assert_eq!(ty, 22);
        let chi = hs::parse_client_hello(&p[4..]).unwrap();
        act(&mut s, chi);
        expect_alert(&mut s)
    });
    let c = TcpStream::connect(addr).unwrap();
    let e = connect(c, &ClientConfig::new(pin)).err().expect("the handshake must fail");
    let got = srv.join().unwrap();
    assert!(matches!(e, TlsError::Protocol(_)), "{e}");
    got
}

#[test]
fn client_refuses_a_retry_for_a_group_it_did_not_offer() {
    let a = hostile_server(|s, chi| {
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, chi.alg, 0x0100, None));
    });
    assert_eq!(a, alert::ILLEGAL_PARAMETER);
}

#[test]
fn client_refuses_a_retry_for_the_group_it_already_sent() {
    let a = hostile_server(|s, chi| {
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, chi.alg, hs::GROUP_X25519, None));
    });
    assert_eq!(a, alert::ILLEGAL_PARAMETER);
}

#[test]
fn client_refuses_a_second_retry() {
    // the default client offers x25519, P-256, P-384; ask for P-256, then again for P-384
    let a = hostile_server(|s, chi| {
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, chi.alg, hs::GROUP_SECP256R1, None));
        let (ty, _) = next_skip_ccs(s);
        assert_eq!(ty, 22, "the second ClientHello");
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, chi.alg, hs::GROUP_SECP384R1, None));
    });
    assert_eq!(a, alert::UNEXPECTED_MESSAGE);
}

#[test]
fn client_refuses_a_suite_change_after_the_retry() {
    let a = hostile_server(|s, chi| {
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, Alg::Aes128Gcm, hs::GROUP_SECP256R1, None));
        let (ty, _) = next_skip_ccs(s);
        assert_eq!(ty, 22);
        let e = Ephemeral::generate(Group::Secp256r1).unwrap();
        let sh = hs::server_hello_group(&[3; 32], &chi.session_id, hs::GROUP_SECP256R1, e.public(), Alg::Aes256Gcm);
        send_msg(s, [3, 3], &sh);
    });
    assert_eq!(a, alert::ILLEGAL_PARAMETER);
}

#[test]
fn client_refuses_an_invalid_server_share_after_the_retry() {
    let a = hostile_server(|s, chi| {
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, Alg::Aes128Gcm, hs::GROUP_SECP256R1, None));
        let (ty, _) = next_skip_ccs(s);
        assert_eq!(ty, 22);
        let mut off_curve = Ephemeral::generate(Group::Secp256r1).unwrap().public().to_vec();
        off_curve[64] ^= 1;
        let sh = hs::server_hello_group(&[3; 32], &chi.session_id, hs::GROUP_SECP256R1, &off_curve, Alg::Aes128Gcm);
        send_msg(s, [3, 3], &sh);
    });
    assert_eq!(a, alert::ILLEGAL_PARAMETER);
}

#[test]
fn second_client_hello_repeats_the_first_and_echoes_the_cookie() {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let a = hostile_server(move |s, chi| {
        send_msg(s, [3, 3], &hs::hello_retry_request(&chi.session_id, chi.alg, hs::GROUP_SECP384R1, Some(b"opaque-cookie")));
        let (ty, p) = next_skip_ccs(s);
        assert_eq!(ty, 22);
        let second = hs::parse_client_hello(&p[4..]).unwrap();
        tx.send((chi, second)).unwrap();
        // end the handshake with an unacceptable ServerHello so the client stops
        send_msg(s, [3, 3], &hs::server_hello_group(&[3; 32], &[], hs::GROUP_SECP256R1, &[4; 65], Alg::Aes128Gcm));
    });
    assert_eq!(a, alert::ILLEGAL_PARAMETER);
    let (first, second) = rx.recv().unwrap();
    assert!(second.same_request_as(&first), "everything but the key share must be repeated");
    assert_eq!(second.cookie.as_deref(), Some(&b"opaque-cookie"[..]));
    assert_eq!(second.shares.len(), 1);
    assert_eq!(second.shares[0].0, hs::GROUP_SECP384R1);
    assert_eq!(second.shares[0].1.len(), 97);
    // default preference: the hybrid first, plus an X25519 share so servers without it need no retry
    let codes: Vec<u16> = first.shares.iter().map(|s| s.0).collect();
    assert_eq!(codes, vec![0x11ec, hs::GROUP_X25519]);
}

// ---- a hostile client against a real server ----

fn params<'a>(random: &'a [u8; 32], shares: &'a [(u16, &'a [u8])]) -> hs::ClientHelloParams<'a> {
    hs::ClientHelloParams {
        psk_modes: &[],
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        random,
        session_id: &[],
        suites: &SUITES,
        groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1],
        shares,
        server_name: None,
        sig_algs: &[hs::SIG_ED25519],
        sig_algs_cert: None,
        alpn: &[],
        cookie: None,
        psk: None,
        tls12_suites: &[],
        ocsp: false,
        tls13: true,
     ticket12: None, ech: None, early_data: false }
}

/// Runs a server in a thread and gives `act` the connected raw client socket.
fn against_server(server_groups: &[Group], act: impl FnOnce(&mut TcpStream)) -> Result<SessionInfo, TlsError> {
    let (cert, key, _) = generate_identity("ferro.test").unwrap();
    let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    scfg.set_groups(server_groups).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        accept(s, &scfg).map(|t| t.info().clone())
    });
    let mut c = TcpStream::connect(addr).unwrap();
    act(&mut c);
    drop(c);
    srv.join().unwrap()
}

/// First flight asking for a retry: no key share at all. Returns the HelloRetryRequest's selected group.
fn first_flight_without_shares(c: &mut TcpStream, random: &[u8; 32]) -> hs::ServerHelloMsg {
    send_msg(c, [3, 1], &hs::build_client_hello(&params(random, &[])));
    let (ty, p) = next(c);
    assert_eq!(ty, 22);
    assert_eq!(p[0], msg::SERVER_HELLO);
    hs::parse_server_hello_msg(
        &p[4..],
        &hs::Offer {
            session_id: &[],
            suites: &SUITES,
            groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1],
            shared_groups: &[],
            allow_retry: true,
            required_suite: None,
            psk_identities: 0,
            psk_ke: false,
            ech: false,
        },
    )
    .unwrap()
}

#[test]
fn server_asks_for_its_preferred_mutual_group_and_continues_after_a_good_second_hello() {
    let r = against_server(&[Group::Secp256r1, Group::X25519], |c| {
        let random = [9u8; 32];
        let hs::ServerHelloMsg::Retry { group, cookie, .. } = first_flight_without_shares(c, &random) else {
            panic!("expected a HelloRetryRequest");
        };
        assert_eq!(group, Some(hs::GROUP_SECP256R1), "the server's first choice");
        assert_eq!(cookie, None);
        let e = Ephemeral::generate(Group::Secp256r1).unwrap();
        send_msg(c, [3, 3], &hs::build_client_hello(&params(&random, &[(hs::GROUP_SECP256R1, e.public())])));
        let (ty, p) = next(c);
        assert_eq!((ty, p[0]), (22, msg::SERVER_HELLO), "a real ServerHello follows");
        let sh = hs::parse_server_hello_msg(
            &p[4..],
            &hs::Offer {
                session_id: &[],
                suites: &SUITES,
                groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1],
                shared_groups: &[hs::GROUP_SECP256R1],
                allow_retry: false,
                required_suite: None,
                psk_identities: 0,
                psk_ke: false,
                ech: false,
            },
        )
        .unwrap();
        assert!(matches!(sh, hs::ServerHelloMsg::Hello { group: hs::GROUP_SECP256R1, .. }));
    });
    // the client walks away after the ServerHello, so the server's handshake ends in an I/O error, not a protocol error
    assert!(matches!(r, Err(TlsError::Io(_)) | Err(TlsError::Alert(_))), "{r:?}");
}

fn bad_second_hello(second: impl FnOnce(&[u8; 32]) -> Vec<u8>, expect: u8) {
    let r = against_server(&[Group::Secp256r1], |c| {
        let random = [9u8; 32];
        let first = first_flight_without_shares(c, &random);
        assert!(matches!(first, hs::ServerHelloMsg::Retry { .. }));
        send_msg(c, [3, 3], &second(&random));
        assert_eq!(expect_alert(c), expect);
    });
    assert_eq!(alert_of(&r.unwrap_err()), Some(expect));
}

#[test]
fn server_rejects_a_second_client_hello_that_changes_anything_but_the_share() {
    let e = Ephemeral::generate(Group::Secp256r1).unwrap();
    // a different random
    bad_second_hello(|_| hs::build_client_hello(&params(&[1u8; 32], &[(hs::GROUP_SECP256R1, e.public())])), alert::ILLEGAL_PARAMETER);
    // a narrower suite list
    bad_second_hello(
        |r| {
            let shares = [(hs::GROUP_SECP256R1, e.public())];
            let p = hs::ClientHelloParams { suites: &[Alg::Aes128Gcm], ..params(r, &shares) };
            hs::build_client_hello(&p)
        },
        alert::ILLEGAL_PARAMETER,
    );
    // a different group list
    bad_second_hello(
        |r| {
            let shares = [(hs::GROUP_SECP256R1, e.public())];
            let p = hs::ClientHelloParams { groups: &[hs::GROUP_SECP256R1], ..params(r, &shares) };
            hs::build_client_hello(&p)
        },
        alert::ILLEGAL_PARAMETER,
    );
}

#[test]
fn server_rejects_a_second_client_hello_with_the_wrong_shares() {
    let (p256, p384) = (Ephemeral::generate(Group::Secp256r1).unwrap(), Ephemeral::generate(Group::Secp384r1).unwrap());
    let x = Ephemeral::generate(Group::X25519).unwrap();
    // still no share
    bad_second_hello(|r| hs::build_client_hello(&params(r, &[])), alert::ILLEGAL_PARAMETER);
    // a share for a group that was not requested
    bad_second_hello(|r| hs::build_client_hello(&params(r, &[(hs::GROUP_X25519, x.public())])), alert::ILLEGAL_PARAMETER);
    // the requested group plus another
    bad_second_hello(
        |r| hs::build_client_hello(&params(r, &[(hs::GROUP_X25519, x.public()), (hs::GROUP_SECP256R1, p256.public())])),
        alert::ILLEGAL_PARAMETER,
    );
    // an invalid point for the requested group
    let mut bad = p256.public().to_vec();
    bad[64] ^= 1;
    bad_second_hello(|r| hs::build_client_hello(&params(r, &[(hs::GROUP_SECP256R1, &bad)])), alert::ILLEGAL_PARAMETER);
    let _ = p384;
}

#[test]
fn server_rejects_an_invalid_key_share_in_the_first_client_hello() {
    for (g, grp) in [(hs::GROUP_SECP256R1, Group::Secp256r1), (hs::GROUP_SECP384R1, Group::Secp384r1)] {
        let mut bad = Ephemeral::generate(grp).unwrap().public().to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let r = against_server(&Group::ALL, |c| {
            let random = [9u8; 32];
            send_msg(c, [3, 1], &hs::build_client_hello(&params(&random, &[(g, &bad)])));
            assert_eq!(expect_alert(c), alert::ILLEGAL_PARAMETER);
        });
        assert_eq!(alert_of(&r.unwrap_err()), Some(alert::ILLEGAL_PARAMETER));
    }
    // an x25519 low-order share
    let r = against_server(&Group::ALL, |c| {
        let random = [9u8; 32];
        send_msg(c, [3, 1], &hs::build_client_hello(&params(&random, &[(hs::GROUP_X25519, &[0u8; 32])])));
        assert_eq!(expect_alert(c), alert::ILLEGAL_PARAMETER);
    });
    assert_eq!(alert_of(&r.unwrap_err()), Some(alert::ILLEGAL_PARAMETER));
}

#[test]
fn server_accepts_the_compatibility_ccs_between_retry_and_second_hello() {
    // OpenSSL sends a ChangeCipherSpec right after the HelloRetryRequest (RFC 8446 appendix D.4)
    let (cert, key, _) = generate_identity("ferro.test").unwrap();
    let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    scfg.set_groups(&[Group::Secp256r1]).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        accept(s, &scfg).err().map(|e| e.to_string())
    });
    let mut c = TcpStream::connect(addr).unwrap();
    let random = [9u8; 32];
    let sid = [5u8; 32];
    let mk = |shares: &[(u16, &[u8])]| {
        hs::build_client_hello(&hs::ClientHelloParams { session_id: &sid, ..params(&random, shares) })
    };
    send_msg(&mut c, [3, 1], &mk(&[]));
    let (ty, _) = next(&mut c);
    assert_eq!(ty, 22);
    let (ty, _) = next(&mut c);
    assert_eq!(ty, 20, "the server's own compatibility CCS");
    c.write_all(&[20, 3, 3, 0, 1, 1]).unwrap();
    let e = Ephemeral::generate(Group::Secp256r1).unwrap();
    send_msg(&mut c, [3, 3], &mk(&[(hs::GROUP_SECP256R1, e.public())]));
    let (ty, p) = next(&mut c);
    assert_eq!((ty, p[0]), (22, msg::SERVER_HELLO));
    drop(c);
    let r = srv.join().unwrap();
    assert!(r.is_some()); // we walked away; what matters is that the handshake got past the second ClientHello
    assert!(!r.unwrap().contains("unexpected"));
}
