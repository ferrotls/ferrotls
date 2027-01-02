//! One listener for DTLS 1.2 and 1.3 (`ferrotls::dtls::auto`): routing by the offered versions, the downgrade sentinel, and the client that offers both versions in one ClientHello.

use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::dtls::auto::offers_dtls13;
use ferrotls::dtls::{AutoAccept, AutoClient, AutoListener, AutoServer, DtlsOptions, DtlsVersion, Listener};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::sync::Arc;
use std::time::Instant;

fn configs() -> (ServerConfig, ClientConfig) {
    let (ca, ca_key) = generate_local_ca("auto test CA", &["localhost"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&ca).unwrap());
    (ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap(), ClientConfig::new(&r).unwrap())
}

fn name() -> PeerName<'static> {
    PeerName::try_from("localhost").map(|x| x.to_owned()).unwrap()
}

/// Runs a client against the listener until both ends are done; returns the server session and every datagram the server sent.
fn connect(l: &AutoListener, c: &mut AutoClient) -> (AutoServer, Vec<Vec<u8>>) {
    let now = Instant::now();
    let mut server: Option<AutoServer> = None;
    let mut from_server = Vec::new();
    for _ in 0..40 {
        let mut to_server = Vec::new();
        while let Some(d) = c.poll_transmit() {
            to_server.push(d);
        }
        for d in to_server {
            match server.as_mut() {
                Some(s) => s.handle_datagram(&d, now).unwrap(),
                None => match l.accept(b"peer", &d, now) {
                    AutoAccept::Reply(r) => {
                        from_server.push(r.clone());
                        c.handle_datagram(&r, now).unwrap();
                    }
                    AutoAccept::Session(s) => server = Some(*s),
                    AutoAccept::Ignore => panic!("hello ignored"),
                },
            }
        }
        if let Some(s) = server.as_mut() {
            while let Some(d) = s.poll_transmit() {
                from_server.push(d.clone());
                c.handle_datagram(&d, now).unwrap();
            }
            if !c.is_handshaking() && !s.is_handshaking() && c.poll_timeout().is_none() {
                break;
            }
        }
    }
    let s = server.expect("a session");
    assert!(!c.is_handshaking() && !s.is_handshaking(), "{:?} {:?}", c.error(), s.error());
    (s, from_server)
}

fn echo(c: &mut AutoClient, s: &mut AutoServer) {
    let now = Instant::now();
    c.write(b"hello").unwrap();
    while let Some(d) = c.poll_transmit() {
        s.handle_datagram(&d, now).unwrap();
    }
    assert_eq!(s.read().unwrap(), b"hello");
    s.write(b"world").unwrap();
    while let Some(d) = s.poll_transmit() {
        c.handle_datagram(&d, now).unwrap();
    }
    assert_eq!(c.read().unwrap(), b"world");
}

#[test]
fn one_listener_serves_both_versions() {
    let (sc, cc) = configs();
    let cc = Arc::new(cc);
    let l = AutoListener::new(&sc, Instant::now()).unwrap();
    for (v, text) in [(DtlsVersion::V13, "DTLS 1.3"), (DtlsVersion::V12, "DTLS 1.2")] {
        let mut c = AutoClient::new(v, cc.clone(), name(), Instant::now(), DtlsOptions::default()).unwrap();
        let (mut s, _) = connect(&l, &mut c);
        assert_eq!((c.version(), s.version()), (v, v));
        assert_eq!((c.protocol(), s.protocol()), (Some(text), Some(text)));
        assert_eq!(s.server_name(), Some("localhost"));
        echo(&mut c, &mut s);
    }
}

#[test]
fn key_update_is_a_1_3_feature() {
    let (sc, cc) = configs();
    let cc = Arc::new(cc);
    let l = AutoListener::new(&sc, Instant::now()).unwrap();
    let mut c12 = AutoClient::new(DtlsVersion::V12, cc.clone(), name(), Instant::now(), DtlsOptions::default()).unwrap();
    let (mut s12, _) = connect(&l, &mut c12);
    assert!(c12.key_update(false).is_err() && s12.key_update(false).is_err());
    let mut c13 = AutoClient::new(DtlsVersion::V13, cc, name(), Instant::now(), DtlsOptions::default()).unwrap();
    let (mut s13, _) = connect(&l, &mut c13);
    // the Finished flight is acknowledged during connect; the update then goes through
    c13.key_update(true).unwrap();
    let now = Instant::now();
    for _ in 0..6 {
        while let Some(d) = c13.poll_transmit() {
            s13.handle_datagram(&d, now).unwrap();
        }
        while let Some(d) = s13.poll_transmit() {
            c13.handle_datagram(&d, now).unwrap();
        }
    }
    echo(&mut c13, &mut s13);
}

/// ServerHello.random of the first plaintext ServerHello in the datagrams (record header 13, handshake header 12, version 2).
fn server_hello_random(datagrams: &[Vec<u8>]) -> [u8; 32] {
    for d in datagrams {
        if d.len() > 59 && d[0] == 22 && d[13] == 2 {
            return d[27..59].try_into().unwrap();
        }
    }
    panic!("no plaintext ServerHello");
}

#[test]
fn a_1_2_session_of_the_combined_server_carries_the_downgrade_sentinel() {
    let (sc, cc) = configs();
    let cc = Arc::new(cc);
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    let mut c = AutoClient::new(DtlsVersion::V12, cc.clone(), name(), now, DtlsOptions::default()).unwrap();
    let (_, sent) = connect(&l, &mut c);
    assert_eq!(&server_hello_random(&sent)[24..], b"DOWNGRD\x01");

    // a server that only speaks 1.2 has no reason to say so
    let only12 = Listener::new(&sc, now).unwrap();
    let mut c = ferrotls::dtls::DtlsClient::new(cc, name(), now).unwrap();
    let mut sent = Vec::new();
    let mut server = None;
    for _ in 0..20 {
        while let Some(d) = c.poll_transmit() {
            match server.as_mut() {
                Some(s) => {
                    let s: &mut ferrotls::dtls::DtlsServer = s;
                    s.handle_datagram(&d, now).unwrap()
                }
                None => match only12.accept(b"peer", &d, now) {
                    ferrotls::dtls::Accept::Reply(r) => c.handle_datagram(&r, now).unwrap(),
                    ferrotls::dtls::Accept::Session(s) => server = Some(*s),
                    ferrotls::dtls::Accept::Ignore => panic!(),
                },
            }
        }
        if let Some(s) = server.as_mut() {
            while let Some(d) = s.poll_transmit() {
                sent.push(d.clone());
                c.handle_datagram(&d, now).unwrap();
            }
        }
    }
    assert_ne!(&server_hello_random(&sent)[24..], b"DOWNGRD\x01");
}

#[test]
fn routing_looks_only_at_a_complete_first_clienthello() {
    let (_, cc) = configs();
    let cc = Arc::new(cc);
    let now = Instant::now();
    let hello = |v| AutoClient::new(v, cc.clone(), name(), now, DtlsOptions::default()).unwrap().poll_transmit().unwrap();
    assert_eq!(offers_dtls13(&hello(DtlsVersion::V13)), Some(true));
    assert_eq!(offers_dtls13(&hello(DtlsVersion::V12)), Some(false));
    let h = hello(DtlsVersion::V13);
    assert_eq!(offers_dtls13(&h[..h.len() - 1]), None, "truncated");
    assert_eq!(offers_dtls13(&[]), None);
    assert_eq!(offers_dtls13(&[0u8; 60]), None);
    assert_eq!(offers_dtls13(&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3]), None);
    // garbage never reaches either listener
    let (sc, _) = configs();
    let l = AutoListener::new(&sc, now).unwrap();
    assert!(matches!(l.accept(b"x", &[0u8; 100], now), AutoAccept::Ignore));
}

// ---- one ClientHello for both versions (AutoClient::new_dual) ----

use ferrotls::dtls::{Accept, DtlsServer};

/// Runs a client against a server that speaks DTLS 1.2 only, with or without the HelloVerifyRequest round; returns the finished server.
fn against_1_2_only(c: &mut AutoClient, cookie: bool, sc: &ServerConfig, opts: Option<DtlsOptions>) -> DtlsServer {
    let now = Instant::now();
    let mut l = Listener::new(sc, now).unwrap();
    let mut server: Option<DtlsServer> = if cookie { None } else { Some(DtlsServer::new_without_cookie_exchange(sc, now)) };
    if let Some(o) = opts {
        l.set_options(o.clone());
        if let Some(s) = server.as_mut() {
            s.set_options(o);
        }
    }
    for _ in 0..40 {
        while let Some(d) = c.poll_transmit() {
            match server.as_mut() {
                Some(s) => s.handle_datagram(&d, now).unwrap(),
                None => match l.accept(b"peer", &d, now) {
                    Accept::Reply(r) => c.handle_datagram(&r, now).unwrap(),
                    Accept::Session(s) => server = Some(*s),
                    Accept::Ignore => panic!("hello ignored"),
                },
            }
        }
        if let Some(s) = server.as_mut() {
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(&d, now).unwrap();
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
        }
    }
    let s = server.expect("a session");
    assert!(!c.is_handshaking() && !s.is_handshaking(), "{:?} {:?}", c.error(), s.error());
    s
}

#[test]
fn a_dual_client_gets_dtls_13_from_a_server_that_has_it() {
    let (sc, cc) = configs();
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    let mut c = AutoClient::new_dual(Arc::new(cc), name(), now, DtlsOptions::default()).unwrap();
    let (mut s, _) = connect(&l, &mut c);
    assert_eq!((c.version(), s.version()), (DtlsVersion::V13, DtlsVersion::V13));
    assert_eq!(c.protocol(), Some("DTLS 1.3"));
    echo(&mut c, &mut s);
}

#[test]
fn a_dual_client_continues_in_dtls_12_with_the_same_hello_after_a_cookie_round() {
    let (sc, cc) = configs();
    let mut c = AutoClient::new_dual(Arc::new(cc), name(), Instant::now(), DtlsOptions::default()).unwrap();
    assert_eq!(c.version(), DtlsVersion::V13); // until a server answers
    let mut s = against_1_2_only(&mut c, true, &sc, None);
    assert_eq!(c.version(), DtlsVersion::V12);
    assert_eq!(c.protocol(), Some("DTLS 1.2"));
    let now = Instant::now();
    c.write(b"ping").unwrap();
    while let Some(d) = c.poll_transmit() {
        s.handle_datagram(&d, now).unwrap();
    }
    assert_eq!(s.read().unwrap(), b"ping");
}

#[test]
fn a_dual_client_continues_in_dtls_12_when_the_server_answers_the_first_hello_directly() {
    // no cookie round: the ClientHello is part of the transcript exactly as the dual client sent it
    let (sc, cc) = configs();
    let mut c = AutoClient::new_dual(Arc::new(cc), name(), Instant::now(), DtlsOptions::default()).unwrap();
    let mut s = against_1_2_only(&mut c, false, &sc, None);
    assert_eq!(c.version(), DtlsVersion::V12);
    let now = Instant::now();
    s.write(b"pong").unwrap();
    while let Some(d) = s.poll_transmit() {
        c.handle_datagram(&d, now).unwrap();
    }
    assert_eq!(c.read().unwrap(), b"pong");
}

#[test]
fn the_options_of_a_dual_client_survive_the_fall_back() {
    let (sc, cc) = configs();
    let opts = DtlsOptions { connection_id: Some(4), srtp: vec![ferrotls::dtls::SrtpProfile::AeadAes128Gcm], ..Default::default() };
    let sopts = DtlsOptions { connection_id: Some(8), srtp: vec![ferrotls::dtls::SrtpProfile::AeadAes128Gcm], ..Default::default() };
    let mut c = AutoClient::new_dual(Arc::new(cc), name(), Instant::now(), opts).unwrap();
    let s = against_1_2_only(&mut c, true, &sc, Some(sopts));
    assert_eq!(c.version(), DtlsVersion::V12);
    assert_eq!((c.connection_id().map(|x| x.len()), s.connection_id().map(|x| x.len())), (Some(4), Some(8)));
    assert_eq!(c.peer_connection_id(), s.connection_id());
    assert!(c.srtp_profile().is_some());
    assert_eq!(c.srtp_keys().map(|k| k.client_write_key.clone()), s.srtp_keys().map(|k| k.client_write_key.clone()));
}

/// A 1.2 server that could have spoken 1.3 says so in its random; a dual client must not accept being talked down.
#[test]
fn a_dual_client_refuses_to_be_talked_down() {
    let (sc, cc) = configs();
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    let mut c = AutoClient::new_dual(Arc::new(cc), name(), now, DtlsOptions::default()).unwrap();
    // an attacker who hides supported_versions from the server makes the combined server answer in 1.2 (with the sentinel)
    let strip = |d: &mut Vec<u8>| {
        let pat = [0x00u8, 0x2b, 0x00, 0x05, 0x04, 0xfe, 0xfc, 0xfe, 0xfd];
        if let Some(i) = d.windows(pat.len()).position(|w| w == pat) {
            d[i] = 0xfa;
            d[i + 1] = 0xfa;
        }
    };
    let mut err = None;
    'outer: for _ in 0..6 {
        let mut out = Vec::new();
        while let Some(d) = c.poll_transmit() {
            out.push(d);
        }
        for mut d in out {
            strip(&mut d);
            match l.accept(b"peer", &d, now) {
                AutoAccept::Reply(r) => {
                    if let Err(e) = c.handle_datagram(&r, now) {
                        err = Some(e);
                        break 'outer;
                    }
                }
                AutoAccept::Session(mut sv) => {
                    while let Some(x) = sv.poll_transmit() {
                        if let Err(e) = c.handle_datagram(&x, now) {
                            err = Some(e);
                            break 'outer;
                        }
                    }
                }
                AutoAccept::Ignore => panic!(),
            }
        }
    }
    let e = err.expect("the client must refuse");
    assert!(format!("{e:?}").contains("downgrade"), "{e:?}");
}

// ---- the post-quantum hybrid group X25519MLKEM768 (0x11ec) in DTLS 1.3 ----

#[test]
fn the_hybrid_group_is_negotiated_through_the_cookie_round_and_a_fragmented_second_hello() {
    let (sc, cc) = configs();
    let cc = Arc::new(cc);
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    for dual in [false, true] {
        let mut c = if dual { AutoClient::new_dual(cc.clone(), name(), now, DtlsOptions::default()).unwrap() } else { AutoClient::new(DtlsVersion::V13, cc.clone(), name(), now, DtlsOptions::default()).unwrap() };
        // the first hello stays in one datagram, the second carries the 1216-byte share in pieces
        let first = c.poll_transmit().unwrap();
        assert!(first.len() < 1300, "{}", first.len());
        let AutoAccept::Reply(hrr) = l.accept(b"peer", &first, now) else { panic!("expected a HelloRetryRequest") };
        c.handle_datagram(&hrr, now).unwrap();
        let mut second = Vec::new();
        while let Some(d) = c.poll_transmit() {
            second.push(d);
        }
        assert!(second.len() >= 2, "the second hello was not split ({} datagram)", second.len());
        // a fragment that is not the first is not taken by the listener; the first one starts the session
        assert!(matches!(l.accept(b"peer", &second[1], now), AutoAccept::Ignore));
        let AutoAccept::Session(mut s) = l.accept(b"peer", &second[0], now) else { panic!("expected a session") };
        for d in &second[1..] {
            s.handle_datagram(d, now).unwrap();
        }
        for _ in 0..30 {
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(&d, now).unwrap();
            }
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(&d, now).unwrap();
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "{:?} {:?}", c.error(), s.error());
        assert_eq!((c.key_exchange_group(), s.key_exchange_group()), (Some(0x11ec), Some(0x11ec)), "dual={dual}");
        assert_eq!(c.protocol(), Some("DTLS 1.3"));
        echo(&mut c, &mut s);
    }
}

#[test]
fn a_bad_cookie_on_a_fragmented_hello_gets_no_session() {
    let (sc, cc) = configs();
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    let mut c = AutoClient::new(DtlsVersion::V13, Arc::new(cc), name(), now, DtlsOptions::default()).unwrap();
    let first = c.poll_transmit().unwrap();
    let AutoAccept::Reply(hrr) = l.accept(b"peer", &first, now) else { panic!() };
    // the cookie the HelloRetryRequest carries (extension 44), to find it again in the second hello
    let at = hrr.windows(2).rposition(|w| w == [0x00, 0x2c]).expect("cookie extension");
    let clen = u16::from_be_bytes([hrr[at + 4], hrr[at + 5]]) as usize;
    let cookie = hrr[at + 6..at + 6 + clen].to_vec();
    c.handle_datagram(&hrr, now).unwrap();
    let second = c.poll_transmit().unwrap();
    let pos = second.windows(cookie.len()).position(|w| w == &cookie[..]).expect("cookie in the first fragment");
    // the honest datagram is accepted ...
    assert!(matches!(l.accept(b"peer", &second, now), AutoAccept::Session(_)));
    // ... but not from another address, and not with one flipped bit in the cookie
    assert!(!matches!(l.accept(b"someone else", &second, now), AutoAccept::Session(_)));
    let mut bad = second.clone();
    bad[pos + 5] ^= 1;
    assert!(!matches!(l.accept(b"peer", &bad, now), AutoAccept::Session(_)));
}

// ---- a first ClientHello that arrives in pieces ----

/// The datagram of a first ClientHello cut into `pieces` records (one datagram each), as a client with a large hello would send it.
fn split_first_hello(hello: &[u8], max_body: usize) -> Vec<Vec<u8>> {
    // record header 13 bytes, then the handshake message in DTLS form
    let msg = &hello[13..];
    ferrotls::dtls::frag::fragments(msg, max_body).into_iter().enumerate().map(|(i, f)| ferrotls::dtls::rec13::plain_record(22, i as u64, &f)).collect()
}

#[test]
fn a_first_hello_in_pieces_is_put_together_and_answered_and_the_handshake_completes() {
    let (sc, cc) = configs();
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    let mut c = AutoClient::new(DtlsVersion::V13, Arc::new(cc), name(), now, DtlsOptions::default()).unwrap();
    let hello = c.poll_transmit().unwrap();
    let mut pieces = split_first_hello(&hello, 60);
    assert!(pieces.len() >= 3, "{}", pieces.len());
    // out of order, with a duplicate: nothing is answered until the last piece is in
    pieces.reverse();
    let last = pieces.pop().unwrap();
    for p in &pieces {
        assert!(matches!(l.accept(b"peer", p, now), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"peer", &pieces[0], now), AutoAccept::Ignore), "a duplicate piece");
    let AutoAccept::Reply(hrr) = l.accept(b"peer", &last, now) else { panic!("expected the HelloRetryRequest once the hello is whole") };
    assert!(hrr.len() < hello.len(), "no amplification");
    // the client carries on as if its single datagram had been answered; the cookie round gives a session
    c.handle_datagram(&hrr, now).unwrap();
    let mut s = None;
    let mut sent = 0;
    for _ in 0..40 {
        while let Some(d) = c.poll_transmit() {
            match s.as_mut() {
                Some(sv) => {
                    let sv: &mut AutoServer = sv;
                    sv.handle_datagram(&d, now).unwrap();
                }
                None => match l.accept(b"peer", &d, now) {
                    AutoAccept::Session(x) => s = Some(*x),
                    AutoAccept::Reply(_) | AutoAccept::Ignore => sent += 1,
                },
            }
        }
        if let Some(sv) = s.as_mut() {
            while let Some(d) = sv.poll_transmit() {
                c.handle_datagram(&d, now).unwrap();
            }
            if !c.is_handshaking() && !sv.is_handshaking() {
                break;
            }
        }
    }
    let mut s = s.expect("a session");
    assert!(!c.is_handshaking() && !s.is_handshaking(), "{:?} {:?} ({sent})", c.error(), s.error());
    echo(&mut c, &mut s);
}

#[test]
fn pieces_of_first_hellos_are_bounded_and_forgotten() {
    let (sc, cc) = configs();
    let cc = Arc::new(cc);
    let now = Instant::now();
    let l = AutoListener::new(&sc, now).unwrap();
    let first_piece = |_: usize| {
        let mut c = AutoClient::new(DtlsVersion::V13, cc.clone(), name(), now, DtlsOptions::default()).unwrap();
        let h = c.poll_transmit().unwrap();
        split_first_hello(&h, 60)
    };
    // 64 senders hold a place; the 65th is not taken
    let mut held = Vec::new();
    for i in 0..64 {
        let p = first_piece(i);
        assert!(matches!(l.accept(format!("peer-{i}").as_bytes(), &p[0], now), AutoAccept::Ignore));
        held.push(p);
    }
    let extra = first_piece(64);
    let all_but_last = &extra[..extra.len() - 1];
    for p in all_but_last {
        assert!(matches!(l.accept(b"peer-64", p, now), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"peer-64", extra.last().unwrap(), now), AutoAccept::Ignore), "no place left: even the last piece is not answered");
    // a hello that fits one datagram is not affected by a full pool
    let mut c = AutoClient::new(DtlsVersion::V13, cc.clone(), name(), now, DtlsOptions::default()).unwrap();
    assert!(matches!(l.accept(b"someone", &c.poll_transmit().unwrap(), now), AutoAccept::Reply(_)));
    // a sender that holds a place can finish
    let p0 = &held[0];
    for p in &p0[1..p0.len() - 1] {
        assert!(matches!(l.accept(b"peer-0", p, now), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"peer-0", p0.last().unwrap(), now), AutoAccept::Reply(_)));
    // once the places are a second old a newcomer takes the oldest one (a flood blocks newcomers for a second, not ten), and the time limit frees them all
    let after_a_second = now + std::time::Duration::from_millis(1500);
    let mut c2 = AutoClient::new(DtlsVersion::V13, cc.clone(), name(), after_a_second, DtlsOptions::default()).unwrap();
    let fresh = split_first_hello(&c2.poll_transmit().unwrap(), 60);
    for p in &fresh[..fresh.len() - 1] {
        assert!(matches!(l.accept(b"newcomer", p, after_a_second), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"newcomer", fresh.last().unwrap(), after_a_second), AutoAccept::Reply(_)), "a place was taken over from the oldest entry");
    let later = now + std::time::Duration::from_secs(11);
    for p in all_but_last {
        assert!(matches!(l.accept(b"peer-64", p, later), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"peer-64", extra.last().unwrap(), later), AutoAccept::Reply(_)));
}

/// The length of the one datagram `write` of `n` bytes produces on the client side (and the server reads the bytes back).
fn datagram_len(c: &mut AutoClient, s: &mut AutoServer, n: usize) -> usize {
    let now = Instant::now();
    let data = vec![0x5a; n];
    c.write(&data).unwrap();
    let d = c.poll_transmit().expect("one datagram");
    assert!(c.poll_transmit().is_none());
    s.handle_datagram(&d, now).unwrap();
    assert_eq!(s.read().unwrap(), data, "padding must not show in the data");
    d.len()
}

fn padded_pair(version: DtlsVersion, cid: bool, block: usize) -> (AutoClient, AutoServer) {
    let (sc, cc) = configs();
    let o = DtlsOptions { connection_id: cid.then_some(4), record_padding: block, ..Default::default() };
    let mut l = AutoListener::new(&sc, Instant::now()).unwrap();
    l.set_options(o.clone());
    let mut c = AutoClient::new(version, Arc::new(cc), name(), Instant::now(), o).unwrap();
    let (s, _) = connect(&l, &mut c);
    (c, s)
}

#[test]
fn record_padding_rounds_record_lengths_up_in_dtls_13_and_in_dtls_12_with_a_connection_id() {
    for (version, cid) in [(DtlsVersion::V13, false), (DtlsVersion::V13, true), (DtlsVersion::V12, true)] {
        let (mut c, mut s) = padded_pair(version, cid, 64);
        let (mut c0, mut s0) = padded_pair(version, cid, 0);
        let base = datagram_len(&mut c0, &mut s0, 1) - 1;
        // contents of 1..=63 bytes (plus the type byte) fill one 64-byte block; 64 to 126 bytes need two; 127 bytes still fit them, 128 need a third
        let lens: Vec<usize> = [1usize, 10, 40, 63, 64, 100, 126, 128, 300].iter().map(|&n| datagram_len(&mut c, &mut s, n)).collect();
        assert_eq!(lens[..4], [lens[0]; 4], "{version:?} cid={cid}: {lens:?}");
        assert_eq!(lens[0], base + 63, "{version:?} cid={cid}: the first block is 64 bytes inside the encryption, {lens:?}");
        assert_eq!(lens[4], lens[0] + 64);
        assert_eq!(lens[5], lens[4], "{lens:?}");
        assert_eq!(lens[6], lens[4]);
        assert_eq!(lens[7], lens[4] + 64);
        assert_eq!(lens[8], base + 319);
        // both directions
        s.write(b"back").unwrap();
        let d = s.poll_transmit().unwrap();
        assert_eq!(d.len(), lens[0]);
        c.handle_datagram(&d, Instant::now()).unwrap();
        assert_eq!(c.read().unwrap(), b"back");
    }
}

#[test]
fn plain_dtls_12_records_have_no_room_for_padding_and_padding_never_exceeds_the_mtu() {
    let (mut c, mut s) = padded_pair(DtlsVersion::V12, false, 64);
    let (mut c0, mut s0) = padded_pair(DtlsVersion::V12, false, 0);
    assert_eq!(datagram_len(&mut c, &mut s, 10), datagram_len(&mut c0, &mut s0, 10));
    for version in [DtlsVersion::V13, DtlsVersion::V12] {
        let (mut c, mut s) = padded_pair(version, true, 1000);
        let mtu = 1200;
        // 1000-byte blocks: a 20-byte write is padded as far as the MTU allows, and a write that fills the MTU gets none
        let small = datagram_len(&mut c, &mut s, 20);
        assert!(small <= mtu, "{version:?}: {small}");
        let big = datagram_len(&mut c, &mut s, 1100);
        assert!(big <= mtu, "{version:?}: {big}");
    }
}

#[test]
fn random_padding_varies_the_length_within_its_bounds_and_the_data_survives() {
    for (version, cid) in [(DtlsVersion::V13, false), (DtlsVersion::V13, true), (DtlsVersion::V12, true)] {
        let (sc, cc) = configs();
        let o = DtlsOptions { connection_id: cid.then_some(4), record_padding_random: 40, ..Default::default() };
        let mut l = AutoListener::new(&sc, Instant::now()).unwrap();
        l.set_options(o.clone());
        let mut c = AutoClient::new(version, Arc::new(cc), name(), Instant::now(), o).unwrap();
        let (mut s, _) = connect(&l, &mut c);
        let (mut c0, mut s0) = padded_pair(version, cid, 0);
        let base = datagram_len(&mut c0, &mut s0, 20);
        let lens: Vec<usize> = (0..60).map(|_| datagram_len(&mut c, &mut s, 20)).collect();
        assert!(lens.iter().all(|&n| n >= base && n <= base + 40), "{version:?} cid={cid}: {lens:?}");
        let distinct: std::collections::BTreeSet<_> = lens.iter().collect();
        assert!(distinct.len() >= 10, "{version:?} cid={cid}: only {} distinct lengths in 60 records", distinct.len());
    }
    // with a block size the record is rounded first, the random bytes come after
    let (sc, cc) = configs();
    let o = DtlsOptions { connection_id: Some(4), record_padding: 64, record_padding_random: 8, ..Default::default() };
    let mut l = AutoListener::new(&sc, Instant::now()).unwrap();
    l.set_options(o.clone());
    let mut c = AutoClient::new(DtlsVersion::V13, Arc::new(cc), name(), Instant::now(), o).unwrap();
    let (mut s, _) = connect(&l, &mut c);
    let (mut c0, mut s0) = padded_pair(DtlsVersion::V13, true, 64);
    let block = datagram_len(&mut c0, &mut s0, 20);
    for _ in 0..30 {
        let n = datagram_len(&mut c, &mut s, 20);
        assert!((block..=block + 8).contains(&n), "{n} not in {block}..={}", block + 8);
    }
    // never beyond the MTU, however much is asked
    let o = DtlsOptions { record_padding_random: 16384, ..Default::default() };
    let (sc, cc) = configs();
    let mut l = AutoListener::new(&sc, Instant::now()).unwrap();
    l.set_options(o.clone());
    let mut c = AutoClient::new(DtlsVersion::V13, Arc::new(cc), name(), Instant::now(), o).unwrap();
    let (mut s, _) = connect(&l, &mut c);
    for n in [1usize, 500, 1100] {
        assert!(datagram_len(&mut c, &mut s, n) <= 1200);
    }
}

#[test]
fn a_full_pool_gives_its_oldest_place_to_a_newcomer_only_after_a_second() {
    let (sc, cc) = configs();
    let cc = Arc::new(cc);
    let t0 = Instant::now();
    let l = AutoListener::new(&sc, t0).unwrap();
    let pieces = |at: Instant| {
        let mut c = AutoClient::new(DtlsVersion::V13, cc.clone(), name(), at, DtlsOptions::default()).unwrap();
        split_first_hello(&c.poll_transmit().unwrap(), 60)
    };
    // 64 senders, 10 ms apart, each with all but the last piece delivered
    let mut held = Vec::new();
    for i in 0..64u64 {
        let at = t0 + std::time::Duration::from_millis(10 * i);
        let p = pieces(at);
        for x in &p[..p.len() - 1] {
            assert!(matches!(l.accept(format!("peer-{i}").as_bytes(), x, at), AutoAccept::Ignore));
        }
        held.push(p);
    }
    // within the first second a newcomer gets no place
    let soon = t0 + std::time::Duration::from_millis(900);
    let n = pieces(soon);
    for x in &n[..n.len() - 1] {
        assert!(matches!(l.accept(b"newcomer", x, soon), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"newcomer", n.last().unwrap(), soon), AutoAccept::Ignore), "no place within the residency");
    // later it takes the oldest place (peer-0), and only that one
    let later = t0 + std::time::Duration::from_millis(1500);
    let n = pieces(later);
    for x in &n[..n.len() - 1] {
        assert!(matches!(l.accept(b"newcomer2", x, later), AutoAccept::Ignore));
    }
    assert!(matches!(l.accept(b"newcomer2", n.last().unwrap(), later), AutoAccept::Reply(_)), "the newcomer got a place");
    // peer-0 lost its place: its last piece alone completes nothing; peer-1 (the second oldest) is still there. The pool has 64 entries again
    // after the newcomer finished (its entry was removed), so peer-0's lone last piece takes a free place and is incomplete
    assert!(matches!(l.accept(b"peer-0", held[0].last().unwrap(), later), AutoAccept::Ignore), "peer-0's earlier pieces were dropped");
    assert!(matches!(l.accept(b"peer-1", held[1].last().unwrap(), later), AutoAccept::Reply(_)), "peer-1 kept its place");
}
