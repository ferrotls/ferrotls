//! TLS 1.2 compatibility: negotiation, data transfer, mutual TLS, refusals and downgrade protection.

use ferrotls::api::{pem_load, ClientAuth, ClientConfig, ClientSession, Error, PeerName, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use ferrotls::tls::hs12;
use std::io::{Read, Write};
use std::sync::Arc;

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki(names: &[&str]) -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("tls12 test CA", &["localhost", "127.0.0.1"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, names).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    r
}

fn server(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
}

fn client(p: &Pki) -> ClientConfig {
    ClientConfig::new(&roots(&p.ca_pem)).unwrap()
}

fn name() -> PeerName<'static> {
    "localhost".try_into().map(|n: PeerName| n.to_owned()).unwrap()
}

/// Pumps two sessions against each other until neither has anything left to do; returns the first error.
fn run(c: &mut ClientSession, s: &mut ServerSession) -> Result<(), Error> {
    for _ in 0..60 {
        let mut wire = Vec::new();
        while c.has_output() {
            c.send_to(&mut wire).unwrap();
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            s.recv_from(&mut rd).unwrap();
            s.advance()?;
        }
        let mut wire = Vec::new();
        while s.has_output() {
            s.send_to(&mut wire).unwrap();
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            c.recv_from(&mut rd).unwrap();
            c.advance()?;
        }
        if !c.is_handshaking() && !s.is_handshaking() && !c.has_output() && !s.has_output() {
            return Ok(());
        }
    }
    panic!("handshake did not settle");
}

fn exchange(c: &mut ClientSession, s: &mut ServerSession) {
    for msg in [&b"ping"[..], &vec![7u8; 40_000][..]] {
        c.writer().write_all(msg).unwrap();
        let mut got = Vec::new();
        for _ in 0..40 {
            let mut wire = Vec::new();
            while c.has_output() {
                c.send_to(&mut wire).unwrap();
            }
            let mut rd = &wire[..];
            while !rd.is_empty() {
                s.recv_from(&mut rd).unwrap();
                s.advance().unwrap();
            }
            let mut b = [0u8; 8192];
            loop {
                let n = s.reader().read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&b[..n]);
            }
            if got.len() >= msg.len() {
                break;
            }
        }
        assert_eq!(got, msg);
        s.writer().write_all(&got).unwrap();
        let mut back = Vec::new();
        for _ in 0..40 {
            let mut wire = Vec::new();
            while s.has_output() {
                s.send_to(&mut wire).unwrap();
            }
            let mut rd = &wire[..];
            while !rd.is_empty() {
                c.recv_from(&mut rd).unwrap();
                c.advance().unwrap();
            }
            let mut b = [0u8; 8192];
            loop {
                let n = c.reader().read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                back.extend_from_slice(&b[..n]);
            }
            if back.len() >= msg.len() {
                break;
            }
        }
        assert_eq!(back, msg);
    }
}

#[test]
fn tls13_is_preferred_when_both_sides_speak_it() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p)), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol(), Some("TLS 1.3"));
    assert_eq!(s.protocol(), Some("TLS 1.3"));
}

#[test]
fn a_tls12_only_client_gets_tls12_with_data_both_ways() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p).tls12_only()), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol(), Some("TLS 1.2"));
    assert_eq!(s.protocol(), Some("TLS 1.2"));
    assert!(c.cipher_suite().is_some());
    assert_eq!(c.peer_certificates().unwrap().len(), 1);
    assert_eq!(c.resumed(), Some(false));
    exchange(&mut c, &mut s);
}

#[test]
fn alpn_and_sni_work_over_tls12() {
    let p = pki(&["localhost"]);
    let cc = client(&p).tls12_only().with_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let sc = server(&p).with_alpn(&[b"http/1.1"]).unwrap();
    let mut c = ClientSession::new(Arc::new(cc), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(sc)).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol(), Some("TLS 1.2"));
    assert_eq!(c.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(s.alpn_protocol(), Some(&b"http/1.1"[..]));
}

#[test]
fn a_tls13_only_server_refuses_a_tls12_only_client() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p).tls12_only()), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p).tls13_only())).unwrap();
    assert!(run(&mut c, &mut s).is_err());
    assert!(c.protocol().is_none() && s.protocol().is_none());
}

#[test]
fn a_tls13_only_client_and_server_stay_on_tls13() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p).tls13_only()), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p).tls13_only())).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol(), Some("TLS 1.3"));
}

#[test]
fn mutual_tls_over_tls12() {
    let (ca_pem, ca_key) = generate_local_ca("mtls12 CA", &["localhost"]).unwrap();
    let (scert, skey) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let (ccert, ckey) = issue_identity(&ca_pem, &ca_key, &["client.localhost"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&scert).unwrap(), pem_load::private_key(&skey).unwrap().unwrap())
        .unwrap()
        .with_client_auth(&roots(&ca_pem), ClientAuth::Required)
        .unwrap();
    let cc = ClientConfig::new(&roots(&ca_pem))
        .unwrap()
        .tls12_only()
        .with_identity(pem_load::certs(&ccert).unwrap(), pem_load::private_key(&ckey).unwrap().unwrap())
        .unwrap();
    let mut c = ClientSession::new(Arc::new(cc), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(sc)).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(s.protocol(), Some("TLS 1.2"));
    assert_eq!(s.peer_certificates().unwrap().len(), 1);
    exchange(&mut c, &mut s);
}

#[test]
fn required_client_certificate_is_enforced_over_tls12() {
    let (ca_pem, ca_key) = generate_local_ca("mtls12 CA", &["localhost"]).unwrap();
    let (scert, skey) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&scert).unwrap(), pem_load::private_key(&skey).unwrap().unwrap())
        .unwrap()
        .with_client_auth(&roots(&ca_pem), ClientAuth::Required)
        .unwrap();
    let cc = ClientConfig::new(&roots(&ca_pem)).unwrap().tls12_only();
    let mut c = ClientSession::new(Arc::new(cc), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(sc)).unwrap();
    assert!(run(&mut c, &mut s).is_err());
}

#[test]
fn an_untrusted_server_is_refused_over_tls12() {
    let p = pki(&["localhost"]);
    let other = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&other).tls12_only()), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    assert!(run(&mut c, &mut s).is_err());
}

#[test]
fn a_wrong_server_name_is_refused_over_tls12() {
    let p = pki(&["localhost"]);
    let n: PeerName = "other.example".try_into().map(|n: PeerName| n.to_owned()).unwrap();
    let mut c = ClientSession::new(Arc::new(client(&p).tls12_only()), n).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    assert!(run(&mut c, &mut s).is_err());
}

#[test]
fn key_update_is_not_available_in_tls12() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p).tls12_only()), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(c.rotate_keys().is_err());
    exchange(&mut c, &mut s); // and the connection is still fine
}

/// A client that offers TLS 1.3 and is handed a TLS 1.2 ServerHello carrying the downgrade sentinel must abort.
#[test]
fn downgrade_sentinel_makes_a_tls13_capable_client_abort() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p)), name()).unwrap();
    let mut hello = Vec::new();
    while c.has_output() {
        c.send_to(&mut hello).unwrap();
    }
    assert!(!hello.is_empty());
    for sentinel in [true, false] {
        let mut c = ClientSession::new(Arc::new(client(&p)), name()).unwrap();
        let mut ch = Vec::new();
        while c.has_output() {
            c.send_to(&mut ch).unwrap();
        }
        // the cipher suite the client offered first among its TLS 1.2 suites: ECDHE-ECDSA-CHACHA20-POLY1305
        let mut random = [9u8; 32];
        if sentinel {
            hs12::set_downgrade_sentinel(&mut random);
        }
        let sh = hs12::server_hello12(&random, 0xcca9, None, false, false);
        let mut rec = vec![22, 3, 3, (sh.len() >> 8) as u8, sh.len() as u8];
        rec.extend_from_slice(&sh);
        let mut rd = &rec[..];
        let mut r = Ok(());
        while !rd.is_empty() {
            c.recv_from(&mut rd).unwrap();
            if let Err(e) = c.advance() {
                r = Err(e);
            }
        }
        if sentinel {
            assert!(r.is_err(), "the sentinel must abort the handshake");
        } else {
            // without the sentinel the hello is acceptable; the handshake then waits for the Certificate
            assert!(r.is_ok());
        }
    }
}

/// A TLS 1.2 ClientHello that falls back (TLS_FALLBACK_SCSV) is refused by a server that speaks TLS 1.3.
#[test]
fn fallback_scsv_is_refused() {
    use ferrotls::tls::handshake as hs;
    let p = pki(&["localhost"]);
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    let ch = hs::build_client_hello(&hs::ClientHelloParams {
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        psk_modes: &[],
        random: &[1; 32],
        session_id: &[],
        suites: &[],
        groups: &[hs::GROUP_X25519],
        shares: &[],
        server_name: Some("localhost"),
        sig_algs: &hs::VERIFY_SIG_ALGS,
        sig_algs_cert: None,
        alpn: &[],
        cookie: None,
        psk: None,
        tls12_suites: &[0xcca9, 0xc02b, 0x5600],
        ocsp: false,
        tls13: false,
     ticket12: None, ech: None, early_data: false });
    let mut rec = vec![22, 3, 1, (ch.len() >> 8) as u8, ch.len() as u8];
    rec.extend_from_slice(&ch);
    let mut rd = &rec[..];
    let mut failed = false;
    while !rd.is_empty() {
        s.recv_from(&mut rd).unwrap();
        failed |= s.advance().is_err();
    }
    assert!(failed);
    let mut out = Vec::new();
    while s.has_output() {
        s.send_to(&mut out).unwrap();
    }
    assert_eq!(&out[..2], &[21, 3]);
    assert_eq!(out[out.len() - 1], 86, "inappropriate_fallback");
}

#[test]
fn a_tls12_hello_without_extended_master_secret_is_refused() {
    use ferrotls::tls::handshake as hs;
    let p = pki(&["localhost"]);
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    let mut ch = hs::build_client_hello(&hs::ClientHelloParams {
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        psk_modes: &[],
        random: &[1; 32],
        session_id: &[],
        suites: &[],
        groups: &[hs::GROUP_X25519],
        shares: &[],
        server_name: Some("localhost"),
        sig_algs: &hs::VERIFY_SIG_ALGS,
        sig_algs_cert: None,
        alpn: &[],
        cookie: None,
        psk: None,
        tls12_suites: &[0xcca9, 0xc02b],
        ocsp: false,
        tls13: false,
     ticket12: None, ech: None, early_data: false });
    // rename the extended_master_secret extension (type 23, empty) to an unknown type 0x7777
    let pos = ch.windows(4).position(|w| w == [0, 23, 0, 0]).expect("EMS extension present");
    ch[pos] = 0x77;
    ch[pos + 1] = 0x77;
    let mut rec = vec![22, 3, 1, (ch.len() >> 8) as u8, ch.len() as u8];
    rec.extend_from_slice(&ch);
    let mut rd = &rec[..];
    let mut failed = false;
    while !rd.is_empty() {
        s.recv_from(&mut rd).unwrap();
        failed |= s.advance().is_err();
    }
    assert!(failed);
    let mut out = Vec::new();
    while s.has_output() {
        s.send_to(&mut out).unwrap();
    }
    assert_eq!(out[out.len() - 1], 40, "handshake_failure");
}

/// A ClientHello with the extended_master_secret extension renamed away, as a LibreSSL-like client would send it.
fn hello_without_ems() -> Vec<u8> {
    use ferrotls::tls::handshake as hs;
    let mut ch = hs::build_client_hello(&hs::ClientHelloParams {
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        psk_modes: &[],
        random: &[1; 32],
        session_id: &[],
        suites: &[],
        groups: &[hs::GROUP_X25519],
        shares: &[],
        server_name: Some("localhost"),
        sig_algs: &hs::VERIFY_SIG_ALGS,
        sig_algs_cert: None,
        alpn: &[],
        cookie: None,
        psk: None,
        tls12_suites: &[0xcca9, 0xc02b],
        ocsp: false,
        tls13: false,
        ticket12: None,
        ech: None,
        early_data: false,
    });
    let pos = ch.windows(4).position(|w| w == [0, 23, 0, 0]).expect("EMS extension present");
    ch[pos] = 0x77;
    ch[pos + 1] = 0x77;
    let mut rec = vec![22, 3, 1, (ch.len() >> 8) as u8, ch.len() as u8];
    rec.extend_from_slice(&ch);
    rec
}

#[test]
fn opt_in_a_hello_without_extended_master_secret_gets_a_serverhello_without_it() {
    let p = pki(&["localhost"]);
    let mut s = ServerSession::new(Arc::new(server(&p).allow_no_extended_master_secret())).unwrap();
    let rec = hello_without_ems();
    let mut rd = &rec[..];
    while !rd.is_empty() {
        s.recv_from(&mut rd).unwrap();
        s.advance().expect("the opt-in server goes on");
    }
    let mut out = Vec::new();
    while s.has_output() {
        s.send_to(&mut out).unwrap();
    }
    assert_eq!(out[0], 22, "a handshake record, not an alert");
    let n = u16::from_be_bytes([out[3], out[4]]) as usize;
    let first = &out[5..5 + n];
    assert_eq!(first[0], 2, "ServerHello");
    let sh = hs12::parse_server_hello12_full(&first[4..], &[0xcca9, 0xc02b], &[], true, &[], false, false, false, false, true).unwrap();
    assert!(!sh.ems, "the server must not claim extended_master_secret to a client that did not offer it");
    assert!(!sh.ticket_ack && !sh.resumed);
    // the default parser (no opt-in) refuses the very same ServerHello
    assert!(hs12::parse_server_hello12_full(&first[4..], &[0xcca9, 0xc02b], &[], true, &[], false, false, false, false, false).is_err());
}

#[test]
fn opt_in_changes_nothing_between_two_ferrotls_peers() {
    let p = pki(&["localhost"]);
    let scfg = Arc::new(server(&p).allow_no_extended_master_secret());
    let ccfg = Arc::new(ClientConfig::new(&roots(&p.ca_pem)).unwrap().allow_no_extended_master_secret().tls12_only());
    let mut c = ClientSession::new(ccfg, PeerName::try_from("localhost").unwrap()).unwrap();
    let mut s = ServerSession::new(scfg).unwrap();
    let mut buf = Vec::new();
    for _ in 0..20 {
        buf.clear();
        while c.has_output() {
            c.send_to(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.recv_from(&mut rd).unwrap();
            s.advance().unwrap();
        }
        buf.clear();
        while s.has_output() {
            s.send_to(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.recv_from(&mut rd).unwrap();
            c.advance().unwrap();
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.protocol(), Some("TLS 1.2"));
}

#[test]
fn a_tls11_client_is_refused() {
    let p = pki(&["localhost"]);
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    // minimal TLS 1.1 ClientHello: client_version 0x0302, no extensions
    let mut body = vec![3, 2];
    body.extend_from_slice(&[1; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 4, 0xc0, 0x2f, 0x00, 0x2f]);
    body.extend_from_slice(&[1, 0]);
    let mut m = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    m.extend_from_slice(&body);
    let mut rec = vec![22, 3, 1, (m.len() >> 8) as u8, m.len() as u8];
    rec.extend_from_slice(&m);
    let mut rd = &rec[..];
    let mut failed = false;
    while !rd.is_empty() {
        s.recv_from(&mut rd).unwrap();
        failed |= s.advance().is_err();
    }
    assert!(failed);
    let mut out = Vec::new();
    while s.has_output() {
        s.send_to(&mut out).unwrap();
    }
    assert_eq!(out[out.len() - 1], 70, "protocol_version");
}

/// After our close_notify, a peer's KeyUpdate request must not turn the clean close into an error (RFC 8446 4.6.3).
#[test]
fn key_update_request_after_our_close_notify_is_not_an_error() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client(&p)), name()).unwrap();
    let mut s = ServerSession::new(Arc::new(server(&p))).unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol(), Some("TLS 1.3"));
    c.close();
    s.rotate_keys().unwrap(); // KeyUpdate(update_requested) crosses our close_notify
    let mut wire = Vec::new();
    while s.has_output() {
        s.send_to(&mut wire).unwrap();
    }
    let mut rd = &wire[..];
    while !rd.is_empty() {
        c.recv_from(&mut rd).unwrap();
        c.advance().expect("a KeyUpdate after our close_notify is not an error");
    }
    let mut out = Vec::new();
    while c.has_output() {
        c.send_to(&mut out).unwrap();
    }
    // the server sees our close_notify and, crucially, nothing was sent after it by the client
    let mut rd = &out[..];
    let mut closed = false;
    while !rd.is_empty() {
        s.recv_from(&mut rd).unwrap();
        closed |= s.advance().unwrap().peer_closed();
    }
    assert!(closed);
}

/// A server with an ECDSA and an RSA identity must serve a client that only offers RSA suites with the RSA identity.
#[test]
fn identity_and_suite_are_chosen_together() {
    use ferrotls::tls::conn::{generate_identity_ecdsa, ServerConfig as Low};
    use ferrotls::tls::engine::Engine;
    use ferrotls::tls::handshake as hs;
    let (ec_cert, ec_key) = generate_identity_ecdsa(&["ferro.test"]).unwrap();
    let f = |n: &str| std::fs::read_to_string(format!("tests/fixtures/pki/{n}")).unwrap();
    let rsa_chain = format!("{}{}", f("rsa-leaf.pem"), f("rsa-int.pem"));
    let mut cfg = Low::from_pem(&ec_cert, &ec_key).unwrap();
    cfg.add_identity_pem(&rsa_chain, &f("rsa-leaf.key.pem")).unwrap();
    let ch = |suites: &[u16]| {
        let m = hs::build_client_hello(&hs::ClientHelloParams {
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        psk_modes: &[],
            random: &[1; 32],
            session_id: &[],
            suites: &[],
            groups: &[hs::GROUP_X25519],
            shares: &[],
            server_name: None,
            sig_algs: &ferrotls::tls::hs12::sig_algs12(),
            sig_algs_cert: None,
            alpn: &[],
            cookie: None,
            psk: None,
            tls12_suites: suites,
            ocsp: false,
            tls13: false,
         ticket12: None, ech: None, early_data: false });
        let mut rec = vec![22, 3, 3, (m.len() >> 8) as u8, m.len() as u8];
        rec.extend_from_slice(&m);
        rec
    };
    for (suites, want_cert) in [(&[0xc02fu16][..], f("rsa-leaf.pem")), (&[0xc02b][..], String::new())] {
        let mut e = Engine::server(&cfg).unwrap();
        e.feed(&ch(suites));
        let _ = e.process();
        let out = e.take_output();
        assert_eq!(out[0], 22, "a handshake flight, not an alert");
        assert_eq!(out[5], 2, "ServerHello");
        // the first certificate in the flight identifies which identity was used
        let leaf_der = ferrotls::tls::pem::pem_decode("CERTIFICATE", want_cert.split_inclusive("-----END CERTIFICATE-----").next().unwrap_or("")).ok();
        if let Some(der) = leaf_der {
            assert!(out.windows(der.len()).any(|w| w == der.as_slice()), "the RSA identity was served");
        }
    }
}
