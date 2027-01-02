//! The FerroTLS session API over real TCP sockets and in-memory pumps.

use ferrotls::api;
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use api::{pem_load, ClientConfig, ClientSession, TrustRoots, ServerConfig, ServerSession, PeerName, BorrowedStream, SecureStream};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki(names: &[&str]) -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("compat test CA", &["localhost", "127.0.0.1"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, names).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    let (ok, bad) = r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    assert_eq!((ok, bad), (1, 0));
    r
}

fn server_config(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
}

fn client_config(p: &Pki) -> ClientConfig {
    ClientConfig::new(&roots(&p.ca_pem)).unwrap()
}

/// A simple echo server: accept, wrap in a ServerSession, `BorrowedStream`, echo until EOF.
fn echo_server(cfg: Arc<ServerConfig>) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(cfg).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut buf = [0u8; 4096];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    tls.write_all(&buf[..n]).unwrap();
                    tls.flush().unwrap();
                }
                Err(e) => panic!("server read: {e}"),
            }
        }
        conn.close();
        let _ = conn.pump(&mut sock);
    });
    (addr, h)
}

#[test]
fn stream_borrowed_client_and_server_echo_with_verified_chain() {
    let p = pki(&["localhost", "127.0.0.1"]);
    let (addr, h) = echo_server(Arc::new(server_config(&p)));
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(client_config(&p)), "localhost".try_into().map(|n: PeerName| n.to_owned()).unwrap()).unwrap();
    let mut tls = BorrowedStream::new(&mut conn, &mut sock);
    tls.write_all(b"hello ferrotls").unwrap();
    let mut got = vec![0u8; 14];
    tls.read_exact(&mut got).unwrap();
    assert_eq!(got, b"hello ferrotls");
    assert_eq!(conn.protocol(), Some("TLS 1.3"));
    assert!(conn.cipher_suite().is_some());
    assert_eq!(conn.peer_certificates().unwrap().len(), 1);
    conn.close();
    conn.pump(&mut sock).unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    h.join().unwrap();
}

#[test]
fn stream_owned_reads_to_clean_end_of_stream() {
    let p = pki(&["localhost"]);
    let (addr, h) = echo_server(Arc::new(server_config(&p)));
    let sock = TcpStream::connect(addr).unwrap();
    let conn = ClientSession::new(Arc::new(client_config(&p)), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
    let mut tls = SecureStream::new(conn, sock);
    tls.write_all(b"ping").unwrap();
    let mut b = [0u8; 4];
    tls.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
    tls.conn.close();
    tls.flush().unwrap();
    // server answers with close_notify: a clean Ok(0), not an error
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    h.join().unwrap();
}

#[test]
fn manual_sans_io_loop() {
    // recv_from / advance / send_to pumped by hand between two in-memory connections
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client_config(&p)), "localhost".try_into().map(|n: PeerName| n.to_owned()).unwrap()).unwrap();
    let mut s = ServerSession::new(Arc::new(server_config(&p))).unwrap();
    c.writer().write_all(b"early bytes written before the handshake finished").unwrap();
    for _ in 0..50 {
        let mut wire = Vec::new();
        while c.has_output() {
            c.send_to(&mut wire).unwrap();
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            s.recv_from(&mut rd).unwrap();
            s.advance().unwrap();
        }
        let mut wire = Vec::new();
        while s.has_output() {
            s.send_to(&mut wire).unwrap();
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            c.recv_from(&mut rd).unwrap();
            c.advance().unwrap();
        }
        if !c.is_handshaking() && !s.is_handshaking() && !c.has_output() {
            break;
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    let mut wire = Vec::new();
    while c.has_output() {
        c.send_to(&mut wire).unwrap();
    }
    let mut rd = &wire[..];
    while !rd.is_empty() {
        s.recv_from(&mut rd).unwrap();
        let st = s.advance().unwrap();
        assert!(!st.peer_closed());
    }
    let mut got = vec![0u8; 49];
    s.reader().read_exact(&mut got).unwrap();
    assert_eq!(got, b"early bytes written before the handshake finished");
    assert_eq!(s.reader().read(&mut [0u8; 8]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn alpn_is_negotiated() {
    let p = pki(&["localhost"]);
    let sc = server_config(&p).with_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let cc = client_config(&p).with_alpn(&[b"http/1.1"]).unwrap();
    let (addr, h) = echo_server(Arc::new(sc));
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(cc), "localhost".try_into().map(|n: PeerName| n.to_owned()).unwrap()).unwrap();
    conn.pump(&mut sock).unwrap();
    assert_eq!(conn.alpn_protocol(), Some(&b"http/1.1"[..]));
    conn.close();
    conn.pump(&mut sock).unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    h.join().unwrap();
}

#[test]
fn wrong_name_and_unknown_ca_fail_in_the_handshake() {
    let p = pki(&["localhost"]);
    let other = pki(&["localhost"]);
    for (cc, name) in [(client_config(&p), "127.0.0.1"), (client_config(&other), "localhost")] {
        let (addr, h) = echo_server(Arc::new(server_config(&p)));
        let mut sock = TcpStream::connect(addr).unwrap();
        let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from(name).map(|n| n.to_owned()).unwrap()).unwrap();
        let err = conn.pump(&mut sock).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert!(conn.advance().is_err(), "the failure is sticky");
        drop(sock);
        let _ = h.join();
    }
}

#[test]
fn truncation_without_close_notify_is_an_error_not_eof() {
    let p = pki(&["localhost"]);
    let cfg = Arc::new(server_config(&p));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(cfg).unwrap();
        conn.pump(&mut sock).unwrap();
        conn.writer().write_all(b"partial").unwrap();
        conn.pump(&mut sock).unwrap();
        // drop the socket with no close_notify
    });
    let sock = TcpStream::connect(addr).unwrap();
    let conn = ClientSession::new(Arc::new(client_config(&p)), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
    let mut tls = SecureStream::new(conn, sock);
    let mut b = [0u8; 7];
    tls.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"partial");
    let e = tls.read(&mut b).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof);
    h.join().unwrap();
}

#[test]
fn client_certificates_are_presented_and_verified() {
    let (ca, ca_key) = generate_local_ca("mtls CA", &["localhost", "127.0.0.1"]).unwrap();
    let (s_cert, s_key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let (c_cert, c_key) = issue_identity(&ca, &ca_key, &["127.0.0.1"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&s_cert).unwrap(), pem_load::private_key(&s_key).unwrap().unwrap())
        .unwrap()
        .with_client_auth(&roots(&ca), api::ClientAuth::Required)
        .unwrap();
    // a client with a certificate is served
    let cc = ClientConfig::new(&roots(&ca))
        .unwrap()
        .with_identity(pem_load::certs(&c_cert).unwrap(), pem_load::private_key(&c_key).unwrap().unwrap())
        .unwrap();
    let (addr, h) = echo_server(Arc::new(sc));
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
    let mut tls = BorrowedStream::new(&mut conn, &mut sock);
    tls.write_all(b"mtls").unwrap();
    let mut b = [0u8; 4];
    tls.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"mtls");
    conn.close();
    conn.pump(&mut sock).unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    h.join().unwrap();
}

#[test]
fn connections_and_configs_can_move_between_threads() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    send::<ClientSession>();
    send::<ServerSession>();
    send::<SecureStream<ClientSession, TcpStream>>();
    send::<Arc<ClientConfig>>();
    sync::<ClientConfig>();
    sync::<ServerConfig>();
}

#[test]
fn name_and_key_wrappers() {
    assert!(PeerName::try_from("exa mple.com").is_err());
    assert!(matches!(PeerName::try_from("127.0.0.1").unwrap(), PeerName::IpAddress(_)));
    assert!(matches!(PeerName::try_from("example.com").unwrap(), PeerName::DnsName(_)));
    let k = api::KeyDer::from(api::Pkcs8Der::from(vec![1, 2, 3]));
    assert!(!format!("{k:?}").contains("1, 2, 3"), "key bytes are never printed");
}

#[test]
fn security_defaults_fail_closed() {
    // a client with no trust roots is refused outright; there is no way to build one that accepts anything
    assert!(ClientConfig::new(&TrustRoots::empty()).is_err());
    // client authentication needs roots
    let p = pki(&["localhost"]);
    let none = TrustRoots::empty();
    assert!(server_config(&p).with_client_auth(&none, api::ClientAuth::Required).is_err());
    // an unknown ALPN size is refused before any byte is sent
    assert!(client_config(&p).with_alpn(&[b""]).is_err());
}

#[test]
fn a_required_client_certificate_is_enforced() {
    let (ca, ca_key) = generate_local_ca("mtls CA", &["localhost"]).unwrap();
    let (s_cert, s_key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&s_cert).unwrap(), pem_load::private_key(&s_key).unwrap().unwrap())
        .unwrap()
        .with_client_auth(&roots(&ca), api::ClientAuth::Required)
        .unwrap();
    let cc = ClientConfig::new(&roots(&ca)).unwrap(); // no client certificate
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = Arc::new(sc);
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        conn.pump(&mut sock).is_err()
    });
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
    let _ = conn.pump(&mut sock);
    assert!(h.join().unwrap(), "the server refused the client without a certificate");
}

#[test]
fn an_error_is_final_and_repeats() {
    let p = pki(&["localhost"]);
    let mut c = ClientSession::new(Arc::new(client_config(&p)), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
    let mut wire: &[u8] = b"\x17\x03\x03\x00\x05abcde";
    let mut e1 = None;
    while !wire.is_empty() {
        c.recv_from(&mut wire).unwrap();
        if let Err(e) = c.advance() {
            e1 = Some(e);
            break;
        }
    }
    let e1 = e1.expect("a record of the wrong type during the handshake is an error");
    let e2 = c.advance().unwrap_err();
    assert_eq!(e1, e2);
    assert!(c.recv_from(&mut &b"x"[..]).is_err());
    assert!(c.reader().read(&mut [0u8; 4]).is_err());
}

#[test]
fn tickets_and_extra_identities_are_available() {
    let p = pki(&["localhost"]);
    let q = pki(&["other.localhost"]);
    let sc = server_config(&p)
        .with_identity(pem_load::certs(&q.cert_pem).unwrap(), pem_load::private_key(&q.key_pem).unwrap().unwrap())
        .unwrap()
        .with_session_tickets(Some(600))
        .unwrap();
    let cfg = Arc::new(client_config(&p));
    let sc = Arc::new(sc);
    // first connection: full handshake; second: resumed from the ticket the first one received
    for round in 0..2 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = sc.clone();
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 2];
            tls.read_exact(&mut b).unwrap();
            tls.write_all(&b).unwrap();
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest);
        });
        let sock = TcpStream::connect(addr).unwrap();
        let conn = ClientSession::new(cfg.clone(), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
        let mut tls = SecureStream::new(conn, sock);
        tls.write_all(b"ok").unwrap();
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).unwrap(); // the NewSessionTicket arrives before the echo
        assert_eq!(tls.conn.resumed(), Some(round == 1), "round {round}");
        tls.conn.close();
        tls.flush().unwrap();
        h.join().unwrap();
    }
}

mod groups {
    use super::*;
    use api::KeyExchangeGroup as G;

    /// One handshake over TCP; returns the group each side saw (or the client's error).
    fn negotiate(client: &[G], server: &[G], tls12_client: bool) -> Result<(Option<G>, Option<G>, &'static str), api::Error> {
        let p = pki(&["localhost"]);
        let mut sc = server_config(&p);
        if !server.is_empty() {
            sc = sc.with_groups(server).unwrap();
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = Arc::new(sc);
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let r = {
                let mut tls = BorrowedStream::new(&mut conn, &mut sock);
                let mut b = [0u8; 8];
                tls.read(&mut b).and_then(|n| tls.write_all(&b[..n]).map(|_| n))
            };
            (r.ok().map(|_| conn.key_exchange_group()), ())
        });
        let mut cc = client_config(&p);
        if !client.is_empty() {
            cc = cc.with_groups(client).unwrap();
        }
        if tls12_client {
            cc = cc.tls12_only();
        }
        let mut sock = TcpStream::connect(addr).unwrap();
        let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost".to_string()).unwrap())?;
        let r = {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.write_all(b"ping").and_then(|_| tls.read_exact(&mut [0u8; 4]))
        };
        drop(sock);
        let (srv, _) = h.join().unwrap();
        r.map_err(|e| api::Error::General(e.to_string()))?;
        Ok((conn.key_exchange_group(), srv.flatten(), conn.protocol().unwrap()))
    }

    #[test]
    fn the_default_prefers_the_post_quantum_hybrid() {
        let (c, s, v) = negotiate(&[], &[], false).unwrap();
        assert_eq!((c, s, v), (Some(G::X25519MlKem768), Some(G::X25519MlKem768), "TLS 1.3"));
    }

    #[test]
    fn a_client_without_the_hybrid_gets_x25519() {
        let (c, s, _) = negotiate(&[G::X25519, G::Secp256r1], &[], false).unwrap();
        assert_eq!((c, s), (Some(G::X25519), Some(G::X25519)));
    }

    #[test]
    fn the_server_prefers_a_group_the_client_already_sent_a_share_for() {
        // the client sends shares for X25519 only; the server would rank P-256 first but does not spend a round trip
        let (c, _, _) = negotiate(&[G::X25519, G::Secp256r1], &[G::Secp256r1, G::X25519], false).unwrap();
        assert_eq!(c, Some(G::X25519));
    }

    #[test]
    fn a_hello_retry_request_finds_a_mutual_group_without_a_share() {
        // shares go out for the hybrid and P-256 (the first classical group); the server only has X25519
        let (c, s, _) = negotiate(&[G::X25519MlKem768, G::Secp256r1, G::X25519], &[G::X25519], false).unwrap();
        assert_eq!((c, s), (Some(G::X25519), Some(G::X25519)));
    }

    #[test]
    fn hybrid_only_works_against_a_hybrid_server_and_fails_closed_otherwise() {
        let (c, _, _) = negotiate(&[G::X25519MlKem768], &[], false).unwrap();
        assert_eq!(c, Some(G::X25519MlKem768));
        assert!(negotiate(&[G::X25519MlKem768], &[G::X25519], false).is_err(), "no group in common: refused, no downgrade");
    }

    #[test]
    fn ffdhe_is_never_in_the_default_list() {
        assert!(!G::DEFAULT.iter().any(|g| format!("{g:?}").starts_with("Ffdhe")));
        // a default client against an FFDHE-only server finds nothing in common
        assert!(negotiate(&[], &[G::Ffdhe2048], false).is_err());
    }

    #[test]
    fn every_ffdhe_group_works_between_two_ferrotls_peers() {
        for g in [G::Ffdhe2048, G::Ffdhe3072, G::Ffdhe4096] {
            let (c, s, v) = negotiate(&[g], &[g], false).unwrap();
            assert_eq!((c, s, v), (Some(g), Some(g), "TLS 1.3"), "{g:?}");
        }
    }

    #[test]
    fn ffdhe_is_tls13_only() {
        assert!(negotiate(&[G::Ffdhe2048], &[G::Ffdhe2048], true).is_err(), "TLS 1.2 has no FFDHE here");
    }

    #[test]
    fn a_hello_retry_request_can_switch_to_ffdhe() {
        // the client sends a share for X25519 only; the server has only FFDHE-3072, which the client lists second
        let (c, s, _) = negotiate(&[G::X25519, G::Ffdhe3072], &[G::Ffdhe3072], false).unwrap();
        assert_eq!((c, s), (Some(G::Ffdhe3072), Some(G::Ffdhe3072)));
    }

    #[test]
    fn tls12_never_uses_the_hybrid() {
        let (c, _, v) = negotiate(&[G::X25519MlKem768, G::Secp256r1], &[], true).unwrap();
        assert_eq!((v, c), ("TLS 1.2", Some(G::Secp256r1)));
        assert!(negotiate(&[G::X25519MlKem768], &[], true).is_err());
    }

    #[test]
    fn bad_lists_are_refused() {
        let p = pki(&["localhost"]);
        assert!(client_config(&p).with_groups(&[]).is_err());
        assert!(client_config(&p).with_groups(&[G::X25519, G::X25519]).is_err());
        assert!(server_config(&p).with_groups(&[]).is_err());
        assert!(server_config(&p).with_groups(&[G::Secp384r1, G::Secp384r1]).is_err());
    }
}

mod export_and_keylog {
    use super::*;
    use api::{ExportError, KeyLog};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Collect(Mutex<Vec<(String, [u8; 32], Vec<u8>)>>);
    impl KeyLog for Collect {
        fn log(&self, label: &str, cr: &[u8; 32], secret: &[u8]) {
            self.0.lock().unwrap().push((label.to_string(), *cr, secret.to_vec()));
        }
    }

    /// Runs a handshake in memory; returns both sessions.
    fn connect(tls12: bool, log: Option<Arc<Collect>>) -> (ClientSession, ServerSession) {
        let p = pki(&["localhost"]);
        let mut sc = server_config(&p);
        let mut cc = client_config(&p);
        if let Some(l) = log {
            sc = sc.with_key_log(l.clone());
            cc = cc.with_key_log(l);
        }
        if tls12 {
            cc = cc.tls12_only();
        }
        let mut c = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
        let mut s = ServerSession::new(Arc::new(sc)).unwrap();
        for _ in 0..20 {
            let mut buf = Vec::new();
            while c.has_output() {
                c.send_to(&mut buf).unwrap();
            }
            let mut d = &buf[..];
            while !d.is_empty() {
                s.recv_from(&mut d).unwrap();
                s.advance().unwrap();
            }
            let mut buf = Vec::new();
            while s.has_output() {
                s.send_to(&mut buf).unwrap();
            }
            let mut d = &buf[..];
            while !d.is_empty() {
                c.recv_from(&mut d).unwrap();
                c.advance().unwrap();
            }
            if !c.is_handshaking() && !s.is_handshaking() && !c.has_output() && !s.has_output() {
                break;
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking());
        (c, s)
    }

    #[test]
    fn both_ends_export_the_same_keying_material() {
        for tls12 in [false, true] {
            let (c, s) = connect(tls12, None);
            let (mut a, mut b, mut other, mut nocontext) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
            c.export_keying_material(b"EXPERIMENTAL ferro test", Some(b"ctx"), &mut a).unwrap();
            s.export_keying_material(b"EXPERIMENTAL ferro test", Some(b"ctx"), &mut b).unwrap();
            assert_eq!(a, b, "tls12={tls12}");
            assert_ne!(a, [0u8; 32]);
            s.export_keying_material(b"EXPERIMENTAL other", Some(b"ctx"), &mut other).unwrap();
            assert_ne!(a, other, "labels are independent");
            s.export_keying_material(b"EXPERIMENTAL ferro test", Some(b"ctx2"), &mut other).unwrap();
            assert_ne!(a, other, "contexts are independent");
            s.export_keying_material(b"EXPERIMENTAL ferro test", None, &mut nocontext).unwrap();
            assert_ne!(a, nocontext);
            // a longer output starts with the shorter one only in TLS 1.2 (PRF); in TLS 1.3 the length is bound in
            let mut long = [0u8; 64];
            c.export_keying_material(b"EXPERIMENTAL ferro test", Some(b"ctx"), &mut long).unwrap();
            assert_eq!(tls12, long[..32] == a, "tls12={tls12}");
        }
    }

    #[test]
    fn labels_are_checked_and_tls12_reserves_protocol_labels() {
        let (c, _) = connect(false, None);
        let mut o = [0u8; 16];
        assert_eq!(c.export_keying_material(b"", None, &mut o), Err(ExportError::BadLabel));
        assert_eq!(c.export_keying_material(&[b'x'; 300], None, &mut o), Err(ExportError::BadLabel));
        let (c12, _) = connect(true, None);
        for l in [&b"master secret"[..], b"key expansion", b"client finished", b"server finished", b"extended master secret x"] {
            assert_eq!(c12.export_keying_material(l, None, &mut o), Err(ExportError::BadLabel), "{:?}", String::from_utf8_lossy(l));
        }
        // before the handshake finishes nothing can be exported
        let p = pki(&["localhost"]);
        let fresh = ClientSession::new(Arc::new(client_config(&p)), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
        assert!(fresh.export_keying_material(b"x", None, &mut o).is_err());
    }

    #[test]
    fn the_key_log_has_the_nss_labels_and_matching_secrets_on_both_ends() {
        let log = Arc::new(Collect::default());
        let (c, _s) = connect(false, Some(log.clone()));
        let lines = log.0.lock().unwrap().clone();
        let labels: Vec<&str> = lines.iter().map(|l| l.0.as_str()).collect();
        for want in ["CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET"] {
            assert_eq!(labels.iter().filter(|l| **l == want).count(), 2, "{want} is logged by both ends");
            let v: Vec<_> = lines.iter().filter(|l| l.0 == want).collect();
            assert_eq!(v[0].1, v[1].1, "same client_random");
            assert_eq!(v[0].2, v[1].2, "same secret on both ends: {want}");
        }
        assert!(lines.iter().all(|l| l.2.len() == 32 || l.2.len() == 48));
        let _ = c;
        let log12 = Arc::new(Collect::default());
        let _ = connect(true, Some(log12.clone()));
        let l12 = log12.0.lock().unwrap().clone();
        assert_eq!(l12.len(), 2);
        assert!(l12.iter().all(|l| l.0 == "CLIENT_RANDOM" && l.2.len() == 48));
        assert_eq!(l12[0].2, l12[1].2);
    }

    #[test]
    fn the_key_log_file_writes_whole_nss_lines_and_is_private() {
        let path = std::env::temp_dir().join(format!("ferro-keylog-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let f = api::KeyLogFile::open(path.to_str().unwrap()).unwrap();
        f.log("CLIENT_RANDOM", &[0xab; 32], &[1, 2, 3]);
        f.log("CLIENT_RANDOM", &[0xcd; 32], &[255]);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("CLIENT_RANDOM {} 010203\nCLIENT_RANDOM {} ff\n", "ab".repeat(32), "cd".repeat(32)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(&path);
    }
}

mod resolver {
    use super::*;
    use std::sync::Mutex;

    struct Ca {
        pem: String,
        key: String,
    }
    fn ca() -> Ca {
        let (pem, key) = generate_local_ca("resolver test CA", &["localhost", "tenant.test", "other.test"]).unwrap();
        Ca { pem, key }
    }
    fn key_for(ca: &Ca, names: &[&str]) -> Arc<api::CertifiedKey> {
        let (c, k) = issue_identity(&ca.pem, &ca.key, names).unwrap();
        Arc::new(api::CertifiedKey::new(pem_load::certs(&c).unwrap(), pem_load::private_key(&k).unwrap().unwrap()).unwrap())
    }

    /// Serves whatever is currently in `slot` (a hot-reloadable certificate) and records what the hello said.
    struct Slot {
        slot: Mutex<Option<Arc<api::CertifiedKey>>>,
        seen: Mutex<Vec<(Option<String>, bool)>>,
    }
    impl api::ResolvesServerCert for Slot {
        fn resolve(&self, h: &api::ClientHelloInfo<'_>) -> Option<Arc<api::CertifiedKey>> {
            self.seen.lock().unwrap().push((h.server_name.map(String::from), !h.signature_schemes.is_empty()));
            self.slot.lock().unwrap().clone()
        }
    }

    /// One handshake; the leaf certificate the client saw, or the client's error.
    fn connect(server: ServerConfig, client: ClientConfig, name: &str) -> Result<Vec<u8>, String> {
        let (addr, h) = echo_server(Arc::new(server));
        let mut sock = TcpStream::connect(addr).unwrap();
        let mut conn = ClientSession::new(Arc::new(client), PeerName::try_from(name.to_string()).unwrap()).map_err(|e| e.to_string())?;
        let r = {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.write_all(b"ping").and_then(|_| tls.read_exact(&mut [0u8; 4]))
        };
        let leaf = conn.peer_certificates().map(|c| c[0].as_ref().to_vec());
        drop(sock);
        let _ = h.join();
        r.map_err(|e| e.to_string())?;
        Ok(leaf.unwrap())
    }

    fn base(ca: &Ca) -> ServerConfig {
        // the configured identity covers only "localhost"; the resolver is what serves other names
        let (c, k) = issue_identity(&ca.pem, &ca.key, &["localhost"]).unwrap();
        ServerConfig::new(pem_load::certs(&c).unwrap(), pem_load::private_key(&k).unwrap().unwrap()).unwrap()
    }
    fn client(ca: &Ca) -> ClientConfig {
        ClientConfig::new(&roots(&ca.pem)).unwrap()
    }

    #[test]
    fn resolver_serves_a_name_the_configured_identity_does_not_cover() {
        let ca = ca();
        let r = Arc::new(Slot { slot: Mutex::new(Some(key_for(&ca, &["tenant.test"]))), seen: Mutex::new(vec![]) });
        let leaf = connect(base(&ca).with_cert_resolver(r.clone()), client(&ca), "tenant.test").expect("resolver identity verifies");
        assert!(!leaf.is_empty());
        assert_eq!(r.seen.lock().unwrap().as_slice(), &[(Some("tenant.test".to_string()), true)]);
        // the same hello with the resolver removed: the configured identity does not cover the name, so the client refuses
        assert!(connect(base(&ca), client(&ca), "tenant.test").is_err());
    }

    #[test]
    fn hot_reload_changes_the_certificate_without_rebuilding_the_config() {
        let ca = ca();
        let r = Arc::new(Slot { slot: Mutex::new(Some(key_for(&ca, &["localhost"]))), seen: Mutex::new(vec![]) });
        let one = connect(base(&ca).with_cert_resolver(r.clone()), client(&ca), "localhost").unwrap();
        *r.slot.lock().unwrap() = Some(key_for(&ca, &["localhost"]));
        let two = connect(base(&ca).with_cert_resolver(r.clone()), client(&ca), "localhost").unwrap();
        assert_ne!(one, two, "the renewed certificate is served");
        assert_eq!(r.seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn no_opinion_falls_back_to_the_configured_identity_and_tls12_uses_the_resolver_too() {
        let ca = ca();
        let r = Arc::new(Slot { slot: Mutex::new(None), seen: Mutex::new(vec![]) });
        connect(base(&ca).with_cert_resolver(r.clone()), client(&ca), "localhost").expect("falls back");
        *r.slot.lock().unwrap() = Some(key_for(&ca, &["tenant.test"]));
        for tls12 in [false, true] {
            let c = if tls12 { client(&ca).tls12_only() } else { client(&ca) };
            connect(base(&ca).with_cert_resolver(r.clone()), c, "tenant.test").unwrap_or_else(|e| panic!("tls12={tls12}: {e}"));
        }
    }

    #[test]
    fn a_resolved_certificate_for_the_wrong_name_is_rejected_by_the_client() {
        let ca = ca();
        let r = Arc::new(Slot { slot: Mutex::new(Some(key_for(&ca, &["other.test"]))), seen: Mutex::new(vec![]) });
        // the resolver's choice is final (no silent switch to the configured "localhost" identity), and the client's
        // own name check still applies to it
        assert!(connect(base(&ca).with_cert_resolver(r), client(&ca), "localhost").is_err());
    }
}

mod ticket_keys {
    use super::*;

    /// One connection to a fresh single-shot server built from `sc`; the client config is reused so its ticket store
    /// carries the ticket over. Returns whether the handshake was a resumption.
    fn round(sc: ServerConfig, cfg: &Arc<ClientConfig>) -> Option<bool> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = Arc::new(sc);
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 2];
            tls.read_exact(&mut b).unwrap();
            tls.write_all(&b).unwrap();
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest);
        });
        let sock = TcpStream::connect(addr).unwrap();
        let conn = ClientSession::new(cfg.clone(), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
        let mut tls = SecureStream::new(conn, sock);
        tls.write_all(b"ok").unwrap();
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).unwrap();
        let r = tls.conn.resumed();
        tls.conn.close();
        tls.flush().unwrap();
        h.join().unwrap();
        r
    }

    fn server(p: &Pki, cur: &[u8; 32], prev: Option<&[u8; 32]>) -> ServerConfig {
        server_config(p).with_session_ticket_keys(cur, prev, Some(600)).unwrap()
    }

    #[test]
    fn servers_sharing_a_key_accept_each_others_tickets_and_rotation_keeps_old_tickets_for_one_generation() {
        let p = pki(&["localhost"]);
        let (k1, k2, k3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let cfg = Arc::new(client_config(&p));
        assert_eq!(round(server(&p, &k1, None), &cfg), Some(false), "first connection is a full handshake");
        // a different server process with the same key resumes it
        assert_eq!(round(server(&p, &k1, None), &cfg), Some(true));
        // rotation: new current, old one kept as previous: the ticket (issued under k1) still opens
        assert_eq!(round(server(&p, &k2, Some(&k1)), &cfg), Some(true));
        // a server that never had k1 falls back to a full handshake; the connection still works
        assert_eq!(round(server(&p, &k3, Some(&k2)), &Arc::new(client_config(&p))), Some(false));
        let fresh = Arc::new(client_config(&p));
        assert_eq!(round(server(&p, &k1, None), &fresh), Some(false));
        assert_eq!(round(server(&p, &k3, None), &fresh), Some(false), "a ticket from k1 means nothing to a k3-only server");
    }
}

mod resume12 {
    use super::*;

    /// One TLS 1.2 connection reusing `cfg` (and so its ticket store); (resumed, protocol) as the client saw them.
    fn round(sc: &Arc<ServerConfig>, cfg: &Arc<ClientConfig>) -> (Option<bool>, &'static str, Option<bool>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = sc.clone();
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 4];
            tls.read_exact(&mut b).unwrap();
            tls.write_all(&b).unwrap();
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest);
            drop(tls);
            conn.resumed()
        });
        let sock = TcpStream::connect(addr).unwrap();
        let conn = ClientSession::new(cfg.clone(), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
        let mut tls = SecureStream::new(conn, sock);
        tls.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        tls.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        let (r, p) = (tls.conn.resumed(), tls.conn.protocol().unwrap());
        tls.conn.close();
        tls.flush().unwrap();
        (r, p, h.join().unwrap())
    }

    #[test]
    fn tls12_tickets_resume_and_keep_resuming_with_a_fresh_ticket_each_time() {
        let p = pki(&["localhost"]);
        let sc = Arc::new(server_config(&p).with_session_tickets(Some(600)).unwrap());
        let cfg = Arc::new(client_config(&p).tls12_only());
        assert_eq!(round(&sc, &cfg), (Some(false), "TLS 1.2", Some(false)), "first connection: full handshake");
        for i in 0..3 {
            assert_eq!(round(&sc, &cfg), (Some(true), "TLS 1.2", Some(true)), "resumption {i}");
        }
    }

    #[test]
    fn a_server_without_the_key_does_a_full_handshake_and_a_server_without_tickets_never_resumes() {
        let p = pki(&["localhost"]);
        let cfg = Arc::new(client_config(&p).tls12_only());
        let a = Arc::new(server_config(&p).with_session_ticket_keys(&[1; 32], None, None).unwrap());
        assert_eq!(round(&a, &cfg).0, Some(false));
        // another server with a different key: the ticket does not open, full handshake, still works
        let b = Arc::new(server_config(&p).with_session_ticket_keys(&[2; 32], None, None).unwrap());
        assert_eq!(round(&b, &cfg).0, Some(false));
        // and that one issued a ticket of its own, which its own key accepts
        assert_eq!(round(&b, &cfg).0, Some(true));
        let none = Arc::new(server_config(&p));
        let cfg2 = Arc::new(client_config(&p).tls12_only());
        assert_eq!(round(&none, &cfg2).0, Some(false));
        assert_eq!(round(&none, &cfg2).0, Some(false), "no tickets issued, nothing to resume");
    }

    #[test]
    fn a_tls12_ticket_is_not_a_tls13_psk_and_the_other_way_round() {
        let p = pki(&["localhost"]);
        let sc = Arc::new(server_config(&p).with_session_tickets(Some(600)).unwrap());
        // one client config is TLS 1.2 only, the other TLS 1.3 only; they never share a store here, but each must
        // resume within its own version
        let c12 = Arc::new(client_config(&p).tls12_only());
        let c13 = Arc::new(client_config(&p).tls13_only());
        assert_eq!(round(&sc, &c12).0, Some(false));
        assert_eq!(round(&sc, &c13).0, Some(false));
        assert_eq!(round(&sc, &c13).0, Some(true));
        assert_eq!(round(&sc, &c12).0, Some(true));
    }

    #[test]
    fn rotating_ticket_keys_resume_until_the_key_is_forgotten() {
        let p = pki(&["localhost"]);
        let sc = Arc::new(server_config(&p).with_rotating_session_tickets(std::time::Duration::from_secs(1), Some(600)).unwrap());
        for (label, cfg) in [("tls1.2", Arc::new(client_config(&p).tls12_only())), ("tls1.3", Arc::new(client_config(&p).tls13_only()))] {
            assert_eq!(round(&sc, &cfg).0, Some(false), "{label}: full handshake");
            assert_eq!(round(&sc, &cfg).0, Some(true), "{label}: resumed within the first period");
            // every connection hands the client a fresh ticket under the then-current key; stay idle for more than two
            // periods so the key that sealed the last one has been forgotten
            std::thread::sleep(std::time::Duration::from_millis(2300));
            assert_eq!(round(&sc, &cfg).0, Some(false), "{label}: the ticket's key is gone, so a full handshake (and it still works)");
            assert_eq!(round(&sc, &cfg).0, Some(true), "{label}: and tickets work again");
        }
    }
}
