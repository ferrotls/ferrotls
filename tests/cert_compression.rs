//! RFC 8879 certificate compression (zlib) between two FerroTLS peers, plus limits of the message decoder.

use ferrotls::api::{pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki() -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("compression test CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    r
}

fn server_cfg(p: &Pki, on: bool) -> ServerConfig {
    let c = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    if on { c.with_certificate_compression() } else { c }
}

fn client_cfg(p: &Pki, on: bool) -> ClientConfig {
    let c = ClientConfig::new(&roots(&p.ca_pem)).unwrap();
    if on { c.offer_certificate_compression() } else { c }
}

/// One echo exchange; returns (client saw compression, server saw compression, protocol).
fn run(sc: ServerConfig, cc: ClientConfig) -> (bool, bool, &'static str) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = Arc::new(sc);
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut b = [0u8; 4];
        {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.read_exact(&mut b).unwrap();
            tls.write_all(&b).unwrap();
            tls.flush().unwrap();
        }
        conn.certificate_compressed()
    });
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
    let proto;
    {
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        tls.write_all(b"ping").unwrap();
        let mut r = [0u8; 4];
        tls.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"ping");
    }
    proto = conn.protocol().unwrap();
    (conn.certificate_compressed(), h.join().unwrap(), proto)
}

#[test]
fn compression_is_used_only_when_both_sides_ask() {
    let p = pki();
    assert_eq!(run(server_cfg(&p, true), client_cfg(&p, true)), (true, true, "TLS 1.3"));
    assert_eq!(run(server_cfg(&p, true), client_cfg(&p, false)), (false, false, "TLS 1.3"), "client did not offer");
    assert_eq!(run(server_cfg(&p, false), client_cfg(&p, true)), (false, false, "TLS 1.3"), "server not enabled");
    assert_eq!(run(server_cfg(&p, false), client_cfg(&p, false)), (false, false, "TLS 1.3"));
}

#[test]
fn tls12_is_not_affected() {
    let p = pki();
    let (c, s, proto) = run(server_cfg(&p, true), client_cfg(&p, true).tls12_only());
    assert_eq!((c, s, proto), (false, false, "TLS 1.2"));
}

#[test]
fn a_resumed_handshake_sends_no_certificate_at_all() {
    let p = pki();
    let sc = Arc::new(server_cfg(&p, true).with_session_tickets(Some(600)).unwrap());
    let cc = Arc::new(client_cfg(&p, true));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc2 = sc.clone();
    let h = thread::spawn(move || {
        let mut out = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc2.clone()).unwrap();
            let mut b = [0u8; 4];
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.read_exact(&mut b).unwrap();
            tls.write_all(&b).unwrap();
            tls.flush().unwrap();
            drop(tls);
            out.push((conn.certificate_compressed(), conn.resumed()));
        }
        out
    });
    let mut res = Vec::new();
    for _ in 0..2 {
        let mut sock = TcpStream::connect(addr).unwrap();
        let mut conn = ClientSession::new(cc.clone(), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        tls.write_all(b"ping").unwrap();
        let mut r = [0u8; 4];
        tls.read_exact(&mut r).unwrap();
        // let the NewSessionTicket arrive before the next connection
        let _ = tls.read(&mut [0u8; 1]).ok();
        drop(tls);
        res.push((conn.certificate_compressed(), conn.resumed()));
    }
    let srv = h.join().unwrap();
    assert_eq!(res[0].0, true);
    assert_eq!(srv[0], (true, Some(false)));
    assert_eq!(res[1].1, Some(true), "the second connection must resume");
    {
        assert_eq!(res[1].0, false, "no Certificate message on a resumed handshake");
        assert_eq!(srv[1], (false, Some(true)));
    }
}

/// Mutual TLS: (server's certificate compressed, client's certificate compressed as seen by the client, as seen by the server).
fn run_mtls(p: &Pki, server_on: bool, client_on: bool) -> (bool, bool, bool) {
    let sc = server_cfg(p, server_on).with_client_auth(&roots(&p.ca_pem), ferrotls::api::ClientAuth::Required).unwrap();
    let cc = client_cfg(p, client_on)
        .with_identity(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap())
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = Arc::new(sc);
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut b = [0u8; 4];
        {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.read_exact(&mut b).unwrap();
            tls.write_all(&b).unwrap();
            tls.flush().unwrap();
        }
        assert!(conn.peer_certificates().is_some_and(|c| !c.is_empty()), "the server saw the client certificate");
        conn.client_certificate_compressed()
    });
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
    {
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        tls.write_all(b"mtls").unwrap();
        let mut r = [0u8; 4];
        tls.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"mtls");
    }
    let server_saw = h.join().unwrap();
    (conn.certificate_compressed(), conn.client_certificate_compressed(), server_saw)
}

#[test]
fn client_certificate_is_compressed_only_when_both_opt_in() {
    let p = pki();
    assert_eq!(run_mtls(&p, true, true), (true, true, true));
    assert_eq!(run_mtls(&p, true, false), (false, false, false), "client did not opt in");
    assert_eq!(run_mtls(&p, false, true), (false, false, false), "server did not say it accepts it");
    assert_eq!(run_mtls(&p, false, false), (false, false, false));
}
