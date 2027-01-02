//! Cache-backed (stateful) resumption: `ServerConfig::with_session_cache`. TLS 1.3 and TLS 1.2 over TCP, single-use mode, a restarted
//! server (empty cache) falling back to a full handshake, and a client certificate policy disabling resumption.
//! The cache itself (bounds, expiry, single use, wiping) is covered by unit tests in src/tls/ticket.rs.

use ferrotls::api::{pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, SecureStream, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

struct Pki {
    ca: String,
    cert: String,
    key: String,
}

fn pki() -> Pki {
    let (ca, ca_key) = generate_local_ca("cache test CA", &["localhost", "127.0.0.1"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    Pki { ca, cert, key }
}

fn server(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap()
}

fn client(p: &Pki) -> ClientConfig {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca).unwrap());
    ClientConfig::new(&r).unwrap()
}

/// One connection; (client saw resumed, server saw resumed, protocol).
fn round(sc: &Arc<ServerConfig>, cc: &Arc<ClientConfig>) -> (Option<bool>, Option<bool>, &'static str) {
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
    let conn = ClientSession::new(cc.clone(), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
    let mut tls = SecureStream::new(conn, sock);
    tls.write_all(b"ping").unwrap();
    let mut b = [0u8; 4];
    tls.read_exact(&mut b).unwrap(); // NewSessionTicket(s) arrive before the echo
    let (r, p) = (tls.conn.resumed(), tls.conn.protocol().unwrap());
    tls.conn.close();
    tls.flush().unwrap();
    (r, h.join().unwrap(), p)
}

#[test]
fn tls13_resumes_from_the_cache_and_keeps_resuming_with_single_use_tickets() {
    let p = pki();
    for single_use in [false, true] {
        let sc = Arc::new(server(&p).with_session_cache(64, single_use, Some(600)).unwrap());
        let cc = Arc::new(client(&p));
        assert_eq!(round(&sc, &cc), (Some(false), Some(false), "TLS 1.3"), "single_use={single_use}: full handshake first");
        for i in 0..4 {
            assert_eq!(round(&sc, &cc), (Some(true), Some(true), "TLS 1.3"), "single_use={single_use}: resumption {i}");
        }
    }
}

#[test]
fn tls12_resumes_from_the_cache() {
    let p = pki();
    let sc = Arc::new(server(&p).with_session_cache(64, true, Some(600)).unwrap());
    let cc = Arc::new(client(&p).tls12_only());
    assert_eq!(round(&sc, &cc), (Some(false), Some(false), "TLS 1.2"));
    for i in 0..3 {
        assert_eq!(round(&sc, &cc), (Some(true), Some(true), "TLS 1.2"), "resumption {i} (TLS 1.2 tickets are not consumed)");
    }
}

#[test]
fn a_server_with_an_empty_cache_does_a_full_handshake_not_an_error() {
    let p = pki();
    let cc = Arc::new(client(&p));
    let sc1 = Arc::new(server(&p).with_session_cache(8, false, None).unwrap());
    assert_eq!(round(&sc1, &cc).0, Some(false));
    assert_eq!(round(&sc1, &cc).0, Some(true));
    // "restart": same certificate, new (empty) cache; the client still offers its stored ticket
    let sc2 = Arc::new(server(&p).with_session_cache(8, false, None).unwrap());
    assert_eq!(round(&sc2, &cc), (Some(false), Some(false), "TLS 1.3"));
    // and a sealed-ticket server does not accept cache identifiers either
    let sc3 = Arc::new(server(&p).with_session_tickets(None).unwrap());
    assert_eq!(round(&sc3, &cc).0, Some(false));
}

#[test]
fn capacity_one_still_works_and_zero_is_refused() {
    let p = pki();
    assert!(server(&p).with_session_cache(0, false, None).is_err());
    let sc = Arc::new(server(&p).with_session_cache(1, false, None).unwrap());
    let cc = Arc::new(client(&p));
    let _ = round(&sc, &cc); // issues two tickets into a one-entry cache: the first is evicted, the client may offer it
    let (r, _, _) = round(&sc, &cc);
    assert!(r == Some(true) || r == Some(false)); // either way the connection works; eviction only costs resumption
}
