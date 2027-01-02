//! 0-RTT early data (RFC 8446 section 2.3 / 4.2.10 / 8.2) between FerroTLS endpoints over real sockets.
//! Interop with OpenSSL is in scripts/interop_early.sh.

use ferrotls::api::{self, pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, SecureStream, ServerConfig, ServerSession, TrustRoots};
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
    let (ca_pem, ca_key) = generate_local_ca("early test CA", &["localhost", "127.0.0.1"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn server(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
}

fn client(p: &Pki) -> Arc<ClientConfig> {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    Arc::new(ClientConfig::new(&r).unwrap().tls13_only())
}

const KEY: [u8; 32] = [7; 32];

struct Outcome {
    client_accepted: Option<bool>,
    resumed: Option<bool>,
    server_early: Vec<u8>,
    server_accepted: Option<bool>,
    server_ordinary: Vec<u8>,
}

/// One connection. The client offers `early` (if any) and, when the server did not take it, sends it again as ordinary data.
fn round(sc: &Arc<ServerConfig>, cc: &Arc<ClientConfig>, early: Option<&[u8]>) -> Outcome {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = sc.clone();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut got = Vec::new();
        let mut b = [0u8; 64];
        // the client's last ordinary message ends in '.'
        while !got.ends_with(b".") {
            let n = tls.read(&mut b).unwrap();
            assert!(n > 0, "client closed early");
            got.extend_from_slice(&b[..n]);
        }
        tls.write_all(b"ok").unwrap();
        tls.flush().unwrap();
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        drop(tls);
        (conn.early_data().to_vec(), conn.early_data_accepted(), got, conn.resumed())
    });
    let sock = TcpStream::connect(addr).unwrap();
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let conn = match early {
        Some(e) => ClientSession::new_with_early_data(cc.clone(), name, e.to_vec()).unwrap(),
        None => ClientSession::new(cc.clone(), name).unwrap(),
    };
    let mut tls = SecureStream::new(conn, sock);
    // a first write starts the handshake; the early data (if any) is already in the first flight
    tls.write_all(b"first.").unwrap();
    let mut b = [0u8; 2];
    tls.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ok");
    let client_accepted = tls.conn.early_data_accepted();
    let resumed = tls.conn.resumed();
    tls.conn.close();
    tls.flush().unwrap();
    let (server_early, server_accepted, server_ordinary, _) = h.join().unwrap();
    Outcome { client_accepted, resumed, server_early, server_accepted, server_ordinary }
}

fn early_server(p: &Pki) -> Arc<ServerConfig> {
    Arc::new(server(p).with_session_ticket_keys(&KEY, None, Some(600)).unwrap().with_early_data(4096).unwrap())
}

#[test]
fn early_data_is_delivered_once_the_handshake_completes() {
    let p = pki();
    let (sc, cc) = (early_server(&p), client(&p));
    let first = round(&sc, &cc, Some(b"GET /early"));
    assert_eq!(first.client_accepted, Some(false), "no ticket yet: nothing can be sent early");
    assert_eq!(first.resumed, Some(false));
    assert!(first.server_early.is_empty());
    let second = round(&sc, &cc, Some(b"GET /early"));
    assert_eq!(second.resumed, Some(true));
    assert_eq!(second.client_accepted, Some(true));
    assert_eq!(second.server_accepted, Some(true));
    assert_eq!(second.server_early, b"GET /early");
    assert_eq!(second.server_ordinary, b"first.", "early bytes are not mixed into ordinary data");
}

#[test]
fn a_server_that_refuses_early_data_skips_it_and_the_handshake_still_completes() {
    let p = pki();
    let cc = client(&p);
    let allowing = early_server(&p);
    round(&allowing, &cc, None); // obtains a ticket that allows early data
    // same ticket keys, but this server does not accept early data
    let refusing = Arc::new(server(&p).with_session_ticket_keys(&KEY, None, Some(600)).unwrap());
    let o = round(&refusing, &cc, Some(b"GET /early"));
    assert_eq!(o.resumed, Some(true), "the ticket itself still resumes");
    assert_eq!(o.client_accepted, Some(false));
    assert!(o.server_early.is_empty(), "refused early data is never delivered");
    assert_eq!(o.server_ordinary, b"first.");
}

#[test]
fn early_data_larger_than_the_ticket_allows_is_not_sent() {
    let p = pki();
    let (sc, cc) = (early_server(&p), client(&p));
    round(&sc, &cc, None);
    let big = vec![b'x'; 5000]; // the server announced 4096
    let o = round(&sc, &cc, Some(&big));
    assert_eq!(o.resumed, Some(true));
    assert_eq!(o.client_accepted, Some(false));
    assert!(o.server_early.is_empty());
}

#[test]
fn a_hello_retry_request_ends_the_attempt_cleanly() {
    let p = pki();
    let cc = client(&p);
    let sc = early_server(&p);
    round(&sc, &cc, None);
    // the server now insists on P-256 while the client's first share is X25519: a HelloRetryRequest
    let hrr = Arc::new(server(&p).with_session_ticket_keys(&KEY, None, Some(600)).unwrap().with_early_data(4096).unwrap().with_groups(&[api::KeyExchangeGroup::Secp256r1]).unwrap());
    let o = round(&hrr, &cc, Some(b"GET /early"));
    assert_eq!(o.client_accepted, Some(false));
    assert!(o.server_early.is_empty());
    assert_eq!(o.server_ordinary, b"first.");
}

#[test]
fn a_ticket_issued_without_early_data_support_never_carries_early_data() {
    let p = pki();
    let cc = client(&p);
    let plain = Arc::new(server(&p).with_session_ticket_keys(&KEY, None, Some(600)).unwrap());
    round(&plain, &cc, None);
    let o = round(&plain, &cc, Some(b"GET /early"));
    assert_eq!(o.resumed, Some(true));
    assert_eq!(o.client_accepted, Some(false));
    assert_eq!(o.server_ordinary, b"first.");
}

#[test]
fn enabling_early_data_needs_tickets_and_a_sane_limit() {
    let p = pki();
    assert!(server(&p).with_early_data(100).is_err(), "no tickets yet");
    let s = server(&p).with_session_tickets(None).unwrap();
    assert!(s.with_early_data(0).is_err());
    let s = server(&p).with_session_tickets(None).unwrap();
    assert!(s.with_early_data(2 << 20).is_err());
}

#[test]
fn the_replay_guard_accepts_a_binder_only_once_and_fails_closed_when_full() {
    use ferrotls::tls::ticket::ReplayGuard;
    use std::time::Duration;
    let g = ReplayGuard::new(Duration::from_secs(60), 3);
    assert!(g.first_use(b"a"));
    assert!(!g.first_use(b"a"), "the same binder twice");
    assert!(g.first_use(b"b") && g.first_use(b"c"));
    assert!(!g.first_use(b"d"), "full: no further early data is accepted");
    let short = ReplayGuard::new(Duration::from_millis(30), 1);
    assert!(short.first_use(b"x"));
    std::thread::sleep(Duration::from_millis(60));
    assert!(short.first_use(b"y"), "expired entries make room");
}

#[test]
fn a_recorded_first_flight_replayed_to_the_server_delivers_nothing() {
    use std::sync::Mutex;
    let p = pki();
    let (sc, cc) = (early_server(&p), client(&p));
    round(&sc, &cc, None); // ticket

    // a relay that records what the client sends before the server has said anything
    let srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let sc2 = sc.clone();
    let srv_h = thread::spawn(move || {
        // genuine connection
        let (mut sock, _) = srv.accept().unwrap();
        let mut conn = ServerSession::new(sc2.clone()).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut got = Vec::new();
        let mut b = [0u8; 64];
        while !got.ends_with(b".") {
            let n = tls.read(&mut b).unwrap();
            got.extend_from_slice(&b[..n]);
        }
        tls.write_all(b"ok").unwrap();
        tls.flush().unwrap();
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        drop(tls);
        let genuine = conn.early_data().to_vec();
        // the replay: the same bytes again on a new connection
        let (mut sock, _) = srv.accept().unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut conn = ServerSession::new(sc2).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 64];
        let r = tls.read(&mut b);
        drop(tls);
        (genuine, r.is_err() || r.as_ref().is_ok_and(|n| *n == 0), conn.early_data().to_vec(), conn.early_data_accepted())
    });
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let recorded: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    thread::spawn(move || {
        let (mut c, _) = relay.accept().unwrap();
        let mut s = TcpStream::connect(srv_addr).unwrap();
        let (mut c2, mut s2) = (c.try_clone().unwrap(), s.try_clone().unwrap());
        let seen_reply = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = seen_reply.clone();
        let down = thread::spawn(move || {
            let mut b = [0u8; 8192];
            while let Ok(n) = s2.read(&mut b) {
                if n == 0 {
                    break;
                }
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                if c2.write_all(&b[..n]).is_err() {
                    break;
                }
            }
        });
        let mut b = [0u8; 8192];
        while let Ok(n) = c.read(&mut b) {
            if n == 0 {
                break;
            }
            if !seen_reply.load(std::sync::atomic::Ordering::SeqCst) {
                rec.lock().unwrap().extend_from_slice(&b[..n]);
            }
            if s.write_all(&b[..n]).is_err() {
                break;
            }
        }
        let _ = s.shutdown(std::net::Shutdown::Write);
        let _ = down.join();
    });
    // genuine early-data connection through the relay
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let conn = ClientSession::new_with_early_data(cc.clone(), name, b"GET /once".to_vec()).unwrap();
    let mut tls = SecureStream::new(conn, TcpStream::connect(relay_addr).unwrap());
    tls.write_all(b"first.").unwrap();
    let mut b = [0u8; 2];
    tls.read_exact(&mut b).unwrap();
    assert_eq!(tls.conn.early_data_accepted(), Some(true));
    tls.conn.close();
    tls.flush().unwrap();
    drop(tls);
    let flight = recorded.lock().unwrap().clone();
    assert!(flight.len() > 200, "a ClientHello and early data were recorded");
    // replay
    let mut r = TcpStream::connect(srv_addr).unwrap();
    r.write_all(&flight).unwrap();
    thread::sleep(std::time::Duration::from_millis(300));
    let _ = r.shutdown(std::net::Shutdown::Write);
    let (genuine, replay_failed, replayed, accepted) = srv_h.join().unwrap();
    assert_eq!(genuine, b"GET /once", "the genuine connection delivered its early data");
    assert!(replay_failed, "the replayed flight cannot complete a handshake");
    assert!(replayed.is_empty() && accepted != Some(true), "and delivered no early data");
}

/// A server that only allows 4 bytes of early data per ticket.
#[test]
fn partial_early_data_sends_the_prefix_the_ticket_allows_and_the_rest_is_ordinary() {
    let p = pki();
    let sc = Arc::new(server(&p).with_session_ticket_keys(&KEY, None, Some(600)).unwrap().with_early_data(4).unwrap());
    let cc = client(&p);
    let data = b"GET /too-long";
    // all-or-nothing (the default): more than the limit means nothing goes out early
    let _ = round(&sc, &cc, Some(data)); // gets the ticket
    let whole = round(&sc, &cc, Some(data));
    assert_eq!(whole.client_accepted, Some(false));
    assert!(whole.server_early.is_empty());
    // opt-in partial
    let run = |sc: &Arc<ServerConfig>| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = sc.clone();
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut got = Vec::new();
            let mut b = [0u8; 64];
            while !got.ends_with(b".") {
                let n = tls.read(&mut b).unwrap();
                assert!(n > 0);
                got.extend_from_slice(&b[..n]);
            }
            tls.write_all(b"ok").unwrap();
            tls.flush().unwrap();
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest);
            drop(tls);
            (conn.early_data().to_vec(), got)
        });
        let sock = TcpStream::connect(addr).unwrap();
        let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
        let conn = ClientSession::new_with_early_data_partial(cc.clone(), name, data.to_vec()).unwrap();
        let mut tls = SecureStream::new(conn, sock);
        // the application learns how much went out only after the handshake; the rest follows as ordinary data
        tls.write_all(b".").unwrap();
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).unwrap();
        let (sent, acc) = (tls.conn.early_data_sent(), tls.conn.early_data_accepted());
        tls.conn.close();
        tls.flush().unwrap();
        let (early, ordinary) = h.join().unwrap();
        (sent, acc, early, ordinary)
    };
    let (sent, acc, early, ordinary) = run(&sc);
    assert_eq!((sent, acc), (Some(4), Some(true)));
    assert_eq!(early, &data[..4], "exactly the first 4 bytes arrived as early data");
    assert_eq!(ordinary, b".", "the rest is the application's to send");
    // a server with no early data: the prefix went out but was refused, nothing is delivered early
    let sc2 = Arc::new(server(&p).with_session_ticket_keys(&KEY, None, Some(600)).unwrap());
    let (sent, acc, early, _) = run(&sc2);
    assert_eq!(acc, Some(false));
    assert!(early.is_empty());
    assert!(sent.is_some());
}
