//! Post-handshake client authentication over TCP (RFC 8446 section 4.6.2): the server asks after the handshake with
//! `ServerSession::request_client_auth`, the client answers Certificate / CertificateVerify / Finished under the application keys.
//! Self-tested only (no other implementation was available to check the wire).

use ferrotls::api::{pem_load, BorrowedStream, CertRequestInfo, ClientAuth, ClientCertifiedKey, ClientConfig, ClientSession, PeerName, PostAuthState, ResolvesClientCert, SecureStream, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

struct Ca {
    pem: String,
    cert: String,
    key: String,
}
fn ca(name: &str) -> Ca {
    let (pem, ca_key) = generate_local_ca(name, &["localhost", "client.example"]).unwrap();
    let (cert, key) = issue_identity(&pem, &ca_key, &["client.example"]).unwrap();
    Ca { pem, cert, key }
}
fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    r
}
fn identity(c: &Ca) -> (Vec<ferrotls::api::CertDer<'static>>, ferrotls::api::KeyDer<'static>) {
    (pem_load::certs(&c.cert).unwrap(), pem_load::private_key(&c.key).unwrap().unwrap())
}

struct World {
    server_ca: String,
    server_cert: String,
    server_key: String,
    trusted: Ca,   // issues client certificates the server accepts
    untrusted: Ca, // does not
}
fn world() -> World {
    let (server_ca, ca_key) = generate_local_ca("server CA", &["localhost"]).unwrap();
    let (server_cert, server_key) = issue_identity(&server_ca, &ca_key, &["localhost"]).unwrap();
    World { server_ca, server_cert, server_key, trusted: ca("trusted client CA"), untrusted: ca("untrusted client CA") }
}
fn server_cfg(w: &World, mode: ClientAuth) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::new(pem_load::certs(&w.server_cert).unwrap(), pem_load::private_key(&w.server_key).unwrap().unwrap())
            .unwrap()
            .with_client_auth(&roots(&w.trusted.pem), mode)
            .unwrap(),
    )
}

#[derive(Debug, PartialEq)]
struct Seen {
    state: PostAuthState,
    certs: usize,
}
#[derive(Debug)]
struct Run {
    before: Seen,
    /// per request: Ok(state after the answer) or the error text
    rounds: Vec<Result<Seen, String>>,
    client: Result<(), String>,
}

/// The server asks `requests` times after the handshake; the client answers each.
fn run(sc: Arc<ServerConfig>, cc: ClientConfig, requests: usize) -> Run {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 2];
        let _ = tls.read_exact(&mut b);
        let before = Seen { state: tls.conn.post_auth_state(), certs: tls.conn.peer_certificates().map_or(0, |c| c.len()) };
        let mut rounds = Vec::new();
        for _ in 0..requests {
            if let Err(e) = tls.conn.request_client_auth() {
                rounds.push(Err(e.to_string()));
                break;
            }
            if tls.write_all(b"Q").and_then(|_| tls.flush()).is_err() {
                rounds.push(Err("write failed".into()));
                break;
            }
            let mut a = [0u8; 1];
            match tls.read_exact(&mut a) {
                Ok(()) => rounds.push(Ok(Seen { state: tls.conn.post_auth_state(), certs: tls.conn.peer_certificates().map_or(0, |c| c.len()) })),
                Err(e) => {
                    rounds.push(Err(e.to_string()));
                    break;
                }
            }
        }
        tls.conn.close();
        let _ = tls.flush();
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        (before, rounds)
    });
    let client = (|| -> Result<(), String> {
        let sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).map_err(|e| e.to_string())?;
        let mut tls = SecureStream::new(conn, sock);
        tls.write_all(b"hi").map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        for _ in 0..requests {
            let mut q = [0u8; 1];
            if tls.read_exact(&mut q).is_err() {
                break; // the server gave up (error cases)
            }
            tls.write_all(b"A").map_err(|e| e.to_string())?;
            tls.flush().map_err(|e| e.to_string())?;
        }
        tls.conn.close();
        let _ = tls.flush();
        Ok(())
    })();
    let (before, rounds) = h.join().unwrap();
    Run { before, rounds, client }
}

fn base(w: &World) -> ClientConfig {
    ClientConfig::new(&roots(&w.server_ca)).unwrap().tls13_only()
}

#[test]
fn a_client_certificate_is_requested_and_proven_after_the_handshake() {
    let w = world();
    let id = identity(&w.trusted);
    let r = run(server_cfg(&w, ClientAuth::PostHandshake), base(&w).with_identity(id.0, id.1).unwrap(), 1);
    assert_eq!(r.before, Seen { state: PostAuthState::None, certs: 0 }, "the handshake did not ask");
    assert_eq!(r.rounds.len(), 1);
    assert_eq!(r.rounds[0].as_ref().unwrap(), &Seen { state: PostAuthState::Authenticated, certs: 1 });
    assert!(r.client.is_ok());
}

#[test]
fn a_second_request_on_the_same_connection_works() {
    let w = world();
    let id = identity(&w.trusted);
    let r = run(server_cfg(&w, ClientAuth::PostHandshake), base(&w).with_identity(id.0, id.1).unwrap(), 3);
    assert_eq!(r.rounds.len(), 3);
    for x in &r.rounds {
        assert_eq!(x.as_ref().unwrap(), &Seen { state: PostAuthState::Authenticated, certs: 1 });
    }
}

#[test]
fn a_certificate_from_an_untrusted_ca_ends_the_connection() {
    let w = world();
    let id = identity(&w.untrusted);
    let r = run(server_cfg(&w, ClientAuth::PostHandshake), base(&w).with_identity(id.0, id.1).unwrap(), 1);
    assert!(r.rounds[0].is_err(), "{:?}", r.rounds);
}

struct Nothing;
impl ResolvesClientCert for Nothing {
    fn select(&self, _: &CertRequestInfo<'_>) -> Option<Arc<ClientCertifiedKey>> {
        None
    }
}

#[test]
fn a_client_may_decline_when_the_policy_does_not_require_a_certificate() {
    let w = world();
    let id = identity(&w.trusted);
    let cc = base(&w).with_identity(id.0, id.1).unwrap().with_client_cert_resolver(Arc::new(Nothing));
    let r = run(server_cfg(&w, ClientAuth::PostHandshake), cc, 1);
    assert_eq!(r.rounds[0].as_ref().unwrap(), &Seen { state: PostAuthState::Declined, certs: 0 });
    assert!(r.client.is_ok());
}

#[test]
fn a_client_without_an_identity_never_offers_it_and_the_server_cannot_ask() {
    let w = world();
    let r = run(server_cfg(&w, ClientAuth::PostHandshake), base(&w), 1);
    let e = r.rounds[0].as_ref().unwrap_err();
    assert!(e.contains("post-handshake client authentication was not negotiated"), "{e}");
    assert!(r.client.is_ok(), "the connection itself still works");
}

#[test]
fn a_server_that_asked_in_the_handshake_has_nothing_to_ask_later() {
    let w = world();
    let id = identity(&w.trusted);
    let r = run(server_cfg(&w, ClientAuth::Optional), base(&w).with_identity(id.0, id.1).unwrap(), 1);
    assert_eq!(r.before.certs, 1, "presented in the handshake");
    assert!(r.rounds[0].is_err());
}

#[test]
fn tls12_clients_are_asked_in_the_handshake_instead() {
    let w = world();
    let id = identity(&w.trusted);
    let cc = ClientConfig::new(&roots(&w.server_ca)).unwrap().tls12_only().with_identity(id.0, id.1).unwrap();
    let r = run(server_cfg(&w, ClientAuth::PostHandshake), cc, 1);
    assert_eq!(r.before.certs, 1);
    assert!(r.rounds[0].is_err(), "TLS 1.2 has no post-handshake authentication");
}

#[test]
fn a_server_without_a_post_handshake_policy_cannot_ask() {
    // the client offers post_handshake_auth, the server has no such policy: nothing to ask with
    let w = world();
    let id = identity(&w.trusted);
    let sc = Arc::new(ServerConfig::new(pem_load::certs(&w.server_cert).unwrap(), pem_load::private_key(&w.server_key).unwrap().unwrap()).unwrap());
    let r = run(sc, base(&w).with_identity(id.0, id.1).unwrap(), 1);
    assert!(r.rounds[0].is_err());
}
