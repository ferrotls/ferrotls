//! External pre-shared keys (RFC 8446 section 4.2.11) in TLS 1.3 over TCP, between FerroTLS endpoints.

use ferrotls::api::{self, pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, PskHash, ServerConfig, ServerSession, Tls13Suite, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
const PSK2: &[u8] = b"a-second-secret-of-32-bytes-long";

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}
fn pki() -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("psk test CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}
fn roots(p: &Pki) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    r
}
fn cert_server(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
}

#[derive(Debug)]
struct Seen {
    /// client: the server took our PSK / a ticket
    used_psk: bool,
    resumed: bool,
    ke: bool,
}

/// One connection: the server echoes one message and reports the PSK identity it saw. Returns the client's view and the server's.
fn talk(server: &Arc<ServerConfig>, client: &Arc<ClientConfig>) -> (Result<Seen, String>, Result<Option<Vec<u8>>, String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = server.clone();
    let h = thread::spawn(move || -> Result<Option<Vec<u8>>, String> {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(cfg).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let n = tls.read(&mut buf).map_err(|e| e.to_string())?;
            tls.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            tls.flush().map_err(|e| e.to_string())?;
            n
        };
        assert_eq!(&buf[..n], b"ping");
        let id = conn.psk_identity().map(|i| i.to_vec());
        conn.close();
        let _ = conn.pump(&mut sock);
        Ok(id)
    });
    let mut sock = TcpStream::connect(addr).unwrap();
    let res = (|| -> Result<Seen, String> {
        let mut conn = ClientSession::new(client.clone(), PeerName::try_from("localhost").unwrap().to_owned()).map_err(|e| e.to_string())?;
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        tls.write_all(b"ping").map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).map_err(|e| e.to_string())?;
        assert_eq!(&buf[..n], b"ping");
        let seen = Seen { used_psk: conn.used_external_psk() == Some(true), resumed: conn.resumed() == Some(true), ke: conn.psk_ke() == Some(true) };
        conn.close();
        let _ = conn.pump(&mut sock);
        Ok(seen)
    })();
    drop(sock);
    (res, h.join().unwrap())
}

#[test]
fn certificate_less_endpoints_authenticate_each_other_with_a_psk() {
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let c = Arc::new(ClientConfig::psk_only().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let (client, server) = talk(&s, &c);
    let seen = client.unwrap();
    assert!(seen.used_psk && !seen.resumed, "{seen:?}: an external PSK is not a resumption");
    assert_eq!(server.unwrap().as_deref(), Some(&b"dev-1"[..]));
}

#[test]
fn a_wrong_secret_or_unknown_identity_ends_the_handshake() {
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let wrong = Arc::new(ClientConfig::psk_only().with_external_psk(b"dev-1", PSK2, PskHash::Sha256).unwrap());
    let (client, server) = talk(&s, &wrong);
    assert!(client.is_err() && server.is_err(), "wrong secret: {client:?} {server:?}");
    let unknown = Arc::new(ClientConfig::psk_only().with_external_psk(b"dev-9", PSK, PskHash::Sha256).unwrap());
    let (client, server) = talk(&s, &unknown);
    assert!(client.is_err() && server.is_err(), "unknown identity");
}

#[test]
fn a_certificate_server_takes_the_psk_when_it_knows_it_and_runs_the_certificate_handshake_when_not() {
    let p = pki();
    let known = Arc::new(cert_server(&p).with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let unknown = Arc::new(cert_server(&p));
    let c = Arc::new(ClientConfig::new(&roots(&p)).unwrap().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let (client, server) = talk(&known, &c);
    assert!(client.unwrap().used_psk);
    assert_eq!(server.unwrap().as_deref(), Some(&b"dev-1"[..]));
    let (client, server) = talk(&unknown, &c);
    assert!(!client.unwrap().used_psk, "not known: the certificate was verified instead");
    assert_eq!(server.unwrap(), None);
}

#[test]
fn a_sha384_psk_makes_the_server_pick_a_sha384_suite() {
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"big", PSK, PskHash::Sha384).unwrap().with_tls13_suites(&[Tls13Suite::Aes128GcmSha256, Tls13Suite::Aes256GcmSha384]).unwrap());
    let c = Arc::new(ClientConfig::psk_only().with_external_psk(b"big", PSK, PskHash::Sha384).unwrap().with_tls13_suites(&[Tls13Suite::Aes128GcmSha256, Tls13Suite::Aes256GcmSha384]).unwrap());
    let (client, server) = talk(&s, &c);
    assert!(client.unwrap().used_psk);
    assert_eq!(server.unwrap().as_deref(), Some(&b"big"[..]));
}

#[test]
fn a_psk_handshake_hands_out_tickets_that_resume_later() {
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap().with_session_tickets(None).unwrap());
    let c = Arc::new(ClientConfig::psk_only().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let (first, _) = talk(&s, &c);
    assert!(first.unwrap().used_psk);
    let (second, server) = talk(&s, &c);
    let second = second.unwrap();
    assert!(second.resumed && !second.used_psk, "{second:?}: the ticket is offered in place of the PSK");
    assert_eq!(server.unwrap(), None);
    let _ = api::MAX_OFFERED_PSKS;
}

#[test]
fn a_psk_only_server_still_refuses_clients_without_a_psk() {
    let p = pki();
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap());
    let c = Arc::new(ClientConfig::new(&roots(&p)).unwrap());
    let (client, server) = talk(&s, &c);
    assert!(client.is_err() && server.is_err());
}

#[test]
fn a_tcp_client_offers_several_psks_and_the_server_takes_one_it_knows() {
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-b", PSK2, PskHash::Sha256).unwrap().with_external_psk(b"dev-c", PSK, PskHash::Sha256).unwrap());
    let c = Arc::new(
        ClientConfig::psk_only()
            .with_external_psk(b"dev-a", PSK, PskHash::Sha256).unwrap()
            .with_external_psk(b"dev-b", PSK2, PskHash::Sha256).unwrap()
            .with_external_psk(b"dev-c", PSK, PskHash::Sha256).unwrap(),
    );
    let (client, server) = talk(&s, &c);
    assert!(client.unwrap().used_psk);
    assert_eq!(server.unwrap().as_deref(), Some(&b"dev-b"[..]), "the first identity the server knows, in the client's order");
    // only the last one is known
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-c", PSK, PskHash::Sha256).unwrap());
    let (client, server) = talk(&s, &c);
    assert!(client.unwrap().used_psk);
    assert_eq!(server.unwrap().as_deref(), Some(&b"dev-c"[..]));
    // a wrong secret on the identity the server picks is fatal
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"dev-b", PSK, PskHash::Sha256).unwrap());
    let (client, server) = talk(&s, &c);
    assert!(client.is_err() && server.is_err());
}

#[test]
fn several_psks_of_another_hash_than_the_first_are_not_offered_over_tcp() {
    // the client offers the SHA-256 PSK(s); a server that only knows the SHA-384 one has nothing to take
    let s = Arc::new(ServerConfig::psk_only().with_external_psk(b"big", PSK, PskHash::Sha384).unwrap());
    let c = Arc::new(ClientConfig::psk_only().with_external_psk(b"dev-a", PSK, PskHash::Sha256).unwrap().with_external_psk(b"big", PSK, PskHash::Sha384).unwrap());
    let (client, server) = talk(&s, &c);
    assert!(client.is_err() && server.is_err());
}

// ---- psk_ke over TCP

#[test]
fn psk_ke_runs_without_a_key_exchange_where_both_sides_allow_it() {
    use ferrotls::api::PskKeyExchange::{Dhe, DheOrKe, KeOnly};
    let one = |c: ferrotls::api::PskKeyExchange, s: ferrotls::api::PskKeyExchange| {
        let sc = Arc::new(ServerConfig::psk_only().with_external_psk_ke(b"dev-1", PSK, PskHash::Sha256, s).unwrap());
        let cc = Arc::new(ClientConfig::psk_only().with_external_psk_ke(b"dev-1", PSK, PskHash::Sha256, c).unwrap());
        talk(&sc, &cc).0
    };
    assert!(one(KeOnly, KeOnly).unwrap().ke, "both psk_ke");
    assert!(one(KeOnly, DheOrKe).unwrap().ke, "the server also allows psk_ke");
    assert!(one(KeOnly, Dhe).is_err(), "the server only does psk_dhe_ke: nothing in common");
    assert!(!one(Dhe, KeOnly).unwrap().ke, "the client offers psk_dhe_ke only: that is what is used");
    assert!(!one(DheOrKe, DheOrKe).unwrap().ke, "with psk_dhe_ke on offer the server does not drop the key exchange");
}
