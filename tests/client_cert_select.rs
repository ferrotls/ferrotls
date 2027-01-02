//! Client certificate selection: several identities chosen by the server's CertificateRequest (CA hint, signature schemes), and a
//! resolver callback. TLS 1.3 and TLS 1.2. A wrong choice shows up as a failed handshake because the server only trusts one CA.

use ferrotls::api::{pem_load, BorrowedStream, CertRequestInfo, ClientAuth, ClientCertifiedKey, ClientConfig, ClientSession, PeerName, ResolvesClientCert, SecureStream, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::cert::Certificate;
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

struct Ca {
    pem: String,
    cert: String, // an issued client certificate
    key: String,
}

fn ca(name: &str) -> (Ca, String, String) {
    let (pem, ca_key) = generate_local_ca(name, &["localhost", "127.0.0.1"]).unwrap();
    let (cert, key) = issue_identity(&pem, &ca_key, &["127.0.0.1"]).unwrap();
    (Ca { pem: pem.clone(), cert, key }, pem, ca_key)
}

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    let (ok, _) = r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    assert_eq!(ok, 1);
    r
}

fn der_of(pem: &str) -> Vec<u8> {
    pem_load::certs(pem).unwrap().remove(0).to_vec()
}

struct World {
    server_ca: String,
    server_cert: String,
    server_key: String,
    a: Ca, // client identity issued by CA A (NOT trusted by the server)
    b: Ca, // client identity issued by CA B (trusted by the server)
}

fn world() -> World {
    let (srv, srv_ca, srv_ca_key) = ca("server CA");
    let _ = srv;
    let (server_cert, server_key) = issue_identity(&srv_ca, &srv_ca_key, &["localhost"]).unwrap();
    let (a, _, _) = ca("client CA A");
    let (b, _, _) = ca("client CA B");
    World { server_ca: srv_ca, server_cert, server_key, a, b }
}

/// One connection. Server trusts only CA B for client certificates. Returns (server result, number of client certificates the server saw).
fn connect(w: &World, mode: ClientAuth, cc: ClientConfig) -> (Result<usize, String>, Result<(), String>) {
    let sc = Arc::new(
        ServerConfig::new(pem_load::certs(&w.server_cert).unwrap(), pem_load::private_key(&w.server_key).unwrap().unwrap())
            .unwrap()
            .with_client_auth(&roots(&w.b.pem), mode)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || -> Result<usize, String> {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).map_err(|e| e.to_string())?;
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).map_err(|e| e.to_string())?;
        tls.write_all(&b).map_err(|e| e.to_string())?;
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        drop(tls);
        Ok(conn.peer_certificates().map(|c| c.len()).unwrap_or(0))
    });
    let client_result = (|| -> Result<(), String> {
        let sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).map_err(|e| e.to_string())?;
        let mut tls = SecureStream::new(conn, sock);
        tls.write_all(b"hi").map_err(|e| e.to_string())?;
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).map_err(|e| e.to_string())?;
        tls.conn.close();
        let _ = tls.flush();
        Ok(())
    })();
    (h.join().unwrap(), client_result)
}

fn base(w: &World, v12: bool) -> ClientConfig {
    let c = ClientConfig::new(&roots(&w.server_ca)).unwrap();
    if v12 {
        c.tls12_only()
    } else {
        c
    }
}

fn identity(c: &Ca) -> (Vec<ferrotls::api::CertDer<'static>>, ferrotls::api::KeyDer<'static>) {
    (pem_load::certs(&c.cert).unwrap(), pem_load::private_key(&c.key).unwrap().unwrap())
}

#[test]
fn the_identity_that_fits_the_servers_ca_list_is_presented() {
    let w = world();
    for v12 in [false, true] {
        for b_first in [false, true] {
            let (ka, kb) = (identity(&w.a), identity(&w.b));
            let cfg = if b_first {
                base(&w, v12).with_identity(kb.0, kb.1).unwrap().add_identity(ka.0, ka.1).unwrap()
            } else {
                base(&w, v12).with_identity(ka.0, ka.1).unwrap().add_identity(kb.0, kb.1).unwrap()
            };
            let (srv, cli) = connect(&w, ClientAuth::Required, cfg);
            assert_eq!(srv, Ok(1), "v12={v12} b_first={b_first}: the CA-B identity must be chosen");
            assert!(cli.is_ok());
        }
    }
}

#[test]
fn no_certificate_is_sent_when_no_identity_fits() {
    let w = world();
    for v12 in [false, true] {
        let ka = identity(&w.a);
        let (b_only_a, _) = (base(&w, v12).with_identity(ka.0.clone(), ka.1.clone()).unwrap().add_identity(ka.0, ka.1).unwrap(), ());
        // two identities, neither from CA B: nothing is presented; a server that requires a certificate refuses
        let (srv, _cli) = connect(&w, ClientAuth::Required, b_only_a);
        assert!(srv.is_err(), "v12={v12}: Required must refuse a client without a certificate");
        let kb2 = identity(&w.a);
        let cfg = base(&w, v12).with_identity(kb2.0.clone(), kb2.1.clone()).unwrap().add_identity(kb2.0, kb2.1).unwrap();
        let (srv, cli) = connect(&w, ClientAuth::Optional, cfg);
        assert_eq!(srv, Ok(0), "v12={v12}: with an optional policy the connection works without a certificate");
        assert!(cli.is_ok());
    }
}

#[test]
fn a_single_identity_is_still_offered_whatever_the_hint_says() {
    // keeps the behaviour of plain with_identity: the server then rejects the untrusted certificate
    let w = world();
    for v12 in [false, true] {
        let ka = identity(&w.a);
        let (srv, _) = connect(&w, ClientAuth::Required, base(&w, v12).with_identity(ka.0, ka.1).unwrap());
        assert!(srv.is_err(), "v12={v12}: the CA-A certificate is presented and refused by the server");
        let kb = identity(&w.b);
        let (srv, _) = connect(&w, ClientAuth::Required, base(&w, v12).with_identity(kb.0, kb.1).unwrap());
        assert_eq!(srv, Ok(1));
    }
}

struct Recorder {
    pick: Option<Arc<ClientCertifiedKey>>,
    seen: Mutex<Vec<(Vec<u16>, Vec<Vec<u8>>)>>,
}

impl ResolvesClientCert for Recorder {
    fn select(&self, r: &CertRequestInfo<'_>) -> Option<Arc<ClientCertifiedKey>> {
        self.seen.lock().unwrap().push((r.sig_algs.to_vec(), r.authorities.to_vec()));
        self.pick.clone()
    }
}

#[test]
fn a_resolver_sees_the_request_and_decides_alone() {
    let w = world();
    let b_subject = Certificate::parse(&der_of(&w.b.pem)).unwrap().subject.to_vec();
    for v12 in [false, true] {
        let kb = identity(&w.b);
        let rec = Arc::new(Recorder { pick: Some(Arc::new(ClientCertifiedKey::new(kb.0, kb.1).unwrap())), seen: Mutex::new(Vec::new()) });
        let (srv, cli) = connect(&w, ClientAuth::Required, base(&w, v12).with_client_cert_resolver(rec.clone()));
        assert_eq!(srv, Ok(1), "v12={v12}");
        assert!(cli.is_ok());
        let seen = rec.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "asked once per CertificateRequest");
        assert!(!seen[0].0.is_empty(), "signature schemes are passed on");
        assert!(seen[0].1.iter().any(|a| *a == b_subject), "v12={v12}: the server's CA list (CA B) is passed on");

        // the resolver's None means: no certificate, even though an identity is also configured
        let ka = identity(&w.b);
        let none = Arc::new(Recorder { pick: None, seen: Mutex::new(Vec::new()) });
        let cfg = base(&w, v12).with_identity(ka.0, ka.1).unwrap().with_client_cert_resolver(none.clone());
        let (srv, cli) = connect(&w, ClientAuth::Optional, cfg);
        assert_eq!(srv, Ok(0), "v12={v12}");
        assert!(cli.is_ok());
        assert_eq!(none.seen.lock().unwrap().len(), 1);
    }
}

#[test]
fn a_resolver_is_not_called_when_the_server_asks_for_no_certificate() {
    // a server without client authentication never sends a CertificateRequest
    let w = world();
    let rec = Arc::new(Recorder { pick: None, seen: Mutex::new(Vec::new()) });
    let sc = Arc::new(ServerConfig::new(pem_load::certs(&w.server_cert).unwrap(), pem_load::private_key(&w.server_key).unwrap().unwrap()).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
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
    let conn = ClientSession::new(Arc::new(base(&w, false).with_client_cert_resolver(rec.clone())), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap();
    let mut tls = SecureStream::new(conn, sock);
    tls.write_all(b"hi").unwrap();
    let mut b = [0u8; 2];
    tls.read_exact(&mut b).unwrap();
    tls.conn.close();
    tls.flush().unwrap();
    h.join().unwrap();
    assert!(rec.seen.lock().unwrap().is_empty());
}
