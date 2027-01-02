//! A server that sits between two peers: accept a TCP stream, choose the certificate from the ClientHello's server name
//! (SNI), finish the handshake and talk plain bytes. Certificates come from a local authority made with
//! `ferrocrypto::encoding::x509_build`, made on demand and cached.

use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, LeafParams};
use ferrotls::api::{pem_load, BorrowedStream, CertifiedKey, ClientConfig, ClientHelloInfo, ClientSession, PeerName, ResolvesServerCert, ServerConfig, ServerSession, TrustRoots};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Mints a certificate per requested name, once, and hands out the cached one afterwards.
struct Minter {
    ca: CertificateAuthority,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    minted: Mutex<Vec<String>>,
    seen_alpn: Mutex<Vec<Vec<Vec<u8>>>>,
}

impl Minter {
    fn new() -> Arc<Minter> {
        Arc::new(Minter { ca: CertificateAuthority::create(CaParams::new("Inspection test CA", 30)).unwrap(), cache: Mutex::default(), minted: Mutex::default(), seen_alpn: Mutex::default() })
    }
    fn trust(&self) -> TrustRoots {
        let mut r = TrustRoots::empty();
        assert_eq!(r.add_parsable_certificates(pem_load::certs(&self.ca.cert_pem()).unwrap()), (1, 0));
        r
    }
    fn certified(&self, name: &str) -> Arc<CertifiedKey> {
        let mut cache = self.cache.lock().unwrap();
        if let Some(k) = cache.get(name) {
            return k.clone();
        }
        let leaf = self.ca.issue_leaf(&LeafParams::for_names(&[name], 3).unwrap()).unwrap();
        let key_pem = String::from_utf8(leaf.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap();
        let k = Arc::new(CertifiedKey::new(pem_load::certs(&leaf.cert_pem()).unwrap(), pem_load::private_key(&key_pem).unwrap().unwrap()).unwrap());
        self.minted.lock().unwrap().push(name.to_string());
        cache.insert(name.to_string(), k.clone());
        k
    }
}

impl ResolvesServerCert for Minter {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>> {
        self.seen_alpn.lock().unwrap().push(hello.alpn.to_vec());
        hello.server_name.map(|n| self.certified(n))
    }
}

fn server_config(m: &Arc<Minter>) -> Arc<ServerConfig> {
    // the configured identity is only a fallback for hellos without a name; the resolver answers named ones
    let fallback = m.ca.issue_leaf(&LeafParams::for_names(&["fallback.invalid"], 3).unwrap()).unwrap();
    let key = String::from_utf8(fallback.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap();
    Arc::new(
        ServerConfig::new(pem_load::certs(&fallback.cert_pem()).unwrap(), pem_load::private_key(&key).unwrap().unwrap())
            .unwrap()
            .with_alpn(&[b"http/1.1"])
            .unwrap()
            .with_cert_resolver(m.clone()),
    )
}

/// Accepts one connection with `ServerSession::accept`, answers one request with plain reads and writes.
/// Returns (server name, ALPN) as the server saw them, or the handshake error.
fn serve_once(cfg: Arc<ServerConfig>) -> (std::net::SocketAddr, std::thread::JoinHandle<Result<(Option<String>, Option<Vec<u8>>, String), String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut s = ServerSession::accept(cfg, sock).map_err(|e| e.to_string())?;
        let name = s.conn.server_name().map(String::from);
        let alpn = s.conn.alpn_protocol().map(|a| a.to_vec());
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())?;
        s.conn.close();
        let _ = s.conn.pump(&mut s.sock);
        Ok((name, alpn, req))
    });
    (addr, h)
}

fn get(addr: std::net::SocketAddr, cfg: ClientConfig, name: &str) -> Result<(String, Option<Vec<u8>>), String> {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut c = ClientSession::new(Arc::new(cfg), PeerName::try_from(name.to_string()).unwrap()).map_err(|e| e.to_string())?;
    let mut t = BorrowedStream::new(&mut c, &mut sock);
    t.write_all(format!("GET / HTTP/1.1\r\nhost: {name}\r\n\r\n").as_bytes()).map_err(|e| e.to_string())?;
    t.flush().map_err(|e| e.to_string())?;
    let mut out = String::new();
    let mut b = [0u8; 256];
    loop {
        match t.read(&mut b) {
            Ok(0) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&b[..n])),
            Err(e) if out.contains("ok") => {
                let _ = e;
                break;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let alpn = c.alpn_protocol().map(|a| a.to_vec());
    Ok((out, alpn))
}

#[test]
fn the_name_in_the_hello_picks_the_certificate_and_the_stream_is_plain() {
    let m = Minter::new();
    let cfg = server_config(&m);
    let (addr, h) = serve_once(cfg);
    let client = ClientConfig::new(&m.trust()).unwrap().with_alpn(&[b"http/1.1"]).unwrap();
    let (resp, alpn) = get(addr, client, "api.example.test").expect("client verifies the minted certificate");
    assert!(resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("ok"), "{resp:?}");
    assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
    let (name, s_alpn, req) = h.join().unwrap().unwrap();
    assert_eq!(name.as_deref(), Some("api.example.test"));
    assert_eq!(s_alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert!(req.starts_with("GET / HTTP/1.1\r\nhost: api.example.test"), "the server read plain request bytes: {req:?}");
    assert_eq!(m.minted.lock().unwrap().as_slice(), &["api.example.test".to_string()]);
}

#[test]
fn a_certificate_is_made_once_per_name_and_reused() {
    let m = Minter::new();
    let cfg = server_config(&m);
    for name in ["a.example.test", "a.example.test", "b.example.test", "a.example.test"] {
        let (addr, h) = serve_once(cfg.clone());
        let client = ClientConfig::new(&m.trust()).unwrap().with_alpn(&[b"http/1.1"]).unwrap();
        get(addr, client, name).unwrap();
        assert_eq!(h.join().unwrap().unwrap().0.as_deref(), Some(name));
    }
    assert_eq!(m.minted.lock().unwrap().as_slice(), &["a.example.test".to_string(), "b.example.test".to_string()]);
}

#[test]
fn a_client_that_does_not_trust_the_authority_refuses_the_connection() {
    // this is also what a program with a pinned certificate does: the substitute certificate is not the pinned one
    let m = Minter::new();
    let other = Minter::new();
    let (addr, h) = serve_once(server_config(&m));
    let client = ClientConfig::new(&other.trust()).unwrap();
    let e = get(addr, client, "api.example.test").unwrap_err();
    assert!(e.to_lowercase().contains("certificate") || e.to_lowercase().contains("issuer") || e.to_lowercase().contains("unknown"), "refused for the certificate: {e}");
    assert!(h.join().unwrap().is_err(), "the server side sees the failed handshake as an error");
}

#[test]
fn a_client_that_only_speaks_h2_is_refused_by_a_server_that_offers_http11_only() {
    let m = Minter::new();
    let (addr, h) = serve_once(server_config(&m));
    let client = ClientConfig::new(&m.trust()).unwrap().with_alpn(&[b"h2"]).unwrap();
    let e = get(addr, client, "api.example.test").unwrap_err();
    let s = h.join().unwrap().unwrap_err();
    eprintln!("client: {e} | server: {s}");
    assert!(e.to_lowercase().contains("application") || e.to_lowercase().contains("alpn") || e.contains("120"), "refused for the protocol: {e}");
}

#[test]
fn a_client_offering_h2_and_http11_is_moved_down_to_http11() {
    let m = Minter::new();
    let (addr, h) = serve_once(server_config(&m));
    let client = ClientConfig::new(&m.trust()).unwrap().with_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let (_, alpn) = get(addr, client, "api.example.test").unwrap();
    assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(h.join().unwrap().unwrap().1.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(m.seen_alpn.lock().unwrap()[0], vec![b"h2".to_vec(), b"http/1.1".to_vec()], "the callback sees the offered protocols");
}

#[test]
fn a_hello_without_a_name_gets_the_configured_identity_and_a_per_connection_config_serves_an_ip() {
    let m = Minter::new();
    // 1. connecting to an IP literal sends no SNI: the callback has no name, the fallback is served, the name check fails
    let (addr, h) = serve_once(server_config(&m));
    let client = ClientConfig::new(&m.trust()).unwrap().with_alpn(&[b"http/1.1"]).unwrap();
    assert!(get(addr, client, "127.0.0.1").is_err());
    assert!(h.join().unwrap().is_err());
    assert!(m.minted.lock().unwrap().is_empty());
    // 2. the program knows the destination from elsewhere (for example the request that opened the tunnel), so it builds the
    //    config for this connection around a certificate with that IP address
    let leaf = m.ca.issue_leaf(&LeafParams::for_names(&["127.0.0.1"], 3).unwrap()).unwrap();
    let key = String::from_utf8(leaf.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap();
    let cfg = Arc::new(ServerConfig::new(pem_load::certs(&leaf.cert_pem()).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap().with_alpn(&[b"http/1.1"]).unwrap());
    let (addr, h) = serve_once(cfg);
    let client = ClientConfig::new(&m.trust()).unwrap().with_alpn(&[b"http/1.1"]).unwrap();
    let (resp, _) = get(addr, client, "127.0.0.1").expect("IP address in the certificate verifies");
    assert!(resp.ends_with("ok"));
    assert_eq!(h.join().unwrap().unwrap().0, None);
}

#[test]
fn a_silent_client_does_not_hold_accept_forever_when_a_timeout_is_set() {
    let m = Minter::new();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = server_config(&m);
    let h = std::thread::spawn(move || {
        let (sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        ServerSession::accept(cfg, sock).is_err()
    });
    let _idle = TcpStream::connect(addr).unwrap();
    assert!(h.join().unwrap());
}
