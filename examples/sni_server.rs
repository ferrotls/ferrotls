//! A TLS server that makes the certificate for each requested name on the spot, from a local authority.
//!
//!   cargo run --release --example sni_server -- <dir> [port]
//!
//! Writes `<dir>/ca.pem` (the certificate clients must trust), listens on 127.0.0.1:<port> (default 8443), answers every
//! request with the server name it saw. Try it with a client that trusts ca.pem:
//!   curl --cacert <dir>/ca.pem --resolve a.example.test:8443:127.0.0.1 https://a.example.test:8443/
//! Recipe and limits: docs/SNI-SERVER.md.
use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, Constraint, LeafParams};
use ferrotls::api::{pem_load, CertifiedKey, ClientHelloInfo, ResolvesServerCert, ServerConfig, ServerSession};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Minter {
    ca: CertificateAuthority,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for Minter {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name?;
        let mut cache = self.cache.lock().ok()?;
        if let Some(k) = cache.get(name) {
            return Some(k.clone());
        }
        let leaf = self.ca.issue_leaf(&LeafParams::for_names(&[name], 3).ok()?).ok()?;
        let key = String::from_utf8(leaf.key_pkcs8_pem().ok()?.expose().to_vec()).ok()?;
        let k = Arc::new(CertifiedKey::new(pem_load::certs(&leaf.cert_pem()).ok()?, pem_load::private_key(&key).ok()??).ok()?);
        cache.insert(name.to_string(), k.clone());
        Some(k)
    }
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: sni_server <dir> [port]");
    let port: u16 = std::env::args().nth(2).map(|p| p.parse().expect("port")).unwrap_or(8443);
    // only names under example.test may be vouched for: a leaked authority key is worth little
    let ca = CertificateAuthority::create(CaParams::new("sni_server example CA", 30).permit(Constraint::Dns("example.test".into()))).unwrap();
    std::fs::write(format!("{dir}/ca.pem"), ca.cert_pem()).unwrap();
    let fallback = ca.issue_leaf(&LeafParams::for_names(&["fallback.example.test"], 3).unwrap()).unwrap();
    let key = String::from_utf8(fallback.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap();
    let cfg = Arc::new(
        ServerConfig::new(pem_load::certs(&fallback.cert_pem()).unwrap(), pem_load::private_key(&key).unwrap().unwrap())
            .unwrap()
            .with_alpn(&[b"http/1.1"])
            .unwrap()
            .with_cert_resolver(Arc::new(Minter { ca, cache: Mutex::default() })),
    );
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    eprintln!("listening on {}; CA certificate in {dir}/ca.pem", l.local_addr().unwrap());
    for tcp in l.incoming().flatten() {
        let cfg = cfg.clone();
        std::thread::spawn(move || {
            tcp.set_read_timeout(Some(Duration::from_secs(10))).ok();
            let mut tls = match ServerSession::accept(cfg, tcp) {
                Ok(t) => t,
                Err(e) => return eprintln!("handshake failed: {e}"),
            };
            let name = tls.conn.server_name().unwrap_or("-").to_string();
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf);
            let body = format!("served for {name}\n");
            let _ = tls.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
            let _ = tls.flush();
        });
    }
}
