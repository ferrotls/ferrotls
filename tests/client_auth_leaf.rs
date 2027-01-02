//! A client certificate made by FerroCrypto's `x509_build` with `LeafUsage::ClientAuth` is accepted by the FerroTLS server in
//! mutual TLS; a leaf that carries only `serverAuth` (the builder's default) is not. TLS 1.3 and TLS 1.2.

use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, LeafParams, LeafUsage};
use ferrotls::api::{pem_load, BorrowedStream, ClientAuth, ClientConfig, ClientSession, PeerName, SecureStream, ServerConfig, ServerSession, TrustRoots};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    let (ok, _) = r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    assert_eq!(ok, 1);
    r
}


/// Returns (server accepted the connection, client saw success).
fn run(client_usage: LeafUsage, v12: bool) -> (bool, bool) {
    let ca = CertificateAuthority::create(CaParams::new("x509_build test CA", 30)).unwrap();
    let server = ca.issue_leaf(&LeafParams::for_names(&["localhost"], 3).unwrap()).unwrap();
    let client = ca.issue_leaf(&LeafParams::for_names(&["device.test"], 3).unwrap().with_usage(client_usage)).unwrap();
    let (server_cert, server_key) = (server.cert_pem(), String::from_utf8(server.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap());
    let (client_cert, client_key) = (client.cert_pem(), String::from_utf8(client.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap());
    let ca_pem = ca.cert_pem();

    let sc = Arc::new(
        ServerConfig::new(pem_load::certs(&server_cert).unwrap(), pem_load::private_key(&server_key).unwrap().unwrap())
            .unwrap()
            .with_client_auth(&roots(&ca_pem), ClientAuth::Required)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || -> bool {
        let (mut sock, _) = l.accept().unwrap();
        let Ok(mut conn) = ServerSession::new(sc) else { return false };
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 2];
        if tls.read_exact(&mut b).is_err() || tls.write_all(&b).is_err() {
            return false;
        }
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        true
    });
    let mut cc = ClientConfig::new(&roots(&ca_pem)).unwrap().with_identity(pem_load::certs(&client_cert).unwrap(), pem_load::private_key(&client_key).unwrap().unwrap()).unwrap();
    if v12 {
        cc = cc.tls12_only();
    }
    let ok = (|| -> Result<(), String> {
        let sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).map_err(|e| e.to_string())?;
        let mut tls = SecureStream::new(conn, sock);
        tls.write_all(b"hi").map_err(|e| e.to_string())?;
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).map_err(|e| e.to_string())?;
        tls.conn.close();
        let _ = tls.flush();
        Ok(())
    })()
    .is_ok();
    (h.join().unwrap(), ok)
}

#[test]
fn client_auth_leaf_works_for_mutual_tls() {
    for v12 in [false, true] {
        assert_eq!(run(LeafUsage::ClientAuth, v12), (true, true), "tls12={v12}");
        assert_eq!(run(LeafUsage::ServerAndClientAuth, v12), (true, true), "tls12={v12}");
    }
}

#[test]
fn server_auth_only_leaf_is_refused_as_a_client_certificate() {
    for v12 in [false, true] {
        let (server_ok, _client_ok) = run(LeafUsage::ServerAuth, v12);
        assert!(!server_ok, "tls12={v12}: the server accepted a serverAuth-only client certificate");
    }
}
