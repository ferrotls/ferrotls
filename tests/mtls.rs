//! Mutual TLS: our client presenting a certificate to our server, and the server verifying it
//! (chain, extendedKeyUsage `clientAuth`, validity, proof of possession). Malformed or hostile client
//! messages are in `tests/evil_client.rs`; OpenSSL checks the same in `scripts/interop_openssl.sh`.

use ferrotls::tls::cert::{CertError, Certificate, TrustStore};
use ferrotls::tls::conn::{
    accept, connect, connect_verified, ClientCertPolicy, ClientConfig, ClientIdentity,
    ServerConfig, TlsError, VerifyConfig,
};
use ferrotls::tls::pem::pem_decode;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;

fn pem(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/pki/{name}.pem",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
fn der(name: &str) -> Vec<u8> {
    pem_decode("CERTIFICATE", &pem(name)).unwrap()
}
fn now() -> u64 {
    Certificate::parse(&der("ed-root")).unwrap().not_before + 86_400
}
fn roots(names: &[&str]) -> Arc<TrustStore> {
    let mut s = TrustStore::new();
    for n in names {
        s.add_der(&der(n)).unwrap();
    }
    Arc::new(s)
}

/// An Ed25519 server (`ed` PKI, name ferro.test) that asks for client certificates under `policy_roots`.
fn server(policy_roots: &[&str], required: bool, policy_now: Option<u64>) -> ServerConfig {
    let mut cfg = ServerConfig::from_pem(
        &format!("{}{}", pem("ed-leaf"), pem("ed-int")),
        &pem("ed-leaf.key"),
    )
    .unwrap();
    let mut p = ClientCertPolicy::new(roots(policy_roots), required);
    p.now = policy_now.or(Some(now()));
    cfg.set_client_cert_policy(Some(p));
    cfg
}
fn identity(leaf: &str, int: Option<&str>) -> Arc<ClientIdentity> {
    let chain = match int {
        Some(i) => format!("{}{}", pem(leaf), pem(i)),
        None => pem(leaf),
    };
    Arc::new(
        ClientIdentity::from_pem(&chain, &pem(&format!("{leaf}.key")))
            .unwrap_or_else(|e| panic!("{leaf}: {e}")),
    )
}

type ServerOutcome = Result<Vec<Vec<u8>>, String>;
fn serve(cfg: ServerConfig) -> (std::net::SocketAddr, JoinHandle<ServerOutcome>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let mut t = match accept(l.accept().unwrap().0, &cfg) {
            Ok(t) => t,
            Err(TlsError::Certificate(e)) => return Err(e.to_string()),
            Err(TlsError::Protocol(e)) => return Err(format!("alert {}", e.alert)),
            Err(e) => return Err(e.to_string()),
        };
        let seen = t.peer_certificates().to_vec();
        let mut b = [0u8; 16];
        if let Ok(n) = t.read(&mut b) {
            let _ = t.write_all(&b[..n]);
        }
        let _ = t.read(&mut b);
        Ok(seen)
    });
    (addr, h)
}

/// A verifying client (trusting the `ed` root, name ferro.test), optionally with a certificate.
fn client(
    addr: std::net::SocketAddr,
    id: Option<Arc<ClientIdentity>>,
) -> (Result<Vec<Vec<u8>>, TlsError>, TcpStream) {
    let mut cfg = VerifyConfig::new(roots(&["ed-root"]), "ferro.test");
    cfg.now = Some(now());
    cfg.identity = id;
    let stream = TcpStream::connect(addr).unwrap();
    let keep = stream.try_clone().unwrap(); // see tests/verify_mode.rs
                                            // In TLS 1.3 the client is done after sending its Finished: a server that rejects the client
                                            // certificate is only noticed when the client next reads, and that read then reports the alert.
    let r = connect_verified(stream, &cfg).and_then(|mut t| {
        let io = |e: std::io::Error| match e.get_ref().and_then(|x| x.downcast_ref::<TlsError>()) {
            Some(TlsError::Alert(a)) => TlsError::Alert(*a),
            _ => TlsError::Io(e),
        };
        t.write_all(b"ping").map_err(io)?;
        let mut b = [0u8; 8];
        let n = t.read(&mut b).map_err(io)?;
        assert_eq!(&b[..n], b"ping");
        let chain = t.peer_certificates().to_vec();
        let _ = t.writer().close_notify();
        Ok(chain)
    });
    (r, keep)
}

#[test]
fn every_client_key_type_authenticates_and_both_sides_see_the_other_chain() {
    for (leaf, int, root) in [
        ("cl-ec256", "ec256-int", "ec256-root"),
        ("cl-ec384", "ec384-int", "ec384-root"),
        ("cl-rsa", "rsa-int", "rsa-root"),
        ("cl-ed", "ed-int", "ed-root"),
        ("cl-mixed", "mixed-int", "mixed-root"),
        ("cl-both", "ec256-int", "ec256-root"),
        ("cl-noeku", "ec256-int", "ec256-root"),
    ] {
        let (addr, srv) = serve(server(&[root], true, None));
        let (r, _keep) = client(addr, Some(identity(leaf, Some(int))));
        let server_chain = r.unwrap_or_else(|e| panic!("{leaf}: {e}"));
        assert_eq!(
            server_chain,
            vec![der("ed-leaf"), der("ed-int")],
            "client sees the server chain"
        );
        let client_chain = srv
            .join()
            .unwrap()
            .unwrap_or_else(|e| panic!("{leaf}: server: {e}"));
        assert_eq!(
            client_chain,
            vec![der(leaf), der(int)],
            "{leaf}: server sees the verified client chain"
        );
    }
}

#[test]
fn a_pinned_client_can_present_a_certificate_too() {
    let cfg = server(&["ec256-root"], true, None);
    let pin = cfg.pin().unwrap();
    let (addr, srv) = serve(cfg);
    let id = identity("cl-ec256", Some("ec256-int"));
    let mut t = connect(
        TcpStream::connect(addr).unwrap(),
        &ClientConfig::new(pin).with_identity(id),
    )
    .unwrap();
    t.write_all(b"hi").unwrap();
    assert_eq!(
        t.peer_certificates(),
        [der("ed-leaf")],
        "pinned mode only knows the leaf"
    );
    let _ = t.writer().close_notify();
    assert_eq!(
        srv.join().unwrap().unwrap(),
        vec![der("cl-ec256"), der("ec256-int")]
    );
}

#[test]
fn required_or_optional_client_certificates() {
    // optional: a client without a certificate is served, one with a certificate is verified
    let (addr, srv) = serve(server(&["ec256-root"], false, None));
    let (r, _keep) = client(addr, None);
    r.unwrap();
    assert_eq!(srv.join().unwrap().unwrap(), Vec::<Vec<u8>>::new());
    let (addr, srv) = serve(server(&["ec256-root"], false, None));
    let (r, _keep) = client(addr, Some(identity("cl-ec256", Some("ec256-int"))));
    r.unwrap();
    assert_eq!(srv.join().unwrap().unwrap().len(), 2);
    // ... but a certificate that is presented must be good even when none is required
    let (addr, srv) = serve(server(&["ec256-root"], false, None));
    let (r, _keep) = client(addr, Some(identity("cl-other", None)));
    assert!(matches!(r, Err(TlsError::Alert(48))), "{:?}", r.err());
    assert_eq!(
        srv.join().unwrap(),
        Err(CertError::UnknownIssuer.to_string())
    );
    // required: no certificate -> certificate_required (116)
    let (addr, srv) = serve(server(&["ec256-root"], true, None));
    let (r, _keep) = client(addr, None);
    assert!(matches!(r, Err(TlsError::Alert(116))), "{:?}", r.err());
    assert_eq!(srv.join().unwrap(), Err("alert 116".to_string()));
}

#[test]
fn a_server_without_a_policy_never_asks() {
    let cfg = ServerConfig::from_pem(
        &format!("{}{}", pem("ed-leaf"), pem("ed-int")),
        &pem("ed-leaf.key"),
    )
    .unwrap();
    let (addr, srv) = serve(cfg);
    let (r, _keep) = client(addr, Some(identity("cl-ec256", Some("ec256-int"))));
    r.unwrap();
    assert!(
        srv.join().unwrap().unwrap().is_empty(),
        "nothing was requested, nothing was sent"
    );
}

#[test]
fn unacceptable_client_certificates_are_refused_with_the_right_alert() {
    let leaf_der = der("cl-ec256");
    let cert = Certificate::parse(&leaf_der).unwrap();
    // (leaf, intermediate, trusted root, validation time, expected error, alert the client receives)
    type Case<'a> = (
        &'a str,
        Option<&'a str>,
        &'a str,
        Option<u64>,
        CertError,
        u8,
    );
    let cases: Vec<Case> = vec![
        // (leaf, intermediate, trusted root, validation time, error, alert)
        (
            "ec256-leaf",
            Some("ec256-int"),
            "ec256-root",
            None,
            CertError::ExtendedKeyUsage,
            42,
        ), // serverAuth-only
        (
            "cl-bad-ku",
            Some("ec256-int"),
            "ec256-root",
            None,
            CertError::KeyUsage,
            42,
        ),
        (
            "cl-bad-ca",
            Some("ec256-int"),
            "ec256-root",
            None,
            CertError::LeafIsCa,
            42,
        ),
        (
            "cl-other",
            None,
            "ec256-root",
            None,
            CertError::UnknownIssuer,
            48,
        ),
        (
            "cl-under-srvint",
            Some("cl-int-srvonly"),
            "ec256-root",
            None,
            CertError::ExtendedKeyUsage,
            42,
        ),
        (
            "cl-ec256",
            Some("ec256-int"),
            "ec384-root",
            None,
            CertError::UnknownIssuer,
            48,
        ), // wrong trust anchor
        (
            "cl-ec256",
            Some("ec256-int"),
            "ec256-root",
            Some(cert.not_after + 1),
            CertError::Expired,
            45,
        ),
        (
            "cl-ec256",
            Some("ec256-int"),
            "ec256-root",
            Some(cert.not_before - 1),
            CertError::NotYetValid,
            45,
        ),
    ];
    for (leaf, int, root, at, want, alert) in cases {
        let (addr, srv) = serve(server(&[root], true, at));
        let (r, _keep) = client(addr, Some(identity(leaf, int)));
        assert!(
            matches!(r, Err(TlsError::Alert(a)) if a == alert),
            "{leaf}/{root}: {:?}",
            r.err()
        );
        assert_eq!(srv.join().unwrap(), Err(want.to_string()), "{leaf}/{root}");
    }
}

#[test]
fn mtls_together_with_sni_and_alpn() {
    let mut cfg = server(&["ec256-root"], true, None);
    cfg.set_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let (addr, srv) = serve(cfg);
    let vc_roots = roots(&["ed-root"]);
    let mut vc = VerifyConfig::new(vc_roots, "ferro.test")
        .with_alpn(&[b"http/1.1", b"h2"])
        .with_identity(identity("cl-ec256", Some("ec256-int")));
    vc.now = Some(now());
    let stream = TcpStream::connect(addr).unwrap();
    let _keep = stream.try_clone().unwrap();
    let mut t = connect_verified(stream, &vc).unwrap();
    assert_eq!(t.alpn_protocol(), Some(&b"h2"[..]));
    t.write_all(b"x").unwrap();
    let _ = t.writer().close_notify();
    assert_eq!(srv.join().unwrap().unwrap().len(), 2);
}
