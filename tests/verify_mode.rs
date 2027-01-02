//! The certificate-verifying client (`connect_verified`) against our own server, which presents the
//! Ed25519 test PKI from `tests/fixtures/pki`. ECDSA/RSA-signed chains are covered against OpenSSL
//! in `scripts/interop_openssl.sh`.

use ferrotls::tls::cert::{CertError, Certificate, TrustStore};
use ferrotls::tls::conn::{
    accept, connect, connect_verified, generate_identity, ClientConfig, ServerConfig, TlsError,
    VerifyConfig,
};
use ferrotls::tls::pem::pem_decode;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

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
fn roots(names: &[&str]) -> Arc<TrustStore> {
    let mut s = TrustStore::new();
    for n in names {
        s.add_der(&der(n)).unwrap();
    }
    Arc::new(s)
}
/// Safely inside every fixture's validity period.
fn now() -> u64 {
    Certificate::parse(&der("ed-root")).unwrap().not_before + 86_400
}
fn cfg(names: &[&str], host: &str) -> VerifyConfig {
    let mut c = VerifyConfig::new(roots(names), host);
    c.now = Some(now());
    c
}

/// Server presenting `ed-leaf` (leaf only: the client must trust ed-int or ed-root+send intermediate).
/// Echoes one message; the thread returns how the handshake ended.
fn ed_server() -> (std::net::SocketAddr, JoinHandle<Result<(), String>>) {
    let scfg = ServerConfig::from_pem(&pem("ed-leaf"), &pem("ed-leaf.key")).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        match accept(s, &scfg) {
            Ok(mut t) => {
                let mut buf = [0u8; 64];
                let n = t.read(&mut buf).map_err(|e| e.to_string())?;
                t.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                let _ = t.read(&mut buf);
                Ok(())
            }
            Err(TlsError::Alert(a)) => Err(format!("alert {a}")),
            Err(e) => Err(e.to_string()),
        }
    });
    (addr, h)
}

/// Returns the outcome plus a clone of the client socket: the caller keeps it alive until the server
/// thread is joined. Closing a socket that still holds unread data makes the kernel send RST, which can
/// discard an alert the server has not read yet; keeping the socket open makes these tests deterministic.
fn connect_to(addr: std::net::SocketAddr, c: &VerifyConfig) -> (Result<(), TlsError>, TcpStream) {
    let stream = TcpStream::connect(addr).unwrap();
    let keep = stream.try_clone().unwrap();
    let r = (|| {
        let mut t = connect_verified(stream, c)?;
        t.write_all(b"hello verified").unwrap();
        let mut buf = [0u8; 64];
        let n = t.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello verified");
        let _ = t.writer().close_notify();
        Ok(())
    })();
    (r, keep)
}

#[test]
fn verified_handshake_with_dns_name_ip_literal_and_wildcard() {
    for host in [
        "ferro.test",
        "FERRO.test",
        "a.wild.ferro.test",
        "127.0.0.1",
        "::1",
    ] {
        let (addr, srv) = ed_server();
        connect_to(addr, &cfg(&["ed-int"], host))
            .0
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        srv.join().unwrap().unwrap();
    }
}

#[test]
fn name_mismatch_is_rejected_and_the_server_sees_bad_certificate() {
    for host in [
        "other.test",
        "wild.ferro.test",
        "ferro.test.evil.com",
        "127.0.0.2",
    ] {
        let (addr, srv) = ed_server();
        let (r, _keep) = connect_to(addr, &cfg(&["ed-int"], host));
        assert!(
            matches!(r, Err(TlsError::Certificate(CertError::NameMismatch))),
            "{host}: {:?}",
            r.err()
        );
        assert_eq!(srv.join().unwrap(), Err("alert 42".to_string()), "{host}");
    }
}

#[test]
fn untrusted_expired_and_not_yet_valid_certificates() {
    let leaf_der = der("ed-leaf");
    let c = Certificate::parse(&leaf_der).unwrap();
    let cases: Vec<(&str, VerifyConfig, CertError, &str)> = vec![
        (
            "unknown root",
            cfg(&["other-root"], "ferro.test"),
            CertError::UnknownIssuer,
            "alert 48",
        ),
        (
            "empty trust store",
            cfg(&[], "ferro.test"),
            CertError::UnknownIssuer,
            "alert 48",
        ),
        // the server sends only the leaf, so trusting just the ROOT cannot complete the path
        (
            "missing intermediate",
            cfg(&["ed-root"], "ferro.test"),
            CertError::UnknownIssuer,
            "alert 48",
        ),
        (
            "expired",
            {
                let mut v = cfg(&["ed-int"], "ferro.test");
                v.now = Some(c.not_after + 1);
                v
            },
            CertError::Expired,
            "alert 45",
        ),
        (
            "not yet valid",
            {
                let mut v = cfg(&["ed-int"], "ferro.test");
                v.now = Some(c.not_before - 1);
                v
            },
            CertError::NotYetValid,
            "alert 45",
        ),
    ];
    for (what, v, want, alert) in cases {
        let (addr, srv) = ed_server();
        let (r, _keep) = connect_to(addr, &v);
        match r {
            Err(TlsError::Certificate(ref e)) => assert_eq!(*e, want, "{what}"),
            other => panic!("{what}: {:?}", other.err()),
        }
        assert_eq!(srv.join().unwrap(), Err(alert.to_string()), "{what}");
    }
}

#[test]
fn the_common_name_is_never_an_identity() {
    // generate_identity makes a self-signed Ed25519 cert with CN=ferro.test and NO subjectAltName.
    let (cert_pem, key_pem, _) = generate_identity("ferro.test").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let mut store = TrustStore::new();
    store
        .add_der(&pem_decode("CERTIFICATE", &cert_pem).unwrap())
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        accept(l.accept().unwrap().0, &scfg)
            .err()
            .map(|e| e.to_string())
    });
    let mut v = VerifyConfig::new(Arc::new(store), "ferro.test");
    v.now = Some(ferrotls::tls::cert::now_unix());
    let stream = TcpStream::connect(addr).unwrap();
    let _keep = stream.try_clone().unwrap(); // see connect_to
    let r = connect_verified(stream, &v);
    assert!(matches!(
        r,
        Err(TlsError::Certificate(CertError::NameMismatch))
    ));
    assert_eq!(srv.join().unwrap().unwrap(), "peer sent fatal alert 42");
}

#[test]
fn an_unusable_server_name_fails_before_any_byte_is_sent() {
    for host in [
        "",
        "bad name",
        "ferro.test.",
        "[::1]",
        "-a.test",
        "bücher.test",
    ] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let c = TcpStream::connect(addr).unwrap();
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let r = connect_verified(c, &cfg(&["ed-int"], host));
        assert!(
            matches!(r, Err(TlsError::Certificate(CertError::InvalidName))),
            "{host:?}"
        );
        let mut buf = [0u8; 16];
        assert_eq!(
            s.read(&mut buf).unwrap(),
            0,
            "{host:?}: nothing may reach the wire"
        );
    }
}

/// Reads the first bytes a client sends and then hangs up.
fn capture_client_hello(run: impl FnOnce(TcpStream) + Send + 'static) -> Vec<u8> {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let client = std::thread::spawn(move || run(TcpStream::connect(addr).unwrap()));
    let (mut s, _) = l.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut buf = vec![0u8; 2048];
    let n = s.read(&mut buf).unwrap();
    buf.truncate(n);
    drop(s);
    let _ = client.join();
    buf
}
fn has(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

#[test]
fn sni_is_sent_for_names_never_for_ip_literals_and_cert_sigalgs_are_offered() {
    let dns = capture_client_hello(|s| {
        let _ = connect_verified(s, &cfg(&["ed-int"], "ferro.test"));
    });
    assert!(has(&dns, b"ferro.test"), "SNI carries the DNS name");
    assert!(
        has(&dns, &[0x00, 0x32, 0x00, 0x0e]),
        "signature_algorithms_cert offered"
    );
    // with TLS 1.2 compatibility on (the default) rsa_pkcs1_sha256/384 are added for ServerKeyExchange signatures
    assert!(has(
        &dns,
        &[
            0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x08, 0x07, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04,
            0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01
        ]
    ));
    // a TLS 1.3-only client offers exactly the CertificateVerify schemes it can check
    let only13 = capture_client_hello(|s| {
        let mut c = cfg(&["ed-int"], "ferro.test");
        c.prefs.tls12 = false;
        let _ = connect_verified(s, &c);
    });
    assert!(has(
        &only13,
        &[
            0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x08, 0x07, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04,
            0x08, 0x05, 0x08, 0x06
        ]
    ));
    for ip in ["127.0.0.1", "::1"] {
        let h = capture_client_hello(move |s| {
            let _ = connect_verified(s, &cfg(&["ed-int"], ip));
        });
        assert!(
            !has(&h, ip.as_bytes()),
            "{ip} must not appear in the ClientHello"
        );
        assert!(has(&h, &[0x00, 0x32, 0x00, 0x0e]));
    }
    // the pinned-key client is unchanged: Ed25519 only, no signature_algorithms_cert
    let (_, _, pin) = generate_identity("x").unwrap();
    let pinned = capture_client_hello(move |s| {
        let _ = connect(
            s,
            &ClientConfig {
                pin,
                server_name: Some("ferro.test".into()),
                alpn: vec![],
                identity: None,
                extra_identities: Vec::new(),
                identity_resolver: None,
                prefs: Default::default(),
            resumption: None,
            },
        );
    });
    assert!(has(
        &pinned,
        &[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07]
    ));
    assert!(!has(&pinned, &[0x00, 0x32, 0x00]));
}

#[test]
fn pinned_mode_still_works_next_to_verified_mode() {
    let (cert_pem, key_pem, pin) = generate_identity("pinned.test").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let mut t = accept(l.accept().unwrap().0, &scfg).unwrap();
        let mut b = [0u8; 8];
        let n = t.read(&mut b).unwrap();
        t.write_all(&b[..n]).unwrap();
    });
    let mut t = connect(
        TcpStream::connect(addr).unwrap(),
        &ClientConfig {
            pin,
            server_name: None,
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        },
    )
    .unwrap();
    t.write_all(b"pin").unwrap();
    let mut b = [0u8; 8];
    let n = t.read(&mut b).unwrap();
    assert_eq!(&b[..n], b"pin");
    srv.join().unwrap();
}
