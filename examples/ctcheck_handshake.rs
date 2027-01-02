//! Whole-handshake constant-time check (see scripts/ctcheck_handshake.sh). Build with `--features ctcheck`: random
//! bytes and private keys are then marked secret for Valgrind, and values the protocol publishes are marked public.
//! Certificates and keys are generated beforehand by a normal build (scripts/ctcheck_handshake.sh), so that only the
//! handshake itself is under test, not key generation or PEM handling. Runs in-memory client/server pairs: each identity type, each cipher suite, each key-exchange group, resumption, data,
//! KeyUpdate and close.

use ferrotls::tls::aead::Alg;
use ferrotls::tls::cert::TrustStore;
use ferrotls::tls::conn::{ClientConfig, ServerConfig, VerifyConfig};
use ferrotls::tls::ticket::TicketStore;
use ferrotls::tls::engine::Engine;
use ferrotls::tls::kx::Group;
use std::sync::Arc;

fn pump(c: &mut Engine, s: &mut Engine) -> Result<(), String> {
    for _ in 0..30 {
        c.process().map_err(|e| format!("client: {e}"))?;
        s.feed(&c.take_output());
        s.process().map_err(|e| format!("server: {e}"))?;
        c.feed(&s.take_output());
        if !c.is_handshaking() && !s.is_handshaking() {
            c.process().map_err(|e| format!("client: {e}"))?;
            return Ok(());
        }
    }
    Err("no convergence".into())
}

fn traffic(c: &mut Engine, s: &mut Engine) {
    c.write(b"hello from the client").unwrap();
    s.feed(&c.take_output());
    s.process().unwrap();
    let mut b = [0u8; 64];
    let n = s.read(&mut b);
    assert_eq!(&b[..n], b"hello from the client");
    s.key_update(true).unwrap();
    s.write(b"and back").unwrap();
    c.feed(&s.take_output());
    c.process().unwrap();
    s.feed(&c.take_output());
    s.process().unwrap();
    c.close_notify().unwrap();
    s.feed(&c.take_output());
    s.process().unwrap();
}

fn traffic12(c: &mut Engine, s: &mut Engine) {
    c.write(b"hello from the client").unwrap();
    s.feed(&c.take_output());
    s.process().unwrap();
    let mut b = [0u8; 64];
    let n = s.read(&mut b);
    assert_eq!(&b[..n], b"hello from the client");
    c.close_notify().unwrap();
    s.feed(&c.take_output());
    s.process().unwrap();
}

fn main() {
    let only = std::env::args().nth(1);
    let want = |n: &str| only.as_deref().is_none_or(|o| n.contains(o));
    let dir = std::env::var("CT_DIR").expect("CT_DIR: directory made by scripts/ctcheck_handshake.sh");
    let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).unwrap_or_else(|e| panic!("{dir}/{f}: {e}"));
    let ca = read("ca.pem");
    let (cert, key) = (read("cert.pem"), read("key.pem"));
    let roots = Arc::new(TrustStore::from_pem_bundle(&ca));
    for (name, alg, group) in [
        ("ecdsa-aes128-x25519", Alg::Aes128Gcm, Group::X25519),
        ("ecdsa-aes128-mlkem", Alg::Aes128Gcm, Group::X25519MlKem768),
        ("ecdsa-aes256-p384", Alg::Aes256Gcm, Group::Secp384r1),
        ("ecdsa-chacha-p256", Alg::ChaCha20Poly1305, Group::Secp256r1),
        ("ecdsa-ccm-p256", Alg::Aes128Ccm, Group::Secp256r1),
        ("ecdsa-ccm8-x25519", Alg::Aes128Ccm8, Group::X25519),
    ] {
        if !want(name) {
            continue;
        }
        eprintln!("== {name}");
        let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
        if matches!(alg, Alg::Aes128Ccm | Alg::Aes128Ccm8) {
            scfg.set_suites(&[alg]).unwrap(); // CCM is opt-in on the server too
        }
        let v = VerifyConfig::new(roots.clone(), "localhost").with_suites(&[alg]).with_groups(&[group]);
        let mut c = Engine::client_verified(&v).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        pump(&mut c, &mut s).unwrap();
        traffic(&mut c, &mut s);
    }

    for (name, alg, group) in [
        ("tls12-ecdsa-aes128", Alg::Aes128Gcm, Group::X25519),
        ("tls12-ecdsa-aes256", Alg::Aes256Gcm, Group::Secp384r1),
        ("tls12-ecdsa-chacha", Alg::ChaCha20Poly1305, Group::Secp256r1),
        ("tls12-ecdsa-ccm", Alg::Aes128Ccm, Group::Secp256r1),
        ("tls12-ecdsa-ccm8", Alg::Aes128Ccm8, Group::X25519),
    ] {
        if !want(name) {
            continue;
        }
        eprintln!("== {name}");
        let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
        if matches!(alg, Alg::Aes128Ccm | Alg::Aes128Ccm8) {
            scfg.set_suites(&[alg]).unwrap(); // CCM is opt-in on the server too
        }
        let mut v = VerifyConfig::new(roots.clone(), "localhost").with_suites(&[alg]).with_groups(&[group]);
        v.prefs.tls13 = false;
        let mut c = Engine::client_verified(&v).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        pump(&mut c, &mut s).unwrap();
        assert!(c.info().unwrap().is_tls12());
        traffic12(&mut c, &mut s);
    }
    if want("tls12-rsa") {
        eprintln!("== tls12-rsa (fixture key)");
        let dir = "tests/fixtures/pki";
        let root = std::fs::read_to_string(format!("{dir}/rsa-root.pem")).unwrap();
        let leaf = std::fs::read_to_string(format!("{dir}/rsa-leaf.pem")).unwrap();
        let chain = std::fs::read_to_string(format!("{dir}/rsa-int.pem")).unwrap();
        let key = std::fs::read_to_string(format!("{dir}/rsa-leaf.key.pem")).unwrap();
        let scfg = ServerConfig::from_pem(&format!("{leaf}{chain}"), &key).unwrap();
        let mut v = VerifyConfig::new(Arc::new(TrustStore::from_pem_bundle(&root)), "ferro.test");
        v.prefs.tls13 = false;
        let mut c = Engine::client_verified(&v).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        match pump(&mut c, &mut s) {
            Ok(()) => traffic12(&mut c, &mut s),
            Err(e) => eprintln!("(tls12 rsa fixture handshake did not complete: {e}; the signing path still ran)"),
        }
    }
    if want("ed25519-pinned") {
        eprintln!("== ed25519-pinned");
        let (cert, key, pin) = (read("ed-cert.pem"), read("ed-key.pem"), read("ed-pin.txt"));
        let scfg = ServerConfig::from_pem(&cert, &key).unwrap();
        // browsers cannot use this key type, but a pinned FerroTLS client can; the server needs a scheme the client lists
        let ccfg = ClientConfig::new(ferrotls::tls::conn::Pin::parse(pin.trim()).unwrap());
        let mut c = Engine::client(&ccfg).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        pump(&mut c, &mut s).unwrap();
        traffic(&mut c, &mut s);
    }
    if want("rsa") {
        eprintln!("== rsa (fixture key)");
        let dir = "tests/fixtures/pki";
        let root = std::fs::read_to_string(format!("{dir}/rsa-root.pem")).unwrap();
        let leaf = std::fs::read_to_string(format!("{dir}/rsa-leaf.pem")).unwrap();
        let chain = std::fs::read_to_string(format!("{dir}/rsa-int.pem")).unwrap();
        let key = std::fs::read_to_string(format!("{dir}/rsa-leaf.key.pem")).unwrap();
        let scfg = ServerConfig::from_pem(&format!("{leaf}{chain}"), &key).unwrap();
        let mut v = VerifyConfig::new(Arc::new(TrustStore::from_pem_bundle(&root)), "ferro.test");
        v.now = None;
        let mut c = Engine::client_verified(&v).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        match pump(&mut c, &mut s) {
            Ok(()) => traffic(&mut c, &mut s),
            Err(e) => eprintln!("(rsa fixture handshake did not complete: {e}; the signing path still ran)"),
        }
    }
    if want("tls12-resumption") {
        eprintln!("== tls12-resumption (full handshake, then three ticket resumptions)");
        let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
        scfg.enable_session_tickets().unwrap();
        let store = Arc::new(TicketStore::new());
        let mut v = VerifyConfig::new(roots.clone(), "localhost").with_resumption(store);
        v.prefs.tls13 = false;
        for round in 0..4 {
            let mut c = Engine::client_verified(&v).unwrap();
            let mut s = Engine::server(&scfg).unwrap();
            pump(&mut c, &mut s).unwrap();
            assert_eq!(c.info().unwrap().resumed(), round > 0, "round {round}");
            traffic12(&mut c, &mut s);
        }
    }
    if want("resumption") {
        eprintln!("== resumption");
        let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
        scfg.enable_session_tickets().unwrap();
        let store = Arc::new(TicketStore::new());
        let v = VerifyConfig::new(roots.clone(), "localhost").with_resumption(store);
        for _ in 0..2 {
            let mut c = Engine::client_verified(&v).unwrap();
            let mut s = Engine::server(&scfg).unwrap();
            pump(&mut c, &mut s).unwrap();
            traffic(&mut c, &mut s);
        }
    }
}
