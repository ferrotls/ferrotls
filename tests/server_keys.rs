//! Server identities with every supported key type: ECDSA P-256/P-384, RSA (PSS), Ed25519, a mixed
//! RSA-chain/ECDSA-leaf chain, PKCS#8 / SEC1 / PKCS#1 key files, config validation and scheme selection.
//! The signatures are also checked by OpenSSL in `scripts/interop_openssl.sh`.

use ferrotls::tls::cert::{
    parse_public_key, verify_tls13_signature, Certificate, PublicKey, TrustStore,
};
use ferrotls::tls::conn::{accept, connect_verified, ServerConfig, VerifyConfig};
use ferrotls::tls::handshake as hs;
use ferrotls::tls::key::PrivateKey;
use ferrotls::tls::pem::pem_decode;
use ferrotls::tls::x25519;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
/// leaf then intermediate, as one PEM text
fn chain_pem(prefix: &str) -> String {
    format!(
        "{}{}",
        pem(&format!("{prefix}-leaf")),
        pem(&format!("{prefix}-int"))
    )
}
fn server(prefix: &str) -> ServerConfig {
    ServerConfig::from_pem(&chain_pem(prefix), &pem(&format!("{prefix}-leaf.key")))
        .unwrap_or_else(|e| panic!("{prefix}: {e}"))
}

/// Full handshake + one echo between our server (`cfg`) and our verifying client trusting only `root`.
fn pair(cfg: ServerConfig, root: &str, host: &str) -> Result<(), String> {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let mut t = accept(l.accept().unwrap().0, &cfg).map_err(|e| e.to_string())?;
        let mut b = [0u8; 32];
        let n = t.read(&mut b).map_err(|e| e.to_string())?;
        t.write_all(&b[..n]).map_err(|e| e.to_string())?;
        let _ = t.read(&mut b);
        Ok::<(), String>(())
    });
    let mut roots = TrustStore::new();
    roots.add_der(&der(root)).unwrap();
    let mut vc = VerifyConfig::new(Arc::new(roots), host);
    vc.now = Some(now());
    let stream = TcpStream::connect(addr).unwrap();
    let _keep = stream.try_clone().unwrap(); // see tests/verify_mode.rs: keeps the alert from being RST away
    let client = (|| {
        let mut t = connect_verified(stream, &vc).map_err(|e| e.to_string())?;
        t.write_all(b"echo me").map_err(|e| e.to_string())?;
        let mut b = [0u8; 32];
        let n = t.read(&mut b).map_err(|e| e.to_string())?;
        assert_eq!(&b[..n], b"echo me");
        let _ = t.writer().close_notify();
        Ok::<(), String>(())
    })();
    let server = srv.join().unwrap();
    client?;
    server
}

#[test]
fn every_key_type_serves_a_verified_handshake_with_the_whole_chain() {
    // the client trusts ONLY the root, so this also proves the intermediate was sent
    for prefix in ["ec256", "ec384", "rsa", "rsa384", "ed", "mixed"] {
        let t = Instant::now();
        pair(server(prefix), &format!("{prefix}-root"), "ferro.test")
            .unwrap_or_else(|e| panic!("{prefix}: {e}"));
        println!("{prefix}: handshake {:?}", t.elapsed());
    }
}

#[test]
fn key_file_formats() {
    let cases = [
        ("ec256", "ec256-leaf.key", "PKCS#8 EC P-256"),
        ("ec256", "ec256-leaf.sec1", "SEC1 EC P-256"),
        ("ec384", "ec384-leaf.sec1", "SEC1 EC P-384"),
        ("rsa", "rsa-leaf.key", "PKCS#8 RSA"),
        ("rsa", "rsa-leaf.pkcs1", "PKCS#1 RSA"),
        ("ed", "ed-leaf.key", "PKCS#8 Ed25519"),
    ];
    for (prefix, key, what) in cases {
        let cfg = ServerConfig::from_pem(&chain_pem(prefix), &pem(key))
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        pair(cfg, &format!("{prefix}-root"), "ferro.test")
            .unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

#[test]
fn every_scheme_a_key_offers_produces_signatures_that_verify() {
    let content = b"stand-in for the CertificateVerify content";
    for prefix in ["ec256", "ec384", "rsa", "ed"] {
        let key = PrivateKey::from_pem(&pem(&format!("{prefix}-leaf.key"))).unwrap();
        let leaf = der(&format!("{prefix}-leaf"));
        let public = parse_public_key(&leaf).unwrap();
        for &scheme in key.schemes() {
            let sig = key.sign(scheme, content).unwrap();
            assert!(
                verify_tls13_signature(&public, scheme, content, &sig),
                "{prefix} {scheme:#06x}"
            );
            assert!(!verify_tls13_signature(
                &public,
                scheme,
                b"other content",
                &sig
            ));
            let mut bad = sig.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(!verify_tls13_signature(&public, scheme, content, &bad));
            // randomised schemes (ECDSA, PSS) never repeat; Ed25519 is deterministic
            let again = key.sign(scheme, content).unwrap();
            assert_eq!(sig == again, prefix == "ed", "{prefix} {scheme:#06x}");
        }
        // a scheme the key cannot make is refused, not faked
        for wrong in [
            hs::SIG_ED25519,
            hs::SIG_ECDSA_SECP256R1_SHA256,
            hs::SIG_RSA_PSS_RSAE_SHA256,
            0x0401,
            0x0804 + 5,
        ] {
            if !key.schemes12().contains(&wrong) {
                assert!(key.sign(wrong, content).is_err(), "{prefix} {wrong:#06x}");
            }
        }
    }
    // the three RSA-PSS hashes
    let rsa = PrivateKey::from_pem(&pem("rsa-leaf.key")).unwrap();
    assert_eq!(
        rsa.schemes(),
        [
            hs::SIG_RSA_PSS_RSAE_SHA256,
            hs::SIG_RSA_PSS_RSAE_SHA384,
            hs::SIG_RSA_PSS_RSAE_SHA512
        ]
    );
    // TLS 1.2 adds PKCS#1 v1.5 for RSA (older clients offer nothing else), never SHA-1
    assert_eq!(&rsa.schemes12()[..3], rsa.schemes());
    let leaf = der("rsa-leaf");
    let public = parse_public_key(&leaf).unwrap();
    for sc in [0x0401u16, 0x0501] {
        assert!(rsa.schemes12().contains(&sc) && !rsa.schemes().contains(&sc));
        let sig = rsa.sign(sc, content).unwrap();
        assert!(ferrotls::tls::cert::verify_tls12_signature(&public, sc, content, &sig), "{sc:#06x}");
        assert!(!ferrotls::tls::cert::verify_tls12_signature(&public, sc, b"other", &sig));
        assert_eq!(sig, rsa.sign(sc, content).unwrap(), "PKCS#1 v1.5 is deterministic");
    }
    assert!(rsa.sign(0x0201, content).is_err() && rsa.sign(0x0601, content).is_err(), "SHA-1 is never signed, nor SHA-512 PKCS#1");
    // other key types sign nothing more in TLS 1.2
    let ec = PrivateKey::from_pem(&pem("ec256-leaf.key")).unwrap();
    assert_eq!(ec.schemes12(), ec.schemes());
    // key material never shows up in Debug output
    assert_eq!(format!("{rsa:?}"), "PrivateKey::Rsa(<redacted>)");
}

#[test]
fn the_private_key_must_belong_to_the_leaf_certificate() {
    let mismatch = |certs: String, key: &str| {
        ServerConfig::from_pem(&certs, &pem(key))
            .err()
            .unwrap_or_default()
    };
    for (certs, key) in [
        (pem("ec384-leaf"), "ec256-leaf.key"),
        (pem("rsa384-leaf"), "rsa-leaf.key"), // same type, different key
        (pem("ec256-leaf"), "ed-leaf.key"),
        (pem("ed-leaf"), "rsa-leaf.key"),
        (pem("ec256-int"), "ec256-leaf.key"),
        (
            chain_pem("ec256")
                .split("-----END CERTIFICATE-----")
                .collect::<Vec<_>>()[1]
                .to_string()
                + "-----END CERTIFICATE-----\n"
                + &pem("ec256-leaf"),
            "ec256-leaf.key",
        ), // intermediate first
    ] {
        let e = mismatch(certs, key);
        assert!(e.contains("does not match"), "{key}: {e:?}");
    }
    // and the matching pair works
    assert!(ServerConfig::from_pem(&pem("ec256-leaf"), &pem("ec256-leaf.key")).is_ok());
}

#[test]
fn unusable_inputs_are_refused_with_a_reason() {
    let e = |c: &str, k: &str| ServerConfig::from_pem(c, k).err().expect("must be refused");
    assert!(e("", &pem("ec256-leaf.key")).contains("no CERTIFICATE"));
    assert!(e(
        "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        &pem("ec256-leaf.key")
    )
    .contains("certificate"));
    assert!(e(&pem("ec256-leaf"), "").contains("no PRIVATE KEY"));
    assert!(
        e(&pem("ec256-leaf"), &pem("ec256-leaf")).contains("no PRIVATE KEY"),
        "a certificate is not a key"
    );
    assert!(e(&pem("ec256-leaf"), &pem("encrypted.key")).contains("encrypted"));
    assert!(e(&pem("ec256-leaf"), &pem("p521.key")).contains("P-256 and P-384"));
    assert!(e(&pem("weak-rsa-leaf"), &pem("weak-rsa-leaf.key")).contains("2048"));
    // a certificate with a key type we cannot use is refused at load time too
    assert!(e(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        &pem("ec256-leaf.key")
    )
    .contains("certificate"));
}

#[test]
fn ec_private_scalars_must_be_in_range() {
    // SEC1 ECPrivateKey for P-256: SEQUENCE { 1, OCTET STRING scalar, [0] OID prime256v1 }
    let sec1 = |scalar: &[u8]| {
        let mut body = vec![0x02, 0x01, 0x01, 0x04, scalar.len() as u8];
        body.extend(scalar);
        body.extend([
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        let mut der = vec![0x30, body.len() as u8];
        der.extend(body);
        der
    };
    let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let mut n_minus_1 = n.clone();
    *n_minus_1.last_mut().unwrap() -= 1;
    let mut one = vec![0u8; 32];
    one[31] = 1;
    assert!(PrivateKey::from_sec1(&sec1(&one)).is_ok());
    assert!(PrivateKey::from_sec1(&sec1(&n_minus_1)).is_ok());
    for (what, bad) in [
        ("zero", vec![0u8; 32]),
        ("n", n.clone()),
        ("above n", vec![0xff; 32]),
        ("empty", vec![]),
        ("33 bytes", vec![1u8; 33]),
    ] {
        assert!(PrivateKey::from_sec1(&sec1(&bad)).is_err(), "{what}");
    }
    // a shorter (stripped) scalar is accepted and left-padded: d = 1
    assert!(PrivateKey::from_sec1(&sec1(&[1])).is_ok());
    // SEC1 without the curve parameters cannot be used
    let mut no_params = sec1(&one);
    no_params.truncate(no_params.len() - 12);
    no_params[1] -= 12;
    assert!(PrivateKey::from_sec1(&no_params)
        .unwrap_err()
        .contains("curve is not stated"));
}
fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

#[test]
fn truncated_and_mutated_key_files_never_panic_or_load() {
    for (label, name, parse) in [
        (
            "PRIVATE KEY",
            "ec256-leaf.key",
            PrivateKey::from_pkcs8 as fn(&[u8]) -> Result<PrivateKey, String>,
        ),
        ("PRIVATE KEY", "ed-leaf.key", PrivateKey::from_pkcs8),
        ("PRIVATE KEY", "rsa-leaf.key", PrivateKey::from_pkcs8),
        ("EC PRIVATE KEY", "ec384-leaf.sec1", PrivateKey::from_sec1),
        ("RSA PRIVATE KEY", "rsa-leaf.pkcs1", PrivateKey::from_pkcs1),
    ] {
        let good = pem_decode(label, &pem(name)).unwrap();
        assert!(parse(&good).is_ok(), "{name}");
        for n in 0..good.len() {
            assert!(
                parse(&good[..n]).is_err(),
                "{name}: prefix of {n} bytes loaded"
            );
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse(&trailing).is_err(), "{name}: trailing byte");
        // single-byte mutations must not panic (some, e.g. in unused CRT parameters, may still load)
        let step = if name.starts_with("rsa") { 5 } else { 1 };
        for i in (0..good.len()).step_by(step) {
            let mut t = good.clone();
            t[i] ^= 0x01;
            let _ = parse(&t);
        }
    }
}

/// A raw ClientHello offering only `sig_algs`; returns the bytes the server answers with.
fn raw_hello(cfg: ServerConfig, sig_algs: &[u16]) -> Vec<u8> {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        accept(l.accept().unwrap().0, &cfg)
            .err()
            .map(|e| e.to_string())
    });
    let mut c = TcpStream::connect(addr).unwrap();
    let ch = hs::client_hello_ext(
        &[1; 32],
        &[],
        &x25519::x25519_base(&[2; 32]),
        None,
        sig_algs,
        None,
        &[],
    );
    let mut rec = vec![22, 3, 1];
    rec.extend((ch.len() as u16).to_be_bytes());
    rec.extend(&ch);
    c.write_all(&rec).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let _ = srv.join().unwrap();
    got
}

#[test]
fn a_client_with_no_scheme_our_key_can_sign_gets_handshake_failure() {
    let alert_40 = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    // (key, schemes the client offers): none of them fits
    for (prefix, offered) in [
        ("ec256", vec![hs::SIG_RSA_PSS_RSAE_SHA256, hs::SIG_ED25519]),
        ("ec256", vec![hs::SIG_ECDSA_SECP384R1_SHA384]), // wrong curve for a P-256 key
        ("ec384", vec![hs::SIG_ECDSA_SECP256R1_SHA256]),
        (
            "rsa",
            vec![
                hs::SIG_ECDSA_SECP256R1_SHA256,
                hs::SIG_ED25519,
                0x0401,
                0x0809,
            ],
        ), // PKCS#1 and rsa_pss_pss are not usable
        ("ed", vec![hs::SIG_RSA_PSS_RSAE_SHA256]),
    ] {
        assert_eq!(
            raw_hello(server(prefix), &offered),
            alert_40,
            "{prefix} vs {offered:04x?}"
        );
    }
    // and with a usable scheme in the list the server goes on to send its ServerHello (a handshake record)
    let ok = raw_hello(
        server("rsa"),
        &[hs::SIG_ED25519, hs::SIG_RSA_PSS_RSAE_SHA384],
    );
    assert_eq!(
        ok[0],
        0x16,
        "ServerHello record expected, got {:02x?}",
        &ok[..ok.len().min(8)]
    );
}

#[test]
fn pinned_key_api_is_only_for_ed25519() {
    assert!(server("ed").public_key().is_some() && server("ed").pin().is_some());
    for prefix in ["ec256", "ec384", "rsa"] {
        assert!(
            server(prefix).public_key().is_none() && server(prefix).pin().is_none(),
            "{prefix}"
        );
    }
    // public key types of the fixtures, for completeness
    assert!(matches!(
        parse_public_key(&der("ec384-leaf")).unwrap(),
        PublicKey::EcP384(_)
    ));
}

/// (offset, length) of the content of each top-level INTEGER of a PKCS#1 RSAPrivateKey.
fn pkcs1_integers(der: &[u8]) -> Vec<(usize, usize)> {
    let hdr = |b: &[u8]| -> (usize, usize) {
        // (header length, content length) of the TLV at the start of b
        if b[1] < 0x80 {
            (2, b[1] as usize)
        } else {
            let k = (b[1] & 0x7f) as usize;
            (
                2 + k,
                b[2..2 + k]
                    .iter()
                    .fold(0usize, |a, &x| (a << 8) | x as usize),
            )
        }
    };
    let (outer, _) = hdr(der);
    let mut pos = outer;
    let mut out = Vec::new();
    while pos < der.len() {
        let (h, l) = hdr(&der[pos..]);
        assert_eq!(der[pos], 0x02);
        out.push((pos + h, l));
        pos += h + l;
    }
    out
}

#[test]
fn an_rsa_key_whose_private_exponent_does_not_match_is_refused() {
    let good = pem_decode("RSA PRIVATE KEY", &pem("rsa-leaf.pkcs1")).unwrap();
    assert!(PrivateKey::from_pkcs1(&good).is_ok());
    let ints = pkcs1_integers(&good); // version, n, e, d, p, q, dp, dq, qinv
    assert_eq!(ints.len(), 9);
    for (what, idx) in [("d", 3usize), ("n", 1)] {
        let (off, len) = ints[idx];
        for at in [off + len / 2, off + len - 1] {
            let mut t = good.clone();
            t[at] ^= 0x40;
            assert!(
                PrivateKey::from_pkcs1(&t).is_err(),
                "flipping a bit in {what} must be refused"
            );
        }
    }
    // unused CRT parameters are not checked and do not prevent loading
    let (off, len) = ints[8];
    let mut t = good.clone();
    t[off + len / 2] ^= 0x40;
    assert!(PrivateKey::from_pkcs1(&t).is_ok());
}
