//! Certificate parsing / chain validation against fixtures from `scripts/gen_test_pki.sh`.
//! Expected results for the positive cases were cross-checked with `openssl verify`; the negative
//! cases that OpenSSL accepts but FerroTLS deliberately rejects are marked "STRICTER".

use ferrotls::tls::cert::{
    verify_client_chain, verify_server_chain, CertError, Certificate, PublicKey, TrustStore,
};
use ferrotls::tls::pem::pem_decode;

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
fn store(roots: &[&str]) -> TrustStore {
    let mut s = TrustStore::new();
    for r in roots {
        s.add_der(&der(r)).unwrap();
    }
    s
}
/// A moment safely inside every fixture's validity period (all are generated minutes apart and last 100 years).
fn now_for(_leaf: &str) -> u64 {
    Certificate::parse(&der("ec256-root")).unwrap().not_before + 86_400
}
fn verify_at(chain: &[&str], roots: &[&str], host: &str, now: u64) -> Result<(), CertError> {
    let ders: Vec<Vec<u8>> = chain.iter().map(|n| der(n)).collect();
    let refs: Vec<&[u8]> = ders.iter().map(|d| d.as_slice()).collect();
    verify_server_chain(&refs, &store(roots), now, host).map(|_| ())
}
fn verify(chain: &[&str], roots: &[&str], host: &str) -> Result<(), CertError> {
    verify_at(chain, roots, host, now_for(chain[0]))
}

#[test]
fn good_chains_for_every_key_and_signature_type() {
    for p in ["ec256", "ec384", "rsa", "rsa384", "ed"] {
        let (leaf, int, root) = (format!("{p}-leaf"), format!("{p}-int"), format!("{p}-root"));
        verify(&[&leaf, &int], &[&root], "ferro.test").unwrap_or_else(|e| panic!("{p}: {e}"));
        // server also sends the root, or sends things in a different order: still fine
        verify(&[&leaf, &int, &root], &[&root], "ferro.test").unwrap();
        verify(&[&leaf, &root, &int], &[&root], "ferro.test").unwrap();
        // trusting the INTERMEDIATE directly is also a valid anchor
        verify(&[&leaf], &[&int], "ferro.test").unwrap();
        // no intermediate presented and none trusted
        assert_eq!(
            verify(&[&leaf], &[&root], "ferro.test"),
            Err(CertError::UnknownIssuer),
            "{p}"
        );
    }
}

#[test]
fn parsed_fields() {
    let d = der("ec256-leaf");
    let c = Certificate::parse(&d).unwrap();
    assert_eq!(c.version, 3);
    assert!(matches!(c.key, PublicKey::EcP256(q) if q.len() == 65));
    assert!(!c.is_ca && c.key_usage.is_some() && c.eku_allows_server_auth == Some(true));
    assert!(
        c.san_dns.contains(&&b"ferro.test"[..]) && c.san_dns.contains(&&b"*.wild.ferro.test"[..])
    );
    assert_eq!(
        c.san_ip.iter().map(|i| i.len()).collect::<Vec<_>>(),
        [4, 16]
    );
    assert!(
        matches!(Certificate::parse(&der("ec384-leaf")).unwrap().key, PublicKey::EcP384(q) if q.len() == 97)
    );
    assert!(
        matches!(Certificate::parse(&der("rsa-leaf")).unwrap().key, PublicKey::Rsa { n, e } if n.len() == 256 && e == [1, 0, 1])
    );
    assert!(matches!(
        Certificate::parse(&der("ed-leaf")).unwrap().key,
        PublicKey::Ed25519(_)
    ));
    let int = der("ec256-int");
    let int = Certificate::parse(&int).unwrap();
    assert!(int.is_ca && int.path_len == Some(0) && int.basic_constraints);
    assert!(int.key_usage.unwrap() & 0x0400 != 0, "keyCertSign");
}

#[test]
fn hostnames_and_ip_addresses() {
    let ok = |h: &str| verify(&["ec256-leaf", "ec256-int"], &["ec256-root"], h);
    for h in [
        "ferro.test",
        "FERRO.TEST",
        "a.wild.ferro.test",
        "127.0.0.1",
        "::1",
        "0:0:0:0:0:0:0:1",
    ] {
        ok(h).unwrap_or_else(|e| panic!("{h}: {e}"));
    }
    for h in [
        "wild.ferro.test",
        "a.b.wild.ferro.test",
        "other.test",
        "ferro.test.evil.com",
        "127.0.0.2",
        "::2",
    ] {
        assert_eq!(ok(h), Err(CertError::NameMismatch), "{h}");
    }
    for h in ["", "ferro.test.", "fe rro.test", "[::1]", "bücher.test"] {
        assert_eq!(ok(h), Err(CertError::InvalidName), "{h:?}");
    }
    // the CN is never used: this leaf has CN "leaf bad-no-san" and no subjectAltName
    assert_eq!(
        verify(
            &["bad-no-san", "ec256-int"],
            &["ec256-root"],
            "leaf bad-no-san"
        ),
        Err(CertError::InvalidName)
    );
    assert_eq!(
        verify(&["bad-no-san", "ec256-int"], &["ec256-root"], "ferro.test"),
        Err(CertError::NameMismatch)
    );
}

#[test]
fn validity_period_is_enforced() {
    let leaf = der("ec256-leaf");
    let c = Certificate::parse(&leaf).unwrap();
    let chain = ["ec256-leaf", "ec256-int"];
    assert!(
        verify_at(&chain, &["ec256-root"], "ferro.test", c.not_before).is_ok(),
        "boundary: not_before"
    );
    assert_eq!(
        verify_at(&chain, &["ec256-root"], "ferro.test", c.not_before - 1),
        Err(CertError::NotYetValid)
    );
    assert!(
        verify_at(&chain, &["ec256-root"], "ferro.test", c.not_after).is_ok(),
        "boundary: not_after"
    );
    assert_eq!(
        verify_at(&chain, &["ec256-root"], "ferro.test", c.not_after + 1),
        Err(CertError::Expired)
    );
    assert_eq!(
        verify_at(&chain, &["ec256-root"], "ferro.test", 0),
        Err(CertError::NotYetValid)
    );
}

#[test]
fn leaf_and_ca_constraints() {
    let r = ["ec256-root"];
    let int = "ec256-int";
    assert_eq!(
        verify(&["bad-eku-client", int], &r, "ferro.test"),
        Err(CertError::ExtendedKeyUsage)
    );
    verify(&["bad-eku-none-ok", int], &r, "ferro.test").expect("no EKU at all means any purpose");
    // STRICTER than OpenSSL (RFC 8446 4.4.2.2: keyUsage, when present, must allow digitalSignature)
    assert_eq!(
        verify(&["bad-ku-enc", int], &r, "ferro.test"),
        Err(CertError::KeyUsage)
    );
    // STRICTER than OpenSSL: an end-entity certificate must not be a CA
    assert_eq!(
        verify(&["bad-leaf-is-ca", int], &r, "ferro.test"),
        Err(CertError::LeafIsCa)
    );
    assert_eq!(
        verify(&["bad-leaf-under-notca", "bad-int-notca"], &r, "ferro.test"),
        Err(CertError::NotACa)
    );
    assert_eq!(
        verify(&["bad-leaf-too-deep", "deep-int", int], &r, "ferro.test"),
        Err(CertError::PathLenExceeded)
    );
    // unknown critical extension: fail at parse time
    assert_eq!(
        verify(&["bad-unknown-crit", int], &r, "ferro.test"),
        Err(CertError::UnsupportedCriticalExtension)
    );
    // STRICTER than OpenSSL: nameConstraints are not implemented, so fail closed
    assert_eq!(
        verify(&["nc-leaf", "nc-int"], &r, "ferro.test"),
        Err(CertError::UnsupportedNameConstraints)
    );
    assert_eq!(
        verify(&["nc-in-leaf", int], &r, "ferro.test"),
        Err(CertError::UnsupportedNameConstraints)
    );
}

#[test]
fn untrusted_forged_weak_and_legacy_certificates() {
    let r = ["ec256-root"];
    assert_eq!(
        verify(&["other-leaf"], &r, "ferro.test"),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        verify(&["other-leaf"], &[], "ferro.test"),
        Err(CertError::UnknownIssuer),
        "empty trust store"
    );
    // attacker intermediate with the real intermediate's NAME but its own key
    assert_eq!(
        verify(&["forged-leaf", "ec256-int"], &r, "ferro.test"),
        Err(CertError::BadSignature)
    );
    assert_eq!(
        verify(&["forged-leaf", "fake-int"], &r, "ferro.test"),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        verify(&["weak-rsa-leaf", "rsa-int"], &["rsa-root"], "ferro.test"),
        Err(CertError::WeakKey)
    );
    assert_eq!(
        verify(&["sha1-leaf", "ec256-int"], &r, "ferro.test"),
        Err(CertError::UnsupportedSignatureAlgorithm),
        "SHA-1 signatures are never accepted"
    );
    // a self-signed server certificate is trusted only if it was explicitly added as an anchor
    assert_eq!(
        verify(&["selfsigned"], &[], "ferro.test"),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        verify(&["selfsigned"], &["ec256-root"], "ferro.test"),
        Err(CertError::UnknownIssuer)
    );
    verify(&["selfsigned"], &["selfsigned"], "ferro.test").expect("pinned as anchor");
    // chain shape limits
    assert_eq!(
        verify_server_chain(&[], &store(&r), 1, "ferro.test").map(|_| ()),
        Err(CertError::EmptyChain)
    );
    let d = der("ec256-leaf");
    let many: Vec<&[u8]> = vec![&d; 9];
    assert_eq!(
        verify_server_chain(&many, &store(&r), 1, "ferro.test").map(|_| ()),
        Err(CertError::TooManyCertificates)
    );
}

#[test]
fn signature_tampering_is_always_detected() {
    // flip one bit in EVERY byte of the end-entity certificate: no variant may verify, none may panic
    let int = der("ec256-int");
    let root = store(&["ec256-root"]);
    for (name, step) in [
        ("ec256-leaf", 1usize),
        ("ec384-leaf", 1),
        ("ed-leaf", 1),
        ("rsa-leaf", 7),
    ] {
        let pfx = &name[..name.len() - 5];
        let (int, root) = if pfx == "ec256" {
            (int.clone(), root.clone())
        } else {
            (der(&format!("{pfx}-int")), store(&[&format!("{pfx}-root")]))
        };
        let good = der(name);
        let now = now_for(name);
        assert!(verify_server_chain(&[&good, &int], &root, now, "ferro.test").is_ok());
        for i in (0..good.len()).step_by(step) {
            let mut t = good.clone();
            t[i] ^= 0x01;
            assert!(
                verify_server_chain(&[&t, &int], &root, now, "ferro.test").is_err(),
                "{name}: flipping bit 0 of byte {i} was accepted"
            );
        }
    }
    // truncation and trailing garbage never parse
    let good = der("ec256-leaf");
    for n in 0..good.len() {
        assert!(
            Certificate::parse(&good[..n]).is_err(),
            "prefix of {n} bytes parsed"
        );
    }
    let mut t = good.clone();
    t.push(0);
    assert!(Certificate::parse(&t).is_err(), "trailing byte accepted");
}

#[test]
fn pem_bundles() {
    let bundle = format!(
        "# comment\n{}\n-----BEGIN CERTIFICATE-----\nnot base64 !!!\n-----END CERTIFICATE-----\n{}\ntrailing text\n{}",
        pem("ec256-root"),
        pem("ed-root"),
        pem("rsa-root")
    );
    let mut s = TrustStore::new();
    assert_eq!(
        s.add_pem_bundle(&bundle),
        (3, 1),
        "3 usable, 1 corrupt block skipped"
    );
    assert_eq!(s.len(), 3);
    let t = TrustStore::from_pem_bundle(&bundle);
    let leaf = der("ed-leaf");
    let int = der("ed-int");
    assert!(verify_server_chain(&[&leaf, &int], &t, now_for("ed-leaf"), "ferro.test").is_ok());
    assert!(TrustStore::from_pem_bundle("no certificates here").is_empty());
}

#[test]
fn mutated_and_random_input_never_panics() {
    // xorshift64*: deterministic, no dependencies
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    let names = [
        "ec256-leaf",
        "ec256-int",
        "ec256-root",
        "ec384-leaf",
        "rsa-leaf",
        "rsa-int",
        "ed-leaf",
        "nc-int",
        "selfsigned",
    ];
    let ders: Vec<Vec<u8>> = names.iter().map(|n| der(n)).collect();
    let roots = store(&["ec256-root", "rsa-root", "ed-root"]);
    let (mut parsed, mut total) = (0, 0);
    for round in 0..40_000u32 {
        let mut d = ders[(rnd() % ders.len() as u64) as usize].clone();
        for _ in 0..=(rnd() % 4) {
            let i = (rnd() % d.len() as u64) as usize;
            match rnd() % 4 {
                0 => d[i] ^= 1 << (rnd() % 8),
                1 => d[i] = rnd() as u8,
                2 => d.truncate(i.max(1)),
                _ => d.insert(i, rnd() as u8),
            }
        }
        total += 1;
        if Certificate::parse(&d).is_ok() {
            parsed += 1;
        }
        if round % 100 == 0 {
            let int = &ders[1];
            let _ = verify_server_chain(&[&d, int], &roots, now_for(""), "ferro.test");
        }
    }
    // pure garbage too
    for _ in 0..5_000 {
        let n = (rnd() % 400) as usize;
        let g: Vec<u8> = (0..n).map(|_| rnd() as u8).collect();
        let _ = Certificate::parse(&g);
        let mut s = vec![0x30u8, 0x82, (n >> 8) as u8, n as u8];
        s.extend(&g);
        let _ = Certificate::parse(&s);
    }
    println!("{parsed}/{total} mutated certificates still parsed (signature check, not the parser, rejects those)");
}

fn verify_client_at(chain: &[&str], roots: &[&str], now: u64) -> Result<(), CertError> {
    let ders: Vec<Vec<u8>> = chain.iter().map(|n| der(n)).collect();
    let refs: Vec<&[u8]> = ders.iter().map(|d| d.as_slice()).collect();
    verify_client_chain(&refs, &store(roots), now).map(|_| ())
}
fn verify_client(chain: &[&str], roots: &[&str]) -> Result<(), CertError> {
    verify_client_at(chain, roots, now_for(chain[0]))
}

#[test]
fn client_certificate_chains() {
    // one per key / signature type, plus an ECDSA leaf under an RSA-signed chain
    for (leaf, int, root) in [
        ("cl-ec256", "ec256-int", "ec256-root"),
        ("cl-ec384", "ec384-int", "ec384-root"),
        ("cl-rsa", "rsa-int", "rsa-root"),
        ("cl-ed", "ed-int", "ed-root"),
        ("cl-mixed", "mixed-int", "mixed-root"),
    ] {
        verify_client(&[leaf, int], &[root]).unwrap_or_else(|e| panic!("{leaf}: {e}"));
        verify_client(&[leaf, int, root], &[root]).unwrap();
        assert_eq!(
            verify_client(&[leaf], &[root]),
            Err(CertError::UnknownIssuer),
            "{leaf}: intermediate missing"
        );
    }
    // extendedKeyUsage: serverAuth+clientAuth and "no extension" are fine; serverAuth alone is not
    verify_client(&["cl-both", "ec256-int"], &["ec256-root"]).unwrap();
    verify_client(&["cl-noeku", "ec256-int"], &["ec256-root"]).unwrap();
    assert_eq!(
        verify_client(&["ec256-leaf", "ec256-int"], &["ec256-root"]),
        Err(CertError::ExtendedKeyUsage)
    );
    // ... and the other way round: a client-only certificate is not a server certificate
    assert_eq!(
        verify_at(
            &["cl-ec256", "ec256-int"],
            &["ec256-root"],
            "ferro.test",
            now_for("cl-ec256")
        ),
        Err(CertError::ExtendedKeyUsage)
    );
    // the EKU of an INTERMEDIATE restricts the whole path
    assert_eq!(
        verify_client(&["cl-under-srvint", "cl-int-srvonly"], &["ec256-root"]),
        Err(CertError::ExtendedKeyUsage)
    );
    // keyUsage, CA flag, trust, validity
    assert_eq!(
        verify_client(&["cl-bad-ku", "ec256-int"], &["ec256-root"]),
        Err(CertError::KeyUsage)
    );
    assert_eq!(
        verify_client(&["cl-bad-ca", "ec256-int"], &["ec256-root"]),
        Err(CertError::LeafIsCa)
    );
    assert_eq!(
        verify_client(&["cl-other"], &["ec256-root"]),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        verify_client(&["cl-ec256", "ec256-int"], &[]),
        Err(CertError::UnknownIssuer)
    );
    let leaf = der("cl-ec256");
    let c = Certificate::parse(&leaf).unwrap();
    let chain = ["cl-ec256", "ec256-int"];
    assert_eq!(
        verify_client_at(&chain, &["ec256-root"], c.not_after + 1),
        Err(CertError::Expired)
    );
    assert_eq!(
        verify_client_at(&chain, &["ec256-root"], c.not_before - 1),
        Err(CertError::NotYetValid)
    );
    assert_eq!(
        verify_client_at(&[], &["ec256-root"], 1),
        Err(CertError::EmptyChain)
    );
    // no host name is involved: a certificate without any dNSName is fine for a client
    assert!(c.san_dns.is_empty());
}
