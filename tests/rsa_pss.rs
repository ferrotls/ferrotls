//! RSASSA-PSS verification against signatures produced by OpenSSL (and a Python EMSA-PSS encoder),
//! see `scripts/gen_test_pki.sh`. TLS 1.3 requires: MGF1 over the signature hash, salt length equal to
//! the digest length, trailer 0xBC.

use ferrotls::crypto::rsa::{self, Hash};
use ferrotls::tls::cert::{verify_tls13_signature, Certificate, PublicKey};
use ferrotls::tls::handshake::{
    SIG_RSA_PSS_RSAE_SHA256, SIG_RSA_PSS_RSAE_SHA384, SIG_RSA_PSS_RSAE_SHA512,
};
use ferrotls::tls::pem::pem_decode;

fn raw(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/pki/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
fn msg() -> Vec<u8> {
    raw("pss-msg.bin")
}
/// (modulus, exponent) of the RSA key in a fixture certificate.
fn key_of(cert: &str) -> (Vec<u8>, Vec<u8>) {
    let pem = String::from_utf8(raw(&format!("{cert}.pem"))).unwrap();
    let der = pem_decode("CERTIFICATE", &pem).unwrap();
    match Certificate::parse(&der).unwrap().key {
        PublicKey::Rsa { n, e } => (n.to_vec(), e.to_vec()),
        other => panic!("not an RSA key: {other:?}"),
    }
}

const HASHES: [(&str, Hash, u16, usize); 3] = [
    ("sha256", Hash::Sha256, SIG_RSA_PSS_RSAE_SHA256, 32),
    ("sha384", Hash::Sha384, SIG_RSA_PSS_RSAE_SHA384, 48),
    ("sha512", Hash::Sha512, SIG_RSA_PSS_RSAE_SHA512, 64),
];

#[test]
fn openssl_signatures_verify_for_every_hash_and_modulus_size() {
    // 2048 bits (emLen = k), 2049 bits (emLen = k - 1: the leading octet must be 0), 3072 bits
    for (key, k) in [("rsa-leaf", 256), ("rsa2049", 257), ("rsa3072", 384)] {
        let (n, e) = key_of(key);
        assert_eq!(n.len(), k, "{key}");
        let pk = PublicKey::Rsa { n: &n, e: &e };
        for (h, hash, scheme, hlen) in HASHES {
            let sig = raw(&format!("pss-{key}-{h}.sig"));
            assert_eq!(sig.len(), k);
            assert!(
                rsa::verify_pss(&n, &e, hash, &msg(), &sig, hlen),
                "{key} {h}"
            );
            assert!(
                verify_tls13_signature(&pk, scheme, &msg(), &sig),
                "{key} {h} via TLS"
            );
            // ... but only under its own hash scheme and for its own message
            for (_, _, other, _) in HASHES.iter().filter(|x| x.2 != scheme) {
                assert!(!verify_tls13_signature(&pk, *other, &msg(), &sig));
            }
            assert!(!rsa::verify_pss(
                &n,
                &e,
                hash,
                b"another message",
                &sig,
                hlen
            ));
        }
    }
}

#[test]
fn independent_encoder_agrees_with_the_verifier() {
    // signatures made by the Python EMSA-PSS encoder + raw RSA (the same code that makes the forgeries)
    for (key, file) in [
        ("rsa-leaf", "pss-pyref-rsa-leaf.sig"),
        ("rsa2049", "pss-pyref-rsa2049.sig"),
    ] {
        let (n, e) = key_of(key);
        assert!(
            rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &raw(file), 32),
            "{file}"
        );
    }
}

#[test]
fn every_bit_flip_length_change_and_wrong_key_is_rejected() {
    for (key, hash, hlen) in [
        ("rsa-leaf", Hash::Sha256, 32),
        ("rsa2049", Hash::Sha384, 48),
        ("rsa3072", Hash::Sha512, 64),
    ] {
        let (n, e) = key_of(key);
        let h = match hash {
            Hash::Sha256 => "sha256",
            Hash::Sha384 => "sha384",
            _ => "sha512",
        };
        let sig = raw(&format!("pss-{key}-{h}.sig"));
        assert!(rsa::verify_pss(&n, &e, hash, &msg(), &sig, hlen));
        for i in 0..sig.len() {
            for bit in [0x01u8, 0x80] {
                let mut t = sig.clone();
                t[i] ^= bit;
                assert!(
                    !rsa::verify_pss(&n, &e, hash, &msg(), &t, hlen),
                    "{key}: byte {i} ^ {bit:#x}"
                );
            }
        }
        assert!(!rsa::verify_pss(
            &n,
            &e,
            hash,
            &msg(),
            &sig[..sig.len() - 1],
            hlen
        ));
        assert!(!rsa::verify_pss(&n, &e, hash, &msg(), &sig[1..], hlen));
        let mut longer = sig.clone();
        longer.push(0);
        assert!(!rsa::verify_pss(&n, &e, hash, &msg(), &longer, hlen));
        assert!(!rsa::verify_pss(&n, &e, hash, &msg(), &[], hlen));
        assert!(
            !rsa::verify_pss(&n, &e, hash, &msg(), &vec![0u8; n.len()], hlen),
            "zero signature"
        );
        assert!(
            !rsa::verify_pss(&n, &e, hash, &msg(), &vec![0xffu8; n.len()], hlen),
            "signature > n"
        );
        assert!(
            !rsa::verify_pss(&n, &e, hash, &msg(), &n, hlen),
            "signature == n"
        );
        // another key of the same size
    }
    let (n, e) = key_of("rsa-leaf");
    let (n2, e2) = key_of("rsa-int");
    assert_eq!(n.len(), n2.len());
    let sig = raw("pss-rsa-leaf-sha256.sig");
    assert!(rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &sig, 32));
    assert!(
        !rsa::verify_pss(&n2, &e2, Hash::Sha256, &msg(), &sig, 32),
        "wrong key"
    );
}

#[test]
fn salt_length_must_be_exact_and_mgf1_hash_must_match() {
    let (n, e) = key_of("rsa-leaf");
    let pk = PublicKey::Rsa { n: &n, e: &e };
    // salt length 0 and the maximum (256 - 32 - 2 = 222): valid PSS, valid only for exactly that length
    for (file, salt) in [("pss-bad-salt0.sig", 0usize), ("pss-bad-saltmax.sig", 222)] {
        let sig = raw(file);
        assert!(
            rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &sig, salt),
            "{file} with its own salt length"
        );
        for wrong in [0usize, 20, 32, 48, 221, 222] {
            if wrong != salt {
                assert!(
                    !rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &sig, wrong),
                    "{file} accepted with salt {wrong}"
                );
            }
        }
        assert!(
            !verify_tls13_signature(&pk, SIG_RSA_PSS_RSAE_SHA256, &msg(), &sig),
            "TLS 1.3 needs salt = digest length"
        );
    }
    // MGF1 with SHA-1 while signing with SHA-256
    let sig = raw("pss-bad-mgf1sha1.sig");
    for salt in [0usize, 20, 32] {
        assert!(!rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &sig, salt));
    }
    assert!(!verify_tls13_signature(
        &pk,
        SIG_RSA_PSS_RSAE_SHA256,
        &msg(),
        &sig
    ));
    // a PKCS#1 v1.5 signature is not a PSS signature (and the fixture itself is a good v1.5 signature)
    let v15 = raw("pkcs1-sha256.sig");
    assert!(rsa::verify(&n, &e, Hash::Sha256, &msg(), &v15));
    for salt in [0usize, 32] {
        assert!(!rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &v15, salt));
    }
    for (_, _, scheme, _) in HASHES {
        assert!(!verify_tls13_signature(&pk, scheme, &msg(), &v15));
    }
    // SHA-1 is refused outright
    for f in [
        "pss-rsa-leaf-sha256.sig",
        "pss-bad-mgf1sha1.sig",
        "pss-sha1.sig",
    ] {
        assert!(
            !rsa::verify_pss(&n, &e, Hash::Sha1, &msg(), &raw(f), 20),
            "{f}"
        );
    }
    // pss-sha1.sig is a GENUINE RSASSA-PSS/SHA-1 signature (the generator checks it with OpenSSL); only policy refuses it
}

#[test]
fn single_rule_forgeries_are_refused() {
    // each of these is a valid PSS signature except for ONE broken rule of RFC 8017 section 9.1.2
    let (n, e) = key_of("rsa-leaf");
    for f in [
        "pss-forged-topbit.sig",
        "pss-forged-trailer.sig",
        "pss-forged-ps.sig",
        "pss-forged-sep.sig",
        "pss-forged-sigplusn.sig", // valid signature + n: same residue, must still be refused (sig < n)
    ] {
        assert!(
            !rsa::verify_pss(&n, &e, Hash::Sha256, &msg(), &raw(f), 32),
            "{f}"
        );
    }
    let (n, e) = key_of("rsa2049");
    assert!(
        !rsa::verify_pss(
            &n,
            &e,
            Hash::Sha256,
            &msg(),
            &raw("pss-forged-leadzero.sig"),
            32
        ),
        "leading octet of a 2049-bit EM must be 0"
    );
}

#[test]
fn garbage_input_never_panics() {
    let mut x: u64 = 0x1234_5678_9abc_def1;
    let mut rnd = move || {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    let (n0, e0) = key_of("rsa-leaf");
    let good = raw("pss-rsa-leaf-sha256.sig");
    for round in 0..3000 {
        let (n, e, sig): (Vec<u8>, Vec<u8>, Vec<u8>) = match round % 4 {
            // real modulus, mutated signature / exponent
            0 => {
                let mut s = good.clone();
                for _ in 0..(1 + rnd() % 3) {
                    let i = (rnd() % s.len() as u64) as usize;
                    s[i] = rnd() as u8;
                }
                (n0.clone(), e0.clone(), s)
            }
            1 => (
                n0.clone(),
                (0..(rnd() % 6)).map(|_| rnd() as u8).collect(),
                good.clone(),
            ),
            // random (possibly even, tiny or zero-padded) moduli
            2 => {
                let len = (rnd() % 300) as usize;
                let n: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
                let sl = (rnd() % 300) as usize;
                (n, vec![1, 0, 1], (0..sl).map(|_| rnd() as u8).collect())
            }
            _ => {
                let mut n = n0.clone();
                n[0] = 0;
                if rnd() % 2 == 0 {
                    n.insert(0, 0);
                }
                (n, e0.clone(), good.clone())
            }
        };
        for (hash, salt) in [
            (Hash::Sha256, 32usize),
            (Hash::Sha512, 64),
            (Hash::Sha256, (rnd() % 400) as usize),
        ] {
            let _ = rsa::verify_pss(&n, &e, hash, b"m", &sig, salt);
        }
    }
}

/// (n, e, d, crt) of the RSA-2048 test key made with Python `cryptography` (hex lines: n e d p q dp dq qinv).
fn crt_key() -> (Vec<u8>, Vec<u8>, Vec<u8>, rsa::Crt) {
    let txt = std::fs::read_to_string(format!("{}/tests/fixtures/rsa2048_crt_test_key.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let v: Vec<Vec<u8>> = txt.lines().map(|l| ferrotls::tls::util::unhex(l).unwrap()).collect();
    let crt = rsa::Crt { p: v[3].clone(), q: v[4].clone(), dp: v[5].clone(), dq: v[6].clone(), qinv: v[7].clone() };
    (v[0].clone(), v[1].clone(), v[2].clone(), crt)
}

#[test]
fn crt_signing_gives_valid_signatures_and_survives_bad_parameters() {
    let (n, e, d, crt) = crt_key();
    let salt = [3u8; 32];
    for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        let len = match hash { Hash::Sha256 => 32, Hash::Sha384 => 48, _ => 64 };
        let salt = &salt.repeat(2)[..len];
        // with CRT: a signature that verifies with the public key (and equals the one made with d: PSS is deterministic for a fixed salt)
        let a = rsa::sign_pss_crt(&n, &e, &d, Some(&crt), hash, b"hello", salt).unwrap();
        assert!(rsa::verify_pss(&n, &e, hash, b"hello", &a, len));
        let b = rsa::sign_pss(&n, &e, &d, hash, b"hello", salt).unwrap();
        assert_eq!(a, b, "CRT and plain signatures must be identical bytes");
    }
    // damaged parameters never give a bad signature: each variant falls back to d and still verifies
    let flip = |mut v: Vec<u8>| { let i = v.len() / 2; v[i] ^= 1; v };
    let with = |f: &dyn Fn(&mut rsa::Crt)| { let mut c = clone_crt(&crt); f(&mut c); c };
    let variants = [
        with(&|c| c.dp = flip(c.dp.clone())),
        with(&|c| c.dq = flip(c.dq.clone())),
        with(&|c| c.qinv = flip(c.qinv.clone())),
        with(&|c| c.p = flip(c.p.clone())),
        with(&|c| std::mem::swap(&mut c.p, &mut c.q)), // swapped primes with the old exponents
        with(&|c| c.p = vec![]),
        rsa::Crt { p: vec![3], q: vec![5], dp: vec![1], dq: vec![1], qinv: vec![1] },
    ];
    for (i, bad) in variants.iter().enumerate() {
        let s = rsa::sign_pss_crt(&n, &e, &d, Some(bad), Hash::Sha256, b"hello", &[3u8; 32]).unwrap_or_else(|| panic!("variant {i} failed to sign"));
        assert!(rsa::verify_pss(&n, &e, Hash::Sha256, b"hello", &s, 32), "variant {i}");
    }
}

fn clone_crt(c: &rsa::Crt) -> rsa::Crt {
    rsa::Crt { p: c.p.clone(), q: c.q.clone(), dp: c.dp.clone(), dq: c.dq.clone(), qinv: c.qinv.clone() }
}
