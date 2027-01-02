//! Constant-time check with Valgrind's memcheck (the "ctgrind" method, Langley 2010): secret inputs are marked as
//! uninitialised memory; memcheck then reports every conditional jump or memory address that depends on them.
//! Outputs are declassified (marked defined) before they are compared or printed, because publishing a ciphertext,
//! tag, signature or public key is intended.
//!
//! Run through scripts/ctcheck.sh. Outside Valgrind the client requests are no-ops and this just runs the operations.
//! The inline assembly below is test tooling (the Valgrind client-request sequence); the library itself has none of it.

use std::hint::black_box;

use ferrotls::crypto::aes::{Aes, Ccm, Gcm};
use ferrotls::crypto::bignum::Mont;
use ferrotls::crypto::ct;
use ferrotls::crypto::ecdsa_ct::CtCurve;
use ferrotls::tls::{aead, ed25519, hkdf, hmac, poly1305, x25519, x448};

const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;

#[cfg(target_arch = "x86_64")]
fn client_request(req: usize, a1: usize, a2: usize) {
    let args: [usize; 6] = [req, a1, a2, 0, 0, 0];
    let mut result: usize = 0;
    // SAFETY: the Valgrind client-request preamble is a sequence of rotates that cancel out plus `xchg rbx, rbx`;
    // outside Valgrind it does nothing. rax points at the argument block, rdx carries the default result.
    unsafe {
        std::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
            "xchg rbx, rbx",
            inout("rdx") result,
            in("rax") args.as_ptr(),
            out("rdi") _,
            options(nostack),
        );
    }
    black_box(result);
}

#[cfg(not(target_arch = "x86_64"))]
fn client_request(_: usize, _: usize, _: usize) {}

/// Marks `b` as secret (undefined to memcheck).
fn secret(b: &[u8]) {
    client_request(MAKE_MEM_UNDEFINED, b.as_ptr() as usize, b.len());
}
/// Marks `b` as public (defined): an output the protocol publishes.
fn publish(b: &[u8]) {
    client_request(MAKE_MEM_DEFINED, b.as_ptr() as usize, b.len());
}

fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

fn main() {
    let only = std::env::args().nth(1);
    let want = |n: &str| only.as_deref().is_none_or(|o| n.contains(o));
    let mut ran = 0;
    macro_rules! target {
        ($name:expr, $body:block) => {
            if want($name) {
                eprintln!("== {}", $name);
                $body
                ran += 1;
            }
        };
    }

    // Positive control: a deliberately leaky comparison. scripts/ctcheck.sh requires memcheck to REPORT it.
    target!("control-leaky", {
        let a = random(64, 31);
        let b = random(64, 32);
        secret(&a);
        let mut same = true;
        for i in 0..64 {
            if a[i] != b[i] {
                same = false;
                break;
            }
        }
        black_box(same);
    });
    target!("aes128-soft", {
        let key = random(16, 1);
        let pt = random(16, 2);
        secret(&key);
        secret(&pt);
        let aes = Aes::new(&key);
        let ct = aes.encrypt_block_soft(&pt.clone().try_into().unwrap());
        publish(&ct);
        black_box(ct);
    });
    target!("aes256-soft", {
        let key = random(32, 3);
        let pt = random(16, 4);
        secret(&key);
        secret(&pt);
        let ct = Aes::new(&key).encrypt_block_soft(&pt.clone().try_into().unwrap());
        publish(&ct);
        black_box(ct);
    });
    target!("aes-gcm", {
        let key = random(16, 5);
        let mut data = random(100, 6);
        secret(&key);
        secret(&data);
        let g = Gcm::new(&key);
        let tag = g.seal(&[1u8; 12], b"aad", &mut data);
        publish(&data);
        publish(&tag);
        black_box((&data, tag));
        // open with a secret key: the tag comparison result is published, so declassify it
        let mut ct2 = data.clone();
        let ok = [g.open(&[1u8; 12], b"aad", &mut ct2, &tag) as u8];
        publish(&ok);
        black_box(ok[0]);
    });
    for (name, tag_len) in [("aes-ccm", 16usize), ("aes-ccm8", 8usize)] {
        target!(name, {
            let key = random(16, 15);
            let mut data = random(100, 16);
            secret(&key);
            secret(&data);
            let c = Ccm::new(&key, tag_len);
            let tag = c.seal(&[3u8; 12], b"aad", &mut data);
            publish(&data);
            publish(&tag);
            black_box((&data, &tag));
            // open with a secret key: the tag comparison result is published, so declassify it; a forged tag takes the failure path
            let mut ct2 = data.clone();
            let ok = [c.open(&[3u8; 12], b"aad", &mut ct2, &tag) as u8];
            publish(&ok);
            black_box(ok[0]);
            let mut bad = tag.clone();
            bad[0] ^= 1;
            let mut ct3 = data.clone();
            let ok = [c.open(&[3u8; 12], b"aad", &mut ct3, &bad) as u8];
            publish(&ok);
            black_box(ok[0]);
        });
    }
    // 1200 bytes: reaches the 8-block AVX2 path (512 byte groups) and the scalar tail
    target!("chacha20-wide", {
        let key: [u8; 32] = random(32, 7).try_into().unwrap();
        let pt = random(1200, 8);
        secret(&key);
        secret(&pt);
        let out = aead::seal(&key, &[2u8; 12], b"aad", &pt).unwrap();
        publish(&out);
        black_box(&out);
        let opened = aead::open(&key, &[2u8; 12], b"aad", &out);
        let ok = [opened.is_ok() as u8];
        publish(&ok);
        black_box(ok[0]);
    });
    target!("chacha20-poly1305", {
        let key: [u8; 32] = random(32, 7).try_into().unwrap();
        let pt = random(200, 8);
        secret(&key);
        secret(&pt);
        let out = aead::seal(&key, &[2u8; 12], b"aad", &pt).unwrap();
        publish(&out);
        black_box(&out);
        let opened = aead::open(&key, &[2u8; 12], b"aad", &out);
        let ok = [opened.is_ok() as u8];
        publish(&ok);
        black_box(ok[0]);
    });
    target!("poly1305", {
        let key: [u8; 32] = random(32, 9).try_into().unwrap();
        let msg = random(77, 10);
        secret(&key);
        let tag = poly1305::poly1305(&key, &msg);
        publish(&tag);
        black_box(tag);
    });
    target!("hmac-hkdf", {
        let key = random(32, 11);
        let data = random(50, 12);
        secret(&key);
        let m = hmac::hmac_sha256(&key, &data);
        publish(&m);
        let prk = hkdf::extract(&data, &key);
        publish(&prk);
        secret(&prk);
        let mut okm = [0u8; 42];
        hkdf::expand(&prk, b"info", &mut okm).unwrap();
        publish(&okm);
        black_box((m, okm));
    });
    target!("ct-eq", {
        let a = random(64, 13);
        let b = random(64, 14);
        secret(&a);
        let eq = [ct::eq(&a, &b) as u8];
        publish(&eq);
        black_box(eq[0]);
    });
    target!("x25519", {
        let k: [u8; 32] = random(32, 15).try_into().unwrap();
        let u: [u8; 32] = random(32, 16).try_into().unwrap();
        secret(&k);
        let r = x25519::x25519(&k, &u);
        publish(&r);
        black_box(r);
    });
    target!("x448", {
        let mut k = random(56, 24);
        let peer = x448::x448_base(&random(56, 25).try_into().unwrap());
        secret(&k);
        let kk: [u8; 56] = k.clone().try_into().unwrap();
        let q = x448::x448_base(&kk);
        publish(&q);
        let z = x448::shared_secret(&kk, &peer).unwrap();
        publish(&z);
        black_box((q, z));
        k.clear();
    });
    target!("ed25519", {
        let seed: [u8; 32] = random(32, 17).try_into().unwrap();
        secret(&seed);
        let sig = ed25519::sign(&seed, b"message to sign");
        publish(&sig);
        black_box(sig);
    });
    for (name, len) in [("p256", 32usize), ("p384", 48), ("p521", 66)] {
        let full = format!("{name}");
        let top: u8 = if len == 66 { 0x01 } else { 0x3f }; // keep the scalar below the group order
        target!(&full, {
            let c = CtCurve::by_name(&format!("nist{name}")).unwrap();
            let mut d = random(len, 18);
            d[0] &= top;
            d[0] |= 1;
            let peer = c.public_key(&{
                let mut p = random(len, 19);
                p[0] &= top;
                p[0] |= 1;
                p
            })
            .unwrap();
            secret(&d);
            let q = c.public_key(&d).unwrap();
            publish(&q);
            let sig = c.sign(&d, &random(len, 20)).unwrap();
            publish(&sig.0);
            publish(&sig.1);
            // deterministic (RFC 6979) signing: the caller-derived nonce is secret too
            let mut k = random(len, 21);
            k[0] &= top;
            k[0] |= 1;
            secret(&k);
            let sig2 = c.sign_with_nonce(&d, &random(len, 20), &k).unwrap();
            publish(&sig2.0);
            publish(&sig2.1);
            let z = c.ecdh(&d, &peer).unwrap();
            publish(&z);
            black_box((q, sig, sig2, z));
        });
    }
    // RSA-PSS signing through the Chinese remainder theorem with the primes and CRT exponents marked secret
    target!("rsa-crt", {
        use ferrotls::crypto::rsa;
        let txt = include_str!("../tests/fixtures/rsa2048_crt_test_key.txt");
        let v: Vec<Vec<u8>> = txt.lines().map(|l| ferrotls::tls::util::unhex(l).unwrap()).collect();
        let crt = rsa::Crt { p: v[3].clone(), q: v[4].clone(), dp: v[5].clone(), dq: v[6].clone(), qinv: v[7].clone() };
        for x in [&v[2], &crt.p, &crt.q, &crt.dp, &crt.dq, &crt.qinv] {
            secret(x);
        }
        let sig = rsa::sign_pss_crt(&v[0], &v[1], &v[2], Some(&crt), rsa::Hash::Sha256, b"message", &[5u8; 32]).unwrap();
        publish(&sig);
        // PKCS#1 v1.5 through the same private-key code (added with FerroCrypto's RSA consolidation, step 56)
        let sig2 = rsa::sign_pkcs1_crt(&v[0], &v[1], &v[2], Some(&crt), rsa::Hash::Sha256, b"message").unwrap();
        publish(&sig2);
        black_box((sig, sig2));
    });
    target!("rsa-modexp", {
        let mut n = random(256, 21);
        n[0] |= 0x80;
        n[255] |= 1;
        let m = Mont::new(&n).unwrap();
        let mut base = random(256, 22);
        base[0] &= 0x7f;
        let e = random(256, 23);
        secret(&e);
        let r = m.modexp(&base, &e);
        publish(&r);
        black_box(r);
    });
    for (name, bits) in [("ffdhe2048", 2048usize), ("ffdhe3072", 3072), ("ffdhe4096", 4096), ("ffdhe6144", 6144), ("ffdhe8192", 8192)] {
        target!(name, {
            // the secret exponent is marked secret; the peer value and the prime are public
            let mut x = random(40, 41);
            x[0] |= 1;
            secret(&x);
            let mut y = random(bits / 8, 42);
            y[0] &= 0x7f; // below p
            y[bits / 8 - 1] |= 2;
            let z = ferrotls::tls::ffdhe::agree(bits, &x, &y).unwrap();
            publish(&z);
            black_box(z);
        });
    }
    eprintln!("ran {ran} target(s)");
}
