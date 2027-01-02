//! Constant-time ECDSA signing (`crypto::ecdsa_ct`): cross-checked against the (variable-time, but
//! independent) `nist.rs` implementation and, for real key files, against OpenSSL in the interop script.

use ferrotls::crypto::ecdsa_ct::CtCurve;
use ferrotls::crypto::nist::Curve;
use ferrotls::crypto::nist_params as np;
use ferrotls::crypto::sha2;

fn unhex(s: &str) -> Vec<u8> {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
/// big-endian n - k for small k (n is odd and far above k)
fn n_minus(n: &[u8], k: u8) -> Vec<u8> {
    let mut v = n.to_vec();
    let mut borrow = k as i32;
    for b in v.iter_mut().rev() {
        let x = *b as i32 - borrow;
        *b = x.rem_euclid(256) as u8;
        borrow = if x < 0 { 1 } else { 0 };
        if borrow == 0 {
            break;
        }
    }
    v
}

fn curves() -> [(&'static str, &'static str); 2] {
    [("nistp256", np::P256_N), ("nistp384", np::P384_N)]
}

#[test]
fn public_keys_match_the_reference_implementation() {
    for (name, n_hex) in curves() {
        let ct = CtCurve::by_name(name).unwrap();
        let reference = Curve::by_name(name).unwrap();
        let n = unhex(n_hex);
        let size = ct.size;
        let mut scalars: Vec<Vec<u8>> =
            vec![vec![1], vec![2], vec![3], vec![15], vec![16], vec![0xff; 1]];
        scalars.push(n_minus(&n, 1));
        scalars.push(n_minus(&n, 2));
        scalars.push(n_minus(&n, 17));
        // all-ones and sparse windows, and scalars with leading zero bytes
        scalars.push(vec![0xff; size - 1]);
        scalars.push({
            let mut v = vec![0u8; size];
            v[0] = 0x80;
            v
        });
        scalars.push({
            let mut v = vec![0u8; size];
            v[size - 1] = 0x80;
            v
        });
        scalars.push({
            let mut v = vec![0u8; size];
            v[4] = 1;
            v
        });
        for _ in 0..120 {
            scalars.push(reference.generate().0);
        }
        for d in scalars {
            assert_eq!(
                ct.public_key(&d).unwrap(),
                reference.public_from_private(&d),
                "{name} d={}",
                d.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
        // d = 0 and d = n are not valid private scalars: the result is the point at infinity
        assert!(ct.public_key(&vec![0u8; size]).is_none(), "{name}: d = 0");
        assert!(ct.public_key(&n).is_none(), "{name}: d = n");
        assert!(
            ct.public_key(&vec![1u8; size + 1]).is_none(),
            "{name}: scalar wider than the curve"
        );
    }
}

#[test]
fn signatures_verify_with_the_reference_verifier() {
    for (name, _) in curves() {
        let ct = CtCurve::by_name(name).unwrap();
        let reference = Curve::by_name(name).unwrap();
        for i in 0..60u32 {
            let (d, q) = reference.generate();
            for digest in [
                sha2::sha256(&i.to_be_bytes()).to_vec(),
                sha2::sha384(&i.to_be_bytes()).to_vec(),
            ] {
                let (r, s) = ct.sign(&d, &digest).unwrap();
                assert!(
                    reference.ecdsa_verify(&q, &digest, &r, &s),
                    "{name} #{i} hash {}",
                    digest.len()
                );
                // every other message or key must not verify
                let mut other = digest.clone();
                other[0] ^= 1;
                assert!(!reference.ecdsa_verify(&q, &other, &r, &s));
                let (_, q2) = reference.generate();
                assert!(!reference.ecdsa_verify(&q2, &digest, &r, &s));
            }
        }
    }
}

#[test]
fn nonces_are_fresh_and_signatures_are_randomised() {
    let ct = CtCurve::by_name("nistp256").unwrap();
    let (d, _) = Curve::by_name("nistp256").unwrap().generate();
    let h = sha2::sha256(b"same message");
    let sigs: Vec<_> = (0..20).map(|_| ct.sign(&d, &h).unwrap()).collect();
    let mut rs: Vec<_> = sigs.iter().map(|s| s.0.clone()).collect();
    rs.sort();
    rs.dedup();
    assert_eq!(rs.len(), 20, "r repeats: the nonce is not fresh");
}

#[test]
fn invalid_private_scalars_are_refused() {
    let ct = CtCurve::by_name("nistp256").unwrap();
    let h = sha2::sha256(b"x");
    assert!(ct.sign(&[0u8; 32], &h).is_none());
    assert!(ct.sign(&[], &h).is_none());
    assert!(ct.sign(&[1u8; 33], &h).is_none());
    assert!(CtCurve::by_name("nistp224").is_none());
    // a scalar equal to or above the group order is not a private key (it would silently act as its residue)
    assert!(ct.sign(&unhex_n(), &h).is_none());
}

/// Coarse timing check (run by hand: `cargo test --release --test ecdsa_sign -- --ignored --nocapture`).
/// The variable-time reference is the CONTROL: it must show a large gap between a sparse and a dense
/// scalar, otherwise this measurement could not detect anything. The constant-time code must not.
#[test]
#[ignore]
fn timing_does_not_depend_on_scalar_weight() {
    use std::time::Instant;
    fn median(mut v: Vec<f64>) -> f64 {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    }
    for (name, _) in curves() {
        let ct = CtCurve::by_name(name).unwrap();
        let reference = Curve::by_name(name).unwrap();
        let size = ct.size;
        let mut sparse = vec![0u8; size];
        sparse[0] = 0x40; // one set bit
        let mut dense = vec![0xffu8; size];
        dense[0] = 0x7f; // below the order, almost all bits set
        let (mut a_ct, mut b_ct, mut a_ref, mut b_ref) = (vec![], vec![], vec![], vec![]);
        for _ in 0..150 {
            for (k, ct_times, ref_times) in [
                (&sparse, &mut a_ct, &mut a_ref),
                (&dense, &mut b_ct, &mut b_ref),
            ] {
                let t = Instant::now();
                std::hint::black_box(ct.public_key(std::hint::black_box(k)));
                ct_times.push(t.elapsed().as_secs_f64());
                let t = Instant::now();
                std::hint::black_box(reference.public_from_private(std::hint::black_box(k)));
                ref_times.push(t.elapsed().as_secs_f64());
            }
        }
        let (ct_ratio, ref_ratio) = (
            median(b_ct.clone()) / median(a_ct.clone()),
            median(b_ref.clone()) / median(a_ref.clone()),
        );
        println!("{name}: dense/sparse time ratio  constant-time = {ct_ratio:.3}   variable-time control = {ref_ratio:.3}");
        println!(
            "{name}: median per operation     constant-time = {:.1} ms   variable-time = {:.1} ms",
            median(a_ct) * 1e3,
            median(a_ref) * 1e3
        );
        assert!(ref_ratio > 1.3, "the control did not show a timing difference ({ref_ratio:.3}): the measurement is not sensitive");
        assert!(
            (ct_ratio - 1.0).abs() < 0.08,
            "{name}: constant-time ratio {ct_ratio:.3}"
        );
    }
}

fn unhex_n() -> Vec<u8> {
    (0..32).map(|i| u8::from_str_radix(&"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"[i * 2..i * 2 + 2], 16).unwrap()).collect()
}
