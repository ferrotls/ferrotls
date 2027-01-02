//! Finite-field Diffie-Hellman groups ffdhe2048..ffdhe8192 for TLS 1.3 (RFC 7919 Appendix A, RFC 8446 section 4.2.8.1).
//!
//! The primes are the RFC 7919 safe primes, generator 2. Before they were embedded they were compared three ways (see
//! docs/FFDHE.md): wolfSSL's table equals OpenSSL's named-group parameters byte for byte, and every one has the RFC
//! structure p = 2^n - 2^(n-64) + (floor(2^(n-130) * e) + X) * 2^64 - 1 with X = 560316, 2625351, 5736041, 15705020,
//! 10965728, and p and (p-1)/2 pass 20 Miller-Rabin rounds. The unit tests below re-check the structure and the prime
//! length, not primality (too slow in a test).
//!
//! Exponentiation is `bignum::Mont::modexp`, which is constant time in the exponent (fixed 4-bit windows, table select by
//! mask). The secret exponent has twice the security strength in bits (RFC 7919 Appendix A.1 sizes).
//! The public value and the shared secret are always as long as p, with leading zero bytes (RFC 8446 section 7.4.1).

use super::random;
use super::util::{unhex, zeroize};
use crate::crypto::bignum::{self, Mont};

const P2048: &str = concat!(
    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
    "c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff"
);

const P3072: &str = concat!(
    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b66c62e37ffffffffffffffff"
);

const P4096: &str = concat!(
    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb",
    "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a",
    "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038",
    "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf",
    "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e655f6affffffffffffffff"
);

const P6144: &str = concat!(
    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb",
    "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a",
    "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038",
    "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf",
    "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a",
    "4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c",
    "b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477",
    "a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e",
    "7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992",
    "eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c",
    "d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117",
    "8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69",
    "62a69526d43161c1a41d570d7938dad4a40e329cd0e40e65ffffffffffffffff"
);

const P8192: &str = concat!(
    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb",
    "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a",
    "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038",
    "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf",
    "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a",
    "4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c",
    "b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477",
    "a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e",
    "7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992",
    "eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c",
    "d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117",
    "8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69",
    "62a69526d43161c1a41d570d7938dad4a40e329ccff46aaa36ad004cf600c838",
    "1e425a31d951ae64fdb23fcec9509d43687feb69edd1cc5e0b8cc3bdf64b10ef",
    "86b63142a3ab8829555b2f747c932665cb2c0f1cc01bd70229388839d2af05e4",
    "54504ac78b7582822846c0ba35c35f5c59160cc046fd8251541fc68c9c86b022",
    "bb7099876a460e7451a8a93109703fee1c217e6c3826e52c51aa691e0e423cfc",
    "99e9e31650c1217b624816cdad9a95f9d5b8019488d9c0a0a1fe3075a577e231",
    "83f81d4a3f2fa4571efc8ce0ba8a4fe8b6855dfe72b0a66eded2fbabfbe58a30",
    "fafabe1c5d71a87e2f741ef8c1fe86fea6bbfde530677f0d97d11d49f7a8443d",
    "0822e506a9f4614e011e2a94838ff88cd68c8bb7c5c6424cffffffffffffffff"
);

/// Supported modulus sizes in bits.
pub const SIZES: [usize; 5] = [2048, 3072, 4096, 6144, 8192];

/// The prime of `bits` as big-endian bytes (`bits` bytes / 8 long, no leading zero byte: the top bit is set).
pub fn prime(bits: usize) -> Vec<u8> {
    let h = match bits {
        2048 => P2048,
        3072 => P3072,
        4096 => P4096,
        6144 => P6144,
        8192 => P8192,
        _ => panic!("no such ffdhe group"),
    };
    unhex(h).expect("embedded prime is valid hex")
}

/// Secret exponent length in bytes: 2 x the security strength of RFC 7919 Appendix A.1 (225, 256, 305, 351, 384 bits).
fn secret_len(bits: usize) -> usize {
    match bits {
        2048 => 29,
        3072 => 32,
        4096 => 39,
        6144 => 44,
        _ => 48,
    }
}

/// A fresh key pair: (secret exponent, public value of `bits / 8` bytes).
pub fn generate(bits: usize) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let p = prime(bits);
    let m = Mont::new(&p).expect("prime modulus");
    loop {
        let mut x = vec![0u8; secret_len(bits)];
        random::fill(&mut x)?;
        if x.iter().all(|b| *b == 0) {
            continue;
        }
        let y = m.modexp(&[2], &x);
        super::ctmark::public(&y);
        return Ok((x, y));
    }
}

/// `1 < y < p - 1` and exactly `bits / 8` bytes (RFC 8446 section 4.2.8.1: the peer's value must be validated).
pub fn valid_share(bits: usize, y: &[u8]) -> bool {
    if y.len() != bits / 8 {
        return false;
    }
    let p = bignum::from_be(&prime(bits));
    let yv = bignum::from_be(y);
    let pm1 = bignum::minus_one(&p);
    !bignum::is_zero(&yv) && !bignum::is_one(&yv) && bignum::cmp(&yv, &pm1) == std::cmp::Ordering::Less
}

/// The shared secret y^x mod p, padded to `bits / 8` bytes; `None` when the peer value is invalid.
pub fn agree(bits: usize, secret: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
    if !valid_share(bits, peer) {
        return None;
    }
    let m = Mont::new(&prime(bits))?;
    let mut z = m.modexp(peer, secret);
    if z.len() < bits / 8 {
        let mut padded = vec![0u8; bits / 8 - z.len()];
        padded.extend_from_slice(&z);
        zeroize(&mut z);
        z = padded;
    }
    Some(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primes_have_the_rfc_shape() {
        for n in SIZES {
            let p = prime(n);
            assert_eq!(p.len(), n / 8);
            // RFC 7919: the top 64 bits and the low 64 bits are all ones
            assert!(p[..8].iter().all(|b| *b == 0xff) && p[p.len() - 8..].iter().all(|b| *b == 0xff), "{n}");
            assert_eq!(p[p.len() - 1], 0xff);
        }
        // known first bytes after the ones prefix (ffdhe2048 starts ffffffffffffffffadf85458a2bb4a9a)
        assert_eq!(&prime(2048)[8..16], &[0xad, 0xf8, 0x54, 0x58, 0xa2, 0xbb, 0x4a, 0x9a]);
    }

    #[test]
    fn both_sides_agree_and_the_shares_are_full_length() {
        for n in [2048, 3072] {
            let (xa, ya) = generate(n).unwrap();
            let (xb, yb) = generate(n).unwrap();
            assert_eq!(ya.len(), n / 8);
            assert_eq!(agree(n, &xa, &yb).unwrap(), agree(n, &xb, &ya).unwrap());
        }
    }

    #[test]
    fn invalid_shares_are_refused() {
        let n = 2048;
        let p = prime(n);
        let mut pm1 = p.clone();
        *pm1.last_mut().unwrap() -= 1;
        let mut zero = vec![0u8; n / 8];
        let mut one = zero.clone();
        *one.last_mut().unwrap() = 1;
        assert!(!valid_share(n, &zero));
        assert!(!valid_share(n, &one));
        assert!(!valid_share(n, &pm1));
        assert!(!valid_share(n, &p));
        assert!(!valid_share(n, &p[1..]), "short");
        let mut long = vec![0u8];
        long.extend_from_slice(&one);
        assert!(!valid_share(n, &long), "long");
        zero[n / 8 - 1] = 2;
        assert!(valid_share(n, &zero), "2 is fine");
        assert!(agree(n, &[1], &one).is_none());
    }
}
