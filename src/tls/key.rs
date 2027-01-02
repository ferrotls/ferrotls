//! Server private keys and TLS 1.3 CertificateVerify signing.
//!
//! Formats: PKCS#8 `PRIVATE KEY` (Ed25519, ECDSA P-256 / P-384, RSA), SEC1 `EC PRIVATE KEY` and PKCS#1
//! `RSA PRIVATE KEY`. Encrypted keys are refused. Signing:
//!  * Ed25519: `tls::ed25519`,
//!  * ECDSA: `crypto::ecdsa_ct` (constant time; `nist.rs` is not and is only used to verify),
//!  * RSA: RSASSA-PSS with a fresh salt of the digest length (`rsa_pss_rsae_*`).
//!
//! Every ECDSA and RSA signature is verified with the public key before it is returned, so a fault or a
//! wrong private exponent never leaves the process as a signature. Key material is zeroised on drop
//! (not the temporary limb vectors inside the bignum code, see `crypto::ecdsa_ct`).

use super::cert::{
    self, alg_id, uint, Der, PublicKey, OID_EC_PUBLIC_KEY, OID_ED25519, OID_P256, OID_P384,
    OID_RSA, T_CTX0, T_INT, T_NULL, T_OCTS, T_OID, T_SEQ,
};
use super::handshake::{
    SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384, SIG_ED25519, SIG_RSA_PSS_RSAE_SHA256,
    SIG_RSA_PKCS1_SHA256, SIG_RSA_PKCS1_SHA384, SIG_RSA_PSS_RSAE_SHA384, SIG_RSA_PSS_RSAE_SHA512,
};
use super::pem::pem_decode;
use super::util::zeroize;
use super::{ed25519, random, x509};
use crate::crypto::bignum;
use crate::crypto::ecdsa_ct::CtCurve;
use crate::crypto::nist::Curve;
use crate::crypto::nist_params as np;
use crate::crypto::{rsa, sha2};
use std::fmt;

pub enum PrivateKey {
    Ed25519 {
        seed: [u8; 32],
    },
    Ecdsa {
        /// false: P-256, true: P-384
        p384: bool,
        /// private scalar, exactly the curve size in bytes
        d: Vec<u8>,
        /// uncompressed public point
        public: Vec<u8>,
    },
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        d: Vec<u8>,
        /// prime factors and CRT exponents when the key file has usable ones (faster signing)
        crt: Option<rsa::Crt>,
    },
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        match self {
            PrivateKey::Ed25519 { seed } => zeroize(seed),
            PrivateKey::Ecdsa { d, .. } => zeroize(d),
            PrivateKey::Rsa { d, .. } => zeroize(d),
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PrivateKey::Ed25519 { .. } => "PrivateKey::Ed25519(<redacted>)",
            PrivateKey::Ecdsa { p384: false, .. } => "PrivateKey::EcdsaP256(<redacted>)",
            PrivateKey::Ecdsa { p384: true, .. } => "PrivateKey::EcdsaP384(<redacted>)",
            PrivateKey::Rsa { .. } => "PrivateKey::Rsa(<redacted>)",
        })
    }
}

fn de<T>(r: Result<T, cert::CertError>) -> Result<T, String> {
    r.map_err(|e| format!("private key: {e}"))
}

fn strip(b: &[u8]) -> &[u8] {
    &b[b.iter().position(|&x| x != 0).unwrap_or(b.len())..]
}

fn curve_order(p384: bool) -> Vec<u8> {
    let hex = if p384 { np::P384_N } else { np::P256_N };
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

impl PrivateKey {
    /// Parses a PEM private key: `PRIVATE KEY` (PKCS#8), `EC PRIVATE KEY` (SEC1) or `RSA PRIVATE KEY` (PKCS#1).
    pub fn from_pem(pem: &str) -> Result<PrivateKey, String> {
        if pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            return Err("encrypted private keys are not supported".into());
        }
        type Parse = fn(&[u8]) -> Result<PrivateKey, String>;
        let forms: [(&str, Parse); 3] = [
            ("PRIVATE KEY", PrivateKey::from_pkcs8),
            ("EC PRIVATE KEY", PrivateKey::from_sec1),
            ("RSA PRIVATE KEY", PrivateKey::from_pkcs1),
        ];
        for (label, parse) in forms {
            if pem.contains(&format!("-----BEGIN {label}-----")) {
                let mut der = pem_decode(label, pem).map_err(|e| format!("key PEM: {e}"))?;
                let key = parse(&der);
                zeroize(&mut der);
                return key;
            }
        }
        Err("no PRIVATE KEY, EC PRIVATE KEY or RSA PRIVATE KEY block found".into())
    }

    /// PKCS#8 PrivateKeyInfo (RFC 5958).
    pub fn from_pkcs8(der: &[u8]) -> Result<PrivateKey, String> {
        let mut top = Der::new(der);
        let (seq, _) = de(top.expect(T_SEQ))?;
        de(top.finish())?;
        let mut d = Der::new(seq);
        let (version, _) = de(d.expect(T_INT))?;
        if version != [0] && version != [1] {
            return Err("private key: unsupported PKCS#8 version".into());
        }
        let (alg, _) = de(d.expect(T_SEQ))?;
        let (oid, params) = de(alg_id(alg))?;
        let (key, _) = de(d.expect(T_OCTS))?;
        if oid == OID_ED25519 {
            let seed = x509::pkcs8_ed25519_decode(der).map_err(|e| format!("private key: {e}"))?;
            return Ok(PrivateKey::Ed25519 { seed });
        }
        if oid == OID_EC_PUBLIC_KEY {
            return match params {
                Some((T_OID, c)) if c == OID_P256 => PrivateKey::ec_private(key, Some(false)),
                Some((T_OID, c)) if c == OID_P384 => PrivateKey::ec_private(key, Some(true)),
                _ => Err("private key: only the P-256 and P-384 curves are supported".into()),
            };
        }
        if oid == OID_RSA {
            if !matches!(params, Some((T_NULL, []))) {
                return Err("private key: rsaEncryption parameters must be NULL".into());
            }
            return PrivateKey::from_pkcs1(key);
        }
        Err("private key: unsupported key algorithm".into())
    }

    /// SEC1 ECPrivateKey (RFC 5915) with the curve in its `parameters` field.
    pub fn from_sec1(der: &[u8]) -> Result<PrivateKey, String> {
        PrivateKey::ec_private(der, None)
    }

    fn ec_private(der: &[u8], known: Option<bool>) -> Result<PrivateKey, String> {
        let mut top = Der::new(der);
        let (seq, _) = de(top.expect(T_SEQ))?;
        de(top.finish())?;
        let mut d = Der::new(seq);
        let (version, _) = de(d.expect(T_INT))?;
        if version != [1] {
            return Err("private key: unsupported ECPrivateKey version".into());
        }
        let (scalar, _) = de(d.expect(T_OCTS))?;
        let mut from_params = None;
        if let Some((c, _)) = de(d.opt(T_CTX0))? {
            let mut p = Der::new(c);
            let (oid, _) = de(p.expect(T_OID))?;
            de(p.finish())?;
            from_params = Some(if oid == OID_P256 {
                false
            } else if oid == OID_P384 {
                true
            } else {
                return Err("private key: only the P-256 and P-384 curves are supported".into());
            });
        }
        // the optional publicKey [1] is ignored (it is recomputed from the scalar)
        let p384 = match (known, from_params) {
            (Some(a), Some(b)) if a != b => {
                return Err(
                    "private key: curve in the PKCS#8 header and the ECPrivateKey disagree".into(),
                )
            }
            (Some(a), _) | (None, Some(a)) => a,
            (None, None) => return Err("private key: the curve is not stated".into()),
        };
        let size = if p384 { 48 } else { 32 };
        if scalar.is_empty() || scalar.len() > size {
            return Err("private key: scalar has the wrong length".into());
        }
        let mut dd = vec![0u8; size - scalar.len()];
        dd.extend_from_slice(scalar);
        let n = bignum::from_be(&curve_order(p384));
        let v = bignum::from_be(&dd);
        // the scalar is secret: check 1 <= d < n without branching on its value (both have `size / 8` limbs)
        if bignum::ct_is_zero(&v) | !bignum::ct_lt(&v, &n) {
            zeroize(&mut dd);
            return Err("private key: scalar is not in [1, n-1]".into());
        }
        let curve = CtCurve::by_name(if p384 { "nistp384" } else { "nistp256" }).unwrap();
        let Some(public) = curve.public_key(&dd) else {
            zeroize(&mut dd);
            return Err("private key: invalid EC scalar".into());
        };
        Ok(PrivateKey::Ecdsa {
            p384,
            d: dd,
            public,
        })
    }

    /// PKCS#1 RSAPrivateKey (RFC 8017 appendix A.1.2); the CRT parameters are validated as INTEGERs and used for signing when they look usable.
    pub fn from_pkcs1(der: &[u8]) -> Result<PrivateKey, String> {
        let mut top = Der::new(der);
        let (seq, _) = de(top.expect(T_SEQ))?;
        de(top.finish())?;
        let mut d = Der::new(seq);
        let (version, _) = de(d.expect(T_INT))?;
        if version != [0] {
            return Err("private key: multi-prime RSA keys are not supported".into());
        }
        let n = de(uint(de(d.expect(T_INT))?.0))?.to_vec();
        let e = de(uint(de(d.expect(T_INT))?.0))?.to_vec();
        let dd = de(uint(de(d.expect(T_INT))?.0))?.to_vec();
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for _ in 0..5 {
            parts.push(de(uint(de(d.expect(T_INT))?.0))?.to_vec()); // p, q, dp, dq, qinv
        }
        de(d.finish())?;
        // usable only if both primes are odd and above 1 and their sizes add up to the modulus; anything else is ignored (the plain
        // private exponent is used), and signatures are always checked with the public key before they are returned
        let odd_big = |v: &Vec<u8>| v.first().is_some_and(|b| *b != 0) && v.last().is_some_and(|b| b & 1 == 1) && !(v.len() == 1 && v[0] == 1);
        let crt = (odd_big(&parts[0]) && odd_big(&parts[1])).then(|| {
            let mut it = parts.into_iter();
            rsa::Crt { p: it.next().unwrap(), q: it.next().unwrap(), dp: it.next().unwrap(), dq: it.next().unwrap(), qinv: it.next().unwrap() }
        });
        let bits = n.len() * 8 - n[0].leading_zeros() as usize;
        if bits < cert::MIN_RSA_BITS {
            return Err("private key: RSA modulus is shorter than 2048 bits".into());
        }
        if e.len() > 4 || e[e.len() - 1] & 1 == 0 || (e.len() == 1 && e[0] < 3) {
            return Err("private key: unsupported RSA public exponent".into());
        }
        // both ways of signing must work: a key file whose d disagrees with (n, e) is corrupt even if its CRT parameters are fine
        if rsa::sign_pss(&n, &e, &dd, rsa::Hash::Sha256, b"ferrotls private key check", &[0u8; 32]).is_none() {
            return Err("private key: the private exponent does not match the modulus".to_string());
        }
        let key = PrivateKey::Rsa { n, e, d: dd, crt };
        // proves that d belongs to (n, e): a signature made with d must verify with e
        key.sign(SIG_RSA_PSS_RSAE_SHA256, b"ferrotls private key check")
            .map_err(|_| {
                "private key: the private exponent does not match the modulus".to_string()
            })?;
        Ok(key)
    }

    /// TLS 1.3 signature schemes this key can sign with, in the server's order of preference.
    pub fn schemes(&self) -> &'static [u16] {
        match self {
            PrivateKey::Ed25519 { .. } => &[SIG_ED25519],
            PrivateKey::Ecdsa { p384: false, .. } => &[SIG_ECDSA_SECP256R1_SHA256],
            PrivateKey::Ecdsa { p384: true, .. } => &[SIG_ECDSA_SECP384R1_SHA384],
            PrivateKey::Rsa { .. } => &[
                SIG_RSA_PSS_RSAE_SHA256,
                SIG_RSA_PSS_RSAE_SHA384,
                SIG_RSA_PSS_RSAE_SHA512,
            ],
        }
    }

    /// Schemes for TLS 1.2 / DTLS 1.2: the TLS 1.3 list, and for RSA keys RSASSA-PKCS1-v1_5 with SHA-256/384 (what our own client verifies, `hs12::sig_algs12`) after the PSS
    /// ones (RFC 5246 has no PSS; older clients offer only these). SHA-1 and MD5 are never signed.
    pub fn schemes12(&self) -> &'static [u16] {
        match self {
            PrivateKey::Rsa { .. } => &[
                SIG_RSA_PSS_RSAE_SHA256,
                SIG_RSA_PSS_RSAE_SHA384,
                SIG_RSA_PSS_RSAE_SHA512,
                SIG_RSA_PKCS1_SHA256,
                SIG_RSA_PKCS1_SHA384,
            ],
            _ => self.schemes(),
        }
    }

    /// Signs `content` (the CertificateVerify input) with `scheme`; ECDSA signatures are DER `ECDSA-Sig-Value`.
    pub fn sign(&self, scheme: u16, content: &[u8]) -> Result<Vec<u8>, String> {
        if !self.schemes12().contains(&scheme) {
            return Err("signature scheme does not fit this key".into());
        }
        match self {
            PrivateKey::Ed25519 { seed } => {
                super::ctmark::secret(seed);
                let sig = ed25519::sign(seed, content).to_vec();
                super::ctmark::public(&sig);
                Ok(sig)
            }
            PrivateKey::Ecdsa { p384, d, public } => {
                let (name, digest) = if *p384 {
                    ("nistp384", sha2::sha384(content).to_vec())
                } else {
                    ("nistp256", sha2::sha256(content).to_vec())
                };
                super::ctmark::secret(d);
                let (r, s) = CtCurve::by_name(name)
                    .and_then(|c| c.sign(d, &digest))
                    .ok_or("ECDSA signing failed")?;
                super::ctmark::public(&r);
                super::ctmark::public(&s);
                super::ctmark::public(public);
                if !Curve::by_name(name).is_some_and(|c| c.ecdsa_verify(public, &digest, &r, &s)) {
                    return Err("ECDSA signature failed its self-check".into());
                }
                Ok(der_ecdsa(&r, &s))
            }
            PrivateKey::Rsa { n, e, d, crt } => {
                if let Some(hash) = match scheme {
                    SIG_RSA_PKCS1_SHA256 => Some(rsa::Hash::Sha256),
                    SIG_RSA_PKCS1_SHA384 => Some(rsa::Hash::Sha384),
                    _ => None,
                } {
                    super::ctmark::secret(d);
                    if let Some(c) = crt {
                        for v in [&c.p, &c.q, &c.dp, &c.dq, &c.qinv] {
                            super::ctmark::secret(v);
                        }
                    }
                    let sig = rsa::sign_pkcs1_crt(n, e, d, crt.as_ref(), hash, content).ok_or_else(|| "RSA PKCS#1 signing failed its self-check".to_string())?;
                    super::ctmark::public(&sig);
                    return Ok(sig);
                }
                let (hash, len) = match scheme {
                    SIG_RSA_PSS_RSAE_SHA256 => (rsa::Hash::Sha256, 32),
                    SIG_RSA_PSS_RSAE_SHA384 => (rsa::Hash::Sha384, 48),
                    _ => (rsa::Hash::Sha512, 64),
                };
                let mut salt = vec![0u8; len];
                random::fill(&mut salt).map_err(|e| format!("random: {e}"))?;
                super::ctmark::secret(d);
                if let Some(c) = crt {
                    for v in [&c.p, &c.q, &c.dp, &c.dq, &c.qinv] {
                        super::ctmark::secret(v);
                    }
                }
                let sig = rsa::sign_pss_crt(n, e, d, crt.as_ref(), hash, content, &salt)
                    .ok_or_else(|| "RSA-PSS signing failed its self-check".to_string())?;
                super::ctmark::public(&sig);
                Ok(sig)
            }
        }
    }

    /// The DER `SubjectPublicKeyInfo` of this key (Ed25519, ECDSA P-256 and P-384 only; `None` for RSA), for a delegated credential.
    pub fn public_spki_der(&self) -> Option<Vec<u8>> {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            v.extend(der_len(body.len()));
            v.extend_from_slice(body);
            v
        }
        let (alg, key): (Vec<u8>, Vec<u8>) = match self {
            PrivateKey::Ed25519 { seed } => (vec![0x06, 0x03, 0x2b, 0x65, 0x70], ed25519::public_key(seed).to_vec()),
            PrivateKey::Ecdsa { p384, public, .. } => {
                let mut a = vec![0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
                if *p384 {
                    a.extend_from_slice(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
                } else {
                    a.extend_from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
                }
                (a, public.clone())
            }
            PrivateKey::Rsa { .. } => return None,
        };
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        Some(tlv(0x30, &[tlv(0x30, &alg), tlv(0x03, &bits)].concat()))
    }

    /// Fails unless this key is the private half of the public key in `cert_der`.
    pub fn matches_certificate(&self, cert_der: &[u8]) -> Result<(), String> {
        let pk = cert::parse_public_key(cert_der).map_err(|e| format!("certificate: {e}"))?;
        let same = match (self, pk) {
            (PrivateKey::Ed25519 { seed }, PublicKey::Ed25519(k)) => ed25519::public_key(seed) == k,
            (
                PrivateKey::Ecdsa {
                    p384: false,
                    public,
                    ..
                },
                PublicKey::EcP256(q),
            ) => public == q,
            (
                PrivateKey::Ecdsa {
                    p384: true, public, ..
                },
                PublicKey::EcP384(q),
            ) => public == q,
            (PrivateKey::Rsa { n, e, .. }, PublicKey::Rsa { n: cn, e: ce }) => {
                strip(n) == cn && strip(e) == ce
            }
            _ => false,
        };
        if same {
            Ok(())
        } else {
            Err("the private key does not match the certificate's public key".into())
        }
    }
}

fn der_int(v: &[u8]) -> Vec<u8> {
    let v = strip(v);
    let mut body = Vec::with_capacity(v.len() + 1);
    if v.is_empty() || v[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(v);
    let mut out = vec![T_INT];
    out.extend(der_len(body.len()));
    out.extend(body);
    out
}

fn der_len(l: usize) -> Vec<u8> {
    if l < 128 {
        vec![l as u8]
    } else {
        let b = l.to_be_bytes();
        let b = &b[b.iter().position(|&x| x != 0).unwrap()..];
        let mut v = vec![0x80 | b.len() as u8];
        v.extend_from_slice(b);
        v
    }
}

/// DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
fn der_ecdsa(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = der_int(r);
    body.extend(der_int(s));
    let mut out = vec![T_SEQ];
    out.extend(der_len(body.len()));
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_der_encoding_is_minimal_and_positive() {
        // high bit set -> one 0x00 pad byte; leading zeros stripped; zero encodes as 00
        assert_eq!(
            der_ecdsa(&[0x80], &[0x00, 0x00, 0x7f]),
            [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x7f]
        );
        assert_eq!(
            der_ecdsa(&[0], &[1]),
            [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]
        );
        let long = der_ecdsa(&[0xff; 48], &[0xff; 48]);
        assert_eq!(long[..2], [0x30, 0x66]); // 2 * (2 + 1 + 48) = 102
    }

    #[test]
    fn refuses_unsupported_or_encrypted_input() {
        assert!(PrivateKey::from_pem("nothing here").is_err());
        assert!(PrivateKey::from_pem(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
        )
        .unwrap_err()
        .contains("encrypted"));
        assert!(PrivateKey::from_pkcs8(&[]).is_err());
        assert!(PrivateKey::from_sec1(&[0x30, 0x00]).is_err());
        assert!(PrivateKey::from_pkcs1(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
    }
}
