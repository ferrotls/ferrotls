//! Just enough X.509 / DER for FerroTLS's pinned-key model (not a general certificate library):
//!  * build a self-signed v3 certificate around an Ed25519 key (RFC 5280 / RFC 8410),
//!  * extract the Ed25519 public key from a certificate with a strict DER reader,
//!  * encode/decode a PKCS#8 Ed25519 private key.
//!
//! No chain building, no validity or name checking, no extensions are interpreted: peers are
//! authenticated by comparing the extracted public key against a pinned value.

use super::ed25519;
use std::fmt;

/// DER of AlgorithmIdentifier { id-Ed25519 } (RFC 8410: parameters absent).
const ED25519_ALG_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

#[derive(Debug, PartialEq, Eq)]
pub enum X509Error {
    /// Malformed or truncated DER, non-minimal lengths, trailing bytes, unsupported tag forms.
    Der,
    /// Structurally valid but not an Ed25519 certificate / key.
    NotEd25519,
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            X509Error::Der => "malformed DER",
            X509Error::NotEd25519 => "not an Ed25519 certificate or key",
        })
    }
}
impl std::error::Error for X509Error {}

// ---------------------------------------------------------------------------------------------
// DER writing
// ---------------------------------------------------------------------------------------------

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        let mut v = vec![0x80 | (b.len() - skip) as u8];
        v.extend_from_slice(&b[skip..]);
        v
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

fn name_cn(cn: &str) -> Vec<u8> {
    // Name ::= SEQUENCE { SET { SEQUENCE { OID commonName, UTF8String } } }
    let atv = tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x04, 0x03][..],
            &tlv(0x0c, cn.as_bytes()),
        ]
        .concat(),
    );
    tlv(0x30, &tlv(0x31, &atv))
}

/// (year, month, day, hour, minute, second) in UTC for a unix timestamp (civil-from-days algorithm).
fn civil(ts: u64) -> (u64, u64, u64, u64, u64, u64) {
    let (days, rem) = (ts / 86_400, ts % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y as u64,
        m as u64,
        d as u64,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
    )
}

fn time(ts: u64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = civil(ts);
    if y < 2050 {
        // UTCTime YYMMDDHHMMSSZ (valid for 1950..2049)
        tlv(
            0x17,
            format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes(),
        )
    } else {
        tlv(
            0x18,
            format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes(),
        )
    }
}

/// "No well-defined expiration" per RFC 5280 section 4.1.2.5: 9999-12-31 23:59:59Z.
pub const NO_EXPIRY: u64 = 253_402_300_799;

fn spki(public: &[u8; 32]) -> Vec<u8> {
    let mut bits = vec![0u8]; // zero unused bits
    bits.extend_from_slice(public);
    tlv(0x30, &[&ED25519_ALG_ID[..], &tlv(0x03, &bits)].concat())
}

/// Self-signed certificate for `seed`'s public key. `serial` must be non-zero in its first byte
/// and below 0x80 (a positive INTEGER); callers pass random bytes with the first byte adjusted.
pub fn self_signed_ed25519(
    seed: &[u8; 32],
    common_name: &str,
    serial: [u8; 8],
    not_before: u64,
    not_after: u64,
) -> Vec<u8> {
    let public = ed25519::public_key(seed);
    let name = name_cn(common_name);
    let mut serial = serial;
    serial[0] = (serial[0] & 0x7f).max(1);
    let tbs = tlv(
        0x30,
        &[
            &tlv(0xa0, &[0x02, 0x01, 0x02])[..], // version v3
            &tlv(0x02, &serial),
            &ED25519_ALG_ID,
            &name, // issuer
            &tlv(0x30, &[&time(not_before)[..], &time(not_after)].concat()),
            &name, // subject
            &spki(&public),
        ]
        .concat(),
    );
    let sig = ed25519::sign(seed, &tbs);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(&sig);
    tlv(
        0x30,
        &[&tbs[..], &ED25519_ALG_ID, &tlv(0x03, &sig_bits)].concat(),
    )
}

const ECDSA_SHA256_ALG_ID: [u8; 12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// PKCS#8 PrivateKeyInfo for a P-256 key: `d` is the 32-byte scalar, `public` the 65-byte uncompressed point.
pub fn pkcs8_p256_encode(d: &[u8; 32], public: &[u8; 65]) -> Vec<u8> {
    let mut pub_bits = vec![0u8];
    pub_bits.extend_from_slice(public);
    let ec_priv = tlv(
        0x30,
        &[&[0x02, 0x01, 0x01][..], &tlv(0x04, d), &tlv(0xa1, &tlv(0x03, &pub_bits))].concat(),
    );
    let alg = tlv(
        0x30,
        &[
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
        ]
        .concat(),
    );
    tlv(0x30, &[&[0x02, 0x01, 0x00][..], &alg, &tlv(0x04, &ec_priv)].concat())
}

/// What a P-256 certificate built by `p256_cert` is for.
pub enum P256Role<'a> {
    /// A self-signed leaf for a server (browsers ask the user to accept it).
    SelfSignedLeaf,
    /// A local certificate authority (path length 0) that may only issue for `permitted` names: a DNS name permits
    /// that host and its subdomains, an IP literal permits exactly that address. Browsers enforce this.
    Ca { permitted: &'a [&'a str] },
    /// A server leaf issued by a CA: its subject DER `Name` and key identifier (see `key_id`).
    LeafOf { issuer_name: &'a [u8], issuer_key_id: [u8; 20] },
    /// Like `LeafOf`, plus the DelegationUsage extension (RFC 9345): the leaf may sign delegated credentials.
    DelegatingLeafOf { issuer_name: &'a [u8], issuer_key_id: [u8; 20] },
}

/// RFC 5280 method 1-style key identifier: the first 20 bytes of SHA-256 over the public key.
pub fn key_id(public: &[u8; 65]) -> [u8; 20] {
    let h = crate::crypto::sha2::sha256(public);
    let mut o = [0u8; 20];
    o.copy_from_slice(&h[..20]);
    o
}

fn general_name(n: &str) -> Vec<u8> {
    match n.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => tlv(0x87, &a.octets()),
        Ok(std::net::IpAddr::V6(a)) => tlv(0x87, &a.octets()),
        Err(_) => tlv(0x82, n.as_bytes()),
    }
}

fn constraint(n: &str) -> Vec<u8> {
    let base = match n.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => tlv(0x87, &[&a.octets()[..], &[255; 4]].concat()),
        Ok(std::net::IpAddr::V6(a)) => tlv(0x87, &[&a.octets()[..], &[255; 16]].concat()),
        Err(_) => tlv(0x82, n.as_bytes()),
    };
    tlv(0x30, &base)
}

/// An ECDSA P-256 (SHA-256) certificate for `public`. `names` are the subjectAltName entries (leaf roles); the first
/// entry, or `subject_cn` for a CA, is the common name. `sign` must return the DER `ECDSA-Sig-Value` of SHA-256 over
/// the bytes it is given, made with the issuer's key (the subject's own key for a self-signed certificate).
pub fn p256_cert(
    role: P256Role<'_>,
    subject_cn: &str,
    public: &[u8; 65],
    names: &[&str],
    serial: [u8; 8],
    not_before: u64,
    not_after: u64,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let subject = name_cn(subject_cn);
    let issuer = match &role {
        P256Role::LeafOf { issuer_name, .. } | P256Role::DelegatingLeafOf { issuer_name, .. } => issuer_name.to_vec(),
        _ => subject.clone(),
    };
    let mut serial = serial;
    serial[0] = (serial[0] & 0x7f).max(1);
    let ext = |oid: &[u8], critical: bool, value: &[u8]| {
        let mut e = tlv(0x06, oid);
        if critical {
            e.extend_from_slice(&[0x01, 0x01, 0xff]);
        }
        e.extend(tlv(0x04, value));
        tlv(0x30, &e)
    };
    let ski = ext(&[0x55, 0x1d, 0x0e], false, &tlv(0x04, &key_id(public)));
    let mut exts = Vec::new();
    match &role {
        P256Role::Ca { permitted } => {
            if permitted.is_empty() {
                return None; // an unconstrained local CA is refused: a leaked key could then impersonate any site
            }
            exts.push(ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00]));
            exts.push(ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x01, 0x06])); // keyCertSign, cRLSign
            let subtrees: Vec<u8> = permitted.iter().flat_map(|n| constraint(n)).collect();
            exts.push(ext(&[0x55, 0x1d, 0x1e], true, &tlv(0x30, &tlv(0xa0, &subtrees))));
            exts.push(ski);
        }
        _ => {
            let san: Vec<u8> = names.iter().flat_map(|n| general_name(n)).collect();
            if names.is_empty() {
                return None;
            }
            exts.push(ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x00]));
            exts.push(ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x07, 0x80]));
            let eku: &[u8] = if matches!(role, P256Role::LeafOf { .. } | P256Role::DelegatingLeafOf { .. }) {
                // issued by a CA: usable to authenticate a server and, for mutual TLS, a client
                &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
            } else {
                &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
            };
            exts.push(ext(&[0x55, 0x1d, 0x25], false, &tlv(0x30, eku)));
            exts.push(ext(&[0x55, 0x1d, 0x11], false, &tlv(0x30, &san)));
            exts.push(ski);
            if let P256Role::LeafOf { issuer_key_id, .. } | P256Role::DelegatingLeafOf { issuer_key_id, .. } = &role {
                exts.push(ext(&[0x55, 0x1d, 0x23], false, &tlv(0x30, &tlv(0x80, issuer_key_id))));
            }
            if matches!(role, P256Role::DelegatingLeafOf { .. }) {
                exts.push(ext(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xda, 0x4b, 0x2c], false, &[0x05, 0x00]));
            }
        }
    }
    let mut bits = vec![0u8];
    bits.extend_from_slice(public);
    let spki = tlv(
        0x30,
        &[
            &tlv(
                0x30,
                &[
                    &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
                    &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
                ]
                .concat(),
            )[..],
            &tlv(0x03, &bits),
        ]
        .concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            &tlv(0xa0, &[0x02, 0x01, 0x02])[..],
            &tlv(0x02, &serial),
            &ECDSA_SHA256_ALG_ID,
            &issuer,
            &tlv(0x30, &[&time(not_before)[..], &time(not_after)].concat()),
            &subject,
            &spki,
            &tlv(0xa3, &tlv(0x30, &exts.concat())),
        ]
        .concat(),
    );
    let sig = sign(&tbs)?;
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(&sig);
    Some(tlv(0x30, &[&tbs[..], &ECDSA_SHA256_ALG_ID, &tlv(0x03, &sig_bits)].concat()))
}

/// Self-signed server certificate; see `P256Role::SelfSignedLeaf`.
pub fn self_signed_p256(
    public: &[u8; 65],
    names: &[&str],
    serial: [u8; 8],
    not_before: u64,
    not_after: u64,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    p256_cert(P256Role::SelfSignedLeaf, names.first()?, public, names, serial, not_before, not_after, sign)
}

// ---------------------------------------------------------------------------------------------
// DER reading (strict)
// ---------------------------------------------------------------------------------------------

struct Der<'a> {
    buf: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Der { buf }
    }
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }
    /// Reads one TLV. Single-byte tags only; definite, minimally encoded lengths of at most 3 bytes.
    fn read(&mut self) -> Result<(u8, &'a [u8]), X509Error> {
        let b = self.buf;
        let (&tag, rest) = b.split_first().ok_or(X509Error::Der)?;
        if tag & 0x1f == 0x1f {
            return Err(X509Error::Der); // high-tag-number form
        }
        let (&l0, rest) = rest.split_first().ok_or(X509Error::Der)?;
        let (len, rest) = if l0 < 0x80 {
            (l0 as usize, rest)
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 || n > 3 || rest.len() < n || rest[0] == 0 {
                return Err(X509Error::Der); // indefinite, absurdly long, or non-minimal
            }
            let len = rest[..n].iter().fold(0usize, |a, &x| a << 8 | x as usize);
            if len < 128 {
                return Err(X509Error::Der); // long form used for a short length
            }
            (len, &rest[n..])
        };
        if rest.len() < len {
            return Err(X509Error::Der);
        }
        self.buf = &rest[len..];
        Ok((tag, &rest[..len]))
    }
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], X509Error> {
        let (t, c) = self.read()?;
        if t == tag {
            Ok(c)
        } else {
            Err(X509Error::Der)
        }
    }
}

/// Parses `SubjectPublicKeyInfo` content and returns the Ed25519 key.
fn parse_spki(content: &[u8]) -> Result<[u8; 32], X509Error> {
    let mut d = Der::new(content);
    let alg = d.expect(0x30)?;
    let bits = d.expect(0x03)?;
    if !d.is_empty() {
        return Err(X509Error::Der);
    }
    if alg != &ED25519_ALG_ID[2..] {
        return Err(X509Error::NotEd25519);
    }
    if bits.len() != 33 || bits[0] != 0 {
        return Err(X509Error::NotEd25519);
    }
    Ok(bits[1..].try_into().unwrap())
}

/// The pieces of a certificate needed to check its own signature.
pub struct ParsedCert<'a> {
    pub public_key: [u8; 32],
    /// DER of the whole TBSCertificate (tag and length included): what the signature covers.
    pub tbs: &'a [u8],
    pub signature: [u8; 64],
}

pub fn parse_ed25519_certificate(der: &[u8]) -> Result<ParsedCert<'_>, X509Error> {
    let mut top = Der::new(der);
    let cert = top.expect(0x30)?;
    if !top.is_empty() {
        return Err(X509Error::Der); // trailing bytes
    }
    let mut c = Der::new(cert);
    // keep the raw TBS bytes (header included) for signature checking
    let tbs_start = c.buf;
    let tbs_content = c.expect(0x30)?;
    let tbs = &tbs_start[..tbs_start.len() - c.buf.len()];
    let sig_alg = c.expect(0x30)?;
    let sig_bits = c.expect(0x03)?;
    if !c.is_empty() {
        return Err(X509Error::Der);
    }
    if sig_alg != &ED25519_ALG_ID[2..] {
        return Err(X509Error::NotEd25519);
    }
    if sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err(X509Error::NotEd25519);
    }

    let mut t = Der::new(tbs_content);
    if t.peek_tag() == Some(0xa0) {
        t.expect(0xa0)?; // [0] version
    }
    t.expect(0x02)?; // serialNumber
    if t.expect(0x30)? != &ED25519_ALG_ID[2..] {
        return Err(X509Error::NotEd25519); // TBS.signature must be Ed25519 (and equal the outer field)
    }
    t.expect(0x30)?; // issuer
    t.expect(0x30)?; // validity
    t.expect(0x30)?; // subject
    let public_key = parse_spki(t.expect(0x30)?)?;
    Ok(ParsedCert {
        public_key,
        tbs,
        signature: sig_bits[1..].try_into().unwrap(),
    })
}

/// Convenience for the pinning check.
pub fn ed25519_public_key_from_certificate(der: &[u8]) -> Result<[u8; 32], X509Error> {
    Ok(parse_ed25519_certificate(der)?.public_key)
}

// ---------------------------------------------------------------------------------------------
// PKCS#8 Ed25519 private key (RFC 8410 section 7)
// ---------------------------------------------------------------------------------------------

const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub fn pkcs8_ed25519_encode(seed: &[u8; 32]) -> Vec<u8> {
    [&PKCS8_PREFIX[..], &seed[..]].concat()
}

pub fn pkcs8_ed25519_decode(der: &[u8]) -> Result<[u8; 32], X509Error> {
    if der.len() != 48 {
        return Err(if Der::new(der).read().is_ok() {
            X509Error::NotEd25519
        } else {
            X509Error::Der
        });
    }
    if der[..16] != PKCS8_PREFIX {
        return Err(X509Error::NotEd25519);
    }
    Ok(der[16..].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::util::hex;

    fn cert() -> (Vec<u8>, [u8; 32]) {
        let seed = [0x42u8; 32];
        (
            self_signed_ed25519(
                &seed,
                "ferrotls test",
                [1, 2, 3, 4, 5, 6, 7, 8],
                1_700_000_000,
                NO_EXPIRY,
            ),
            seed,
        )
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(951_782_400), (2000, 2, 29, 0, 0, 0)); // leap day
        assert_eq!(civil(1_700_000_000), (2023, 11, 14, 22, 13, 20));
        assert_eq!(civil(NO_EXPIRY), (9999, 12, 31, 23, 59, 59));
        assert_eq!(civil(4_102_444_800), (2100, 1, 1, 0, 0, 0)); // 2100 is not a leap year
    }

    #[test]
    fn time_encoding_switches_at_2050() {
        assert_eq!(time(1_700_000_000), tlv(0x17, b"231114221320Z"));
        assert_eq!(time(NO_EXPIRY), tlv(0x18, b"99991231235959Z"));
    }

    #[test]
    fn generated_certificate_parses_and_is_self_consistent() {
        let (der, seed) = cert();
        let p = parse_ed25519_certificate(&der).unwrap();
        assert_eq!(p.public_key, ed25519::public_key(&seed));
        // the certificate's own signature verifies over the recovered TBS bytes
        assert!(ed25519::verify(&p.public_key, p.tbs, &p.signature));
        // any change to the TBS invalidates it
        let mut bad = p.tbs.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!ed25519::verify(&p.public_key, &bad, &p.signature));
        assert_eq!(
            ed25519_public_key_from_certificate(&der).unwrap(),
            p.public_key
        );
    }

    #[test]
    fn serial_is_always_a_positive_integer() {
        let seed = [1u8; 32];
        for first in [0u8, 0x80, 0xff, 1] {
            let der = self_signed_ed25519(&seed, "x", [first, 9, 9, 9, 9, 9, 9, 9], 0, NO_EXPIRY);
            assert!(parse_ed25519_certificate(&der).is_ok());
            let pos = der.windows(2).position(|w| w == [0x02, 0x08]).unwrap();
            assert!(der[pos + 2] >= 1 && der[pos + 2] < 0x80);
        }
    }

    #[test]
    fn every_truncation_and_trailing_byte_is_rejected_without_panic() {
        let (der, _) = cert();
        for n in 0..der.len() {
            assert!(parse_ed25519_certificate(&der[..n]).is_err(), "prefix {n}");
        }
        let mut t = der.clone();
        t.push(0);
        assert_eq!(parse_ed25519_certificate(&t).err(), Some(X509Error::Der));
    }

    #[test]
    fn der_length_strictness() {
        let mut d = Der::new(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]);
        assert!(d.read().is_err(), "long form for a short length");
        let mut d = Der::new(&[0x30, 0x82, 0x00, 0x90]);
        assert!(d.read().is_err(), "leading zero length byte / truncated");
        let mut d = Der::new(&[0x30, 0x80, 0x00, 0x00]);
        assert!(d.read().is_err(), "indefinite length");
        let mut d = Der::new(&[0x1f, 0x01, 0x00]);
        assert!(d.read().is_err(), "high tag number");
        let mut d = Der::new(&[0x30, 0x84, 0, 0, 0, 1, 0]);
        assert!(d.read().is_err(), "four length bytes");
        let mut d = Der::new(&[0x04, 0x03, 1, 2]);
        assert!(d.read().is_err(), "length beyond the buffer");
        let mut d = Der::new(&[0x04, 0x81, 0x80]);
        assert!(d.read().is_err(), "claims 128 bytes, has none");
    }

    #[test]
    fn mutated_certificates_never_panic() {
        let (der, _) = cert();
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..30_000 {
            let mut m = der.clone();
            for _ in 0..(1 + next() % 4) {
                let i = (next() as usize) % m.len();
                m[i] = next() as u8;
            }
            if next() % 4 == 0 {
                m.truncate((next() as usize) % m.len());
            }
            let _ = parse_ed25519_certificate(&m); // must return, never panic or hang
        }
    }

    #[test]
    fn non_ed25519_material_is_not_accepted() {
        let (der, _) = cert();
        // the Ed25519 OID (1.3.101.112) occurs three times: TBS.signature, SPKI algorithm, outer signatureAlgorithm
        let needle = [0x06u8, 0x03, 0x2b, 0x65, 0x70];
        let spots: Vec<usize> = der
            .windows(5)
            .enumerate()
            .filter(|(_, w)| *w == needle)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(spots.len(), 3);
        for (n, &at) in spots.iter().enumerate() {
            let mut bad = der.clone();
            bad[at + 4] = 0x71; // 1.3.101.113 (Ed448): structurally valid, wrong algorithm
            assert_eq!(
                parse_ed25519_certificate(&bad).err(),
                Some(X509Error::NotEd25519),
                "OID occurrence {n}"
            );
        }
        // wrong key length inside the BIT STRING
        let mut short = der.clone();
        let bs = short
            .windows(3)
            .position(|w| w == [0x03, 0x21, 0x00])
            .unwrap();
        short[bs + 1] = 0x20;
        assert!(parse_ed25519_certificate(&short).is_err());
    }

    #[test]
    fn pkcs8_roundtrip_and_strictness() {
        let seed = [9u8; 32];
        let der = pkcs8_ed25519_encode(&seed);
        assert_eq!(der.len(), 48);
        assert_eq!(hex(&der[..16]), "302e020100300506032b657004220420");
        assert_eq!(pkcs8_ed25519_decode(&der).unwrap(), seed);
        assert!(pkcs8_ed25519_decode(&der[..47]).is_err());
        let mut bad = der.clone();
        bad[11] = 0x71;
        assert_eq!(pkcs8_ed25519_decode(&bad), Err(X509Error::NotEd25519));
        assert!(pkcs8_ed25519_decode(&[]).is_err());
    }
}
