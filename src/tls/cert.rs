//! X.509 certificate parsing and server-certificate path validation.
//!
//! Scope (a deliberately small, fail-closed subset of RFC 5280 / RFC 6125 / RFC 8446 4.4.2.2):
//!  * strict DER (definite minimal lengths, single-byte tags, no trailing data, no duplicate extensions),
//!  * keys: ECDSA P-256 / P-384, RSA (>= 2048 bits), Ed25519,
//!  * certificate signatures: ecdsa-with-SHA256/384, sha256/384/512WithRSAEncryption, Ed25519
//!    (SHA-1 and MD5 are never accepted),
//!  * path building over the presented intermediates (any order, cross-signs tried), pathLenConstraint,
//!    basicConstraints, keyUsage, extendedKeyUsage, validity at a caller-supplied time,
//!  * server identity from subjectAltName only (dNSName with RFC 6125 left-most-label wildcards, iPAddress);
//!    the subject CN is NEVER used.
//!
//! Not implemented, and rejected rather than ignored: nameConstraints (any certificate that carries one),
//! unknown critical extensions, RSA-PSS certificate signatures, revocation (CRL/OCSP: not checked at all).
//! Trust anchors contribute their subject name, public key and nameConstraints (dNSName / iPAddress subtrees, applied to the end-entity
//! certificate's subjectAltName; no validity check), the webpki model plus anchor name constraints. Names are compared as exact DER bytes, with no normalisation.
//! Parsing a certificate never makes it trusted: only `verify_server_chain` does.

use super::ed25519;
use super::handshake::{
    SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384, SIG_ED25519, SIG_RSA_PSS_RSAE_SHA256,
    SIG_RSA_PSS_RSAE_SHA384, SIG_RSA_PSS_RSAE_SHA512,
};
use crate::crypto::nist::Curve;
use crate::crypto::{rsa, sha2};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    Malformed(&'static str),
    UnsupportedVersion,
    UnsupportedSignatureAlgorithm,
    UnsupportedPublicKey(&'static str),
    UnsupportedCriticalExtension,
    UnsupportedNameConstraints,
    WeakKey,
    Expired,
    NotYetValid,
    UnknownIssuer,
    BadSignature,
    NotACa,
    LeafIsCa,
    PathLenExceeded,
    KeyUsage,
    ExtendedKeyUsage,
    NameMismatch,
    /// A name of the end-entity certificate is outside the trust anchor's permitted name subtrees, or inside an excluded one.
    NameConstraintViolation,
    InvalidName,
    EmptyChain,
    TooManyCertificates,
    Revoked,
    RevocationStatusUnknown,
    /// An OCSP staple was required (policy or the certificate's must-staple feature) and none valid was given.
    OcspStapleRequired,
}

impl CertError {
    /// The TLS alert (RFC 8446 section 6.2) that best describes this failure.
    pub fn alert(&self) -> u8 {
        match self {
            CertError::UnsupportedVersion
            | CertError::UnsupportedSignatureAlgorithm
            | CertError::UnsupportedPublicKey(_)
            | CertError::UnsupportedCriticalExtension
            | CertError::UnsupportedNameConstraints => 43, // unsupported_certificate
            CertError::Expired | CertError::NotYetValid => 45, // certificate_expired
            CertError::UnknownIssuer => 48,                    // unknown_ca
            CertError::Revoked => 44,                          // certificate_revoked
            _ => 42,                                           // bad_certificate
        }
    }
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertError::Malformed(w) => write!(f, "malformed certificate: {w}"),
            CertError::UnsupportedPublicKey(w) => write!(f, "unsupported public key: {w}"),
            other => f.write_str(match other {
                CertError::UnsupportedVersion => "unsupported certificate version",
                CertError::UnsupportedSignatureAlgorithm => "unsupported signature algorithm",
                CertError::UnsupportedCriticalExtension => "unsupported critical extension",
                CertError::UnsupportedNameConstraints => "nameConstraints are not supported",
                CertError::WeakKey => "public key too weak",
                CertError::Expired => "certificate expired",
                CertError::NotYetValid => "certificate not yet valid",
                CertError::UnknownIssuer => "unknown issuer",
                CertError::BadSignature => "invalid certificate signature",
                CertError::NotACa => "issuer is not a CA",
                CertError::LeafIsCa => "end-entity certificate is a CA",
                CertError::PathLenExceeded => "path length constraint exceeded",
                CertError::KeyUsage => "key usage does not permit this use",
                CertError::ExtendedKeyUsage => {
                    "extended key usage does not permit this kind of authentication"
                }
                CertError::NameMismatch => "certificate is not valid for this name",
                CertError::NameConstraintViolation => "a certificate name violates the trust anchor's name constraints",
                CertError::InvalidName => "invalid server name",
                CertError::EmptyChain => "empty certificate chain",
                CertError::TooManyCertificates => "too many certificates in chain",
                CertError::Revoked => "certificate has been revoked",
                CertError::OcspStapleRequired => "a valid OCSP staple is required and was not provided",
                CertError::RevocationStatusUnknown => "revocation status unknown and the policy requires it",
                _ => unreachable!(),
            }),
        }
    }
}
impl std::error::Error for CertError {}

type Res<T> = Result<T, CertError>;

mod crl;
mod ocsp;
pub use crl::{Revocation, UnknownStatus};
pub use ocsp::{OcspStatus, MAX_OCSP_BYTES};

fn bad<T>(why: &'static str) -> Res<T> {
    Err(CertError::Malformed(why))
}

// ---------------------------------------------------------------------------------------------
// DER reader
// ---------------------------------------------------------------------------------------------

pub(crate) const T_BOOL: u8 = 0x01;
pub(crate) const T_INT: u8 = 0x02;
pub(crate) const T_BITS: u8 = 0x03;
pub(crate) const T_OCTS: u8 = 0x04;
pub(crate) const T_NULL: u8 = 0x05;
pub(crate) const T_OID: u8 = 0x06;
const T_UTC: u8 = 0x17;
const T_GEN: u8 = 0x18;
pub(crate) const T_SEQ: u8 = 0x30;
pub(crate) const T_CTX0: u8 = 0xa0;
const T_CTX3: u8 = 0xa3;

pub(crate) struct Der<'a> {
    b: &'a [u8],
}

impl<'a> Der<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Der { b }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
    pub(crate) fn peek(&self) -> Option<u8> {
        self.b.first().copied()
    }
    /// Reads one TLV and returns (tag, content, whole TLV bytes).
    pub(crate) fn read(&mut self) -> Res<(u8, &'a [u8], &'a [u8])> {
        let b = self.b;
        if b.len() < 2 {
            return bad("truncated TLV");
        }
        let tag = b[0];
        if tag & 0x1f == 0x1f {
            return bad("multi-byte tag");
        }
        let (len, hdr) = match b[1] {
            n if n < 0x80 => (n as usize, 2usize),
            0x80 => return bad("indefinite length"),
            n => {
                let k = (n & 0x7f) as usize;
                if k > 4 || b.len() < 2 + k {
                    return bad("bad length");
                }
                if b[2] == 0 {
                    return bad("non-minimal length");
                }
                let mut l = 0usize;
                for &x in &b[2..2 + k] {
                    l = (l << 8) | x as usize;
                }
                if l < 0x80 {
                    return bad("non-minimal length");
                }
                (l, 2 + k)
            }
        };
        let end = match hdr.checked_add(len) {
            Some(e) if e <= b.len() => e,
            _ => return bad("length exceeds input"),
        };
        self.b = &b[end..];
        Ok((tag, &b[hdr..end], &b[..end]))
    }
    /// (content, whole TLV)
    pub(crate) fn expect(&mut self, tag: u8) -> Res<(&'a [u8], &'a [u8])> {
        let (t, c, raw) = self.read()?;
        if t != tag {
            return bad("unexpected tag");
        }
        Ok((c, raw))
    }
    pub(crate) fn opt(&mut self, tag: u8) -> Res<Option<(&'a [u8], &'a [u8])>> {
        if self.peek() == Some(tag) {
            Ok(Some(self.expect(tag)?))
        } else {
            Ok(None)
        }
    }
    pub(crate) fn finish(&self) -> Res<()> {
        if self.b.is_empty() {
            Ok(())
        } else {
            bad("trailing data")
        }
    }
}

/// INTEGER content -> big-endian magnitude (non-negative, minimally encoded, leading 0 pad removed).
pub(crate) fn uint(c: &[u8]) -> Res<&[u8]> {
    if c.is_empty() {
        return bad("empty INTEGER");
    }
    if c[0] & 0x80 != 0 {
        return bad("negative INTEGER");
    }
    if c.len() > 1 && c[0] == 0 && c[1] & 0x80 == 0 {
        return bad("non-minimal INTEGER");
    }
    Ok(if c.len() > 1 && c[0] == 0 { &c[1..] } else { c })
}

/// BIT STRING content -> bytes, requiring zero unused bits (all uses in this module are whole octets).
pub(crate) fn octet_bits(c: &[u8]) -> Res<&[u8]> {
    match c.split_first() {
        Some((0, rest)) => Ok(rest),
        _ => bad("BIT STRING with unused bits"),
    }
}

fn boolean(c: &[u8]) -> Res<bool> {
    match c {
        [0xff] => Ok(true),
        _ => bad("BOOLEAN must be DER TRUE (0xff) when present"),
    }
}

// ---------------------------------------------------------------------------------------------
// time
// ---------------------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ), UTC only. Result clamps to 0 before 1970.
fn parse_time(tag: u8, c: &[u8]) -> Res<u64> {
    let (ndig, utc) = match tag {
        T_UTC => (12usize, true),
        T_GEN => (14usize, false),
        _ => return bad("time has an unexpected tag"),
    };
    if c.len() != ndig + 1 || c[ndig] != b'Z' || !c[..ndig].iter().all(u8::is_ascii_digit) {
        return bad("malformed time");
    }
    let n = |i: usize, l: usize| -> i64 {
        c[i..i + l]
            .iter()
            .fold(0i64, |a, &d| a * 10 + (d - b'0') as i64)
    };
    let (year, o) = if utc {
        let yy = n(0, 2);
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
    } else {
        (n(0, 4), 4)
    };
    let (mo, d, h, mi, s) = (n(o, 2), n(o + 2, 2), n(o + 4, 2), n(o + 6, 2), n(o + 8, 2));
    let dim = [
        31,
        if is_leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo) || d < 1 || d > dim[(mo - 1) as usize] || h > 23 || mi > 59 || s > 59
    {
        return bad("time field out of range");
    }
    let secs = days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + s;
    Ok(secs.max(0) as u64)
}

/// Verifies a TLS 1.3 CertificateVerify `sig` over `content` (RFC 8446 section 4.4.3) made with the
/// end-entity certificate key. Unlike certificate signatures, the scheme fixes the curve and hash:
/// `ecdsa_secp256r1_sha256` needs a P-256 key, `ecdsa_secp384r1_sha384` a P-384 key, `ed25519` an
/// Ed25519 key, and `rsa_pss_rsae_*` an rsaEncryption key (salt length = digest length). Any other
/// pairing is `false`; RSASSA-PKCS1-v1_5 is never valid here, nor are the `rsa_pss_pss_*` schemes.
pub fn verify_tls13_signature(
    key: &PublicKey<'_>,
    scheme: u16,
    content: &[u8],
    sig: &[u8],
) -> bool {
    match (scheme, key) {
        (SIG_ECDSA_SECP256R1_SHA256, PublicKey::EcP256(_)) => {
            verify_signature(SigAlg::EcdsaSha256, key, content, sig)
        }
        (SIG_ECDSA_SECP384R1_SHA384, PublicKey::EcP384(_)) => {
            verify_signature(SigAlg::EcdsaSha384, key, content, sig)
        }
        (SIG_ED25519, PublicKey::Ed25519(_)) => {
            verify_signature(SigAlg::Ed25519, key, content, sig)
        }
        (SIG_RSA_PSS_RSAE_SHA256, PublicKey::Rsa { n, e }) => {
            rsa::verify_pss(n, e, rsa::Hash::Sha256, content, sig, 32)
        }
        (SIG_RSA_PSS_RSAE_SHA384, PublicKey::Rsa { n, e }) => {
            rsa::verify_pss(n, e, rsa::Hash::Sha384, content, sig, 48)
        }
        (SIG_RSA_PSS_RSAE_SHA512, PublicKey::Rsa { n, e }) => {
            rsa::verify_pss(n, e, rsa::Hash::Sha512, content, sig, 64)
        }
        _ => false,
    }
}

/// Whether `host` is an IPv4/IPv6 literal (which must not be sent as SNI, RFC 6066 section 3).
pub fn host_is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// Checks that `host` is a usable server name (bare A-label DNS name or IP literal).
pub fn validate_host(host: &str) -> Result<(), CertError> {
    parse_host(host).map(|_| ())
}

/// The public key of a DER certificate, WITHOUT validating its extensions or anything else: only for
/// matching a server's own private key to its own certificate. Never use it to decide trust.
pub fn parse_public_key(der: &[u8]) -> Res<PublicKey<'_>> {
    let mut top = Der::new(der);
    let (cert, _) = top.expect(T_SEQ)?;
    top.finish()?;
    let (tbs_content, _) = Der::new(cert).expect(T_SEQ)?;
    parse_spki(parse_tbs(tbs_content)?.spki)
}

/// The key of a DER `SubjectPublicKeyInfo` (the whole SEQUENCE), as found in a delegated credential (RFC 9345).
pub fn parse_spki_der(der: &[u8]) -> Res<PublicKey<'_>> {
    let mut top = Der::new(der);
    let (content, _) = top.expect(T_SEQ)?;
    top.finish()?;
    parse_spki(content)
}

/// Seconds since the Unix epoch according to the system clock.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// OIDs (content octets)
// ---------------------------------------------------------------------------------------------

pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub(crate) const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub(crate) const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
pub(crate) const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
pub(crate) const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

const OID_OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
/// DelegationUsage (RFC 9345 section 4.2), 1.3.6.1.4.1.44363.44: the CA allows this certificate to issue delegated credentials.
const OID_DELEGATION_USAGE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xda, 0x4b, 0x2c];
const OID_TLS_FEATURE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18];
const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_CRL_DP: &[u8] = &[0x55, 0x1d, 0x1f];
const OID_CERT_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
const OID_SCT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_ANY_EKU: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

pub const KU_DIGITAL_SIGNATURE: u16 = 0x8000; // bit 0
pub const KU_KEY_CERT_SIGN: u16 = 0x0400; // bit 5

/// Smallest RSA modulus accepted for certificates.
pub const MIN_RSA_BITS: usize = 2048;

// ---------------------------------------------------------------------------------------------
// keys and signature algorithms
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    EcdsaSha256,
    EcdsaSha384,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
    Ed25519,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKey<'a> {
    /// Uncompressed SEC1 point (65 bytes)
    EcP256(&'a [u8]),
    /// Uncompressed SEC1 point (97 bytes)
    EcP384(&'a [u8]),
    Rsa {
        n: &'a [u8],
        e: &'a [u8],
    },
    Ed25519([u8; 32]),
}

/// AlgorithmIdentifier content -> (OID, optional parameters (tag, content)).
pub(crate) type AlgParams<'a> = Option<(u8, &'a [u8])>;

pub(crate) fn alg_id(content: &[u8]) -> Res<(&[u8], AlgParams<'_>)> {
    let mut d = Der::new(content);
    let (oid, _) = d.expect(T_OID)?;
    let params = if d.is_empty() {
        None
    } else {
        let (t, c, _) = d.read()?;
        Some((t, c))
    };
    d.finish()?;
    Ok((oid, params))
}

fn parse_sig_alg(content: &[u8]) -> Res<SigAlg> {
    let (oid, params) = alg_id(content)?;
    let null_ok = matches!(params, Some((T_NULL, [])));
    match oid {
        o if o == OID_ECDSA_SHA256 && params.is_none() => Ok(SigAlg::EcdsaSha256),
        o if o == OID_ECDSA_SHA384 && params.is_none() => Ok(SigAlg::EcdsaSha384),
        o if o == OID_RSA_SHA256 && null_ok => Ok(SigAlg::RsaPkcs1Sha256),
        o if o == OID_RSA_SHA384 && null_ok => Ok(SigAlg::RsaPkcs1Sha384),
        o if o == OID_RSA_SHA512 && null_ok => Ok(SigAlg::RsaPkcs1Sha512),
        o if o == OID_ED25519 && params.is_none() => Ok(SigAlg::Ed25519),
        _ => Err(CertError::UnsupportedSignatureAlgorithm),
    }
}

/// SubjectPublicKeyInfo content -> the subjectPublicKey bits.
fn spki_key_bits(content: &[u8]) -> Res<&[u8]> {
    let mut d = Der::new(content);
    d.expect(T_SEQ)?;
    let (bits, _) = d.expect(T_BITS)?;
    d.finish()?;
    octet_bits(bits)
}

/// SubjectPublicKeyInfo content -> key.
fn parse_spki(content: &[u8]) -> Res<PublicKey<'_>> {
    let mut d = Der::new(content);
    let (alg, _) = d.expect(T_SEQ)?;
    let (bits, _) = d.expect(T_BITS)?;
    d.finish()?;
    let key = octet_bits(bits)?;
    let (oid, params) = alg_id(alg)?;
    if oid == OID_EC_PUBLIC_KEY {
        let curve_oid = match params {
            Some((T_OID, c)) => c,
            _ => {
                return Err(CertError::UnsupportedPublicKey(
                    "EC parameters must be a named curve",
                ))
            }
        };
        if curve_oid == OID_P256 && key.len() == 65 && key[0] == 4 {
            Ok(PublicKey::EcP256(key))
        } else if curve_oid == OID_P384 && key.len() == 97 && key[0] == 4 {
            Ok(PublicKey::EcP384(key))
        } else {
            Err(CertError::UnsupportedPublicKey(
                "EC curve (only P-256 and P-384) or point encoding",
            ))
        }
    } else if oid == OID_RSA {
        if !matches!(params, Some((T_NULL, []))) {
            return bad("rsaEncryption parameters must be NULL");
        }
        let mut k = Der::new(key);
        let (rsa_seq, _) = k.expect(T_SEQ)?;
        k.finish()?;
        let mut r = Der::new(rsa_seq);
        let n = uint(r.expect(T_INT)?.0)?;
        let e = uint(r.expect(T_INT)?.0)?;
        r.finish()?;
        let bits = n.len() * 8 - n[0].leading_zeros() as usize;
        if bits < MIN_RSA_BITS {
            return Err(CertError::WeakKey);
        }
        // a modest public exponent: odd, >= 3, at most 32 bits (also bounds verification cost)
        if e.len() > 4 || e[e.len() - 1] & 1 == 0 || (e.len() == 1 && e[0] < 3) {
            return Err(CertError::UnsupportedPublicKey("RSA public exponent"));
        }
        Ok(PublicKey::Rsa { n, e })
    } else if oid == OID_ED25519 && params.is_none() {
        let k: [u8; 32] = key
            .try_into()
            .map_err(|_| CertError::Malformed("Ed25519 key length"))?;
        Ok(PublicKey::Ed25519(k))
    } else {
        Err(CertError::UnsupportedPublicKey("algorithm"))
    }
}

/// ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } -> (r, s) magnitudes.
fn parse_ecdsa_sig(sig: &[u8]) -> Res<(&[u8], &[u8])> {
    let mut d = Der::new(sig);
    let (seq, _) = d.expect(T_SEQ)?;
    d.finish()?;
    let mut s = Der::new(seq);
    let r = uint(s.expect(T_INT)?.0)?;
    let sv = uint(s.expect(T_INT)?.0)?;
    s.finish()?;
    Ok((r, sv))
}

/// Verifies `sig` over `msg` (the certificate's DER TBSCertificate) with `key`.
fn verify_signature(alg: SigAlg, key: &PublicKey<'_>, msg: &[u8], sig: &[u8]) -> bool {
    match (alg, key) {
        (
            SigAlg::EcdsaSha256 | SigAlg::EcdsaSha384,
            PublicKey::EcP256(q) | PublicKey::EcP384(q),
        ) => {
            let curve = match key {
                PublicKey::EcP256(_) => "nistp256",
                _ => "nistp384",
            };
            let Some(curve) = Curve::by_name(curve) else {
                return false;
            };
            let Ok((r, s)) = parse_ecdsa_sig(sig) else {
                return false;
            };
            let digest: Vec<u8> = if alg == SigAlg::EcdsaSha256 {
                sha2::sha256(msg).to_vec()
            } else {
                sha2::sha384(msg).to_vec()
            };
            curve.ecdsa_verify(q, &digest, r, s)
        }
        (SigAlg::RsaPkcs1Sha256, PublicKey::Rsa { n, e }) => {
            rsa::verify(n, e, rsa::Hash::Sha256, msg, sig)
        }
        (SigAlg::RsaPkcs1Sha384, PublicKey::Rsa { n, e }) => {
            rsa::verify(n, e, rsa::Hash::Sha384, msg, sig)
        }
        (SigAlg::RsaPkcs1Sha512, PublicKey::Rsa { n, e }) => {
            rsa::verify(n, e, rsa::Hash::Sha512, msg, sig)
        }
        (SigAlg::Ed25519, PublicKey::Ed25519(pk)) => {
            let Ok(sig) = <&[u8; 64]>::try_from(sig) else {
                return false;
            };
            ed25519::verify(pk, msg, sig)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// certificate
// ---------------------------------------------------------------------------------------------

/// The fields of a TBSCertificate that do not depend on extensions.
struct Tbs<'a> {
    version: u8, // 1, 2 or 3
    serial: &'a [u8],
    sig_alg_raw: &'a [u8],
    issuer: &'a [u8],
    not_before: u64,
    not_after: u64,
    subject: &'a [u8],
    spki: &'a [u8], // content of the SubjectPublicKeyInfo SEQUENCE
    extensions: Option<&'a [u8]>,
}

fn parse_tbs(tbs_content: &[u8]) -> Res<Tbs<'_>> {
    let mut d = Der::new(tbs_content);
    let version = match d.opt(T_CTX0)? {
        Some((c, _)) => {
            let mut v = Der::new(c);
            let (n, _) = v.expect(T_INT)?;
            v.finish()?;
            match n {
                [0] => 1,
                [1] => 2,
                [2] => 3,
                _ => return Err(CertError::UnsupportedVersion),
            }
        }
        None => 1,
    };
    let (serial, _) = d.expect(T_INT)?;
    if serial.is_empty() || serial.len() > 21 {
        return bad("serial number size");
    }
    let (_, sig_alg_raw) = d.expect(T_SEQ)?;
    let (_, issuer) = d.expect(T_SEQ)?;
    let (validity, _) = d.expect(T_SEQ)?;
    let mut v = Der::new(validity);
    let (nb_tag, nb, _) = v.read()?;
    let (na_tag, na, _) = v.read()?;
    v.finish()?;
    let (not_before, not_after) = (parse_time(nb_tag, nb)?, parse_time(na_tag, na)?);
    let (_, subject) = d.expect(T_SEQ)?;
    let (spki, _) = d.expect(T_SEQ)?;
    if version >= 2 {
        // issuerUniqueID [1], subjectUniqueID [2]: legal but ignored
        d.opt(0x81)?;
        d.opt(0x82)?;
    }
    let extensions = match d.opt(T_CTX3)? {
        Some((c, _)) => {
            if version != 3 {
                return bad("extensions in a pre-v3 certificate");
            }
            let mut e = Der::new(c);
            let (seq, _) = e.expect(T_SEQ)?;
            e.finish()?;
            Some(seq)
        }
        None => None,
    };
    d.finish()?;
    Ok(Tbs {
        version,
        serial,
        sig_alg_raw,
        issuer,
        not_before,
        not_after,
        subject,
        spki,
        extensions,
    })
}

#[derive(Debug, Clone)]
pub struct Certificate<'a> {
    pub version: u8,
    tbs: &'a [u8],
    pub sig_alg: SigAlg,
    signature: &'a [u8],
    /// Issuer / subject Name, whole DER TLV.
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: u64,
    pub not_after: u64,
    pub key: PublicKey<'a>,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub basic_constraints: bool,
    pub key_usage: Option<u16>,
    /// None when there is no extendedKeyUsage extension.
    pub eku_allows_server_auth: Option<bool>,
    /// Likewise for TLS client authentication (`id-kp-clientAuth`).
    pub eku_allows_client_auth: Option<bool>,
    pub san_dns: Vec<&'a [u8]>,
    pub san_ip: Vec<&'a [u8]>,
    pub has_name_constraints: bool,
    /// Serial number content octets (DER INTEGER body).
    pub serial: &'a [u8],
    /// The subjectPublicKey BIT STRING contents (what an OCSP issuerKeyHash covers).
    pub key_bits: &'a [u8],
    /// The TLS Feature extension (RFC 7633) lists status_request: the CA says this certificate must be stapled.
    pub must_staple: bool,
    /// The DelegationUsage extension (RFC 9345) is present: the certificate may sign delegated credentials.
    pub delegation_usage: bool,
    /// None when there is no extendedKeyUsage extension; else whether id-kp-OCSPSigning is listed.
    pub eku_ocsp_signing: Option<bool>,
    /// CRL distribution point URIs (fullName, uniformResourceIdentifier) from the certificate, if any.
    pub crl_uris: Vec<&'a [u8]>,
}

impl<'a> Certificate<'a> {
    pub fn parse(der: &'a [u8]) -> Res<Certificate<'a>> {
        let mut top = Der::new(der);
        let (cert, _) = top.expect(T_SEQ)?;
        top.finish()?;
        let mut c = Der::new(cert);
        let (tbs_content, tbs_raw) = c.expect(T_SEQ)?;
        let (outer_alg, outer_alg_raw) = c.expect(T_SEQ)?;
        let (sig_bits, _) = c.expect(T_BITS)?;
        c.finish()?;
        let signature = octet_bits(sig_bits)?;

        let tbs = parse_tbs(tbs_content)?;
        // RFC 5280 4.1.1.2: the two signatureAlgorithm fields must be identical.
        if tbs.sig_alg_raw != outer_alg_raw {
            return bad("signatureAlgorithm mismatch between TBSCertificate and Certificate");
        }
        let sig_alg = parse_sig_alg(outer_alg)?;
        let key = parse_spki(tbs.spki)?;

        let mut cert = Certificate {
            version: tbs.version,
            tbs: tbs_raw,
            sig_alg,
            signature,
            issuer: tbs.issuer,
            subject: tbs.subject,
            not_before: tbs.not_before,
            not_after: tbs.not_after,
            key,
            is_ca: false,
            path_len: None,
            basic_constraints: false,
            key_usage: None,
            eku_allows_server_auth: None,
            eku_allows_client_auth: None,
            san_dns: Vec::new(),
            san_ip: Vec::new(),
            has_name_constraints: false,
            serial: tbs.serial,
            key_bits: spki_key_bits(tbs.spki)?,
            must_staple: false,
            delegation_usage: false,
            eku_ocsp_signing: None,
            crl_uris: Vec::new(),
        };
        if let Some(exts) = tbs.extensions {
            cert.parse_extensions(exts)?;
        }
        Ok(cert)
    }

    fn parse_extensions(&mut self, exts: &'a [u8]) -> Res<()> {
        let mut d = Der::new(exts);
        let mut seen: Vec<&[u8]> = Vec::new();
        if d.is_empty() {
            return bad("empty extensions SEQUENCE");
        }
        while !d.is_empty() {
            let (ext, _) = d.expect(T_SEQ)?;
            let mut e = Der::new(ext);
            let (oid, _) = e.expect(T_OID)?;
            let critical = match e.opt(T_BOOL)? {
                Some((c, _)) => boolean(c)?,
                None => false,
            };
            let (value, _) = e.expect(T_OCTS)?;
            e.finish()?;
            if seen.contains(&oid) {
                return bad("duplicate extension");
            }
            seen.push(oid);
            match oid {
                o if o == OID_BASIC_CONSTRAINTS => {
                    let mut v = Der::new(value);
                    let (seq, _) = v.expect(T_SEQ)?;
                    v.finish()?;
                    let mut b = Der::new(seq);
                    let ca = match b.opt(T_BOOL)? {
                        Some((c, _)) => boolean(c)?,
                        None => false,
                    };
                    let path_len = match b.opt(T_INT)? {
                        Some((c, _)) => {
                            let m = uint(c)?;
                            if m.len() > 4 {
                                return bad("pathLenConstraint too large");
                            }
                            Some(m.iter().fold(0u32, |a, &x| (a << 8) | x as u32))
                        }
                        None => None,
                    };
                    b.finish()?;
                    if path_len.is_some() && !ca {
                        return bad("pathLenConstraint without cA");
                    }
                    self.basic_constraints = true;
                    self.is_ca = ca;
                    self.path_len = path_len;
                }
                o if o == OID_KEY_USAGE => {
                    let mut v = Der::new(value);
                    let (bits, _) = v.expect(T_BITS)?;
                    v.finish()?;
                    let (&unused, rest) = bits
                        .split_first()
                        .ok_or(CertError::Malformed("empty keyUsage"))?;
                    if unused > 7 || rest.is_empty() {
                        return bad("keyUsage BIT STRING");
                    }
                    let hi = rest[0] as u16;
                    let lo = rest.get(1).copied().unwrap_or(0) as u16;
                    self.key_usage = Some((hi << 8) | lo);
                }
                o if o == OID_EKU => {
                    let mut v = Der::new(value);
                    let (seq, _) = v.expect(T_SEQ)?;
                    v.finish()?;
                    let mut s = Der::new(seq);
                    if s.is_empty() {
                        return bad("empty extendedKeyUsage");
                    }
                    let (mut server_ok, mut client_ok, mut ocsp_ok) = (false, false, false);
                    while !s.is_empty() {
                        let (p, _) = s.expect(T_OID)?;
                        server_ok |= p == OID_SERVER_AUTH || p == OID_ANY_EKU;
                        client_ok |= p == OID_CLIENT_AUTH || p == OID_ANY_EKU;
                        ocsp_ok |= p == OID_OCSP_SIGNING;
                    }
                    self.eku_ocsp_signing = Some(ocsp_ok);
                    self.eku_allows_server_auth = Some(server_ok);
                    self.eku_allows_client_auth = Some(client_ok);
                }
                o if o == OID_SAN => {
                    let mut v = Der::new(value);
                    let (seq, _) = v.expect(T_SEQ)?;
                    v.finish()?;
                    let mut s = Der::new(seq);
                    if s.is_empty() {
                        return bad("empty subjectAltName");
                    }
                    while !s.is_empty() {
                        let (tag, c, _) = s.read()?;
                        match tag {
                            0x82 => {
                                // dNSName (IA5String): printable ASCII only, which also rules out embedded NULs
                                if c.is_empty() || !c.iter().all(|b| (0x21..=0x7e).contains(b)) {
                                    return bad("dNSName");
                                }
                                self.san_dns.push(c);
                            }
                            0x87 => {
                                if c.len() != 4 && c.len() != 16 {
                                    return bad("iPAddress length");
                                }
                                self.san_ip.push(c);
                            }
                            _ => {} // other GeneralName forms are irrelevant to server identity
                        }
                    }
                }
                o if o == OID_NAME_CONSTRAINTS => self.has_name_constraints = true,
                o if o == OID_DELEGATION_USAGE => self.delegation_usage = true,
                o if o == OID_TLS_FEATURE => {
                    let mut v = Der::new(value);
                    let (seq, _) = v.expect(T_SEQ)?;
                    v.finish()?;
                    let mut f = Der::new(seq);
                    while !f.is_empty() {
                        let (n, _) = f.expect(T_INT)?;
                        self.must_staple |= n == [5];
                    }
                }
                o if o == OID_CRL_DP => {
                    // only used to match a partitioned CRL; a malformed value just means "no URIs"
                    self.crl_uris = crl_dp_uris(value).unwrap_or_default();
                }
                // known, harmless to ignore even when marked critical
                o if o == OID_SKI
                    || o == OID_AKI
                    || o == OID_AIA
                    || o == OID_SCT
                    || o == OID_CERT_POLICIES => {}
                _ => {
                    if critical {
                        return Err(CertError::UnsupportedCriticalExtension);
                    }
                }
            }
        }
        d.finish()
    }

    /// RFC 6125 server identity check against subjectAltName only. `host` is a bare DNS name in
    /// A-label (ASCII/punycode) form without a trailing dot, or an IPv4/IPv6 literal.
    pub fn verify_hostname(&self, host: &str) -> Res<()> {
        match parse_host(host)? {
            Host::Ip(ip) => {
                let want: Vec<u8> = match ip {
                    IpAddr::V4(a) => a.octets().to_vec(),
                    IpAddr::V6(a) => a.octets().to_vec(),
                };
                if self.san_ip.iter().any(|&s| s == &want[..]) {
                    Ok(())
                } else {
                    Err(CertError::NameMismatch)
                }
            }
            Host::Dns(name) => {
                if self.san_dns.iter().any(|p| dns_name_matches(p, &name)) {
                    Ok(())
                } else {
                    Err(CertError::NameMismatch)
                }
            }
        }
    }

    /// Checks `sig` (a CertificateVerify-style signature is NOT handled here) of this certificate under `issuer`.
    fn signed_by(&self, issuer: &PublicKey<'_>) -> bool {
        verify_signature(self.sig_alg, issuer, self.tbs, self.signature)
    }
}

// ---------------------------------------------------------------------------------------------
// names
// ---------------------------------------------------------------------------------------------

enum Host {
    Ip(IpAddr),
    Dns(String), // lower-cased
}

fn parse_host(host: &str) -> Res<Host> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Host::Ip(ip));
    }
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(CertError::InvalidName);
    }
    for label in host.split('.') {
        let b = label.as_bytes();
        if b.is_empty()
            || b.len() > 63
            || b[0] == b'-'
            || b[b.len() - 1] == b'-'
            || !b
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        {
            return Err(CertError::InvalidName);
        }
    }
    Ok(Host::Dns(host.to_ascii_lowercase()))
}

/// Matches a certificate dNSName `pattern` against a lower-case `host`.
/// A wildcard is only accepted as the ENTIRE left-most label ("*.example.com"), covers exactly one
/// label, and needs at least two labels after it, so "*.com", "f*.example.com" and "*" never match.
pub(crate) fn dns_name_matches(pattern: &[u8], host: &str) -> bool {
    let Ok(p) = std::str::from_utf8(pattern) else {
        return false;
    };
    let p = p.to_ascii_lowercase();
    if let Some(rest) = p.strip_prefix("*.") {
        if rest.contains('*') || !rest.contains('.') || rest.split('.').any(str::is_empty) {
            return false;
        }
        return match host.split_once('.') {
            Some((first, tail)) => !first.is_empty() && tail == rest,
            None => false,
        };
    }
    !p.contains('*') && p == host
}

// ---------------------------------------------------------------------------------------------
// trust store
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TrustAnchor {
    subject: Vec<u8>,
    spki: Vec<u8>, // content of the SubjectPublicKeyInfo SEQUENCE
    /// The anchor's nameConstraints (dNSName and iPAddress subtrees only; other name types cannot match the names this verifier looks at).
    constraints: Option<NameConstraints>,
}

/// Name constraints of a trust anchor, applied to the end-entity certificate's subjectAltName dNSName / iPAddress entries.
#[derive(Debug, Clone, Default)]
struct NameConstraints {
    permitted_dns: Vec<String>,
    excluded_dns: Vec<String>,
    permitted_ip: Vec<(Vec<u8>, Vec<u8>)>, // (address, mask)
    excluded_ip: Vec<(Vec<u8>, Vec<u8>)>,
}

fn dns_in_subtree(name: &str, base: &str) -> bool {
    if base.is_empty() {
        return true;
    }
    if base.starts_with('.') {
        return name.ends_with(base);
    }
    name == base || (name.len() > base.len() && name.ends_with(base) && name.as_bytes()[name.len() - base.len() - 1] == b'.')
}

fn ip_in_subtree(ip: &[u8], (addr, mask): &(Vec<u8>, Vec<u8>)) -> bool {
    ip.len() == addr.len() && ip.iter().zip(addr).zip(mask).all(|((i, a), m)| i & m == a & m)
}

impl NameConstraints {
    fn parse(value: &[u8]) -> Res<NameConstraints> {
        let mut v = Der::new(value);
        let (seq, _) = v.expect(T_SEQ)?;
        v.finish()?;
        let mut d = Der::new(seq);
        let mut nc = NameConstraints::default();
        if d.is_empty() {
            return Err(CertError::Malformed("empty nameConstraints"));
        }
        while !d.is_empty() {
            let (tag, subtrees, _) = d.read()?;
            let permitted = match tag {
                0xa0 => true,
                0xa1 => false,
                _ => return Err(CertError::Malformed("nameConstraints")),
            };
            let mut st = Der::new(subtrees);
            if st.is_empty() {
                return Err(CertError::Malformed("empty GeneralSubtrees"));
            }
            while !st.is_empty() {
                let (sub, _) = st.expect(T_SEQ)?;
                let mut g = Der::new(sub);
                let (gt, base, _) = g.read()?;
                if !g.is_empty() {
                    // minimum / maximum: RFC 5280 requires minimum 0 and no maximum; anything else is refused (fail closed)
                    return Err(CertError::UnsupportedNameConstraints);
                }
                match gt {
                    0x82 => {
                        if !base.is_ascii() {
                            return Err(CertError::Malformed("non-ASCII dNSName constraint"));
                        }
                        let b = String::from_utf8_lossy(base).to_ascii_lowercase();
                        if permitted { nc.permitted_dns.push(b) } else { nc.excluded_dns.push(b) }
                    }
                    0x87 => {
                        let n = base.len();
                        if n != 8 && n != 32 {
                            return Err(CertError::Malformed("iPAddress constraint length"));
                        }
                        let (addr, mask) = base.split_at(n / 2);
                        // the mask must be contiguous ones then zeros
                        let mut seen_zero = false;
                        for m in mask {
                            for bit in (0..8).rev() {
                                let one = (m >> bit) & 1 == 1;
                                if one && seen_zero {
                                    return Err(CertError::Malformed("non-contiguous iPAddress mask"));
                                }
                                if !one {
                                    seen_zero = true;
                                }
                            }
                        }
                        let e = (addr.to_vec(), mask.to_vec());
                        if permitted { nc.permitted_ip.push(e) } else { nc.excluded_ip.push(e) }
                    }
                    _ => {} // rfc822Name, URI, directoryName ...: cannot match a dNSName or iPAddress
                }
            }
        }
        Ok(nc)
    }

    fn check(&self, san_dns: &[&[u8]], san_ip: &[&[u8]]) -> Res<()> {
        for raw in san_dns {
            let Ok(name) = std::str::from_utf8(raw) else { return Err(CertError::NameConstraintViolation) };
            let name = name.to_ascii_lowercase();
            // a wildcard stands for every name one label below `rest`
            let wild = name.strip_prefix("*.");
            if self.excluded_dns.iter().any(|b| {
                dns_in_subtree(&name, b) || wild.map_or(false, |rest| b.as_str() == rest || dns_in_subtree(b, rest) && b != rest && !b.is_empty())
            }) {
                return Err(CertError::NameConstraintViolation);
            }
            if !self.permitted_dns.is_empty() && !self.permitted_dns.iter().any(|b| dns_in_subtree(&name, b)) {
                return Err(CertError::NameConstraintViolation);
            }
        }
        for ip in san_ip {
            if self.excluded_ip.iter().any(|c| ip_in_subtree(ip, c)) {
                return Err(CertError::NameConstraintViolation);
            }
            if !self.permitted_ip.is_empty() && !self.permitted_ip.iter().any(|c| ip_in_subtree(ip, c)) {
                return Err(CertError::NameConstraintViolation);
            }
        }
        Ok(())
    }
}

/// The nameConstraints extension of a (trust anchor) certificate's extensions, if it has one.
fn anchor_name_constraints(exts: Option<&[u8]>) -> Res<Option<NameConstraints>> {
    let Some(exts) = exts else { return Ok(None) };
    let mut d = Der::new(exts);
    while !d.is_empty() {
        let (ext, _) = d.expect(T_SEQ)?;
        let mut e = Der::new(ext);
        let (oid, _) = e.expect(T_OID)?;
        if e.opt(T_BOOL)?.is_some() {}
        let (value, _) = e.expect(T_OCTS)?;
        if oid == OID_NAME_CONSTRAINTS {
            return Ok(Some(NameConstraints::parse(value)?));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    anchors: Vec<TrustAnchor>,
}

impl TrustStore {
    pub fn new() -> Self {
        TrustStore::default()
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// The subject names (DER `Name`) of the trust anchors, e.g. for a CertificateRequest's
    /// `certificate_authorities` hint.
    pub fn subjects(&self) -> Vec<&[u8]> {
        self.anchors.iter().map(|a| a.subject.as_slice()).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Adds a trust anchor from a DER certificate. Its subject name, public key and (since Step 213) nameConstraints are used; its validity and
    /// other extensions are not. An anchor whose nameConstraints are malformed or use a form this verifier refuses (minimum/maximum) is NOT added.
    pub fn add_der(&mut self, der: &[u8]) -> Res<()> {
        let mut top = Der::new(der);
        let (cert, _) = top.expect(T_SEQ)?;
        top.finish()?;
        let (tbs_content, _) = Der::new(cert).expect(T_SEQ)?;
        let tbs = parse_tbs(tbs_content)?;
        parse_spki(tbs.spki)?; // must be a key type we can actually use
        let constraints = anchor_name_constraints(tbs.extensions)?;
        self.anchors.push(TrustAnchor {
            subject: tbs.subject.to_vec(),
            spki: tbs.spki.to_vec(),
            constraints,
        });
        Ok(())
    }

    /// Adds every `CERTIFICATE` block of a PEM bundle; blocks that cannot be used (unsupported key
    /// type, malformed) are skipped. Returns how many were added and how many skipped.
    pub fn add_pem_bundle(&mut self, pem: &str) -> (usize, usize) {
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        let (mut added, mut skipped) = (0, 0);
        let mut rest = pem;
        while let Some(b) = rest.find(BEGIN) {
            let Some(e) = rest[b..].find(END) else { break };
            let block = &rest[b..b + e + END.len()];
            rest = &rest[b + e + END.len()..];
            match super::pem::pem_decode("CERTIFICATE", block) {
                Ok(der) if self.add_der(&der).is_ok() => added += 1,
                _ => skipped += 1,
            }
        }
        (added, skipped)
    }

    pub fn from_pem_bundle(pem: &str) -> TrustStore {
        let mut s = TrustStore::new();
        s.add_pem_bundle(pem);
        s
    }

    /// Loads the operating system's CA bundle from its conventional file location (Linux and most Unix systems).
    ///
    /// Fails closed: if no known bundle exists or none contains a usable certificate, this returns an error and the
    /// caller gets NO trust anchors (never an empty store that looks like success). No environment variable can
    /// redirect it. Windows and macOS/iOS read their native store through `sysroots` (implemented but never run on
    /// those systems, with documented limits); other platforms return an error and the application must supply a
    /// bundle itself with `from_pem_bundle`.
    pub fn from_system() -> Result<TrustStore, String> {
        #[cfg(all(unix, not(target_os = "macos"), not(target_os = "ios")))]
        {
            const PATHS: [&str; 6] = [
                "/etc/ssl/certs/ca-certificates.crt",     // Debian, Ubuntu, Alpine, Arch
                "/etc/pki/tls/certs/ca-bundle.crt",       // Fedora, RHEL, CentOS
                "/etc/ssl/ca-bundle.pem",                 // openSUSE
                "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                "/etc/ssl/cert.pem",                      // Alpine, BSDs
                "/usr/local/share/certs/ca-root-nss.crt", // FreeBSD
            ];
            for p in PATHS {
                if let Ok(text) = std::fs::read_to_string(p) {
                    let s = TrustStore::from_pem_bundle(&text);
                    if s.len() > 0 {
                        return Ok(s);
                    }
                }
            }
            Err("no usable system CA bundle found in the standard locations".into())
        }
        #[cfg(not(all(unix, not(target_os = "macos"), not(target_os = "ios"))))]
        {
            // Windows (crypt32) and Apple (Security.framework): see `sysroots` for what is and is not read
            let mut s = TrustStore::new();
            let mut skipped = 0usize;
            for der in super::sysroots::platform_root_certs()? {
                if s.add_der(&der).is_err() {
                    skipped += 1; // a root with a key type this library cannot use is simply not a usable anchor
                }
            }
            let _ = skipped;
            if s.is_empty() {
                return Err("the platform certificate store has no usable trust anchors".into());
            }
            Ok(s)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// chain validation
// ---------------------------------------------------------------------------------------------

/// Most certificates accepted in one presented chain, and most intermediates in one path.
pub const MAX_CHAIN: usize = 8;
const MAX_INTERMEDIATES: usize = 6;

fn check_validity(c: &Certificate<'_>, now: u64) -> Res<()> {
    if now < c.not_before {
        Err(CertError::NotYetValid)
    } else if now > c.not_after {
        Err(CertError::Expired)
    } else {
        Ok(())
    }
}

/// What a chain is validated for: a TLS server (id-kp-serverAuth) or a TLS client (id-kp-clientAuth).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Usage {
    Server,
    Client,
}

/// A present extendedKeyUsage must allow `usage` (on every certificate of the path); none means any use.
fn check_eku(c: &Certificate<'_>, usage: Usage) -> Res<()> {
    let allowed = match usage {
        Usage::Server => c.eku_allows_server_auth,
        Usage::Client => c.eku_allows_client_auth,
    };
    match allowed {
        Some(false) => Err(CertError::ExtendedKeyUsage),
        _ => Ok(()),
    }
}

fn check_leaf(c: &Certificate<'_>, now: u64, usage: Usage) -> Res<()> {
    if c.version != 3 {
        return Err(CertError::UnsupportedVersion);
    }
    check_validity(c, now)?;
    if c.is_ca {
        return Err(CertError::LeafIsCa);
    }
    // RFC 8446 4.4.2.2: a present keyUsage must allow digitalSignature (all our (EC)DHE suites sign).
    if matches!(c.key_usage, Some(ku) if ku & KU_DIGITAL_SIGNATURE == 0) {
        return Err(CertError::KeyUsage);
    }
    check_eku(c, usage)?;
    if c.has_name_constraints {
        return Err(CertError::UnsupportedNameConstraints);
    }
    Ok(())
}

/// `below` = number of intermediate CA certificates between the leaf and `c`.
fn check_intermediate(c: &Certificate<'_>, below: usize, now: u64, usage: Usage) -> Res<()> {
    if c.version != 3 {
        return Err(CertError::UnsupportedVersion);
    }
    check_validity(c, now)?;
    if !(c.basic_constraints && c.is_ca) {
        return Err(CertError::NotACa);
    }
    if matches!(c.path_len, Some(p) if below > p as usize) {
        return Err(CertError::PathLenExceeded);
    }
    if matches!(c.key_usage, Some(ku) if ku & KU_KEY_CERT_SIGN == 0) {
        return Err(CertError::KeyUsage);
    }
    check_eku(c, usage)?;
    if c.has_name_constraints {
        return Err(CertError::UnsupportedNameConstraints);
    }
    Ok(())
}

/// URIs of the CRLDistributionPoints extension (RFC 5280 4.2.1.13): DistributionPoint.distributionPoint.fullName.
fn crl_dp_uris(value: &[u8]) -> Res<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut v = Der::new(value);
    let (seq, _) = v.expect(T_SEQ)?;
    v.finish()?;
    let mut s = Der::new(seq);
    while !s.is_empty() {
        let (dp, _) = s.expect(T_SEQ)?;
        let mut d = Der::new(dp);
        if let Some((name, _)) = d.opt(0xa0)? {
            let mut n = Der::new(name);
            if let Some((full, _)) = n.opt(0xa0)? {
                let mut g = Der::new(full);
                while !g.is_empty() {
                    let (tag, c, _) = g.read()?;
                    if tag == 0x86 {
                        out.push(c);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Keeps the more informative of two errors (anything beats the generic "unknown issuer").
fn better(old: CertError, new: CertError) -> CertError {
    if old == CertError::UnknownIssuer {
        new
    } else {
        old
    }
}

/// Revocation evidence for one verification: application CRLs and (leaf only) the server's stapled OCSP response.
pub struct Checks<'a> {
    pub rev: &'a Revocation,
    /// The OCSP response the server stapled for the leaf, if any.
    pub ocsp: Option<&'a [u8]>,
    /// Refuse a leaf without a valid good staple (the certificate's own must-staple feature always implies this).
    pub require_ocsp: bool,
}

impl<'a> Checks<'a> {
    pub fn none() -> Checks<'static> {
        static NONE: std::sync::OnceLock<Revocation> = std::sync::OnceLock::new();
        Checks { rev: NONE.get_or_init(Revocation::none), ocsp: None, require_ocsp: false }
    }

    /// Called once `cert` is known to be signed by a CA with this subject name and key.
    fn link(&self, cert: &Certificate<'_>, is_leaf: bool, issuer: &ocsp::Issuer<'_>, issuer_ku: Option<u16>, now: u64) -> Res<()> {
        let crl_good = self.rev.status(cert, issuer.key, issuer_ku, now)?;
        let mut ocsp_good = false;
        if is_leaf {
            if let Some(staple) = self.ocsp {
                // an unusable staple (bad signature, stale, wrong certificate, unknown) is not evidence either way;
                // an authentic "revoked" is final
                match ocsp::verify_response(staple, cert, issuer, now) {
                    Ok(OcspStatus::Good) => ocsp_good = true,
                    Ok(OcspStatus::Revoked) => return Err(CertError::Revoked),
                    Ok(OcspStatus::Unknown) | Err(_) => {}
                }
            }
            if (self.require_ocsp || cert.must_staple) && !ocsp_good {
                return Err(CertError::OcspStapleRequired);
            }
        }
        if (crl_good || ocsp_good) || !self.rev.is_enabled() {
            Ok(())
        } else {
            self.rev.unknown_result()
        }
    }
}

fn build_path(
    leaf: &Certificate<'_>,
    cur: &Certificate<'_>,
    below: usize,
    inter: &[Certificate<'_>],
    used: &mut [bool],
    roots: &TrustStore,
    now: u64,
    usage: Usage,
    chk: &Checks<'_>,
) -> Res<()> {
    let mut best = CertError::UnknownIssuer;
    for a in roots.anchors.iter().filter(|a| a.subject == cur.issuer) {
        match parse_spki(&a.spki) {
            Ok(k) if cur.signed_by(&k) => {
                let Ok(bits) = spki_key_bits(&a.spki) else { continue };
                if let Some(nc) = &a.constraints {
                    if let Err(e) = nc.check(&leaf.san_dns, &leaf.san_ip) {
                        best = better(best, e);
                        continue;
                    }
                }
                let issuer = ocsp::Issuer { subject: &a.subject, key: &k, key_bits: bits };
                return chk.link(cur, below == 0, &issuer, None, now);
            }
            Ok(_) => best = better(best, CertError::BadSignature),
            Err(_) => {}
        }
    }
    if below >= MAX_INTERMEDIATES {
        return Err(better(best, CertError::PathLenExceeded));
    }
    for i in 0..inter.len() {
        if used[i] || inter[i].subject != cur.issuer {
            continue;
        }
        if let Err(e) = check_intermediate(&inter[i], below, now, usage) {
            best = better(best, e);
            continue;
        }
        if !cur.signed_by(&inter[i].key) {
            best = better(best, CertError::BadSignature);
            continue;
        }
        used[i] = true;
        let r = build_path(leaf, &inter[i], below + 1, inter, used, roots, now, usage, chk);
        used[i] = false;
        match r {
            Ok(()) => {
                // `cur` is signed by inter[i]: ask the CRLs of that CA about `cur`. A revoked or (under a Deny
                // policy) unknowable certificate is final for every path, so it is not just "another candidate".
                let issuer = ocsp::Issuer { subject: inter[i].subject, key: &inter[i].key, key_bits: inter[i].key_bits };
                return chk.link(cur, below == 0, &issuer, inter[i].key_usage, now);
            }
            Err(e @ (CertError::Revoked | CertError::RevocationStatusUnknown | CertError::OcspStapleRequired)) => return Err(e),
            Err(e) => best = better(best, e),
        }
    }
    Err(best)
}

/// Validates a server's presented chain (`chain[0]` is the end-entity certificate, the rest are
/// candidate intermediates in any order) against `roots` at time `now` (Unix seconds) for `host`.
/// On success returns the parsed end-entity certificate, whose `key` the caller must use to check
/// the handshake signature (CertificateVerify).
pub fn verify_server_chain<'a>(
    chain: &[&'a [u8]],
    roots: &TrustStore,
    now: u64,
    host: &str,
) -> Res<Certificate<'a>> {
    verify_server_chain_rev(chain, roots, now, host, &Revocation::none())
}

/// Like `verify_server_chain`, additionally consulting the application-supplied CRLs in `rev` for every
/// certificate of the path below the trust anchor (the anchor itself is never checked: the caller trusts it).
pub fn verify_server_chain_rev<'a>(
    chain: &[&'a [u8]],
    roots: &TrustStore,
    now: u64,
    host: &str,
    rev: &Revocation,
) -> Res<Certificate<'a>> {
    verify_server_chain_checks(chain, roots, now, host, &Checks { rev, ocsp: None, require_ocsp: false })
}

/// The full form: CRLs plus the server's stapled OCSP response for the leaf.
pub fn verify_server_chain_checks<'a>(
    chain: &[&'a [u8]],
    roots: &TrustStore,
    now: u64,
    host: &str,
    chk: &Checks<'_>,
) -> Res<Certificate<'a>> {
    if chain.is_empty() {
        return Err(CertError::EmptyChain);
    }
    if chain.len() > MAX_CHAIN {
        return Err(CertError::TooManyCertificates);
    }
    let mut certs = Vec::with_capacity(chain.len());
    for der in chain {
        certs.push(Certificate::parse(der)?);
    }
    let leaf = certs.remove(0);
    check_leaf(&leaf, now, Usage::Server)?;
    leaf.verify_hostname(host)?;
    let mut used = vec![false; certs.len()];
    build_path(&leaf, &leaf, 0, &certs, &mut used, roots, now, Usage::Server, chk)?;
    Ok(leaf)
}

/// Validates a TLS CLIENT certificate chain the same way (including extendedKeyUsage `clientAuth`, which
/// must be allowed on every certificate that has the extension), with no host name check. The caller
/// must verify the client's CertificateVerify with the returned leaf key.
pub fn verify_client_chain<'a>(
    chain: &[&'a [u8]],
    roots: &TrustStore,
    now: u64,
) -> Res<Certificate<'a>> {
    verify_client_chain_rev(chain, roots, now, &Revocation::none())
}

/// `verify_client_chain` with application-supplied CRLs (see `verify_server_chain_rev`).
pub fn verify_client_chain_rev<'a>(
    chain: &[&'a [u8]],
    roots: &TrustStore,
    now: u64,
    rev: &Revocation,
) -> Res<Certificate<'a>> {
    if chain.is_empty() {
        return Err(CertError::EmptyChain);
    }
    if chain.len() > MAX_CHAIN {
        return Err(CertError::TooManyCertificates);
    }
    let mut certs = Vec::with_capacity(chain.len());
    for der in chain {
        certs.push(Certificate::parse(der)?);
    }
    let leaf = certs.remove(0);
    check_leaf(&leaf, now, Usage::Client)?;
    let mut used = vec![false; certs.len()];
    build_path(&leaf, &leaf, 0, &certs, &mut used, roots, now, Usage::Client, &Checks { rev, ocsp: None, require_ocsp: false })?;
    Ok(leaf)
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_store_loads_or_fails_closed() {
        // Either real anchors come back, or an error: never an empty "successful" store.
        match TrustStore::from_system() {
            Ok(s) => assert!(s.len() > 0),
            Err(e) => assert!(!e.is_empty()),
        }
    }

    use super::*;

    #[test]
    fn der_reader_is_strict() {
        let ok = |b: &[u8]| Der::new(b).read().map(|(t, c, _)| (t, c.len()));
        assert_eq!(ok(&[0x30, 0x00]), Ok((0x30, 0)));
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([0u8; 128]);
        assert_eq!(ok(&long), Ok((0x04, 128)), "minimal long form");
        assert!(ok(&[0x30, 0x80, 0, 0]).is_err(), "indefinite length");
        assert!(
            ok(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err(),
            "long form for a short length"
        );
        assert!(
            ok(&[0x04, 0x82, 0x00, 0x90]).is_err(),
            "leading zero length byte"
        );
        assert!(ok(&[0x04, 0x05, 1, 2]).is_err(), "length beyond input");
        assert!(ok(&[0x1f, 0x01, 0x00]).is_err(), "multi-byte tag");
        assert!(ok(&[0x30]).is_err());
        assert!(
            ok(&[0x04, 0x88, 1, 2, 3, 4, 5, 6, 7, 8]).is_err(),
            "absurd length-of-length"
        );
    }

    #[test]
    fn integers_are_minimal_and_non_negative() {
        assert_eq!(uint(&[0x05]), Ok(&[5u8][..]));
        assert_eq!(uint(&[0x00, 0x80]), Ok(&[0x80u8][..]));
        assert_eq!(uint(&[0x00]), Ok(&[0u8][..]));
        assert!(uint(&[0x80]).is_err(), "negative");
        assert!(uint(&[0x00, 0x01]).is_err(), "padded");
        assert!(uint(&[]).is_err());
    }

    #[test]
    fn time_parsing() {
        assert_eq!(parse_time(T_UTC, b"700101000000Z"), Ok(0));
        assert_eq!(parse_time(T_GEN, b"20000301000000Z"), Ok(951_868_800));
        assert_eq!(parse_time(T_UTC, b"491231235959Z"), Ok(2_524_607_999)); // 2049
        assert_eq!(parse_time(T_UTC, b"500101000000Z"), Ok(0)); // 1950 clamps to 0
        assert_eq!(parse_time(T_GEN, b"99991231235959Z"), Ok(253_402_300_799));
        assert_eq!(parse_time(T_GEN, b"20240229120000Z"), Ok(1_709_208_000)); // leap day
        for bad in [
            &b"20230229120000Z"[..],
            b"20231301000000Z",
            b"20230101240000Z",
            b"20230101006000Z",
            b"20230101000060Z",
            b"2023010100000Z",
            b"20230101000000+0100",
            b"2023010100000aZ",
        ] {
            assert!(
                parse_time(T_GEN, bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(
            parse_time(T_UTC, b"20230101000000Z").is_err(),
            "length for the wrong tag"
        );
    }

    #[test]
    fn hostname_matching_rules() {
        let m = |p: &str, h: &str| dns_name_matches(p.as_bytes(), h);
        assert!(m("example.com", "example.com"));
        assert!(m("EXAMPLE.com", "example.com"), "case-insensitive pattern");
        assert!(!m("example.com", "www.example.com"));
        assert!(m("*.example.com", "www.example.com"));
        assert!(!m("*.example.com", "example.com"), "wildcard needs a label");
        assert!(!m("*.example.com", "a.b.example.com"), "exactly one label");
        assert!(!m("*.example.com", ".example.com"));
        assert!(
            !m("*.com", "example.com"),
            "no wildcard on a single-label remainder"
        );
        assert!(!m("*", "example"), "bare wildcard");
        assert!(!m("f*.example.com", "foo.example.com"), "partial wildcard");
        assert!(!m("*o.example.com", "foo.example.com"), "partial wildcard");
        assert!(
            !m("w*.*.example.com", "ww.a.example.com"),
            "wildcard not left-most only"
        );
        assert!(
            !m("a.*.example.com", "a.b.example.com"),
            "wildcard not left-most"
        );
        assert!(!m("*.*.example.com", "a.b.example.com"));
        assert!(
            !m("*.example.com.evil.net", "x.example.com"),
            "suffix must match fully"
        );
        assert!(!m("*.example.com", "x.example.com.evil.net"));
    }

    #[test]
    fn host_validation() {
        for ok in [
            "example.com",
            "a-b.c_d.example",
            "localhost",
            "127.0.0.1",
            "::1",
            "2001:db8::1",
            "XN--bcher-kva.example",
        ] {
            assert!(parse_host(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ".",
            "a..b",
            "-a.com",
            "a-.com",
            "exa mple.com",
            "bücher.example",
            "example.com.",
            "[::1]",
        ] {
            assert!(parse_host(bad).is_err(), "{bad}");
        }
        assert!(
            parse_host(&format!("{}.com", "a".repeat(64))).is_err(),
            "label > 63"
        );
        assert!(
            parse_host(&vec!["abcdefgh"; 40].join(".")).is_err(),
            "name > 253 bytes"
        );
    }

    #[test]
    fn errors_map_to_sensible_alerts() {
        assert_eq!(CertError::UnknownIssuer.alert(), 48);
        assert_eq!(CertError::Expired.alert(), 45);
        assert_eq!(CertError::UnsupportedNameConstraints.alert(), 43);
        assert_eq!(CertError::NameMismatch.alert(), 42);
    }
}

#[cfg(test)]
mod tls13_signature_tests {
    use super::*;

    fn int_der(v: &[u8]) -> Vec<u8> {
        let mut m = v.to_vec();
        while m.len() > 1 && m[0] == 0 {
            m.remove(0);
        }
        if m[0] & 0x80 != 0 {
            m.insert(0, 0);
        }
        let mut o = vec![0x02, m.len() as u8];
        o.extend(m);
        o
    }
    fn ecdsa_der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = int_der(r);
        body.extend(int_der(s));
        let mut o = vec![0x30, body.len() as u8];
        o.extend(body);
        o
    }

    #[test]
    fn ecdsa_schemes_fix_the_curve_and_the_hash() {
        let content = b"TLS 1.3, server CertificateVerify and the rest of the signed bytes";
        for (curve, scheme, other) in [
            (
                "nistp256",
                SIG_ECDSA_SECP256R1_SHA256,
                SIG_ECDSA_SECP384R1_SHA384,
            ),
            (
                "nistp384",
                SIG_ECDSA_SECP384R1_SHA384,
                SIG_ECDSA_SECP256R1_SHA256,
            ),
        ] {
            let c = Curve::by_name(curve).unwrap();
            let (d, q) = c.generate();
            let key = if curve == "nistp256" {
                PublicKey::EcP256(&q)
            } else {
                PublicKey::EcP384(&q)
            };
            let digest = |m: &[u8]| -> Vec<u8> {
                if curve == "nistp256" {
                    sha2::sha256(m).to_vec()
                } else {
                    sha2::sha384(m).to_vec()
                }
            };
            let (r, s) = c.ecdsa_sign(&d, &digest(content)).unwrap();
            let sig = ecdsa_der(&r, &s);
            assert!(
                verify_tls13_signature(&key, scheme, content, &sig),
                "{curve}"
            );
            assert!(!verify_tls13_signature(
                &key,
                scheme,
                b"other content",
                &sig
            ));
            let mut flipped = sig.clone();
            *flipped.last_mut().unwrap() ^= 1;
            assert!(!verify_tls13_signature(&key, scheme, content, &flipped));
            let mut trailing = sig.clone();
            trailing.push(0);
            assert!(!verify_tls13_signature(&key, scheme, content, &trailing));
            assert!(!verify_tls13_signature(
                &key,
                scheme,
                content,
                &sig[..sig.len() - 1]
            ));
            // the scheme must match the key's curve
            assert!(
                !verify_tls13_signature(&key, other, content, &sig),
                "{curve} key under the other curve's scheme"
            );
            assert!(!verify_tls13_signature(&key, SIG_ED25519, content, &sig));
            for rsa_scheme in [0x0804u16, 0x0805, 0x0806, 0x0401] {
                assert!(!verify_tls13_signature(&key, rsa_scheme, content, &sig));
            }
        }
        // curve pairing, independent of the hash: a perfectly valid P-256 signature over SHA-384 must
        // not be accepted as ecdsa_secp384r1_sha384 (that scheme requires a P-384 key), and a valid
        // P-384 signature over SHA-256 must not be accepted as ecdsa_secp256r1_sha256
        {
            let c256 = Curve::by_name("nistp256").unwrap();
            let (d, q) = c256.generate();
            let (r, s) = c256.ecdsa_sign(&d, &sha2::sha384(content)).unwrap();
            let sig = ecdsa_der(&r, &s);
            assert!(
                verify_signature(SigAlg::EcdsaSha384, &PublicKey::EcP256(&q), content, &sig),
                "valid as a certificate signature"
            );
            assert!(!verify_tls13_signature(
                &PublicKey::EcP256(&q),
                SIG_ECDSA_SECP384R1_SHA384,
                content,
                &sig
            ));
            let c384 = Curve::by_name("nistp384").unwrap();
            let (d, q) = c384.generate();
            let (r, s) = c384.ecdsa_sign(&d, &sha2::sha256(content)).unwrap();
            let sig = ecdsa_der(&r, &s);
            assert!(verify_signature(
                SigAlg::EcdsaSha256,
                &PublicKey::EcP384(&q),
                content,
                &sig
            ));
            assert!(!verify_tls13_signature(
                &PublicKey::EcP384(&q),
                SIG_ECDSA_SECP256R1_SHA256,
                content,
                &sig
            ));
        }
        // wrong hash for the scheme: a SHA-384 signature on a P-256 key is not ecdsa_secp256r1_sha256
        let c = Curve::by_name("nistp256").unwrap();
        let (d, q) = c.generate();
        let (r, s) = c.ecdsa_sign(&d, &sha2::sha384(content)).unwrap();
        assert!(!verify_tls13_signature(
            &PublicKey::EcP256(&q),
            SIG_ECDSA_SECP256R1_SHA256,
            content,
            &ecdsa_der(&r, &s)
        ));
    }

    #[test]
    fn ed25519_scheme_and_non_minimal_ecdsa_encodings() {
        let content = b"abc";
        let seed = [7u8; 32];
        let pk = ed25519::public_key(&seed);
        let sig = ed25519::sign(&seed, content);
        let key = PublicKey::Ed25519(pk);
        assert!(verify_tls13_signature(&key, SIG_ED25519, content, &sig));
        assert!(!verify_tls13_signature(&key, SIG_ED25519, b"abd", &sig));
        assert!(!verify_tls13_signature(
            &key,
            SIG_ED25519,
            content,
            &sig[..63]
        ));
        assert!(!verify_tls13_signature(
            &key,
            SIG_ECDSA_SECP256R1_SHA256,
            content,
            &sig
        ));
        // an RSA key never verifies garbage, and PKCS#1 v1.5 / non-RSA schemes are never valid for it
        let rsa = PublicKey::Rsa {
            n: &[0xff; 256],
            e: &[1, 0, 1],
        };
        for scheme in [
            0x0804u16,
            0x0805,
            0x0806,
            0x0401,
            SIG_ED25519,
            SIG_ECDSA_SECP256R1_SHA256,
        ] {
            assert!(!verify_tls13_signature(&rsa, scheme, content, &[0; 256]));
        }
        // ECDSA-Sig-Value with a padded INTEGER (non-minimal DER) is rejected even though r/s are valid
        let c = Curve::by_name("nistp256").unwrap();
        let (d, q) = c.generate();
        let (r, s) = c.ecdsa_sign(&d, &sha2::sha256(content)).unwrap();
        let key = PublicKey::EcP256(&q);
        let good = ecdsa_der(&r, &s);
        assert!(verify_tls13_signature(
            &key,
            SIG_ECDSA_SECP256R1_SHA256,
            content,
            &good
        ));
        let mut padded_r = vec![0u8, 0u8];
        padded_r.extend(int_der(&r)[2..].iter());
        let mut body = vec![0x02, padded_r.len() as u8];
        body.extend(&padded_r);
        body.extend(int_der(&s));
        let mut bad = vec![0x30, body.len() as u8];
        bad.extend(body);
        assert!(!verify_tls13_signature(
            &key,
            SIG_ECDSA_SECP256R1_SHA256,
            content,
            &bad
        ));
    }
}

/// Signature check for TLS 1.2 handshake signatures (ServerKeyExchange, client CertificateVerify): everything
/// TLS 1.3 allows plus RSASSA-PKCS1-v1_5 with SHA-256 or SHA-384 (never SHA-1).
pub fn verify_tls12_signature(key: &PublicKey<'_>, scheme: u16, content: &[u8], sig: &[u8]) -> bool {
    match (scheme, key) {
        (0x0401, PublicKey::Rsa { .. }) => verify_signature(SigAlg::RsaPkcs1Sha256, key, content, sig),
        (0x0501, PublicKey::Rsa { .. }) => verify_signature(SigAlg::RsaPkcs1Sha384, key, content, sig),
        // TLS 1.2 does not tie the ECDSA hash to the curve (RFC 5246 section 7.4.1.4.1, RFC 8422): a P-384 key may
        // sign with SHA-256 and the reverse. Any NIST key with the hash the scheme names is fine.
        (0x0403, PublicKey::EcP256(_) | PublicKey::EcP384(_)) => verify_signature(SigAlg::EcdsaSha256, key, content, sig),
        (0x0503, PublicKey::EcP256(_) | PublicKey::EcP384(_)) => verify_signature(SigAlg::EcdsaSha384, key, content, sig),
        _ => verify_tls13_signature(key, scheme, content, sig),
    }
}
