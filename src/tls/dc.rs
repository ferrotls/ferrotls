//! Delegated credentials (RFC 9345): a short-lived key that a server's certificate has authorised to sign `CertificateVerify`.
//!
//! The certificate's key signs a `DelegatedCredential` (the new key, the scheme it will sign with, a validity of at most 7 days
//! counted from the certificate's `notBefore`). A client that offered the extension accepts the new key for this handshake if the
//! certificate carries the DelegationUsage extension and the signature checks. The certificate chain itself is verified as usual.
//!
//! Scope here: TLS 1.3 only; the delegated key is Ed25519 or ECDSA P-256/P-384 (no RSA); status: self-tested, no foreign peer.

use super::cert::{self, Certificate, PublicKey};
use super::handshake::{SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384, SIG_ED25519};
use super::key::PrivateKey;

/// The longest remaining validity a client accepts (RFC 9345 section 4.1.3): 7 days.
pub const MAX_VALIDITY_SECS: u64 = 7 * 24 * 3600;

/// Schemes a delegated key may sign CertificateVerify with.
pub const CERT_VERIFY_SCHEMES: [u16; 3] = [SIG_ED25519, SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384];

/// Why a delegated credential was refused; `illegal_parameter` is for a credential that is malformed or breaks the negotiation,
/// `bad_certificate` for one that is not (or no longer) valid.
#[derive(Debug, PartialEq, Eq)]
pub enum DcError {
    Malformed(&'static str),
    NotOffered(&'static str),
    Invalid(&'static str),
}

impl DcError {
    /// The TLS alert to send.
    pub fn alert(&self) -> u8 {
        match self {
            DcError::Malformed(_) | DcError::NotOffered(_) => super::handshake::alert::ILLEGAL_PARAMETER,
            DcError::Invalid(_) => super::handshake::alert::BAD_CERTIFICATE,
        }
    }
    /// A short reason for logs and tests.
    pub fn reason(&self) -> &'static str {
        match self {
            DcError::Malformed(s) | DcError::NotOffered(s) | DcError::Invalid(s) => s,
        }
    }
}

/// `struct { uint32 valid_time; SignatureScheme dc_cert_verify_algorithm; opaque ASN1_subjectPublicKeyInfo<1..2^24-1>; SignatureScheme algorithm; opaque signature<1..2^16-1>; }`
#[derive(Clone, PartialEq, Eq)]
pub struct DelegatedCredential {
    /// Seconds from the certificate's `notBefore` until the credential expires.
    pub valid_time: u32,
    /// The scheme the delegated key signs CertificateVerify with.
    pub cert_verify_algorithm: u16,
    /// DER `SubjectPublicKeyInfo` of the delegated key.
    pub spki: Vec<u8>,
    /// The scheme the certificate's key used to sign this credential.
    pub algorithm: u16,
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for DelegatedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DelegatedCredential {{ valid_time: {}, cert_verify_algorithm: {:#06x}, algorithm: {:#06x}, .. }}", self.valid_time, self.cert_verify_algorithm, self.algorithm)
    }
}

/// What the delegator signs: 64 spaces, the context string, a zero byte, the DER certificate, then the credential up to
/// and including `algorithm` (RFC 9345 section 4).
fn signed_content(cert_der: &[u8], valid_time: u32, cert_verify_algorithm: u16, spki: &[u8], algorithm: u16) -> Vec<u8> {
    let mut c = vec![0x20u8; 64];
    c.extend_from_slice(b"TLS, server delegated credentials\0");
    c.extend_from_slice(cert_der);
    c.extend_from_slice(&valid_time.to_be_bytes());
    c.extend_from_slice(&cert_verify_algorithm.to_be_bytes());
    c.extend_from_slice(&(spki.len() as u32).to_be_bytes()[1..]);
    c.extend_from_slice(spki);
    c.extend_from_slice(&algorithm.to_be_bytes());
    c
}

impl DelegatedCredential {
    /// The wire form (the body of the `delegated_credential` Certificate-entry extension).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.spki.len() + self.signature.len() + 16);
        b.extend_from_slice(&self.valid_time.to_be_bytes());
        b.extend_from_slice(&self.cert_verify_algorithm.to_be_bytes());
        b.extend_from_slice(&(self.spki.len() as u32).to_be_bytes()[1..]);
        b.extend_from_slice(&self.spki);
        b.extend_from_slice(&self.algorithm.to_be_bytes());
        b.extend_from_slice(&(self.signature.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.signature);
        b
    }

    /// Parses the wire form; the whole input must be used.
    pub fn parse(b: &[u8]) -> Result<DelegatedCredential, DcError> {
        let bad = DcError::Malformed("malformed delegated credential");
        if b.len() < 4 + 2 + 3 {
            return Err(bad);
        }
        let valid_time = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let cert_verify_algorithm = u16::from_be_bytes([b[4], b[5]]);
        let spki_len = ((b[6] as usize) << 16) | ((b[7] as usize) << 8) | b[8] as usize;
        let rest = &b[9..];
        if spki_len == 0 || rest.len() < spki_len + 2 + 2 {
            return Err(bad);
        }
        let (spki, rest) = rest.split_at(spki_len);
        let algorithm = u16::from_be_bytes([rest[0], rest[1]]);
        let sig_len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let sig = &rest[4..];
        if sig_len == 0 || sig.len() != sig_len {
            return Err(bad);
        }
        Ok(DelegatedCredential { valid_time, cert_verify_algorithm, spki: spki.to_vec(), algorithm, signature: sig.to_vec() })
    }

    /// Signs a credential for `delegated_key` with the key of the certificate `cert_der`. `valid_secs` counts from the certificate's
    /// `notBefore` (so it must reach past now) and may not exceed 7 days; a certificate older than that cannot delegate with this
    /// call (the credential would have to outlive the 7-day rule at `now`). `now` is Unix seconds.
    pub fn issue(
        cert_der: &[u8],
        cert_key: &PrivateKey,
        delegated_key: &PrivateKey,
        cert_verify_algorithm: u16,
        signature_algorithm: u16,
        valid_secs: u32,
        now: u64,
    ) -> Result<DelegatedCredential, String> {
        if !CERT_VERIFY_SCHEMES.contains(&cert_verify_algorithm) || !delegated_key.schemes().contains(&cert_verify_algorithm) {
            return Err("the delegated key cannot sign with that scheme (only Ed25519 and ECDSA P-256/P-384 keys are supported)".into());
        }
        if !cert_key.schemes().contains(&signature_algorithm) || !matches!(signature_algorithm, SIG_ED25519 | SIG_ECDSA_SECP256R1_SHA256 | SIG_ECDSA_SECP384R1_SHA384 | 0x0804 | 0x0805 | 0x0806) {
            return Err("the certificate's key cannot sign with that scheme".into());
        }
        cert_key.matches_certificate(cert_der)?;
        let c = Certificate::parse(cert_der).map_err(|e| format!("certificate: {e}"))?;
        if !c.delegation_usage {
            return Err("the certificate has no DelegationUsage extension (RFC 9345), so it may not delegate".into());
        }
        if c.key_usage.is_none_or(|ku| ku & 0x8000 == 0) {
            return Err("the certificate's keyUsage does not include digitalSignature".into());
        }
        if valid_secs == 0 {
            return Err("valid_secs must be positive".into());
        }
        let expiry = c.not_before.saturating_add(valid_secs as u64);
        if expiry <= now {
            return Err("the credential would already be expired (valid_secs counts from the certificate's notBefore)".into());
        }
        if expiry - now > MAX_VALIDITY_SECS {
            return Err("the credential would be valid for more than 7 days from now; clients refuse that (RFC 9345 section 4.1.3)".into());
        }
        let spki = delegated_key.public_spki_der().ok_or("the delegated key must be Ed25519 or ECDSA")?;
        let content = signed_content(cert_der, valid_secs, cert_verify_algorithm, &spki, signature_algorithm);
        let signature = cert_key.sign(signature_algorithm, &content)?;
        Ok(DelegatedCredential { valid_time: valid_secs, cert_verify_algorithm, spki, algorithm: signature_algorithm, signature })
    }

    /// The client side (RFC 9345 section 4.1.3). `leaf` is the server's end-entity certificate (DER, already part of a chain that is verified
    /// separately); `offered_dc_algs` is what we put in the `delegated_credential` extension; `offered_sig_algs` is our `signature_algorithms`.
    /// Returns the delegated public key and the one scheme CertificateVerify must use.
    pub fn verify<'a>(&'a self, leaf_der: &[u8], offered_dc_algs: &[u16], offered_sig_algs: &[u16], now: u64) -> Result<(PublicKey<'a>, u16), DcError> {
        if !offered_dc_algs.contains(&self.algorithm) {
            return Err(DcError::NotOffered("the credential is signed with a scheme the client did not offer for delegated credentials"));
        }
        if !offered_sig_algs.contains(&self.cert_verify_algorithm) || !CERT_VERIFY_SCHEMES.contains(&self.cert_verify_algorithm) {
            return Err(DcError::NotOffered("the delegated key's scheme is not in the client's signature_algorithms"));
        }
        let c = Certificate::parse(leaf_der).map_err(|_| DcError::Invalid("the leaf certificate cannot be parsed"))?;
        if !c.delegation_usage {
            return Err(DcError::Invalid("the certificate has no DelegationUsage extension"));
        }
        if c.key_usage.is_none_or(|ku| ku & 0x8000 == 0) {
            return Err(DcError::Invalid("the certificate's keyUsage does not include digitalSignature"));
        }
        let expiry = c.not_before.saturating_add(self.valid_time as u64);
        if now > expiry {
            return Err(DcError::Invalid("the delegated credential has expired"));
        }
        if expiry - now > MAX_VALIDITY_SECS {
            return Err(DcError::Invalid("the delegated credential is valid for more than 7 days"));
        }
        let content = signed_content(leaf_der, self.valid_time, self.cert_verify_algorithm, &self.spki, self.algorithm);
        if !cert::verify_tls13_signature(&c.key, self.algorithm, &content, &self.signature) {
            return Err(DcError::Invalid("the delegated credential's signature is invalid"));
        }
        let key = cert::parse_spki_der(&self.spki).map_err(|_| DcError::Malformed("the delegated public key cannot be parsed"))?;
        let fits = matches!(
            (&key, self.cert_verify_algorithm),
            (PublicKey::Ed25519(_), SIG_ED25519) | (PublicKey::EcP256(_), SIG_ECDSA_SECP256R1_SHA256) | (PublicKey::EcP384(_), SIG_ECDSA_SECP384R1_SHA384)
        );
        if !fits {
            return Err(DcError::Malformed("the delegated public key does not fit its scheme"));
        }
        Ok((key, self.cert_verify_algorithm))
    }
}
