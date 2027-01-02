//! FerroTLS' high-level API: a TLS 1.3 client/server session over any `Read + Write`, or sans-IO.
//!
//! Two ways to use a session:
//! * blocking: `BorrowedStream::new(&mut session, &mut socket)` or `SecureStream::new(session, socket)` behave like a
//!   `Read + Write` socket (handshake on first use);
//! * sans-IO: feed bytes with `feed` (or `recv_from` for a `Read`), call `advance`, take bytes with `send_to`; you own the I/O and the clock.
//!
//! Design rules (they are tested, see tests/api.rs and docs/api.md):
//! * every error is final: after one, the session refuses further work and returns the same error;
//! * a stream that ends without close_notify is an `UnexpectedEof` error, never a clean end (no silent truncation);
//! * a client must be given trust roots (an empty set is refused); there is no switch to turn certificate
//!   verification off in this API;
//! * a server CA-less client-auth setup is impossible: `with_client_auth` needs roots;
//! * private keys are never printed by `Debug`.
//!
//! Configuration objects are built with chained methods and then shared in an `Arc` between sessions:
//! `ServerConfig::new(chain, key)?.with_alpn(&[b"h2"])?.with_session_tickets(None)?`.

use crate::tls::cert::TrustStore;
use crate::tls::conn::{self, ClientCertPolicy, ClientIdentity, TlsError, VerifyConfig};
use crate::tls::engine::Engine;
use crate::tls::key::PrivateKey;
use crate::tls::pem;
use crate::tls::ticket::TicketStore;
use std::borrow::Cow;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc};

// ------------------------------------------------------------------------------------------------ errors

/// A TLS alert code received from the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertDescription(pub u8);

impl AlertDescription {
    /// `close_notify` (0): the peer is closing the connection cleanly.
    pub const CLOSE_NOTIFY: AlertDescription = AlertDescription(0);
    /// `handshake_failure` (40): the peer could not agree on acceptable security parameters.
    pub const HANDSHAKE_FAILURE: AlertDescription = AlertDescription(40);
    /// `bad_certificate` (42): the peer found our certificate corrupt or otherwise unacceptable.
    pub const BAD_CERTIFICATE: AlertDescription = AlertDescription(42);
    /// `unknown_ca` (48): the peer could not chain our certificate to a root it trusts.
    pub const UNKNOWN_CA: AlertDescription = AlertDescription(48);
    /// `protocol_version` (70): the peer does not support a TLS version we offered.
    pub const PROTOCOL_VERSION: AlertDescription = AlertDescription(70);
}

/// What went wrong. Match with a wildcard arm: more variants may be added.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The peer sent a fatal alert.
    AlertReceived(AlertDescription),
    /// The peer's certificate was rejected (reason text).
    InvalidCertificate(String),
    /// The peer broke the protocol (we sent the matching alert).
    PeerMisbehaved(String),
    /// The peer offers nothing we support (no common suite, group, signature scheme or version).
    PeerIncompatible(String),
    /// A configuration or I/O problem.
    General(String),
    /// Encrypted Client Hello was offered but the server did not accept it. The handshake was finished against the
    /// configuration's public name (so `retry_configs` come from an authenticated server) and abandoned; nothing was
    /// sent for the real name. Retry with `retry_configs` (an ECHConfigList) via `ClientConfig::with_ech`, or, if the
    /// application allows it, connect without ECH.
    EchRejected {
        /// The ECHConfigList the server supplied for a retry, as raw bytes; `None` if it supplied none.
        retry_configs: Option<Vec<u8>>,
        /// The public name of the ECH configuration that was used (the name the abandoned handshake was verified against).
        public_name: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::AlertReceived(a) => write!(f, "received fatal alert: {}", a.0),
            Error::InvalidCertificate(s) => write!(f, "invalid peer certificate: {s}"),
            Error::PeerMisbehaved(s) => write!(f, "peer is misbehaving: {s}"),
            Error::PeerIncompatible(s) => write!(f, "peer is incompatible: {s}"),
            Error::General(s) => write!(f, "{s}"),
            Error::EchRejected { public_name, .. } => write!(f, "the server did not accept Encrypted Client Hello (public name {public_name})"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

pub(crate) fn map_err(e: TlsError) -> Error {
    match &e {
        TlsError::Alert(d) => Error::AlertReceived(AlertDescription(*d)),
        TlsError::Certificate(_) | TlsError::PinMismatch => Error::InvalidCertificate(e.to_string()),
        TlsError::EchRejected { retry_configs, public_name } => Error::EchRejected { retry_configs: retry_configs.clone(), public_name: public_name.clone() },
        TlsError::Protocol(p) if p.alert == 40 || p.alert == 70 => Error::PeerIncompatible(p.reason.to_string()),
        TlsError::Protocol(p) => Error::PeerMisbehaved(p.reason.to_string()),
        _ => Error::General(e.to_string()),
    }
}

// ------------------------------------------------------------------------------------------------ DER wrappers

/// A DER-encoded certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertDer<'a>(Cow<'a, [u8]>);

impl<'a> CertDer<'a> {
    /// Copies the bytes if they are only borrowed, giving a value that no longer depends on the original buffer.
    pub fn into_owned(self) -> CertDer<'static> {
        CertDer(Cow::Owned(self.0.into_owned()))
    }
}
impl From<Vec<u8>> for CertDer<'static> {
    fn from(v: Vec<u8>) -> Self {
        CertDer(Cow::Owned(v))
    }
}
impl<'a> From<&'a [u8]> for CertDer<'a> {
    fn from(v: &'a [u8]) -> Self {
        CertDer(Cow::Borrowed(v))
    }
}
impl AsRef<[u8]> for CertDer<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Deref for CertDer<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

macro_rules! key_der {
    ($name:ident) => {
        #[doc = concat!("A private key in DER form, held as `", stringify!($name), "`. Its `Debug` output never shows the key bytes.")]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name<'a>(Cow<'a, [u8]>);
        impl<'a> $name<'a> {
            /// The raw DER bytes of the private key. Handle them as secret material: do not log or store them unprotected.
            pub fn secret_der(&self) -> &[u8] {
                &self.0
            }
        }
        impl From<Vec<u8>> for $name<'static> {
            fn from(v: Vec<u8>) -> Self {
                $name(Cow::Owned(v))
            }
        }
        impl<'a> From<&'a [u8]> for $name<'a> {
            fn from(v: &'a [u8]) -> Self {
                $name(Cow::Borrowed(v))
            }
        }
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(..)")) // never prints key bytes
            }
        }
    };
}
key_der!(Pkcs8Der);
key_der!(Sec1Der);
key_der!(Pkcs1Der);

/// A DER private key in one of the three standard encodings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyDer<'a> {
    /// PKCS#1 `RSA PRIVATE KEY` (RSA keys only).
    Pkcs1(Pkcs1Der<'a>),
    /// SEC1 `EC PRIVATE KEY` (elliptic-curve keys).
    Sec1(Sec1Der<'a>),
    /// PKCS#8 `PRIVATE KEY` (the generic container; any supported key type).
    Pkcs8(Pkcs8Der<'a>),
}
impl<'a> From<Pkcs8Der<'a>> for KeyDer<'a> {
    fn from(k: Pkcs8Der<'a>) -> Self {
        KeyDer::Pkcs8(k)
    }
}
impl<'a> From<Sec1Der<'a>> for KeyDer<'a> {
    fn from(k: Sec1Der<'a>) -> Self {
        KeyDer::Sec1(k)
    }
}
impl<'a> From<Pkcs1Der<'a>> for KeyDer<'a> {
    fn from(k: Pkcs1Der<'a>) -> Self {
        KeyDer::Pkcs1(k)
    }
}
impl KeyDer<'_> {
    fn to_pem(&self) -> String {
        match self {
            KeyDer::Pkcs8(k) => pem::pem_encode("PRIVATE KEY", k.secret_der()),
            KeyDer::Sec1(k) => pem::pem_encode("EC PRIVATE KEY", k.secret_der()),
            KeyDer::Pkcs1(k) => pem::pem_encode("RSA PRIVATE KEY", k.secret_der()),
        }
    }
}

/// PEM loading: every certificate, and the first private key, of a PEM text.
pub mod pem_load {
    use super::*;

    /// Decodes every `CERTIFICATE` block in `pem_text`, in order. Text outside the blocks is ignored; an unterminated or undecodable block is an error.
    pub fn certs(pem_text: &str) -> Result<Vec<CertDer<'static>>, Error> {
        let mut out = Vec::new();
        let mut rest = pem_text;
        while let Some(i) = rest.find("-----BEGIN CERTIFICATE-----") {
            let tail = &rest[i..];
            let end = tail.find("-----END CERTIFICATE-----").ok_or_else(|| Error::General("unterminated PEM block".into()))?;
            let block = &tail[..end + "-----END CERTIFICATE-----".len()];
            out.push(CertDer::from(pem::pem_decode("CERTIFICATE", block).map_err(|e| Error::General(e.to_string()))?));
            rest = &tail[end..][1..];
        }
        Ok(out)
    }

    /// Decodes a private key from `pem_text`, trying the labels `PRIVATE KEY` (PKCS#8), `EC PRIVATE KEY` (SEC1) and `RSA PRIVATE KEY` (PKCS#1) in that order and using the first one present. `Ok(None)` means no such block was found.
    pub fn private_key(pem_text: &str) -> Result<Option<KeyDer<'static>>, Error> {
        for (label, mk) in [
            ("PRIVATE KEY", (|d| KeyDer::Pkcs8(d.into())) as fn(Vec<u8>) -> KeyDer<'static>),
            ("EC PRIVATE KEY", |d| KeyDer::Sec1(d.into())),
            ("RSA PRIVATE KEY", |d| KeyDer::Pkcs1(d.into())),
        ] {
            if pem_text.contains(&format!("-----BEGIN {label}-----")) {
                return pem::pem_decode(label, pem_text).map(|d| Some(mk(d))).map_err(|e| Error::General(e.to_string()));
            }
        }
        Ok(None)
    }
}

/// The name a client expects the server to have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerName<'a> {
    /// A host name, such as `example.com`; it is checked against the certificate's DNS names.
    DnsName(Cow<'a, str>),
    /// An IPv4 or IPv6 address; it is checked against the certificate's IP address entries.
    IpAddress(IpAddr),
}

/// The text is not a valid DNS name or IP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidNameError;
impl fmt::Display for InvalidNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid dns name")
    }
}
impl std::error::Error for InvalidNameError {}

impl<'a> PeerName<'a> {
    /// Returns a copy that owns its text, so it can outlive the string it was parsed from.
    pub fn to_owned(&self) -> PeerName<'static> {
        match self {
            PeerName::DnsName(n) => PeerName::DnsName(Cow::Owned(n.to_string())),
            PeerName::IpAddress(a) => PeerName::IpAddress(*a),
        }
    }
    /// The name as text (an IP address is written in its usual form).
    pub fn to_str(&self) -> Cow<'_, str> {
        match self {
            PeerName::DnsName(n) => Cow::Borrowed(n),
            PeerName::IpAddress(a) => Cow::Owned(a.to_string()),
        }
    }
}
fn parse_name(s: &str) -> Result<IpOrDns, InvalidNameError> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(IpOrDns::Ip(ip));
    }
    crate::tls::cert::validate_host(s).map_err(|_| InvalidNameError)?;
    Ok(IpOrDns::Dns)
}
enum IpOrDns {
    Ip(IpAddr),
    Dns,
}
impl<'a> TryFrom<&'a str> for PeerName<'a> {
    type Error = InvalidNameError;
    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        Ok(match parse_name(s)? {
            IpOrDns::Ip(ip) => PeerName::IpAddress(ip),
            IpOrDns::Dns => PeerName::DnsName(Cow::Borrowed(s)),
        })
    }
}
impl TryFrom<String> for PeerName<'static> {
    type Error = InvalidNameError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Ok(match parse_name(&s)? {
            IpOrDns::Ip(ip) => PeerName::IpAddress(ip),
            IpOrDns::Dns => PeerName::DnsName(Cow::Owned(s)),
        })
    }
}
impl From<IpAddr> for PeerName<'static> {
    fn from(a: IpAddr) -> Self {
        PeerName::IpAddress(a)
    }
}

// ------------------------------------------------------------------------------------------------ trust anchors

/// Trusted root certificates.
#[derive(Default)]
pub struct TrustRoots {
    inner: Arc<TrustStore>,
}

impl TrustRoots {
    /// Creates an empty root store. A client refuses to start with an empty store, so add roots with [`TrustRoots::add`] first.
    pub fn empty() -> Self {
        TrustRoots { inner: Arc::new(TrustStore::new()) }
    }
    /// Adds one DER certificate; refused when it cannot be parsed as a trust anchor.
    pub fn add(&mut self, der: CertDer<'_>) -> Result<(), Error> {
        let store = Arc::get_mut(&mut self.inner).ok_or_else(|| Error::General("the root store is already in use".into()))?;
        store.add_der(&der).map_err(|e| Error::InvalidCertificate(format!("{e:?}")))
    }
    /// Adds every parsable certificate; returns (added, ignored).
    pub fn add_parsable_certificates<'a>(&mut self, certs: impl IntoIterator<Item = CertDer<'a>>) -> (usize, usize) {
        let (mut ok, mut bad) = (0, 0);
        for c in certs {
            if self.add(c).is_ok() {
                ok += 1;
            } else {
                bad += 1;
            }
        }
        (ok, bad)
    }
    /// The operating system's trust store.
    pub fn from_system() -> Result<TrustRoots, Error> {
        Ok(TrustRoots { inner: Arc::new(TrustStore::from_system().map_err(Error::General)?) })
    }
    /// Number of trust anchors in the store.
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    /// True if the store holds no trust anchors.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

// ------------------------------------------------------------------------------------------------ revocation

/// What a client does with OCSP stapling (RFC 6066 section 8). FerroTLS never contacts an OCSP responder itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspPolicy {
    /// Do not ask for a staple (a must-staple certificate is then refused).
    Off,
    /// Ask; a valid "revoked" staple ends the handshake, a missing or unusable staple is tolerated unless the
    /// certificate demands one (must-staple, RFC 7633). The default.
    Opportunistic,
    /// Refuse every server certificate without a valid, current, "good" staple.
    Require,
}

/// What to do with a certificate that no usable CRL speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownRevocation {
    /// Accept it (soft-fail). Certificates a valid CRL lists are still refused.
    Allow,
    /// Refuse it (hard-fail).
    Deny,
}

/// Certificate revocation lists the application obtained itself (FerroTLS never downloads anything). A CRL counts
/// only when its signature verifies under the CA that issued the certificate and it is within its validity window;
/// CRLs using features that are not implemented (delta, indirect, partial-reason) are refused when added.
pub struct RevocationList {
    inner: crate::tls::cert::Revocation,
}

impl RevocationList {
    /// Creates an empty list. `unknown` decides what happens to certificates that no CRL in the list covers.
    pub fn new(unknown: UnknownRevocation) -> Self {
        let u = match unknown {
            UnknownRevocation::Allow => crate::tls::cert::UnknownStatus::Allow,
            UnknownRevocation::Deny => crate::tls::cert::UnknownStatus::Deny,
        };
        RevocationList { inner: crate::tls::cert::Revocation::new(u) }
    }
    /// Adds one DER-encoded CRL.
    pub fn add_crl(&mut self, der: &[u8]) -> Result<(), Error> {
        self.inner.add_crl_der(der).map_err(|e| Error::InvalidCertificate(format!("CRL: {e}")))
    }
    /// Adds every `X509 CRL` PEM block; returns (added, ignored).
    pub fn add_crls_pem(&mut self, pem: &str) -> (usize, usize) {
        self.inner.add_crl_pem(pem)
    }
    /// Number of CRLs added so far.
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    /// True if no CRL has been added.
    pub fn is_empty(&self) -> bool {
        self.inner.len() == 0
    }
}

// ------------------------------------------------------------------------------------------------ configuration

/// The negotiated cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherSuite(crate::tls::aead::Alg);
impl CipherSuite {
    /// The record-protection (AEAD) algorithm of this suite, as the crate's internal algorithm identifier.
    pub fn alg(&self) -> crate::tls::aead::Alg {
        self.0
    }
}

/// A TLS 1.3 cipher suite, for `with_tls13_suites`. The order of a list is the order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Suite {
    /// `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446). On by default.
    ChaCha20Poly1305Sha256,
    /// `TLS_AES_128_GCM_SHA256` (RFC 8446). On by default.
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (RFC 8446). On by default.
    Aes256GcmSha384,
    /// TLS_AES_128_CCM_SHA256 (RFC 8446): for peers that only have CCM (constrained devices). Off unless listed.
    Aes128CcmSha256,
    /// TLS_AES_128_CCM_8_SHA256: like the above with an 8 byte authentication tag, so a forged record is accepted with probability
    /// 2^-64 per attempt instead of 2^-128. Only for peers that cannot do better. Off unless listed.
    Aes128Ccm8Sha256,
    /// TLS_ECDHE_ECDSA_WITH_AES_256_CCM (RFC 7251) for TLS 1.2 and DTLS 1.2 ONLY, with an ECDSA certificate: TLS 1.3 has no AES-256-CCM suite,
    /// so listing this does nothing there. Off unless listed.
    Aes256CcmTls12,
    /// TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 (RFC 7251), TLS 1.2 / DTLS 1.2 only, 8 byte tag (see `Aes128Ccm8Sha256`). Off unless listed.
    Aes256Ccm8Tls12,
}

impl Tls13Suite {
    /// What a configuration uses when `with_tls13_suites` is not called: the three GCM/ChaCha suites, most preferred first.
    pub const DEFAULT: [Tls13Suite; 3] = [Tls13Suite::ChaCha20Poly1305Sha256, Tls13Suite::Aes128GcmSha256, Tls13Suite::Aes256GcmSha384];
    fn inner(self) -> crate::tls::aead::Alg {
        use crate::tls::aead::Alg;
        match self {
            Tls13Suite::ChaCha20Poly1305Sha256 => Alg::ChaCha20Poly1305,
            Tls13Suite::Aes128GcmSha256 => Alg::Aes128Gcm,
            Tls13Suite::Aes256GcmSha384 => Alg::Aes256Gcm,
            Tls13Suite::Aes128CcmSha256 => Alg::Aes128Ccm,
            Tls13Suite::Aes128Ccm8Sha256 => Alg::Aes128Ccm8,
            Tls13Suite::Aes256CcmTls12 => Alg::Aes256Ccm,
            Tls13Suite::Aes256Ccm8Tls12 => Alg::Aes256Ccm8,
        }
    }
}

fn suite_list(suites: &[Tls13Suite]) -> Result<Vec<crate::tls::aead::Alg>, Error> {
    if suites.is_empty() {
        return Err(Error::General("at least one cipher suite is required".into()));
    }
    for (i, s) in suites.iter().enumerate() {
        if suites[..i].contains(s) {
            return Err(Error::General(format!("cipher suite {s:?} is listed twice")));
        }
    }
    Ok(suites.iter().map(|s| s.inner()).collect())
}

/// A key-exchange group, for `with_groups`. The order of a list is the order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchangeGroup {
    /// Post-quantum hybrid ML-KEM-768 + X25519 (TLS 1.3 only). Makes the ClientHello about 1.2 KB larger.
    X25519MlKem768,
    /// The X25519 elliptic curve (RFC 7748).
    X25519,
    /// The NIST P-256 curve (also called secp256r1 or prime256v1).
    Secp256r1,
    /// The NIST P-384 curve (secp384r1).
    Secp384r1,
    /// RFC 7919 finite-field Diffie-Hellman groups (TLS 1.3 only). Never in `DEFAULT`; list them in `with_groups` to use them.
    /// A key share is 256 to 1024 bytes and a handshake with the larger ones is much slower than with the curves.
    Ffdhe2048,
    /// The 3072-bit RFC 7919 group.
    Ffdhe3072,
    /// The 4096-bit RFC 7919 group.
    Ffdhe4096,
    /// The 6144-bit RFC 7919 group.
    Ffdhe6144,
    /// The 8192-bit RFC 7919 group.
    Ffdhe8192,
}

impl KeyExchangeGroup {
    /// The groups a configuration uses when `with_groups` is not called, most preferred first.
    pub const DEFAULT: [KeyExchangeGroup; 4] =
        [KeyExchangeGroup::X25519MlKem768, KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1, KeyExchangeGroup::Secp384r1];

    fn inner(self) -> crate::tls::kx::Group {
        use crate::tls::kx::Group;
        match self {
            KeyExchangeGroup::X25519MlKem768 => Group::X25519MlKem768,
            KeyExchangeGroup::X25519 => Group::X25519,
            KeyExchangeGroup::Secp256r1 => Group::Secp256r1,
            KeyExchangeGroup::Secp384r1 => Group::Secp384r1,
            KeyExchangeGroup::Ffdhe2048 => Group::Ffdhe2048,
            KeyExchangeGroup::Ffdhe3072 => Group::Ffdhe3072,
            KeyExchangeGroup::Ffdhe4096 => Group::Ffdhe4096,
            KeyExchangeGroup::Ffdhe6144 => Group::Ffdhe6144,
            KeyExchangeGroup::Ffdhe8192 => Group::Ffdhe8192,
        }
    }
}

/// Validates a preference list: not empty, no duplicates.
fn group_list(groups: &[KeyExchangeGroup]) -> Result<Vec<crate::tls::kx::Group>, Error> {
    if groups.is_empty() {
        return Err(Error::General("at least one key-exchange group is required".into()));
    }
    for (i, g) in groups.iter().enumerate() {
        if groups[..i].contains(g) {
            return Err(Error::General(format!("key-exchange group {g:?} is listed twice")));
        }
    }
    Ok(groups.iter().map(|g| g.inner()).collect())
}

/// Whether a server insists on a client certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// A client without a valid certificate is refused.
    Required,
    /// A client may connect without one; if it offers one, it must be valid.
    Optional,
    /// DTLS 1.3 only: the handshake does not ask for a certificate; the application may ask afterwards with `request_client_auth` (RFC 8446
    /// section 4.6.2), to a client that offered `post_handshake_auth`. A client may decline; an answer that is given must be valid. Every other
    /// protocol (TLS, DTLS 1.2) treats this as `Optional` and asks in the handshake.
    PostHandshake,
}

/// The hash an external PSK is bound to (RFC 8446 section 4.2.11): only cipher suites with this hash can use it. SHA-256 is the default
/// everywhere; the 128-bit AES and ChaCha20 suites use it, `Sha384` goes with `TLS_AES_256_GCM_SHA384`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PskHash {
    /// SHA-256: the default; usable with the AES-128 and ChaCha20 suites.
    Sha256,
    /// SHA-384: for `TLS_AES_256_GCM_SHA384`.
    Sha384,
}

/// How an external PSK is combined with a key exchange (RFC 8446 section 4.2.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PskKeyExchange {
    /// `psk_dhe_ke` only (the default): a fresh (EC)DHE secret is mixed in, so a PSK that leaks later does not open recorded sessions.
    Dhe,
    /// Client: offers `psk_dhe_ke` and `psk_ke`, the server decides. Server: also accepts `psk_ke` from a client that offers nothing better
    /// (when both are offered the server still takes `psk_dhe_ke`).
    DheOrKe,
    /// Client: offers `psk_ke` only. Server: as `DheOrKe`. WITHOUT FORWARD SECRECY: whoever gets the PSK later can read every recorded session
    /// that used `psk_ke`. For devices that cannot afford a key exchange.
    KeOnly,
}

/// The most external PSKs one ClientHello offers.
pub const MAX_OFFERED_PSKS: usize = 8;

/// Client configuration. Built once, then shared between sessions in an `Arc`.
pub struct ClientConfig {
    ext_psks: Vec<crate::tls::ticket::ExternalPsk>,
    alpn: Vec<Vec<u8>>,
    roots: Arc<TrustStore>,
    identity: Option<Arc<ClientIdentity>>,
    extra_identities: Vec<Arc<ClientIdentity>>,
    identity_resolver: Option<Arc<dyn crate::tls::conn::ClientCertResolver>>,
    tickets: Option<Arc<TicketStore>>,
    tls12: bool,
    tls13: bool,
    allow_no_ems: bool,
    cert_compression: bool,
    delegated_credentials: bool,
    revocation: Option<Arc<crate::tls::cert::Revocation>>,
    ocsp: OcspPolicy,
    groups: Option<Vec<crate::tls::kx::Group>>,
    suites: Option<Vec<crate::tls::aead::Alg>>,
    key_log: Option<Arc<dyn KeyLog>>,
    ech: Option<crate::tls::ech::EchSetup>,
    ech_grease: bool,
}

impl ClientConfig {
    /// A client that trusts exactly `roots`. An empty set is refused: such a client could never connect.
    pub fn new(roots: &TrustRoots) -> Result<Self, Error> {
        if roots.is_empty() {
            return Err(Error::General("the trust roots are empty; no server could ever be accepted".into()));
        }
        Ok(ClientConfig { alpn: Vec::new(), roots: roots.inner.clone(), identity: None, extra_identities: Vec::new(), identity_resolver: None, tickets: Some(Arc::new(TicketStore::new())), tls12: true, tls13: true, allow_no_ems: false, cert_compression: false, delegated_credentials: false, revocation: None, ocsp: OcspPolicy::Opportunistic, groups: None, suites: None, key_log: None, ech: None, ech_grease: false, ext_psks: Vec::new() })
    }
    /// A client with **no** trust roots, for use only with APIs that pin the peer's certificate by fingerprint
    /// (`dtls::DtlsOptions::peer_fingerprint`). Used with an ordinary TLS connection it rejects every server.
    pub fn for_pinned_peers() -> Self {
        ClientConfig { alpn: Vec::new(), roots: TrustRoots::empty().inner.clone(), identity: None, extra_identities: Vec::new(), identity_resolver: None, tickets: Some(Arc::new(TicketStore::new())), tls12: true, tls13: true, allow_no_ems: false, cert_compression: false, delegated_credentials: false, revocation: None, ocsp: OcspPolicy::Opportunistic, groups: None, suites: None, key_log: None, ech: None, ech_grease: false, ext_psks: Vec::new() }
    }
    /// An external pre-shared key (DTLS 1.3 only, for now): `identity` names it to the server, `secret` (at least 16 bytes) is the shared key.
    /// It is offered with `psk_dhe_ke` (a fresh key exchange on top, so past sessions stay safe if the PSK leaks later) when no resumption ticket
    /// is at hand; when the server takes it no certificate is exchanged or checked. A server that does not take it runs the usual certificate
    /// handshake. Needs a cipher suite with the PSK's hash.
    pub fn with_external_psk(self, identity: &[u8], secret: &[u8], hash: PskHash) -> Result<Self, Error> {
        self.with_external_psk_ke(identity, secret, hash, PskKeyExchange::Dhe)
    }
    /// As `with_external_psk`, choosing which PSK key-exchange modes are offered (see [`PskKeyExchange`]).
    pub fn with_external_psk_ke(mut self, identity: &[u8], secret: &[u8], hash: PskHash, mode: PskKeyExchange) -> Result<Self, Error> {
        let mut p = crate::tls::ticket::ExternalPsk::new(identity, secret, hash == PskHash::Sha384).map_err(Error::General)?;
        p.ke = mode as u8;
        // several PSKs may be offered in one hello (the server picks the first it knows); an identity once only
        if self.ext_psks.iter().any(|x| x.identity == p.identity) {
            return Err(Error::General("this PSK identity was already added".into()));
        }
        if self.ext_psks.len() >= MAX_OFFERED_PSKS {
            return Err(Error::General("too many PSKs for one ClientHello".into()));
        }
        self.ext_psks.push(p);
        Ok(self)
    }
    /// A client for a server that is reached by a pre-shared key only (`with_external_psk`): no trust roots, so a server that does not take the PSK
    /// (and would have to prove itself with a certificate) is refused. The same as [`ClientConfig::for_pinned_peers`].
    pub fn psk_only() -> Self {
        Self::for_pinned_peers()
    }
    /// Application protocols to offer (ALPN), most preferred first, each 1 to 255 bytes.
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Result<Self, Error> {
        if protocols.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(Error::General("an ALPN protocol name must be 1 to 255 bytes".into()));
        }
        self.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        Ok(self)
    }
    /// The certificate to present when a server asks for one (mutual TLS).
    pub fn with_identity(mut self, chain: Vec<CertDer<'static>>, key: KeyDer<'static>) -> Result<Self, Error> {
        let key = PrivateKey::from_pem(&key.to_pem()).map_err(Error::General)?;
        let id = ClientIdentity::new(chain.into_iter().map(|c| c.0.into_owned()).collect(), key).map_err(Error::General)?;
        self.identity = Some(Arc::new(id));
        Ok(self)
    }
    /// Another client certificate. With several (this and `with_identity`), the one that fits the server's CertificateRequest is
    /// presented: its key must be able to sign with a scheme the server accepts, and one of its certificates must be issued by
    /// (or be) a CA the server listed; when the server lists none, the first usable one goes. If none fits, no certificate is sent
    /// (never one the server did not ask for). With exactly one identity configured it is always offered.
    pub fn add_identity(mut self, chain: Vec<CertDer<'static>>, key: KeyDer<'static>) -> Result<Self, Error> {
        let key = PrivateKey::from_pem(&key.to_pem()).map_err(Error::General)?;
        let id = ClientIdentity::new(chain.into_iter().map(|c| c.0.into_owned()).collect(), key).map_err(Error::General)?;
        self.extra_identities.push(Arc::new(id));
        Ok(self)
    }
    /// Lets `resolver` choose the client certificate for each CertificateRequest (a certificate store, a hardware token wrapper,
    /// per-server policy). Its answer is final: `None` sends no certificate. See [`ResolvesClientCert`].
    pub fn with_client_cert_resolver(mut self, resolver: Arc<dyn ResolvesClientCert>) -> Self {
        self.identity_resolver = Some(Arc::new(ClientResolverBridge(resolver)));
        self
    }
    /// Also accept a TLS 1.2 server that does NOT support extended_master_secret (RFC 7627), such as LibreSSL. Off by default:
    /// without the extension the master secret is the legacy one of RFC 5246, open to the triple-handshake attack. Such a connection never
    /// resumes and keeps no ticket; a server that sent the extension in the original handshake is still refused if it drops it later.
    /// Turn this on only for a known peer, not as a general fallback.
    pub fn allow_no_extended_master_secret(mut self) -> Self {
        self.allow_no_ems = true;
        self
    }
    /// Offer certificate compression (RFC 8879, zlib) in TLS 1.3: a server that supports it may send its certificate chain compressed,
    /// which saves a few hundred to a few thousand bytes per handshake. Off by default. The decompressor is bounded (output never above
    /// 64 KiB and exactly the announced length); see docs/CERT-COMPRESSION.md. Certificates this client sends are not compressed.
    pub fn offer_certificate_compression(mut self) -> Self {
        self.cert_compression = true;
        self
    }
    /// Offer delegated credentials (RFC 9345) in TLS 1.3: a server may then prove itself with a short-lived key that its certificate authorised
    /// (the certificate must carry the DelegationUsage extension, the credential is valid for at most 7 days, and the delegated key is Ed25519 or
    /// ECDSA P-256/P-384). The certificate chain is verified exactly as without it. Off by default; has no effect with a pinned key. Status:
    /// tested against FerroTLS servers only, no other implementation was available (see docs/DELEGATED-CREDENTIALS.md).
    /// `Session::delegated_credential` tells afterwards whether it was used.
    pub fn offer_delegated_credentials(mut self) -> Self {
        self.delegated_credentials = true;
        self
    }
    /// Speak TLS 1.3 only. By default a client also offers TLS 1.2 (ECDHE + AEAD suites, extended master secret, no
    /// renegotiation) for servers that have no TLS 1.3; TLS 1.3 is always preferred.
    pub fn tls13_only(mut self) -> Self {
        self.tls12 = false;
        self
    }
    /// A client that speaks only TLS 1.2 (for compatibility tests and servers known to lack TLS 1.3). TLS 1.3 stays the
    /// default everywhere; there is no automatic fallback.
    #[doc(hidden)]
    pub fn tls12_only(mut self) -> Self {
        self.tls13 = false;
        self.tls12 = true;
        self
    }
    /// Key-exchange groups to offer, most preferred first (default `KeyExchangeGroup::DEFAULT`). To avoid the larger
    /// post-quantum ClientHello use `&[X25519, Secp256r1, Secp384r1]`; to require it, list only `X25519MlKem768`
    /// (such a client can then only talk TLS 1.3 to servers that have the hybrid).
    pub fn with_groups(mut self, groups: &[KeyExchangeGroup]) -> Result<Self, Error> {
        self.groups = Some(group_list(groups)?);
        Ok(self)
    }
    /// AEAD cipher suites to offer, most preferred first (default [`Tls13Suite::DEFAULT`]); the list also fixes which TLS 1.2 AEADs are offered. The AES-CCM suites (TLS 1.3, and TLS 1.2 ECDHE-ECDSA-AES128-CCM / -CCM8 of RFC 7251) are only used
    /// when listed here.
    pub fn with_tls13_suites(mut self, suites: &[Tls13Suite]) -> Result<Self, Error> {
        self.suites = Some(suite_list(suites)?);
        Ok(self)
    }
    /// Writes the traffic secrets of every connection to `log` (NSS key log format, readable by Wireshark). Off by
    /// default and never switched on by an environment variable on its own: pass `KeyLogFile::from_env()` yourself if
    /// you want `SSLKEYLOGFILE`. Anyone who can read the log can decrypt the recorded traffic.
    pub fn with_key_log(mut self, log: Arc<dyn KeyLog>) -> Self {
        self.key_log = Some(log);
        self
    }
    /// Encrypted Client Hello with this ECHConfigList (as published in a DNS HTTPS record, or a server's `retry_configs`):
    /// the real server name and ALPN travel encrypted inside a hello addressed to the config's public name. TLS 1.3
    /// only; A server that does not accept ECH makes the connection fail
    /// with `Error::EchRejected`; it is never silently retried without ECH.
    pub fn with_ech(mut self, config_list: &[u8]) -> Result<Self, Error> {
        if !self.tls13 {
            return Err(Error::General("Encrypted Client Hello needs TLS 1.3".into()));
        }
        self.ech = Some(crate::tls::ech::choose(config_list).map_err(|e| Error::General(e.to_string()))?);
        Ok(self)
    }
    /// Send a random (GREASE) encrypted_client_hello extension when no real ECH config is used, so that clients using ECH do
    /// not stand out from those that do not (RFC 9849 section 6.2). Whatever the server answers to it is ignored.
    pub fn with_ech_grease(mut self) -> Self {
        self.ech_grease = true;
        self
    }
    /// OCSP stapling policy (default `Opportunistic`).
    pub fn with_ocsp(mut self, policy: OcspPolicy) -> Self {
        self.ocsp = policy;
        self
    }
    /// Check server certificates against these CRLs (revoked ones are refused with `certificate_revoked`).
    /// A resumed session is not re-checked; use `without_resumption` where that matters.
    pub fn with_revocation(mut self, list: RevocationList) -> Self {
        self.revocation = Some(Arc::new(list.inner));
        self
    }
    /// A copy of this configuration with its OWN copy of the tickets held now (the original keeps its tickets). Use it to move a client's
    /// tickets to another process, or to check that a server really refuses a ticket shown twice (a ticket used in both copies is a replay).
    /// External PSKs are copied; ECH settings are not (the copy sends none).
    pub fn with_copied_tickets(&self) -> ClientConfig {
        ClientConfig {
            ext_psks: self.ext_psks.clone(),
            alpn: self.alpn.clone(),
            roots: self.roots.clone(),
            identity: self.identity.clone(),
            extra_identities: self.extra_identities.clone(),
            identity_resolver: self.identity_resolver.clone(),
            tickets: self.tickets.as_ref().map(|t| Arc::new(t.fork())),
            tls12: self.tls12,
            tls13: self.tls13,
            allow_no_ems: self.allow_no_ems,
            cert_compression: self.cert_compression,
            delegated_credentials: self.delegated_credentials,
            revocation: self.revocation.clone(),
            ocsp: self.ocsp,
            groups: self.groups.clone(),
            suites: self.suites.clone(),
            key_log: self.key_log.clone(),
            ech: None,
            ech_grease: self.ech_grease,
        }
    }
    /// Never resume earlier sessions: every connection does a full handshake (resumption is on by default).
    pub fn without_resumption(mut self) -> Self {
        self.tickets = None;
        self
    }
}

/// Server configuration. Built once, then shared between sessions in an `Arc`.
pub struct ServerConfig {
    inner: Arc<conn::ServerConfig>,
}

impl ServerConfig {
    pub(crate) fn shared_inner(&self) -> Arc<conn::ServerConfig> {
        self.inner.clone()
    }

    /// A server with one identity: certificate chain (leaf first) and its private key. The key must be
    /// ECDSA P-256 for browsers to accept it (see `conn::generate_identity_ecdsa`).
    pub fn new(chain: Vec<CertDer<'static>>, key: KeyDer<'static>) -> Result<Self, Error> {
        if chain.is_empty() {
            return Err(Error::General("no certificates given".into()));
        }
        let cert_pem: String = chain.iter().map(|c| pem::pem_encode("CERTIFICATE", c)).collect();
        let cfg = conn::ServerConfig::from_pem(&cert_pem, &key.to_pem()).map_err(Error::General)?;
        Ok(ServerConfig { inner: Arc::new(cfg) })
    }
    fn edit(&mut self) -> &mut conn::ServerConfig {
        Arc::get_mut(&mut self.inner).expect("a ServerConfig is only edited before it is shared")
    }
    /// A server with NO certificate, for devices that authenticate with pre-shared keys only (add them with `with_external_psk`; DTLS 1.3). A
    /// client that does not offer a PSK this server knows is refused with `handshake_failure`. Every other protocol (TLS, DTLS 1.2) refuses
    /// every client of such a configuration, since none can run without a certificate.
    pub fn psk_only() -> Self {
        ServerConfig { inner: Arc::new(conn::ServerConfig::psk_only()) }
    }
    /// An additional identity; the one whose names cover the client's SNI and whose key type the client accepts is used.
    pub fn with_identity(mut self, chain: Vec<CertDer<'static>>, key: KeyDer<'static>) -> Result<Self, Error> {
        let cert_pem: String = chain.iter().map(|c| pem::pem_encode("CERTIFICATE", c)).collect();
        self.edit().add_identity_pem(&cert_pem, &key.to_pem()).map_err(Error::General)?;
        Ok(self)
    }
    /// Consult `resolver` for every connection before the configured identities (see [`ResolvesServerCert`]).
    pub fn with_cert_resolver(mut self, resolver: Arc<dyn ResolvesServerCert>) -> Self {
        self.edit().set_cert_resolver(Some(Arc::new(ResolverBridge(resolver))));
        self
    }
    /// Also accept a TLS 1.2 client that does NOT support extended_master_secret (RFC 7627), such as LibreSSL. Off by default:
    /// without the extension the master secret is the legacy one of RFC 5246, open to the triple-handshake attack. Such a connection never
    /// resumes and issues no ticket; tickets are neither issued nor accepted for it.
    /// Turn this on only for known clients, not as a general fallback.
    pub fn allow_no_extended_master_secret(mut self) -> Self {
        self.edit().set_allow_no_ems(true);
        self
    }
    /// Answer a TLS 1.3 client's compress_certificate offer (RFC 8879, zlib) with a CompressedCertificate. Off by default. A client that
    /// does not offer it, a TLS 1.2 client and a resumed handshake are unaffected. See docs/CERT-COMPRESSION.md.
    pub fn with_certificate_compression(mut self) -> Self {
        self.edit().set_cert_compression(true);
        self
    }
    /// For tests of a misbehaving server only: attaches any credential unchecked, and with `force` sends it to clients that did not offer the extension.
    #[doc(hidden)]
    pub fn with_delegated_credential_unchecked_for_tests(mut self, credential: &[u8], key_pem: &str, force: bool) -> Result<Self, Error> {
        self.edit().set_delegated_credential_unchecked(credential, key_pem, force).map_err(Error::General)?;
        Ok(self)
    }
    /// Attach a delegated credential (RFC 9345) to the most recently added certificate: `credential` is the wire form and `key_pem` the PKCS#8 PEM
    /// of the delegated key, both from [`identity::delegated_credential`]. A TLS 1.3 client that offers the extension is then served with the delegated
    /// key signing CertificateVerify; every other client is unaffected. The credential is short-lived (at most 7 days from now): renew it before it
    /// expires, or clients that offered the extension refuse the connection. See docs/DELEGATED-CREDENTIALS.md.
    pub fn with_delegated_credential(mut self, credential: &[u8], key_pem: &str) -> Result<Self, Error> {
        self.edit().set_delegated_credential(credential, key_pem).map_err(Error::General)?;
        Ok(self)
    }
    /// Serve TLS 1.3 only. By default a server also accepts TLS 1.2 clients (ECDHE + AEAD suites, extended master
    /// secret required, no renegotiation; resumption by session ticket only when tickets are enabled); TLS 1.3 is always preferred.
    pub fn tls13_only(mut self) -> Self {
        self.edit().set_tls12(false);
        self
    }
    /// AEAD cipher suites to accept (TLS 1.3 and the matching TLS 1.2 ones), most preferred first (default [`Tls13Suite::DEFAULT`]); the first one the client also
    /// offers is used. The AES-CCM suites are only accepted when listed here.
    pub fn with_tls13_suites(mut self, suites: &[Tls13Suite]) -> Result<Self, Error> {
        let list = suite_list(suites)?;
        self.edit().set_suites(&list).map_err(Error::General)?;
        Ok(self)
    }
    /// Key-exchange groups to accept, most preferred first (default `KeyExchangeGroup::DEFAULT`). The server uses its
    /// most preferred group for which the client already sent a key share (no extra round trip); only when the client
    /// sent none does a HelloRetryRequest ask for the most preferred mutual group.
    pub fn with_groups(mut self, groups: &[KeyExchangeGroup]) -> Result<Self, Error> {
        let list = group_list(groups)?;
        self.edit().set_groups(&list).map_err(Error::General)?;
        Ok(self)
    }
    /// Writes the traffic secrets of every connection to `log` (see `ClientConfig::with_key_log`).
    pub fn with_key_log(mut self, log: Arc<dyn KeyLog>) -> Self {
        self.edit().set_key_log(Some(log));
        self
    }
    /// Accepts an external pre-shared key (DTLS 1.3 only, for now): a client that offers `identity` and proves it knows `secret` (at least 16 bytes)
    /// is authenticated by it and sent no certificate. Call it once per PSK. The cipher suite the server picks must have the PSK's hash, so
    /// with `PskHash::Sha384` list `TLS_AES_256_GCM_SHA384` first. The server still needs its certificate for clients that do not use a PSK.
    pub fn with_external_psk(self, identity: &[u8], secret: &[u8], hash: PskHash) -> Result<Self, Error> {
        self.with_external_psk_ke(identity, secret, hash, PskKeyExchange::Dhe)
    }
    /// As `with_external_psk`; with `DheOrKe` or `KeOnly` this PSK is also accepted in `psk_ke` mode (no key exchange, no forward secrecy) from a
    /// client that offers only that mode.
    pub fn with_external_psk_ke(mut self, identity: &[u8], secret: &[u8], hash: PskHash, mode: PskKeyExchange) -> Result<Self, Error> {
        let mut p = crate::tls::ticket::ExternalPsk::new(identity, secret, hash == PskHash::Sha384).map_err(Error::General)?;
        p.ke = mode as u8;
        let c = self.edit();
        if c.ext_psks.iter().any(|x| x.identity == p.identity) {
            return Err(Error::General("this PSK identity is already configured".into()));
        }
        c.ext_psks.push(p);
        Ok(self)
    }
    /// Application protocols served (ALPN), most preferred first.
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Result<Self, Error> {
        self.edit().set_alpn(protocols).map_err(Error::General)?;
        Ok(self)
    }
    /// Ask clients for a certificate that leads to `roots` (mutual TLS). Session tickets stay off while this is set.
    pub fn with_client_auth(mut self, roots: &TrustRoots, mode: ClientAuth) -> Result<Self, Error> {
        if roots.is_empty() {
            return Err(Error::General("no trust roots for client authentication".into()));
        }
        let mut policy = ClientCertPolicy::new(roots.inner.clone(), mode == ClientAuth::Required);
        policy.post_handshake = mode == ClientAuth::PostHandshake;
        self.edit().set_client_cert_policy(Some(policy));
        Ok(self)
    }
    /// Staples this DER OCSP response to clients that ask for one. The application fetches and refreshes it
    /// (FerroTLS makes no network requests); clients ignore a response that is stale or not for this certificate.
    pub fn with_ocsp_response(mut self, der: Vec<u8>) -> Result<Self, Error> {
        if !self.edit().set_ocsp_response(Some(der)) {
            return Err(Error::General("the OCSP response is empty or larger than the limit".into()));
        }
        Ok(self)
    }
    /// Check client certificates against these CRLs; call after `with_client_auth`.
    pub fn with_client_revocation(mut self, list: RevocationList) -> Result<Self, Error> {
        if !self.edit().set_client_revocation(Some(Arc::new(list.inner))) {
            return Err(Error::General("client revocation lists need with_client_auth first".into()));
        }
        Ok(self)
    }
    /// Issue stateless resumption tickets (one-hour lifetime unless `lifetime_secs` is given, at most 7 days).
    pub fn with_session_tickets(mut self, lifetime_secs: Option<u32>) -> Result<Self, Error> {
        let c = self.edit();
        c.enable_session_tickets().map_err(Error::General)?;
        if let Some(s) = lifetime_secs {
            c.set_session_ticket_lifetime(s).map_err(Error::General)?;
        }
        Ok(self)
    }
    /// Stateful resumption: tickets are random identifiers and the session state stays inside this process, at most `capacity` entries
    /// (the oldest is dropped first when full, which only costs that client a full handshake). With `single_use`, a TLS 1.3 ticket can
    /// be presented once; TLS 1.2 tickets stay reusable. Lifetime as for `with_session_tickets`. Not shared between server processes
    /// (use `with_session_ticket_keys` for that), and lost on restart. Secret state is wiped when an entry is removed.
    pub fn with_session_cache(mut self, capacity: usize, single_use: bool, lifetime_secs: Option<u32>) -> Result<Self, Error> {
        let c = self.edit();
        c.enable_session_cache(capacity, single_use).map_err(Error::General)?;
        if let Some(s) = lifetime_secs {
            c.set_session_ticket_lifetime(s).map_err(Error::General)?;
        }
        Ok(self)
    }
    /// Makes each sealed TLS 1.3 ticket work ONCE: the server remembers which tickets it has accepted (`TicketReplayStore`; use
    /// `MemoryTicketReplayStore::new(capacity)` inside one process, or your own store shared by every server that holds the ticket keys). A
    /// ticket shown a second time just gets a full handshake. The ticket is used up only after its binder verified, so copying a ticket off the
    /// wire does not spoil it for its owner. After a HelloRetryRequest the same ticket is not counted twice. Needs `with_session_tickets`,
    /// `with_rotating_session_tickets` or `with_session_ticket_keys` first (the cache has its own `single_use`). TLS 1.2 tickets stay reusable.
    /// Not available together with 0-RTT in a multi-server setup unless the store is shared (see `with_early_data`).
    pub fn with_ticket_replay_store(mut self, store: Arc<dyn TicketReplayStore>) -> Result<Self, Error> {
        self.edit().set_ticket_replay_store(store).map_err(Error::General)?;
        Ok(self)
    }
    /// TLS 1.3 HelloRetryRequest cookies (RFC 8446 section 4.2.2): every HelloRetryRequest carries a cookie (MAC'd with a key derived from
    /// `secret`, at least 16 bytes, valid `lifetime_secs`) and the second ClientHello must echo it; a bad, altered or expired cookie is a fatal
    /// illegal_parameter. With `always`, a cookie-only HelloRetryRequest is sent even to a client whose key share is usable. A cookie holds the
    /// first ClientHello's hash, so a front-end ([`stateless_hello_retry`]) can answer without keeping state. All servers that share `secret`
    /// accept each other's cookies. The cookie is not bound to a client address. Not used together with Encrypted Client Hello.
    pub fn with_hello_retry_cookies(mut self, secret: &[u8], lifetime_secs: u32, always: bool) -> Result<Self, Error> {
        self.edit().set_retry_cookies(secret, lifetime_secs, always).map_err(Error::General)?;
        Ok(self)
    }
    /// The stateless HelloRetryRequest front-end for this configuration (see [`stateless_hello_retry`]).
    pub fn stateless_hello_retry(&self, first_flight: &[u8]) -> StatelessRetry {
        stateless_hello_retry(&self.inner, first_flight)
    }
    /// Accept 0-RTT early data of up to `max_size` bytes (needs `with_session_tickets` or a variant first). Early data is
    /// sent before the handshake completes and TLS cannot make it replay-proof: this server refuses a ClientHello it has
    /// seen before (in this process only) and tickets whose age does not match its clock, but an attacker who can delay or
    /// resend packets may still get early data processed once more by ANOTHER server instance, and the data is not
    /// forward secret. Read it with [`Session::early_data`] and act on it only if repeating the action is harmless.
    /// Off by default.
    pub fn with_early_data(mut self, max_size: u32) -> Result<Self, Error> {
        self.edit().enable_early_data(max_size).map_err(Error::General)?;
        Ok(self)
    }
    /// Answers Encrypted Client Hello (RFC 9849). Each entry is one serialized ECHConfig (what [`generate_ech_config`] returns),
    /// its private key (32 bytes, 48 for P-384), and whether the config is sent to clients that were not accepted (`retry_configs`). The same
    /// server also works behind a client-facing server that forwards the inner hello. Fails when a key does not belong to its
    /// config or the config uses an unsupported suite. Publish [`ech_config_list`] of the configs, e.g. in DNS HTTPS records.
    pub fn with_ech<K: AsRef<[u8]>>(mut self, keys: &[(Vec<u8>, K, bool)]) -> Result<Self, Error> {
        let k = crate::tls::ech::ServerKeys::new(keys).map_err(Error::General)?;
        self.edit().enable_ech(k);
        Ok(self)
    }
    /// Like `with_session_tickets`, but the random ticket key replaces itself every `every` (1 second to 7 days), so
    /// recorded tickets stop being decryptable once the key is forgotten. A ticket opens for between one and two periods
    /// after it was issued (and never longer than `lifetime_secs`). For one server process: servers that must accept each
    /// other's tickets use `with_session_ticket_keys`.
    pub fn with_rotating_session_tickets(mut self, every: std::time::Duration, lifetime_secs: Option<u32>) -> Result<Self, Error> {
        let c = self.edit();
        c.enable_rotating_session_tickets(every).map_err(Error::General)?;
        if let Some(s) = lifetime_secs {
            c.set_session_ticket_lifetime(s).map_err(Error::General)?;
        }
        Ok(self)
    }
    /// Like `with_session_tickets`, with caller-held 32-byte secrets so several servers accept each other's tickets
    /// and keys can be rotated: `current` seals new tickets; `previous` (the old `current`) only opens ones issued
    /// before the rotation. Generate the secrets with a strong random source and keep them as secret as a private
    /// key; anyone holding them can forge tickets for any client that trusts this server's resumption. Rotate
    /// by restarting or rebuilding the config with the new pair (a config is immutable once shared).
    pub fn with_session_ticket_keys(mut self, current: &[u8; 32], previous: Option<&[u8; 32]>, lifetime_secs: Option<u32>) -> Result<Self, Error> {
        let c = self.edit();
        c.set_session_ticket_keys(current, previous);
        if let Some(s) = lifetime_secs {
            c.set_session_ticket_lifetime(s).map_err(Error::General)?;
        }
        Ok(self)
    }
}

pub use crate::tls::keylog::{ExportError, KeyLog, KeyLogFile};
pub use crate::tls::conn::{stateless_hello_retry, StatelessRetry};
pub use crate::tls::ticket::{MemoryTicketReplayStore, TicketReplayStore};

/// What a server's CertificateRequest says: the signature schemes it accepts and the CA names it listed (DER, may be empty).
pub use crate::tls::conn::CertRequestInfo;

/// A client certificate chain with its private key, to hand out from a [`ResolvesClientCert`]. Build it once and share the `Arc`.
pub struct ClientCertifiedKey(Arc<ClientIdentity>);

impl ClientCertifiedKey {
    /// Chain (leaf first) and the leaf's private key; checked: the key must match the leaf and every certificate parse.
    pub fn new(chain: Vec<CertDer<'static>>, key: KeyDer<'static>) -> Result<Self, Error> {
        let key = PrivateKey::from_pem(&key.to_pem()).map_err(Error::General)?;
        ClientIdentity::new(chain.into_iter().map(|c| c.0.into_owned()).collect(), key).map(|i| ClientCertifiedKey(Arc::new(i))).map_err(Error::General)
    }
}

/// Chooses the client certificate when a server asks for one. Runs on the handshake path: return quickly, never block on the
/// network. `None` presents no certificate. A returned key that cannot sign with a scheme the server accepts is not presented.
pub trait ResolvesClientCert: Send + Sync {
    /// Called when the server sends a CertificateRequest; returns the certificate and key to present, or `None` to present none.
    fn select(&self, request: &CertRequestInfo<'_>) -> Option<Arc<ClientCertifiedKey>>;
}

struct ClientResolverBridge(Arc<dyn ResolvesClientCert>);

impl crate::tls::conn::ClientCertResolver for ClientResolverBridge {
    fn select(&self, request: &CertRequestInfo<'_>) -> Option<Arc<ClientIdentity>> {
        self.0.select(request).map(|k| k.0.clone())
    }
}

/// What a [`ResolvesServerCert`] is told about a connecting client: SNI, accepted signature schemes, offered ALPN.
pub use crate::tls::conn::ClientHelloInfo;

/// A certificate chain with its private key, to hand out from a [`ResolvesServerCert`]. Build it once (when the
/// certificate is loaded or renewed) and share the `Arc`; every connection then costs a pointer copy.
pub struct CertifiedKey(Arc<conn::CertifiedKey>);

impl CertifiedKey {
    /// Chain (leaf first) and the leaf's private key; checked: the key must match the leaf and every certificate parse.
    pub fn new(chain: Vec<CertDer<'static>>, key: KeyDer<'static>) -> Result<Self, Error> {
        let cert_pem: String = chain.iter().map(|c| pem::pem_encode("CERTIFICATE", c)).collect();
        conn::CertifiedKey::from_pem(&cert_pem, &key.to_pem()).map(|k| CertifiedKey(Arc::new(k))).map_err(Error::General)
    }
}

/// Chooses the server identity per connection (hot reload, per-tenant or on-demand certificates). Runs on the
/// handshake path: return quickly, never block on the network. `None` means "no opinion": the identities of the
/// `ServerConfig` are used as usual. A returned key that cannot sign with any scheme the client accepts fails that
/// handshake; it never silently falls back to a different certificate.
pub trait ResolvesServerCert: Send + Sync {
    /// Called with the details of an incoming ClientHello; returns the identity to use for this connection, or `None` to use the `ServerConfig`'s own.
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>>;
}

struct ResolverBridge(Arc<dyn ResolvesServerCert>);
impl conn::CertResolver for ResolverBridge {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<conn::CertifiedKey>> {
        self.0.resolve(hello).map(|k| k.0.clone())
    }
}

// ------------------------------------------------------------------------------------------------ identities

/// Making certificates for a server of your own (local tools, tests). Nothing here talks to the network.
pub mod identity {
    use super::Error;

    fn conv(e: std::io::Error) -> Error {
        Error::General(e.to_string())
    }

    /// A self-signed ECDSA P-256 server identity valid for one year; `names` (host names and IP literals, the first
    /// is the common name) go into subjectAltName. Returns (certificate PEM, PKCS#8 private key PEM). Browsers
    /// accept ECDSA P-256 (not Ed25519) and still ask the user to trust a self-signed certificate once.
    pub fn self_signed(names: &[&str]) -> Result<(String, String), Error> {
        crate::tls::conn::generate_identity_ecdsa(names).map_err(conv)
    }

    /// A local certificate authority to import into a browser or system trust store once, so that identities issued
    /// with `issue` need no per-site warning. It is name-constrained to `permitted` (an empty list is refused) and
    /// valid for two years. Returns (CA certificate PEM, CA private key PEM); keep the key private.
    pub fn local_ca(common_name: &str, permitted: &[&str]) -> Result<(String, String), Error> {
        crate::tls::conn::generate_local_ca(common_name, permitted).map_err(conv)
    }

    /// A server identity signed by `local_ca` (valid 397 days) for `names`: (certificate PEM, private key PEM).
    pub fn issue(ca_cert_pem: &str, ca_key_pem: &str, names: &[&str]) -> Result<(String, String), Error> {
        crate::tls::conn::issue_identity(ca_cert_pem, ca_key_pem, names).map_err(conv)
    }

    /// Like `issue`, with the DelegationUsage extension (RFC 9345) so the certificate may sign delegated credentials (`delegated_credential`).
    pub fn issue_delegating(ca_cert_pem: &str, ca_key_pem: &str, names: &[&str]) -> Result<(String, String), Error> {
        crate::tls::conn::issue_delegating_identity(ca_cert_pem, ca_key_pem, names).map_err(conv)
    }

    /// A delegated credential (RFC 9345) for the certificate `cert_pem` (which must have the DelegationUsage extension), signed with its key
    /// `cert_key_pem`: a fresh ECDSA P-256 key valid `valid_secs` seconds counted from the certificate's `notBefore`, at most 7 days from now.
    /// Returns (credential wire form, delegated private key PEM) for [`ServerConfig::with_delegated_credential`](super::ServerConfig::with_delegated_credential).
    /// Credentials are meant to be short-lived: create new ones regularly.
    pub fn delegated_credential(cert_pem: &str, cert_key_pem: &str, valid_secs: u32) -> Result<(Vec<u8>, String), Error> {
        crate::tls::conn::issue_delegated_credential(cert_pem, cert_key_pem, valid_secs).map_err(conv)
    }
}

// ------------------------------------------------------------------------------------------------ connection

/// What `advance` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    bytes_to_send: usize,
    bytes_to_read: usize,
    peer_closed: bool,
}
impl Progress {
    /// Bytes of TLS data queued for the network after this call; send them with [`Session::send_to`].
    pub fn bytes_to_send(&self) -> usize {
        self.bytes_to_send
    }
    /// Bytes of decrypted application data ready to be read from the session.
    pub fn bytes_to_read(&self) -> usize {
        self.bytes_to_read
    }
    /// True once the peer has sent close_notify (it will send no more data).
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }
}

/// The part shared by `ClientSession` and `ServerSession` .
pub struct Session {
    eng: Engine<'static>,
    out: Vec<u8>,
    early: Vec<u8>,
    eof: bool,
    err: Option<Error>,
    /// The I/O kind of the failure, when it was an I/O condition (a truncated stream is `UnexpectedEof`).
    err_kind: Option<io::ErrorKind>,
}

impl Session {
    fn new(eng: Engine<'static>) -> Self {
        Session { eng, out: Vec::new(), early: Vec::new(), eof: false, err: None, err_kind: None }
    }

    fn collect(&mut self) {
        let taken = self.eng.take_output();
        if self.out.is_empty() {
            self.out = taken; // the common case: no copy
        } else {
            self.out.extend(taken);
        }
    }

    /// Hands TLS bytes you received to the session without going through a `Read` (sans-IO; process them with [`Session::advance`]).
    /// Any amount is fine, a record may arrive in pieces or several records at once. Use this when the bytes are already in memory;
    /// [`Session::recv_from`] is the same thing for a `Read` source.
    pub fn feed(&mut self, data: &[u8]) {
        if self.err.is_none() && !data.is_empty() {
            self.eng.feed(data);
        }
    }

    /// Tells the session that the peer closed its sending side (the transport reported end of stream). A stream that ends
    /// without close_notify is reported as an error by the reader.
    pub fn feed_eof(&mut self) {
        self.eof = true;
        self.eng.feed_eof();
    }

    /// Bytes waiting to be sent.
    pub(crate) fn out_len(&mut self) -> usize {
        self.collect();
        self.out.len()
    }

    /// Moves up to `dst.len()` pending output bytes into `dst`; returns how many.
    pub(crate) fn take_out_into(&mut self, dst: &mut [u8]) -> usize {
        self.collect();
        let n = dst.len().min(self.out.len());
        dst[..n].copy_from_slice(&self.out[..n]);
        self.out.drain(..n);
        n
    }

    /// Reads TLS bytes from `rd` (at most what the connection needs next). `Ok(0)` is end of stream.
    pub fn recv_from(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        if self.err.is_some() || self.eng.is_failed() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS connection failed"));
        }
        let want = self.eng.bytes_wanted().clamp(1, 16 * 1024 + 256);
        let mut buf = vec![0u8; want];
        let n = rd.read(&mut buf)?;
        if n == 0 {
            self.eof = true;
            self.eng.feed_eof();
        } else {
            self.eng.feed(&buf[..n]);
        }
        Ok(n)
    }

    /// Writes pending TLS bytes to `wr` (one `write` call). Returns how many were accepted.
    pub fn send_to(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        self.collect();
        if self.out.is_empty() {
            return Ok(0);
        }
        let n = wr.write(&self.out)?;
        self.out.drain(..n);
        Ok(n)
    }

    /// Processes everything read so far: handshake, decryption, alerts.
    pub fn advance(&mut self) -> Result<Progress, Error> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        if let Err(e) = self.eng.process() {
            self.collect(); // a fatal alert may be waiting
            if let TlsError::Io(io) = &e {
                self.err_kind = Some(io.kind());
            }
            let e = map_err(e);
            self.err = Some(e.clone());
            return Err(e);
        }
        if !self.eng.is_handshaking() && !self.early.is_empty() {
            let data = std::mem::take(&mut self.early);
            if let Err(e) = self.eng.write(&data) {
                let e = map_err(e);
                self.err = Some(e.clone());
                return Err(e);
            }
        }
        self.collect();
        Ok(Progress {
            bytes_to_send: self.out.len(),
            bytes_to_read: self.eng.plaintext_len(),
            peer_closed: self.eng.peer_closed(),
        })
    }

    /// True if the session is waiting for more bytes from the peer: it has not failed, the stream has not ended and no decrypted data is waiting to be read.
    pub fn wants_input(&self) -> bool {
        self.err.is_none() && !self.eof && !self.eng.peer_closed() && self.eng.plaintext_len() == 0
    }

    /// True if TLS bytes are queued and still have to be written to the peer (see [`Session::send_to`]).
    pub fn has_output(&self) -> bool {
        !self.out.is_empty()
    }

    /// True while the handshake has not finished (and the session has not failed). Application data flows only after this turns false.
    pub fn is_handshaking(&self) -> bool {
        self.err.is_none() && self.eng.is_handshaking()
    }

    /// Application data received so far.
    pub fn reader(&mut self) -> Reader<'_> {
        Reader { c: self }
    }

    /// Application data to send; buffered until the handshake has finished.
    pub fn writer(&mut self) -> Writer<'_> {
        Writer { c: self }
    }

    /// Queues close_notify (ignored before the handshake has finished, as nothing is secured yet).
    pub fn close(&mut self) {
        if self.eng.is_handshaking() || self.err.is_some() {
            return;
        }
        let _ = self.eng.close_notify();
        self.collect();
    }

    /// Rotates our sending keys (TLS 1.3 KeyUpdate) and asks the peer to do the same.
    pub fn rotate_keys(&mut self) -> Result<(), Error> {
        self.eng.key_update(true).map_err(map_err)?;
        self.collect();
        Ok(())
    }

    /// Runs `recv_from`/`advance`/`send_to` over `io` until the handshake is done (when it is not done yet)
    /// or until something was read and written. Returns (bytes read, bytes written).
    pub fn pump<T: Read + Write + ?Sized>(&mut self, io: &mut T) -> io::Result<(usize, usize)> {
        let mut dup = Dup(io);
        let io = &mut dup;
        let until_handshaked = self.is_handshaking();
        let (mut rd, mut wr) = (0usize, 0usize);
        let mut eof = false;
        loop {
            while self.has_output() {
                match self.send_to(io)? {
                    0 => break,
                    n => wr += n,
                }
            }
            if !until_handshaked && wr > 0 {
                return Ok((rd, wr));
            }
            if !eof && self.wants_input() {
                match self.recv_from(io)? {
                    0 => eof = true,
                    n => rd += n,
                }
            }
            if let Err(e) = self.advance() {
                let _ = self.send_to(io); // deliver the alert
                return Err(self.to_io(e));
            }
            match (eof, until_handshaked, self.is_handshaking()) {
                (_, true, false) | (_, false, _) => {
                    while self.has_output() {
                        match self.send_to(io)? {
                            0 => break,
                            n => wr += n,
                        }
                    }
                    return Ok((rd, wr));
                }
                (true, true, true) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of stream during the TLS handshake")),
                _ => {}
            }
        }
    }

    pub(crate) fn to_io(&self, e: Error) -> io::Error {
        io::Error::new(self.err_kind.unwrap_or(io::ErrorKind::InvalidData), e)
    }

    /// The application protocol agreed through ALPN (for example `b"h2"`), or `None` if none was agreed or the handshake has not finished.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.eng.info().and_then(|i| i.alpn_protocol())
    }
    /// Whether the server accepted Encrypted Client Hello (`None` until the handshake has finished).
    pub fn ech_accepted(&self) -> Option<bool> {
        self.eng.info().map(|i| i.ech_accepted())
    }
    /// Server: the 0-RTT bytes the client sent before the handshake completed (empty when none or not accepted).
    /// Replayable by an attacker: see [`ServerConfig::with_early_data`].
    pub fn early_data(&self) -> &[u8] {
        self.eng.info().map_or(&[], |i| i.early_data())
    }
    /// Whether 0-RTT early data was accepted on this connection (`None` until the handshake has finished).
    pub fn early_data_accepted(&self) -> Option<bool> {
        self.eng.info().map(|i| i.early_data_accepted())
    }
    /// Client: how many bytes of the early data given to the session went out as 0-RTT (`None` until the handshake has finished).
    /// All of them or none unless [`ClientSession::new_with_early_data_partial`] was used.
    pub fn early_data_sent(&self) -> Option<usize> {
        self.eng.info().map(|i| i.early_data_sent())
    }
    /// Whether this session resumed an earlier one from a ticket (`None` until the handshake has finished).
    pub fn resumed(&self) -> Option<bool> {
        self.eng.info().map(|i| i.resumed())
    }
    /// Client: whether the server took our external PSK, so no certificates were exchanged (`None` until the handshake has finished).
    /// Not a resumption: [`resumed`](Self::resumed) stays false.
    pub fn used_external_psk(&self) -> Option<bool> {
        self.eng.info().map(|i| i.used_external_psk())
    }
    /// Whether the PSK handshake ran without key exchange (psk_ke: no forward secrecy); `None` until the handshake has finished.
    pub fn psk_ke(&self) -> Option<bool> {
        self.eng.info().map(|i| i.psk_ke())
    }
    /// Server: the identity of the external PSK that authenticated the client (`None` before the handshake has finished or when none did).
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.eng.info().and_then(|i| i.psk_identity())
    }

    /// Whether the server's certificate chain was sent compressed (RFC 8879) in this handshake (`false` before it finished, in TLS 1.2 and on resumption).
    pub fn certificate_compressed(&self) -> bool {
        self.eng.info().is_some_and(|i| i.certificate_compressed())
    }

    /// Whether the client's certificate chain was sent compressed (RFC 8879 section 4.1) in this handshake (both roles; `false` without client authentication).
    pub fn client_certificate_compressed(&self) -> bool {
        self.eng.info().is_some_and(|i| i.client_certificate_compressed())
    }

    /// Whether the server's CertificateVerify was signed by a delegated credential (RFC 9345) in this handshake (both roles; `false` before it finished,
    /// in TLS 1.2 and on resumption).
    pub fn delegated_credential(&self) -> bool {
        self.eng.info().is_some_and(|i| i.delegated_credential())
    }

    /// The protocol of an established session: "TLS 1.3", or "TLS 1.2" when the peer had nothing newer.
    pub fn protocol(&self) -> Option<&'static str> {
        self.eng.info().map(|i| if i.is_tls12() { "TLS 1.2" } else { "TLS 1.3" })
    }
    /// The key-exchange group of the handshake (`None` until it has finished; on a resumed session the group of the
    /// new key exchange, or `None` for a resumption without one).
    pub fn key_exchange_group(&self) -> Option<KeyExchangeGroup> {
        use crate::tls::kx::Group;
        self.eng.info().and_then(|i| i.key_exchange_group()).map(|g| match g {
            Group::X25519MlKem768 => KeyExchangeGroup::X25519MlKem768,
            Group::X25519 => KeyExchangeGroup::X25519,
            Group::Secp256r1 => KeyExchangeGroup::Secp256r1,
            Group::Secp384r1 => KeyExchangeGroup::Secp384r1,
            Group::Ffdhe2048 => KeyExchangeGroup::Ffdhe2048,
            Group::Ffdhe3072 => KeyExchangeGroup::Ffdhe3072,
            Group::Ffdhe4096 => KeyExchangeGroup::Ffdhe4096,
            Group::Ffdhe6144 => KeyExchangeGroup::Ffdhe6144,
            Group::Ffdhe8192 => KeyExchangeGroup::Ffdhe8192,
        })
    }
    /// Keying material for an application protocol bound to this connection (RFC 5705; RFC 8446 section 7.5 in
    /// TLS 1.3). Both ends derive the same `out` for the same `label` and `context`; different labels give independent
    /// output. In TLS 1.2 a missing `context` and an empty one differ, in TLS 1.3 they do not. Fails before the
    /// handshake has finished, or for a reserved or oversized label.
    pub fn export_keying_material(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), ExportError> {
        match self.eng.info() {
            Some(i) => i.export_keying_material(label, context, out),
            None => Err(ExportError::BadLabel),
        }
    }
    /// The negotiated cipher suite, or `None` before it is known.
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.eng.info().and_then(|i| i.cipher_suite()).map(CipherSuite)
    }
    /// The peer's certificate chain, leaf first (empty chain: `None`).
    pub fn peer_certificates(&self) -> Option<Vec<CertDer<'static>>> {
        let chain = self.eng.info()?.peer_certificates();
        (!chain.is_empty()).then(|| chain.iter().map(|c| CertDer::from(c.clone())).collect())
    }
}

/// Reads decrypted application data (see `Session::reader`).
pub struct Reader<'a> {
    c: &'a mut Session,
}
impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.c.eng.read(buf);
        if n > 0 {
            return Ok(n);
        }
        if let Some(e) = &self.c.err {
            return Err(self.c.to_io(e.clone()));
        }
        if self.c.eng.peer_closed() {
            return Ok(0); // clean end of stream
        }
        if self.c.eof {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed the connection without sending TLS close_notify"));
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
}

/// Sends application data (see `Session::writer`).
pub struct Writer<'a> {
    c: &'a mut Session,
}
impl Write for Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.c.eng.is_handshaking() {
            self.c.early.extend_from_slice(buf);
            return Ok(buf.len());
        }
        self.c.eng.write(buf).map_err(|e| match e {
            TlsError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        })?;
        self.c.collect();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn verify_config(config: &ClientConfig, name: &PeerName<'static>, early_data: Option<Vec<u8>>, partial: bool) -> VerifyConfig {
        let mut v = VerifyConfig::new(config.roots.clone(), name.to_str().into_owned());
        v.alpn = config.alpn.clone();
        v.identity = config.identity.clone();
        v.extra_identities = config.extra_identities.clone();
        v.identity_resolver = config.identity_resolver.clone();
        v.prefs.tls12 = config.tls12;
        v.prefs.tls13 = config.tls13;
        v.prefs.allow_no_ems = config.allow_no_ems;
        v.prefs.cert_compression = config.cert_compression;
        v.prefs.delegated_credentials = config.delegated_credentials;
        v.prefs.key_log = config.key_log.clone().map(crate::tls::keylog::KeyLogHandle);
        if let Some(sx) = &config.suites {
            v.prefs.suites = sx.clone();
        }
        if let Some(g) = &config.groups {
            v.prefs.groups = g.clone();
        }
        if let Some(t) = &config.tickets {
            v = v.with_resumption(t.clone());
        }
        v.revocation = config.revocation.clone();
        v.ext_psks = config.ext_psks.clone();
        v.ech = config.ech.clone();
        v.ech_grease = config.ech_grease;
        v.early_data = early_data;
        v.early_partial = partial;
        v.ocsp = match config.ocsp {
            OcspPolicy::Off => crate::tls::conn::OcspMode::Off,
            OcspPolicy::Opportunistic => crate::tls::conn::OcspMode::Opportunistic,
            OcspPolicy::Require => crate::tls::conn::OcspMode::Require,
        };
    v
}

/// A TLS client connection.
pub struct ClientSession {
    common: Session,
}

impl ClientSession {
    /// Like [`ClientSession::new`], offering `early_data` as 0-RTT data if a stored session ticket allows that much. It is
    /// sent before the server has authenticated itself in this connection and can be replayed by an attacker, so use it
    /// only for requests that are safe to repeat (an idempotent GET, never a payment). If the server does not accept it
    /// ([`Session::early_data_accepted`] is `Some(false)` after the handshake) the bytes were NOT delivered: send them
    /// again as ordinary data. No early data is sent without a suitable ticket, with ECH, or when TLS 1.3 is off.
    pub fn new_with_early_data(config: Arc<ClientConfig>, name: PeerName<'static>, early_data: Vec<u8>) -> Result<Self, Error> {
        Self::build(config, name, Some(early_data))
    }

    /// As [`ClientSession::new_with_early_data`], but when the ticket allows less early data than `early_data` holds, the first
    /// bytes it allows are sent as 0-RTT instead of none. [`Session::early_data_sent`] tells how many went out; the rest was NOT
    /// sent and must be written as ordinary data. Those sent are delivered only if [`Session::early_data_accepted`] is `Some(true)`.
    pub fn new_with_early_data_partial(config: Arc<ClientConfig>, name: PeerName<'static>, early_data: Vec<u8>) -> Result<Self, Error> {
        Self::build_with(config, name, Some(early_data), true)
    }

    /// Starts a client connection to a server called `name`, using `config` (shared: an `Arc` is a reference-counted handle, so many sessions can use one config). The ClientHello is already queued for sending; no I/O happens here. Fails if the configuration is unusable.
    pub fn new(config: Arc<ClientConfig>, name: PeerName<'static>) -> Result<Self, Error> {
        Self::build(config, name, None)
    }

    fn build(config: Arc<ClientConfig>, name: PeerName<'static>, early_data: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::build_with(config, name, early_data, false)
    }

    fn build_with(config: Arc<ClientConfig>, name: PeerName<'static>, early_data: Option<Vec<u8>>, partial: bool) -> Result<Self, Error> {
        let v = verify_config(&config, &name, early_data, partial);
        let eng = Engine::client_verified_shared(Arc::new(v)).map_err(map_err)?;
        let mut common = Session::new(eng);
        common.advance()?; // queues the ClientHello
        Ok(ClientSession { common })
    }
}

/// A TLS server connection.
pub struct ServerSession {
    common: Session,
}

impl ServerSession {
    /// Starts a server connection with `config` (shared between sessions through its `Arc`). It waits for the client's first bytes; no I/O happens here.
    pub fn new(config: Arc<ServerConfig>) -> Result<Self, Error> {
        let eng = Engine::server_shared(config.inner.clone()).map_err(map_err)?;
        Ok(ServerSession { common: Session::new(eng) })
    }
    /// Takes an accepted connection (a `TcpStream`, or anything that is `Read + Write`), runs the whole handshake now and returns
    /// the connection as a plain `Read + Write` stream. This is the one-call server side for programs that sit between two peers:
    /// the certificate for the connection is chosen by the config's [`ResolvesServerCert`] from the client's ServerName (SNI),
    /// ALPN offers and signature schemes, before any certificate is sent.
    ///
    /// Afterwards [`Session::alpn_protocol`] (through `stream.conn`) says what was agreed and [`ServerSession::server_name`] what
    /// the client asked for. On a failed handshake the matching alert has already been sent (best effort) and the error says why;
    /// a client that sends no data, or stops, blocks this call as long as the transport lets it: set a read timeout on the socket.
    pub fn accept<T: Read + Write>(config: Arc<ServerConfig>, mut io: T) -> io::Result<SecureStream<ServerSession, T>> {
        let mut conn = ServerSession::new(config).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        conn.pump(&mut io)?;
        Ok(SecureStream::new(conn, io))
    }
    /// The server name the client asked for (SNI), once known.
    pub fn server_name(&self) -> Option<&str> {
        self.common.eng.info().and_then(|i| i.server_name())
    }
    /// Asks the client for a certificate after the handshake (TLS 1.3, RFC 8446 section 4.6.2). Needs a config built with
    /// `with_client_auth(roots, ClientAuth::PostHandshake)` and a client that offered `post_handshake_auth` (clients with an identity do);
    /// otherwise the handshake itself asked (`Optional`) and this returns an error. One request at a time. The request is queued in the
    /// output like any other record: send it, keep reading, and the answer arrives with later data. A client may decline (no certificate)
    /// unless the config says `Required`; a bad certificate or signature ends the connection. Not available over QUIC.
    pub fn request_client_auth(&mut self) -> Result<(), Error> {
        self.common.eng.request_client_auth().map_err(map_err)?;
        self.common.collect();
        Ok(())
    }
    /// Where post-handshake client authentication stands (`None` until asked).
    pub fn post_auth_state(&self) -> PostAuthState {
        self.common.eng.post_auth_state()
    }
}

pub use crate::dtls::PostAuthState;

macro_rules! deref_common {
    ($t:ty) => {
        impl Deref for $t {
            type Target = Session;
            fn deref(&self) -> &Session {
                &self.common
            }
        }
        impl DerefMut for $t {
            fn deref_mut(&mut self) -> &mut Session {
                &mut self.common
            }
        }
    };
}
deref_common!(ClientSession);
deref_common!(ServerSession);

// ------------------------------------------------------------------------------------------------ BorrowedStream

/// Borrowing adapter: a connection and a socket as one `Read + Write`.
pub struct BorrowedStream<'a, C: 'a + ?Sized, T: 'a + Read + Write + ?Sized> {
    /// The TLS session (a `ClientSession`, `ServerSession` or [`Session`]), borrowed mutably.
    pub conn: &'a mut C,
    /// The underlying transport (for example a `TcpStream`), borrowed mutably.
    pub sock: &'a mut T,
}

impl<'a, C, T> BorrowedStream<'a, C, T>
where
    C: 'a + ?Sized + DerefMut + Deref<Target = Session>,
    T: 'a + Read + Write + ?Sized,
{
    /// Pairs a session with a socket for the lifetime of the borrow; no I/O happens until you read or write.
    pub fn new(conn: &'a mut C, sock: &'a mut T) -> Self {
        BorrowedStream { conn, sock }
    }

    fn complete_prior_io(&mut self) -> io::Result<()> {
        if self.conn.is_handshaking() {
            self.conn.pump(self.sock)?;
        }
        if self.conn.has_output() {
            self.conn.pump(self.sock)?;
        }
        Ok(())
    }
}

impl<'a, C, T> Read for BorrowedStream<'a, C, T>
where
    C: 'a + ?Sized + DerefMut + Deref<Target = Session>,
    T: 'a + Read + Write + ?Sized,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.complete_prior_io()?;
        // Read until something is available or the stream ends.
        while self.conn.wants_input() {
            let at_eof = self.conn.pump(self.sock)?.0 == 0;
            if at_eof {
                let _ = self.conn.advance();
                break;
            }
            if self.conn.eng_plaintext() > 0 {
                break;
            }
        }
        self.conn.reader().read(buf)
    }
}

impl<'a, C, T> Write for BorrowedStream<'a, C, T>
where
    C: 'a + ?Sized + DerefMut + Deref<Target = Session>,
    T: 'a + Read + Write + ?Sized,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.complete_prior_io()?;
        let n = self.conn.writer().write(buf)?;
        let _ = self.conn.pump(self.sock);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.complete_prior_io()?;
        self.conn.writer().flush()?;
        if self.conn.has_output() {
            self.conn.pump(self.sock)?;
        }
        self.sock.flush()
    }
}

/// Owning adapter: a connection and a socket stored together.
pub struct SecureStream<C: Sized + DerefMut + Deref<Target = Session>, T: Read + Write + Sized> {
    /// The TLS session that is owned by this stream.
    pub conn: C,
    /// The underlying transport (for example a `TcpStream`) that is owned by this stream.
    pub sock: T,
}

impl<C, T> SecureStream<C, T>
where
    C: Sized + DerefMut + Deref<Target = Session>,
    T: Read + Write + Sized,
{
    /// Takes ownership of a session and a socket; the handshake runs on first read or write.
    pub fn new(conn: C, sock: T) -> Self {
        SecureStream { conn, sock }
    }
    /// Borrows the underlying transport (for example to read the socket address).
    pub fn get_ref(&self) -> &T {
        &self.sock
    }
    /// Borrows the underlying transport mutably. Reading or writing it directly would corrupt the TLS stream.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.sock
    }
}

impl<C, T> Read for SecureStream<C, T>
where
    C: Sized + DerefMut + Deref<Target = Session>,
    T: Read + Write + Sized,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        BorrowedStream::new(&mut self.conn, &mut self.sock).read(buf)
    }
}

impl<C, T> Write for SecureStream<C, T>
where
    C: Sized + DerefMut + Deref<Target = Session>,
    T: Read + Write + Sized,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        BorrowedStream::new(&mut self.conn, &mut self.sock).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        BorrowedStream::new(&mut self.conn, &mut self.sock).flush()
    }
}

impl Session {
    fn eng_plaintext(&self) -> usize {
        self.eng.plaintext_len()
    }
}

/// Makes an unsized I/O object usable as `&mut dyn Read` / `&mut dyn Write`.
struct Dup<'a, T: ?Sized>(&'a mut T);
impl<T: Read + ?Sized> Read for Dup<'_, T> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.read(b)
    }
}
impl<T: Write + ?Sized> Write for Dup<'_, T> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Makes a fresh ECHConfig for `public_name` (the name clients that are rejected authenticate), with a new X25519 key pair.
/// Returns (serialized ECHConfig, private key). `public_name` must be a plain DNS name.
pub fn generate_ech_config(public_name: &str, config_id: u8, max_name_len: u8) -> Result<(Vec<u8>, [u8; 32]), Error> {
    if !crate::tls::ech::valid_public_name(public_name) {
        return Err(Error::General("public_name is not a valid DNS name".into()));
    }
    crate::tls::ech::generate_config(public_name, config_id, max_name_len).map_err(|e| Error::General(e.to_string()))
}

/// The KEM of an ECH key pair, for [`generate_ech_config_with`]. Both are part of RFC 9849's registry; X25519 is the one every
/// implementation has, P-256 is for clients that only have NIST curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchKem {
    /// DHKEM(X25519, HKDF-SHA256) (RFC 9180).
    X25519,
    /// DHKEM(P-256, HKDF-SHA256).
    P256,
    /// DHKEM(P-384, HKDF-SHA384).
    P384,
    /// DHKEM(P-521, HKDF-SHA512).
    P521,
    /// DHKEM(X448, HKDF-SHA512).
    X448,
}

/// The HPKE KDF an ECH config offers, for [`generate_ech_config_suite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchKdf {
    /// HKDF with SHA-256.
    HkdfSha256,
    /// HKDF with SHA-384.
    HkdfSha384,
    /// HKDF with SHA-512.
    HkdfSha512,
}

/// As [`generate_ech_config`] with the KEM of your choice.
pub fn generate_ech_config_with(public_name: &str, config_id: u8, max_name_len: u8, kem: EchKem) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if !crate::tls::ech::valid_public_name(public_name) {
        return Err(Error::General("public_name is not a valid DNS name".into()));
    }
    let kem = match kem {
        EchKem::X25519 => crate::tls::hpke::Kem::X25519,
        EchKem::P256 => crate::tls::hpke::Kem::P256,
        EchKem::P384 => crate::tls::hpke::Kem::P384,
        EchKem::P521 => crate::tls::hpke::Kem::P521,
        EchKem::X448 => crate::tls::hpke::Kem::X448,
    };
    crate::tls::ech::generate_config_kem(kem, public_name, config_id, max_name_len).map_err(|e| Error::General(e.to_string()))
}

/// As [`generate_ech_config_with`], with the HPKE KDF the config offers (HKDF-SHA256 unless you choose otherwise; clients and
/// servers of this crate speak all three, other implementations may only speak HKDF-SHA256).
pub fn generate_ech_config_suite(public_name: &str, config_id: u8, max_name_len: u8, kem: EchKem, kdf: EchKdf) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if !crate::tls::ech::valid_public_name(public_name) {
        return Err(Error::General("public_name is not a valid DNS name".into()));
    }
    let kem = match kem {
        EchKem::X25519 => crate::tls::hpke::Kem::X25519,
        EchKem::P256 => crate::tls::hpke::Kem::P256,
        EchKem::P384 => crate::tls::hpke::Kem::P384,
        EchKem::P521 => crate::tls::hpke::Kem::P521,
        EchKem::X448 => crate::tls::hpke::Kem::X448,
    };
    let kdf = match kdf {
        EchKdf::HkdfSha256 => crate::tls::hpke::Kdf::Sha256,
        EchKdf::HkdfSha384 => crate::tls::hpke::Kdf::Sha384,
        EchKdf::HkdfSha512 => crate::tls::hpke::Kdf::Sha512,
    };
    crate::tls::ech::generate_config_suite(kem, kdf, public_name, config_id, max_name_len).map_err(|e| Error::General(e.to_string()))
}

/// The ECHConfigList (the bytes to publish and to give to `ClientConfig::with_ech`) of serialized ECHConfigs.
pub fn ech_config_list(configs: &[&[u8]]) -> Vec<u8> {
    crate::tls::ech::config_list(configs)
}
