//! TLS 1.3 client and server connections (RFC 8446) for the FerroTLS profile:
//! TLS_CHACHA20_POLY1305_SHA256 or TLS_AES_128_GCM_SHA256, X25519, Ed25519, server authenticated by a
//! PINNED public key, or (connect_verified / accept) a certificate chain validated against a TrustStore, with
//! optional client certificates. Not yet supported: PSK/resumption/0-RTT, HelloRetryRequest (see docs/STATUS.md).
//!
//! After the handshake a connection can be split into a `TlsReader` and a cloneable `TlsWriter`
//! so one thread can read while others write (needed by multiplexing applications).
//! A TCP close without close_notify is reported as an error (truncation), and a read timeout in
//! the middle of the stream is fatal: record framing cannot be resumed after a partial read.

use super::aead::Alg;
use super::cert::{self, CertError, TrustStore};
use super::ed25519;
use super::handshake::{self as hs, alert, msg, HsBuf, HsError};
use super::key::PrivateKey;
use super::keysched::{self as ks, Secret, Transcript};
use super::kx::{Ephemeral, Group};
use super::pem;
use super::random;
use super::record::{
    self,
    read_record, ContentType, RecordError,
    MAX_PLAINTEXT,
};
use super::engine::{ReadState, RecvCore, RecvError};
use super::layer::{Rx, Tx};
use super::sha256::Sha256;
use super::ticket::{self, ClientTicket, TicketKeys, TicketState, TicketStore};
use super::util::{ct_eq, hex, unhex, zeroize};
use super::hashalg::HashAlg;
use crate::quic::events::{Direction as QDir, Event as QEvent, Level as QLevel, Suite as QSuite, TrafficSecret as QSecret};
use std::collections::VecDeque;
use super::x509;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A byte stream that can be duplicated, so reading and writing can proceed independently.
pub trait Duplex: Read + Write + Sized {
    fn try_clone(&self) -> io::Result<Self>;
    /// Socket timeouts, which (as for `TcpStream`) are shared by every clone of the same socket.
    fn read_timeout(&self) -> io::Result<Option<Duration>>;
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()>;
    fn write_timeout(&self) -> io::Result<Option<Duration>>;
    fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()>;
    /// Half-closes the sending direction (the peer sees end-of-stream) while reading stays possible. The
    /// default does nothing, which only costs the graceful delivery of a final alert; `TcpStream` implements it.
    fn shutdown_write(&self) -> io::Result<()> {
        Ok(())
    }
}

impl Duplex for TcpStream {
    fn try_clone(&self) -> io::Result<Self> {
        TcpStream::try_clone(self)
    }
    fn read_timeout(&self) -> io::Result<Option<Duration>> {
        TcpStream::read_timeout(self)
    }
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, d)
    }
    fn write_timeout(&self) -> io::Result<Option<Duration>> {
        TcpStream::write_timeout(self)
    }
    fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, d)
    }
    fn shutdown_write(&self) -> io::Result<()> {
        TcpStream::shutdown(self, std::net::Shutdown::Write)
    }
}

/// How long, and how much, `HsIo::fatal` reads and discards after sending a fatal alert. The idle limit restarts with every
/// read, so a peer that is still sending (a slow client with a large message in flight) is not reset mid-way, while a peer that
/// stalls costs 250 ms; the total time and volume ceilings bound a peer that drips data forever.
const LINGER_IDLE: Duration = Duration::from_millis(250);
const LINGER_TOTAL: Duration = Duration::from_secs(5);
const LINGER_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Total time `connect`/`accept` allow for the whole handshake (a peer that stalls or drips bytes
/// is cut off). Use `connect_with_timeout`/`accept_with_timeout` to change it or pass `None`.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Read adapter that enforces one overall deadline by shrinking the socket read timeout before
/// every single read, so a slow-drip peer cannot extend the handshake indefinitely.
struct Bounded<'a, S: Duplex> {
    io: &'a mut S,
    deadline: Instant,
}

impl<S: Duplex> Read for Bounded<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake timed out",
            ));
        }
        self.io.set_read_timeout(Some(left))?;
        self.io.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => {
                io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
            }
            _ => e,
        })
    }
}

#[derive(Debug)]
pub enum TlsError {
    Io(io::Error),
    /// The peer sent a fatal alert (its description code).
    Alert(u8),
    /// We detected a violation and sent the corresponding alert.
    Protocol(HsError),
    /// The server's public key does not match the pinned value.
    PinMismatch,
    /// The server's certificate chain was rejected (we sent the matching alert).
    Certificate(CertError),
    /// A configuration value that can never work (nothing was sent).
    Config(String),
    /// The OS random source failed.
    Rng(io::Error),
    /// The server did not accept Encrypted Client Hello. The handshake was completed against the configuration's public
    /// name (so `retry_configs`, when present, come from an authenticated server) and then abandoned with `ech_required`;
    /// nothing was sent for the real server name. `retry_configs` is the server's ECHConfigList, if it sent one.
    EchRejected { retry_configs: Option<Vec<u8>>, public_name: String },
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::Io(e) => write!(f, "i/o error: {e}"),
            TlsError::Alert(d) => write!(f, "peer sent fatal alert {d}"),
            TlsError::Protocol(e) => write!(f, "protocol error: {} (alert {})", e.reason, e.alert),
            TlsError::PinMismatch => f.write_str("server public key does not match the pinned key"),
            TlsError::Certificate(e) => write!(f, "certificate verification failed: {e}"),
            TlsError::Config(what) => write!(f, "invalid configuration: {what}"),
            TlsError::Rng(e) => write!(f, "random source failed: {e}"),
            TlsError::EchRejected { retry_configs, public_name } => write!(
                f,
                "the server did not accept Encrypted Client Hello (authenticated as {public_name}; {} retry configuration)",
                if retry_configs.is_some() { "with a" } else { "without a" }
            ),
        }
    }
}
impl std::error::Error for TlsError {}
impl From<io::Error> for TlsError {
    fn from(e: io::Error) -> Self {
        TlsError::Io(e)
    }
}
impl From<TlsError> for io::Error {
    fn from(e: TlsError) -> Self {
        match e {
            TlsError::Io(e) => e,
            TlsError::Alert(_) => io::Error::new(io::ErrorKind::ConnectionAborted, e),
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

pub(super) fn proto(alert: u8, reason: &'static str) -> TlsError {
    TlsError::Protocol(HsError { alert, reason })
}

pub(super) fn rec_err(e: RecordError) -> TlsError {
    match e {
        RecordError::Io(e) => TlsError::Io(e),
        RecordError::Eof => TlsError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed during the handshake",
        )),
        RecordError::BadHeader | RecordError::NoContentType => proto(
            alert::UNEXPECTED_MESSAGE,
            "bad record header or content type",
        ),
        RecordError::Overflow => proto(
            alert::RECORD_OVERFLOW,
            "record too large or length mismatch",
        ),
        RecordError::BadMac => proto(alert::BAD_RECORD_MAC, "record failed authentication"),
        RecordError::SequenceExhausted | RecordError::TooLarge => {
            proto(alert::INTERNAL_ERROR, "record layer limit")
        }
    }
}

// ---------------------------------------------------------------------------------------------
// configuration
// ---------------------------------------------------------------------------------------------

/// How a client recognises its server: by Ed25519 public key or by the SHA-256 of that key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pin {
    PublicKey([u8; 32]),
    Sha256([u8; 32]),
}

impl Pin {
    /// Accepts `sha256:<64 hex>` or `ed25519:<64 hex>`.
    pub fn parse(s: &str) -> Option<Pin> {
        let (kind, h) = s.trim().split_once(':')?;
        let bytes: [u8; 32] = unhex(h)?.try_into().ok()?;
        match kind {
            "sha256" => Some(Pin::Sha256(bytes)),
            "ed25519" => Some(Pin::PublicKey(bytes)),
            _ => None,
        }
    }
    pub fn of_public_key(pk: &[u8; 32]) -> Pin {
        Pin::Sha256(Sha256::digest(pk))
    }
    pub fn matches(&self, pk: &[u8; 32]) -> bool {
        match self {
            Pin::PublicKey(p) => ct_eq(p, pk),
            Pin::Sha256(h) => ct_eq(h, &Sha256::digest(pk)),
        }
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pin::PublicKey(p) => write!(f, "ed25519:{}", hex(p)),
            Pin::Sha256(h) => write!(f, "sha256:{}", hex(h)),
        }
    }
}

/// A client certificate chain (leaf first) with the private key of its leaf, offered when a server asks for
/// client authentication (mTLS). The key may be Ed25519, ECDSA P-256 / P-384 or RSA.
pub struct ClientIdentity {
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) key: PrivateKey,
}

impl ClientIdentity {
    pub fn new(chain: Vec<Vec<u8>>, key: PrivateKey) -> Result<Self, String> {
        if chain.is_empty() {
            return Err("empty certificate chain".into());
        }
        if chain.len() > cert::MAX_CHAIN {
            return Err("too many certificates in the chain".into());
        }
        for c in &chain {
            cert::parse_public_key(c).map_err(|e| format!("certificate: {e}"))?;
        }
        key.matches_certificate(&chain[0])?;
        Ok(ClientIdentity { chain, key })
    }

    /// `cert_pem`: the client certificate, optionally followed by its intermediates.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        ClientIdentity::new(pem_certificates(cert_pem)?, PrivateKey::from_pem(key_pem)?)
    }
}

/// What a server's CertificateRequest says, for choosing a client certificate.
pub struct CertRequestInfo<'a> {
    /// Signature scheme codes the server can verify in CertificateVerify.
    pub sig_algs: &'a [u16],
    /// DER-encoded distinguished names of the certificate authorities the server trusts (a hint; empty when it sent none).
    pub authorities: &'a [Vec<u8>],
}

/// Chooses the client certificate when a server asks for one. Runs on the handshake path: return quickly, never block on the
/// network. The answer is final: `None` means "present no certificate" (the server then decides whether that is acceptable).
/// A returned identity whose key cannot sign with any scheme the server accepts is not presented either.
pub trait ClientCertResolver: Send + Sync {
    fn select(&self, request: &CertRequestInfo<'_>) -> Option<Arc<ClientIdentity>>;
}

/// The client certificates a handshake may present: the default identity, more identities, and an optional resolver.
#[derive(Clone, Copy)]
pub(crate) struct ClientAuth<'a> {
    pub(super) default: Option<&'a Arc<ClientIdentity>>,
    pub(super) extras: &'a [Arc<ClientIdentity>],
    pub(super) resolver: Option<&'a Arc<dyn ClientCertResolver>>,
}

impl ClientIdentity {
    /// Does any certificate of the chain have one of `authorities` as its issuer or subject (the CA hint of a CertificateRequest)?
    fn matches_authorities(&self, authorities: &[Vec<u8>]) -> bool {
        self.chain.iter().any(|der| match cert::Certificate::parse(der) {
            Ok(c) => authorities.iter().any(|a| a.as_slice() == c.issuer || a.as_slice() == c.subject),
            Err(_) => false,
        })
    }
}

impl ClientAuth<'_> {
    /// Is any client identity (or a resolver) configured? A client without one has nothing to offer for post-handshake authentication.
    pub(crate) fn any(&self) -> bool {
        self.default.is_some() || !self.extras.is_empty() || self.resolver.is_some()
    }
    /// The identity to answer a CertificateRequest with. A resolver, if set, decides alone. Otherwise: with exactly one identity
    /// configured it is offered whatever the CA hint says (the hint is only advice, and this keeps the behaviour of a single
    /// `with_identity`); with several, the first that can sign with an accepted scheme AND matches the hint (or the server sent no hint)
    /// is used, and when none does no certificate is presented rather than one the server did not ask for.
    pub(crate) fn pick(&self, sig_algs: &[u16], authorities: &[Vec<u8>]) -> Option<Arc<ClientIdentity>> {
        if let Some(r) = self.resolver {
            return r.select(&CertRequestInfo { sig_algs, authorities });
        }
        let all: Vec<&Arc<ClientIdentity>> = self.default.into_iter().chain(self.extra_slice()).collect();
        if all.len() == 1 {
            return Some(all[0].clone());
        }
        all.into_iter()
            .find(|id| hs::select_signature_scheme(id.key.schemes(), sig_algs).is_some() && (authorities.is_empty() || id.matches_authorities(authorities)))
            .cloned()
    }

    fn extra_slice(&self) -> std::slice::Iter<'_, Arc<ClientIdentity>> {
        self.extras.iter()
    }
}

/// How a server treats client certificates (mTLS). With a policy set, the server sends a CertificateRequest
/// and verifies what the client answers: the chain must lead to `roots` and be valid for client
/// authentication, and the client must prove possession of the key in CertificateVerify.
pub struct ClientCertPolicy {
    pub roots: Arc<TrustStore>,
    /// `true`: a client without a certificate is refused with `certificate_required`.
    /// `false`: it is served without one (`peer_certificates()` is then empty).
    pub required: bool,
    /// Time used for validity checks, in Unix seconds; `None` uses the system clock.
    pub now: Option<u64>,
    /// Application-supplied CRLs for client certificates; `None` (the default) checks no revocation.
    pub revocation: Option<Arc<cert::Revocation>>,
    /// DTLS 1.3 only: do not ask in the handshake; the application asks later (`request_client_auth`). Other protocols treat the policy as `required: false`.
    pub post_handshake: bool,
}

impl ClientCertPolicy {
    pub fn new(roots: Arc<TrustStore>, required: bool) -> Self {
        ClientCertPolicy {
            roots,
            required,
            now: None,
            revocation: None,
            post_handshake: false,
        }
    }
}

/// Negotiation preferences: cipher suites and key-exchange groups, each most preferred first. A client lists them
/// in this order and sends a key share for the first group (the server may ask for another with a
/// HelloRetryRequest); a server picks the first of its entries that the peer also offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefs {
    pub suites: Vec<Alg>,
    pub groups: Vec<Group>,
    /// Also speak TLS 1.2 (ECDHE + AEAD suites, extended master secret, no renegotiation) as a compatibility
    /// fallback. TLS 1.3 is always preferred. `false` makes the endpoint TLS 1.3 only.
    pub tls12: bool,
    /// Offer/accept TLS 1.3 (default `true`). `false` is a TLS 1.2-only client; it exists for compatibility testing
    /// and for talking to servers known to be stuck on TLS 1.2, never as an automatic fallback.
    pub tls13: bool,
    /// Where to write the connection's traffic secrets (NSS key log format). `None` (the default) logs nothing.
    pub key_log: Option<super::keylog::KeyLogHandle>,
    /// TLS 1.2 only, default `false`: also talk to a peer that does not support extended_master_secret (RFC 7627), e.g. LibreSSL.
    /// Such a connection uses the legacy master secret of RFC 5246, which RFC 7627 replaced because of the triple-handshake attack;
    /// it never resumes and no ticket is issued or kept for it. A server that DOES support the extension is still refused if it
    /// is the one to leave it out of a resumption. Leave this off unless a known peer needs it.
    pub allow_no_ems: bool,
    /// TLS 1.3, default `false`: a client offers compress_certificate (zlib, RFC 8879) and a server answers it with a CompressedCertificate.
    /// A client then decompresses what the server sends (limits in `hs::decompress_certificate`); certificates a client sends are never compressed.
    pub cert_compression: bool,
    /// TLS 1.3 client, default `false`: offer delegated_credential (RFC 9345) and accept a server that signs CertificateVerify with a delegated key.
    pub delegated_credentials: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { suites: hs::DEFAULT_SUITES.to_vec(), groups: Group::ALL.to_vec(), tls12: true, tls13: true, key_log: None, allow_no_ems: false, cert_compression: false, delegated_credentials: false }
    }
}

impl Prefs {
    fn check(&self) -> Result<(), TlsError> {
        if !self.tls13 && !self.tls12 {
            return Err(TlsError::Config("at least one TLS version must be enabled".into()));
        }
        if self.suites.is_empty() || self.groups.is_empty() {
            return Err(TlsError::Config("at least one cipher suite and one key-exchange group are required".into()));
        }
        Ok(())
    }
    fn group_codes(&self) -> Vec<u16> {
        self.groups.iter().map(|g| g.code()).collect()
    }
}

#[derive(Clone)]
pub struct ClientConfig {
    pub pin: Pin,
    /// Sent as SNI when set. It is not used for authentication; the pin is.
    pub server_name: Option<String>,
    /// Application protocols to offer via ALPN (RFC 7301), most preferred first; empty offers none.
    pub alpn: Vec<Vec<u8>>,
    /// Certificate to present if the server asks for one; without it a CertificateRequest is answered with
    /// an empty Certificate.
    pub identity: Option<Arc<ClientIdentity>>,
    /// Further identities, chosen between by signature scheme and the server's CA hint.
    pub extra_identities: Vec<Arc<ClientIdentity>>,
    /// Decides the client certificate alone when set (see [`ClientCertResolver`]).
    pub identity_resolver: Option<Arc<dyn ClientCertResolver>>,
    /// Cipher suites and groups to offer.
    pub prefs: Prefs,
    /// Where session tickets are kept for resumption; `None` (the default) never resumes.
    pub resumption: Option<Arc<TicketStore>>,
}

impl ClientConfig {
    /// Pinned-key configuration with no SNI, no ALPN and no client certificate.
    pub fn new(pin: Pin) -> Self {
        ClientConfig {
            pin,
            server_name: None,
            alpn: Vec::new(),
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Prefs::default(),
            resumption: None,
        }
    }

    /// Keeps the session tickets servers send in `store` and offers them on later connections to the same server
    /// (PSK resumption with a fresh key exchange; the server certificate is not sent or checked again, because the
    /// ticket stems from a connection in which it was). Use one store per trust configuration.
    pub fn with_resumption(mut self, store: Arc<TicketStore>) -> Self {
        self.resumption = Some(store);
        self
    }

    /// Sets the client certificate to present when asked.
    pub fn with_identity(mut self, identity: Arc<ClientIdentity>) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Adds another client identity; with several, the one the server's CertificateRequest fits is presented.
    pub fn add_identity(mut self, identity: Arc<ClientIdentity>) -> Self {
        self.extra_identities.push(identity);
        self
    }

    /// Lets `resolver` choose the client certificate (see [`ClientCertResolver`]).
    pub fn with_identity_resolver(mut self, resolver: Arc<dyn ClientCertResolver>) -> Self {
        self.identity_resolver = Some(resolver);
        self
    }

    /// The client-certificate choices of this configuration.
    pub(crate) fn client_auth(&self) -> ClientAuth<'_> {
        ClientAuth { default: self.identity.as_ref(), extras: &self.extra_identities, resolver: self.identity_resolver.as_ref() }
    }

    /// Offers these ALPN protocols (each 1 to 255 bytes).
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Self {
        self.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        self
    }

    /// Offers these cipher suites, most preferred first.
    pub fn with_suites(mut self, suites: &[Alg]) -> Self {
        self.prefs.suites = suites.to_vec();
        self
    }

    /// Offers these key-exchange groups, most preferred first; the first one gets the initial key share.
    pub fn with_groups(mut self, groups: &[Group]) -> Self {
        self.prefs.groups = groups.to_vec();
        self
    }
}

/// What the handshake established about the application layer.
#[derive(Clone, Debug, Default)]
pub struct SessionInfo {
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    pub(super) peer_chain: Vec<Vec<u8>>,
    suite: Option<Alg>,
    group: Option<Group>,
    hello_retry: bool,
    resumed: bool,
    /// Client: the handshake ran on an external PSK. Server: the identity of the external PSK that authenticated the client.
    psk_external: bool,
    psk_identity: Option<Vec<u8>>,
    /// The PSK handshake ran without key exchange (psk_ke): no forward secrecy.
    psk_ke: bool,
    tls12: bool,
    ech_accepted: bool,
    /// 0-RTT: the server accepted the early data the client sent (client), or accepted and received it (server).
    early_accepted: bool,
    /// Client: how many bytes of the offered early data went out as 0-RTT (0 when none did).
    early_sent: usize,
    /// Server: the early data received (replayable by an attacker unless the application treats it as such).
    early_data: Vec<u8>,
    exporter: Option<super::keylog::Exporter>,
    /// The server's Certificate travelled as a CompressedCertificate (RFC 8879) on this connection.
    cert_compressed: bool,
    /// The client's Certificate travelled as a CompressedCertificate (RFC 8879 section 4.1) on this connection.
    client_cert_compressed: bool,
    /// The server's CertificateVerify was signed by a delegated credential (RFC 9345) in this handshake.
    delegated_credential: bool,
}

impl SessionInfo {
    /// Whether the server proved itself with a delegated credential (RFC 9345) in this handshake. `false` otherwise, on resumption and in TLS 1.2.
    pub fn delegated_credential(&self) -> bool {
        self.delegated_credential
    }
    /// Whether the client's certificate chain was sent compressed (RFC 8879 section 4.1) in this handshake. `false` without client authentication.
    pub fn client_certificate_compressed(&self) -> bool {
        self.client_cert_compressed
    }
    /// Whether the server's certificate chain was sent compressed (RFC 8879) in this handshake. `false` on resumption.
    pub fn certificate_compressed(&self) -> bool {
        self.cert_compressed
    }
    /// Whether 0-RTT early data was accepted on this connection.
    pub fn early_data_accepted(&self) -> bool {
        self.early_accepted
    }
    /// Client: how many bytes of the early data passed to the session were sent as 0-RTT (a prefix; 0 when none went out). Without
    /// `partial` that is all of them or none. Bytes beyond it were not sent and must be sent as ordinary data; the sent ones
    /// were delivered only if `early_data_accepted`.
    pub fn early_data_sent(&self) -> usize {
        self.early_sent
    }
    /// Server side: the 0-RTT bytes received. They were sent before the handshake completed and can be replayed by an
    /// attacker (the replay guard only limits it): act on them only if doing so is idempotent.
    pub fn early_data(&self) -> &[u8] {
        &self.early_data
    }
    /// True when the server accepted Encrypted Client Hello (the real server name travelled encrypted).
    pub fn ech_accepted(&self) -> bool {
        self.ech_accepted
    }
    /// Keying material for an application protocol bound to this connection (RFC 5705 / RFC 8446 section 7.5;
    /// TLS 1.2 connections use the RFC 5705 form, which tells a missing `context` from an empty one, TLS 1.3 does not).
    /// Both ends get the same bytes for the same `label` and `context`. Distinct labels give independent output.
    pub fn export_keying_material(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), super::keylog::ExportError> {
        match &self.exporter {
            Some(e) => e.export(label, context, out),
            None => Err(super::keylog::ExportError::BadLabel),
        }
    }
    /// True when the connection negotiated TLS 1.2 (the compatibility protocol) instead of TLS 1.3.
    pub fn is_tls12(&self) -> bool {
        self.tls12
    }
    /// True when this connection resumed an earlier session from a ticket (no certificates were exchanged).
    pub fn resumed(&self) -> bool {
        self.resumed
    }
    /// Client: the server took our external PSK (no certificates were exchanged). This is not a resumption.
    pub fn used_external_psk(&self) -> bool {
        self.psk_external
    }
    /// The handshake used a PSK without key exchange (psk_ke): no forward secrecy.
    pub fn psk_ke(&self) -> bool {
        self.psk_ke
    }
    /// Server: the identity of the external PSK that authenticated the client, if one did.
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.psk_identity.as_deref()
    }
    /// The negotiated cipher suite (its AEAD; the suite also fixes the hash of the key schedule).
    pub fn cipher_suite(&self) -> Option<Alg> {
        self.suite
    }
    /// The key-exchange group of the handshake.
    pub fn key_exchange_group(&self) -> Option<Group> {
        self.group
    }
    /// True when a HelloRetryRequest was needed (the client's first key share was not acceptable).
    pub fn used_hello_retry_request(&self) -> bool {
        self.hello_retry
    }
    /// The ALPN protocol both sides agreed on, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    /// Server side: the host name the client asked for (lower case). Client side: the name it sent.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
    /// The certificates the peer presented, leaf first (DER). Client side: the server's chain (just the
    /// leaf for pinned-key connections). Server side: the verified client chain, empty when the client
    /// sent no certificate.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.peer_chain
    }
}

fn check_alpn(alpn: &[Vec<u8>]) -> Result<(), TlsError> {
    if alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
        return Err(TlsError::Config(
            "an ALPN protocol name must be 1 to 255 bytes".into(),
        ));
    }
    if alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 0xffff {
        return Err(TlsError::Config("the ALPN list is too long".into()));
    }
    Ok(())
}

/// OCSP stapling policy of a verifying client (RFC 6066 section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspMode {
    /// Do not ask for a staple. A certificate with the must-staple feature then cannot be accepted.
    Off,
    /// Ask for a staple and use it: a valid "revoked" ends the handshake; no or an unusable staple is tolerated,
    /// except for certificates whose must-staple feature (RFC 7633) demands one. (Default, like browsers.)
    Opportunistic,
    /// Refuse every server certificate that does not come with a valid, current, "good" staple.
    Require,
}

/// Authenticates the server through its certificate chain instead of a pinned key.
pub struct VerifyConfig {
    /// Trust anchors the chain must lead to.
    pub roots: Arc<TrustStore>,
    /// The name the certificate must be valid for: a bare DNS name (A-label form, no trailing dot) or
    /// an IP literal. It is also sent as SNI unless it is an IP literal.
    pub server_name: String,
    /// Time used for validity checks, in Unix seconds; `None` uses the system clock.
    pub now: Option<u64>,
    /// Application protocols to offer via ALPN (RFC 7301), most preferred first; empty offers none.
    pub alpn: Vec<Vec<u8>>,
    /// Certificate to present if the server asks for one (mTLS).
    pub identity: Option<Arc<ClientIdentity>>,
    /// Further identities, chosen between by signature scheme and the server's CA hint.
    pub extra_identities: Vec<Arc<ClientIdentity>>,
    /// Decides the client certificate alone when set (see [`ClientCertResolver`]).
    pub identity_resolver: Option<Arc<dyn ClientCertResolver>>,
    /// Cipher suites and groups to offer.
    pub prefs: Prefs,
    /// Where session tickets are kept for resumption; `None` (the default) never resumes.
    pub resumption: Option<Arc<TicketStore>>,
    /// Application-supplied CRLs for the server's chain; `None` (the default) checks no revocation. A resumed
    /// session is not re-checked: it rests on the chain verified when the ticket was issued.
    pub revocation: Option<Arc<cert::Revocation>>,
    /// OCSP stapling policy (default `Opportunistic`).
    pub ocsp: OcspMode,
    /// Encrypted Client Hello (TLS 1.3 only, no resumption): the real name is sent encrypted, the config's public name in
    /// the clear. `None` (the default) sends the name in the clear as before.
    pub ech: Option<super::ech::EchSetup>,
    /// Without `ech`: send a random (GREASE) encrypted_client_hello extension so that ECH users do not stand out. The
    /// server's reply to it is ignored. TLS 1.3 offers only.
    pub ech_grease: bool,
    /// 0-RTT: bytes to send as early data if a resumption ticket allows it (TLS 1.3, not with ECH). Sent before the server
    /// has answered, so replayable by an attacker: only for requests that are safe to repeat. Whether the server took it is
    /// `SessionInfo::early_data_accepted`; when it did not, send the bytes again.
    pub early_data: Option<Vec<u8>>,
    /// With a ticket whose limit is smaller than `early_data`, send the first `max_early` bytes as 0-RTT instead of none (the
    /// caller then sends the rest as ordinary data; see `SessionInfo::early_data_sent`). Off by default.
    pub early_partial: bool,
    /// QUIC (RFC 9001 section 4.6): offer 0-RTT when a ticket allows it (`max_early_data_size` 0xffffffff). The early data itself
    /// travels in 0-RTT packets of the QUIC stack; the hook only reports the early secret.
    pub quic_early: bool,
    /// An external PSK to offer in DTLS 1.3 when no resumption ticket is at hand.
    pub ext_psks: Vec<super::ticket::ExternalPsk>,
}

impl VerifyConfig {
    pub fn new(roots: Arc<TrustStore>, server_name: impl Into<String>) -> Self {
        VerifyConfig {
            roots,
            server_name: server_name.into(),
            now: None,
            alpn: Vec::new(),
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Prefs::default(),
            resumption: None,
            revocation: None,
            ocsp: OcspMode::Opportunistic,
            ech: None,
            ech_grease: false,
            early_data: None,
            quic_early: false,
            early_partial: false,
            ext_psks: Vec::new(),
        }
    }

    /// The revocation evidence for one verification: this config's CRLs plus the server's staple.
    pub(crate) fn checks<'a>(&'a self, staple: Option<&'a [u8]>) -> cert::Checks<'a> {
        static NONE: std::sync::OnceLock<cert::Revocation> = std::sync::OnceLock::new();
        cert::Checks {
            rev: self.revocation.as_deref().unwrap_or_else(|| NONE.get_or_init(cert::Revocation::none)),
            ocsp: if self.ocsp == OcspMode::Off { None } else { staple },
            require_ocsp: self.ocsp == OcspMode::Require,
        }
    }

    /// Checks the server's chain against these CRLs (see `cert::Revocation`).
    pub fn with_revocation(mut self, rev: Arc<cert::Revocation>) -> Self {
        self.revocation = Some(rev);
        self
    }

    /// See `ClientConfig::with_resumption`. Tickets are filed under the server name AND the trust anchors, so a
    /// store shared with a differently configured client does not hand over tickets.
    pub fn with_resumption(mut self, store: Arc<TicketStore>) -> Self {
        self.resumption = Some(store);
        self
    }

    /// Sets the client certificate to present when asked.
    pub fn with_identity(mut self, identity: Arc<ClientIdentity>) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Adds another client identity; with several, the one the server's CertificateRequest fits is presented.
    pub fn add_identity(mut self, identity: Arc<ClientIdentity>) -> Self {
        self.extra_identities.push(identity);
        self
    }

    /// Lets `resolver` choose the client certificate (see [`ClientCertResolver`]).
    pub fn with_identity_resolver(mut self, resolver: Arc<dyn ClientCertResolver>) -> Self {
        self.identity_resolver = Some(resolver);
        self
    }

    /// The client-certificate choices of this configuration.
    pub(crate) fn client_auth(&self) -> ClientAuth<'_> {
        ClientAuth { default: self.identity.as_ref(), extras: &self.extra_identities, resolver: self.identity_resolver.as_ref() }
    }

    /// Offers these ALPN protocols (each 1 to 255 bytes).
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Self {
        self.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        self
    }

    /// Offers these cipher suites, most preferred first.
    pub fn with_suites(mut self, suites: &[Alg]) -> Self {
        self.prefs.suites = suites.to_vec();
        self
    }

    /// Offers these key-exchange groups, most preferred first; the first one gets the initial key share.
    pub fn with_groups(mut self, groups: &[Group]) -> Self {
        self.prefs.groups = groups.to_vec();
        self
    }
}

/// One certificate chain (leaf first) with the private key of its leaf.
pub(crate) struct Identity {
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) key: PrivateKey,
    /// dNSName entries of the leaf (exact names or `*.` wildcards): what SNI is matched against.
    dns_names: Vec<Vec<u8>>,
    /// DER OCSPResponse stapled for the leaf when the client asks (set by the application; never fetched).
    pub(crate) ocsp: Option<Vec<u8>>,
    /// A delegated credential (RFC 9345) for the leaf and the key that signs CertificateVerify when it is used.
    pub(crate) dc: Option<std::sync::Arc<DcSlot>>,
}

/// A delegated credential the server holds: the credential, its wire form and the delegated private key.
pub(crate) struct DcSlot {
    pub(crate) cred: super::dc::DelegatedCredential,
    pub(crate) wire: Vec<u8>,
    pub(crate) key: PrivateKey,
    /// Test hook only: send it to every TLS 1.3 client, offered or not.
    pub(crate) force: bool,
}

/// What a server presents. It holds one or more identities (certificate chain + key), the first being the
/// default. Per connection it picks, from the client's `server_name` and `signature_algorithms`, an identity
/// whose certificate covers the requested name (an exact name beats a wildcard, then the order they were
/// added in) and whose key can sign with a scheme the client accepts. Several identities for the same name
/// (say ECDSA and RSA) are therefore chosen by what the client supports. It also holds the ALPN protocols
/// the server speaks, in order of preference.
pub struct ServerConfig {
    ids: Vec<Identity>,
    pub(crate) alpn: Vec<Vec<u8>>,
    reject_unknown_sni: bool,
    resolver: Option<std::sync::Arc<dyn CertResolver>>,
    pub(crate) client_cert: Option<ClientCertPolicy>,
    pub(crate) prefs: Prefs,
    pub(crate) tickets: Option<TicketKeys>,
    pub(crate) early: Option<EarlyServer>,
    /// External PSKs (DTLS 1.3): a client that proves one needs no certificate.
    pub(crate) ext_psks: Vec<super::ticket::ExternalPsk>,
    ech: Option<super::ech::ServerKeys>,
    pub(crate) retry_cookies: Option<super::cookie::RetryCookies>,
}

/// Server policy for 0-RTT early data.
pub(crate) struct EarlyServer {
    pub(crate) max: u32,
    pub(crate) guard: Arc<ticket::ReplayGuard>,
    /// How far the age the client reports may differ from the age the server measures, in milliseconds.
    pub(crate) window_ms: u64,
}

/// What a `CertResolver` is told about a connecting client (TLS 1.3 and TLS 1.2 alike).
#[derive(Debug, Clone, Copy)]
pub struct ClientHelloInfo<'a> {
    /// The `server_name` (SNI) the client asked for, lower case; `None` when it sent none or an IP literal.
    pub server_name: Option<&'a str>,
    /// The `signature_algorithms` the client accepts (TLS SignatureScheme codes), in its order of preference.
    pub signature_schemes: &'a [u16],
    /// The ALPN protocols the client offered; empty when it offered none.
    pub alpn: &'a [Vec<u8>],
}

/// A certificate chain with its private key, as returned by a `CertResolver`. Checked on creation: the key must belong
/// to the leaf certificate and every certificate must parse.
pub struct CertifiedKey {
    id: Identity,
}

impl CertifiedKey {
    /// From PEM text: the chain (leaf first) and the leaf's private key (PKCS#8, SEC1 or PKCS#1).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, String> {
        Ok(CertifiedKey { id: make_identity(pem_certificates(cert_pem)?, PrivateKey::from_pem(key_pem)?)? })
    }
    /// From DER certificates (leaf first) and a PKCS#8 DER private key.
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8: &[u8]) -> Result<CertifiedKey, String> {
        Ok(CertifiedKey { id: make_identity(chain, PrivateKey::from_pkcs8(pkcs8)?)? })
    }
    /// A DER OCSP response stapled with this certificate to clients that ask (the application fetches it; never
    /// checked here beyond being non-empty and bounded).
    pub fn with_ocsp(mut self, der: Vec<u8>) -> Result<CertifiedKey, String> {
        if der.is_empty() || der.len() > 64 * 1024 {
            return Err("OCSP response must be 1 to 65536 bytes".into());
        }
        self.id.ocsp = Some(der);
        Ok(self)
    }
}

/// Chooses the server identity per connection, from what the client's hello says. Called on the handshake thread:
/// keep it quick and do not block (load or renew certificates elsewhere and hand out an `Arc` here).
///
/// Returning `None` means "no opinion": the identities added with `add_identity` are used as usual. Returning a key
/// that cannot sign with any scheme the client accepts fails that handshake (`handshake_failure`); it never falls
/// back to a different certificate.
pub trait CertResolver: Send + Sync {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<std::sync::Arc<CertifiedKey>>;
}

/// The identity a handshake will present: one of the configured ones, or one handed out by the resolver.
pub(crate) enum Picked<'a> {
    Configured(&'a Identity),
    Resolved(std::sync::Arc<CertifiedKey>),
}

impl Picked<'_> {
    pub(crate) fn id(&self) -> &Identity {
        match self {
            Picked::Configured(i) => i,
            Picked::Resolved(k) => &k.id,
        }
    }
}

/// Why no identity could be picked.
pub(crate) enum PickFail {
    UnrecognizedName,
    NoScheme,
}

/// Every `CERTIFICATE` block of a PEM text, in order.
fn pem_certificates(text: &str) -> Result<Vec<Vec<u8>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(b) = rest.find(BEGIN) {
        let Some(e) = rest[b..].find(END) else {
            return Err("certificate PEM: unterminated block".into());
        };
        let block = &rest[b..b + e + END.len()];
        rest = &rest[b + e + END.len()..];
        out.push(
            pem::pem_decode("CERTIFICATE", block).map_err(|e| format!("certificate PEM: {e}"))?,
        );
    }
    if out.is_empty() {
        return Err("certificate PEM: no CERTIFICATE block found".into());
    }
    Ok(out)
}

fn make_identity(chain: Vec<Vec<u8>>, key: PrivateKey) -> Result<Identity, String> {
    if chain.is_empty() {
        return Err("empty certificate chain".into());
    }
    if chain.len() > cert::MAX_CHAIN {
        return Err("too many certificates in the chain".into());
    }
    for c in &chain {
        cert::parse_public_key(c).map_err(|e| format!("certificate: {e}"))?;
    }
    key.matches_certificate(&chain[0])?;
    // best effort: a certificate we cannot fully parse (or one without names) can only be the default
    let dns_names = cert::Certificate::parse(&chain[0])
        .map(|c| c.san_dns.iter().map(|d| d.to_vec()).collect())
        .unwrap_or_default();
    Ok(Identity {
        chain,
        key,
        dns_names,
        ocsp: None,
        dc: None,
    })
}

/// 0 for an exact dNSName match, 1 for a wildcard match, `None` for no match. `host` is lower case.
fn name_rank(names: &[Vec<u8>], host: &str) -> Option<u8> {
    if names
        .iter()
        .any(|p| !p.contains(&b'*') && p.eq_ignore_ascii_case(host.as_bytes()))
    {
        Some(0)
    } else if names.iter().any(|p| cert::dns_name_matches(p, host)) {
        Some(1)
    } else {
        None
    }
}

/// What `ServerConfig::choose` decides for a ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Serve identity `index` (in the order they were added) and sign with `scheme`; `sni_matched` is true
    /// when the identity was picked because its certificate covers the requested name.
    Identity {
        index: usize,
        scheme: u16,
        sni_matched: bool,
    },
    /// The client named a host no identity covers and `set_reject_unknown_sni(true)` is set.
    UnrecognizedName,
    /// No candidate identity can sign with a scheme the client accepts.
    NoScheme,
}

impl ServerConfig {
    /// `cert_der` must be an Ed25519 certificate for the key derived from `seed`.
    pub fn new(cert_der: Vec<u8>, seed: [u8; 32]) -> Result<Self, String> {
        let pk = x509::ed25519_public_key_from_certificate(&cert_der)
            .map_err(|e| format!("certificate: {e}"))?;
        if pk != ed25519::public_key(&seed) {
            return Err("the private key does not match the certificate's public key".into());
        }
        let dns_names = cert::Certificate::parse(&cert_der)
            .map(|c| c.san_dns.iter().map(|d| d.to_vec()).collect())
            .unwrap_or_default();
        Ok(ServerConfig {
            ids: vec![Identity {
                chain: vec![cert_der],
                key: PrivateKey::Ed25519 { seed },
                dns_names,
                ocsp: None,
                dc: None,
            }],
            alpn: Vec::new(),
            reject_unknown_sni: false,
            resolver: None,
            client_cert: None,
            tickets: None,
            early: None,
            ext_psks: Vec::new(),
            ech: None,
            retry_cookies: None,
            prefs: Prefs::default(),
        })
    }

    /// `cert_pem`: the leaf certificate, optionally followed by its intermediates (all are sent).
    /// `key_pem`: PKCS#8 `PRIVATE KEY`, SEC1 `EC PRIVATE KEY` or PKCS#1 `RSA PRIVATE KEY`.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let chain = pem_certificates(cert_pem)?;
        let key = PrivateKey::from_pem(key_pem)?;
        ServerConfig::from_chain(chain, key)
    }

    /// `chain[0]` is the leaf, which `key` must belong to.
    pub fn from_chain(chain: Vec<Vec<u8>>, key: PrivateKey) -> Result<Self, String> {
        Ok(ServerConfig {
            ids: vec![make_identity(chain, key)?],
            alpn: Vec::new(),
            reject_unknown_sni: false,
            resolver: None,
            client_cert: None,
            tickets: None,
            early: None,
            ext_psks: Vec::new(),
            ech: None,
            retry_cookies: None,
            prefs: Prefs::default(),
        })
    }

    /// A server with no certificate at all: it can only serve clients that authenticate with a pre-shared key (DTLS 1.3 external PSK). Any other
    /// client gets a `handshake_failure`.
    pub fn psk_only() -> Self {
        ServerConfig {
            ids: Vec::new(),
            alpn: Vec::new(),
            reject_unknown_sni: false,
            resolver: None,
            client_cert: None,
            tickets: None,
            early: None,
            ext_psks: Vec::new(),
            ech: None,
            retry_cookies: None,
            prefs: Prefs::default(),
        }
    }

    /// Adds another identity. Its certificate must carry at least one dNSName, otherwise no `server_name`
    /// could ever select it.
    pub fn add_identity(&mut self, chain: Vec<Vec<u8>>, key: PrivateKey) -> Result<(), String> {
        let id = make_identity(chain, key)?;
        if id.dns_names.is_empty() {
            return Err(
                "the certificate has no dNSName in its subjectAltName, so SNI could never select it".into(),
            );
        }
        self.ids.push(id);
        Ok(())
    }

    pub fn add_identity_pem(&mut self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        self.add_identity(pem_certificates(cert_pem)?, PrivateKey::from_pem(key_pem)?)
    }

    /// Writes this server's connection secrets to `log` (NSS key log format). Anyone who can read the log can decrypt the
    /// recorded traffic: use it for debugging only.
    pub fn set_key_log(&mut self, log: Option<std::sync::Arc<dyn super::keylog::KeyLog>>) {
        self.prefs.key_log = log.map(super::keylog::KeyLogHandle);
    }

    /// The cipher suites this server accepts, most preferred first. The first one the client also offered is used.
    pub fn set_suites(&mut self, suites: &[Alg]) -> Result<(), String> {
        if suites.is_empty() {
            return Err("at least one cipher suite is required".into());
        }
        self.prefs.suites = suites.to_vec();
        Ok(())
    }

    /// The key-exchange groups this server accepts, most preferred first. If the client sent no share for the
    /// preferred mutual group, the server sends a HelloRetryRequest naming it.
    pub fn set_groups(&mut self, groups: &[Group]) -> Result<(), String> {
        if groups.is_empty() {
            return Err("at least one key-exchange group is required".into());
        }
        self.prefs.groups = groups.to_vec();
        Ok(())
    }

    /// Accepts 0-RTT early data (RFC 8446 section 2.3) of up to `max_size` bytes on resumed connections; needs session tickets
    /// to be enabled first. Early data is NOT protected against replay by TLS alone: this server refuses a ClientHello whose
    /// PSK binder it has seen (in this process only, so use one server or sticky routing) and one whose ticket age does not
    /// match its own clock within 10 seconds; the application must still treat early data as replayable (see
    /// `SessionInfo::early_data`). Never with client certificates. Disabled by default.
    /// Makes this server answer Encrypted Client Hello (as the client-facing server, or as a backend behind one).
    pub fn enable_ech(&mut self, keys: super::ech::ServerKeys) {
        self.ech = Some(keys);
    }

    pub fn enable_early_data(&mut self, max_size: u32) -> Result<(), String> {
        if self.tickets.is_none() {
            return Err("enable session tickets first: early data rides on resumption tickets".into());
        }
        if max_size == 0 || max_size > 1 << 20 {
            return Err("the early data limit must be between 1 byte and 1 MiB".into());
        }
        let window_ms = 10_000;
        // entries must outlive the window in which a replayed ClientHello could still pass the age check
        self.early = Some(EarlyServer { max: max_size, guard: Arc::new(ticket::ReplayGuard::new(Duration::from_millis(2 * window_ms + 2_000), 100_000)), window_ms });
        Ok(())
    }

    /// Starts issuing session tickets (and accepts them back) with a fresh random key. Tickets are self-contained
    /// and sealed with ChaCha20-Poly1305; the server stores nothing. Not available together with client
    /// certificates: with `set_client_cert_policy` set, no tickets are issued or accepted, so a resumption can never
    /// skip client authentication. Tickets are reusable on the server unless `set_ticket_replay_store` makes them single-use (without early data a
    /// replayed ticket cannot do more than a stolen one would, and the binder proves possession of its secret).
    pub fn enable_session_tickets(&mut self) -> Result<(), String> {
        self.tickets = Some(TicketKeys::generate().map_err(|e| format!("random number generator: {e}"))?);
        Ok(())
    }

    /// Cache-backed resumption: tickets are random identifiers and the session state stays in this process (at most `capacity`
    /// entries, oldest dropped first). With `single_use` a TLS 1.3 ticket works once. Not for several servers. Same client-certificate
    /// rule as `enable_session_tickets` (none are issued with a client-certificate policy).
    pub fn enable_session_cache(&mut self, capacity: usize, single_use: bool) -> Result<(), String> {
        if capacity == 0 || capacity > 10_000_000 {
            return Err("session cache capacity must be between 1 and 10,000,000 entries".into());
        }
        let lifetime = self.tickets.as_ref().map(TicketKeys::lifetime);
        let mut k = TicketKeys::generate_cached(capacity, single_use).map_err(|e| format!("random number generator: {e}"))?;
        if let Some(l) = lifetime {
            let _ = k.set_lifetime(l);
        }
        self.tickets = Some(k);
        Ok(())
    }

    /// Like `enable_session_tickets`, but the random key replaces itself every `every` (one second to seven days); the
    /// previous key keeps opening tickets for one more period. A ticket is therefore usable for at most twice `every`
    /// whatever its lifetime says. Not for several servers sharing tickets: use `set_session_ticket_keys` there.
    pub fn enable_rotating_session_tickets(&mut self, every: Duration) -> Result<(), String> {
        if every < Duration::from_secs(1) || every > Duration::from_secs(u64::from(hs::MAX_TICKET_LIFETIME)) {
            return Err("ticket key rotation period must be between 1 second and 7 days".into());
        }
        let lifetime = self.tickets.as_ref().map(TicketKeys::lifetime);
        let mut k = TicketKeys::generate_rotating(every).map_err(|e| format!("random number generator: {e}"))?;
        if let Some(l) = lifetime {
            let _ = k.set_lifetime(l);
        }
        self.tickets = Some(k);
        Ok(())
    }

    /// Like `enable_session_tickets` with a caller-held key, so several servers accept each other's tickets;
    /// `previous` is the key that was current before the last rotation.
    pub fn set_session_ticket_keys(&mut self, current: &[u8; 32], previous: Option<&[u8; 32]>) {
        let lifetime = self.tickets.as_ref().map(TicketKeys::lifetime);
        let mut k = TicketKeys::from_secrets(current, previous);
        if let Some(l) = lifetime {
            let _ = k.set_lifetime(l);
        }
        self.tickets = Some(k);
    }

    /// How long a ticket stays valid, 1 second to 7 days (default one hour). Requires tickets to be enabled.
    pub fn set_session_ticket_lifetime(&mut self, secs: u32) -> Result<(), String> {
        match &mut self.tickets {
            Some(k) => k.set_lifetime(secs),
            None => Err("enable session tickets first".into()),
        }
    }

    /// Makes each sealed TLS 1.3 ticket work once, tracked in `store` (needs sealed tickets enabled first). See `TicketReplayStore`.
    pub fn set_ticket_replay_store(&mut self, store: Arc<dyn super::ticket::TicketReplayStore>) -> Result<(), String> {
        match &mut self.tickets {
            Some(k) => k.set_replay_store(store),
            None => Err("enable session tickets first".into()),
        }
    }

    /// Issues a cookie in every TLS 1.3 HelloRetryRequest and verifies it on the second ClientHello (RFC 8446 section 4.2.2). With `always`, a
    /// cookie-only HelloRetryRequest is sent even when the client's key share is usable. Not used when Encrypted Client Hello is in play.
    pub fn set_retry_cookies(&mut self, secret: &[u8], lifetime_secs: u32, always: bool) -> Result<(), String> {
        self.retry_cookies = Some(super::cookie::RetryCookies::new(secret, lifetime_secs, always)?);
        Ok(())
    }

    /// Stops issuing and accepting tickets.
    pub fn disable_session_tickets(&mut self) {
        self.tickets = None;
    }

    /// The application protocols this server speaks, most preferred first (RFC 7301). A client that offers
    /// ALPN but none of these is refused with `no_application_protocol`; a client that offers none is served.
    pub fn set_alpn(&mut self, protocols: &[&[u8]]) -> Result<(), String> {
        if protocols.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err("an ALPN protocol name must be 1 to 255 bytes".into());
        }
        self.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        Ok(())
    }

    /// TLS 1.2 only, default off: also accept a client without extended_master_secret (legacy master secret, no tickets). See `Prefs::allow_no_ems`.
    pub fn set_allow_no_ems(&mut self, on: bool) {
        self.prefs.allow_no_ems = on;
    }

    /// TLS 1.3, default off: answer a client's compress_certificate extension with a zlib CompressedCertificate (RFC 8879). See `Prefs::cert_compression`.
    pub fn set_cert_compression(&mut self, on: bool) {
        self.prefs.cert_compression = on;
    }

    /// Whether TLS 1.2 is accepted as a compatibility fallback (default `true`); `false` serves TLS 1.3 only.
    pub fn set_tls12(&mut self, on: bool) {
        self.prefs.tls12 = on;
    }

    /// Asks connecting clients for a certificate (mTLS) and verifies it against `policy.roots`; `None` (the
    /// default) never asks. See `ClientCertPolicy`.
    pub fn set_client_cert_policy(&mut self, policy: Option<ClientCertPolicy>) {
        self.client_cert = policy;
    }

    /// Staples this DER OCSPResponse (for the leaf of the most recently added identity) to clients that ask for
    /// one. The application obtains and refreshes it; FerroTLS does not fetch. Returns `false` for an empty
    /// or oversized response (nothing changes).
    pub fn set_ocsp_response(&mut self, resp: Option<Vec<u8>>) -> bool {
        if let Some(r) = &resp {
            if r.is_empty() || r.len() > cert::MAX_OCSP_BYTES {
                return false;
            }
        }
        match self.ids.last_mut() {
            Some(id) => {
                id.ocsp = resp;
                true
            }
            None => false,
        }
    }

    /// Attaches a delegated credential (RFC 9345; wire form from `issue_delegated_credential`) and the PKCS#8 PEM of its private key to the most
    /// recently added identity. A TLS 1.3 client that offers the `delegated_credential` extension with a scheme the credential is signed with
    /// then gets it, and the server signs CertificateVerify with the delegated key instead of the certificate's key. Other clients are served as
    /// before. Refused when the credential does not fit the certificate or the key, or has already expired (`now` is read from the system clock).
    pub fn set_delegated_credential(&mut self, wire: &[u8], key_pem: &str) -> Result<(), String> {
        let cred = super::dc::DelegatedCredential::parse(wire).map_err(|e| e.reason().to_string())?;
        let key = PrivateKey::from_pem(key_pem)?;
        let id = self.ids.last_mut().ok_or("no identity")?;
        if key.public_spki_der().as_deref() != Some(cred.spki.as_slice()) {
            return Err("the private key is not the credential's delegated key".into());
        }
        cred.verify(&id.chain[0], &[cred.algorithm], &[cred.cert_verify_algorithm], cert::now_unix()).map_err(|e| e.reason().to_string())?;
        id.dc = Some(std::sync::Arc::new(DcSlot { cred, wire: wire.to_vec(), key, force: false }));
        Ok(())
    }

    /// For tests of a misbehaving server only: like `set_delegated_credential` but without any check of the credential, and (with `force`) sent to every
    /// TLS 1.3 client whether it offered the extension or not. `cred` is parsed (it must be well formed so that the server can sign with its key).
    #[doc(hidden)]
    pub fn set_delegated_credential_unchecked(&mut self, wire: &[u8], key_pem: &str, force: bool) -> Result<(), String> {
        let cred = super::dc::DelegatedCredential::parse(wire).map_err(|e| e.reason().to_string())?;
        let key = PrivateKey::from_pem(key_pem)?;
        let id = self.ids.last_mut().ok_or("no identity")?;
        id.dc = Some(std::sync::Arc::new(DcSlot { cred, wire: wire.to_vec(), key, force }));
        Ok(())
    }

    /// CRLs for client certificates; takes effect only together with `set_client_cert_policy`.
    /// Returns `false` (and changes nothing) when no client certificate policy is set.
    pub fn set_client_revocation(&mut self, rev: Option<Arc<cert::Revocation>>) -> bool {
        match self.client_cert.as_mut() {
            Some(p) => {
                p.revocation = rev;
                true
            }
            None => false,
        }
    }

    /// With `true`, a client that names a host none of the identities covers is refused with
    /// `unrecognized_name` instead of being served the default identity.
    /// Installs (or removes) a resolver consulted for every connection before the configured identities.
    pub fn set_cert_resolver(&mut self, r: Option<std::sync::Arc<dyn CertResolver>>) {
        self.resolver = r;
    }

    /// `choose`, with the resolver (if any) asked first.
    pub(crate) fn pick<'a>(&'a self, sni: Option<&str>, client_schemes: &[u16], alpn: &[Vec<u8>]) -> Result<(Picked<'a>, u16, bool), PickFail> {
        self.pick_with(sni, client_schemes, alpn, false)
    }

    /// `pick` for TLS 1.2 / DTLS 1.2 (`tls12`): RSA keys may also sign with PKCS#1 v1.5 (`PrivateKey::schemes12`).
    pub(crate) fn pick_with<'a>(&'a self, sni: Option<&str>, client_schemes: &[u16], alpn: &[Vec<u8>], tls12: bool) -> Result<(Picked<'a>, u16, bool), PickFail> {
        let sch = |k: &PrivateKey| if tls12 { k.schemes12() } else { k.schemes() };
        if let Some(r) = &self.resolver {
            let info = ClientHelloInfo { server_name: sni, signature_schemes: client_schemes, alpn };
            if let Some(k) = r.resolve(&info) {
                let Some(scheme) = hs::select_signature_scheme(sch(&k.id.key), client_schemes) else {
                    return Err(PickFail::NoScheme);
                };
                let matched = sni.is_some_and(|h| name_rank(&k.id.dns_names, h).is_some());
                return Ok((Picked::Resolved(k), scheme, matched));
            }
        }
        match self.choose_with(sni, client_schemes, tls12) {
            Choice::Identity { index, scheme, sni_matched } => Ok((Picked::Configured(&self.ids[index]), scheme, sni_matched)),
            Choice::UnrecognizedName => Err(PickFail::UnrecognizedName),
            Choice::NoScheme => Err(PickFail::NoScheme),
        }
    }

    pub fn set_reject_unknown_sni(&mut self, on: bool) {
        self.reject_unknown_sni = on;
    }

    /// The Ed25519 public key of the default identity, for pinned-key clients; `None` for other key types.
    pub fn public_key(&self) -> Option<[u8; 32]> {
        match self.ids.first().map(|i| &i.key) {
            Some(PrivateKey::Ed25519 { seed }) => Some(ed25519::public_key(seed)),
            _ => None,
        }
    }

    pub fn pin(&self) -> Option<Pin> {
        self.public_key().map(|k| Pin::of_public_key(&k))
    }

    /// The decision `accept` makes for a client that sent `server_name` (lower case, as parsed from the
    /// ClientHello) and offered `client_schemes` in `signature_algorithms`. Identities whose certificate
    /// covers the name come first (exact name before wildcard, then in the order they were added); a
    /// matching identity that cannot sign with a scheme the client accepts is skipped in favour of the
    /// next one, but a name nothing covers falls back to every identity in order (or is refused).
    pub fn choose(&self, sni: Option<&str>, client_schemes: &[u16]) -> Choice {
        self.choose_with(sni, client_schemes, false)
    }

    pub(crate) fn choose_with(&self, sni: Option<&str>, client_schemes: &[u16], tls12: bool) -> Choice {
        let mut matched: Vec<(u8, usize)> = Vec::new();
        if let Some(host) = sni {
            for (i, id) in self.ids.iter().enumerate() {
                if let Some(rank) = name_rank(&id.dns_names, host) {
                    matched.push((rank, i));
                }
            }
            matched.sort();
        }
        let sni_matched = !matched.is_empty();
        let order: Vec<usize> = if sni_matched {
            matched.iter().map(|&(_, i)| i).collect()
        } else if sni.is_some() && self.reject_unknown_sni {
            return Choice::UnrecognizedName;
        } else {
            (0..self.ids.len()).collect()
        };
        for i in order {
            let id = &self.ids[i];
            if let Some(scheme) = hs::select_signature_scheme(if tls12 { id.key.schemes12() } else { id.key.schemes() }, client_schemes) {
                return Choice::Identity {
                    index: i,
                    scheme,
                    sni_matched,
                };
            }
        }
        Choice::NoScheme
    }
}

/// Fresh self-signed identity for a server that browsers and verifying clients can talk to: an ECDSA P-256 key and a
/// certificate valid for one year whose subjectAltName lists every entry of `names` (host names and IP literals; the
/// first is also the common name). Returns (certificate PEM, PKCS#8 private key PEM).
///
/// `generate_identity` makes an Ed25519 identity instead, which only pinned-key FerroTLS clients and OpenSSL accept:
/// web browsers do not offer Ed25519 for TLS server authentication, so a server with such a key fails their handshake
/// with a "no cipher overlap" style error. A self-signed certificate is still untrusted; the browser asks the user to
/// accept it once, or trust the certificate explicitly.
pub fn generate_identity_ecdsa(names: &[&str]) -> io::Result<(String, String)> {
    if names.is_empty() || names.iter().any(|n| n.is_empty() || n.len() > 253) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "give at least one non-empty name"));
    }
    let curve = crate::crypto::ecdsa_ct::CtCurve::by_name("nistp256").expect("built in");
    let bad = |what: &str| io::Error::other(what.to_string());
    let mut d = curve.generate_scalar().ok_or_else(|| bad("random number generator failed"))?;
    let public: [u8; 65] = curve.public_key(&d).and_then(|p| p.try_into().ok()).ok_or_else(|| bad("key generation failed"))?;
    super::ctmark::public(&public); // the public point goes into certificates
    let d32: [u8; 32] = d.as_slice().try_into().map_err(|_| bad("unexpected scalar length"))?;
    zeroize(&mut d);
    let mut pkcs8 = x509::pkcs8_p256_encode(&d32, &public);
    let key = PrivateKey::from_pkcs8(&pkcs8).map_err(io::Error::other)?;
    let serial = random::array_public::<8>()?;
    let now = ticket::unix_now();
    let cert = x509::self_signed_p256(&public, names, serial, now.saturating_sub(86_400), now + 365 * 86_400, |tbs| {
        key.sign(super::handshake::SIG_ECDSA_SECP256R1_SHA256, tbs).ok()
    })
    .ok_or_else(|| bad("signing the certificate failed"))?;
    let key_pem = pem::pem_encode("PRIVATE KEY", &pkcs8);
    zeroize(&mut pkcs8);
    Ok((pem::pem_encode("CERTIFICATE", &cert), key_pem))
}

/// A fresh P-256 key as (PKCS#8 PEM, private key, uncompressed public point).
fn new_p256_key() -> io::Result<(String, PrivateKey, [u8; 65])> {
    let curve = crate::crypto::ecdsa_ct::CtCurve::by_name("nistp256").expect("built in");
    let bad = |what: &str| io::Error::other(what.to_string());
    let mut d = curve.generate_scalar().ok_or_else(|| bad("random number generator failed"))?;
    let public: [u8; 65] = curve.public_key(&d).and_then(|p| p.try_into().ok()).ok_or_else(|| bad("key generation failed"))?;
    super::ctmark::public(&public); // the public point goes into certificates
    let d32: [u8; 32] = d.as_slice().try_into().map_err(|_| bad("unexpected scalar length"))?;
    zeroize(&mut d);
    let mut pkcs8 = x509::pkcs8_p256_encode(&d32, &public);
    let key = PrivateKey::from_pkcs8(&pkcs8).map_err(io::Error::other)?;
    let pem = pem::pem_encode("PRIVATE KEY", &pkcs8);
    zeroize(&mut pkcs8);
    Ok((pem, key, public))
}

/// A local certificate authority for development: (certificate PEM, PKCS#8 private key PEM). Import the certificate
/// into the browser's (or the system's) trust store once, then issue server identities with `issue_identity`; the
/// browser then shows a secure connection without per-site warnings.
///
/// The CA is restricted by an X.509 name constraint to `permitted` (for example `["localhost", "127.0.0.1", "::1"]`):
/// browsers refuse any certificate it signs for another name, so a leaked CA key cannot be used to impersonate other
/// sites. An empty `permitted` list is refused. Keep the CA key private and do not trust the CA on machines where it
/// is not needed; it is valid for two years.
pub fn generate_local_ca(common_name: &str, permitted: &[&str]) -> io::Result<(String, String)> {
    if common_name.is_empty() || permitted.is_empty() || permitted.iter().any(|n| n.is_empty()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a name and at least one permitted name are required"));
    }
    let (key_pem, key, public) = new_p256_key()?;
    let now = ticket::unix_now();
    let cert = x509::p256_cert(
        x509::P256Role::Ca { permitted },
        common_name,
        &public,
        &[],
        random::array_public::<8>()?,
        now.saturating_sub(86_400),
        now + 2 * 365 * 86_400,
        |tbs| key.sign(super::handshake::SIG_ECDSA_SECP256R1_SHA256, tbs).ok(),
    )
    .ok_or_else(|| io::Error::other("signing the CA certificate failed"))?;
    Ok((pem::pem_encode("CERTIFICATE", &cert), key_pem))
}

/// Issues a server identity signed by a CA from `generate_local_ca`: (certificate PEM, PKCS#8 private key PEM). The
/// certificate names every entry of `names` (host names and IP literals) and is valid for 397 days. Names outside the
/// CA's constraint are refused by browsers, so keep them within it.
pub fn issue_identity(ca_cert_pem: &str, ca_key_pem: &str, names: &[&str]) -> io::Result<(String, String)> {
    issue_identity_role(ca_cert_pem, ca_key_pem, names, false)
}

/// Like `issue_identity`, but the certificate carries the DelegationUsage extension (RFC 9345), so its key may sign delegated
/// credentials (`tls::dc`). For tests and for operators who run their own CA; a public CA decides for itself whether to issue such a certificate.
pub fn issue_delegating_identity(ca_cert_pem: &str, ca_key_pem: &str, names: &[&str]) -> io::Result<(String, String)> {
    issue_identity_role(ca_cert_pem, ca_key_pem, names, true)
}

fn issue_identity_role(ca_cert_pem: &str, ca_key_pem: &str, names: &[&str], delegating: bool) -> io::Result<(String, String)> {
    if names.is_empty() || names.iter().any(|n| n.is_empty() || n.len() > 253) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "give at least one non-empty name"));
    }
    let ca_der = pem::pem_decode("CERTIFICATE", ca_cert_pem).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("CA certificate: {e}")))?;
    let ca = cert::Certificate::parse(&ca_der).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("CA certificate: {e}")))?;
    if !ca.is_ca {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the certificate is not a CA"));
    }
    let ca_key = PrivateKey::from_pem(ca_key_pem).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    ca_key.matches_certificate(&ca_der).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let ca_public: [u8; 65] = match ca.key {
        cert::PublicKey::EcP256(point) if point.len() == 65 => point.try_into().expect("length checked"),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "the CA key must be ECDSA P-256")),
    };
    let (key_pem, _key, public) = new_p256_key()?;
    let now = ticket::unix_now();
    let cert = x509::p256_cert(
        if delegating {
            x509::P256Role::DelegatingLeafOf { issuer_name: ca.subject, issuer_key_id: x509::key_id(&ca_public) }
        } else {
            x509::P256Role::LeafOf { issuer_name: ca.subject, issuer_key_id: x509::key_id(&ca_public) }
        },
        names[0],
        &public,
        names,
        random::array_public::<8>()?,
        now.saturating_sub(86_400),
        now + 397 * 86_400,
        |tbs| ca_key.sign(super::handshake::SIG_ECDSA_SECP256R1_SHA256, tbs).ok(),
    )
    .ok_or_else(|| io::Error::other("signing the certificate failed"))?;
    Ok((pem::pem_encode("CERTIFICATE", &cert), key_pem))
}

/// Creates a delegated credential (RFC 9345) for the certificate `cert_pem` (its first certificate; it must carry DelegationUsage, see
/// `issue_delegating_identity`) signed with that certificate's key `cert_key_pem`: a fresh ECDSA P-256 key valid for `valid_secs` seconds
/// counted from the certificate's `notBefore` (at most 7 days from now). Returns (wire form, PKCS#8 PEM of the delegated key).
pub fn issue_delegated_credential(cert_pem: &str, cert_key_pem: &str, valid_secs: u32) -> io::Result<(Vec<u8>, String)> {
    let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
    let cert_der = pem::pem_decode("CERTIFICATE", cert_pem).map_err(|e| bad(format!("certificate: {e}")))?;
    let cert_key = PrivateKey::from_pem(cert_key_pem).map_err(bad)?;
    let (key_pem, dkey, _public) = new_p256_key()?;
    let sig_alg = *cert_key.schemes().first().ok_or_else(|| bad("the certificate key cannot sign".into()))?;
    let cred = super::dc::DelegatedCredential::issue(&cert_der, &cert_key, &dkey, super::handshake::SIG_ECDSA_SECP256R1_SHA256, sig_alg, valid_secs, ticket::unix_now()).map_err(bad)?;
    Ok((cred.encode(), key_pem))
}

/// Fresh identity for a server: (certificate PEM, PKCS#8 private key PEM, pin).
pub fn generate_identity(common_name: &str) -> io::Result<(String, String, Pin)> {
    let mut seed = random::array::<32>()?;
    let serial = random::array_public::<8>()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cert = x509::self_signed_ed25519(
        &seed,
        common_name,
        serial,
        now.saturating_sub(86_400),
        x509::NO_EXPIRY,
    );
    let key_pem = pem::pem_encode("PRIVATE KEY", &x509::pkcs8_ed25519_encode(&seed));
    let public_key = ed25519::public_key(&seed);
    super::ctmark::public(&public_key);
    let pin = Pin::of_public_key(&public_key);
    zeroize(&mut seed);
    Ok((pem::pem_encode("CERTIFICATE", &cert), key_pem, pin))
}

// ---------------------------------------------------------------------------------------------
// handshake plumbing
// ---------------------------------------------------------------------------------------------

/// The bytes a handshake exchanges, kept in memory: the caller (a blocking driver or a sans-IO user) moves them to and
/// from the network. `inbuf` holds received bytes not yet consumed as records; `outbuf` holds records to send.
#[derive(Default)]
pub(super) struct Wire {
    pub(super) inbuf: Vec<u8>,
    pub(super) outbuf: Vec<u8>,
    /// The peer closed its sending side.
    pub(super) eof: bool,
    /// A fatal alert of ours is in `outbuf` (the blocking driver then lingers, see `linger`).
    pub(super) alert_queued: bool,
    /// QUIC mode (RFC 9001): handshake data moves per encryption level instead of through TLS records.
    pub(crate) quic: Option<Box<QuicState>>,
}

/// The state of a handshake that runs under QUIC: our transport parameters, the peer's, CRYPTO data in and out by level, and
/// the events for the QUIC stack.
#[derive(Default)]
pub(crate) struct QuicState {
    pub(crate) local_tp: Vec<u8>,
    pub(crate) peer_tp: Option<Vec<u8>>,
    pub(crate) inq: VecDeque<(QLevel, Vec<u8>)>,
    pub(crate) out: Vec<(QLevel, Vec<u8>)>,
    pub(crate) events: VecDeque<QEvent>,
    pub(crate) alert: Option<u8>,
}

impl Wire {
    /// The next complete record in the input, if all of it has arrived. The header is checked as soon as its five
    /// bytes are there, so a bad or oversized record is refused before its body is waited for.
    pub(super) fn try_record(&mut self, max_len: usize) -> Result<Option<([u8; record::HEADER_LEN], Vec<u8>)>, RecordError> {
        if self.inbuf.len() < record::HEADER_LEN {
            return if self.eof {
                Err(if self.inbuf.is_empty() { RecordError::Eof } else { RecordError::Io(io::ErrorKind::UnexpectedEof.into()) })
            } else {
                Ok(None)
            };
        }
        let mut hdr = [0u8; record::HEADER_LEN];
        hdr.copy_from_slice(&self.inbuf[..record::HEADER_LEN]);
        if ContentType::from_u8(hdr[0]).is_none() || hdr[1] != 3 {
            return Err(RecordError::BadHeader);
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > max_len {
            return Err(RecordError::Overflow);
        }
        if self.inbuf.len() < record::HEADER_LEN + len {
            return if self.eof { Err(RecordError::Io(io::ErrorKind::UnexpectedEof.into())) } else { Ok(None) };
        }
        let body = self.inbuf[record::HEADER_LEN..record::HEADER_LEN + len].to_vec();
        self.inbuf.drain(..record::HEADER_LEN + len);
        Ok(Some((hdr, body)))
    }

    /// How many more bytes the next record needs (at least 1): the rest of its header, then of its body.
    pub(super) fn wants(&self) -> usize {
        if self.inbuf.len() < record::HEADER_LEN {
            return record::HEADER_LEN - self.inbuf.len();
        }
        let len = u16::from_be_bytes([self.inbuf[3], self.inbuf[4]]) as usize;
        (record::HEADER_LEN + len).saturating_sub(self.inbuf.len()).max(1)
    }
}

/// A future that is pending exactly once: the handshake yields to its driver to wait for more input.
struct NeedInput(bool);

impl std::future::Future for NeedInput {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if self.0 {
            std::task::Poll::Ready(())
        } else {
            self.0 = true;
            std::task::Poll::Pending
        }
    }
}

pub(super) struct HsIo {
    wire: Arc<Mutex<Wire>>,
    sealer: Option<Tx>,
    opener: Option<Rx>,
    buf: HsBuf,
    ccs_budget: u8,
    /// Ignorable warning alerts (RFC 6066 unrecognized_name) tolerated during the handshake.
    warn_budget: u8,
    /// Server: 0-RTT data being received under the early traffic key (accepted early data).
    early_in: Option<EarlyIn>,
    /// Server that refused 0-RTT data: how many bytes of undecryptable records may still be skipped (RFC 8446 section 4.2.10).
    skip: usize,
    /// QUIC: the level the next handshake message is read at, and the level we write at.
    rlevel: QLevel,
    wlevel: QLevel,
}

struct EarlyIn {
    data: Vec<u8>,
    max: usize,
}

impl HsIo {
    pub(super) fn new(wire: Arc<Mutex<Wire>>) -> Self {
        HsIo { wire, sealer: None, opener: None, buf: HsBuf::new(), ccs_budget: 0, warn_budget: 4, early_in: None, skip: 0, rlevel: QLevel::Initial, wlevel: QLevel::Initial }
    }

    fn wire(&self) -> std::sync::MutexGuard<'_, Wire> {
        self.wire.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn quic(&self) -> bool {
        self.wire().quic.is_some()
    }

    fn quic_local_tp(&self) -> Option<Vec<u8>> {
        self.wire().quic.as_ref().map(|q| q.local_tp.clone())
    }

    /// QUIC: installs the secrets of a level. The read side must not have handshake data pending (a message may not span a key
    /// change); the suite must be one RFC 9001 defines packet protection for.
    fn quic_install(&mut self, level: QLevel, alg: Alg, read: &Secret, write: Option<&Secret>) -> Result<(), TlsError> {
        let Some(suite) = QSuite::from_alg(alg) else {
            return Err(self.fatal(HsError { alert: alert::HANDSHAKE_FAILURE, reason: "the cipher suite cannot protect QUIC packets" }));
        };
        self.require_no_leftover()?;
        let mut w = self.wire();
        if let Some(q) = w.quic.as_mut() {
            q.events.push_back(QEvent::Secret { level, direction: QDir::Read, suite, secret: QSecret::new(read) });
            if let Some(ws) = write {
                q.events.push_back(QEvent::Secret { level, direction: QDir::Write, suite, secret: QSecret::new(ws) });
            }
        }
        drop(w);
        self.rlevel = level;
        if write.is_some() {
            self.wlevel = level;
        }
        Ok(())
    }

    /// QUIC: reports a secret that changes no read or write level (the 0-RTT key).
    fn quic_emit(&mut self, level: QLevel, dir: QDir, alg: Alg, secret: &Secret) -> Result<(), TlsError> {
        let Some(suite) = QSuite::from_alg(alg) else {
            return Err(self.fatal(HsError { alert: alert::HANDSHAKE_FAILURE, reason: "the cipher suite cannot protect QUIC packets" }));
        };
        if let Some(q) = self.wire().quic.as_mut() {
            q.events.push_back(QEvent::Secret { level, direction: dir, suite, secret: QSecret::new(secret) });
        }
        Ok(())
    }

    /// QUIC: a single secret (one direction) of a level.
    fn quic_install_one(&mut self, level: QLevel, dir: QDir, alg: Alg, secret: &Secret) -> Result<(), TlsError> {
        let Some(suite) = QSuite::from_alg(alg) else {
            return Err(self.fatal(HsError { alert: alert::HANDSHAKE_FAILURE, reason: "the cipher suite cannot protect QUIC packets" }));
        };
        if dir == QDir::Read {
            self.require_no_leftover()?;
            self.rlevel = level;
        } else {
            self.wlevel = level;
        }
        if let Some(q) = self.wire().quic.as_mut() {
            q.events.push_back(QEvent::Secret { level, direction: dir, suite, secret: QSecret::new(secret) });
        }
        Ok(())
    }

    fn send_plain(
        &mut self,
        ty: ContentType,
        legacy_version: [u8; 2],
        payload: &[u8],
    ) -> Result<(), TlsError> {
        let mut w = self.wire();
        if let Some(q) = w.quic.as_mut() {
            // no record layer and no ChangeCipherSpec under QUIC (RFC 9001 section 8.4)
            if ty == ContentType::Handshake {
                q.out.push((QLevel::Initial, payload.to_vec()));
            }
            return Ok(());
        }
        for chunk in payload.chunks(MAX_PLAINTEXT) {
            w.outbuf.extend_from_slice(&[ty as u8, legacy_version[0], legacy_version[1]]);
            w.outbuf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            w.outbuf.extend_from_slice(chunk);
        }
        Ok(())
    }

    fn send_hs(&mut self, message: &[u8]) -> Result<(), TlsError> {
        let level = self.wlevel;
        if let Some(q) = self.wire().quic.as_mut() {
            q.out.push((level, message.to_vec()));
            return Ok(());
        }
        let sealer = self
            .sealer
            .as_mut()
            .expect("handshake keys installed before sending protected messages");
        let mut recs = Vec::new();
        for chunk in message.chunks(MAX_PLAINTEXT) {
            recs.extend(sealer.seal(ContentType::Handshake, chunk).map_err(rec_err)?);
        }
        self.wire().outbuf.extend(recs);
        Ok(())
    }

    /// Queues a fatal alert (protected once keys exist) and returns the error to propagate.
    fn fatal(&mut self, e: HsError) -> TlsError {
        {
            let mut w = self.wire();
            if let Some(q) = w.quic.as_mut() {
                q.alert = Some(e.alert);
                w.alert_queued = true;
                return TlsError::Protocol(e);
            }
        }
        let body = [2u8, e.alert];
        let rec = match self.sealer.as_mut() {
            Some(s) => s.seal(ContentType::Alert, &body).ok(),
            None => {
                let mut r = vec![ContentType::Alert as u8, 3, 3, 0, 2];
                r.extend_from_slice(&body);
                Some(r)
            }
        };
        let mut w = self.wire();
        if let Some(r) = rec {
            w.outbuf.extend(r);
        }
        w.alert_queued = true;
        TlsError::Protocol(e)
    }

    /// Next complete handshake message (raw, header included).
    async fn recv_message(&mut self) -> Result<Vec<u8>, TlsError> {
        loop {
            match self.buf.next_message() {
                Ok(Some(m)) => return Ok(m),
                Ok(None) => {}
                Err(e) => return Err(self.fatal(e)),
            }
            if self.quic() {
                let rl = self.rlevel;
                let got = {
                    let mut w = self.wire();
                    let q = w.quic.as_mut().expect("checked");
                    if q.inq.iter().any(|(l, _)| *l < rl) {
                        Err(())
                    } else {
                        Ok(q.inq.iter().position(|(l, _)| *l == rl).and_then(|i| q.inq.remove(i)))
                    }
                };
                match got {
                    Err(()) => return Err(self.fatal(HsError { alert: alert::UNEXPECTED_MESSAGE, reason: "handshake data at an encryption level that is already finished" })),
                    Ok(Some((_, d))) => self.buf.push(&d),
                    Ok(None) => {
                        if self.wire().eof {
                            return Err(TlsError::Io(io::ErrorKind::UnexpectedEof.into()));
                        }
                        NeedInput(false).await
                    }
                }
                continue;
            }
            let max = match &self.opener {
                Some(o) => o.max_record(),
                None => MAX_PLAINTEXT,
            };
            let (hdr, body) = loop {
                let r = self.wire().try_record(max);
                match r {
                    Ok(Some(r)) => break r,
                    Ok(None) => NeedInput(false).await,
                    Err(e) => {
                        return Err(match rec_err(e) {
                            TlsError::Protocol(p) => self.fatal(p),
                            other => other,
                        })
                    }
                }
            };
            if hdr[0] == ContentType::ChangeCipherSpec as u8 {
                // compatibility-mode dummy record: exactly one byte 0x01, only during the handshake
                if self.ccs_budget == 0 || body != [1] {
                    return Err(self.fatal(HsError {
                        alert: alert::UNEXPECTED_MESSAGE,
                        reason: "unexpected ChangeCipherSpec",
                    }));
                }
                self.ccs_budget -= 1;
                continue;
            }
            let body_len = body.len();
            let (ty, data) = match self.opener.as_mut() {
                None => {
                    if hdr[0] == ContentType::ApplicationData as u8 && self.skip > 0 && self.skip >= body.len() {
                        self.skip -= body.len(); // refused 0-RTT data sent before the key exchange finished
                        continue;
                    }
                    if hdr[0] == ContentType::ApplicationData as u8 {
                        return Err(self.fatal(HsError {
                            alert: alert::UNEXPECTED_MESSAGE,
                            reason: "protected record before keys exist",
                        }));
                    }
                    (
                        ContentType::from_u8(hdr[0]).ok_or_else(|| {
                            proto(alert::UNEXPECTED_MESSAGE, "unknown content type")
                        })?,
                        body,
                    )
                }
                Some(o) => match o.open_owned(&hdr, body) {
                    Ok(x) => {
                        self.skip = 0; // skipping ends with the first record that decrypts (RFC 8446 section 4.2.10)
                        x
                    }
                    Err(_) if hdr[0] == ContentType::ApplicationData as u8 && self.skip > 0 && self.skip >= body_len => {
                        self.skip -= body_len; // refused 0-RTT data: it does not decrypt under the handshake key
                        continue;
                    }
                    Err(e) => {
                        let te = rec_err(e);
                        return Err(match te {
                            TlsError::Protocol(p) => self.fatal(p),
                            other => other,
                        });
                    }
                },
            };
            match ty {
                ContentType::Handshake => self.buf.push(&data),
                ContentType::ApplicationData if self.early_in.is_some() => {
                    let e = self.early_in.as_mut().expect("checked");
                    if e.data.len() + data.len() > e.max {
                        return Err(self.fatal(HsError {
                            alert: alert::UNEXPECTED_MESSAGE,
                            reason: "more early data than the ticket allows",
                        }));
                    }
                    e.data.extend_from_slice(&data);
                }
                ContentType::Alert => {
                    return Err(match hs::parse_alert(&data) {
                        // RFC 6066 section 3: a server that does not recognise the name may send a *warning*
                        // unrecognized_name; it is advice, not an error, and the handshake continues.
                        Ok((1, 112)) if self.warn_budget > 0 => {
                            self.warn_budget -= 1;
                            continue;
                        }
                        Ok((_, desc)) => TlsError::Alert(desc),
                        Err(e) => self.fatal(e),
                    })
                }
                _ => {
                    return Err(self.fatal(HsError {
                        alert: alert::UNEXPECTED_MESSAGE,
                        reason: "unexpected record type during the handshake",
                    }))
                }
            }
        }
    }

    /// TLS 1.2: reads the single ChangeCipherSpec record that precedes the peer's Finished. No handshake data may be
    /// pending (a message must not span the key change).
    async fn recv_ccs(&mut self) -> Result<(), TlsError> {
        self.require_no_leftover()?;
        let max = match &self.opener {
            Some(o) => o.max_record(),
            None => MAX_PLAINTEXT,
        };
        let (hdr, body) = loop {
            let r = self.wire().try_record(max);
            match r {
                Ok(Some(r)) => break r,
                Ok(None) => NeedInput(false).await,
                Err(e) => {
                    return Err(match rec_err(e) {
                        TlsError::Protocol(p) => self.fatal(p),
                        other => other,
                    })
                }
            }
        };
        if hdr[0] == ContentType::Alert as u8 {
            return Err(match hs::parse_alert(&body) {
                Ok((_, desc)) => TlsError::Alert(desc),
                Err(e) => self.fatal(e),
            });
        }
        if hdr[0] != ContentType::ChangeCipherSpec as u8 || body != [1] {
            return Err(self.fatal(HsError { alert: alert::UNEXPECTED_MESSAGE, reason: "expected ChangeCipherSpec" }));
        }
        Ok(())
    }

    async fn expect(&mut self, ty: u8, what: &'static str) -> Result<Vec<u8>, TlsError> {
        let m = self.recv_message().await?;
        if m[0] != ty {
            let (a, r) = if ty == msg::CERTIFICATE && m[0] == msg::CERTIFICATE_REQUEST {
                (
                    alert::HANDSHAKE_FAILURE,
                    "server requires a client certificate, which pinned-key mode does not support",
                )
            } else {
                (alert::UNEXPECTED_MESSAGE, what)
            };
            return Err(self.fatal(HsError {
                alert: a,
                reason: r,
            }));
        }
        Ok(m)
    }

    fn require_no_leftover(&mut self) -> Result<(), TlsError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(self.fatal(HsError {
                alert: alert::UNEXPECTED_MESSAGE,
                reason: "handshake data spans a key change",
            }))
        }
    }
}

struct Keys {
    c_hs: Secret,
    s_hs: Secret,
    hs: Secret,
}

fn handshake_keys(alg: HashAlg, early: &Secret, shared: &[u8], th_chsh: &Secret) -> Keys {
    let hs = ks::handshake_secret(alg, early, shared);
    Keys {
        c_hs: ks::derive_secret(alg, &hs, "c hs traffic", th_chsh),
        s_hs: ks::derive_secret(alg, &hs, "s hs traffic", th_chsh),
        hs,
    }
}

/// (client application secret, server application secret, master secret).
fn app_secrets(alg: HashAlg, hs: &Secret, th_sfin: &Secret) -> (Secret, Secret, Secret) {
    let master = ks::master_secret(alg, hs);
    (
        ks::derive_secret(alg, &master, "c ap traffic", th_sfin),
        ks::derive_secret(alg, &master, "s ap traffic", th_sfin),
        master,
    )
}

/// What a client keeps from a finished handshake to file the tickets the server sends afterwards.
pub(super) struct ClientResumption {
    pub(super) store: Arc<TicketStore>,
    pub(super) key: String,
    pub(super) master: Secret,
    pub(super) alg: Alg,
    pub(super) alpn: Option<Vec<u8>>,
    pub(super) peer_chain: Vec<Vec<u8>>,
}

// ---------------------------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------------------------

/// What a completed handshake hands over: the application traffic secrets and what the session is.
pub(super) struct Established {
    rx: Rx,
    tx: Tx,
    info: SessionInfo,
    resumption: Option<ClientResumption>,
    /// Handshake messages (NewSessionTickets) the server sends first, under its application keys.
    post: Vec<Vec<u8>>,
    /// Post-handshake client authentication (TLS 1.3 over a byte stream), when it was negotiated.
    pub(super) pha: Option<super::pha::Pha>,
}

impl Established {
    pub(super) fn into_parts(self) -> (Rx, Tx, SessionInfo, Option<ClientResumption>, Vec<Vec<u8>>, Option<super::pha::Pha>) {
        (self.rx, self.tx, self.info, self.resumption, self.post, self.pha)
    }
}

/// Turns a finished handshake into a blocking stream, sending the pending post-handshake messages.
fn build_stream<S: Duplex>(io: S, est: Established) -> Result<TlsStream<S>, TlsError> {
    let Established { rx, tx, info, resumption, post, pha } = est;
    let reader_io = io.try_clone()?;
    let writer = TlsWriter {
        inner: Arc::new(Mutex::new(WriteSide {
            io,
            tx,
            broken: false,
            closed: false,
        })),
        pha: pha.clone(),
    };
    for m in &post {
        writer.send_handshake(m)?;
    }
    let reader = TlsReader {
        io: reader_io,
        info: info.clone(),
        core: RecvCore::new(rx, resumption).with_pha(pha.clone()),
        writer: writer.clone(),
    };
    Ok(TlsStream {
        reader,
        writer,
        info,
    })
}

pub(super) fn lock(w: &Arc<Mutex<Wire>>) -> std::sync::MutexGuard<'_, Wire> {
    w.lock().unwrap_or_else(|e| e.into_inner())
}

#[path = "conn12.rs"]
mod conn12;

pub(super) type HandshakeFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Established, TlsError>> + Send + 'a>>;

/// Runs the handshake `fut` over a blocking socket: sends what it queues, reads exactly the bytes its next record
/// needs (never past the end of the handshake), and enforces the overall deadline. After a fatal alert it lingers
/// (see `linger`).
fn drive<S: Duplex>(
    mut io: S,
    wire: &Arc<Mutex<Wire>>,
    mut fut: HandshakeFuture<'_>,
    timeout: Option<Duration>,
) -> Result<TlsStream<S>, TlsError> {
    let (mut deadline, mut prev_r, mut prev_w) = (None, None, None);
    if let Some(t) = timeout {
        prev_r = io.read_timeout()?;
        prev_w = io.write_timeout()?;
        io.set_write_timeout(Some(t))?;
        deadline = Some(Instant::now() + t);
    }
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        let polled = fut.as_mut().poll(&mut cx);
        let out = std::mem::take(&mut lock(wire).outbuf);
        let flushed = io.write_all(&out);
        match polled {
            std::task::Poll::Ready(Ok(est)) => {
                flushed?;
                drop(fut);
                if deadline.is_some() {
                    io.set_read_timeout(prev_r)?;
                    io.set_write_timeout(prev_w)?;
                }
                return build_stream(io, est);
            }
            std::task::Poll::Ready(Err(e)) => {
                if lock(wire).alert_queued {
                    linger(&mut io);
                }
                return Err(e);
            }
            std::task::Poll::Pending => {}
        }
        flushed?;
        let want = lock(wire).wants().min(16 * 1024);
        let mut buf = vec![0u8; want];
        let n = match deadline {
            None => io.read(&mut buf),
            Some(deadline) => Bounded { io: &mut io, deadline }.read(&mut buf),
        };
        match n {
            Ok(0) => lock(wire).eof = true,
            Ok(n) => lock(wire).inbuf.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(TlsError::Io(e)),
        }
    }
}

/// After a fatal alert: send FIN, then read and discard whatever the peer still sends.
/// Closing a socket that holds unread data makes the kernel answer with RST, which can destroy the alert
/// before the peer has read it (and makes the peer's own writes fail with "broken pipe"). Idle-bounded
/// (`LINGER_IDLE` without data ends it), and capped by `LINGER_TOTAL` and `LINGER_MAX_BYTES`, so a peer that
/// never closes or never stops costs at most `LINGER_TOTAL`.
fn linger<S: Duplex>(io: &mut S) {
    linger_with(io, LINGER_IDLE, LINGER_TOTAL, LINGER_MAX_BYTES);
}

fn linger_with<S: Duplex>(io: &mut S, idle: Duration, total_time: Duration, max_bytes: usize) -> usize {
    let _ = io.flush();
    let _ = io.shutdown_write();
    let hard_deadline = Instant::now() + total_time;
    let (mut buf, mut total) = ([0u8; 4096], 0usize);
    while total <= max_bytes {
        let left = hard_deadline.saturating_duration_since(Instant::now()).min(idle);
        if left.is_zero() || io.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match io.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
    total
}

pub fn connect<S: Duplex>(io: S, cfg: &ClientConfig) -> Result<TlsStream<S>, TlsError> {
    connect_with_timeout(io, cfg, Some(DEFAULT_HANDSHAKE_TIMEOUT))
}

/// `timeout` bounds the WHOLE handshake; `None` waits forever. The socket's own timeouts are
/// restored afterwards.
pub fn connect_with_timeout<S: Duplex>(
    io: S,
    cfg: &ClientConfig,
    timeout: Option<Duration>,
) -> Result<TlsStream<S>, TlsError> {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let fut = client_future(cfg, &wire)?;
    drive(io, &wire, fut, timeout)
}

/// The pinned-key client handshake as a future over `wire` (no I/O happens in it).
pub(super) fn client_future<'a>(cfg: &'a ClientConfig, wire: &Arc<Mutex<Wire>>) -> Result<HandshakeFuture<'a>, TlsError> {
    check_alpn(&cfg.alpn)?;
    cfg.prefs.check()?;
    Ok(Box::pin(client_run(
        HsIo::new(wire.clone()),
        Authn::Pin(&cfg.pin),
        cfg.server_name.as_deref(),
        &cfg.alpn,
        cfg.client_auth(),
        &cfg.prefs,
        cfg.resumption.as_ref().map(|st| {
            (st, format!("pin:{}:{}", cfg.pin, cfg.server_name.as_deref().unwrap_or("")))
        }),
    )))
}

/// Like `connect`, but authenticates the server by verifying its certificate chain against
/// `cfg.roots` for `cfg.server_name` (see `cert::verify_server_chain`) and checking the
/// CertificateVerify signature with the leaf key (Ed25519, ECDSA P-256 / P-384).
pub fn connect_verified<S: Duplex>(io: S, cfg: &VerifyConfig) -> Result<TlsStream<S>, TlsError> {
    connect_verified_with_timeout(io, cfg, Some(DEFAULT_HANDSHAKE_TIMEOUT))
}

pub fn connect_verified_with_timeout<S: Duplex>(
    io: S,
    cfg: &VerifyConfig,
    timeout: Option<Duration>,
) -> Result<TlsStream<S>, TlsError> {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let fut = verified_future(cfg, &wire)?;
    drive(io, &wire, fut, timeout)
}

/// The certificate-verifying client handshake as a future over `wire`.
pub(super) fn verified_future<'a>(cfg: &'a VerifyConfig, wire: &Arc<Mutex<Wire>>) -> Result<HandshakeFuture<'a>, TlsError> {
    // Reject an unusable name before a single byte is sent.
    cert::validate_host(&cfg.server_name).map_err(TlsError::Certificate)?;
    let sni = if cert::host_is_ip(&cfg.server_name) {
        None
    } else {
        Some(cfg.server_name.as_str())
    };
    check_alpn(&cfg.alpn)?;
    cfg.prefs.check()?;
    Ok(Box::pin(client_run(
        HsIo::new(wire.clone()),
        Authn::Verify(cfg),
        sni,
        &cfg.alpn,
        cfg.client_auth(),
        &cfg.prefs,
        cfg.resumption.as_ref().map(|st| (st, verify_ticket_key(cfg))),
    )))
}

/// The store key for tickets obtained under a `VerifyConfig`: the name and a digest of the trust anchors' subjects.
pub(crate) fn verify_ticket_key(cfg: &VerifyConfig) -> String {
    let mut d = Vec::new();
    for sub in cfg.roots.subjects() {
        d.extend_from_slice(&(sub.len() as u32).to_be_bytes());
        d.extend_from_slice(sub);
    }
    format!("verify:{}:{}", cfg.server_name, hex(&Sha256::digest(&d)))
}

/// What the TLS 1.2 client path needs for session tickets (RFC 5077).
pub(super) struct Tickets12<'a> {
    pub(super) store: Option<(&'a Arc<TicketStore>, String)>,
    pub(super) offered: Option<ClientTicket>,
    /// The ClientHello carried a session_ticket extension.
    pub(super) offered_ext: bool,
}

pub(super) enum Authn<'a> {
    Pin(&'a Pin),
    Verify(&'a VerifyConfig),
}

/// Whether a ServerHello carries the ECH acceptance signal; `t` holds the ClientHelloInner side of the transcript.
fn ech_confirms_hello(inner_random: &[u8; 32], t: &Transcript, alg: super::hashalg::HashAlg, sh: &[u8]) -> bool {
    let (Some(want), Some(got)) = (super::ech::server_hello_confirmation(inner_random, t, alg, sh), sh.get(30..38)) else {
        return false;
    };
    let got: [u8; super::ech::CONFIRM_LEN] = got.try_into().expect("8 bytes");
    super::ech::same_signal(&want, &got)
}

pub(super) async fn client_run(
    mut h: HsIo,
    auth: Authn<'_>,
    sni: Option<&str>,
    alpn: &[Vec<u8>],
    client_auth: ClientAuth<'_>,
    prefs: &Prefs,
    resume: Option<(&Arc<TicketStore>, String)>,
) -> Result<Established, TlsError> {
    let group_codes = prefs.group_codes();
    let quic = h.quic();
    let quic_tp = h.quic_local_tp();
    if quic {
        if !prefs.tls13 || alpn.is_empty() {
            return Err(TlsError::Config("QUIC needs TLS 1.3 and at least one ALPN protocol (RFC 9001 section 8.1)".into()));
        }
    }
    let ocsp_offer = matches!(&auth, Authn::Verify(v) if v.ocsp != OcspMode::Off);
    // TLS 1.2 compatibility is offered only to certificate-verifying clients (pinned-key mode is TLS 1.3 only)
    let ech_setup: Option<&super::ech::EchSetup> = match &auth {
        Authn::Verify(v) => v.ech.as_ref(),
        Authn::Pin(_) => None,
    };
    if ech_setup.is_some() && (!prefs.tls13 || sni.is_none()) {
        return Err(TlsError::Config("Encrypted Client Hello needs TLS 1.3 and a DNS server name".into()));
    }
    // tickets from connections that used ECH are kept apart from the others: a ticket from an ECH connection is only offered inside
    // an encrypted inner hello, and a ticket from a plain connection is never carried into one
    let resume = resume.map(|(st, key)| (st, if ech_setup.is_some() { format!("{key}\0ech") } else { key }));
    let t12_codes: Vec<u16> = if prefs.tls12 && !quic && matches!(auth, Authn::Verify(_)) {
        super::tls12::offered_codes(&prefs.suites)
    } else {
        Vec::new()
    };
    let sig12 = super::hs12::sig_algs12();
    let (sig_algs, sig_algs_cert): (&[u16], Option<&[u16]>) = match &auth {
        Authn::Pin(_) => (&[hs::SIG_ED25519], None),
        Authn::Verify(_) if !t12_codes.is_empty() => (&sig12, Some(&hs::VERIFY_CERT_SIG_ALGS)),
        Authn::Verify(_) => (&hs::VERIFY_SIG_ALGS, Some(&hs::VERIFY_CERT_SIG_ALGS)),
    };
    let crandom = random::array_public::<32>().map_err(TlsError::Rng)?;
    // Middlebox compatibility (RFC 8446 appendix D.4): a random legacy_session_id that a TLS 1.3 server must echo, and a
    // ChangeCipherSpec before our second flight. It carries no secret and has no cryptographic role.
    let compat_sid: Vec<u8> = if !quic && (prefs.tls13 || (resume.is_some() && !t12_codes.is_empty())) { random::array_public::<32>().map_err(TlsError::Rng)?.to_vec() } else { Vec::new() };
    let mut eph = Ephemeral::generate(prefs.groups[0]).map_err(TlsError::Rng)?;
    // A hybrid first choice also gets a classical share (like browsers do), so a server without the hybrid answers
    // in one round trip instead of through a HelloRetryRequest.
    let mut eph2: Option<Ephemeral> = if eph.group().is_hybrid() {
        match prefs.groups.iter().copied().find(|g| !g.is_hybrid()) {
            Some(g) => Some(Ephemeral::generate(g).map_err(TlsError::Rng)?),
            None => None,
        }
    } else {
        None
    };
    // A ticket from an earlier connection to this server, if there is one this configuration can use: it is
    // consumed here (each ticket is offered once) and offered in the ClientHello after the key exchange parts.
    // The freshest ticket is either a TLS 1.3 PSK ticket or a TLS 1.2 ticket (RFC 5077); the one this configuration
    // cannot use is dropped (it was consumed from the store all the same).
    let taken: Option<ClientTicket> = resume.as_ref().and_then(|(st, key)| st.take(key));
    let (mut offered, offered12): (Option<ClientTicket>, Option<ClientTicket>) = match taken {
        Some(tk) if tk.tls12_suite != 0 => (None, Some(tk).filter(|_| !t12_codes.is_empty())),
        Some(tk) => (Some(tk).filter(|tk| prefs.tls13 && prefs.suites.contains(&tk.suite)), None),
        None => (None, None),
    };
    // No ticket to resume: an external PSK takes its place (RFC 8446 section 4.2.11), when a suite with its hash is on offer. Not with ECH.
    let extras: std::sync::Mutex<Vec<ClientTicket>> = std::sync::Mutex::new(Vec::new());
    // the modes of the whole hello, from the `ke` of the PSKs offered (as in DTLS 1.3): psk_dhe_ke unless every one is psk_ke only
    let mut psk_modes: Vec<u8> = Vec::new();
    let mut kes: Vec<u8> = Vec::new();
    if offered.is_none() && offered12.is_none() && prefs.tls13 && ech_setup.is_none() {
        if let Authn::Verify(v) = &auth {
            // every configured PSK goes out in the one hello; they share the hash of the first (a binder list of one length), the others wait
            for p in &v.ext_psks {
                if let Some(suite) = prefs.suites.iter().copied().find(|a| a.hash() == p.suite().hash()) {
                    let tk = ClientTicket { identity: p.identity.clone(), age_add: 0, received: std::time::Instant::now(), lifetime: u32::MAX, psk: p.secret.clone(), suite, alpn: None, tls12_suite: 0, max_early: 0, peer_chain: Vec::new(), external: true };
                    match &offered {
                        None => offered = Some(tk),
                        Some(first) if first.suite.hash() == tk.suite.hash() => extras.lock().unwrap().push(tk),
                        Some(_) => continue,
                    }
                    kes.push(p.ke);
                }
            }
            if !kes.is_empty() {
                psk_modes = match (kes.iter().any(|k| *k < 2), kes.iter().any(|k| *k >= 1)) {
                    (true, true) => vec![hs::PSK_DHE_KE, 0],
                    (true, false) => vec![hs::PSK_DHE_KE],
                    _ => vec![0],
                };
            }
        }
    }
    // session_ticket extension: offered whenever tickets are kept and TLS 1.2 is possible (empty = "please send me one")
    let ticket12: Option<Vec<u8>> = if resume.is_some() && !t12_codes.is_empty() && ech_setup.is_none() {
        Some(offered12.as_ref().map(|k| k.identity.clone()).unwrap_or_default())
    } else {
        None
    };
    // The obfuscated ticket age is read from the clock on every build. With ECH one hello is built twice (the real inner hello and its
    // encoded form, which must carry the same binder), so a clock tick between the two builds would make the binder fail at the
    // server: `age_hold` fixes the age for the duration of one ECH hello.
    let age_hold = std::sync::atomic::AtomicI64::new(-1); // -1: read the clock
    let build = |eph: &Ephemeral,
                 eph2: Option<&Ephemeral>,
                 cookie: Option<&[u8]>,
                 tk: Option<&ClientTicket>,
                 t: &Transcript,
                 hello: (&[u8; 32], &[u8], Option<&str>, Option<&[u8]>),
                 early: bool,
                 t12: bool| {
        let more = extras.lock().unwrap();
        let more: &[ClientTicket] = if tk.is_some_and(|k| k.external) { &more } else { &[] };
        let ids: Vec<(&[u8], u32)> = tk.into_iter().chain(more.iter()).map(|k| (k.identity.as_slice(), { let held = age_hold.load(std::sync::atomic::Ordering::Relaxed); if held >= 0 { held as u32 } else { k.obfuscated_age() } })).collect();
        let mut shares_list = vec![(eph.group().code(), eph.public())];
        if let Some(e2) = eph2 {
            shares_list.push((e2.group().code(), e2.public()));
        }
        let mut ch = hs::build_client_hello_ext(&hs::ClientHelloParams {
            psk_modes: &psk_modes,
            pha: !quic && client_auth.any(),
            cert_comp: prefs.cert_compression,
            dc_algs: if prefs.delegated_credentials && matches!(auth, Authn::Verify(_)) { &hs::VERIFY_SIG_ALGS } else { &[] },
            random: hello.0,
            session_id: hello.1,
            suites: &prefs.suites,
            groups: &group_codes,
            shares: &shares_list,
            server_name: hello.2,
            sig_algs,
            sig_algs_cert,
            alpn,
            cookie,
            psk: tk.map(|k| hs::PskParams { identities: &ids, hash_len: k.suite.hash().len() }),
            tls12_suites: if t12 { &t12_codes } else { &[] },
            ocsp: ocsp_offer,
            tls13: prefs.tls13,
            ticket12: ticket12.as_deref(),
            ech: hello.3,
            early_data: early,
        }, quic_tp.as_deref());
        if let Some(k) = tk {
            // PSK binder (RFC 8446 section 4.2.11.2): a Finished-style MAC over the transcript and the ClientHello up
            // to, but excluding, the binder list
            let alg = k.suite.hash();
            let cut = ch.len() - hs::binders_wire_len(ids.len(), alg.len());
            let th = t.hash_with(alg, &ch[..cut]);
            let binders: Vec<_> = tk
                .into_iter()
                .chain(more.iter())
                .map(|k| {
                    let early_s = ks::early_secret(alg, Some(&k.psk));
                    let bk = if k.external { ks::binder_key_external(alg, &early_s) } else { ks::binder_key(alg, &early_s) };
                    ks::finished_verify_data(alg, &bk, &th)
                })
                .collect();
            let refs: Vec<&[u8]> = binders.iter().map(|b| b.as_slice()).collect();
            hs::set_binders(&mut ch, &refs);
        }
        ch
    };
    let mut t = Transcript::new();
    let grease = match &auth {
        Authn::Verify(v) if v.ech_grease && ech_setup.is_none() && prefs.tls13 => Some(super::ech::Grease::new().map_err(TlsError::Rng)?),
        _ => None,
    };
    let grease1 = grease.as_ref().map(|g| g.body()).transpose().map_err(TlsError::Rng)?;
    // a second hello (after a HelloRetryRequest) repeats the extension unchanged
    let grease2 = grease1.clone();
    let plain_hello = (&crandom, compat_sid.as_slice(), sni, grease1.as_deref());
    let plain_hello2 = (&crandom, compat_sid.as_slice(), sni, grease2.as_deref());
    let mut ech_offer: Option<super::ech::Offer> = match ech_setup {
        Some(s) => Some(super::ech::Offer::new(s).map_err(|e| h.fatal(e))?),
        None => None,
    };
    let orandom = random::array_public::<32>().map_err(TlsError::Rng)?;
    // ECH: the inner hello (what the real server will see) and the outer hello (what is sent) for one set of key shares.
    // Two transcripts run until the server shows which one it answered.
    let make_ech = |offer: &mut super::ech::Offer, first: bool, eph: &Ephemeral, eph2: Option<&Ephemeral>, cookie: Option<&[u8]>, tk: Option<&ClientTicket>, early: bool, t: &Transcript| -> Result<(Vec<u8>, Vec<u8>), HsError> {
        let inner_ext = super::ech::Offer::inner_ext_body();
        age_hold.store(tk.map_or(-1, |k| i64::from(k.obfuscated_age())), std::sync::atomic::Ordering::Relaxed);
        // a resumption ticket travels in the inner hello only; its binder covers the inner hello as the server rebuilds it (with the
        // outer's session id), so the encoded form (no session id) carries the very same binder bytes
        let inner_msg = build(eph, eph2, cookie, tk, t, (&crandom, &compat_sid, sni, Some(&inner_ext)), early, false);
        let mut inner_enc = build(eph, eph2, cookie, tk, t, (&crandom, &[], sni, Some(&inner_ext)), early, false);
        if let Some(k) = tk {
            let n = hs::binders_wire_len(1, k.suite.hash().len());
            let (a, b) = (inner_enc.len() - n, inner_msg.len() - n);
            inner_enc[a..].copy_from_slice(&inner_msg[b..]);
        }
        let pn = offer.public_name().to_string();
        // the outer hello without its payload: only used to see which extensions it repeats
        age_hold.store(-1, std::sync::atomic::Ordering::Relaxed);
        let probe = build(eph, eph2, cookie, None, t, (&orandom, &compat_sid, Some(&pn), Some(&inner_ext)), early, true);
        let mut encoded = super::ech::encoded_inner_compressed(&inner_enc, &probe);
        offer.pad(&mut encoded, sni.map(str::len));
        let zero = vec![0u8; super::ech::Offer::payload_len(encoded.len())];
        let ext0 = offer.outer_ext_body(first, &zero);
        let outer0 = build(eph, eph2, cookie, None, t, (&orandom, &compat_sid, Some(&pn), Some(&ext0)), early, true);
        let ct = offer.seal(&outer0[4..], &encoded)?;
        let ext = offer.outer_ext_body(first, &ct);
        let outer = build(eph, eph2, cookie, None, t, (&orandom, &compat_sid, Some(&pn), Some(&ext)), early, true);
        debug_assert_eq!(outer.len(), outer0.len());
        if first {
            offer.first_outer_ext = ext;
        }
        Ok((inner_msg, outer))
    };
    let mut t_outer: Option<Transcript> = None;
    // 0-RTT: only with a resumption ticket that allows this much early data. With ECH the early data is keyed to the inner
    // hello and the outer hello repeats the early_data extension, so that it looks the same either way
    let early_bytes: &[u8] = match &auth {
        Authn::Verify(v) => v.early_data.as_deref().unwrap_or(&[]),
        _ => &[],
    };
    let partial = matches!(&auth, Authn::Verify(v) if v.early_partial);
    let early_plan: Option<usize> = match offered.as_ref().filter(|_| !quic) {
        Some(tk) if !early_bytes.is_empty() && tk.max_early as usize >= early_bytes.len() && prefs.tls13 => Some(early_bytes.len()),
        Some(tk) if partial && !early_bytes.is_empty() && tk.max_early > 0 && prefs.tls13 => Some(early_bytes.len().min(tk.max_early as usize)),
        _ => None,
    };
    // QUIC: no early bytes pass through here; 0-RTT is offered for a ticket that allows it and the stack sends its own packets
    let quic_early_offer = quic && prefs.tls13 && matches!(&auth, Authn::Verify(v) if v.quic_early) && offered.as_ref().is_some_and(|tk| tk.max_early == 0xffff_ffff);
    let early_plan: Option<usize> = if quic_early_offer { Some(0) } else { early_plan };
    let early_bytes: &[u8] = &early_bytes[..early_plan.unwrap_or(0)];
    let ch = if let Some(off) = ech_offer.as_mut() {
        let (inner, outer) = match make_ech(off, true, &eph, eph2.as_ref(), None, offered.as_ref(), early_plan.is_some(), &t) {
            Ok(x) => x,
            Err(e) => return Err(h.fatal(e)),
        };
        t.update(&inner);
        let mut to = Transcript::new();
        to.update(&outer);
        t_outer = Some(to);
        outer
    } else {
        let ch = build(&eph, eph2.as_ref(), None, offered.as_ref(), &t, plain_hello, early_plan.is_some(), true);
        t.update(&ch);
        ch
    };

    h.send_plain(ContentType::Handshake, [3, 1], &ch)?;
    let mut ccs_sent = false;
    let mut early_tx: Option<Tx> = None;
    if let (Some(_), Some(tk)) = (early_plan, offered.as_ref()) {
        let hash = tk.suite.hash();
        let early = ks::early_secret(hash, Some(&tk.psk));
        let cet = ks::client_early_traffic(hash, &early, &t.hash_with(hash, &[]));
        super::keylog::log_early13(&prefs.key_log, &crandom, &cet);
        if !compat_sid.is_empty() {
            h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?; // compatibility mode: before the 0-RTT records
            ccs_sent = true;
        }
        if quic {
            h.quic_emit(QLevel::ZeroRtt, QDir::Write, tk.suite, &cet)?;
        }
        let mut tx = Tx::v13(cet, tk.suite);
        for chunk in early_bytes.chunks(MAX_PLAINTEXT) {
            let rec = tx.seal(ContentType::ApplicationData, chunk).map_err(rec_err)?;
            h.wire().outbuf.extend(rec);
        }
        early_tx = Some(tx);
    }

    let sh1 = h.expect(msg::SERVER_HELLO, "expected ServerHello").await?;
    if let (false, Authn::Verify(v)) = (t12_codes.is_empty(), &auth) {
        let is13 = match super::hs12::server_hello_is_tls13(&sh1[4..]) {
            Ok(b) => b,
            Err(e) => return Err(h.fatal(e)),
        };
        if is13 && !prefs.tls13 {
            return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "the server selected TLS 1.3, which was not offered" }));
        }
        if !is13 {
            let tickets = Tickets12 { store: resume, offered: offered12, offered_ext: ticket12.is_some() };
            return match (&ech_offer, t_outer.take()) {
                // ECH was offered and the server answered the outer hello with TLS 1.2: rejection, judged on the public name
                (Some(off), Some(to)) => {
                    let pn = off.public_name().to_string();
                    conn12::client_run12(h, v, Some(&pn), alpn, prefs, to, ch, sh1, orandom, eph, &t12_codes, &compat_sid, tickets, Some(&pn)).await
                }
                _ => conn12::client_run12(h, v, sni, alpn, prefs, t, ch, sh1, crandom, eph, &t12_codes, &compat_sid, tickets, None).await,
            };
        }
    }
    let mut shared_codes = vec![eph.group().code()];
    if let Some(e2) = &eph2 {
        shared_codes.push(e2.group().code());
    }
    let first = hs::parse_server_hello_msg(
        &sh1[4..],
        &hs::Offer {
            session_id: &compat_sid,
            suites: &prefs.suites,
            groups: &group_codes,
            shared_groups: &shared_codes,
            allow_retry: true,
            required_suite: None,
            psk_identities: usize::from(offered.is_some()) + extras.lock().unwrap().len(),
            psk_ke: psk_modes.contains(&0),
            ech: ech_offer.is_some() || grease.is_some(),
        },
    );
    let first = match first {
        Ok(f) => f,
        Err(e) => return Err(h.fatal(e)),
    };
    h.require_no_leftover()?;
    let mut retried = false;
    let mut ech_accepted_final = false;
    let (sh, server_group, server_share, alg, server_psk) = match first {
        hs::ServerHelloMsg::Hello { group, share, alg, psk } => {
            if ech_offer.is_some() {
                ech_accepted_final = ech_confirms_hello(&crandom, &t, alg.hash(), &sh1);
                if !ech_accepted_final {
                    t = t_outer.take().expect("outer transcript");
                }
            }
            t.select(alg.hash());
            (sh1, group, share, alg, psk)
        }
        hs::ServerHelloMsg::Retry { alg, group, cookie } => {
            // HelloRetryRequest (RFC 8446 section 4.1.4): replace the first ClientHello in the transcript by its
            // hash, add the request, then send a second ClientHello with the requested share and the cookie.
            retried = true;
            let mut hrr_ech_accepted = false;
            if ech_offer.is_some() {
                hrr_ech_accepted = match (super::ech::hrr_signal(&sh1), {
                    // the signal covers the first inner hello in its message_hash form followed by the request
                    let mut tc = t.clone();
                    tc.restart_for_hello_retry(alg.hash());
                    super::ech::hrr_confirmation(&crandom, &tc, alg.hash(), &sh1)
                }) {
                    (Some(a), Some(b)) => super::ech::same_signal(&a, &b),
                    _ => false,
                };
                if !hrr_ech_accepted {
                    t = t_outer.take().expect("outer transcript");
                }
            }
            t.restart_for_hello_retry(alg.hash());
            t.update(&sh1);
            if let Some(g) = group {
                let Some(grp) = Group::from_code(g) else {
                    return Err(h.fatal(HsError {
                        alert: alert::ILLEGAL_PARAMETER,
                        reason: "HelloRetryRequest names a group this client cannot use",
                    }));
                };
                eph = Ephemeral::generate(grp).map_err(TlsError::Rng)?;
                eph2 = None;
            }
            // a PSK only works with the hash of its own suite (RFC 8446 section 4.2.11): if the server picked another, the
            // second ClientHello offers no ticket
            if offered.as_ref().is_some_and(|k| k.suite.hash() != alg.hash()) {
                offered = None;
                extras.lock().unwrap().clear(); // the others share its hash
            }
            h.ccs_budget = 1;
            early_tx = None; // a HelloRetryRequest ends the 0-RTT attempt: the server skips what was sent, no EndOfEarlyData follows
            if !compat_sid.is_empty() && !ccs_sent {
                h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?;
                ccs_sent = true;
            }
            let ch2 = match ech_offer.as_mut() {
                Some(off) if hrr_ech_accepted => {
                    let (inner, outer) = match make_ech(off, false, &eph, eph2.as_ref(), cookie.as_deref(), offered.as_ref(), false, &t) {
                        Ok(x) => x,
                        Err(e) => return Err(h.fatal(e)),
                    };
                    t.update(&inner);
                    outer
                }
                Some(off) => {
                    // not accepted: the second outer hello repeats the first one's ECH extension, the handshake goes on
                    // against the public name
                    let pn = off.public_name().to_string();
                    let ext = off.first_outer_ext.clone();
                    let outer = build(&eph, eph2.as_ref(), cookie.as_deref(), None, &t, (&orandom, &compat_sid, Some(&pn), Some(&ext)), false, true);
                    t.update(&outer);
                    outer
                }
                None => {
                    let ch2 = build(&eph, eph2.as_ref(), cookie.as_deref(), offered.as_ref(), &t, plain_hello2, false, true);
                    t.update(&ch2);
                    ch2
                }
            };
            h.send_plain(ContentType::Handshake, [3, 3], &ch2)?;
            let mut shared_codes2 = vec![eph.group().code()];
            if let Some(e2) = &eph2 {
                shared_codes2.push(e2.group().code());
            }
            let sh2 = h.expect(msg::SERVER_HELLO, "expected ServerHello after HelloRetryRequest").await?;
            let second = hs::parse_server_hello_msg(
                &sh2[4..],
                &hs::Offer {
                    session_id: &compat_sid,
                    suites: &prefs.suites,
                    groups: &group_codes,
                    shared_groups: &shared_codes2,
                    allow_retry: false,
                    required_suite: Some(alg),
                    psk_identities: usize::from(offered.is_some()) + extras.lock().unwrap().len(),
            psk_ke: psk_modes.contains(&0),
                    ech: false,
                },
            );
            match second {
                Ok(hs::ServerHelloMsg::Hello { group, share, alg: a2, psk }) => {
                    if ech_offer.is_some() {
                        ech_accepted_final = ech_confirms_hello(&crandom, &t, a2.hash(), &sh2);
                        if ech_accepted_final != hrr_ech_accepted {
                            return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "ECH acceptance changed between HelloRetryRequest and ServerHello" }));
                        }
                    }
                    (sh2, group, share, a2, psk)
                }
                Ok(hs::ServerHelloMsg::Retry { .. }) => {
                    return Err(h.fatal(HsError {
                        alert: alert::UNEXPECTED_MESSAGE,
                        reason: "a second HelloRetryRequest",
                    }))
                }
                Err(e) => return Err(h.fatal(e)),
            }
        }
    };
    t.update(&sh);
    h.require_no_leftover()?;
    if !compat_sid.is_empty() && !ccs_sent {
        h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?;
    }
    let hash = alg.hash();
    let psk_ke_hello = server_group == 0;
    if psk_ke_hello && server_psk.is_none() {
        return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "ServerHello without key_share and without a PSK" }));
    }
    if !psk_ke_hello && eph.group().code() != server_group {
        match eph2.take() {
            Some(e2) if e2.group().code() == server_group => eph = e2,
            _ => return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "server chose a group we sent no share for" })),
        }
    }
    // psk_ke: no key exchange, the (EC)DHE input of the key schedule is a string of zeros (RFC 8446 section 7.1); NO forward secrecy
    let dh = if psk_ke_hello {
        None
    } else {
        match eph.agree(&server_share) {
            Some(s) => Some(s),
            None => return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "server sent an invalid key share" })),
        }
    };
    let zeros = vec![0u8; alg.hash().len()];
    let shared: &[u8] = dh.as_ref().map_or(&zeros, |s| s.as_slice());
    drop(eph);
    // Resumption: the server selected our (only) PSK identity, so the early secret comes from the ticket
    let resumed_ticket: Option<ClientTicket> = match server_psk {
        None => None,
        Some(idx) => match {
            // the server may have taken one of the further PSKs
            if idx > 0 && usize::from(idx) <= extras.lock().unwrap().len() {
                offered = Some(extras.lock().unwrap().remove(usize::from(idx) - 1));
            }
            offered.take()
        } {
            Some(tk) if tk.suite.hash() == hash => Some(tk),
            _ => {
                return Err(h.fatal(HsError {
                    alert: alert::ILLEGAL_PARAMETER,
                    reason: "server selected a PSK whose hash does not match the cipher suite",
                }))
            }
        },
    };
    let early = ks::early_secret(hash, resumed_ticket.as_ref().map(|k| &k.psk));
    let keys = handshake_keys(hash, &early, shared, &t.hash());
    super::keylog::log_handshake13(&prefs.key_log, &crandom, &keys.c_hs, &keys.s_hs);
    drop(early);
    drop(dh);
    h.opener = Some(Rx::v13(keys.s_hs.clone(), alg));
    h.sealer = Some(Tx::v13(keys.c_hs.clone(), alg));
    // RFC 8446 appendix D.4: a server in compatibility mode sends one CCS after its first handshake message (the one after a HelloRetryRequest
    // was taken from the earlier budget); a second one is an unexpected message
    h.ccs_budget = 1;
    if quic {
        h.quic_install(QLevel::Handshake, alg, &keys.s_hs, Some(&keys.c_hs))?;
    }

    let m = h.expect(msg::ENCRYPTED_EXTENSIONS, "expected EncryptedExtensions").await?;
    let (ee_body, peer_tp) = if quic {
        match hs::encrypted_extensions_split_quic_tp(&m[4..]) {
            Ok(x) => x,
            Err(e) => return Err(h.fatal(e)),
        }
    } else {
        (m[4..].to_vec(), None)
    };
    let (alpn_selected, retry_configs, early_accepted) = match hs::parse_encrypted_extensions_ech(&ee_body, alpn, ech_offer.is_some() || grease.is_some(), early_tx.is_some()) {
        Ok(a) => a,
        Err(e) => return Err(h.fatal(e)),
    };
    if quic {
        let Some(tp) = peer_tp else {
            return Err(h.fatal(HsError { alert: alert::MISSING_EXTENSION, reason: "the server sent no quic_transport_parameters" }));
        };
        if alpn_selected.is_none() {
            return Err(h.fatal(HsError { alert: alert::NO_APPLICATION_PROTOCOL, reason: "the server selected no ALPN protocol (required over QUIC)" }));
        }
        if let Some(q) = h.wire().quic.as_mut() {
            q.peer_tp = Some(tp);
        }
    }
    if quic && early_plan.is_some() && !early_accepted {
        // RFC 9001 section 4.6.2: the stack must discard what it sent in 0-RTT packets and send it again at 1-RTT
        if let Some(q) = h.wire().quic.as_mut() {
            q.events.push_back(QEvent::EarlyDataRejected);
        }
    }
    // Until EndOfEarlyData the server still reads our records under the early key: an alert in this window must use it too
    let mut hs_tx: Option<Tx> = None;
    if early_accepted {
        if let Some(tx) = early_tx.take() {
            hs_tx = h.sealer.replace(tx);
        }
    }
    if early_accepted && resumed_ticket.is_none() {
        return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "early data accepted without a resumed PSK" }));
    }
    if early_accepted && resumed_ticket.as_ref().is_some_and(|k| k.suite != alg) {
        return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "early data accepted under a cipher suite other than the ticket's" }));
    }
    if retry_configs.as_deref().is_some_and(|l| !super::ech::valid_retry_configs(l)) {
        return Err(h.fatal(HsError { alert: alert::DECODE_ERROR, reason: "malformed retry_configs" }));
    }
    if retry_configs.is_some() && ech_accepted_final {
        return Err(h.fatal(HsError { alert: alert::UNSUPPORTED_EXTENSION, reason: "retry_configs in an accepted ECH handshake" }));
    }
    t.update(&m);

    // A resumed session has no Certificate / CertificateVerify: the server proved itself by knowing the PSK, which
    // only a connection that authenticated it could have handed out. The chain shown to the application is the one
    // that was verified back then.
    let mut cert_compressed = false;
    let mut dc_used = false;
    let mut client_cert_compressed = false;
    let (peer_chain, cert_request): (Vec<Vec<u8>>, Option<hs::CertRequest>) = if let Some(tk) = &resumed_ticket {
        if !tk.external && tk.alpn != alpn_selected {
            return Err(h.fatal(HsError {
                alert: alert::ILLEGAL_PARAMETER,
                reason: "the resumed session's ALPN protocol changed",
            }));
        }
        (tk.peer_chain.clone(), None)
    } else {
    // Optionally a CertificateRequest (the server wants client authentication), then the Certificate.
    let mut m = h.recv_message().await?;
    let mut cert_request: Option<hs::CertRequest> = None;
    if m[0] == msg::CERTIFICATE_REQUEST {
        match hs::parse_certificate_request(&m[4..]) {
            Ok(cr) => cert_request = Some(cr),
            Err(e) => return Err(h.fatal(e)),
        }
        t.update(&m);
        m = h.recv_message().await?;
    }
    // Certificate, or (only if we offered compress_certificate) CompressedCertificate (RFC 8879). The transcript always holds the
    // message as it was sent; `cbody` is the Certificate body that is parsed.
    let cbody: Vec<u8> = if m[0] == msg::CERTIFICATE {
        m[4..].to_vec()
    } else if m[0] == msg::COMPRESSED_CERTIFICATE && prefs.cert_compression {
        cert_compressed = true;
        match hs::decompress_certificate(&m[4..], true) {
            Ok(b) => b,
            Err(e) => return Err(h.fatal(e)),
        }
    } else {
        return Err(h.fatal(HsError {
            alert: alert::UNEXPECTED_MESSAGE,
            reason: "expected Certificate",
        }));
    };
    let peer_chain: Vec<Vec<u8>>;
    match &auth {
        Authn::Pin(pin) => {
            let cert_der = match hs::parse_certificate(&cbody) {
                Ok(c) => c,
                Err(e) => return Err(h.fatal(e)),
            };
            peer_chain = vec![cert_der.clone()];
            t.update(&m);
            let th_cert = t.hash();
            let Ok(server_pk) = x509::ed25519_public_key_from_certificate(&cert_der) else {
                return Err(h.fatal(HsError {
                    alert: alert::BAD_CERTIFICATE,
                    reason: "certificate is not a well-formed Ed25519 certificate",
                }));
            };
            if !pin.matches(&server_pk) {
                let _ = h.fatal(HsError {
                    alert: alert::BAD_CERTIFICATE,
                    reason: "pin mismatch",
                });
                return Err(TlsError::PinMismatch);
            }

            let m = h.expect(msg::CERTIFICATE_VERIFY, "expected CertificateVerify").await?;
            let sig = match hs::parse_certificate_verify(&m[4..]) {
                Ok(s) => s,
                Err(e) => return Err(h.fatal(e)),
            };
            if !ed25519::verify(&server_pk, &hs::server_cert_verify_content(&th_cert), &sig) {
                return Err(h.fatal(HsError {
                    alert: alert::DECRYPT_ERROR,
                    reason: "CertificateVerify signature is invalid",
                }));
            }
            t.update(&m);
        }
        Authn::Verify(v) => {
            let (chain, staple, dc_bytes) = match hs::parse_certificate_chain_dc(&cbody, ocsp_offer, prefs.delegated_credentials) {
                Ok(c) => c,
                Err(e) => return Err(h.fatal(e)),
            };
            let dc_cred = match dc_bytes.as_deref().map(super::dc::DelegatedCredential::parse).transpose() {
                Ok(c) => c,
                Err(e) => return Err(h.fatal(HsError { alert: e.alert(), reason: e.reason() })),
            };
            peer_chain = chain.clone();
            t.update(&m);
            let th_cert = t.hash();
            let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            let now = v.now.unwrap_or_else(cert::now_unix);
            let chk = v.checks(staple.as_deref());
            let leaf = match cert::verify_server_chain_checks(
                &refs,
                &v.roots,
                now,
                match &ech_offer {
                    Some(o) if !ech_accepted_final => o.public_name(),
                    _ => &v.server_name,
                },
                &chk,
            ) {
                Ok(l) => l,
                Err(e) => {
                    let _ = h.fatal(HsError {
                        alert: e.alert(),
                        reason: "certificate verification failed",
                    });
                    return Err(TlsError::Certificate(e));
                }
            };
            let m = h.expect(msg::CERTIFICATE_VERIFY, "expected CertificateVerify").await?;
            let (scheme, sig) = match hs::parse_certificate_verify_any(&m[4..]) {
                Ok(x) => x,
                Err(e) => return Err(h.fatal(e)),
            };
            if let Err(e) = hs::check_offered_scheme(scheme, &hs::VERIFY_SIG_ALGS) {
                return Err(h.fatal(e));
            }
            let content = hs::server_cert_verify_content(&th_cert);
            let sig_ok = match &dc_cred {
                // RFC 9345: the delegated key signs, and only with the scheme the credential names.
                Some(cred) => match cred.verify(refs[0], &hs::VERIFY_SIG_ALGS, &hs::VERIFY_SIG_ALGS, now) {
                    Ok((dkey, dscheme)) => {
                        if scheme != dscheme {
                            return Err(h.fatal(HsError {
                                alert: alert::ILLEGAL_PARAMETER,
                                reason: "CertificateVerify scheme differs from the delegated credential's",
                            }));
                        }
                        dc_used = true;
                        cert::verify_tls13_signature(&dkey, scheme, &content, &sig)
                    }
                    Err(e) => return Err(h.fatal(HsError { alert: e.alert(), reason: e.reason() })),
                },
                None => cert::verify_tls13_signature(&leaf.key, scheme, &content, &sig),
            };
            if !sig_ok {
                return Err(h.fatal(HsError {
                    alert: alert::DECRYPT_ERROR,
                    reason: "CertificateVerify signature is invalid",
                }));
            }
            t.update(&m);
        }
    }
    (peer_chain, cert_request)
    };
    let th_cv = t.hash();

    let m = h.expect(msg::FINISHED, "expected Finished").await?;
    let got = match hs::parse_finished(&m[4..], hash.len()) {
        Ok(v) => v,
        Err(e) => return Err(h.fatal(e)),
    };
    if !ct_eq(got, &ks::finished_verify_data(hash, &keys.s_hs, &th_cv)) {
        return Err(h.fatal(HsError {
            alert: alert::DECRYPT_ERROR,
            reason: "server Finished does not verify",
        }));
    }
    t.update(&m);
    let th_sfin = t.hash();
    h.require_no_leftover()?;
    if early_accepted && !quic {
        // EndOfEarlyData ends the 0-RTT records, under the early key; it is part of the transcript the Finished covers
        let eoed = hs::end_of_early_data();
        let rec = h.sealer.as_mut().expect("the early key is installed when early data is accepted").seal(ContentType::Handshake, &eoed).map_err(rec_err)?;
        h.wire().outbuf.extend(rec);
        h.sealer = hs_tx.take();
        t.update(&eoed);
    }
    if let Some(o) = ech_offer.as_ref().filter(|_| !ech_accepted_final) {
        // Not accepted. The server is authenticated for the public name now, so its retry_configs can be trusted; the
        // connection is dropped and nothing was sent about the real name.
        // The handshake is finished as for any other connection (never with a client certificate: an empty Certificate when
        // one is requested), so that the server's flight is fully authenticated; then the connection is abandoned.
        if cert_request.is_some() {
            let cm = hs::certificate_chain(&[]);
            h.send_hs(&cm)?;
            t.update(&cm);
        }
        let cfin = hs::finished(&ks::finished_verify_data(hash, &keys.c_hs, &t.hash()));
        h.send_hs(&cfin)?;
        // our Finished ended the handshake epoch: the alert travels under the client application traffic key
        let (c_ap_rej, _, _) = app_secrets(hash, &keys.hs, &th_sfin);
        h.sealer = Some(Tx::v13(c_ap_rej, alg));
        let _ = h.fatal(HsError { alert: super::ech::ALERT_ECH_REQUIRED, reason: "the server did not accept Encrypted Client Hello" });
        return Err(TlsError::EchRejected { retry_configs, public_name: o.public_name().to_string() });
    }

    // Client authentication (RFC 8446 section 4.4.2): Certificate, then CertificateVerify unless the
    // Certificate is empty. Both extend the transcript that the client Finished covers; the application
    // secrets below still use the transcript up to the SERVER Finished.
    if let Some(cr) = &cert_request {
        let chosen = client_auth.pick(&cr.sig_algs, &cr.authorities);
        let usable = chosen.as_deref().and_then(|id| {
            hs::select_signature_scheme(id.key.schemes(), &cr.sig_algs).map(|s| (id, s))
        });
        match usable {
            Some((id, scheme)) => {
                let chain: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
                let mut cm = hs::certificate_chain(&chain);
                // RFC 8879 section 4.1: only if the server's CertificateRequest listed zlib and we opted in
                if prefs.cert_compression && cr.cert_comp.contains(&hs::CERT_COMP_ZLIB) {
                    cm = hs::compressed_certificate(&cm[4..]);
                    client_cert_compressed = true;
                }
                h.send_hs(&cm)?;
                t.update(&cm);
                let content = hs::client_cert_verify_content(&t.hash());
                let sig = match id.key.sign(scheme, &content) {
                    Ok(s) => s,
                    Err(_) => {
                        return Err(h.fatal(HsError {
                            alert: alert::INTERNAL_ERROR,
                            reason: "client signing failed",
                        }))
                    }
                };
                let cv = hs::certificate_verify_any(scheme, &sig);
                h.send_hs(&cv)?;
                t.update(&cv);
            }
            None => {
                // no certificate, or none our key can sign for the schemes the server accepts
                let cm = hs::certificate_chain(&[]);
                h.send_hs(&cm)?;
                t.update(&cm);
            }
        }
    }
    let cfin = hs::finished(&ks::finished_verify_data(hash, &keys.c_hs, &t.hash()));
    h.send_hs(&cfin)?;
    t.update(&cfin);

    let (c_ap, s_ap, master) = app_secrets(hash, &keys.hs, &th_sfin);
    let exporter = super::keylog::Exporter::v13(hash, &master, &th_sfin);
    super::keylog::log_application13(&prefs.key_log, &crandom, &c_ap, &s_ap, &exporter);
    if quic {
        h.quic_install(QLevel::OneRtt, alg, &s_ap, Some(&c_ap))?;
    }
    let resumption = resume.map(|(store, key)| ClientResumption {
        store: Arc::clone(store),
        key,
        master: ks::resumption_master(hash, &master, &t.hash()),
        alg,
        alpn: alpn_selected.clone(),
        peer_chain: peer_chain.clone(),
    });
    let pha = (!quic && client_auth.any()).then(|| super::pha::Pha::new(t.clone(), alg, super::pha::Role::Client(super::pha::OwnedAuth::from(client_auth))));
    Ok(Established {
        pha,
        rx: Rx::v13(s_ap, alg),
        tx: Tx::v13(c_ap, alg),
        post: Vec::new(),
        info: SessionInfo {
            alpn: alpn_selected,
            server_name: sni.map(str::to_string),
            peer_chain,
            suite: Some(alg),
            group: Group::from_code(server_group),
            hello_retry: retried,
            resumed: resumed_ticket.as_ref().is_some_and(|k| !k.external),
            psk_external: resumed_ticket.as_ref().is_some_and(|k| k.external),
            psk_identity: None,
            psk_ke: psk_ke_hello,
            tls12: false,
            ech_accepted: ech_accepted_final,
            early_accepted,
            early_sent: early_plan.unwrap_or(0),
            early_data: Vec::new(),
            exporter: Some(exporter),
            cert_compressed,
            client_cert_compressed,
            delegated_credential: dc_used,
        },
        resumption,
    })
}

// ---------------------------------------------------------------------------------------------
// server
// ---------------------------------------------------------------------------------------------

/// Looks for a usable ticket among the PSK identities of the (final) ClientHello `msg` and checks its binder.
/// `prefix` is the transcript before `msg`. A ticket that does not open, is stale, or does not fit this connection
/// (suite hash, server name, ALPN) is skipped and the handshake continues in full; a ticket that opens but whose
/// binder is wrong ends the handshake (RFC 8446 section 4.2.11.2, `decrypt_error`).
fn select_psk(
    cfg: &ServerConfig,
    chi: &hs::ClientHello,
    msg: &[u8],
    prefix: &Transcript,
    alg: Alg,
    alpn: Option<&[u8]>,
    allow_early: bool,
) -> Result<Option<PskSel>, HsError> {
    let Some(offer) = &chi.psk else {
        return Ok(None);
    };
    if cfg.tickets.is_none() && cfg.ext_psks.is_empty() {
        return Ok(None);
    }
    // never skip client authentication; tickets need psk_dhe_ke, an external PSK may also run without key exchange (psk_ke) when the client
    // offers nothing better and the PSK was configured for it
    // psk_dhe_ke counts only when the hello gave a group to run it in: a hello with neither supported_groups nor key_share (RFC 8446
    // section 9.2) that also offers psk_ke is served with psk_ke (the server picks the mode, section 4.2.9)
    let dhe = chi.psk_modes.contains(&hs::PSK_DHE_KE) && !(chi.groups.is_empty() && chi.shares.is_empty());
    if cfg.client_cert.is_some() || !(dhe || chi.psk_modes.contains(&0)) {
        return Ok(None);
    }
    let hash = alg.hash();
    let now = ticket::unix_now();
    for (i, (id, age)) in offer.identities.iter().enumerate() {
        // an external PSK (RFC 8446 section 4.2.11): the identity is configured here and its hash is the one of the suite we picked
        if let Some(p) = cfg.ext_psks.iter().find(|p| p.identity == *id) {
            if p.suite().hash() != hash || (!dhe && p.ke == 0) {
                continue;
            }
            let early_s = ks::early_secret(hash, Some(&p.secret));
            let bk = ks::binder_key_external(hash, &early_s);
            let cut = msg.len() - offer.binders_wire_len;
            let want = ks::finished_verify_data(hash, &bk, &prefix.hash_with(hash, &msg[..cut]));
            if !ct_eq(want.as_slice(), &offer.binders[i]) {
                return err_hs(alert::DECRYPT_ERROR, "PSK binder does not verify");
            }
            return Ok(Some(PskSel { idx: i as u16, psk: p.secret.clone(), early_ok: false, max_early: 0, external: Some(p.identity.clone()), ke: !dhe }));
        }
        let Some(keys) = &cfg.tickets else { continue };
        if !dhe {
            continue;
        }
        let Some(st) = keys.open(id) else { continue };
        if st.tls12_suite != 0 {
            continue; // a TLS 1.2 ticket is not a TLS 1.3 PSK
        }
        if st.suite.hash() != hash
            || !cfg.prefs.suites.contains(&st.suite)
            || !st.is_fresh(now, *age)
            || st.server_name.as_deref() != chi.server_name.as_deref()
            || st.alpn.as_deref() != alpn
        {
            continue;
        }
        let bk = ks::binder_key(hash, &ks::early_secret(hash, Some(&st.psk)));
        let cut = msg.len() - offer.binders_wire_len;
        let want = ks::finished_verify_data(hash, &bk, &prefix.hash_with(hash, &msg[..cut]));
        if !ct_eq(want.as_slice(), &offer.binders[i]) {
            return err_hs(alert::DECRYPT_ERROR, "PSK binder does not verify");
        }
        // single use of a sealed ticket: only now, with a verified binder, so a copied ticket cannot be burnt by someone else
        if !keys.consume(id, &st) {
            continue;
        }
        // 0-RTT (RFC 8446 section 4.2.10 and 8.2): only for the first identity, a ticket that allows it, the very cipher
        // suite it was issued under, a reported age that matches ours, and a binder that was never used before
        let early_ok = allow_early
            && i == 0
            && chi.early_data
            && st.max_early > 0
            && st.suite == alg
            && cfg.early.as_ref().is_some_and(|e| {
                let actual_ms = now.saturating_sub(st.issued).saturating_mul(1000);
                let reported_ms = u64::from(age.wrapping_sub(st.age_add));
                actual_ms.abs_diff(reported_ms) <= e.window_ms + 1000 && e.guard.first_use(&offer.binders[i])
            });
        return Ok(Some(PskSel { idx: i as u16, psk: st.psk, early_ok, max_early: st.max_early, external: None, ke: false }));
    }
    Ok(None)
}

/// A ticket chosen for resumption.
struct PskSel {
    idx: u16,
    psk: Secret,
    /// The server accepts the client's 0-RTT data on this connection.
    early_ok: bool,
    max_early: u32,
    /// The identity of an external PSK (None for a ticket).
    external: Option<Vec<u8>>,
    /// psk_ke: no key exchange (the client offered nothing better, RFC 8446 section 4.2.9).
    ke: bool,
}

/// The cipher suite: our first choice among those the client offers, except that a suite whose hash fits an external PSK the client offered and
/// we know comes first (so a SHA-384 PSK is not passed over because we prefer a SHA-256 suite).
fn pick_suite13(cfg: &ServerConfig, chi: &hs::ClientHello) -> Option<Alg> {
    if let Some(offer) = &chi.psk {
        let known = |a: Alg| offer.identities.iter().any(|(id, _)| cfg.ext_psks.iter().any(|p| p.identity == *id && p.suite().hash() == a.hash()));
        if let Some(a) = cfg.prefs.suites.iter().copied().find(|a| chi.suites.contains(&hs::suite_code(*a)) && known(*a)) {
            return Some(a);
        }
    }
    hs::choose_suite(&chi.suites, &cfg.prefs.suites)
}

/// What `stateless_hello_retry` decided about a first ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatelessRetry {
    /// Send these bytes to the client (a HelloRetryRequest record, plus the compatibility ChangeCipherSpec record when the client asked for it),
    /// forget the ClientHello and keep no state: the client's next flight carries the cookie.
    Retry(Vec<u8>),
    /// Hand the received bytes to the server session as usual (it answers, or refuses, by itself).
    Proceed,
}

/// A stateless front-end for TLS 1.3 HelloRetryRequest cookies (needs `set_retry_cookies`). `first_flight` is what the client sent first on a
/// connection. When it holds a complete, plaintext ClientHello without a cookie that calls for a HelloRetryRequest (no usable key share, or
/// cookies set to `always`), the answer is `Retry(bytes)`; the ClientHello is then NOT given to a session. Anything else (a cookie already
/// there, a partial or odd hello, ECH, TLS 1.2, QUIC) is `Proceed`: the session itself still enforces the cookie rules, only without the saving of state.
/// The cookie is not tied to the client's network address.
pub fn stateless_hello_retry(cfg: &ServerConfig, first_flight: &[u8]) -> StatelessRetry {
    use StatelessRetry::Proceed;
    let Some(cookies) = cfg.retry_cookies.as_ref() else { return Proceed };
    if cfg.ech.is_some() || first_flight.len() < 9 || first_flight[0] != 22 {
        return Proceed;
    }
    let rec_len = usize::from(u16::from_be_bytes([first_flight[3], first_flight[4]]));
    let Some(m1) = first_flight.get(5..5 + rec_len) else { return Proceed };
    if m1.len() < 4 || m1[0] != msg::CLIENT_HELLO || 4 + (usize::from(m1[1]) << 16 | usize::from(m1[2]) << 8 | usize::from(m1[3])) != m1.len() {
        return Proceed;
    }
    let Ok(vers) = super::hs12::client_hello_versions(&m1[4..]) else { return Proceed };
    if !vers.offers13() {
        return Proceed;
    }
    let Ok(chi) = hs::parse_client_hello(&m1[4..]) else { return Proceed };
    if chi.cookie.is_some() {
        return Proceed;
    }
    let Some(alg) = pick_suite13(cfg, &chi) else { return Proceed };
    let with_share = cfg.prefs.groups.iter().copied().find(|g| chi.share(g.code()).is_some());
    let want = match with_share {
        Some(_) if cookies.always => None,
        Some(_) => return Proceed,
        None => match cfg.prefs.groups.iter().copied().find(|g| chi.groups.contains(&g.code())) {
            Some(g) => Some(g),
            None => return Proceed,
        },
    };
    let mut t = Transcript::new();
    t.update(m1);
    t.select(alg.hash());
    let cookie = cookies.seal(
        ticket::unix_now(),
        &super::cookie::CookieData {
            suite: hs::suite_code(alg),
            group: want.map_or(0, |g| g.code()),
            session_id: chi.session_id.clone(),
            random: chi.random.to_vec(),
            ch1_hash: t.hash().as_slice().to_vec(),
        },
    );
    let hrr = hs::hello_retry_request_opt(&chi.session_id, alg, want.map(|g| g.code()), Some(&cookie), false);
    let mut out = vec![22, 3, 3];
    out.extend_from_slice(&(hrr.len() as u16).to_be_bytes());
    out.extend_from_slice(&hrr);
    if !chi.session_id.is_empty() {
        out.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    }
    StatelessRetry::Retry(out)
}

fn err_hs<T>(alert: u8, reason: &'static str) -> Result<T, HsError> {
    Err(HsError { alert, reason })
}

pub fn accept<S: Duplex>(io: S, cfg: &ServerConfig) -> Result<TlsStream<S>, TlsError> {
    accept_with_timeout(io, cfg, Some(DEFAULT_HANDSHAKE_TIMEOUT))
}

/// `timeout` bounds the WHOLE handshake; `None` waits forever. The socket's own timeouts are
/// restored afterwards.
pub fn accept_with_timeout<S: Duplex>(
    io: S,
    cfg: &ServerConfig,
    timeout: Option<Duration>,
) -> Result<TlsStream<S>, TlsError> {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let fut = server_future(cfg, &wire)?;
    drive(io, &wire, fut, timeout)
}

/// The server handshake as a future over `wire`.
pub(super) fn server_future<'a>(cfg: &'a ServerConfig, wire: &Arc<Mutex<Wire>>) -> Result<HandshakeFuture<'a>, TlsError> {
    cfg.prefs.check()?;
    Ok(Box::pin(server_run(HsIo::new(wire.clone()), cfg)))
}

pub(super) async fn server_run(mut h: HsIo, cfg: &ServerConfig) -> Result<Established, TlsError> {
    let quic = h.quic();
    // a stateless front-end (`stateless_hello_retry`) may already have answered with a HelloRetryRequest and its compatibility CCS
    h.ccs_budget = u8::from(cfg.retry_cookies.is_some() && !quic);
    let mut m1 = h.expect(msg::CLIENT_HELLO, "expected ClientHello").await?;
    h.ccs_budget = 0;
    // Encrypted Client Hello (RFC 9849): an outer hello that opens is replaced by its inner hello for everything that follows
    let mut ech_acc: Option<Box<super::ech::ServerAccepted>> = None;
    let mut ech_confirm = false;
    let mut ech_retry: Option<&[u8]> = None;
    {
        let keys = cfg.ech.as_ref();
        match super::ech::server_open(keys, &m1) {
            Ok(super::ech::ServerEch::Absent) => {}
            Ok(super::ech::ServerEch::Inner) => ech_confirm = true,
            Ok(super::ech::ServerEch::Rejected) => ech_retry = keys.and_then(|k| k.retry_list()),
            Ok(super::ech::ServerEch::Accepted(a)) => {
                m1 = a.inner.clone();
                ech_confirm = true;
                ech_acc = Some(a);
            }
            Err(e) => return Err(h.fatal(e)),
        }
    }
    {
        let vers = match super::hs12::client_hello_versions(&m1[4..]) {
            Ok(v) => v,
            Err(e) => return Err(h.fatal(e)),
        };
        // a decrypted ClientHelloInner offers TLS 1.3 and nothing below it (RFC 9849 section 7.1); a plain hello that merely carries the
        // inner marker and does not offer TLS 1.3 is an ordinary TLS 1.2 hello
        if (ech_confirm && vers.offers13() && vers.offers12()) || (ech_acc.is_some() && !vers.offers13()) {
            return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "ClientHelloInner offers a version below TLS 1.3" }));
        }
        if !vers.offers13() {
            if quic {
                return Err(h.fatal(HsError { alert: alert::PROTOCOL_VERSION, reason: "QUIC requires TLS 1.3 (RFC 9001 section 4.2)" }));
            }
            if cfg.prefs.tls12 && vers.offers12() {
                return conn12::server_run12(h, cfg, m1).await;
            }
            if vers.fallback_scsv {
                // RFC 7507 section 3: a lower version than the best we speak, with the SCSV, is a downgrade attempt whatever else is wrong
                return Err(h.fatal(HsError { alert: alert::INAPPROPRIATE_FALLBACK, reason: "inappropriate fallback: the client retried with a lower version" }));
            }
            return Err(h.fatal(HsError { alert: alert::PROTOCOL_VERSION, reason: "the client does not offer TLS 1.3 (or TLS 1.2, which is disabled or not offered)" }));
        }
    }
    let mut chi = match hs::parse_client_hello(&m1[4..]) {
        Ok(c) => c,
        Err(e) => return Err(h.fatal(e)),
    };
    h.require_no_leftover()?;
    if quic {
        // RFC 9001 sections 8.2, 8.1 and 8.4
        let tp = match hs::client_hello_quic_tp(&m1[4..]) {
            Ok(t) => t,
            Err(e) => return Err(h.fatal(e)),
        };
        let Some(tp) = tp else {
            return Err(h.fatal(HsError { alert: alert::MISSING_EXTENSION, reason: "the ClientHello has no quic_transport_parameters" }));
        };
        if chi.alpn.is_none() {
            return Err(h.fatal(HsError { alert: alert::NO_APPLICATION_PROTOCOL, reason: "the ClientHello offers no ALPN protocol (required over QUIC)" }));
        }
        if !chi.session_id.is_empty() {
            return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "legacy_session_id must be empty over QUIC" }));
        }
        if let Some(q) = h.wire().quic.as_mut() {
            q.peer_tp = Some(tp);
        }
    }
    let Some(alg) = pick_suite13(cfg, &chi) else {
        return Err(h.fatal(HsError {
            alert: alert::HANDSHAKE_FAILURE,
            reason: "no cipher suite in common with the client",
        }));
    };
    let hash = alg.hash();
    // The identity that covers the requested name and can sign with a scheme the client accepts, or no
    // handshake (RFC 6066 section 3, RFC 8446 section 4.2.3).
    let no_alpn: Vec<Vec<u8>> = Vec::new();
    // A client that offers a PSK may be served without any certificate: then the failure to pick one is judged once the PSK is known.
    let picked_res = cfg.pick(chi.server_name.as_deref(), &chi.sig_algs, chi.alpn.as_ref().unwrap_or(&no_alpn));
    let sig_algs_absent = chi.sig_algs_absent;
    let pick_failure = move |e: &PickFail| match e {
        PickFail::UnrecognizedName => HsError { alert: alert::UNRECOGNIZED_NAME, reason: "no certificate for the requested server name" },
        PickFail::NoScheme if sig_algs_absent => {
            HsError { alert: alert::MISSING_EXTENSION, reason: "signature_algorithms missing (required unless a pre-shared key is used)" }
        }
        PickFail::NoScheme => HsError {
            alert: alert::HANDSHAKE_FAILURE,
            reason: "no signature scheme in common with the client (browsers do not accept Ed25519 server keys: use an ECDSA P-256 or RSA identity)",
        },
    };
    if let (Err(e), None) = (&picked_res, &chi.psk) {
        return Err(h.fatal(pick_failure(e)));
    }
    // ALPN (RFC 7301): only when we speak some protocols and the client offered some
    let alpn = match (&chi.alpn, cfg.alpn.is_empty()) {
        (Some(client), false) => match cfg.alpn.iter().find(|p| client.contains(p)) {
            Some(p) => Some(p.clone()),
            None => {
                return Err(h.fatal(HsError {
                    alert: alert::NO_APPLICATION_PROTOCOL,
                    reason: "no application protocol in common with the client",
                }))
            }
        },
        _ => None,
    };
    if quic && alpn.is_none() {
        return Err(h.fatal(HsError { alert: alert::NO_APPLICATION_PROTOCOL, reason: "no ALPN protocol configured (required over QUIC)" }));
    }
    let mut t = Transcript::new();
    t.update(&m1);

    // HelloRetryRequest cookies (RFC 8446 section 4.2.2); not combined with ECH
    let cookies = cfg.retry_cookies.as_ref().filter(|_| ech_acc.is_none() && !ech_confirm);
    let mut stateless: Option<super::cookie::CookieData> = None;
    if let Some(c) = &chi.cookie {
        let bad = |why: &'static str| HsError { alert: alert::ILLEGAL_PARAMETER, reason: why };
        let Some(cs) = cookies else {
            return Err(h.fatal(bad("the ClientHello carries a cookie this server never issued")));
        };
        let Some(d) = cs.open(ticket::unix_now(), c) else {
            return Err(h.fatal(bad("the ClientHello cookie is invalid or expired")));
        };
        if d.suite != hs::suite_code(alg) || d.session_id != chi.session_id || d.random[..] != chi.random[..] {
            return Err(h.fatal(bad("the ClientHello cookie does not belong to this hello")));
        }
        stateless = Some(d);
    }

    // Key exchange group (RFC 8446 section 4.2.8): the server's most preferred group for which the client already
    // sent a share; failing that, a HelloRetryRequest asks for the most preferred group both sides support.
    let with_share = cfg.prefs.groups.iter().copied().find(|g| chi.share(g.code()).is_some());
    let mut ccs_sent = false;
    // RFC 8446 section 5 and appendix D.4: a compatibility-mode client sends ONE dummy ChangeCipherSpec in the whole handshake; a second one
    // is an unexpected record (tlsfuzzer test-tls13-multiple-ccs-messages.py, CVE-2020-25648 class: servers that drop any number of them)
    let mut ccs_left: u8 = 1;
    // `Some((requested group, cookie))`: this server sends a HelloRetryRequest itself
    // a PSK-only hello with neither supported_groups nor key_share (RFC 8446 section 9.2): no group is needed if the PSK runs as psk_ke
    let no_kx = chi.groups.is_empty() && chi.shares.is_empty();
    let retry: Option<(Option<super::kx::Group>, Option<Vec<u8>>)> = if stateless.is_some() || no_kx {
        None
    } else {
        let want = match with_share {
            Some(_) if cookies.is_some_and(|c| c.always) => None,
            Some(_) => Some(None),
            None => {
                let Some(want) = cfg.prefs.groups.iter().copied().find(|g| chi.groups.contains(&g.code())) else {
                    return Err(h.fatal(HsError {
                        alert: alert::HANDSHAKE_FAILURE,
                        reason: "no key exchange group in common with the client",
                    }));
                };
                Some(Some(want))
            }
        };
        match (want, with_share) {
            (Some(None), _) => None,
            (Some(w), _) => Some((w, None)),
            (None, _) => Some((None, None)),
        }
    };
    let (group, client_share, psk_sel) = if stateless.is_none() && retry.is_none() {
        let g = match with_share {
            Some(g) => g,
            None => cfg.prefs.groups.first().copied().expect("this server has a group"), // no_kx: only a psk_ke handshake follows, the group is not used
        };
        let psk_sel = match select_psk(cfg, &chi, &m1, &Transcript::new(), alg, alpn.as_deref(), true) {
            Ok(p) => p,
            Err(e) => return Err(h.fatal(e)),
        };
        if no_kx && !psk_sel.as_ref().is_some_and(|p| p.ke) {
            return Err(h.fatal(HsError { alert: alert::MISSING_EXTENSION, reason: "supported_groups and key_share missing and no PSK usable without key exchange" }));
        }
        t.select(hash);
        (g, chi.share(g.code()).unwrap_or_default().to_vec(), psk_sel)
    } else {
        // the second ClientHello: read after our HelloRetryRequest, or (stateless) the first one received, carrying our cookie
        let (want, issued, expect_final): (Option<super::kx::Group>, Option<Vec<u8>>, Option<super::kx::Group>);
        let (m2, second);
        if let Some(d) = &stateless {
            want = if d.group == 0 {
                None
            } else {
                match cfg.prefs.groups.iter().copied().find(|g| g.code() == d.group) {
                    Some(g) => Some(g),
                    None => return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "the cookie names a group this server does not offer" })),
                }
            };
            issued = chi.cookie.clone();
            expect_final = None;
            t = Transcript::new();
            t.restart_from_hash(hash, &d.ch1_hash);
            let hrr = hs::hello_retry_request_opt(&chi.session_id, alg, want.map(|g| g.code()), issued.as_deref(), false);
            t.update(&hrr);
            // the front-end that sent the HelloRetryRequest also sent the compatibility CCS
            ccs_sent = !chi.session_id.is_empty();
            m2 = m1.clone();
            second = match hs::parse_client_hello(&m2[4..]) {
                Ok(c) => c,
                Err(e) => return Err(h.fatal(e)),
            };
        } else {
            let (w, _) = retry.clone().expect("retry decided");
            want = w;
            expect_final = if w.is_none() { with_share } else { None };
            t.select(hash);
            issued = cookies.map(|c| {
                let ch1 = t.hash();
                c.seal(
                    ticket::unix_now(),
                    &super::cookie::CookieData {
                        suite: hs::suite_code(alg),
                        group: w.map_or(0, |g| g.code()),
                        session_id: chi.session_id.clone(),
                        random: chi.random.to_vec(),
                        ch1_hash: ch1.as_slice().to_vec(),
                    },
                )
            });
            t.restart_for_hello_retry(hash);
            let mut hrr = hs::hello_retry_request_opt(&chi.session_id, alg, want.map(|g| g.code()), issued.as_deref(), ech_confirm);
            if ech_confirm {
                if let (Some(at), Some(sig)) = (super::ech::hrr_confirmation_offset(&hrr), super::ech::hrr_confirmation(&chi.random, &t, hash, &hrr)) {
                    hrr[at..at + super::ech::CONFIRM_LEN].copy_from_slice(&sig);
                }
            }
            t.update(&hrr);
            h.send_plain(ContentType::Handshake, [3, 3], &hrr)?;
            if !chi.session_id.is_empty() {
                h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?; // middlebox compatibility
                ccs_sent = true;
            }
            // RFC 8446 appendix D.4: a client in compatibility mode sends its CCS right after the HelloRetryRequest
            h.ccs_budget = u8::from(!chi.session_id.is_empty());
            if chi.early_data {
                // the client sent 0-RTT records right behind its first ClientHello, before it saw the request: skip them
                h.skip = cfg.early.as_ref().map_or(16384, |e| e.max as usize + 256);
            }
            let mut m = h.expect(msg::CLIENT_HELLO, "expected a second ClientHello after HelloRetryRequest").await?;
            if let Some(a) = ech_acc.as_mut() {
                m = match a.open_second(&m) {
                    Ok(m) => m,
                    Err(e) => return Err(h.fatal(e)),
                };
            }
            ccs_left = h.ccs_budget; // 1 if the client has not sent its CCS after the HelloRetryRequest yet, else 0
            h.ccs_budget = 0;
            h.skip = 0;
            second = match hs::parse_client_hello(&m[4..]) {
                Ok(c) => c,
                Err(e) => return Err(h.fatal(e)),
            };
            m2 = m;
            h.require_no_leftover()?;
            // RFC 8446 section 4.1.2: the second ClientHello is the first one with only key_share, cookie, early_data, PSK and padding
            // changed: the same extensions in the same order (tlsfuzzer test-tls13-shuffled-extentions.py "HRR reversed order")
            if !second.same_request_as(&chi)
                || hs::client_hello_stable_ext_order(&m1[4..]) != hs::client_hello_stable_ext_order(&m2[4..])
            {
                return Err(h.fatal(HsError {
                    alert: alert::ILLEGAL_PARAMETER,
                    reason: "the second ClientHello differs from the first",
                }));
            }
        }
        if let Some(c) = &issued {
            if !second.cookie.as_deref().is_some_and(|x| crate::tls::util::ct_eq(x, c)) {
                return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "the second ClientHello does not echo the cookie" }));
            }
        }
        let (fg, share) = match want {
            Some(w) => match second.shares.as_slice() {
                [(g, k)] if *g == w.code() => (w, k.clone()),
                _ => {
                    return Err(h.fatal(HsError {
                        alert: alert::ILLEGAL_PARAMETER,
                        reason: "the second ClientHello must carry exactly one key share, for the requested group",
                    }))
                }
            },
            None => {
                // a cookie-only request: the client keeps its shares and the choice must be the one already possible
                let Some(g) = cfg.prefs.groups.iter().copied().find(|g| second.share(g.code()).is_some()) else {
                    return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "the second ClientHello has no usable key share" }));
                };
                if expect_final.is_some_and(|e| e != g) || (expect_final.is_some() && second.shares != chi.shares) {
                    return Err(h.fatal(HsError { alert: alert::ILLEGAL_PARAMETER, reason: "the second ClientHello changed its key shares" }));
                }
                (g, second.share(g.code()).unwrap_or_default().to_vec())
            }
        };
        // with a HelloRetryRequest the ticket is judged on the second ClientHello (RFC 8446 section 4.1.4)
        let psk_sel = match select_psk(cfg, &second, &m2, &t, alg, alpn.as_deref(), false) {
            Ok(p) => p,
            Err(e) => return Err(h.fatal(e)),
        };
        t.update(&m2);
        chi = second;
        (fg, share, psk_sel)
    };
    let (picked, scheme, sni_matched) = match picked_res {
        Ok((p, s, m)) => (Some(p), s, m),
        Err(_) if psk_sel.is_some() => (None, 0, false),
        Err(e) => return Err(h.fatal(pick_failure(&e))),
    };
    let srandom = random::array_public::<32>().map_err(TlsError::Rng)?;
    let psk_ke = psk_sel.as_ref().is_some_and(|p| p.ke);
    let (kx, sh) = if let (true, Some(p)) = (psk_ke, &psk_sel) {
        (None, hs::server_hello_psk_ke(&srandom, &chi.session_id, alg, p.idx))
    } else {
        let (eph, shared) = match Ephemeral::accept(group, &client_share).map_err(TlsError::Rng)? {
            Some(x) => x,
            None => {
                return Err(h.fatal(HsError {
                    alert: alert::ILLEGAL_PARAMETER,
                    reason: "client sent an invalid key share",
                }))
            }
        };
        let sh = hs::server_hello_psk(&srandom, &chi.session_id, group.code(), eph.public(), alg, psk_sel.as_ref().map(|p| p.idx));
        (Some((eph, shared)), sh)
    };
    let zeros = vec![0u8; hash.len()];
    let shared: &[u8] = kx.as_ref().map_or(&zeros, |(_, s)| s.as_slice());
    let mut sh = sh;
    let th_ch = t.hash();
    if ech_confirm {
        // the last eight bytes of the random carry the acceptance signal (RFC 9849 section 7.2)
        if let Some(sig) = super::ech::server_hello_confirmation(&chi.random, &t, hash, &sh) {
            sh[4 + 2 + 24..4 + 2 + 32].copy_from_slice(&sig);
        }
    }
    t.update(&sh);
    h.send_plain(ContentType::Handshake, [3, 3], &sh)?;
    if !chi.session_id.is_empty() && !ccs_sent {
        h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?; // middlebox compatibility
    }
    let early = ks::early_secret(hash, psk_sel.as_ref().map(|p| &p.psk));
    let keys = handshake_keys(hash, &early, shared, &t.hash());
    super::keylog::log_handshake13(&cfg.prefs.key_log, &chi.random, &keys.c_hs, &keys.s_hs);
    let early_accepted = psk_sel.as_ref().is_some_and(|p| p.early_ok);
    h.sealer = Some(Tx::v13(keys.s_hs.clone(), alg));
    if early_accepted {
        // 0-RTT: the client's next records are under the early traffic key, up to EndOfEarlyData
        let cet = ks::client_early_traffic(hash, &early, &th_ch);
        super::keylog::log_early13(&cfg.prefs.key_log, &chi.random, &cet);
        if quic {
            // RFC 9001 section 4.6: the QUIC stack reads 0-RTT packets with this secret; no record layer, no EndOfEarlyData
            h.quic_emit(QLevel::ZeroRtt, QDir::Read, alg, &cet)?;
            h.opener = Some(Rx::v13(keys.c_hs.clone(), alg));
        } else {
            h.opener = Some(Rx::v13(cet, alg));
        }
        h.early_in = Some(EarlyIn { data: Vec::new(), max: psk_sel.as_ref().map_or(0, |p| p.max_early) as usize });
    } else {
        h.opener = Some(Rx::v13(keys.c_hs.clone(), alg));
        if chi.early_data && with_share.is_some() && !quic {
            // refused 0-RTT data: skip what does not decrypt (until the first record that does), within a bound
            h.skip = cfg.early.as_ref().map_or(16384, |e| e.max as usize + 256);
        }
    }
    drop((kx, early));
    h.ccs_budget = ccs_left;
    if quic {
        h.quic_install_one(QLevel::Handshake, QDir::Write, alg, &keys.s_hs)?;
        h.quic_install_one(QLevel::Handshake, QDir::Read, alg, &keys.c_hs)?;
    }

    // the server_name acknowledgement belongs to a full handshake; a resumed session is already bound to its name
    let mut ee = hs::encrypted_extensions_retry(sni_matched && psk_sel.is_none(), alpn.as_deref(), early_accepted, ech_retry);
    if let Some(tp) = h.quic_local_tp() {
        ee = hs::encrypted_extensions_add_quic_tp(&ee, &tp);
    }
    h.send_hs(&ee)?;
    t.update(&ee);
    // post_handshake_auth: a client that offered it and a policy set for it are asked later, not in the handshake
    let defer_auth = !quic && chi.post_handshake_auth && cfg.client_cert.as_ref().is_some_and(|p| p.post_handshake);
    let mut cert_compressed = false;
    let mut dc_used = false;
    let mut client_cert_comp_offered = false;
    let mut client_cert_compressed = false;
    if psk_sel.is_none() {
    if let Some(policy) = cfg.client_cert.as_ref().filter(|_| !defer_auth) {
        client_cert_comp_offered = cfg.prefs.cert_compression;
        let cr = hs::certificate_request_compressible(
            &hs::VERIFY_SIG_ALGS,
            Some(&hs::VERIFY_CERT_SIG_ALGS),
            &policy.roots.subjects(),
            client_cert_comp_offered,
        );
        h.send_hs(&cr)?;
        t.update(&cr);
    }
    let Some(picked) = picked else {
        return Err(h.fatal(HsError { alert: alert::INTERNAL_ERROR, reason: "no certificate and no PSK" }));
    };
    let id = picked.id();
    let chain: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
    let staple = if chi.status_request { id.ocsp.as_deref() } else { None };
    // RFC 9345 section 4.1.4: use the delegated credential only if the client offered the extension with the scheme the credential is signed
    // with and accepts the scheme of the delegated key in its signature_algorithms; otherwise this is an ordinary handshake.
    let dc_slot = id.dc.as_ref().filter(|s| {
        s.force || (!chi.sig_algs_absent && chi.delegated_credential.contains(&s.cred.algorithm) && chi.sig_algs.contains(&s.cred.cert_verify_algorithm))
    });
    dc_used = dc_slot.is_some();
    let cert = hs::certificate_chain_dc(&chain, staple, dc_slot.map(|s| s.wire.as_slice()));
    // RFC 8879: if the client offered zlib and we are set to answer it, send the Certificate body compressed. The transcript holds
    // the CompressedCertificate that was sent, not the Certificate.
    cert_compressed = cfg.prefs.cert_compression && chi.cert_comp.contains(&hs::CERT_COMP_ZLIB);
    let cert = if cert_compressed { hs::compressed_certificate(&cert[4..]) } else { cert };
    h.send_hs(&cert)?;
    t.update(&cert);
    let th_cert = t.hash();
    let content = hs::server_cert_verify_content(&th_cert);
    let (sign_key, sign_scheme) = match dc_slot {
        Some(s) => (&s.key, s.cred.cert_verify_algorithm),
        None => (&id.key, scheme),
    };
    let sig = match sign_key.sign(sign_scheme, &content) {
        Ok(s) => s,
        Err(_) => {
            return Err(h.fatal(HsError {
                alert: alert::INTERNAL_ERROR,
                reason: "server signing failed",
            }))
        }
    };
    let cv = hs::certificate_verify_any(sign_scheme, &sig);
    h.send_hs(&cv)?;
    t.update(&cv);
    }
    let fin = hs::finished(&ks::finished_verify_data(hash, &keys.s_hs, &t.hash()));
    h.send_hs(&fin)?;
    t.update(&fin);
    let th_sfin = t.hash();
    let (c_ap, s_ap, master) = app_secrets(hash, &keys.hs, &th_sfin);
    let exporter = super::keylog::Exporter::v13(hash, &master, &th_sfin);
    super::keylog::log_application13(&cfg.prefs.key_log, &chi.random, &c_ap, &s_ap, &exporter);
    // From here on we send under the server application keys (RFC 8446 section 7.2): a client that has
    // sent its Finished reads with them, so an alert that rejects it (bad certificate, bad Finished) must
    // use them too. Reading stays on the client handshake keys until its Finished is verified. Nothing but
    // such an alert is sent under them before `finish`, which starts a fresh sequence.
    h.sealer = Some(Tx::v13(s_ap.clone(), alg));
    if quic {
        h.quic_install_one(QLevel::OneRtt, QDir::Write, alg, &s_ap)?;
        h.rlevel = QLevel::Handshake;
    }

    // Client authentication (RFC 8446 section 4.4.2) when we asked for it. The client Finished covers these
    // messages too; the application secrets use the transcript up to our Finished (th_sfin).
    let mut peer_chain: Vec<Vec<u8>> = Vec::new();
    let mut early_data = Vec::new();
    if early_accepted && !quic {
        let m = h.expect(msg::END_OF_EARLY_DATA, "expected EndOfEarlyData").await?;
        if m.len() != 4 {
            return Err(h.fatal(HsError { alert: alert::DECODE_ERROR, reason: "EndOfEarlyData is not empty" }));
        }
        t.update(&m);
        h.require_no_leftover()?;
        h.opener = Some(Rx::v13(keys.c_hs.clone(), alg));
        early_data = h.early_in.take().map(|e| e.data).unwrap_or_default();
    }
    if let Some(policy) = cfg.client_cert.as_ref().filter(|_| !defer_auth) {
        // Certificate, or (only if our CertificateRequest said we accept it) CompressedCertificate (RFC 8879); the transcript
        // holds the message as sent.
        let m = h.recv_message().await?;
        let cbody: Vec<u8> = if m[0] == msg::CERTIFICATE {
            m[4..].to_vec()
        } else if m[0] == msg::COMPRESSED_CERTIFICATE && client_cert_comp_offered {
            client_cert_compressed = true;
            match hs::decompress_certificate(&m[4..], true) {
                Ok(b) => b,
                Err(e) => return Err(h.fatal(e)),
            }
        } else {
            return Err(h.fatal(HsError { alert: alert::UNEXPECTED_MESSAGE, reason: "expected client Certificate" }));
        };
        let chain = match hs::parse_client_certificate(&cbody) {
            Ok(c) => c,
            Err(e) => return Err(h.fatal(e)),
        };
        t.update(&m);
        if chain.is_empty() {
            if policy.required {
                return Err(h.fatal(HsError {
                    alert: alert::CERTIFICATE_REQUIRED,
                    reason: "a client certificate is required",
                }));
            }
        } else {
            let th_cert = t.hash();
            let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            let now = policy.now.unwrap_or_else(cert::now_unix);
            let leaf = match cert::verify_client_chain_rev(&refs, &policy.roots, now, policy.revocation.as_deref().unwrap_or(&cert::Revocation::none())) {
                Ok(l) => l,
                Err(e) => {
                    let _ = h.fatal(HsError {
                        alert: e.alert(),
                        reason: "client certificate verification failed",
                    });
                    return Err(TlsError::Certificate(e));
                }
            };
            let m = h.expect(msg::CERTIFICATE_VERIFY, "expected client CertificateVerify").await?;
            let (scheme, sig) = match hs::parse_certificate_verify_any(&m[4..]) {
                Ok(x) => x,
                Err(e) => return Err(h.fatal(e)),
            };
            // the client must sign with a scheme we listed in the CertificateRequest
            if let Err(e) = hs::check_offered_scheme(scheme, &hs::VERIFY_SIG_ALGS) {
                return Err(h.fatal(e));
            }
            let content = hs::client_cert_verify_content(&th_cert);
            if !cert::verify_tls13_signature(&leaf.key, scheme, &content, &sig) {
                return Err(h.fatal(HsError {
                    alert: alert::DECRYPT_ERROR,
                    reason: "client CertificateVerify signature is invalid",
                }));
            }
            t.update(&m);
            peer_chain = chain.clone();
        }
    }

    let m = h.expect(msg::FINISHED, "expected client Finished").await?;
    let got = match hs::parse_finished(&m[4..], hash.len()) {
        Ok(v) => v,
        Err(e) => return Err(h.fatal(e)),
    };
    if !ct_eq(got, &ks::finished_verify_data(hash, &keys.c_hs, &t.hash())) {
        return Err(h.fatal(HsError {
            alert: alert::DECRYPT_ERROR,
            reason: "client Finished does not verify",
        }));
    }
    t.update(&m);
    h.require_no_leftover()?;
    if quic {
        h.quic_install_one(QLevel::OneRtt, QDir::Read, alg, &c_ap)?;
    }

    // Tickets for later resumption: never together with client authentication (see `enable_session_tickets`).
    // (and only to a client that offered psk_dhe_ke: it could not use a ticket otherwise, RFC 8446 section 4.2.9)
    let issue = if cfg.client_cert.is_none() && chi.psk_modes.contains(&hs::PSK_DHE_KE) { cfg.tickets.as_ref() } else { None };
    let res_master = issue.map(|_| ks::resumption_master(hash, &master, &t.hash()));
    let mut post = Vec::new();
    // QUIC tickets carry the fixed limit 0xffffffff when 0-RTT is allowed (RFC 9001 section 4.6.1)
    let max_early = if quic { cfg.early.as_ref().map_or(0, |_| 0xffff_ffff) } else { cfg.early.as_ref().map_or(0, |e| e.max) };
    if let (Some(keys), Some(rm)) = (issue, res_master) {
        for n in 0..ticket::TICKETS_PER_CONNECTION as u8 {
            let nonce = [n];
            let mut age_add = [0u8; 4];
            random::fill(&mut age_add)?;
            let age_add = u32::from_be_bytes(age_add);
            let state = TicketState {
                suite: alg,
                psk: ks::resumption_psk(hash, &rm, &nonce),
                age_add,
                issued: ticket::unix_now(),
                lifetime: keys.lifetime(),
                server_name: chi.server_name.clone(),
                alpn: alpn.clone(),
             tls12_suite: 0, max_early };
            let sealed = keys.seal(&state)?;
            post.push(hs::new_session_ticket_early(keys.lifetime(), age_add, &nonce, &sealed, max_early));
        }
    }
    let pha = match &cfg.client_cert {
        Some(p) if defer_auth => Some(super::pha::Pha::new(t.clone(), alg, super::pha::Role::Server(super::pha::ServerPolicy { roots: p.roots.clone(), required: p.required, now: p.now, revocation: p.revocation.clone() }))),
        _ => None,
    };
    Ok(Established {
        pha,
        rx: Rx::v13(c_ap, alg),
        tx: Tx::v13(s_ap, alg),
        info: SessionInfo {
            alpn: alpn.clone(),
            server_name: chi.server_name.clone(),
            peer_chain,
            suite: Some(alg),
            group: Some(group),
            hello_retry: with_share.is_none() && !no_kx,
            resumed: psk_sel.as_ref().is_some_and(|p| p.external.is_none()),
            psk_external: false,
            psk_identity: psk_sel.as_ref().and_then(|p| p.external.clone()),
            psk_ke,
            tls12: false,
            ech_accepted: ech_confirm,
            early_accepted,
            early_sent: 0,
            early_data,
            exporter: Some(exporter),
            cert_compressed,
            client_cert_compressed,
            delegated_credential: dc_used,
        },
        resumption: None,
        post,
    })
}

// ---------------------------------------------------------------------------------------------
// established connection
// ---------------------------------------------------------------------------------------------

struct WriteSide<W: Write> {
    io: W,
    tx: Tx,
    broken: bool,
    /// close_notify was sent: nothing but alerts may follow it.
    closed: bool,
}

impl<W: Write> WriteSide<W> {
    fn record(&mut self, ty: ContentType, data: &[u8]) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS connection is no longer usable",
            ));
        }
        if self.closed && ty != ContentType::Alert {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "close_notify was already sent"));
        }
        let rec = self
            .tx
            .seal(ty, data)
            .map_err(|e| io::Error::from(rec_err(e)))?;
        if let Err(e) = self.io.write_all(&rec) {
            self.broken = true; // a partial record may have been written
            return Err(e);
        }
        Ok(())
    }
}

/// Cloneable sending half. Safe to share between threads; each call writes whole records.
pub struct TlsWriter<W: Write> {
    inner: Arc<Mutex<WriteSide<W>>>,
    pha: Option<super::pha::Pha>,
}

impl<W: Write> Clone for TlsWriter<W> {
    fn clone(&self) -> Self {
        TlsWriter {
            inner: Arc::clone(&self.inner),
            pha: self.pha.clone(),
        }
    }
}

impl<W: Write> TlsWriter<W> {
    fn lock(&self) -> std::sync::MutexGuard<'_, WriteSide<W>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sends application data, split into records of at most 2^14 bytes.
    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        let mut g = self.lock();
        for chunk in data.chunks(MAX_PLAINTEXT) {
            g.record(ContentType::ApplicationData, chunk)?;
        }
        Ok(())
    }

    /// Rotates our sending keys (RFC 8446 section 4.6.3). With `request_peer` the peer is asked to
    /// rotate its own sending keys too.
    pub fn key_update(&self, request_peer: bool) -> io::Result<()> {
        let mut g = self.lock();
        if !g.tx.can_rotate() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "TLS 1.2 has no KeyUpdate"));
        }
        g.record(
            ContentType::Handshake,
            &hs::message(msg::KEY_UPDATE, &[request_peer as u8]),
        )?;
        g.tx.rotate();
        Ok(())
    }

    /// Sends one handshake message (a NewSessionTicket) under the current sending keys.
    fn send_handshake(&self, message: &[u8]) -> io::Result<()> {
        self.lock().record(ContentType::Handshake, message)
    }

    /// Server: asks the client for a certificate now (RFC 8446 section 4.6.2); see `Engine::request_client_auth`. The answer is read by the
    /// reading half, so keep reading; `post_auth_state` and `post_auth_certificates` show the result.
    pub fn request_client_auth(&self) -> io::Result<()> {
        let Some(p) = self.pha.as_ref() else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "post-handshake client authentication was not negotiated"));
        };
        let cr = p.request().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.send_handshake(&cr)
    }
    pub fn post_auth_state(&self) -> super::pha::PostAuthState {
        self.pha.as_ref().map_or(super::pha::PostAuthState::None, |p| p.state())
    }
    /// The chain the client proved after the handshake (empty until then).
    pub fn post_auth_certificates(&self) -> Vec<Vec<u8>> {
        self.pha.as_ref().map(|p| p.chain()).unwrap_or_default()
    }

    /// Answers post-handshake CertificateRequests under the current sending keys (the Finished is keyed with the current client application
    /// traffic secret, RFC 8446 section 4.4, so this happens under the same lock as the sending).
    fn answer_requests(&self, reqs: Vec<Vec<u8>>) -> Result<(), HsError> {
        let mut g = self.lock();
        let (Some(p), Some(key)) = (self.pha.as_ref(), g.tx.secret()) else {
            return Err(HsError { alert: alert::UNEXPECTED_MESSAGE, reason: "CertificateRequest without post_handshake_auth" });
        };
        for cr in reqs {
            for m in p.on_request(&cr[4..], &cr, &key)? {
                g.record(ContentType::Handshake, &m).map_err(|_| HsError { alert: alert::INTERNAL_ERROR, reason: "could not send the answer" })?;
            }
        }
        Ok(())
    }

    /// Sends close_notify. The caller decides whether to also shut the socket down.
    pub fn close_notify(&self) -> io::Result<()> {
        let mut g = self.lock();
        g.record(ContentType::Alert, &[1, alert::CLOSE_NOTIFY])?;
        g.closed = true;
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    fn fatal_alert(&self, desc: u8) {
        let _ = self.lock().record(ContentType::Alert, &[2, desc]);
    }
}

impl<W: Write> Write for TlsWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.send(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.lock().io.flush()
    }
}

/// Receiving half. Not cloneable; reading is single-threaded.
pub struct TlsReader<R: Read, W: Write> {
    io: R,
    info: SessionInfo,
    core: RecvCore,
    writer: TlsWriter<W>,
}

impl<R: Read, W: Write> TlsReader<R, W> {
    /// ALPN protocol and server name of this session.
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.info.alpn_protocol()
    }

    fn fail(&mut self, e: HsError) -> io::Error {
        self.core.state = ReadState::Failed;
        self.writer.fatal_alert(e.alert);
        TlsError::Protocol(e).into()
    }

    /// A writer handle for the same connection (to reply from another thread, close, ...).
    pub fn writer(&self) -> TlsWriter<W> {
        self.writer.clone()
    }
}

impl<R: Read, W: Write> Read for TlsReader<R, W> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.core.pos < self.core.plain.len() {
                return Ok(self.core.take_plain(out));
            }
            match self.core.state {
                ReadState::Closed => return Ok(0),
                ReadState::Failed => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TLS connection failed earlier",
                    ))
                }
                ReadState::Open => {}
            }
            let (hdr, body) = match read_record(&mut self.io, self.core.rx.max_record()) {
                Ok(x) => x,
                Err(RecordError::Eof) => {
                    self.core.state = ReadState::Failed;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed without close_notify (possible truncation)",
                    ));
                }
                Err(e) => {
                    self.core.state = ReadState::Failed;
                    return Err(match rec_err(e) {
                        TlsError::Protocol(p) => self.fail(p),
                        other => other.into(),
                    });
                }
            };
            match self.core.on_record(&hdr, body) {
                Ok(replies) => {
                    for m in std::mem::take(&mut self.core.out) {
                        if !self.writer.is_closed() {
                            if let Err(e) = self.writer.send_handshake(&m) {
                                self.core.state = ReadState::Failed;
                                return Err(e);
                            }
                        }
                    }
                    let reqs = std::mem::take(&mut self.core.requests);
                    if !reqs.is_empty() && !self.writer.is_closed() {
                        if let Err(e) = self.writer.answer_requests(reqs) {
                            return Err(self.fail(e));
                        }
                    }
                    if let Some(c) = self.writer.pha.as_ref().and_then(|p| p.take_fresh_chain()) {
                        self.info.peer_chain = c;
                    }
                    for _ in 0..replies {
                        if self.writer.is_closed() {
                            continue; // nothing may follow our close_notify
                        }
                        if let Err(e) = self.writer.key_update(false) {
                            self.core.state = ReadState::Failed;
                            return Err(e);
                        }
                    }
                }
                Err(RecvError::Fatal(p)) => return Err(self.fail(p)),
                Err(RecvError::PeerAlert(d)) => return Err(TlsError::Alert(d).into()),
                Err(RecvError::Other(e)) => return Err(e.into()),
            }
        }
    }
}

/// A connected TLS session over `S`.
pub struct TlsStream<S: Duplex> {
    reader: TlsReader<S, S>,
    writer: TlsWriter<S>,
    info: SessionInfo,
}

impl<S: Duplex> TlsStream<S> {
    /// ALPN protocol and server name of this session.
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.info.alpn_protocol()
    }
    pub fn server_name(&self) -> Option<&str> {
        self.info.server_name()
    }
    /// See `SessionInfo::peer_certificates`.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.info.peer_certificates()
    }
    pub fn split(self) -> (TlsReader<S, S>, TlsWriter<S>) {
        (self.reader, self.writer)
    }
    pub fn writer(&self) -> TlsWriter<S> {
        self.writer.clone()
    }
}

impl<S: Duplex> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

impl<S: Duplex> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod linger_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (l.accept().unwrap().0, c)
    }

    /// A peer that is still sending a large message when the alert goes out is read to its end (the old fixed 64 KiB / 250 ms
    /// bound cut it off and the close became an RST).
    #[test]
    fn linger_reads_a_slow_large_sender_to_the_end() {
        let (mut server, mut client) = pair();
        let w = std::thread::spawn(move || {
            let chunk = [7u8; 16 * 1024];
            for _ in 0..19 {
                // 304 KiB in 16 KiB pieces with pauses shorter than the idle limit; total time well over 250 ms
                client.write_all(&chunk).unwrap();
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let t = Instant::now();
        let n = linger_with(&mut server, Duration::from_millis(250), Duration::from_secs(5), 4 << 20);
        w.join().unwrap();
        assert_eq!(n, 19 * 16 * 1024);
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    /// A peer that sends nothing and never closes costs the idle limit, not the total limit.
    #[test]
    fn linger_gives_up_on_a_silent_peer_after_the_idle_limit() {
        let (mut server, _client) = pair();
        let t = Instant::now();
        let n = linger_with(&mut server, Duration::from_millis(250), Duration::from_secs(5), 4 << 20);
        assert_eq!(n, 0);
        assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
    }

    /// A peer that drips a byte forever is cut off by the total time.
    #[test]
    fn linger_total_time_bounds_a_dripping_peer() {
        let (mut server, mut client) = pair();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let st = stop.clone();
        let w = std::thread::spawn(move || {
            while !st.load(std::sync::atomic::Ordering::Relaxed) {
                if client.write_all(&[1]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let t = Instant::now();
        linger_with(&mut server, Duration::from_millis(250), Duration::from_millis(700), 4 << 20);
        let e = t.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        w.join().unwrap();
        assert!(e >= Duration::from_millis(600) && e < Duration::from_millis(1500), "{e:?}");
    }

    /// The volume cap bounds a fast sender.
    #[test]
    fn linger_volume_cap_stops_a_fast_sender() {
        let (mut server, mut client) = pair();
        let w = std::thread::spawn(move || {
            let chunk = [0u8; 8192];
            while client.write_all(&chunk).is_ok() {}
        });
        let n = linger_with(&mut server, Duration::from_millis(250), Duration::from_secs(5), 100_000);
        assert!(n > 100_000 && n < 1_000_000, "{n}");
        drop(server);
        w.join().unwrap();
    }
}
