//! What the TLS 1.3 handshake reports to a QUIC stack (RFC 9001 section 4): encryption levels, traffic secrets, completion
//! and alerts. Nothing here touches the network and nothing here is needed by ordinary TLS users.

use crate::tls::aead::Alg;
use crate::tls::hashalg::{HashAlg, Secret};

/// The encryption levels of a QUIC handshake (RFC 9001 section 4.1.3); handshake data (CRYPTO frames) travels at `Initial`,
/// `Handshake` and `OneRtt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Initial packets (ClientHello, ServerHello, HelloRetryRequest). Protected with keys derived from the destination
    /// connection ID, see `secrets::initial_secrets`.
    Initial,
    /// 0-RTT packets (RFC 9001 section 4.6). Only ever the subject of a secret: no handshake data travels at this level.
    ZeroRtt,
    /// Handshake packets (EncryptedExtensions up to Finished).
    Handshake,
    /// 1-RTT packets (post-handshake messages such as NewSessionTicket).
    OneRtt,
}

/// Which direction a secret protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Keys to remove protection from packets we receive.
    Read,
    /// Keys to protect packets we send.
    Write,
}

/// The AEAD and hash that QUIC packet protection uses with a TLS 1.3 cipher suite (RFC 9001 section 5.1). Only the three suites
/// RFC 9001 names are usable over QUIC; a handshake that would select another one fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// TLS_AES_128_GCM_SHA256 (code point 0x1301): AES-128-GCM with SHA-256. Keys are 16 bytes.
    Aes128GcmSha256,
    /// TLS_AES_256_GCM_SHA384 (code point 0x1302): AES-256-GCM with SHA-384. Keys are 32 bytes.
    Aes256GcmSha384,
    /// TLS_CHACHA20_POLY1305_SHA256 (code point 0x1303): ChaCha20-Poly1305 with SHA-256. Keys are 32 bytes.
    ChaCha20Poly1305Sha256,
}

impl Suite {
    pub(crate) fn from_alg(a: Alg) -> Option<Suite> {
        match a {
            Alg::Aes128Gcm => Some(Suite::Aes128GcmSha256),
            Alg::Aes256Gcm => Some(Suite::Aes256GcmSha384),
            Alg::ChaCha20Poly1305 => Some(Suite::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }
    pub(crate) fn hash(self) -> HashAlg {
        match self {
            Suite::Aes256GcmSha384 => HashAlg::Sha384,
            _ => HashAlg::Sha256,
        }
    }
    /// AEAD key length in bytes.
    pub fn key_len(self) -> usize {
        match self {
            Suite::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }
    /// Header-protection key length in bytes (the same as the AEAD key).
    pub fn hp_len(self) -> usize {
        self.key_len()
    }
    /// The AEAD IV length (12 for every QUIC suite).
    pub fn iv_len(self) -> usize {
        12
    }
    /// The AEAD tag length (16).
    pub fn tag_len(self) -> usize {
        16
    }
    /// The TLS cipher suite code point.
    pub fn code(self) -> u16 {
        match self {
            Suite::Aes128GcmSha256 => 0x1301,
            Suite::Aes256GcmSha384 => 0x1302,
            Suite::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }
}

/// A traffic secret handed to the QUIC stack. It is wiped when dropped; the stack derives packet keys from it with
/// `secrets::PacketKeys::derive`.
pub struct TrafficSecret {
    pub(crate) bytes: Secret,
}

impl TrafficSecret {
    pub(crate) fn new(b: &Secret) -> Self {
        TrafficSecret { bytes: b.clone() }
    }
    /// A secret from raw bytes (32 or 48), e.g. to derive keys from a secret stored by the stack.
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        (b.len() == 32 || b.len() == 48).then(|| TrafficSecret { bytes: Secret::from_slice(b) })
    }
    /// The secret's raw bytes (32 bytes for SHA-256 suites, 48 for SHA-384). Treat them as sensitive and do not log them.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl std::fmt::Debug for TrafficSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TrafficSecret(<{} bytes>)", self.bytes.len())
    }
}

/// An event for the QUIC stack, in the order it must act on them.
#[derive(Debug)]
pub enum Event {
    /// A new traffic secret: install keys for `level` in `direction`. The write secret of a level is always reported before any
    /// handshake data for that level can be sent; the stack takes outgoing data from `take_handshake_data` after each call.
    Secret {
        /// The encryption level the keys are for.
        level: Level,
        /// Whether the keys remove protection from incoming packets ([`Direction::Read`]) or protect outgoing ones ([`Direction::Write`]).
        direction: Direction,
        /// The AEAD and hash to derive the packet keys with.
        suite: Suite,
        /// The traffic secret; derive packet keys from it with `secrets::PacketKeys::derive`.
        secret: TrafficSecret,
    },
    /// The handshake is complete on our side (RFC 9001 section 4.1.1): the peer's Finished was verified (server: the client's).
    HandshakeComplete,
    /// Client: the server did not accept the 0-RTT data (RFC 9001 section 4.6.2). Discard the keys of the 0-RTT level and send
    /// everything that was sent in 0-RTT packets again at 1-RTT.
    EarlyDataRejected,
}

/// A fatal TLS alert to carry in a CONNECTION_CLOSE frame: the QUIC error code is `0x0100 + alert` (RFC 9001 section 4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert(pub u8);

impl Alert {
    /// The QUIC transport error code to put in the CONNECTION_CLOSE frame: 0x0100 plus the alert number.
    pub fn quic_error_code(self) -> u64 {
        0x0100 + u64::from(self.0)
    }
}
