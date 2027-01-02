//! FerroTLS's TLS 1.3 stack (with a small, secure TLS 1.2 compatibility subset, see docs/TLS12.md), written from the RFCs with no third-party code (see docs/STATUS.md for what is and is not
//! implemented, and docs/SUPPORT_MATRIX.md for platforms).
//!
//! Nothing here is security-reviewed or audited. Cryptography is validated against published test vectors and
//! differential tests, not proven correct or constant-time (see SECURITY.md and docs/STATUS.md).

// The primitives (hashes, AEADs, curves, ML-KEM, HPKE, RNG) live in the FerroCrypto crate and are re-exported here.
pub use ferrocrypto::primitives::{aead, chacha20, ctmark, ed25519, field25519, hashalg, hkdf, hmac, hpke, mlkem, poly1305, random, sha256, sha3, sha512, util, x25519, x448};

pub mod cert;
pub mod dc;
pub mod conn;
pub mod engine;
pub(crate) mod quicio;
pub mod handshake;
pub mod ffdhe;
pub mod deflate;
pub mod inflate;
pub mod kx;
pub mod hs12;
pub mod key;
pub mod keylog;
mod layer;
pub mod keysched;
pub mod pem;
pub mod record;
pub mod sysroots;
pub mod ech;
pub(crate) mod pha;
pub mod cookie;
pub mod ticket;
pub mod tls12;
pub mod x509;
