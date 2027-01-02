//! The QUIC TLS 1.3 hook (RFC 9001): the TLS handshake of a QUIC connection, with no QUIC transport in it.
//!
//! FerroTLS does not implement QUIC packets, loss recovery or streams. A QUIC stack (FerroNP or any other) drives
//! [`QuicTls`]: it passes the handshake bytes of CRYPTO frames in per encryption level, takes the handshake bytes to send
//! out per level, and acts on [`Event`]s (traffic secrets to install, handshake complete). [`secrets`] derives packet keys
//! from those secrets. Ordinary TLS users never touch this module and do not depend on it.
//!
//! Status: Implemented, Test-verified in memory, Interoperability-verified against Go `crypto/tls` `QUICConn` (see
//! docs/quic-integration.md for the exact scope and limits). Not Security-reviewed.

pub mod events;
pub mod handshake;
pub mod hook;
pub mod secrets;
pub mod transport_parameters;

pub use secrets::Version;
pub use events::{Alert, Direction, Event, Level, Suite, TrafficSecret};
pub use hook::QuicTls;
