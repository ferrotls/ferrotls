//! DTLS (datagram TLS) for FerroTLS: `src/dtls`.
//!
//! Step 66: **DTLS 1.2** (RFC 6347) of the same secure subset the TLS 1.2 code accepts: ECDHE key exchange with an AEAD suite and the
//! extended master secret, certificate verification as for TLS, no renegotiation, no resumption, no CBC/MAC suites, no compression.
//! Step 68/69: **DTLS 1.3** (RFC 9147) with KeyUpdate. Step 70: `auto` serves both versions from one listener.
//!
//! The engine is sans-IO and has no clock of its own: the caller passes the current time (`Instant`) in and asks when the next timer
//! falls due. A datagram is whatever the transport delivered; a record that does not authenticate or that repeats an earlier one is
//! dropped silently, as RFC 6347 requires.
//!
//! ```text
//! let mut c = DtlsClient::new(config, name, Instant::now())?;
//! loop {
//!     while let Some(d) = c.poll_transmit() { socket.send(&d); }
//!     match c.poll_timeout() { Some(t) => socket.set_read_timeout(t - now), None => ... }
//!     on datagram: c.handle_datagram(&bytes, now)?;   on timeout: c.handle_timeout(now)?;
//! }
//! ```

#[doc(hidden)]
pub mod frag;
#[doc(hidden)]
pub mod record;
pub mod srtp;
mod core;
mod ks13;
mod core13;
mod client13;
mod server13;
#[doc(hidden)]
pub mod rec13;
mod client;
mod server;
pub mod auto;

pub use self::rec13::connection_id_of;
pub use self::auto::{AutoAccept, AutoClient, AutoListener, AutoServer, DtlsVersion};
pub use self::client::DtlsClient;
pub use self::client13::Dtls13Client;
pub use self::server13::{Accept13, Dtls13Server, Listener13, PostAuthState};
pub use self::core::{DtlsError, Timing};
pub use self::srtp::{DtlsOptions, Fingerprint, FingerprintAlg, SrtpKeys, SrtpProfile};
pub use self::server::{Accept, DtlsServer, Listener};
