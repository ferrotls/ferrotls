//! `QuicTls`: one connection's TLS 1.3 handshake as seen from a QUIC stack.
//!
//! Calling pattern:
//! ```text
//! let mut tls = QuicTls::client(params, my_transport_parameters)?;   // or QuicTls::server(..)
//! loop {
//!     tls.advance()?;                                   // run the handshake as far as the input allows
//!     while let Some(ev) = tls.poll_event() { /* Event::Secret: install keys; Event::HandshakeComplete */ }
//!     for (level, bytes) in tls.take_handshake_data() { /* put into CRYPTO frames at `level` */ }
//!     if tls.is_complete() { break; }
//!     tls.read_handshake(level, bytes_from_crypto_frames)?;   // in order, per level
//! }
//! ```
//! On an error, `alert()` gives the TLS alert for the CONNECTION_CLOSE frame (`Alert::quic_error_code`).

use super::events::{Alert, Event, Level};
use super::handshake::{ClientParams, ServerParams};
use super::transport_parameters;
use crate::api::{map_err, verify_config, Error};
use crate::tls::quicio::QuicCore;
use std::sync::Arc;

/// One QUIC connection's TLS 1.3 handshake state, for either the client or the server side.
///
/// The QUIC stack feeds in CRYPTO-frame bytes with [`read_handshake`](QuicTls::read_handshake), runs [`advance`](QuicTls::advance),
/// then collects [`Event`]s with [`poll_event`](QuicTls::poll_event) and outgoing bytes with
/// [`take_handshake_data`](QuicTls::take_handshake_data). It does no network I/O.
pub struct QuicTls {
    core: QuicCore,
    server: bool,
}

impl QuicTls {
    /// A client. `transport_parameters` is the encoded body of our quic_transport_parameters (RFC 9000 section 18), carried
    /// opaquely.
    pub fn client(params: ClientParams, transport_parameters: Vec<u8>) -> Result<QuicTls, Error> {
        check_tp(&transport_parameters)?;
        let mut v = verify_config(&params.config, &params.server_name, None, false);
        v.quic_early = params.early_data;
        Ok(QuicTls { core: QuicCore::client(Arc::new(v), transport_parameters).map_err(map_err)?, server: false })
    }

    /// Starts a server handshake from `params`. `transport_parameters` is our encoded quic_transport_parameters, carried
    /// opaquely; it is rejected if longer than [`MAX_LEN`](super::transport_parameters::MAX_LEN).
    pub fn server(params: ServerParams, transport_parameters: Vec<u8>) -> Result<QuicTls, Error> {
        check_tp(&transport_parameters)?;
        Ok(QuicTls { core: QuicCore::server(params.config.shared_inner(), transport_parameters).map_err(map_err)?, server: true })
    }

    /// Handshake bytes received in CRYPTO frames at `level`, in order and without gaps. A level that has already ended is a
    /// protocol error (RFC 9001 section 4.1.3).
    pub fn read_handshake(&mut self, level: Level, data: &[u8]) -> Result<(), Error> {
        self.core.provide(level, data).map_err(map_err)
    }

    /// Runs the handshake with what has been provided. After an error the connection is dead: close it with `alert()`.
    pub fn advance(&mut self) -> Result<(), Error> {
        self.core.advance().map_err(map_err)
    }

    /// The handshake bytes to send, with the level to send each at. The first call on a client yields the ClientHello.
    pub fn take_handshake_data(&mut self) -> Vec<(Level, Vec<u8>)> {
        self.core.take_out()
    }

    /// The next event for the QUIC stack, in order.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.core.poll_event()
    }

    /// True once the handshake has finished successfully (it is not still running and has not failed).
    pub fn is_complete(&self) -> bool {
        !self.core.is_handshaking() && !self.core.is_failed()
    }

    /// True if the handshake has failed. The connection is then unusable; see [`alert`](QuicTls::alert).
    pub fn is_failed(&self) -> bool {
        self.core.is_failed()
    }

    /// True for a server-side handshake, false for a client.
    pub fn is_server(&self) -> bool {
        self.server
    }

    /// The fatal alert to send (QUIC error `0x0100 + alert`), once the handshake has failed because of this endpoint's check.
    pub fn alert(&self) -> Option<Alert> {
        self.core.alert().map(Alert)
    }

    /// The peer's transport parameters (raw bytes), once its hello or EncryptedExtensions has been processed.
    pub fn peer_transport_parameters(&self) -> Option<Vec<u8>> {
        self.core.peer_transport_parameters()
    }

    /// The negotiated ALPN protocol (set at completion; always present over QUIC).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.core.info().and_then(|i| i.alpn_protocol())
    }

    /// The server name the client sent (server side) or asked for (client side).
    pub fn server_name(&self) -> Option<&str> {
        self.core.info().and_then(|i| i.server_name())
    }

    /// The peer's certificate chain, leaf first, DER (empty when the peer sent none).
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.core.info().map_or(&[], |i| i.peer_certificates())
    }

    /// Whether 0-RTT data was accepted (`None` until the handshake is complete). The client learns of a refusal earlier, from
    /// `Event::EarlyDataRejected`.
    pub fn early_data_accepted(&self) -> Option<bool> {
        self.core.info().map(|i| i.early_data_accepted())
    }

    /// Whether Encrypted Client Hello was accepted (`None` until the handshake is complete).
    pub fn ech_accepted(&self) -> Option<bool> {
        self.core.info().map(|i| i.ech_accepted())
    }

    /// Whether the server's certificate chain was sent compressed (RFC 8879) in this handshake.
    pub fn certificate_compressed(&self) -> bool {
        self.core.info().is_some_and(|i| i.certificate_compressed())
    }

    /// Whether the client's certificate chain was sent compressed (RFC 8879 section 4.1) in this handshake.
    pub fn client_certificate_compressed(&self) -> bool {
        self.core.info().is_some_and(|i| i.client_certificate_compressed())
    }

    /// Whether the connection was resumed with a ticket.
    pub fn resumed(&self) -> bool {
        self.core.info().is_some_and(|i| i.resumed())
    }

    /// TLS exporter (RFC 8446 section 7.5), available at completion.
    pub fn export_keying_material(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), Error> {
        match self.core.info() {
            Some(i) => i.export_keying_material(label, context, out).map_err(|_| Error::General("bad exporter label".into())),
            None => Err(Error::General("handshake not complete".into())),
        }
    }
}

fn check_tp(tp: &[u8]) -> Result<(), Error> {
    if tp.len() > transport_parameters::MAX_LEN {
        return Err(Error::General("transport parameters too long".into()));
    }
    Ok(())
}
