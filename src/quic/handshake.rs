//! Handshake roles for the QUIC hook: what a client or a server needs besides the ordinary TLS configuration.

use crate::api::{ClientConfig, PeerName, ServerConfig};
use std::sync::Arc;

/// A QUIC TLS client: the ordinary client configuration (trust roots, ALPN, identity, ...) plus the server name. ALPN is
/// mandatory over QUIC, so the configuration must have been built with `with_alpn`. Certificates are always verified.
pub struct ClientParams {
    /// The ordinary client configuration, shared by reference count. It must have ALPN protocols set.
    pub config: Arc<ClientConfig>,
    /// The name of the server to connect to; the certificate is checked against it.
    pub server_name: PeerName<'static>,
    /// Offer 0-RTT when a ticket from an earlier connection allows it (RFC 9001 section 4.6). The stack must then only send
    /// 0-RTT packets with settings compatible with what it remembered for that ticket (RFC 9001 section 4.6.3). Off by default.
    pub early_data: bool,
}

/// A QUIC TLS server: the ordinary server configuration, which must have ALPN protocols.
pub struct ServerParams {
    /// The ordinary server configuration, shared by reference count. It must have ALPN protocols set.
    pub config: Arc<ServerConfig>,
}
