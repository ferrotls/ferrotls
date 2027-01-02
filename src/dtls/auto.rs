//! One front door for DTLS 1.2 and 1.3 (Step 70).
//!
//! **Server**: [`AutoListener`] looks at the first ClientHello of a peer. A hello that offers DTLS 1.3 in `supported_versions` goes to the
//! DTLS 1.3 listener (HelloRetryRequest with a stateless cookie), any other well-formed hello to the DTLS 1.2 listener (HelloVerifyRequest).
//! Sessions of the 1.2 side mark their ServerHello.random with the RFC 8446 section 4.1.3 downgrade sentinel, because this server could have
//! spoken 1.3: a client that offered 1.3 and sees the sentinel aborts, so an attacker cannot talk a 1.3-capable client down to 1.2.
//!
//! **Client**: [`AutoClient::new`] runs the version the caller names. There is deliberately **no** "try 1.3, fall back to 1.2 when it fails":
//! a failure can be forged by anyone on the path, which would make the fallback a downgrade lever. What exists instead is
//! [`AutoClient::new_dual`]: one ClientHello that offers both versions, so the *server* decides; a server that answers in 1.2 although it
//! could have spoken 1.3 shows the sentinel above and is refused. A peer known to speak only 1.2 is also reached by naming `DtlsVersion::V12`.

use super::client::DtlsClient;
use super::client13::Dtls13Client;
use super::core::{DtlsError, Timing};
use super::rec13::{self, Rec};
use super::server::{Accept, DtlsServer, Listener};
use super::server13::{Accept13, Dtls13Server, Listener13};
use super::srtp::{DtlsOptions, SrtpKeys, SrtpProfile};
use super::frag;
use crate::api::{ClientConfig, PeerName, ServerConfig};
use crate::tls::handshake::{self as hs, ext, msg};
use std::sync::Arc;
use std::time::Instant;

/// The DTLS protocol version of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DtlsVersion {
    /// DTLS 1.2 (RFC 6347).
    V12,
    /// DTLS 1.3 (RFC 9147).
    V13,
}

/// Does this datagram carry an unfragmented (or first fragment of a) ClientHello that offers DTLS 1.3? `None`: not a usable ClientHello at all.
pub fn offers_dtls13(datagram: &[u8]) -> Option<bool> {
    let Some((Rec::Plain(p), _)) = rec13::next(datagram, 0) else { return None };
    if p.epoch != 0 || p.ty != super::record::CT_HANDSHAKE {
        return None;
    }
    let f = frag::parse_fragments(p.body).into_iter().next()?;
    if f.ty != msg::CLIENT_HELLO {
        return None;
    }
    if f.off != 0 {
        // a later piece of a first ClientHello: only the DTLS 1.3 listener collects those (and drops the hello if it does not offer 1.3)
        return (f.msg_seq == 0).then_some(true);
    }
    if f.data.len() != f.len {
        // the first fragment of a long ClientHello (the second hello of a hybrid key exchange): the versions come first
        let p = super::server13::client_hello_prefix(f.data)?;
        return Some(p.versions.contains(&0xfefc));
    }
    let mut r = hs::Rd(f.data);
    r.u16().ok()?; // legacy_version
    r.take(32).ok()?; // random
    r.vec8().ok()?; // session id
    r.vec8().ok()?; // cookie
    r.vec16().ok()?; // cipher suites
    r.vec8().ok()?; // compression
    let exts = hs::parse_extensions(r.vec16().ok()?).ok()?;
    let Some(sv) = hs::find(&exts, ext::SUPPORTED_VERSIONS) else { return Some(false) };
    let mut v = hs::Rd(sv);
    let list = v.vec8().ok()?;
    Some(list.chunks_exact(2).any(|c| c == [0xfe, 0xfc]))
}

/// What [`AutoListener::accept`] decided about a datagram from a peer.
pub enum AutoAccept {
    /// Send this datagram back (HelloRetryRequest or HelloVerifyRequest); no state was kept.
    Reply(Vec<u8>),
    /// A ClientHello with a valid cookie: the session, which has already consumed the datagram.
    Session(Box<AutoServer>),
    /// Not a usable ClientHello: drop it.
    Ignore,
}

/// A listener that serves DTLS 1.2 and DTLS 1.3 clients on one port.
///
/// Sans-IO: pass the first datagrams of each peer to [`accept`](AutoListener::accept) and keep the sessions it returns in a map of your own,
/// keyed by the peer address. Sessions it returns are [`AutoServer`]s; datagrams of an existing peer go straight to its session.
pub struct AutoListener {
    v13: Listener13,
    v12: Listener,
}

impl AutoListener {
    /// A listener for `config`. `now` is the caller's current time (cookie secrets rotate as time passes).
    /// Returns `DtlsError::Internal` if the random generator fails.
    pub fn new(config: &ServerConfig, now: Instant) -> Result<AutoListener, DtlsError> {
        let mut v12 = Listener::new(config, now)?;
        v12.mark_downgrade();
        Ok(AutoListener { v13: Listener13::new(config, now)?, v12 })
    }

    /// DTLS-SRTP and fingerprint options for the sessions of both versions.
    pub fn set_options(&mut self, opts: DtlsOptions) {
        self.v13.set_options(opts.clone());
        self.v12.set_options(opts);
    }

    /// As [`Listener13::accept`] and [`Listener::accept`]: `peer` identifies the sender, the caller keeps the map from peer to session.
    pub fn accept(&self, peer: &[u8], datagram: &[u8], now: Instant) -> AutoAccept {
        // a protected DTLS 1.3 record (unified header) from a sender with a hello in pieces pending: 0-RTT data that came early, kept for its session
        if datagram.first().is_some_and(|b| b & 0xe0 == 0x20) {
            return match self.v13.accept(peer, datagram, now) {
                Accept13::Session(s) => AutoAccept::Session(Box::new(AutoServer::V13(s))),
                _ => AutoAccept::Ignore,
            };
        }
        match offers_dtls13(datagram) {
            None => AutoAccept::Ignore,
            Some(true) => match self.v13.accept(peer, datagram, now) {
                Accept13::Reply(r) => AutoAccept::Reply(r),
                Accept13::Session(s) => AutoAccept::Session(Box::new(AutoServer::V13(s))),
                Accept13::Ignore => AutoAccept::Ignore,
            },
            Some(false) => match self.v12.accept(peer, datagram, now) {
                Accept::Reply(r) => AutoAccept::Reply(r),
                Accept::Session(s) => AutoAccept::Session(Box::new(AutoServer::V12(*s))),
                Accept::Ignore => AutoAccept::Ignore,
            },
        }
    }
}

macro_rules! forward {
    ($($(#[$m:meta])* $kind:ident fn $name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)?;)*) => {
        $(forward!(@one [$(#[$m])*] $kind $name ($($arg: $ty),*) $(-> $ret)?);)*
    };
    (@one [$(#[$m:meta])*] mut $name:ident ($($arg:ident: $ty:ty),*) $(-> $ret:ty)?) => {
        $(#[$m])*
        pub fn $name(&mut self $(, $arg: $ty)*) $(-> $ret)? {
            match self { Self::V12(x) => x.$name($($arg),*), Self::V13(x) => x.$name($($arg),*) }
        }
    };
    (@one [$(#[$m:meta])*] ref $name:ident ($($arg:ident: $ty:ty),*) $(-> $ret:ty)?) => {
        $(#[$m])*
        pub fn $name(&self $(, $arg: $ty)*) $(-> $ret)? {
            match self { Self::V12(x) => x.$name($($arg),*), Self::V13(x) => x.$name($($arg),*) }
        }
    };
}

/// A server session of either version.
pub enum AutoServer {
    /// The client chose DTLS 1.2.
    V12(DtlsServer),
    /// The client chose DTLS 1.3 (boxed only to keep the enum small).
    V13(Box<Dtls13Server>),
}

impl AutoServer {
    /// The protocol version this session runs.
    pub fn version(&self) -> DtlsVersion {
        match self {
            AutoServer::V12(_) => DtlsVersion::V12,
            AutoServer::V13(_) => DtlsVersion::V13,
        }
    }
    /// Whether the external PSK was taken without a key exchange (`psk_ke`, DTLS 1.3 only).
    pub fn psk_ke(&self) -> bool {
        match self {
            AutoServer::V12(_) => false,
            AutoServer::V13(s) => s.psk_ke(),
        }
    }
    /// The identity of the external PSK that authenticated the client (DTLS 1.3 only).
    pub fn psk_identity(&self) -> Option<&[u8]> {
        match self {
            AutoServer::V12(_) => None,
            AutoServer::V13(s) => s.psk_identity(),
        }
    }
    /// KeyUpdate exists in DTLS 1.3 only.
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), DtlsError> {
        match self {
            AutoServer::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no KeyUpdate")),
            AutoServer::V13(s) => s.key_update(request_peer),
        }
    }
    /// Asks the client for a certificate after the handshake (DTLS 1.3 only; see `Dtls13Server::request_client_auth`).
    pub fn request_client_auth(&mut self) -> Result<(), DtlsError> {
        match self {
            AutoServer::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no post-handshake client authentication")),
            AutoServer::V13(s) => s.request_client_auth(),
        }
    }
    /// Where post-handshake client authentication stands (`None` for DTLS 1.2).
    pub fn post_auth_state(&self) -> super::PostAuthState {
        match self {
            AutoServer::V12(_) => super::PostAuthState::None,
            AutoServer::V13(s) => s.post_auth_state(),
        }
    }
    /// Connection ID updates (RFC 9147 section 9) exist in DTLS 1.3 only.
    pub fn request_connection_ids(&mut self, num: u8) -> Result<(), DtlsError> {
        match self {
            AutoServer::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no connection ID updates")),
            AutoServer::V13(x) => x.request_connection_ids(num),
        }
    }
    /// Issues fresh connection IDs for the peer (DTLS 1.3 only; see [`Dtls13Client::provide_connection_ids`]). Fails on DTLS 1.2.
    pub fn provide_connection_ids(&mut self, count: usize, immediate: bool) -> Result<(), DtlsError> {
        match self {
            AutoServer::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no connection ID updates")),
            AutoServer::V13(x) => x.provide_connection_ids(count, immediate),
        }
    }
    /// How many of the connection IDs we issued have been retired (DTLS 1.3; 0 on DTLS 1.2).
    pub fn retired_connection_ids(&self) -> usize {
        match self {
            AutoServer::V12(_) => 0,
            AutoServer::V13(x) => x.retired_connection_ids(),
        }
    }
    /// How many spare connection IDs of the peer are available (0 on DTLS 1.2).
    pub fn spare_connection_ids(&self) -> usize {
        match self {
            AutoServer::V12(_) => 0,
            AutoServer::V13(x) => x.spare_connection_ids(),
        }
    }
    /// Switches to the peer's next spare connection ID (DTLS 1.3 only); `false` when none is left or on DTLS 1.2.
    pub fn use_next_connection_id(&mut self) -> bool {
        match self {
            AutoServer::V12(_) => false,
            AutoServer::V13(x) => x.use_next_connection_id(),
        }
    }
    /// 0-RTT data the client sent with its ClientHello and this server accepted, one datagram at a time (DTLS 1.3; always `None` on DTLS 1.2).
    /// REPLAYABLE: see `ServerConfig::with_early_data`.
    pub fn read_early(&mut self) -> Option<Vec<u8>> {
        match self {
            AutoServer::V12(_) => None,
            AutoServer::V13(x) => x.read_early(),
        }
    }
    /// Whether this server accepted early data on this connection (DTLS 1.3 only).
    pub fn early_data_accepted(&self) -> bool {
        match self {
            AutoServer::V12(_) => false,
            AutoServer::V13(x) => x.early_data_accepted(),
        }
    }
    /// Every connection ID we accept (DTLS 1.2: the one negotiated, if any).
    pub fn connection_ids(&self) -> Vec<&[u8]> {
        match self {
            AutoServer::V12(x) => x.connection_id().into_iter().collect(),
            AutoServer::V13(x) => x.connection_ids(),
        }
    }
    forward! {
        /// Sets the largest datagram this session builds, in bytes (clamped to 256..=65000; default 1200).
        /// Handshake messages are split to fit it; an application write that does not fit fails with `DtlsError::TooLarge`. Affects datagrams built after the call.
        mut fn set_mtu(mtu: usize);
        /// Sets the retransmission timing (see [`Timing`]); the default is 1 s first wait, doubling up to 60 s, 7 retransmissions.
        mut fn set_timing(t: Timing);
        /// Feeds one received datagram to the session; `now` is the caller's current time.
        /// The datagram may hold several records. Records that fail to authenticate or repeat an earlier one are dropped silently. An error is fatal: the session is finished (a fatal alert, if one was queued, is still available from `poll_transmit`). Call `poll_transmit` after every call.
        mut fn handle_datagram(data: &[u8], now: Instant) -> Result<(), DtlsError>;
        /// Tells the session that time has advanced to `now` (call it when the time from `poll_timeout` is reached).
        /// If the retransmission deadline has passed, the last flight is queued again for `poll_transmit`; before the deadline it does nothing. Returns `DtlsError::Timeout` (and the session fails) once the retransmission limit in [`Timing`] is used up.
        mut fn handle_timeout(now: Instant) -> Result<(), DtlsError>;
        /// Takes the next datagram to send to the peer, or `None` when nothing is waiting.
        /// Call it in a loop until it returns `None` after every `handle_datagram`, `handle_timeout`, `write` and `close`.
        mut fn poll_transmit() -> Option<Vec<u8>>;
        /// The time at which `handle_timeout` should next be called, or `None` when no retransmission timer is running.
        ref fn poll_timeout() -> Option<Instant>;
        /// The fatal error that ended this session, or `None` while it is healthy.
        ref fn error() -> Option<&DtlsError>;
        /// `true` from the start until the handshake finishes or the session fails.
        ref fn is_handshaking() -> bool;
        /// Sends one application-data message: it becomes exactly one datagram, queued for `poll_transmit`.
        /// Fails with `DtlsError::NotConnected` before the handshake is finished, `DtlsError::Closed` after `close`, `DtlsError::TooLarge` when the message plus record overhead exceeds the MTU (DTLS never splits application data), or the session's earlier fatal error.
        mut fn write(data: &[u8]) -> Result<(), DtlsError>;
        /// Takes the next received application-data message (one datagram's payload), or `None` when none is waiting.
        mut fn read() -> Option<Vec<u8>>;
        /// Starts an orderly close: queues a `close_notify` alert for `poll_transmit` (only if the handshake had finished) and makes later `write` calls fail with `DtlsError::Closed`. It does not wait for the peer.
        mut fn close();
        /// `true` once the peer's `close_notify` alert has been received.
        ref fn peer_closed() -> bool;
        /// The IANA code of the negotiated cipher suite, or `None` before the handshake finishes.
        ref fn cipher_suite() -> Option<u16>;
        /// The IANA code of the negotiated key-exchange group, or `None` before the handshake finishes.
        ref fn key_exchange_group() -> Option<u16>;
        /// The protocol name of the finished handshake, `"DTLS 1.2"` or `"DTLS 1.3"`; `None` before it finishes.
        ref fn protocol() -> Option<&'static str>;
        /// Whether this connection resumed an earlier session from a ticket (always `false` on DTLS 1.2).
        ref fn resumed() -> bool;
        /// The connection ID (RFC 9146) the peer must put in the records it sends to us, or `None` when none was negotiated.
        ref fn connection_id() -> Option<&[u8]>;
        /// The connection ID we put in the records we send, or `None` when none was negotiated.
        ref fn peer_connection_id() -> Option<&[u8]>;
        /// The application protocol (ALPN) both sides agreed on, as bytes, or `None` if none was negotiated or the handshake is unfinished.
        ref fn alpn() -> Option<&[u8]>;
        /// For a client: the name it connected to. For a server: the name (SNI) the client asked for, if any. `None` before the handshake finishes.
        ref fn server_name() -> Option<&str>;
        /// The peer's certificate chain, each entry one DER-encoded certificate (leaf first); empty when the peer sent none or the handshake is unfinished.
        ref fn peer_certificates() -> &[Vec<u8>];
        /// The DTLS-SRTP profile agreed with the peer, or `None` when none was offered or agreed (or the handshake is unfinished).
        ref fn srtp_profile() -> Option<SrtpProfile>;
        /// The DTLS-SRTP keys (RFC 5764 section 4.2) once the handshake has finished and a profile was agreed; `None` otherwise.
        ref fn srtp_keys() -> Option<SrtpKeys>;
        /// Derives `out.len()` bytes of keying material from the finished handshake for the given `label` and optional `context` (a TLS exporter, RFC 5705 / RFC 8446 section 7.5).
        /// Both peers get the same bytes for the same inputs. Fails with `DtlsError::NotConnected` before the handshake finishes and `DtlsError::Config` for a label, context or length that is not allowed.
        ref fn export_keying_material(label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), DtlsError>;
    }
}

/// A client session of the version the caller chose.
pub enum AutoClient {
    /// Running DTLS 1.2.
    V12(DtlsClient),
    /// Running DTLS 1.3 (boxed only to keep the enum small).
    V13(Box<Dtls13Client>),
}

impl AutoClient {
    /// A client that runs exactly the given `version` (see the module docs: there is no automatic fallback). The first ClientHello is queued for
    /// `poll_transmit`; `opts` are the [`DtlsOptions`].
    pub fn new(version: DtlsVersion, config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions) -> Result<AutoClient, DtlsError> {
        Ok(match version {
            DtlsVersion::V12 => AutoClient::V12(DtlsClient::new_with(config, name, now, opts)?),
            DtlsVersion::V13 => AutoClient::V13(Box::new(Dtls13Client::new_with(config, name, now, opts)?)),
        })
    }
    /// The protocol version this session runs.
    pub fn version(&self) -> DtlsVersion {
        match self {
            AutoClient::V12(_) => DtlsVersion::V12,
            AutoClient::V13(_) => DtlsVersion::V13,
        }
    }
    /// A client that offers DTLS 1.3 and DTLS 1.2 in one ClientHello. It is a DTLS 1.3 client (`version()` says so) until a server answers in
    /// DTLS 1.2; then the same handshake goes on as DTLS 1.2 with the same ClientHello, and `version()` says V12. A server that also speaks
    /// DTLS 1.3 and still answers in 1.2 (downgrade sentinel in its random) is refused. No 0-RTT, and the 1.2 side asks for no OCSP staple.
    pub fn new_dual(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions) -> Result<AutoClient, DtlsError> {
        Ok(AutoClient::V13(Box::new(Dtls13Client::new_dual(config, name, now, opts)?)))
    }
    /// Feeds one received datagram to the session (see [`DtlsClient::handle_datagram`]). For a client from `new_dual`, this is also where a
    /// DTLS 1.2 answer switches the session to DTLS 1.2.
    pub fn handle_datagram(&mut self, data: &[u8], now: Instant) -> Result<(), DtlsError> {
        if let AutoClient::V13(c) = self {
            if c.fallback_pending() && super::client13::answers_in_dtls12(data) {
                if let Some(f) = c.take_fallback() {
                    let mut n = DtlsClient::from_dual(f, now)?;
                    let r = n.handle_datagram(data, now);
                    *self = AutoClient::V12(n);
                    return r;
                }
            }
        }
        match self {
            AutoClient::V12(x) => x.handle_datagram(data, now),
            AutoClient::V13(x) => x.handle_datagram(data, now),
        }
    }
    /// A DTLS 1.3 client that sends `early` as 0-RTT data with its ClientHello when a ticket from an earlier connection allows it
    /// (see `Dtls13Client::new_with_early_data`; early data is replayable). DTLS 1.2 has no 0-RTT, so there is no version argument.
    pub fn new_with_early_data(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions, early: &[u8]) -> Result<AutoClient, DtlsError> {
        Ok(AutoClient::V13(Box::new(Dtls13Client::new_with_early_data(config, name, now, opts, early)?)))
    }
    /// Whether early data went out with the ClientHello.
    pub fn early_data_offered(&self) -> bool {
        match self {
            AutoClient::V12(_) => false,
            AutoClient::V13(x) => x.early_data_offered(),
        }
    }
    /// `Some(true)` accepted, `Some(false)` refused (send it again with `write`), `None` unknown yet (or DTLS 1.2).
    pub fn early_data_accepted(&self) -> Option<bool> {
        match self {
            AutoClient::V12(_) => None,
            AutoClient::V13(x) => x.early_data_accepted(),
        }
    }
    /// Whether the external PSK was taken without a key exchange (`psk_ke`, DTLS 1.3 only).
    pub fn psk_ke(&self) -> bool {
        match self {
            AutoClient::V12(_) => false,
            AutoClient::V13(c) => c.psk_ke(),
        }
    }
    /// Whether the server took our external PSK (DTLS 1.3 only); no certificates were exchanged then.
    pub fn used_external_psk(&self) -> bool {
        match self {
            AutoClient::V12(_) => false,
            AutoClient::V13(c) => c.used_external_psk(),
        }
    }
    /// KeyUpdate exists in DTLS 1.3 only.
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), DtlsError> {
        match self {
            AutoClient::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no KeyUpdate")),
            AutoClient::V13(c) => c.key_update(request_peer),
        }
    }
    /// Connection ID updates (RFC 9147 section 9) exist in DTLS 1.3 only.
    pub fn request_connection_ids(&mut self, num: u8) -> Result<(), DtlsError> {
        match self {
            AutoClient::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no connection ID updates")),
            AutoClient::V13(x) => x.request_connection_ids(num),
        }
    }
    /// Issues fresh connection IDs for the peer (DTLS 1.3 only; see [`Dtls13Client::provide_connection_ids`]). Fails on DTLS 1.2.
    pub fn provide_connection_ids(&mut self, count: usize, immediate: bool) -> Result<(), DtlsError> {
        match self {
            AutoClient::V12(_) => Err(DtlsError::Incompatible("DTLS 1.2 has no connection ID updates")),
            AutoClient::V13(x) => x.provide_connection_ids(count, immediate),
        }
    }
    /// How many of the connection IDs we issued have been retired (DTLS 1.3; 0 on DTLS 1.2).
    pub fn retired_connection_ids(&self) -> usize {
        match self {
            AutoClient::V12(_) => 0,
            AutoClient::V13(x) => x.retired_connection_ids(),
        }
    }
    /// How many spare connection IDs of the peer are available (0 on DTLS 1.2).
    pub fn spare_connection_ids(&self) -> usize {
        match self {
            AutoClient::V12(_) => 0,
            AutoClient::V13(x) => x.spare_connection_ids(),
        }
    }
    /// Switches to the peer's next spare connection ID (DTLS 1.3 only); `false` when none is left or on DTLS 1.2.
    pub fn use_next_connection_id(&mut self) -> bool {
        match self {
            AutoClient::V12(_) => false,
            AutoClient::V13(x) => x.use_next_connection_id(),
        }
    }
    /// Every connection ID we accept (DTLS 1.2: the one negotiated, if any).
    pub fn connection_ids(&self) -> Vec<&[u8]> {
        match self {
            AutoClient::V12(x) => x.connection_id().into_iter().collect(),
            AutoClient::V13(x) => x.connection_ids(),
        }
    }
    forward! {
        /// Sets the largest datagram this session builds, in bytes (clamped to 256..=65000; default 1200).
        /// Handshake messages are split to fit it; an application write that does not fit fails with `DtlsError::TooLarge`. Affects datagrams built after the call.
        mut fn set_mtu(mtu: usize);
        /// Sets the retransmission timing (see [`Timing`]); the default is 1 s first wait, doubling up to 60 s, 7 retransmissions.
        mut fn set_timing(t: Timing);
        /// Tells the session that time has advanced to `now` (call it when the time from `poll_timeout` is reached).
        /// If the retransmission deadline has passed, the last flight is queued again for `poll_transmit`; before the deadline it does nothing. Returns `DtlsError::Timeout` (and the session fails) once the retransmission limit in [`Timing`] is used up.
        mut fn handle_timeout(now: Instant) -> Result<(), DtlsError>;
        /// Takes the next datagram to send to the peer, or `None` when nothing is waiting.
        /// Call it in a loop until it returns `None` after every `handle_datagram`, `handle_timeout`, `write` and `close`.
        mut fn poll_transmit() -> Option<Vec<u8>>;
        /// The time at which `handle_timeout` should next be called, or `None` when no retransmission timer is running.
        ref fn poll_timeout() -> Option<Instant>;
        /// The fatal error that ended this session, or `None` while it is healthy.
        ref fn error() -> Option<&DtlsError>;
        /// `true` from the start until the handshake finishes or the session fails.
        ref fn is_handshaking() -> bool;
        /// Sends one application-data message: it becomes exactly one datagram, queued for `poll_transmit`.
        /// Fails with `DtlsError::NotConnected` before the handshake is finished, `DtlsError::Closed` after `close`, `DtlsError::TooLarge` when the message plus record overhead exceeds the MTU (DTLS never splits application data), or the session's earlier fatal error.
        mut fn write(data: &[u8]) -> Result<(), DtlsError>;
        /// Takes the next received application-data message (one datagram's payload), or `None` when none is waiting.
        mut fn read() -> Option<Vec<u8>>;
        /// Starts an orderly close: queues a `close_notify` alert for `poll_transmit` (only if the handshake had finished) and makes later `write` calls fail with `DtlsError::Closed`. It does not wait for the peer.
        mut fn close();
        /// `true` once the peer's `close_notify` alert has been received.
        ref fn peer_closed() -> bool;
        /// The IANA code of the negotiated cipher suite, or `None` before the handshake finishes.
        ref fn cipher_suite() -> Option<u16>;
        /// The IANA code of the negotiated key-exchange group, or `None` before the handshake finishes.
        ref fn key_exchange_group() -> Option<u16>;
        /// The protocol name of the finished handshake, `"DTLS 1.2"` or `"DTLS 1.3"`; `None` before it finishes.
        ref fn protocol() -> Option<&'static str>;
        /// Whether this connection resumed an earlier session from a ticket (always `false` on DTLS 1.2).
        ref fn resumed() -> bool;
        /// The connection ID (RFC 9146) the peer must put in the records it sends to us, or `None` when none was negotiated.
        ref fn connection_id() -> Option<&[u8]>;
        /// The connection ID we put in the records we send, or `None` when none was negotiated.
        ref fn peer_connection_id() -> Option<&[u8]>;
        /// The application protocol (ALPN) both sides agreed on, as bytes, or `None` if none was negotiated or the handshake is unfinished.
        ref fn alpn() -> Option<&[u8]>;
        /// For a client: the name it connected to. For a server: the name (SNI) the client asked for, if any. `None` before the handshake finishes.
        ref fn server_name() -> Option<&str>;
        /// The peer's certificate chain, each entry one DER-encoded certificate (leaf first); empty when the peer sent none or the handshake is unfinished.
        ref fn peer_certificates() -> &[Vec<u8>];
        /// The DTLS-SRTP profile agreed with the peer, or `None` when none was offered or agreed (or the handshake is unfinished).
        ref fn srtp_profile() -> Option<SrtpProfile>;
        /// The DTLS-SRTP keys (RFC 5764 section 4.2) once the handshake has finished and a profile was agreed; `None` otherwise.
        ref fn srtp_keys() -> Option<SrtpKeys>;
        /// Derives `out.len()` bytes of keying material from the finished handshake for the given `label` and optional `context` (a TLS exporter, RFC 5705 / RFC 8446 section 7.5).
        /// Both peers get the same bytes for the same inputs. Fails with `DtlsError::NotConnected` before the handshake finishes and `DtlsError::Config` for a label, context or length that is not allowed.
        ref fn export_keying_material(label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), DtlsError>;
    }
}
