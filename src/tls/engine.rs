//! A sans-IO TLS 1.3 connection: it never touches a socket. The caller feeds it the bytes it received, asks it for the
//! bytes to send, and reads and writes application data; time and I/O stay entirely in the caller's hands (blocking
//! sockets, an async runtime, a test harness, a fuzzer).
//!
//! The blocking API (`connect`, `accept`, ...) runs this same engine over a socket (`conn::drive`), so there is one
//! implementation of the handshake. Status: Implemented; Test-verified through the blocking API's tests and
//! `tests/engine.rs`; Interoperability-verified through the blocking API against OpenSSL.
//!
//! ```text
//! let mut e = Engine::client(&config)?;
//! loop {
//!     e.process()?;                         // advance the handshake / decrypt what was fed
//!     socket.write_all(&e.take_output())?;  // alerts, handshake flights, encrypted records
//!     if !e.is_handshaking() { break; }
//!     let n = socket.read(&mut buf)?;
//!     if n == 0 { e.feed_eof() } else { e.feed(&buf[..n]) }
//! }
//! e.write(b"hello")?;                       // queues an encrypted record
//! ```

use super::conn::{
    client_future, lock, rec_err, server_future, verified_future, ClientConfig, ClientResumption, Established,
    HandshakeFuture, ServerConfig, SessionInfo, TlsError, VerifyConfig, Wire,
};
use super::handshake::{self as hs, alert, msg, HsBuf, HsError};
use super::keysched as ks;
use super::layer::{Rx, Tx};
use super::record::{ContentType, RecordError, MAX_PLAINTEXT};
use super::ticket::ClientTicket;
use super::util::zeroize;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Most consecutive post-handshake messages (KeyUpdate, tickets) accepted without application
/// data in between; protects against a peer forcing endless key rotations (cf. BoringSSL
/// kMaxKeyUpdates).
pub(super) const MAX_CONSECUTIVE_POST_HS: u8 = 32;
/// Empty application-data records tolerated in a row (BoringSSL allows 32 as well).
const MAX_CONSECUTIVE_EMPTY: u8 = 32;

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub(super) enum ReadState {
    Open,
    /// close_notify received: orderly end of stream.
    Closed,
    Failed,
}

/// Why a received record ended the connection.
pub(super) enum RecvError {
    /// We found a violation: send this alert and fail.
    Fatal(HsError),
    /// The peer sent a fatal alert.
    PeerAlert(u8),
    /// Anything else (no alert to send).
    Other(TlsError),
}

/// The receiving half of an established connection, shared by the blocking reader and the engine.
pub(super) struct RecvCore {
    pub(super) rx: Rx,
    hs: HsBuf,
    /// Post-handshake messages still allowed before the next application data record.
    post_hs_budget: u8,
    /// TLS 1.2: warning alerts (other than close_notify) still tolerated.
    warn_budget: u8,
    /// Consecutive empty application-data records: a flood of them is pure CPU burn.
    empty_run: u8,
    /// Client side with a ticket store: where NewSessionTickets go.
    resumption: Option<ClientResumption>,
    pub(super) plain: Vec<u8>,
    pub(super) pos: usize,
    pub(super) state: ReadState,
    /// QUIC (RFC 9001 section 6): KeyUpdate messages are not used.
    pub(super) quic: bool,
    /// Post-handshake client authentication, when negotiated (never over QUIC).
    pha: Option<super::pha::Pha>,
    /// Handshake messages the receiving side wants sent (answers to a post-handshake CertificateRequest); the owner of the sending half drains them.
    pub(super) out: Vec<Vec<u8>>,
    /// CertificateRequests received after the handshake: whoever owns the sending half answers them (the answer is keyed with its current secret).
    pub(super) requests: Vec<Vec<u8>>,
}

impl Drop for RecvCore {
    fn drop(&mut self) {
        zeroize(&mut self.plain);
    }
}

impl RecvCore {
    pub(super) fn new(rx: Rx, resumption: Option<ClientResumption>) -> RecvCore {
        RecvCore {
            rx,
            hs: HsBuf::new(),
            post_hs_budget: MAX_CONSECUTIVE_POST_HS,
            warn_budget: 8,
            empty_run: 0,
            resumption,
            plain: Vec::new(),
            pos: 0,
            state: ReadState::Open,
            quic: false,
            pha: None,
            out: Vec::new(),
            requests: Vec::new(),
        }
    }

    pub(super) fn with_pha(mut self, pha: Option<super::pha::Pha>) -> RecvCore {
        self.pha = pha;
        self
    }

    /// QUIC: post-handshake handshake-message bytes from a CRYPTO frame at the 1-RTT level.
    pub(super) fn on_quic_crypto(&mut self, data: &[u8]) -> Result<(), RecvError> {
        self.hs.push(data);
        self.post_hs_budget = MAX_CONSECUTIVE_POST_HS;
        self.post_handshake().map(|_| ())
    }

    /// Copies up to `out.len()` buffered plaintext bytes into `out` and wipes what was handed over.
    pub(super) fn take_plain(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        zeroize(&mut self.plain[self.pos..self.pos + n]);
        self.pos += n;
        n
    }

    fn push_plain(&mut self, data: Vec<u8>) {
        if self.pos >= self.plain.len() {
            zeroize(&mut self.plain);
            self.plain = data;
            self.pos = 0;
        } else {
            self.plain.extend_from_slice(&data);
        }
    }

    fn fatal(&mut self, alert: u8, reason: &'static str) -> RecvError {
        self.state = ReadState::Failed;
        RecvError::Fatal(HsError { alert, reason })
    }

    /// Opens and handles one record. Returns how many KeyUpdate replies the caller must send (peer asked for them).
    pub(super) fn on_record(&mut self, hdr: &[u8; 5], body: Vec<u8>) -> Result<u32, RecvError> {
        let (ty, data) = match self.rx.open_owned(hdr, body) {
            Ok(x) => x,
            Err(e) => {
                self.state = ReadState::Failed;
                return Err(match rec_err(e) {
                    TlsError::Protocol(p) => RecvError::Fatal(p),
                    other => RecvError::Other(other),
                });
            }
        };
        // RFC 8446 section 5.1: handshake messages MUST NOT be interleaved with other record types, so a half-received
        // post-handshake message (a fragmented KeyUpdate, say) followed by application data or an alert ends the connection
        // (found by tlsfuzzer test-tls13-keyupdate.py: "1/4 fragmented keyupdate msg, appdata between").
        if self.rx.is_v13() && ty != ContentType::Handshake && !self.hs.is_empty() {
            return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "a handshake message is interleaved with another record type"));
        }
        match ty {
            ContentType::ApplicationData => {
                if data.is_empty() {
                    // an empty record is no progress and carries nothing: bound how many may arrive in a row
                    self.empty_run += 1;
                    if self.empty_run > MAX_CONSECUTIVE_EMPTY {
                        return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "too many consecutive empty records"));
                    }
                } else {
                    // an empty record must not refill the budget for key-update floods
                    self.empty_run = 0;
                    self.post_hs_budget = MAX_CONSECUTIVE_POST_HS;
                }
                self.push_plain(data);
                Ok(0)
            }
            ContentType::Alert => match hs::parse_alert(&data) {
                Ok((level, desc)) if !self.rx.is_v13() => {
                    // TLS 1.2 (RFC 5246 section 7.2): level 1 is a warning (close_notify ends the stream, others are
                    // ignored within a small budget), level 2 is fatal and ends the connection, close_notify or not.
                    match (level, desc) {
                        (1, alert::CLOSE_NOTIFY) => {
                            self.state = ReadState::Closed;
                            Ok(0)
                        }
                        (1, _) => {
                            if self.warn_budget == 0 {
                                return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "too many warning alerts"));
                            }
                            self.warn_budget -= 1;
                            Ok(0)
                        }
                        (2, _) => {
                            self.state = ReadState::Failed;
                            Err(RecvError::PeerAlert(desc))
                        }
                        _ => Err(self.fatal(alert::DECODE_ERROR, "alert with an unknown level")),
                    }
                }
                Ok((_, alert::CLOSE_NOTIFY)) => {
                    self.state = ReadState::Closed;
                    Ok(0)
                }
                // RFC 8446 section 6.1: user_canceled is advisory and is followed by close_notify; tolerate a few
                Ok((_, 90)) if self.warn_budget > 0 => {
                    self.warn_budget -= 1;
                    Ok(0)
                }
                Ok((_, desc)) => {
                    self.state = ReadState::Failed;
                    Err(RecvError::PeerAlert(desc))
                }
                Err(e) => Err(self.fatal(e.alert, e.reason)),
            },
            ContentType::Handshake => {
                if !self.rx.is_v13() {
                    // TLS 1.2: a HelloRequest or ClientHello here would start a renegotiation, which is refused
                    // (RFC 5746 / the triple-handshake and renegotiation-injection attacks); nothing else is legal.
                    return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "renegotiation is not supported"));
                }
                self.hs.push(&data);
                self.post_handshake()
            }
            ContentType::ChangeCipherSpec => Err(self.fatal(alert::UNEXPECTED_MESSAGE, "ChangeCipherSpec after the handshake")),
        }
    }

    fn post_handshake(&mut self) -> Result<u32, RecvError> {
        let mut replies = 0;
        loop {
            match self.hs.next_message() {
                Ok(None) => return Ok(replies),
                Err(e) => return Err(self.fatal(e.alert, e.reason)),
                Ok(Some(m)) => {
                    if self.post_hs_budget == 0 {
                        return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "too many consecutive post-handshake messages"));
                    }
                    self.post_hs_budget -= 1;
                    match m[0] {
                        msg::NEW_SESSION_TICKET => {
                            let nst = match hs::parse_new_session_ticket(&m[4..]) {
                                Ok(n) => n,
                                Err(e) => return Err(self.fatal(e.alert, e.reason)),
                            };
                            // a server (RFC 8446 section 4.6.1) only sends these to clients; without a store we drop them
                            if let Some(r) = &self.resumption {
                                if nst.lifetime > 0 {
                                    let psk = ks::resumption_psk(r.alg.hash(), &r.master, &nst.nonce);
                                    r.store.put(
                                        &r.key,
                                        ClientTicket {
                                            identity: nst.ticket,
                                            age_add: nst.age_add,
                                            received: Instant::now(),
                                            lifetime: nst.lifetime,
                                            psk,
                                            suite: r.alg,
                                            alpn: r.alpn.clone(),
                                            peer_chain: r.peer_chain.clone(),
                                         tls12_suite: 0, max_early: nst.max_early, external: false },
                                    );
                                }
                            }
                        }
                        msg::CERTIFICATE_REQUEST if self.pha.is_some() => self.requests.push(m),
                        msg::CERTIFICATE | msg::CERTIFICATE_VERIFY | msg::FINISHED if self.pha.is_some() => {
                            let p = self.pha.clone().unwrap();
                            let Some(key) = self.rx.secret() else { return Err(self.fatal(alert::INTERNAL_ERROR, "no application secret")) };
                            if let Err(e) = p.on_answer(&m, &key) {
                                return Err(self.fatal(e.alert, e.reason));
                            }
                        }
                        msg::KEY_UPDATE if self.quic => return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "KeyUpdate is not used over QUIC")),
                        msg::KEY_UPDATE => {
                            let request = match hs::parse_key_update(&m[4..]) {
                                Ok(r) => r,
                                Err(e) => return Err(self.fatal(e.alert, e.reason)),
                            };
                            if !self.hs.is_empty() {
                                return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "data follows KeyUpdate"));
                            }
                            self.rx.rotate();
                            if request {
                                replies += 1;
                            }
                        }
                        _ => return Err(self.fatal(alert::UNEXPECTED_MESSAGE, "unexpected post-handshake message")),
                    }
                }
            }
        }
    }
}

struct Session {
    recv: RecvCore,
    tx: Tx,
    info: SessionInfo,
    /// close_notify was queued: nothing may be sent after it.
    sent_close: bool,
    pha: Option<super::pha::Pha>,
}

impl Engine<'static> {
    /// Like `client_verified`, but the engine owns (a share of) its configuration, so it can be stored and moved freely.
    pub fn client_verified_shared(cfg: Arc<VerifyConfig>) -> Result<Engine<'static>, TlsError> {
        let wire = Arc::new(Mutex::new(Wire::default()));
        drop(verified_future(&cfg, &wire)?); // reject an unusable configuration now
        let w = wire.clone();
        let fut: HandshakeFuture<'static> = Box::pin(async move { verified_future(&cfg, &w)?.await });
        Ok(Engine::with(wire, fut))
    }

    /// Like `server`, with an owned share of the configuration.
    pub fn server_shared(cfg: Arc<ServerConfig>) -> Result<Engine<'static>, TlsError> {
        let wire = Arc::new(Mutex::new(Wire::default()));
        drop(server_future(&cfg, &wire)?);
        let w = wire.clone();
        let fut: HandshakeFuture<'static> = Box::pin(async move { server_future(&cfg, &w)?.await });
        Ok(Engine::with(wire, fut))
    }
}

/// One TLS 1.3 connection without any I/O. See the module documentation for the calling pattern.
pub struct Engine<'a> {
    wire: Arc<Mutex<Wire>>,
    fut: Option<HandshakeFuture<'a>>,
    session: Option<Session>,
    failed: bool,
}

impl<'a> Engine<'a> {
    fn with(wire: Arc<Mutex<Wire>>, fut: HandshakeFuture<'a>) -> Engine<'a> {
        Engine { wire, fut: Some(fut), session: None, failed: false }
    }

    /// A client that authenticates the server by its pinned key. The handshake starts with the first `process`.
    pub fn client(cfg: &'a ClientConfig) -> Result<Engine<'a>, TlsError> {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let fut = client_future(cfg, &wire)?;
        Ok(Engine::with(wire, fut))
    }

    /// A client that verifies the server's certificate chain.
    pub fn client_verified(cfg: &'a VerifyConfig) -> Result<Engine<'a>, TlsError> {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let fut = verified_future(cfg, &wire)?;
        Ok(Engine::with(wire, fut))
    }

    /// A server.
    pub fn server(cfg: &'a ServerConfig) -> Result<Engine<'a>, TlsError> {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let fut = server_future(cfg, &wire)?;
        Ok(Engine::with(wire, fut))
    }

    /// How many decrypted bytes are waiting for `read`.
    pub fn plaintext_len(&self) -> usize {
        self.session.as_ref().map_or(0, |s| s.recv.plain.len() - s.recv.pos)
    }

    /// Bytes received from the peer, in any chunking.
    pub fn feed(&mut self, data: &[u8]) {
        lock(&self.wire).inbuf.extend_from_slice(data);
    }

    /// The peer ended its sending side (the transport reported end of stream).
    pub fn feed_eof(&mut self) {
        lock(&self.wire).eof = true;
    }

    /// Bytes waiting to be sent to the peer; the caller must send them in order. Clears the queue.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut lock(&self.wire).outbuf)
    }

    /// How many more bytes the engine needs to complete the record it is waiting for (at least 1). A caller that
    /// reads exactly this many never takes in bytes beyond what the engine can use next.
    pub fn bytes_wanted(&self) -> usize {
        lock(&self.wire).wants()
    }

    /// True until the handshake has finished. Output may still have to be sent after it ends.
    pub fn is_handshaking(&self) -> bool {
        self.fut.is_some()
    }

    /// True when a fatal error ended the connection (an alert may still be waiting in `take_output`).
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// The negotiated session, once the handshake has finished.
    pub fn info(&self) -> Option<&SessionInfo> {
        self.session.as_ref().map(|s| &s.info)
    }

    /// The peer sent close_notify: no more application data will arrive.
    pub fn peer_closed(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.recv.state == ReadState::Closed)
    }

    fn fail(&mut self, e: TlsError) -> TlsError {
        self.failed = true;
        e
    }

    /// Advances the connection with everything fed so far: the handshake, then decryption of records. After an error
    /// the connection is finished (an alert, if one is due, is in `take_output`).
    pub fn process(&mut self) -> Result<(), TlsError> {
        if self.failed {
            return Err(TlsError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "TLS connection failed earlier")));
        }
        if let Some(fut) = self.fut.as_mut() {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Pending => return Ok(()),
                std::task::Poll::Ready(Err(e)) => {
                    self.fut = None;
                    return Err(self.fail(e));
                }
                std::task::Poll::Ready(Ok(est)) => {
                    self.fut = None;
                    self.start_session(est)?;
                }
            }
        }
        self.pump()
    }

    fn start_session(&mut self, est: Established) -> Result<(), TlsError> {
        let (rx, tx, info, resumption, post, pha) = est.into_parts();
        let mut s = Session {
            recv: RecvCore::new(rx, resumption).with_pha(pha.clone()),
            tx,
            info,
            sent_close: false,
            pha,
        };
        for m in &post {
            let rec = s.tx.seal(ContentType::Handshake, m).map_err(rec_err);
            match rec {
                Ok(r) => lock(&self.wire).outbuf.extend(r),
                Err(e) => return Err(self.fail(e)),
            }
        }
        self.session = Some(s);
        Ok(())
    }

    /// Decrypts every complete record in the input.
    fn pump(&mut self) -> Result<(), TlsError> {
        loop {
            let Some(s) = self.session.as_mut() else { return Ok(()) };
            if s.recv.state != ReadState::Open {
                return Ok(());
            }
            let rec = lock(&self.wire).try_record(s.recv.rx.max_record());
            let (hdr, body) = match rec {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(()),
                Err(RecordError::Eof) => {
                    s.recv.state = ReadState::Failed;
                    return Err(self.fail(TlsError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed without close_notify (possible truncation)",
                    ))));
                }
                Err(e) => {
                    s.recv.state = ReadState::Failed;
                    return Err(match rec_err(e) {
                        TlsError::Protocol(p) => self.fatal(p),
                        other => self.fail(other),
                    });
                }
            };
            match s.recv.on_record(&hdr, body) {
                Ok(replies) => {
                    self.after_record()?;
                    for _ in 0..replies {
                        // after our close_notify nothing may follow it; the peer's request can go unanswered
                        // (RFC 8446 section 4.6.3: the peer may then not send further data, which is what close means)
                        if self.session.as_ref().is_some_and(|s| !s.sent_close) {
                            self.key_update(false)?;
                        }
                    }
                }
                Err(RecvError::Fatal(p)) => return Err(self.fatal(p)),
                Err(RecvError::PeerAlert(d)) => return Err(self.fail(TlsError::Alert(d))),
                Err(RecvError::Other(e)) => return Err(self.fail(e)),
            }
        }
    }

    /// Sends what the receiving half wants sent (answers to a CertificateRequest) and publishes a chain proven after the handshake.
    fn after_record(&mut self) -> Result<(), TlsError> {
        let wire = self.wire.clone();
        let Some(s) = self.session.as_mut() else { return Ok(()) };
        let mut msgs = std::mem::take(&mut s.recv.out);
        let reqs = std::mem::take(&mut s.recv.requests);
        if !reqs.is_empty() {
            let (Some(p), Some(key)) = (s.pha.clone(), s.tx.secret()) else { return Err(self.fatal(HsError { alert: alert::UNEXPECTED_MESSAGE, reason: "CertificateRequest without post_handshake_auth" })) };
            for cr in reqs {
                match p.on_request(&cr[4..], &cr, &key) {
                    Ok(x) => msgs.extend(x),
                    Err(e) => return Err(self.fatal(e)),
                }
            }
        }
        let s = self.session.as_mut().expect("checked above");
        if let Some(p) = &s.pha {
            if let Some(c) = p.take_fresh_chain() {
                s.info.peer_chain = c;
            }
        }
        for m in msgs {
            if s.sent_close {
                break;
            }
            match s.tx.seal(ContentType::Handshake, &m) {
                Ok(r) => lock(&wire).outbuf.extend(r),
                Err(e) => return Err(self.fail(rec_err(e))),
            }
        }
        Ok(())
    }

    /// Server: asks the client for a certificate now (RFC 8446 section 4.6.2). Needs a TLS 1.3 handshake in which the client offered
    /// `post_handshake_auth`, on a server configured with `ClientAuth::PostHandshake`; one request at a time. The answer is checked as it
    /// arrives (a bad one ends the connection); see `post_auth_state` and `info().peer_certificates()`.
    pub fn request_client_auth(&mut self) -> Result<(), TlsError> {
        let wire = self.wire.clone();
        let s = self.session_for_write()?;
        let Some(p) = s.pha.clone() else {
            return Err(TlsError::Config("post-handshake client authentication was not negotiated (the client did not offer it, or this side is not set up for it)".into()));
        };
        let cr = p.request().map_err(|e| TlsError::Config(e.into()))?;
        match s.tx.seal(ContentType::Handshake, &cr) {
            Ok(r) => {
                lock(&wire).outbuf.extend(r);
                Ok(())
            }
            Err(e) => Err(self.fail(rec_err(e))),
        }
    }

    /// Where post-handshake client authentication stands.
    pub fn post_auth_state(&self) -> super::pha::PostAuthState {
        self.session.as_ref().and_then(|s| s.pha.as_ref()).map_or(super::pha::PostAuthState::None, |p| p.state())
    }

    /// Queues a fatal alert under the current sending keys and fails the connection.
    fn fatal(&mut self, e: HsError) -> TlsError {
        if let Some(s) = self.session.as_mut() {
            if !s.sent_close {
                if let Ok(r) = s.tx.seal(ContentType::Alert, &[2, e.alert]) {
                    lock(&self.wire).outbuf.extend(r);
                }
            }
        }
        self.fail(TlsError::Protocol(e))
    }

    fn session_for_write(&mut self) -> Result<&mut Session, TlsError> {
        if self.failed {
            return Err(TlsError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "TLS connection failed earlier")));
        }
        match self.session.as_mut() {
            Some(s) if s.sent_close => Err(TlsError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "close_notify was already sent"))),
            Some(s) => Ok(s),
            None => Err(TlsError::Config("the handshake has not finished".into())),
        }
    }

    /// Queues application data (encrypted, in records of at most 2^14 bytes) for sending.
    pub fn write(&mut self, data: &[u8]) -> Result<(), TlsError> {
        let wire = self.wire.clone();
        let s = self.session_for_write()?;
        let mut w = lock(&wire);
        w.outbuf.reserve(data.len() + (data.len() / MAX_PLAINTEXT + 1) * 32);
        let start = w.outbuf.len();
        for chunk in data.chunks(MAX_PLAINTEXT) {
            if let Err(e) = s.tx.seal_into(ContentType::ApplicationData, chunk, &mut w.outbuf) {
                w.outbuf.truncate(start);
                drop(w);
                return Err(self.fail(rec_err(e)));
            }
        }
        drop(w);
        Ok(())
    }

    /// Rotates our sending keys (RFC 8446 section 4.6.3); with `request_peer` the peer is asked to do the same.
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), TlsError> {
        let wire = self.wire.clone();
        let s = self.session_for_write()?;
        if !s.tx.can_rotate() {
            return Err(TlsError::Config("TLS 1.2 has no KeyUpdate".into()));
        }
        let m = hs::message(msg::KEY_UPDATE, &[request_peer as u8]);
        let rec = s.tx.seal(ContentType::Handshake, &m);
        let rec = match rec {
            Ok(r) => r,
            Err(e) => return Err(self.fail(rec_err(e))),
        };
        let s = self.session.as_mut().expect("checked above");
        lock(&wire).outbuf.extend(rec);
        s.tx.rotate();
        Ok(())
    }

    /// Queues close_notify. Nothing can be written afterwards.
    pub fn close_notify(&mut self) -> Result<(), TlsError> {
        let wire = self.wire.clone();
        let s = self.session_for_write()?;
        let rec = s.tx.seal(ContentType::Alert, &[1, alert::CLOSE_NOTIFY]);
        s.sent_close = true;
        match rec {
            Ok(r) => {
                lock(&wire).outbuf.extend(r);
                Ok(())
            }
            Err(e) => Err(self.fail(rec_err(e))),
        }
    }

    /// Copies decrypted application data into `out`; returns how many bytes (0: none available right now; see
    /// `peer_closed` to tell the end of the stream apart).
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let Some(s) = self.session.as_mut() else { return 0 };
        s.recv.take_plain(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::aead::Alg;
    use crate::tls::tls12::{Keys12, Opener12, Sealer12};

    fn pair() -> (Sealer12, RecvCore) {
        let k = || Keys12 { alg: Alg::Aes128Gcm, key: [1; 32], iv: [2; 12] };
        (Sealer12::new(&k()), RecvCore::new(Rx::V12(Opener12::new(&k())), None))
    }

    fn feed(s: &mut Sealer12, r: &mut RecvCore, ty: ContentType, data: &[u8]) -> Result<u32, RecvError> {
        let rec = s.seal(ty, data).unwrap();
        let hdr: [u8; 5] = rec[..5].try_into().unwrap();
        r.on_record(&hdr, rec[5..].to_vec())
    }

    #[test]
    fn tls12_warning_alerts_are_tolerated_a_few_times_then_fatal() {
        let (mut s, mut r) = pair();
        for _ in 0..8 {
            assert!(feed(&mut s, &mut r, ContentType::Alert, &[1, 100]).is_ok());
            assert_eq!(r.state, ReadState::Open);
        }
        assert!(matches!(feed(&mut s, &mut r, ContentType::Alert, &[1, 90]), Err(RecvError::Fatal(_))));
        assert_eq!(r.state, ReadState::Failed);
    }

    #[test]
    fn tls12_close_notify_is_a_warning_and_a_fatal_alert_is_never_a_clean_close() {
        let (mut s, mut r) = pair();
        assert!(feed(&mut s, &mut r, ContentType::Alert, &[1, 0]).is_ok());
        assert_eq!(r.state, ReadState::Closed);
        // level 2 with close_notify must not read as an orderly end of stream
        let (mut s, mut r) = pair();
        assert!(matches!(feed(&mut s, &mut r, ContentType::Alert, &[2, 0]), Err(RecvError::PeerAlert(0))));
        assert_eq!(r.state, ReadState::Failed);
        // unknown level
        let (mut s, mut r) = pair();
        assert!(matches!(feed(&mut s, &mut r, ContentType::Alert, &[3, 0]), Err(RecvError::Fatal(_))));
    }

    #[test]
    fn tls12_refuses_any_handshake_record_after_the_handshake() {
        let (mut s, mut r) = pair();
        // a HelloRequest (renegotiation) and a ClientHello alike
        for m in [&[0u8, 0, 0, 0][..], &[1, 0, 0, 0][..], &[24, 0, 0, 1, 0][..]] {
            let (mut s2, mut r2) = pair();
            assert!(matches!(feed(&mut s2, &mut r2, ContentType::Handshake, m), Err(RecvError::Fatal(_))));
            assert_eq!(r2.state, ReadState::Failed);
        }
        assert!(matches!(feed(&mut s, &mut r, ContentType::ChangeCipherSpec, &[1]), Err(RecvError::Fatal(_))));
    }

    #[test]
    fn consumed_plaintext_is_wiped() {
        let (mut s, mut r) = pair();
        assert!(feed(&mut s, &mut r, ContentType::ApplicationData, b"secret-bytes").is_ok());
        let mut out = [0u8; 6];
        assert_eq!(r.take_plain(&mut out), 6);
        assert_eq!(&out, b"secret");
        assert!(r.plain[..6].iter().all(|&b| b == 0), "handed-over bytes are zeroed in the buffer");
        assert_eq!(&r.plain[6..], b"-bytes");
    }
}
