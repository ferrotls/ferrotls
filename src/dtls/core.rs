//! What a DTLS 1.2 client and server share: record protection state, handshake message sequencing, flights and their retransmission
//! timer, and the application-data path.

use super::frag::{self, Fed, Reassembler, HS_HEADER};
use super::record::{self, Opener, ReplayWindow, Sealer, CT_ALERT, CT_APPLICATION, CT_CCS, CT_HANDSHAKE, HEADER_LEN};
use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

/// Why a DTLS operation failed. After a fatal error the connection is dead: every further call returns the same kind of error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtlsError {
    /// The peer sent a fatal alert (the alert description code).
    PeerAlert(u8),
    /// The peer broke the protocol; we sent an alert.
    PeerMisbehaved(&'static str),
    /// Nothing in common (suites, groups, signature schemes, ALPN, certificate for the requested name).
    Incompatible(&'static str),
    /// Certificate verification failed.
    Certificate(String),
    /// The flight was retransmitted the configured number of times without an answer.
    Timeout,
    /// A configuration problem.
    Config(String),
    /// The connection is closed (we or the peer sent close_notify, or it failed earlier).
    Closed,
    /// The datagram would exceed the MTU (DTLS never fragments application data).
    TooLarge,
    /// The handshake has not finished.
    NotConnected,
    /// An internal failure (random generator, signing).
    Internal(&'static str),
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DtlsError::PeerAlert(a) => write!(f, "the peer sent a fatal alert ({a})"),
            DtlsError::PeerMisbehaved(m) => write!(f, "protocol violation by the peer: {m}"),
            DtlsError::Incompatible(m) => write!(f, "no common parameters: {m}"),
            DtlsError::Certificate(m) => write!(f, "certificate verification failed: {m}"),
            DtlsError::Timeout => f.write_str("handshake timed out (no answer to the retransmitted flight)"),
            DtlsError::Config(m) => write!(f, "configuration: {m}"),
            DtlsError::Closed => f.write_str("the connection is closed"),
            DtlsError::TooLarge => f.write_str("the message does not fit in one datagram at the configured MTU"),
            DtlsError::NotConnected => f.write_str("the handshake has not finished"),
            DtlsError::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}
impl std::error::Error for DtlsError {}

/// Retransmission timing (RFC 6347 section 4.2.4): the first retransmission after `initial`, doubling up to `max`, giving up after
/// `max_retransmits` retransmissions of one flight.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Wait before the first retransmission of a flight. Default 1 second.
    pub initial: Duration,
    /// Upper limit for the doubled wait. Default 60 seconds.
    pub max: Duration,
    /// Retransmissions of one flight before the handshake fails with `DtlsError::Timeout`. Default 7.
    pub max_retransmits: u32,
}

impl Default for Timing {
    fn default() -> Self {
        Timing { initial: Duration::from_secs(1), max: Duration::from_secs(60), max_retransmits: 7 }
    }
}

/// One thing in a flight. Messages are in DTLS form (see `frag`).
#[derive(Clone)]
pub(crate) enum Item {
    Hs { epoch: u16, msg: Vec<u8> },
    Ccs,
}

struct Timer {
    deadline: Instant,
    interval: Duration,
    retransmits: u32,
}

pub(crate) const ALERT_CLOSE_NOTIFY: u8 = 0;
pub(crate) const FATAL: u8 = 2;

pub(crate) struct Core {
    pub(crate) mtu: usize,
    pub(crate) timing: Timing,
    now: Instant,
    // record layer
    tx0_seq: u64,
    pub(crate) tx: Option<Sealer>,
    pub(crate) rx: Option<Opener>,
    /// connection IDs (RFC 9146): what we asked the peer to put in records to us / what the peer asked us to put in ours
    rx_cid: Vec<u8>,
    tx_cid: Vec<u8>,
    cid_on: bool,
    rx0: ReplayWindow,
    pub(crate) ccs_seen: bool,
    // handshake layer
    pub(crate) reasm: Reassembler,
    send_seq: u16,
    pub(crate) flight: Vec<Item>,
    timer: Option<Timer>,
    /// A fragment of an already consumed message arrived in this datagram: the peer did not get our last flight.
    dup_seen: bool,
    /// When a repeat of the peer's flight last made us send ours again (see `maybe_retransmit_on_duplicate`).
    dup_resent: Option<Instant>,
    pub(crate) out: VecDeque<Vec<u8>>,
    // application layer
    pub(crate) established: bool,
    pub(crate) failed: Option<DtlsError>,
    pub(crate) closed: bool,
    peer_closed: bool,
    inbox: VecDeque<Vec<u8>>,
    early_app: Vec<Vec<u8>>,
    /// Epoch-1 records that arrived before the keys existed (the same datagram as the message that creates them, or reordering).
    deferred: Vec<Vec<u8>>,
    /// Accept an unauthenticated fatal alert (a client that has not got past its first flight).
    pub(crate) accept_plain_alert: bool,
}

const MAX_EARLY_APP: usize = 16;
const MAX_DEFERRED: usize = 8;
const MAX_INBOX: usize = 1024;

impl Core {
    pub(crate) fn new(now: Instant, recv_next: u16, send_next: u16) -> Core {
        Core {
            mtu: 1200,
            timing: Timing::default(),
            now,
            tx0_seq: 0,
            tx: None,
            rx: None,
            rx_cid: Vec::new(),
            tx_cid: Vec::new(),
            cid_on: false,
            rx0: ReplayWindow::default(),
            ccs_seen: false,
            reasm: Reassembler::new(recv_next),
            send_seq: send_next,
            flight: Vec::new(),
            timer: None,
            dup_seen: false,
            dup_resent: None,
            out: VecDeque::new(),
            established: false,
            failed: None,
            closed: false,
            peer_closed: false,
            inbox: VecDeque::new(),
            early_app: Vec::new(),
            deferred: Vec::new(),
            accept_plain_alert: false,
        }
    }

    /// Builds the next outgoing handshake message (DTLS form) and numbers it.
    /// The next epoch-0 record sequence number (a server continues after the HelloVerifyRequest it answered with).
    pub(crate) fn set_epoch0_seq(&mut self, seq: u64) {
        self.tx0_seq = seq;
    }

    pub(crate) fn message(&mut self, ty: u8, body: &[u8]) -> Vec<u8> {
        let m = frag::encode_message(ty, self.send_seq, body);
        self.send_seq = self.send_seq.wrapping_add(1);
        m
    }

    fn seal_record(&mut self, ty: u8, epoch: u16, data: &[u8]) -> Result<Vec<u8>, DtlsError> {
        if epoch == 0 {
            if self.tx0_seq > record::MAX_SEQ {
                return Err(DtlsError::Internal("epoch 0 sequence numbers exhausted"));
            }
            let r = record::encode_record(ty, 0, self.tx0_seq, data);
            self.tx0_seq += 1;
            Ok(r)
        } else {
            match self.tx.as_mut() {
                Some(s) if s.epoch() == epoch => s.seal(ty, data).map_err(|_| DtlsError::Internal("record sealing failed")),
                _ => Err(DtlsError::Internal("no keys for the epoch of a queued record")),
            }
        }
    }

    fn encode_flight(&mut self) -> Result<(), DtlsError> {
        let items = self.flight.clone();
        let mut cur: Vec<u8> = Vec::new();
        let mut done: Vec<Vec<u8>> = Vec::new();
        let mut put = |cur: &mut Vec<u8>, rec: Vec<u8>, mtu: usize| {
            if !cur.is_empty() && cur.len() + rec.len() > mtu {
                done.push(std::mem::take(cur));
            }
            cur.extend_from_slice(&rec);
        };
        for item in &items {
            match item {
                Item::Hs { epoch, msg } => {
                    let overhead = if *epoch == 0 { HEADER_LEN } else { self.tx.as_ref().map_or(HEADER_LEN, |s| s.overhead()) };
                    let max_body = self.mtu.saturating_sub(overhead + HS_HEADER).max(32);
                    for f in frag::fragments(msg, max_body) {
                        let rec = self.seal_record(CT_HANDSHAKE, *epoch, &f)?;
                        put(&mut cur, rec, self.mtu);
                    }
                }
                Item::Ccs => {
                    let rec = self.seal_record(CT_CCS, 0, &[1])?;
                    put(&mut cur, rec, self.mtu);
                }
            }
        }
        if !cur.is_empty() {
            done.push(cur);
        }
        self.out.extend(done);
        Ok(())
    }

    /// Sends `items` as the current flight and remembers it for retransmission. With `expect_reply` the retransmission timer runs
    /// until the next call (a server's last flight has none: it answers a repeated client flight instead).
    pub(crate) fn send_flight(&mut self, items: Vec<Item>, expect_reply: bool) -> Result<(), DtlsError> {
        self.flight = items;
        self.dup_resent = None;
        self.timer = expect_reply.then(|| Timer { deadline: self.now + self.timing.initial, interval: self.timing.initial, retransmits: 0 });
        self.encode_flight()
    }

    pub(crate) fn stop_timer(&mut self) {
        self.timer = None;
    }

    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        self.timer.as_ref().map(|t| t.deadline)
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsError> {
        self.now = now;
        let Some(t) = &mut self.timer else { return Ok(()) };
        if now < t.deadline {
            return Ok(());
        }
        if t.retransmits >= self.timing.max_retransmits {
            self.timer = None;
            return Err(DtlsError::Timeout);
        }
        t.retransmits += 1;
        t.interval = (t.interval * 2).min(self.timing.max);
        t.deadline = now + t.interval;
        self.encode_flight()
    }

    /// Sends a fatal alert (protected once keys exist and the handshake is far enough) and builds the error to return.
    pub(crate) fn fail(&mut self, alert: u8, err: DtlsError) -> DtlsError {
        if self.failed.is_none() {
            let epoch = if self.established { self.tx.as_ref().map_or(0, |s| s.epoch()) } else { 0 };
            if let Ok(r) = self.seal_record(CT_ALERT, epoch, &[FATAL, alert]) {
                self.out.push_back(r);
            }
            self.failed = Some(err.clone());
            self.timer = None;
        }
        err
    }

    /// Connection IDs (RFC 9146): `rx` is the one we asked the peer to use, `tx` the one the peer asked us to use.
    pub(crate) fn set_cids(&mut self, rx: Option<&[u8]>, tx: Option<&[u8]>, on: bool) {
        self.cid_on = on;
        if let Some(r) = rx {
            self.rx_cid = r.to_vec();
        }
        if let Some(t) = tx {
            self.tx_cid = t.to_vec();
            if let Some(s) = self.tx.as_mut() {
                s.set_cid(t);
            }
        }
    }
    pub(crate) fn cid_negotiated(&self) -> bool {
        self.cid_on
    }
    pub(crate) fn rx_cid(&self) -> &[u8] {
        &self.rx_cid
    }
    pub(crate) fn tx_cid(&self) -> &[u8] {
        &self.tx_cid
    }
    pub(crate) fn install_tx(&mut self, mut s: Sealer) {
        s.set_cid(&self.tx_cid);
        self.tx = Some(s);
    }

    /// Takes one datagram. Handshake fragments go to the reassembler, application data to the inbox. Errors are fatal.
    pub(crate) fn handle_datagram(&mut self, data: &[u8], now: Instant) -> Result<(), DtlsError> {
        self.now = now;
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        self.dup_seen = false;
        for r in record::split_datagram(data, self.rx_cid.len()) {
            self.handle_record(&r)?;
        }
        Ok(())
    }

    /// Records that waited for keys, now that the role's state machine may have installed them. `true` when some were processed.
    pub(crate) fn redeliver(&mut self) -> Result<bool, DtlsError> {
        if self.rx.is_none() || self.deferred.is_empty() {
            return Ok(false);
        }
        let held = std::mem::take(&mut self.deferred);
        for rec in &held {
            for r in record::split_datagram(rec, self.rx_cid.len()) {
                self.handle_record(&r)?;
            }
        }
        Ok(true)
    }

    fn handle_record(&mut self, r: &record::RecordIn<'_>) -> Result<(), DtlsError> {
        if r.epoch == 0 {
            if !self.rx0.check(r.seq) {
                return Ok(());
            }
            // epoch 0 records come in the clear: the version may still say DTLS 1.0 (RFC 6347 section 4.1)
            if r.version[1] != 0xfd && r.version[1] != 0xff {
                return Ok(());
            }
            self.rx0.update(r.seq);
            match r.ty {
                CT_HANDSHAKE => {
                    for f in frag::parse_fragments(r.body) {
                        if self.reasm.feed(&f) == Fed::Old {
                            self.dup_seen = true;
                        }
                    }
                }
                CT_CCS => {
                    if r.body == [1] {
                        self.ccs_seen = true;
                    }
                }
                CT_ALERT => {
                    if self.accept_plain_alert && r.body.len() == 2 && r.body[0] == FATAL {
                        let e = DtlsError::PeerAlert(r.body[1]);
                        self.failed = Some(e.clone());
                        return Err(e);
                    }
                }
                _ => {}
            }
        } else if let Some(rx) = self.rx.as_mut() {
            // RFC 9146: once a connection ID was asked for, protected records must be tls12_cid records carrying exactly that ID
            if !self.rx_cid.is_empty() && (r.ty != record::CT_CID || r.cid != self.rx_cid.as_slice()) {
                return Ok(());
            }
            let Some((ty, plain)) = rx.open(r) else { return Ok(()) };
            match ty {
                CT_HANDSHAKE => {
                    for f in frag::parse_fragments(&plain) {
                        if self.reasm.feed(&f) == Fed::Old {
                            self.dup_seen = true;
                        }
                    }
                }
                CT_APPLICATION => {
                    if self.established {
                        if self.inbox.len() < MAX_INBOX {
                            self.inbox.push_back(plain);
                        }
                    } else if self.early_app.len() < MAX_EARLY_APP {
                        self.early_app.push(plain);
                    }
                }
                CT_ALERT if plain.len() == 2 => {
                    if plain[0] == FATAL {
                        let e = DtlsError::PeerAlert(plain[1]);
                        self.failed = Some(e.clone());
                        return Err(e);
                    }
                    if plain[1] == ALERT_CLOSE_NOTIFY {
                        self.peer_closed = true;
                    }
                }
                _ => {}
            }
        } else if r.epoch == 1 && self.deferred.len() < MAX_DEFERRED {
            self.deferred.push(if r.ty == record::CT_CID { record::encode_record_cid(r.epoch, r.seq, r.cid, r.body) } else { record::encode_record(r.ty, r.epoch, r.seq, r.body) });
        }
        Ok(())
    }

    /// After the role's state machine ran: a repeated peer flight with nothing new to say means our last flight was lost.
    pub(crate) fn maybe_retransmit_on_duplicate(&mut self, produced_new_flight: bool) -> Result<(), DtlsError> {
        if self.dup_seen && !produced_new_flight && !self.flight.is_empty() {
            self.dup_seen = false;
            // a repeat of the peer's flight is unauthenticated in epoch 0 and costs a whole flight to answer: at most one answer per
            // quarter of the first retransmission interval, so injected copies cannot make us send faster than the timer would
            let quiet = self.dup_resent.map_or(true, |t| self.now.saturating_duration_since(t) >= self.timing.initial / 4);
            if quiet {
                self.dup_resent = Some(self.now);
                self.encode_flight()?;
            }
        }
        Ok(())
    }

    pub(crate) fn mark_established(&mut self) {
        self.established = true;
        for p in self.early_app.drain(..) {
            self.inbox.push_back(p);
        }
    }

    pub(crate) fn write(&mut self, data: &[u8], opts: &super::DtlsOptions) -> Result<(), DtlsError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.closed {
            return Err(DtlsError::Closed);
        }
        if !self.established {
            return Err(DtlsError::NotConnected);
        }
        let s = self.tx.as_mut().ok_or(DtlsError::NotConnected)?;
        if data.len() + s.overhead() > self.mtu {
            return Err(DtlsError::TooLarge);
        }
        let room = self.mtu - data.len() - s.overhead();
        let pad = if s.can_pad() { opts.extra_padding(s.padding_for(data.len(), opts.record_padding, room), room) } else { 0 };
        let r = s.seal_padded(CT_APPLICATION, data, pad).map_err(|_| DtlsError::Internal("record sealing failed"))?;
        self.out.push_back(r);
        Ok(())
    }

    pub(crate) fn read(&mut self) -> Option<Vec<u8>> {
        self.inbox.pop_front()
    }

    pub(crate) fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    pub(crate) fn close(&mut self) {
        if self.closed || self.failed.is_some() {
            return;
        }
        self.closed = true;
        if self.established {
            if let Some(s) = self.tx.as_mut() {
                if let Ok(r) = s.seal(CT_ALERT, &[1, ALERT_CLOSE_NOTIFY]) {
                    self.out.push_back(r);
                }
            }
        }
        self.timer = None;
    }
}
