//! What a DTLS 1.3 client and server share: record protection per epoch, handshake sequencing per epoch class, flights with
//! per-fragment acknowledgements (RFC 9147 section 7), the retransmission timer and the application-data path.

use super::core::{DtlsError, Timing};
use super::ks13::Ks;
use crate::tls::aead::Alg;
use crate::tls::handshake::{self as hs, alert, msg, put_vec16, put_vec8};
use crate::tls::random;
use crate::tls::hashalg::Secret;
use super::frag::{self, Fed, Reassembler, HS_HEADER};
use super::rec13::{self, Cipher, Opened, Opener13, Rec, Sealer13, CT_ACK};
use super::record::{ReplayWindow, CT_ALERT, CT_APPLICATION, CT_HANDSHAKE};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub(crate) const ALERT_CLOSE_NOTIFY: u8 = 0;
pub(crate) const FATAL: u8 = 2;
/// IDs per NewConnectionId, IDs issued in all, and RequestConnectionId messages tolerated, per session
const MAX_SPARE_CIDS: usize = 8;
const MAX_ISSUED_CIDS: usize = 64;
/// An ID we issued is retired when the peer has gone on to a later one and has not used it for this long (RFC 9147 section 9 is silent on
/// retirement, but says a cid_immediate ID is used for all future records and that new IDs should be used in the order given).
const CID_RETIRE_GRACE: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_CID_REQUESTS: u32 = 32;
const MAX_INBOX: usize = 1024;
const MAX_EARLY_APP: usize = 16;
const MAX_DEFERRED: usize = 8;
const MAX_SENT: usize = 512;
const MAX_TO_ACK: usize = 64;

/// Epoch 0 carries ClientHello/ServerHello, epoch 2 the rest of the handshake, epoch 3 and up the application phase.
pub(crate) const EPOCH_EARLY: u16 = 1;
pub(crate) const EPOCH_HANDSHAKE: u16 = 2;
pub(crate) const EPOCH_APP: u16 = 3;

/// Which reassembler a handshake message belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Hello = 0,
    Handshake = 1,
    App = 2,
}

fn class_of(epoch: u16) -> Option<Class> {
    match epoch {
        0 => Some(Class::Hello),
        2 => Some(Class::Handshake),
        e if e >= 3 => Some(Class::App),
        _ => None, // epoch 1 (early data) is not supported
    }
}

struct FlightMsg {
    epoch: u16,
    frags: Vec<Vec<u8>>,
    acked: Vec<bool>,
}

struct Sent {
    epoch: u16,
    seq: u64,
    msg: usize,
    frag: usize,
}

/// What KeyUpdate (RFC 9147 section 8.2, RFC 8446 section 7.2) needs: the schedule and the current application traffic secrets.
struct Rekey {
    ks: Ks,
    alg: Alg,
    send: Secret,
    recv: Secret,
}

struct Timer {
    deadline: Instant,
    interval: Duration,
    retransmits: u32,
}

pub(crate) struct Core13 {
    pub(crate) mtu: usize,
    pub(crate) timing: Timing,
    now: Instant,
    // record layer
    tx0_seq: u64,
    pub(crate) tx: Vec<Sealer13>,
    pub(crate) rx: Vec<Opener13>,
    /// connection IDs (RFC 9146): `rx_cid` is what we asked the peer to put in records to us, `tx_cid` what the peer asked us to put in ours
    rx_cid: Vec<u8>,
    tx_cid: Vec<u8>,
    /// the CID was negotiated: records without it are dropped (before that a client accepts both, as it may not know yet)
    cid_strict: bool,
    /// further IDs we issued with NewConnectionId (we accept them as well as `rx_cid`), the peer's spare IDs for us to send with, and bookkeeping
    rx_extra: Vec<Vec<u8>>,
    /// per extra ID: since when the peer has used a later-issued one instead (None: not superseded); and how many IDs were retired so far
    rx_stale: Vec<Option<Instant>>,
    cid_retired: usize,
    tx_spare: VecDeque<Vec<u8>>,
    cid_requested: bool,
    cid_requests_seen: u32,
    cid_owed: usize,
    rx0: ReplayWindow,
    // handshake layer
    reasm: [Reassembler; 3],
    recv_seq: u16,
    send_seq: u16,
    flight: Vec<FlightMsg>,
    sent: VecDeque<Sent>,
    timer: Option<Timer>,
    to_ack: Vec<(u16, u64)>,
    ack_due: bool,
    dup_seen: bool,
    /// When a repeat of the peer's flight last made us send ours again (see `after_input`).
    dup_resent: Option<Instant>,
    pub(crate) accept_plain_alert: bool,
    // KeyUpdate
    rekey: Option<Rekey>,
    ku_pending: bool,
    // outputs
    pub(crate) out: VecDeque<Vec<u8>>,
    inbox: VecDeque<Vec<u8>>,
    early_app: Vec<Vec<u8>>,
    /// 0-RTT records (epoch 1) the server accepted, and how much it takes at most
    early_in: VecDeque<Vec<u8>>,
    early_bytes: usize,
    pub(crate) early_limit: usize,
    deferred: Vec<Vec<u8>>,
    pub(crate) established: bool,
    pub(crate) failed: Option<DtlsError>,
    closed: bool,
    peer_closed: bool,
}

impl Core13 {
    pub(crate) fn new(now: Instant, recv_next: u16, send_next: u16) -> Core13 {
        Core13 {
            mtu: 1200,
            timing: Timing::default(),
            now,
            tx0_seq: 0,
            tx: Vec::new(),
            rx: Vec::new(),
            rx_cid: Vec::new(),
            tx_cid: Vec::new(),
            cid_strict: false,
            rx_extra: Vec::new(),
            rx_stale: Vec::new(),
            cid_retired: 0,
            tx_spare: VecDeque::new(),
            cid_requested: false,
            cid_requests_seen: 0,
            cid_owed: 0,
            rx0: ReplayWindow::default(),
            reasm: [Reassembler::new(recv_next), Reassembler::new(recv_next), Reassembler::new(recv_next)],
            recv_seq: recv_next,
            send_seq: send_next,
            flight: Vec::new(),
            sent: VecDeque::new(),
            timer: None,
            to_ack: Vec::new(),
            ack_due: false,
            dup_seen: false,
            dup_resent: None,
            accept_plain_alert: false,
            rekey: None,
            ku_pending: false,
            out: VecDeque::new(),
            inbox: VecDeque::new(),
            early_app: Vec::new(),
            early_in: VecDeque::new(),
            early_bytes: 0,
            early_limit: 0,
            deferred: Vec::new(),
            established: false,
            failed: None,
            closed: false,
            peer_closed: false,
        }
    }

    pub(crate) fn set_epoch0_seq(&mut self, seq: u64) {
        self.tx0_seq = seq;
    }

    /// Wraps a handshake body in a DTLS handshake header with the next message_seq (DTLS form, unfragmented).
    pub(crate) fn message(&mut self, ty: u8, body: &[u8]) -> Vec<u8> {
        let m = frag::encode_message(ty, self.send_seq, body);
        self.send_seq = self.send_seq.wrapping_add(1);
        m
    }

    #[allow(dead_code)] // kept: helper of the DTLS 1.3 reassembly state, not used by the current handshake code
    pub(crate) fn recv_seq(&self) -> u16 {
        self.recv_seq
    }

    // ---- sending

    /// Connection IDs (RFC 9146): `rx` is the one we asked the peer to use, `tx` the one the peer asked us to use. `strict` once negotiated.
    pub(crate) fn set_cids(&mut self, rx: Option<&[u8]>, tx: Option<&[u8]>, strict: bool) {
        if let Some(r) = rx {
            self.rx_cid = r.to_vec();
        }
        if let Some(t) = tx {
            self.tx_cid = t.to_vec();
            for s in &mut self.tx {
                s.set_cid(t);
            }
        }
        self.cid_strict = strict;
    }

    /// Every ID the peer may put in records to us: the negotiated one, then those issued with `provide_connection_ids`.
    pub(crate) fn rx_cids(&self) -> Vec<&[u8]> {
        std::iter::once(self.rx_cid.as_slice()).chain(self.rx_extra.iter().map(Vec::as_slice)).collect()
    }
    pub(crate) fn spare_cids(&self) -> usize {
        self.tx_spare.len()
    }

    fn cid_message_ok(&self) -> Result<(), DtlsError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.closed {
            return Err(DtlsError::Closed);
        }
        if !self.established {
            return Err(DtlsError::NotConnected);
        }
        if !self.cid_strict {
            return Err(DtlsError::Config("no connection ID was negotiated".into()));
        }
        if !self.ku_idle() {
            return Err(DtlsError::Internal("a handshake message or KeyUpdate is still being delivered"));
        }
        Ok(())
    }

    /// RequestConnectionId (RFC 9147 section 9): asks the peer for `num` spare IDs to send with. Not while our own ID is empty, nor while an
    /// earlier request is open; fails while another handshake-level message is still being delivered (try again after the next datagram).
    pub(crate) fn request_connection_ids(&mut self, num: u8) -> Result<(), DtlsError> {
        self.cid_message_ok()?;
        if self.tx_cid.is_empty() {
            return Err(DtlsError::Config("RequestConnectionId is not allowed while sending an empty connection ID".into()));
        }
        if self.cid_requested {
            return Err(DtlsError::Internal("an earlier RequestConnectionId is still unanswered"));
        }
        if num == 0 {
            return Err(DtlsError::Config("asking for zero connection IDs".into()));
        }
        let epoch = self.send_epoch().ok_or(DtlsError::NotConnected)?;
        let m = self.message(msg::REQUEST_CONNECTION_ID, &[num]);
        self.send_flight(vec![(epoch, m)], true)?;
        self.cid_requested = true;
        Ok(())
    }

    /// NewConnectionId (RFC 9147 section 9): issues `count` random IDs (of the length negotiated for us) that the peer should send with, `immediate`
    /// meaning it must switch to the first at once, else they are spares. We accept them from now on. One such message at a time.
    pub(crate) fn provide_connection_ids(&mut self, count: usize, immediate: bool) -> Result<(), DtlsError> {
        self.cid_message_ok()?;
        let n = self.rx_cid.len();
        if n == 0 {
            return Err(DtlsError::Config("NewConnectionId is not allowed when the negotiated ID for us is empty".into()));
        }
        if count == 0 || count > MAX_SPARE_CIDS || self.rx_extra.len() + count > MAX_ISSUED_CIDS {
            return Err(DtlsError::Config("too many or no connection IDs to issue".into()));
        }
        let mut fresh = Vec::with_capacity(count);
        for _ in 0..count {
            let r = random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?;
            fresh.push(r[..n].to_vec());
        }
        let mut list = Vec::new();
        for c in &fresh {
            put_vec8(&mut list, c);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &list);
        body.push(if immediate { 0 } else { 1 }); // ConnectionIdUsage: cid_immediate(0), cid_spare(1)
        let epoch = self.send_epoch().ok_or(DtlsError::NotConnected)?;
        let m = self.message(msg::NEW_CONNECTION_ID, &body);
        self.send_flight(vec![(epoch, m)], true)?;
        self.rx_stale.extend(fresh.iter().map(|_| None));
        self.rx_extra.extend(fresh);
        Ok(())
    }

    /// Switches to the next spare ID of the peer for the records we send (use it when sending on a new path). `false` when none is left.
    pub(crate) fn use_next_connection_id(&mut self) -> bool {
        match self.tx_spare.pop_front() {
            Some(c) => {
                self.set_cids(None, Some(&c), true);
                true
            }
            None => false,
        }
    }

    pub(crate) fn on_request_connection_id(&mut self, body: &[u8]) -> Result<(), (u8, DtlsError)> {
        if !self.cid_strict {
            return Err((alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved("RequestConnectionId without a negotiated connection ID")));
        }
        if body.len() != 1 {
            return Err((alert::DECODE_ERROR, DtlsError::PeerMisbehaved("malformed RequestConnectionId")));
        }
        self.cid_requests_seen += 1;
        if self.cid_requests_seen > MAX_CID_REQUESTS {
            return Err((alert::TOO_MANY_CIDS_REQUESTED, DtlsError::PeerMisbehaved("too many RequestConnectionId messages")));
        }
        // fewer than asked (even none) is allowed: an empty ID of ours cannot be reissued, and the number is capped
        if !self.rx_cid.is_empty() {
            self.cid_owed = (body[0] as usize).min(MAX_SPARE_CIDS);
        }
        self.ack_due = true;
        Ok(())
    }

    pub(crate) fn on_new_connection_id(&mut self, body: &[u8]) -> Result<(), (u8, DtlsError)> {
        if !self.cid_strict || self.tx_cid.is_empty() {
            return Err((alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved("NewConnectionId without a negotiated, non-empty connection ID")));
        }
        let bad = |r: &'static str| (alert::DECODE_ERROR, DtlsError::PeerMisbehaved(r));
        let mut r = hs::Rd(body);
        let list = r.vec16().map_err(|_| bad("malformed NewConnectionId"))?;
        let usage = r.u8().map_err(|_| bad("malformed NewConnectionId"))?;
        r.done().map_err(|_| bad("malformed NewConnectionId"))?;
        if usage > 1 {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("NewConnectionId with an unknown usage")));
        }
        let mut lr = hs::Rd(list);
        let mut fresh: Vec<Vec<u8>> = Vec::new();
        while !lr.is_empty() {
            let c = lr.vec8().map_err(|_| bad("malformed NewConnectionId list"))?;
            if c.is_empty() {
                return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("an empty connection ID in NewConnectionId")));
            }
            fresh.push(c.to_vec());
        }
        if fresh.is_empty() {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("NewConnectionId without any ID")));
        }
        self.cid_requested = false;
        let mut it = fresh.into_iter();
        if usage == 0 {
            // cid_immediate: one of the new IDs is used for everything from now on (the first, as "in the order provided")
            let first = it.next().expect("not empty");
            self.set_cids(None, Some(&first), true);
        }
        for c in it {
            if self.tx_spare.len() < MAX_SPARE_CIDS * 2 {
                self.tx_spare.push_back(c);
            }
        }
        self.ack_due = true;
        Ok(())
    }

    pub(crate) fn cid_negotiated(&self) -> bool {
        self.cid_strict
    }
    pub(crate) fn rx_cid(&self) -> &[u8] {
        &self.rx_cid
    }
    pub(crate) fn tx_cid(&self) -> &[u8] {
        &self.tx_cid
    }

    pub(crate) fn push_tx(&mut self, mut s: Sealer13) {
        s.set_cid(&self.tx_cid);
        self.tx.push(s);
    }

    fn sealer(&mut self, epoch: u16) -> Option<&mut Sealer13> {
        self.tx.iter_mut().find(|s| s.epoch() == epoch)
    }

    /// Seals or frames one record at `epoch`; returns the record and its record number.
    fn record(&mut self, ty: u8, epoch: u16, data: &[u8]) -> Result<(Vec<u8>, u64), DtlsError> {
        if epoch == 0 {
            let n = self.tx0_seq;
            if n > super::record::MAX_SEQ {
                return Err(DtlsError::Internal("epoch 0 sequence numbers exhausted"));
            }
            self.tx0_seq += 1;
            return Ok((rec13::plain_record(ty, n, data), n));
        }
        let s = self.sealer(epoch).ok_or(DtlsError::Internal("no keys for the epoch of a queued record"))?;
        s.seal(ty, data).map_err(DtlsError::Internal)
    }

    fn overhead(&self, epoch: u16) -> usize {
        if epoch == 0 {
            13
        } else {
            self.tx.iter().find(|s| s.epoch() == epoch).map_or(13, |s| s.overhead())
        }
    }

    /// Starts a new flight: `msgs` are (epoch, DTLS-form message). The previous flight (if any) is considered delivered.
    pub(crate) fn send_flight(&mut self, msgs: Vec<(u16, Vec<u8>)>, expect_reply: bool) -> Result<(), DtlsError> {
        self.flight = msgs
            .into_iter()
            .map(|(epoch, m)| {
                let max_body = self.mtu.saturating_sub(self.overhead(epoch) + HS_HEADER).max(32);
                let frags = frag::fragments(&m, max_body);
                let acked = vec![false; frags.len()];
                FlightMsg { epoch, frags, acked }
            })
            .collect();
        self.dup_resent = None;
        self.sent.clear();
        self.timer = expect_reply.then(|| Timer { deadline: self.now + self.timing.initial, interval: self.timing.initial, retransmits: 0 });
        self.transmit_unacked()
    }

    /// The flight needs no more retransmission (the peer answered with its next flight).
    pub(crate) fn flight_delivered(&mut self) {
        self.flight.clear();
        self.sent.clear();
        self.timer = None;
    }

    #[allow(dead_code)] // kept: helper of the DTLS 1.3 reassembly state, not used by the current handshake code
    pub(crate) fn has_flight(&self) -> bool {
        !self.flight.is_empty()
    }

    fn transmit_unacked(&mut self) -> Result<(), DtlsError> {
        let mut cur: Vec<u8> = Vec::new();
        let mut done: Vec<Vec<u8>> = Vec::new();
        let mtu = self.mtu;
        let todo: Vec<(usize, usize, u16, Vec<u8>)> = self
            .flight
            .iter()
            .enumerate()
            .flat_map(|(mi, m)| m.frags.iter().enumerate().filter(move |(fi, _)| !m.acked[*fi]).map(move |(fi, f)| (mi, fi, m.epoch, f.clone())))
            .collect();
        for (mi, fi, epoch, f) in todo {
            let (rec, seq) = self.record(CT_HANDSHAKE, epoch, &f)?;
            self.sent.push_back(Sent { epoch, seq, msg: mi, frag: fi });
            while self.sent.len() > MAX_SENT {
                self.sent.pop_front();
            }
            if !cur.is_empty() && cur.len() + rec.len() > mtu {
                done.push(std::mem::take(&mut cur));
            }
            cur.extend_from_slice(&rec);
        }
        if !cur.is_empty() {
            done.push(cur);
        }
        self.out.extend(done);
        Ok(())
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
        self.transmit_unacked()
    }

    pub(crate) fn fail(&mut self, alert: u8, err: DtlsError) -> DtlsError {
        if self.failed.is_none() {
            let epoch = if self.established { self.tx.last().map_or(0, |s| s.epoch()) } else { 0 };
            if let Ok((r, _)) = self.record(CT_ALERT, epoch, &[FATAL, alert]) {
                self.out.push_back(r);
            }
            self.failed = Some(err.clone());
            self.timer = None;
        }
        err
    }

    // ---- receiving

    pub(crate) fn handle_datagram(&mut self, data: &[u8], now: Instant) -> Result<(), DtlsError> {
        self.now = now;
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        self.dup_seen = false;
        let mut rest = data;
        while !rest.is_empty() {
            let Some((rec, r)) = rec13::next(rest, self.rx_cid.len()) else { break };
            rest = r;
            match rec {
                Rec::Plain(p) => self.plain(&p)?,
                Rec::Cipher(c) => self.cipher(&c, rest_of(&c, rest))?,
            }
        }
        self.retire_cids();
        Ok(())
    }

    /// Records that waited for their keys, after the role installed them. `true` when some were processed.
    pub(crate) fn redeliver(&mut self) -> Result<bool, DtlsError> {
        if self.deferred.is_empty() || self.rx.is_empty() {
            return Ok(false);
        }
        let held = std::mem::take(&mut self.deferred);
        let mut any = false;
        for d in &held {
            if let Some((Rec::Cipher(c), _)) = rec13::next(d, self.rx_cid.len()) {
                let before = self.deferred.len();
                self.cipher(&c, &[])?;
                any |= self.deferred.len() == before;
            }
        }
        Ok(any)
    }

    fn plain(&mut self, p: &rec13::Plain<'_>) -> Result<(), DtlsError> {
        if p.epoch != 0 || !self.rx0.check(p.seq) || (p.version[1] != 0xfd && p.version[1] != 0xff) {
            return Ok(());
        }
        self.rx0.update(p.seq);
        match p.ty {
            CT_HANDSHAKE => {
                for f in frag::parse_fragments(p.body) {
                    self.feed(Class::Hello, &f, None);
                }
            }
            CT_ALERT => {
                if self.accept_plain_alert && p.body.len() == 2 && p.body[0] == FATAL {
                    let e = DtlsError::PeerAlert(p.body[1]);
                    self.failed = Some(e.clone());
                    return Err(e);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn feed(&mut self, class: Class, f: &frag::Fragment<'_>, number: Option<(u16, u64)>) {
        let r = &mut self.reasm[class as usize];
        r.set_next(self.recv_seq);
        let fed = r.feed(f);
        if fed == Fed::Old {
            self.dup_seen = true;
        }
        if let Some(n) = number {
            if self.to_ack.len() < MAX_TO_ACK && !self.to_ack.contains(&n) {
                self.to_ack.push(n);
            }
            if fed == Fed::Old || class == Class::App {
                self.ack_due = true; // a repeat means our acknowledgement was lost; post-handshake messages are always acknowledged
            }
        }
    }

    /// An authenticated record arrived with `cid`: that ID is alive again, and every ID we issued before it is now superseded.
    fn note_cid_used(&mut self, cid: &[u8]) {
        if self.rx_extra.is_empty() {
            return;
        }
        let pos = self.rx_extra.iter().position(|x| x.as_slice() == cid);
        if let Some(i) = pos {
            self.rx_stale[i] = None;
        }
        let order = pos.map_or(0, |i| i + 1); // the first ID (negotiated in the hello) is order 0, extras follow in the order issued
        let now = self.now;
        for st in self.rx_stale.iter_mut().take(order.saturating_sub(1)) {
            st.get_or_insert(now);
        }
    }

    /// Drops the IDs that were superseded long enough ago (see `CID_RETIRE_GRACE`); records that still carry one are dropped like any unknown ID.
    fn retire_cids(&mut self) {
        let now = self.now;
        let before = self.rx_extra.len();
        let mut keep = self.rx_stale.iter().map(|st| st.is_none_or(|t| now.saturating_duration_since(t) < CID_RETIRE_GRACE));
        self.rx_extra.retain(|_| keep.next().unwrap_or(true));
        self.rx_stale.retain(|st| st.is_none_or(|t| now.saturating_duration_since(t) < CID_RETIRE_GRACE));
        self.cid_retired += before - self.rx_extra.len();
    }

    /// How many of the IDs we issued have been retired.
    pub(crate) fn retired_cids(&self) -> usize {
        self.cid_retired
    }

    fn cipher(&mut self, c: &Cipher<'_>, _rest: &[u8]) -> Result<(), DtlsError> {
        // RFC 9146: a record must carry the connection ID we asked for. Without one it is accepted only before the negotiation is known (a client),
        // or for 0-RTT records, which the client sends before it can know the server's ID.
        if !self.rx_cid.is_empty() && c.cid() != self.rx_cid.as_slice() && !(!c.cid().is_empty() && self.rx_extra.iter().any(|x| x.as_slice() == c.cid())) {
            let early = c.epoch_bits() == (EPOCH_EARLY & 3) as u8 && self.rx.iter().any(|o| o.epoch() == EPOCH_EARLY);
            if !c.cid().is_empty() || (self.cid_strict && !early) {
                return Ok(());
            }
        }
        let Some(i) = self.rx.iter().rposition(|o| o.matches(c)) else {
            if self.deferred.len() < MAX_DEFERRED {
                self.deferred.push(c.to_bytes());
            }
            return Ok(());
        };
        let Some(Opened { ty, data, epoch, seq }) = self.rx[i].open(c) else { return Ok(()) };
        self.note_cid_used(c.cid());
        match ty {
            CT_HANDSHAKE => {
                if let Some(class) = class_of(epoch).filter(|c| *c != Class::Hello) {
                    for f in frag::parse_fragments(&data) {
                        self.feed(class, &f, Some((epoch, seq)));
                    }
                }
            }
            // 0-RTT data (RFC 9147 section 5.7): only while the server holds epoch 1 keys, and no more than the ticket allows
            CT_APPLICATION if epoch == EPOCH_EARLY => {
                if self.early_in.len() < MAX_INBOX && self.early_bytes + data.len() <= self.early_limit {
                    self.early_bytes += data.len();
                    self.early_in.push_back(data);
                }
            }
            CT_APPLICATION if epoch >= EPOCH_APP => {
                if self.established {
                    if self.inbox.len() < MAX_INBOX {
                        self.inbox.push_back(data);
                    }
                } else if self.early_app.len() < MAX_EARLY_APP {
                    self.early_app.push(data);
                }
            }
            CT_ALERT if data.len() == 2 => {
                if data[0] == FATAL {
                    let e = DtlsError::PeerAlert(data[1]);
                    self.failed = Some(e.clone());
                    return Err(e);
                }
                if data[1] == ALERT_CLOSE_NOTIFY {
                    self.peer_closed = true;
                }
            }
            CT_ACK => self.on_ack(&data)?,
            _ => {}
        }
        Ok(())
    }

    fn on_ack(&mut self, d: &[u8]) -> Result<(), DtlsError> {
        if d.len() < 2 || u16::from_be_bytes([d[0], d[1]]) as usize != d.len() - 2 || (d.len() - 2) % 16 != 0 {
            return Ok(()); // malformed: ignored
        }
        let mut newly = false;
        for e in d[2..].chunks(16) {
            let epoch = u64::from_be_bytes(e[..8].try_into().unwrap());
            let seq = u64::from_be_bytes(e[8..].try_into().unwrap());
            for s in self.sent.iter().filter(|s| s.epoch as u64 == epoch && s.seq == seq) {
                if let Some(m) = self.flight.get_mut(s.msg) {
                    if !m.acked[s.frag] {
                        m.acked[s.frag] = true;
                        newly = true;
                    }
                }
            }
        }
        if self.flight.iter().all(|m| m.acked.iter().all(|a| *a)) {
            if !self.flight.is_empty() {
                self.flight_delivered();
                if std::mem::take(&mut self.ku_pending) {
                    self.rotate_tx()?;
                }
            }
        } else if newly {
            // part of the flight arrived: send what is still missing without waiting for the timer
            self.transmit_unacked()?;
        }
        Ok(())
    }

    /// Takes the next complete handshake message of a class, in DTLS form.
    pub(crate) fn take(&mut self, class: Class) -> Option<Vec<u8>> {
        let r = &mut self.reasm[class as usize];
        r.set_next(self.recv_seq);
        let m = r.take()?;
        self.recv_seq = r.next_seq();
        Some(m)
    }

    #[allow(dead_code)] // kept: helper of the DTLS 1.3 reassembly state, not used by the current handshake code
    pub(crate) fn peek_type(&mut self, class: Class) -> Option<u8> {
        let r = &mut self.reasm[class as usize];
        r.set_next(self.recv_seq);
        r.peek_type()
    }

    /// The peer repeated a message we already consumed.
    #[allow(dead_code)] // kept: helper of the DTLS 1.3 reassembly state, not used by the current handshake code
    pub(crate) fn duplicate_seen(&self) -> bool {
        self.dup_seen
    }

    /// After the role handled what arrived: send a pending acknowledgement and, when a duplicate came in with no new flight of ours,
    /// retransmit the unacknowledged part of the last one.
    pub(crate) fn after_input(&mut self, produced_new_flight: bool) -> Result<(), DtlsError> {
        if self.dup_seen && !produced_new_flight && !self.flight.is_empty() {
            self.dup_seen = false;
            // see core.rs: at most one answer per quarter of the first retransmission interval
            let quiet = self.dup_resent.map_or(true, |t| self.now.saturating_duration_since(t) >= self.timing.initial / 4);
            if quiet {
                self.dup_resent = Some(self.now);
                self.transmit_unacked()?;
            }
        }
        if self.ack_due {
            self.ack_due = false;
            self.send_ack()?;
        }
        // answer a RequestConnectionId as soon as nothing else is being delivered
        if self.cid_owed > 0 && self.ku_idle() {
            let n = std::mem::take(&mut self.cid_owed);
            let _ = self.provide_connection_ids(n, false);
        }
        Ok(())
    }

    /// Asks for an acknowledgement of everything received so far (used when a flight completes).
    pub(crate) fn ack_soon(&mut self) {
        self.ack_due = true;
    }

    fn send_ack(&mut self) -> Result<(), DtlsError> {
        let Some(epoch) = self.tx.last().map(|s| s.epoch()) else { return Ok(()) };
        let list: Vec<(u16, u64)> = std::mem::take(&mut self.to_ack);
        if list.is_empty() {
            return Ok(());
        }
        let mut body = Vec::with_capacity(2 + 16 * list.len());
        body.extend_from_slice(&((16 * list.len()) as u16).to_be_bytes());
        for (e, s) in list {
            body.extend_from_slice(&(e as u64).to_be_bytes());
            body.extend_from_slice(&s.to_be_bytes());
        }
        let (r, _) = self.record(CT_ACK, epoch, &body)?;
        self.out.push_back(r);
        Ok(())
    }

    /// Hands over the application traffic secrets (ours for sending, the peer's for receiving) so that KeyUpdate can derive the next ones.
    pub(crate) fn install_app_secrets(&mut self, ks: Ks, alg: Alg, send: Secret, recv: Secret) {
        self.rekey = Some(Rekey { ks, alg, send, recv });
    }

    /// The current application traffic secret we send with (client_application_traffic_secret_N on a client): the Finished key of a
    /// post-handshake client authentication (RFC 8446 section 4.4).
    pub(crate) fn app_send_secret(&self) -> Option<Secret> {
        self.rekey.as_ref().map(|r| r.send.clone())
    }
    /// The current application traffic secret the peer sends with.
    pub(crate) fn app_recv_secret(&self) -> Option<Secret> {
        self.rekey.as_ref().map(|r| r.recv.clone())
    }

    /// The epoch we currently send application data in.
    pub(crate) fn send_epoch(&self) -> Option<u16> {
        self.tx.last().map(|s| s.epoch())
    }

    fn ku_idle(&self) -> bool {
        self.established && self.failed.is_none() && !self.closed && !self.ku_pending && self.flight.is_empty() && self.rekey.is_some()
    }

    /// Starts a KeyUpdate: the message goes out under the current keys; the new sending keys are used only once it is acknowledged
    /// (RFC 9147 section 8.2), because the peer cannot read them before it has processed the message. `request_peer` asks the peer to
    /// update its own sending keys as well.
    pub(crate) fn key_update(&mut self, request_peer: bool) -> Result<(), DtlsError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.closed {
            return Err(DtlsError::Closed);
        }
        if !self.established {
            return Err(DtlsError::NotConnected);
        }
        if !self.ku_idle() {
            return Err(DtlsError::Internal("a handshake message or an earlier KeyUpdate is still being delivered"));
        }
        let epoch = self.send_epoch().ok_or(DtlsError::NotConnected)?;
        let m = self.message(msg::KEY_UPDATE, &[request_peer as u8]);
        self.ku_pending = true;
        self.send_flight(vec![(epoch, m)], true)
    }

    /// Sends post-handshake messages (NewSessionTicket) under the current keys; they stay queued until acknowledged. Nothing happens when a
    /// handshake message or KeyUpdate is still being delivered (the tickets are simply not sent then).
    pub(crate) fn send_post_handshake(&mut self, ty: u8, bodies: &[Vec<u8>]) -> Result<(), DtlsError> {
        if !self.ku_idle() || bodies.is_empty() {
            return Ok(());
        }
        let epoch = self.send_epoch().ok_or(DtlsError::NotConnected)?;
        let msgs: Vec<(u16, Vec<u8>)> = bodies.iter().map(|b| (epoch, self.message(ty, b))).collect();
        self.send_flight(msgs, true)
    }

    /// Whether a post-handshake flight may be started now (no handshake message or KeyUpdate is still being delivered).
    pub(crate) fn post_idle(&self) -> bool {
        self.ku_idle()
    }

    /// Sends several post-handshake messages of different types as one flight under the current keys (post-handshake client authentication:
    /// CertificateRequest, or Certificate + CertificateVerify + Finished). Returns the messages as sent, for the transcript.
    pub(crate) fn send_post_messages(&mut self, items: &[(u8, Vec<u8>)]) -> Result<Vec<Vec<u8>>, DtlsError> {
        if !self.ku_idle() {
            return Err(DtlsError::Internal("a handshake message or an earlier KeyUpdate is still being delivered"));
        }
        let epoch = self.send_epoch().ok_or(DtlsError::NotConnected)?;
        let msgs: Vec<Vec<u8>> = items.iter().map(|(ty, b)| self.message(*ty, b)).collect();
        self.send_flight(msgs.iter().map(|m| (epoch, m.clone())).collect(), true)?;
        Ok(msgs)
    }

    /// Seals 0-RTT application data under the epoch 1 keys (client, before the ServerHello). Early data is not retransmitted: like all
    /// DTLS application data it is lost if the datagram is.
    pub(crate) fn write_early(&mut self, data: &[u8]) -> Result<(), DtlsError> {
        let mtu = self.mtu;
        let s = self.sealer(EPOCH_EARLY).ok_or(DtlsError::Internal("no early-data keys"))?;
        let room = mtu.saturating_sub(s.overhead() + 1).max(16);
        for chunk in data.chunks(room) {
            let (r, _) = self.sealer(EPOCH_EARLY).ok_or(DtlsError::Internal("no early-data keys"))?.seal(CT_APPLICATION, chunk).map_err(DtlsError::Internal)?;
            self.out.push_back(r);
        }
        Ok(())
    }

    /// Next 0-RTT chunk the server accepted.
    pub(crate) fn take_early(&mut self) -> Option<Vec<u8>> {
        self.early_in.pop_front()
    }

    /// The peer's KeyUpdate arrived: switch the receiving keys to the next epoch (the old ones stay for records still in flight)
    /// and, when asked, answer with our own KeyUpdate. The acknowledgement goes out through the normal path.
    pub(crate) fn on_key_update(&mut self, body: &[u8]) -> Result<(), (u8, DtlsError)> {
        if body.len() != 1 {
            return Err((alert::DECODE_ERROR, DtlsError::PeerMisbehaved("malformed KeyUpdate")));
        }
        if body[0] > 1 {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("KeyUpdate with an unknown request value")));
        }
        let internal = |r: &'static str| (alert::INTERNAL_ERROR, DtlsError::Internal(r));
        let epoch = self.rx.last().map(|o| o.epoch()).and_then(|e| e.checked_add(1)).ok_or(internal("epoch numbers exhausted"))?;
        let rk = self.rekey.as_mut().ok_or(internal("KeyUpdate before the application keys"))?;
        rk.recv = rk.ks.next_traffic_secret(&rk.recv);
        let keys = rk.ks.traffic_keys(&rk.recv, rk.alg);
        self.rx.push(Opener13::new(&keys, epoch));
        self.rx.retain(|o| o.epoch() + 1 >= epoch);
        self.ack_due = true;
        if body[0] == 1 && self.ku_idle() {
            self.key_update(false).map_err(|e| (alert::INTERNAL_ERROR, e))?;
        }
        Ok(())
    }

    /// Our KeyUpdate was acknowledged: from now on we send in the next epoch.
    fn rotate_tx(&mut self) -> Result<(), DtlsError> {
        let epoch = self.send_epoch().and_then(|e| e.checked_add(1)).ok_or(DtlsError::Internal("epoch numbers exhausted"))?;
        let rk = self.rekey.as_mut().ok_or(DtlsError::Internal("KeyUpdate before the application keys"))?;
        rk.send = rk.ks.next_traffic_secret(&rk.send);
        let keys = rk.ks.traffic_keys(&rk.send, rk.alg);
        self.push_tx(Sealer13::new(&keys, epoch));
        self.tx.retain(|s| s.epoch() == epoch);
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
        let s = self.tx.last_mut().ok_or(DtlsError::NotConnected)?;
        if data.len() + s.overhead() > self.mtu {
            return Err(DtlsError::TooLarge);
        }
        let room = self.mtu - data.len() - s.overhead();
        let pad = opts.extra_padding(s.padding_for(data.len(), opts.record_padding, room), room);
        let (r, _) = s.seal_padded(CT_APPLICATION, data, pad).map_err(DtlsError::Internal)?;
        self.out.push_back(r);
        // rekey before the key reaches its record limit; if that is not possible right now the next write tries again
        if self.tx.last().is_some_and(|s| s.near_limit()) && self.ku_idle() {
            let _ = self.key_update(false);
        }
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
            if let Some(s) = self.tx.last_mut() {
                if let Ok((r, _)) = s.seal(CT_ALERT, &[1, ALERT_CLOSE_NOTIFY]) {
                    self.out.push_back(r);
                }
            }
        }
        self.timer = None;
    }
}

fn rest_of<'a>(_c: &Cipher<'_>, rest: &'a [u8]) -> &'a [u8] {
    rest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(alg: Alg) -> (Core13, Core13) {
        let now = Instant::now();
        let ks = Ks::dtls(alg.hash());
        let c_ap = Secret::from_slice(&vec![1u8; alg.hash().len()]);
        let s_ap = Secret::from_slice(&vec![2u8; alg.hash().len()]);
        let mut a = Core13::new(now, 1, 1);
        let mut b = Core13::new(now, 1, 1);
        a.tx.push(Sealer13::new(&ks.traffic_keys(&c_ap, alg), EPOCH_APP));
        a.rx.push(Opener13::new(&ks.traffic_keys(&s_ap, alg), EPOCH_APP));
        b.tx.push(Sealer13::new(&ks.traffic_keys(&s_ap, alg), EPOCH_APP));
        b.rx.push(Opener13::new(&ks.traffic_keys(&c_ap, alg), EPOCH_APP));
        a.install_app_secrets(ks, alg, c_ap.clone(), s_ap.clone());
        b.install_app_secrets(ks, alg, s_ap, c_ap);
        a.mark_established();
        b.mark_established();
        (a, b)
    }

    /// What a role does with the datagrams of one side: feed them, handle post-handshake messages, send acknowledgements.
    fn deliver(from: &mut Core13, to: &mut Core13) -> Option<(u8, DtlsError)> {
        let now = Instant::now();
        while let Some(d) = from.out.pop_front() {
            to.handle_datagram(&d, now).unwrap();
            while let Some(m) = to.take(Class::App) {
                assert_eq!(m[0], msg::KEY_UPDATE);
                if let Err(e) = to.on_key_update(frag::body(&m)) {
                    return Some(e);
                }
            }
            to.after_input(false).unwrap();
        }
        None
    }

    fn pump(a: &mut Core13, b: &mut Core13) {
        for _ in 0..20 {
            assert!(deliver(a, b).is_none() && deliver(b, a).is_none());
            if a.out.is_empty() && b.out.is_empty() {
                return;
            }
        }
        panic!("did not settle");
    }

    #[test]
    fn a_sender_near_its_record_limit_rekeys_by_itself() {
        let (mut a, mut b) = pair(Alg::Aes128Gcm);
        a.write(b"before", &Default::default()).unwrap();
        pump(&mut a, &mut b);
        assert_eq!((a.send_epoch(), b.read().unwrap()), (Some(3), b"before".to_vec()));
        a.tx.last_mut().unwrap().set_seq_for_tests((1 << 24) - 1 - 1000);
        b.rx.last_mut().unwrap().set_top_for_tests((1 << 24) - 2 - 1000);
        a.write(b"last of the old key", &Default::default()).unwrap(); // the write that comes near the limit starts the KeyUpdate
        assert!(a.has_flight());
        pump(&mut a, &mut b);
        assert_eq!(a.send_epoch(), Some(4));
        assert_eq!(b.read().unwrap(), b"last of the old key");
        a.write(b"fresh", &Default::default()).unwrap();
        pump(&mut a, &mut b);
        assert_eq!(b.read().unwrap(), b"fresh");
        assert!(!a.tx.last().unwrap().near_limit());
        assert_eq!(a.tx.len(), 1, "the old sending key is gone");
    }

    #[test]
    fn chacha_does_not_rekey_at_the_aes_limit() {
        let (mut a, mut b) = pair(Alg::ChaCha20Poly1305);
        a.tx.last_mut().unwrap().set_seq_for_tests((1 << 24) + 5);
        b.rx.last_mut().unwrap().set_top_for_tests((1 << 24) + 4);
        a.write(b"x", &Default::default()).unwrap();
        pump(&mut a, &mut b);
        assert_eq!(a.send_epoch(), Some(3));
        assert_eq!(b.read().unwrap(), b"x");
    }

    #[test]
    fn a_malformed_keyupdate_is_refused_with_the_right_alert() {
        let (_, mut b) = pair(Alg::Aes128Gcm);
        for (body, alert_code) in [(&b""[..], alert::DECODE_ERROR), (&[0, 0][..], alert::DECODE_ERROR), (&[2][..], alert::ILLEGAL_PARAMETER)] {
            assert_eq!(b.on_key_update(body).unwrap_err().0, alert_code, "{body:?}");
        }
        assert_eq!(b.rx.len(), 1, "nothing was switched");
    }

    #[test]
    fn connection_id_messages_are_checked_and_answered_with_the_right_alerts() {
        // without a negotiated ID both messages are unexpected (RFC 9147 section 9)
        let (_, mut b) = pair(Alg::Aes128Gcm);
        assert_eq!(b.on_request_connection_id(&[1]).unwrap_err().0, alert::UNEXPECTED_MESSAGE);
        assert_eq!(b.on_new_connection_id(&[0, 2, 1, 7, 0]).unwrap_err().0, alert::UNEXPECTED_MESSAGE);
        // with one
        let (_, mut b) = pair(Alg::Aes128Gcm);
        b.set_cids(Some(&[1, 2, 3, 4]), Some(&[9, 9, 9, 9]), true);
        for (body, code) in [
            (&[][..], alert::DECODE_ERROR),                       // nothing
            (&[0, 0][..], alert::DECODE_ERROR),                   // no usage byte
            (&[0, 2, 1, 7, 0, 0][..], alert::DECODE_ERROR),       // trailing byte
            (&[0, 3, 5, 1, 2, 0][..], alert::DECODE_ERROR),       // an ID that runs past its list
            (&[0, 2, 1, 7, 2][..], alert::ILLEGAL_PARAMETER),     // unknown usage
            (&[0, 0, 0][..], alert::ILLEGAL_PARAMETER),           // no ID at all
            (&[0, 1, 0, 1][..], alert::ILLEGAL_PARAMETER),        // an empty ID
        ] {
            assert_eq!(b.on_new_connection_id(body).unwrap_err().0, code, "{body:?}");
        }
        assert_eq!(b.tx_cid(), &[9, 9, 9, 9], "nothing was switched");
        assert_eq!(b.on_request_connection_id(&[]).unwrap_err().0, alert::DECODE_ERROR);
        // a valid immediate update switches, a valid spare one does not
        b.on_new_connection_id(&[0, 5, 4, 5, 5, 5, 5, 0]).unwrap();
        assert_eq!(b.tx_cid(), &[5, 5, 5, 5]);
        b.on_new_connection_id(&[0, 5, 4, 6, 6, 6, 6, 1]).unwrap();
        assert_eq!((b.tx_cid(), b.spare_cids()), (&[5, 5, 5, 5][..], 1));
        assert!(b.use_next_connection_id() && b.tx_cid() == [6, 6, 6, 6]);
        // an endless stream of requests ends the connection with too_many_cids_requested
        let mut last = None;
        for _ in 0..40 {
            if let Err(e) = b.on_request_connection_id(&[1]) {
                last = Some(e.0);
                break;
            }
        }
        assert_eq!(last, Some(alert::TOO_MANY_CIDS_REQUESTED));
        // a peer that asked for no ID back cannot be sent a request, nor send NewConnectionId
        let (_, mut c) = pair(Alg::Aes128Gcm);
        c.set_cids(Some(&[1, 2, 3, 4]), Some(&[]), true);
        assert_eq!(c.on_new_connection_id(&[0, 2, 1, 7, 0]).unwrap_err().0, alert::UNEXPECTED_MESSAGE);
    }

    #[test]
    fn only_the_two_newest_receive_epochs_are_kept() {
        let (mut a, mut b) = pair(Alg::Aes256Gcm);
        for _ in 0..5 {
            a.key_update(false).unwrap();
            pump(&mut a, &mut b);
        }
        assert_eq!(a.send_epoch(), Some(8));
        assert_eq!(b.rx.iter().map(|o| o.epoch()).collect::<Vec<_>>(), vec![7, 8]);
    }
}
