//! DTLS 1.2 client handshake (RFC 6347 + the TLS 1.2 flow of RFC 5246 with ECDHE, AEAD and the extended master secret).

use super::core::{Core, DtlsError, Item, Timing};
use super::frag;
use super::record::{Opener, Sealer, VERSION};
use crate::api::{self, ClientConfig, PeerName};
use crate::tls::cert;
use crate::tls::conn::VerifyConfig;
use super::srtp::{self, DtlsOptions, SrtpKeys, SrtpProfile};
use crate::tls::handshake::{self as hs, alert, ext, msg, put_ext, put_u16, put_vec16, put_vec8};
use crate::tls::hs12 as h12;
use crate::tls::keylog::Exporter;
use crate::tls::keysched::Transcript;
use crate::tls::kx::{Ephemeral, Group};
use crate::tls::tls12::{self as t12, Keys12};
use crate::tls::util::ct_eq;
use std::sync::Arc;
use std::time::Instant;

const HELLO_VERIFY_REQUEST: u8 = 3;

enum Stage {
    /// First ClientHello sent; a HelloVerifyRequest or the ServerHello is next.
    Hello,
    Certificate,
    StatusOrKeyExchange,
    RequestOrDone,
    Finished,
    Done,
}

struct Offer {
    random: [u8; 32],
    suites: Vec<u16>,
    groups: Vec<Group>,
    alpn: Vec<Vec<u8>>,
    sni: Option<String>,
    ocsp: bool,
    srtp: Vec<SrtpProfile>,
    /// connection_id extension (RFC 9146): the ID we want in the records we receive
    cid: Option<Vec<u8>>,
    /// A client that took over from a dual hello: the exact ClientHello body that went out (its cookie field empty)
    dual_body: Option<Vec<u8>>,
}

/// What a DTLS 1.2 client needs to continue a handshake that a dual ClientHello (DTLS 1.3 + 1.2, see `Dtls13Client::new_dual`) started.
pub(crate) struct Dual12 {
    pub config: Arc<ClientConfig>,
    pub name: PeerName<'static>,
    pub opts: DtlsOptions,
    pub ch_body: Vec<u8>,
    pub random: [u8; 32],
    pub cid: Option<Vec<u8>>,
}

/// Everything the handshake collects between messages.
struct Hand {
    t: Transcript,
    log: Vec<u8>,
    sh: Option<h12::ServerHello12>,
    suite: Option<t12::Suite12>,
    chain: Vec<Vec<u8>>,
    staple: Option<Vec<u8>>,
    ske: Option<h12::Ske>,
    request: Option<(Vec<u16>, Vec<Vec<u8>>)>,
    master: Option<crate::tls::hashalg::Secret>,
    peer_keys: Option<Keys12>,
    group: Option<Group>,
}

/// Facts about the finished handshake.
pub(crate) struct Info {
    pub alpn: Option<Vec<u8>>,
    pub server_name: String,
    pub peer_chain: Vec<Vec<u8>>,
    pub suite: t12::Suite12,
    pub group: Group,
    pub exporter: Exporter,
    pub srtp: Option<SrtpProfile>,
}

/// A DTLS 1.2 client session. It is a sans-IO state machine: it does no network I/O and has no clock of its own.
///
/// The caller passes each received datagram to `handle_datagram`, then sends every datagram that `poll_transmit` returns, and keeps a timer for the
/// time `poll_timeout` reports, calling `handle_timeout` when it is reached. Once `is_handshaking` is `false` (and `error` is `None`),
/// `write` queues application data as datagrams and `read` returns what the peer sent.
/// Create it with [`DtlsClient::new`]; the first ClientHello is already queued for `poll_transmit`. See also [`Dtls13Client`](super::Dtls13Client) for DTLS 1.3.
pub struct DtlsClient {
    pub(crate) core: Core,
    vc: VerifyConfig,
    offer: Offer,
    eph: Ephemeral,
    stage: Stage,
    h: Hand,
    got_hvr: bool,
    opts: DtlsOptions,
    srtp_sel: Option<SrtpProfile>,
    pub(crate) info: Option<Info>,
    /// took over from a dual hello: a server that also speaks DTLS 1.3 must not have been talked down (RFC 8446 section 4.1.3)
    is_dual: bool,
}

fn client_hello_body(o: &Offer, cookie: &[u8]) -> Vec<u8> {
    if let Some(sent) = &o.dual_body {
        // the dual hello is repeated byte for byte; only the cookie field (after version, random and an empty session id) changes
        let mut b = sent[..35].to_vec();
        put_vec8(&mut b, cookie);
        b.extend_from_slice(&sent[36..]);
        return b;
    }
    let mut b = Vec::new();
    b.extend_from_slice(&VERSION);
    b.extend_from_slice(&o.random);
    put_vec8(&mut b, &[]); // no session id: no resumption
    put_vec8(&mut b, cookie);
    let mut suites = Vec::new();
    for c in &o.suites {
        put_u16(&mut suites, *c);
    }
    put_vec16(&mut b, &suites);
    put_vec8(&mut b, &[0]); // null compression only
    let mut e = Vec::new();
    if !o.srtp.is_empty() {
        put_ext(&mut e, srtp::EXT_USE_SRTP, &srtp::encode_offer(&o.srtp));
    }
    if let Some(c) = &o.cid {
        let mut v = Vec::new();
        put_vec8(&mut v, c);
        put_ext(&mut e, srtp::EXT_CONNECTION_ID, &v);
    }
    if let Some(name) = &o.sni {
        let mut sni = vec![0u8];
        put_vec16(&mut sni, name.as_bytes());
        let mut list = Vec::new();
        put_vec16(&mut list, &sni);
        put_ext(&mut e, ext::SERVER_NAME, &list);
    }
    if o.ocsp {
        put_ext(&mut e, ext::STATUS_REQUEST, &[1, 0, 0, 0, 0]);
    }
    if !o.alpn.is_empty() {
        let mut names = Vec::new();
        for a in &o.alpn {
            put_vec8(&mut names, a);
        }
        let mut list = Vec::new();
        put_vec16(&mut list, &names);
        put_ext(&mut e, ext::ALPN, &list);
    }
    let mut sigs = Vec::new();
    for s in h12::sig_algs12() {
        put_u16(&mut sigs, s);
    }
    let mut l = Vec::new();
    put_vec16(&mut l, &sigs);
    put_ext(&mut e, ext::SIGNATURE_ALGORITHMS, &l);
    let mut gs = Vec::new();
    for g in &o.groups {
        put_u16(&mut gs, g.code());
    }
    let mut l = Vec::new();
    put_vec16(&mut l, &gs);
    put_ext(&mut e, ext::SUPPORTED_GROUPS, &l);
    put_ext(&mut e, ext::EXTENDED_MASTER_SECRET, &[]);
    put_ext(&mut e, ext::RENEGOTIATION_INFO, &[0]);
    put_ext(&mut e, ext::EC_POINT_FORMATS, &[1, 0]);
    put_vec16(&mut b, &e);
    b
}

fn err_of(e: hs::HsError) -> (u8, DtlsError) {
    (e.alert, DtlsError::PeerMisbehaved(e.reason))
}

impl DtlsClient {
    /// A client for `name`. The first flight is queued: call `poll_transmit`.
    pub fn new(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant) -> Result<DtlsClient, DtlsError> {
        DtlsClient::new_with(config, name, now, DtlsOptions::default())
    }

    /// As `new`, with DTLS-SRTP and/or certificate-fingerprint pinning (`DtlsOptions`). With `peer_fingerprint` the server's certificate must
    /// be exactly the pinned one (its chain, validity and names are not examined); the key-exchange signature is still verified with its key.
    pub fn new_with(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions) -> Result<DtlsClient, DtlsError> {
        DtlsClient::build(config, name, now, opts, None)
    }

    /// Takes over from a dual ClientHello that is already on the wire: same random, same ClientHello bytes, no new first flight.
    pub(crate) fn from_dual(d: Dual12, now: Instant) -> Result<DtlsClient, DtlsError> {
        let mut c = DtlsClient::build(d.config.clone(), d.name.clone(), now, d.opts.clone(), Some(d))?;
        while c.poll_transmit().is_some() {} // the first ClientHello was sent by the dual client
        Ok(c)
    }

    fn build(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions, dual: Option<Dual12>) -> Result<DtlsClient, DtlsError> {
        if opts.srtp_required && opts.srtp.is_empty() {
            return Err(DtlsError::Config("srtp_required without any SRTP profile".into()));
        }
        let vc = api::verify_config(&config, &name, None, false);
        let groups: Vec<Group> = vc.prefs.groups.iter().copied().filter(|g| g.tls12_ok()).collect();
        let Some(first) = groups.first().copied() else {
            return Err(DtlsError::Config("no key-exchange group usable with DTLS 1.2".into()));
        };
        let suites = t12::offered_codes(&vc.prefs.suites);
        if suites.is_empty() {
            return Err(DtlsError::Config("no cipher suite usable with DTLS 1.2".into()));
        }
        let random = match &dual {
            Some(d) => d.random,
            None => crate::tls::random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?,
        };
        let eph = Ephemeral::generate(first).map_err(|_| DtlsError::Internal("random generator"))?;
        let sni = (!cert::host_is_ip(&vc.server_name)).then(|| vc.server_name.clone());
        let cid = match (&dual, opts.connection_id) {
            (Some(d), _) => d.cid.clone(),
            (None, None) => None,
            (None, Some(n)) if n <= srtp::MAX_CID => Some(crate::tls::random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?[..n].to_vec()),
            (None, Some(_)) => return Err(DtlsError::Config("connection_id longer than 32 bytes".into())),
        };
        // the dual hello carries no status_request, so no staple may be expected
        let ocsp = dual.is_none() && vc.ocsp != crate::tls::conn::OcspMode::Off;
        let is_dual = dual.is_some();
        let offer = Offer { random, suites, groups, alpn: vc.alpn.clone(), sni, ocsp, srtp: opts.srtp.clone(), cid: cid.clone(), dual_body: dual.map(|d| d.ch_body) };
        let mut core = Core::new(now, 0, 0);
        if let Some(c) = &cid {
            core.set_cids(Some(c), None, false);
        }
        core.accept_plain_alert = true;
        let ch = core.message(msg::CLIENT_HELLO, &client_hello_body(&offer, &[]));
        core.send_flight(vec![Item::Hs { epoch: 0, msg: ch }], true)?;
        let h = Hand { t: Transcript::new(), log: Vec::new(), sh: None, suite: None, chain: Vec::new(), staple: None, ske: None, request: None, master: None, peer_keys: None, group: None };
        Ok(DtlsClient { core, vc, offer, eph, stage: Stage::Hello, h, got_hvr: false, opts, srtp_sel: None, info: None, is_dual })
    }

    /// Sets the largest datagram this session builds, in bytes (clamped to 256..=65000; default 1200).
    /// Handshake messages are split to fit it; an application write that does not fit fails with `DtlsError::TooLarge`. Affects datagrams built after the call.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.core.mtu = mtu.clamp(256, 65_000);
    }
    /// Sets the retransmission timing (see [`Timing`]); the default is 1 s first wait, doubling up to 60 s, 7 retransmissions.
    pub fn set_timing(&mut self, t: Timing) {
        self.core.timing = t;
    }

    /// Feeds one received datagram to the session; `now` is the caller's current time.
    /// The datagram may hold several records. Records that fail to authenticate or repeat an earlier one are dropped silently. An error is fatal: the session is finished (a fatal alert, if one was queued, is still available from `poll_transmit`). Call `poll_transmit` after every call.
    pub fn handle_datagram(&mut self, data: &[u8], now: Instant) -> Result<(), DtlsError> {
        self.core.handle_datagram(data, now)?;
        self.run()?;
        // records that came ahead of their keys are looked at again once the handshake step installed them
        while self.core.redeliver()? {
            self.run()?;
        }
        Ok(())
    }

    /// Tells the session that time has advanced to `now` (call it when the time from `poll_timeout` is reached).
    /// If the retransmission deadline has passed, the last flight is queued again for `poll_transmit`; before the deadline it does nothing. Returns `DtlsError::Timeout` (and the session fails) once the retransmission limit in [`Timing`] is used up.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsError> {
        match self.core.handle_timeout(now) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.core.failed = Some(e.clone());
                Err(e)
            }
        }
    }

    fn run(&mut self) -> Result<(), DtlsError> {
        let mut produced = false;
        loop {
            if self.core.failed.is_some() {
                return Err(self.core.failed.clone().unwrap());
            }
            if matches!(self.stage, Stage::Finished) {
                // the server's Finished is only taken after its ChangeCipherSpec
                if self.core.reasm.peek_type() == Some(msg::FINISHED) && !self.core.ccs_seen {
                    break;
                }
            }
            let Some(m) = self.core.reasm.take() else { break };
            match self.step(m) {
                Ok(p) => produced |= p,
                Err((alert, e)) => {
                    let e = self.core.fail(alert, e);
                    return Err(e);
                }
            }
        }
        self.core.maybe_retransmit_on_duplicate(produced).map_err(|e| self.core.fail(alert::INTERNAL_ERROR, e))
    }

    /// Handles one complete handshake message; `true` when a new flight went out.
    fn step(&mut self, m: Vec<u8>) -> Result<bool, (u8, DtlsError)> {
        let ty = m[0];
        let mis = |reason: &'static str| (alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved(reason));
        match self.stage {
            Stage::Hello => match ty {
                HELLO_VERIFY_REQUEST => {
                    if self.got_hvr {
                        return Err(mis("a second HelloVerifyRequest"));
                    }
                    let b = frag::body(&m);
                    let mut r = hs::Rd(b);
                    let ver = r.u16().map_err(err_of)?;
                    let cookie = r.vec8().map_err(err_of)?.to_vec();
                    r.done().map_err(err_of)?;
                    if ver != 0xfefd && ver != 0xfeff {
                        return Err((alert::PROTOCOL_VERSION, DtlsError::PeerMisbehaved("HelloVerifyRequest with an unknown version")));
                    }
                    if cookie.is_empty() {
                        return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("empty cookie")));
                    }
                    self.got_hvr = true;
                    let ch = self.core.message(msg::CLIENT_HELLO, &client_hello_body(&self.offer, &cookie));
                    self.h.t = Transcript::new();
                    self.h.t.update(&ch); // the first ClientHello and the HelloVerifyRequest are not part of the hash (RFC 6347 4.2.6)
                    self.h.log = ch.clone();
                    self.core.send_flight(vec![Item::Hs { epoch: 0, msg: ch }], true).map_err(|e| (alert::INTERNAL_ERROR, e))?;
                    Ok(true)
                }
                msg::SERVER_HELLO => {
                    if !self.got_hvr {
                        // no cookie exchange: the first ClientHello is part of the hash
                        let ch = frag::encode_message(msg::CLIENT_HELLO, 0, &client_hello_body(&self.offer, &[]));
                        self.h.t.update(&ch);
                        self.h.log = ch;
                    }
                    let mut body = frag::tls_form(&m);
                    // parsers shared with TLS 1.2 expect the version 0x0303
                    if body.len() < 6 || body[4..6] != VERSION {
                        return Err((alert::PROTOCOL_VERSION, DtlsError::Incompatible("the server did not select DTLS 1.2")));
                    }
                    body[4..6].copy_from_slice(&[3, 3]);
                    if self.is_dual && body.len() >= 4 + 2 + 32 && body[4 + 2 + 24..4 + 2 + 32] == *b"DOWNGRD\x01" {
                        return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("downgrade sentinel in the ServerHello random")));
                    }
                    let sh = h12::parse_server_hello12_full(&body[4..], &self.offer.suites, &self.offer.alpn, self.offer.sni.is_some(), &[], self.offer.ocsp, false, !self.offer.srtp.is_empty(), self.offer.cid.is_some(), self.opts.allow_no_ems).map_err(err_of)?;
                    if sh.resumed || sh.ticket_ack {
                        return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("resumption was not offered")));
                    }
                    if let Some(d) = &sh.srtp {
                        self.srtp_sel = Some(srtp::parse_selected(d, &self.offer.srtp).map_err(|r| (alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved(r)))?);
                    } else if self.opts.srtp_required {
                        return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("the server did not agree on an SRTP profile")));
                    }
                    // connection_id (RFC 9146): the server's ID goes into our protected records, and those to us must carry ours; no answer, no IDs
                    if let Some(mine) = &self.offer.cid {
                        match &sh.connection_id {
                            Some(d) => {
                                let mut r = hs::Rd(d);
                                let theirs = r.vec8().map_err(err_of)?.to_vec();
                                r.done().map_err(err_of)?;
                                self.core.set_cids(Some(mine), Some(&theirs), true);
                            }
                            None => self.core.set_cids(Some(&[]), Some(&[]), false),
                        }
                    }
                    let suite = t12::suite12(sh.suite).expect("checked by the parser");
                    self.h.t.select(suite.hash());
                    self.h.t.update(&m);
                    self.h.log.extend_from_slice(&m);
                    self.h.suite = Some(suite);
                    self.h.sh = Some(sh);
                    self.core.accept_plain_alert = false;
                    self.stage = Stage::Certificate;
                    Ok(false)
                }
                _ => Err(mis("expected HelloVerifyRequest or ServerHello")),
            },
            Stage::Certificate => {
                if ty != msg::CERTIFICATE {
                    return Err(mis("expected Certificate"));
                }
                let chain = h12::parse_certificate12(frag::body(&m)).map_err(err_of)?;
                if chain.is_empty() {
                    return Err((alert::BAD_CERTIFICATE, DtlsError::PeerMisbehaved("empty certificate list")));
                }
                self.h.chain = chain;
                self.note(&m);
                self.stage = Stage::StatusOrKeyExchange;
                Ok(false)
            }
            Stage::StatusOrKeyExchange => {
                if ty == h12::msg::CERTIFICATE_STATUS {
                    if !self.h.sh.as_ref().unwrap().status_ack || self.h.staple.is_some() {
                        return Err(mis("unsolicited CertificateStatus"));
                    }
                    self.h.staple = Some(h12::parse_certificate_status(frag::body(&m)).map_err(err_of)?);
                    self.note(&m);
                    return Ok(false);
                }
                if ty != h12::msg::SERVER_KEY_EXCHANGE {
                    return Err(mis("expected ServerKeyExchange"));
                }
                self.on_server_key_exchange(&m)?;
                self.stage = Stage::RequestOrDone;
                Ok(false)
            }
            Stage::RequestOrDone => {
                if ty == msg::CERTIFICATE_REQUEST && self.h.request.is_none() {
                    self.h.request = Some(h12::parse_certificate_request12_full(frag::body(&m)).map_err(err_of)?);
                    self.note(&m);
                    return Ok(false);
                }
                if ty != h12::msg::SERVER_HELLO_DONE || frag::body(&m).len() != 0 {
                    return Err(mis("expected ServerHelloDone"));
                }
                self.note(&m);
                self.send_client_flight()?;
                self.stage = Stage::Finished;
                Ok(true)
            }
            Stage::Finished => {
                if ty != msg::FINISHED {
                    return Err(mis("expected Finished"));
                }
                let suite = self.h.suite.unwrap();
                let hash = suite.hash();
                let got = hs::parse_finished(frag::body(&m), 12).map_err(err_of)?;
                let master = self.h.master.as_ref().unwrap();
                if !ct_eq(got, &t12::verify_data(hash, master.as_slice(), false, self.h.t.hash().as_slice())) {
                    return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("server Finished does not verify")));
                }
                let sh = self.h.sh.take().unwrap();
                self.info = Some(Info {
                    alpn: sh.alpn,
                    server_name: self.vc.server_name.clone(),
                    peer_chain: std::mem::take(&mut self.h.chain),
                    suite,
                    group: self.h.group.unwrap(),
                    exporter: Exporter::V12 { hash, master: master.clone(), client_random: self.offer.random, server_random: sh.random },
                    srtp: self.srtp_sel,
                });
                self.core.stop_timer();
                // the server's Finished acknowledges our flight: nothing left to resend, and repeats of the server flight need no reply
                self.core.flight.clear();
                self.core.mark_established();
                self.stage = Stage::Done;
                Ok(false)
            }
            Stage::Done => Ok(false), // a late duplicate: handled by the retransmission logic
        }
    }

    fn note(&mut self, m: &[u8]) {
        self.h.t.update(m);
        self.h.log.extend_from_slice(m);
    }

    fn on_server_key_exchange(&mut self, m: &[u8]) -> Result<(), (u8, DtlsError)> {
        let sh = self.h.sh.as_ref().unwrap();
        let suite = self.h.suite.unwrap();
        let refs: Vec<&[u8]> = self.h.chain.iter().map(Vec::as_slice).collect();
        let now = self.vc.now.unwrap_or_else(cert::now_unix);
        let chk = self.vc.checks(self.h.staple.as_deref());
        let leaf = if let Some(fp) = &self.opts.peer_fingerprint {
            // pinned certificate (WebRTC): exactly this certificate is trusted, nothing else is looked at
            if !fp.matches(refs[0]) {
                return Err((alert::BAD_CERTIFICATE, DtlsError::Certificate("the certificate does not match the pinned fingerprint".into())));
            }
            cert::Certificate::parse(refs[0]).map_err(|_| (alert::BAD_CERTIFICATE, DtlsError::Certificate("the pinned certificate does not parse".into())))?
        } else {
            match cert::verify_server_chain_checks(&refs, &self.vc.roots, now, &self.vc.server_name, &chk) {
                Ok(l) => l,
                Err(e) => return Err((e.alert(), DtlsError::Certificate(e.to_string()))),
            }
        };
        let auth = match leaf.key {
            cert::PublicKey::Rsa { .. } => t12::Auth::Rsa,
            _ => t12::Auth::Ecdsa,
        };
        if auth != suite.auth {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the certificate key does not fit the cipher suite")));
        }
        let ske = h12::parse_server_key_exchange(frag::body(m)).map_err(err_of)?;
        let Some(group) = Group::from_code(ske.group).filter(|g| g.tls12_ok() && self.offer.groups.contains(g)) else {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server chose a key-exchange group that was not offered")));
        };
        hs::check_offered_scheme(ske.scheme, &h12::sig_algs12()).map_err(err_of)?;
        let signed = h12::ske_signed(&self.offer.random, &sh.random, &ske.params);
        if !cert::verify_tls12_signature(&leaf.key, ske.scheme, &signed, &ske.sig) {
            return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("ServerKeyExchange signature is invalid")));
        }
        self.h.group = Some(group);
        self.h.ske = Some(ske);
        self.note(m);
        Ok(())
    }

    fn send_client_flight(&mut self) -> Result<(), (u8, DtlsError)> {
        let internal = |e: DtlsError| (alert::INTERNAL_ERROR, e);
        let suite = self.h.suite.unwrap();
        let hash = suite.hash();
        let ske = self.h.ske.take().unwrap();
        let group = self.h.group.unwrap();
        let sh_random = self.h.sh.as_ref().unwrap().random;
        let eph = if self.eph.group() == group { std::mem::replace(&mut self.eph, Ephemeral::generate(group).map_err(|_| internal(DtlsError::Internal("random generator")))?) } else { Ephemeral::generate(group).map_err(|_| internal(DtlsError::Internal("random generator")))? };
        let Some(pms) = eph.agree(&ske.point) else {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server sent an invalid key-exchange value")));
        };
        let mut items: Vec<Item> = Vec::new();
        let mut sign_with = None;
        let chosen = match &self.h.request {
            Some((sigs, authorities)) => self.vc.client_auth().pick(sigs, authorities),
            None => None,
        };
        if let Some((sigs, _)) = &self.h.request {
            let id = chosen.as_deref();
            let usable = id.and_then(|id| hs::select_signature_scheme(id.key.schemes12(), sigs).map(|s| (id, s)));
            let body = match usable {
                Some((id, _)) => {
                    let c: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
                    h12::certificate12(&c)
                }
                None => h12::certificate12(&[]),
            };
            let cm = self.core.message(msg::CERTIFICATE, &body[4..]);
            self.note(&cm);
            items.push(Item::Hs { epoch: 0, msg: cm });
            sign_with = usable;
        }
        let cke_body = h12::client_key_exchange(eph.public());
        let cke = self.core.message(h12::msg::CLIENT_KEY_EXCHANGE, &cke_body[4..]);
        self.note(&cke);
        items.push(Item::Hs { epoch: 0, msg: cke });
        // extended master secret: the session hash covers everything up to and including ClientKeyExchange
        let master = if self.h.sh.as_ref().unwrap().ems {
            t12::extended_master_secret(hash, pms.as_slice(), self.h.t.hash().as_slice())
        } else {
            t12::legacy_master_secret(hash, pms.as_slice(), &self.offer.random, &sh_random)
        };
        drop((pms, eph));
        if let Some((id, scheme)) = sign_with {
            let sig = id.key.sign(scheme, &self.h.log).map_err(|_| (alert::INTERNAL_ERROR, DtlsError::Internal("client signing failed")))?;
            let cv_body = hs::certificate_verify_any(scheme, &sig);
            let cv = self.core.message(msg::CERTIFICATE_VERIFY, &cv_body[4..]);
            self.note(&cv);
            items.push(Item::Hs { epoch: 0, msg: cv });
        }
        crate::tls::keylog::log_master12(&self.vc.prefs.key_log, &self.offer.random, &master);
        let (ck, sk) = t12::key_block(suite, master.as_slice(), &self.offer.random, &sh_random);
        items.push(Item::Ccs);
        self.core.install_tx(Sealer::new(&ck, 1));
        self.core.rx = Some(Opener::new(&sk, 1));
        let fin_body = hs::finished(&t12::verify_data(hash, master.as_slice(), true, self.h.t.hash().as_slice()));
        let fin = self.core.message(msg::FINISHED, &fin_body[4..]);
        self.h.t.update(&fin);
        items.push(Item::Hs { epoch: 1, msg: fin });
        self.h.master = Some(master);
        self.h.peer_keys = None;
        self.core.send_flight(items, true).map_err(internal)
    }

    // ---- connection interface

    /// Takes the next datagram to send to the peer, or `None` when nothing is waiting.
    /// Call it in a loop until it returns `None` after every `handle_datagram`, `handle_timeout`, `write` and `close`.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.core.out.pop_front()
    }
    /// The time at which `handle_timeout` should next be called, or `None` when no retransmission timer is running.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.core.poll_timeout()
    }
    /// The fatal error that ended this session, if any (a session returned by `Listener::accept` can already carry one).
    pub fn error(&self) -> Option<&DtlsError> {
        self.core.failed.as_ref()
    }
    /// DTLS 1.2 sessions are never resumed.
    pub fn resumed(&self) -> bool {
        false
    }
    /// The connection ID (RFC 9146) the server must put in the records it sends us, when one was negotiated.
    pub fn connection_id(&self) -> Option<&[u8]> {
        self.core.cid_negotiated().then(|| self.core.rx_cid())
    }
    /// The connection ID we put in the records we send.
    pub fn peer_connection_id(&self) -> Option<&[u8]> {
        self.core.cid_negotiated().then(|| self.core.tx_cid())
    }
    /// `true` from the start until the handshake finishes or the session fails.
    pub fn is_handshaking(&self) -> bool {
        !self.core.established && self.core.failed.is_none()
    }
    /// Sends one application-data message: it becomes exactly one datagram, queued for `poll_transmit`.
    /// Fails with `DtlsError::NotConnected` before the handshake is finished, `DtlsError::Closed` after `close`, `DtlsError::TooLarge` when the message plus record overhead exceeds the MTU (DTLS never splits application data), or the session's earlier fatal error.
    pub fn write(&mut self, data: &[u8]) -> Result<(), DtlsError> {
        self.core.write(data, &self.opts)
    }
    /// Takes the next received application-data message (one datagram's payload), or `None` when none is waiting.
    pub fn read(&mut self) -> Option<Vec<u8>> {
        self.core.read()
    }
    /// Starts an orderly close: queues a `close_notify` alert for `poll_transmit` (only if the handshake had finished) and makes later `write` calls fail with `DtlsError::Closed`. It does not wait for the peer.
    pub fn close(&mut self) {
        self.core.close();
    }
    /// `true` once the peer's `close_notify` alert has been received.
    pub fn peer_closed(&self) -> bool {
        self.core.peer_closed()
    }
    /// TLS cipher suite code (for example 0xC02B) of the finished handshake.
    pub fn cipher_suite(&self) -> Option<u16> {
        self.info.as_ref().map(|i| i.suite.code)
    }
    /// Key-exchange group code (for example 23 for secp256r1) of the finished handshake.
    pub fn key_exchange_group(&self) -> Option<u16> {
        self.info.as_ref().map(|i| i.group.code())
    }
    /// The protocol name of the finished handshake, `"DTLS 1.2"` or `"DTLS 1.3"`; `None` before it finishes.
    pub fn protocol(&self) -> Option<&'static str> {
        self.info.as_ref().map(|_| "DTLS 1.2")
    }
    /// The server name this client connected to (also the name its certificate checks use); `None` before the handshake finishes.
    pub fn server_name(&self) -> Option<&str> {
        self.info.as_ref().map(|i| i.server_name.as_str())
    }
    /// The application protocol (ALPN) both sides agreed on, as bytes, or `None` if none was negotiated or the handshake is unfinished.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.info.as_ref().and_then(|i| i.alpn.as_deref())
    }
    /// The peer's certificate chain, each entry one DER-encoded certificate (leaf first); empty when the peer sent none or the handshake is unfinished.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.info.as_ref().map_or(&[], |i| &i.peer_chain)
    }
    /// The SRTP profile agreed with the server (`None`: none offered or agreed).
    pub fn srtp_profile(&self) -> Option<SrtpProfile> {
        self.info.as_ref().and_then(|i| i.srtp)
    }
    /// The SRTP keys (RFC 5764 section 4.2) once the handshake finished and a profile was agreed.
    pub fn srtp_keys(&self) -> Option<SrtpKeys> {
        let i = self.info.as_ref()?;
        let p = i.srtp?;
        let mut out = vec![0u8; SrtpKeys::export_len(p)];
        i.exporter.export(srtp::EXPORT_LABEL, None, &mut out).ok()?;
        Some(SrtpKeys::split(p, &out))
    }
    /// RFC 5705 keying material exporter (usable once the handshake finished).
    pub fn export_keying_material(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), DtlsError> {
        let i = self.info.as_ref().ok_or(DtlsError::NotConnected)?;
        i.exporter.export(label, context, out).map_err(|_| DtlsError::Config("bad exporter label, context or length".into()))
    }
}
