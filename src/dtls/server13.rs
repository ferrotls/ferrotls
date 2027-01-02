//! DTLS 1.3 server (RFC 9147): the stateless HelloRetryRequest cookie exchange (`Listener13`) and the per-peer handshake (`Dtls13Server`).

use super::client13::{V12, V13};
use super::core::DtlsError;
use super::core13::{Class, Core13, EPOCH_APP, EPOCH_EARLY, EPOCH_HANDSHAKE};
use super::frag;
use super::ks13::Ks;
use super::rec13::{self, Opener13, Rec, Sealer13};
use super::srtp::{self, DtlsOptions, SrtpKeys, SrtpProfile};
use crate::api::ServerConfig;
use crate::tls::aead::Alg;
use crate::tls::cert;
use crate::tls::conn::{self, PickFail};
use crate::tls::handshake::{self as hs, alert, ext, msg, put_ext, put_u16, put_vec16, put_vec8};
use crate::tls::hashalg::{HashAlg, Secret};
use crate::tls::ticket::{self, TicketState};
use crate::tls::keysched::Transcript;
use crate::tls::kx::{Ephemeral, Group};
use crate::tls::util::ct_eq;
use crate::tls::{hmac, random};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn is_rsa_scheme(sc: u16) -> bool {
    matches!(sc, hs::SIG_RSA_PSS_RSAE_SHA256 | hs::SIG_RSA_PSS_RSAE_SHA384 | hs::SIG_RSA_PSS_RSAE_SHA512)
}

fn err_of(e: hs::HsError) -> (u8, DtlsError) {
    (e.alert, DtlsError::PeerMisbehaved(e.reason))
}

fn internal(m: &'static str) -> (u8, DtlsError) {
    (alert::INTERNAL_ERROR, DtlsError::Internal(m))
}

/// A parsed DTLS 1.3 ClientHello.
pub(crate) struct ClientHello13 {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub versions: Vec<u16>,
    pub groups: Vec<u16>,
    pub shares: Vec<(u16, Vec<u8>)>,
    pub sig_algs: Vec<u16>,
    /// No `signature_algorithms` in the hello (allowed with a `pre_shared_key` offer, RFC 8446 section 4.2.3): a handshake that needs a
    /// certificate fails with `missing_extension`.
    pub sig_algs_absent: bool,
    pub server_name: Option<String>,
    pub alpn: Option<Vec<Vec<u8>>>,
    pub cookie: Option<Vec<u8>>,
    pub use_srtp: Option<Vec<u8>>,
    pub psk_modes: Vec<u8>,
    pub psk: Option<hs::PskOffer>,
    pub early_data: bool,
    /// connection_id extension (RFC 9146): the ID the client wants in our records
    pub cid: Option<Vec<u8>>,
    /// post_handshake_auth (RFC 8446 section 4.2.6): the client will answer a CertificateRequest sent after the handshake
    pub post_handshake_auth: bool,
}

/// What can be read from the first fragment of a ClientHello that is split over several datagrams (a hybrid key share makes the second
/// ClientHello of a handshake that long): the offered versions, the session id and the cookie. Extensions are read in order while they are
/// complete; `None` when the fragment ends before `supported_versions` or does not look like a ClientHello at all. FerroTLS puts
/// supported_versions and the cookie first, so both are found in the first fragment; a hello that hides its cookie further back is not served.
pub(crate) struct HelloPrefix {
    pub versions: Vec<u16>,
    pub session_id: Vec<u8>,
    pub cookie: Option<Vec<u8>>,
}

pub(crate) fn client_hello_prefix(data: &[u8]) -> Option<HelloPrefix> {
    let mut r = hs::Rd(data);
    if r.u16().ok()? != 0xfefd {
        return None;
    }
    r.take(32).ok()?;
    let session_id = r.vec8().ok()?.to_vec();
    if session_id.len() > 32 || !r.vec8().ok()?.is_empty() {
        return None;
    }
    r.vec16().ok()?; // cipher suites
    if r.vec8().ok()? != [0] {
        return None;
    }
    let total = r.u16().ok()? as usize;
    let mut rest = r.0;
    let mut seen = 0usize;
    let (mut versions, mut cookie) = (None, None);
    while seen < total && rest.len() >= 4 {
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if rest.len() < 4 + len {
            break; // this extension is cut off by the end of the fragment
        }
        let body = &rest[4..4 + len];
        match ty {
            ext::SUPPORTED_VERSIONS => {
                let mut vr = hs::Rd(body);
                versions = Some(hs::u16_list(vr.vec8().ok()?).ok()?);
            }
            ext::COOKIE => {
                let mut c = hs::Rd(body);
                cookie = Some(c.vec16().ok()?.to_vec());
            }
            _ => {}
        }
        seen += 4 + len;
        rest = &rest[4 + len..];
        if versions.is_some() && cookie.is_some() {
            break;
        }
    }
    Some(HelloPrefix { versions: versions?, session_id, cookie })
}

pub(crate) fn parse_client_hello13(body: &[u8]) -> Result<ClientHello13, hs::HsError> {
    let mut r = hs::Rd(body);
    if r.u16()? != 0xfefd {
        return hs::err(alert::PROTOCOL_VERSION, "legacy_version of a DTLS 1.3 ClientHello must be DTLS 1.2");
    }
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id = r.vec8()?.to_vec();
    if session_id.len() > 32 {
        return hs::err(alert::ILLEGAL_PARAMETER, "session_id longer than 32 bytes");
    }
    if !r.vec8()?.is_empty() {
        return hs::err(alert::ILLEGAL_PARAMETER, "legacy_cookie must be empty in DTLS 1.3");
    }
    let suites = hs::u16_list(r.vec16()?)?;
    if suites.is_empty() {
        return hs::err(alert::DECODE_ERROR, "empty cipher suite list");
    }
    if r.vec8()? != [0] {
        return hs::err(alert::ILLEGAL_PARAMETER, "legacy_compression_methods must be the null method only");
    }
    let block = r.vec16()?;
    r.done()?;
    let exts = hs::parse_extensions(block)?;
    let mut vr = hs::Rd(hs::find(&exts, ext::SUPPORTED_VERSIONS).ok_or(hs::HsError { alert: alert::MISSING_EXTENSION, reason: "supported_versions missing" })?);
    let versions = hs::u16_list(vr.vec8()?)?;
    vr.done()?;
    // supported_groups and key_share come together or not at all (RFC 8446 section 9.2); both may be left out by a client that offers psk_ke
    // only, which `parse_client_hello13` checks once the PSK extensions are known
    let groups = match hs::find(&exts, ext::SUPPORTED_GROUPS) {
        Some(d) => {
            let mut gr = hs::Rd(d);
            let g = hs::u16_list(gr.vec16()?)?;
            gr.done()?;
            g
        }
        None if hs::find(&exts, ext::KEY_SHARE).is_none() => Vec::new(),
        None => return hs::err(alert::MISSING_EXTENSION, "supported_groups missing"),
    };
    let (sig_algs, sig_algs_absent) = match hs::find(&exts, ext::SIGNATURE_ALGORITHMS) {
        Some(d) => {
            let mut sr = hs::Rd(d);
            let l = hs::u16_list(sr.vec16()?)?;
            sr.done()?;
            (l, false)
        }
        None if hs::find(&exts, ext::PRE_SHARED_KEY).is_some() => (Vec::new(), true),
        None => return hs::err(alert::MISSING_EXTENSION, "signature_algorithms missing"),
    };
    let mut shares = Vec::new();
    if let Some(d) = hs::find(&exts, ext::KEY_SHARE) {
        let mut kr = hs::Rd(d);
        let list = kr.vec16()?;
        kr.done()?;
        let mut lr = hs::Rd(list);
        while !lr.is_empty() {
            let g = lr.u16()?;
            let k = lr.vec16()?.to_vec();
            if shares.iter().any(|(x, _)| *x == g) {
                return hs::err(alert::ILLEGAL_PARAMETER, "duplicate key_share group");
            }
            shares.push((g, k));
        }
    }
    // RFC 8446 section 9.2: supported_groups and key_share come together (an empty client_shares list is fine); the TLS server holds to this too
    if !groups.is_empty() && hs::find(&exts, ext::KEY_SHARE).is_none() {
        return hs::err(alert::MISSING_EXTENSION, "key_share missing");
    }
    let server_name = match hs::find(&exts, ext::SERVER_NAME) {
        Some(d) => hs::parse_server_name(d)?,
        None => None,
    };
    let alpn = match hs::find(&exts, ext::ALPN) {
        Some(d) => Some(hs::parse_alpn_list(d)?),
        None => None,
    };
    let cookie = match hs::find(&exts, ext::COOKIE) {
        Some(d) => {
            let mut c = hs::Rd(d);
            let v = c.vec16()?.to_vec();
            c.done()?;
            Some(v)
        }
        None => None,
    };
    let use_srtp = hs::find(&exts, srtp::EXT_USE_SRTP).map(<[u8]>::to_vec);
    let cid = match hs::find(&exts, srtp::EXT_CONNECTION_ID) {
        Some(d) => {
            let mut c = hs::Rd(d);
            let v = c.vec8()?.to_vec();
            c.done()?;
            Some(v)
        }
        None => None,
    };
    let psk_modes = match hs::find(&exts, ext::PSK_KEY_EXCHANGE_MODES) {
        Some(d) => {
            let mut mr = hs::Rd(d);
            let m = mr.vec8()?;
            mr.done()?;
            if m.is_empty() {
                return hs::err(alert::DECODE_ERROR, "empty psk_key_exchange_modes");
            }
            m.to_vec()
        }
        None => Vec::new(),
    };
    let psk = match hs::find(&exts, ext::PRE_SHARED_KEY) {
        None => None,
        Some(d) => {
            // RFC 8446 section 4.2.11: the last extension, and only together with psk_key_exchange_modes
            if exts.last().map(|(t, _)| *t) != Some(ext::PRE_SHARED_KEY) {
                return hs::err(alert::ILLEGAL_PARAMETER, "pre_shared_key is not the last extension");
            }
            if psk_modes.is_empty() {
                return hs::err(alert::MISSING_EXTENSION, "pre_shared_key without psk_key_exchange_modes");
            }
            Some(hs::parse_psk_offer(d)?)
        }
    };
    if groups.is_empty() && !(psk.is_some() && psk_modes.contains(&0)) {
        return hs::err(alert::MISSING_EXTENSION, "supported_groups missing");
    }
    let early_data = match hs::find(&exts, ext::EARLY_DATA) {
        None => false,
        Some([]) => true,
        Some(_) => return hs::err(alert::DECODE_ERROR, "early_data in ClientHello must be empty"),
    };
    let post_handshake_auth = match hs::find(&exts, ext::POST_HANDSHAKE_AUTH) {
        None => false,
        Some([]) => true,
        Some(_) => return hs::err(alert::DECODE_ERROR, "post_handshake_auth in ClientHello must be empty"),
    };
    Ok(ClientHello13 { random, session_id, suites, versions, groups, shares, sig_algs, sig_algs_absent, server_name, alpn, cookie, use_srtp, psk_modes, psk, early_data, cid, post_handshake_auth })
}

/// ServerHello / HelloRetryRequest body (DTLS form: legacy_version 0xFEFD, selected version 0xFEFC).
fn server_hello_body(random: &[u8; 32], sid: &[u8], suite: u16, group: Option<u16>, share: Option<&[u8]>, cookie: Option<&[u8]>, psk: Option<u16>, cid: Option<&[u8]>) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&V12);
    b.extend_from_slice(random);
    // RFC 9147 section 5.2: DTLS servers must not echo the client's legacy_session_id (a client may send one it cached from DTLS 1.2)
    let _ = sid;
    put_vec8(&mut b, &[]);
    put_u16(&mut b, suite);
    b.push(0);
    let mut e = Vec::new();
    put_ext(&mut e, ext::SUPPORTED_VERSIONS, &V13);
    // A HelloRetryRequest names a group only when the client has to send a new share (RFC 8446 section 4.2.8: the group must not be one it
    // already offered a share for), so a cookie-only retry carries no key_share.
    if let Some(group) = group {
        let mut ks = Vec::new();
        put_u16(&mut ks, group);
        if let Some(s) = share {
            put_vec16(&mut ks, s);
        }
        put_ext(&mut e, ext::KEY_SHARE, &ks);
    }
    if let Some(i) = psk {
        put_ext(&mut e, ext::PRE_SHARED_KEY, &i.to_be_bytes());
    }
    if let Some(c) = cookie {
        let mut l = Vec::new();
        put_vec16(&mut l, c);
        put_ext(&mut e, ext::COOKIE, &l);
    }
    // connection_id (RFC 9146, carried in CH and SH): the ID the client must put in the records it sends us
    if let Some(c) = cid {
        let mut v = Vec::new();
        put_vec8(&mut v, c);
        put_ext(&mut e, srtp::EXT_CONNECTION_ID, &v);
    }
    put_vec16(&mut b, &e);
    b
}

const COOKIE_TAG: usize = 16;

/// What the cookie of a HelloRetryRequest carries (RFC 9147 section 5.1: the server keeps no state, so it is in the cookie).
struct CookieData {
    suite: u16,
    group: u16,
    /// whether the HelloRetryRequest asked for a new share of `group`
    ask_share: bool,
    session_id: Vec<u8>,
    ch1_hash: Vec<u8>,
    /// `request_digest` of the first ClientHello: the second one must say the same (RFC 8446 section 4.1.2)
    req_digest: Vec<u8>,
}

fn cookie_body(c: &CookieData) -> Vec<u8> {
    let mut b = Vec::new();
    put_u16(&mut b, c.suite);
    put_u16(&mut b, c.group);
    b.push(c.ask_share as u8);
    put_vec8(&mut b, &c.session_id);
    put_vec8(&mut b, &c.ch1_hash);
    put_vec8(&mut b, &c.req_digest);
    b
}

fn parse_cookie_body(b: &[u8]) -> Option<CookieData> {
    let mut r = hs::Rd(b);
    let suite = r.u16().ok()?;
    let group = r.u16().ok()?;
    let ask_share = match r.u8().ok()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let session_id = r.vec8().ok()?.to_vec();
    let ch1_hash = r.vec8().ok()?.to_vec();
    let req_digest = r.vec8().ok()?.to_vec();
    r.done().ok()?;
    Some(CookieData { suite, group, ask_share, session_id, ch1_hash, req_digest })
}

/// A digest of what a ClientHello asks for: everything the second ClientHello after a HelloRetryRequest must repeat unchanged (RFC 8446 section
/// 4.1.2): the fixed fields and every extension except key_share, pre_shared_key, early_data, cookie and padding (which may change), sorted by type.
/// The cookie carries it, so the stateless listener can refuse a second hello that differs without keeping the first.
fn request_digest(body: &[u8]) -> Option<Vec<u8>> {
    let mut r = hs::Rd(body);
    let mut input = Vec::new();
    input.extend_from_slice(r.take(2).ok()?);
    input.extend_from_slice(r.take(32).ok()?);
    for _ in 0..2 {
        put_vec8(&mut input, r.vec8().ok()?); // legacy_session_id, legacy_cookie
    }
    put_vec16(&mut input, r.vec16().ok()?); // cipher suites
    put_vec8(&mut input, r.vec8().ok()?); // compression methods
    let block = r.vec16().ok()?;
    r.done().ok()?;
    // sorted by type: wolfSSL's second ClientHello lists supported_versions and psk_key_exchange_modes in the other order than its first one; the
    // content has to match, the order carries no meaning (the TLS server, which keeps the first hello, also compares the order)
    let mut exts: Vec<_> = hs::parse_extensions(block).ok()?.into_iter().filter(|(t, _)| !matches!(*t, ext::KEY_SHARE | ext::PRE_SHARED_KEY | ext::EARLY_DATA | ext::COOKIE | 21)).collect();
    exts.sort_by_key(|(t, _)| *t);
    for (t, d) in exts {
        put_u16(&mut input, t);
        put_vec16(&mut input, d);
    }
    // 16 bytes: the cookie must stay small (the HelloRetryRequest has to be shorter than the hello it answers); it is inside a MAC'd cookie, so
    // an attacker would need a second preimage of the truncated hash
    Some(HashAlg::Sha256.digest(&input).as_slice()[..16].to_vec())
}

/// Who answers a ClientHello that arrived with no valid cookie or the first of a stateful exchange.
pub enum Accept13 {
    /// Send this HelloRetryRequest datagram back; no state was kept.
    Reply(Vec<u8>),
    /// A ClientHello with a valid cookie: the session (it has already consumed the datagram).
    Session(Box<Dtls13Server>),
    /// Not a usable ClientHello: drop it.
    Ignore,
}

struct Secrets {
    current: [u8; 32],
    previous: [u8; 32],
    rotated: Instant,
}

/// Stateless cookie exchange in front of a DTLS 1.3 handshake: the HelloRetryRequest carries an HMAC-SHA-256 cookie over the peer's
/// address and the data needed to rebuild the transcript (suite, group, hash of the first ClientHello).
pub struct Listener13 {
    cfg: Arc<conn::ServerConfig>,
    secrets: Mutex<Secrets>,
    rotate_every: Duration,
    opts: DtlsOptions,
    /// first ClientHellos that arrive in pieces, per sender: the only state this listener keeps before a cookie, and it is bounded
    pending: Mutex<std::collections::HashMap<Vec<u8>, PendingHello>>,
}

/// Only the record sequence number of a plaintext record is needed again (the HelloRetryRequest answers with it).
struct RecSeq {
    seq: u64,
}

/// A first ClientHello that is being put together from fragments.
struct PendingHello {
    r: frag::Reassembler,
    started: Instant,
    /// The datagrams of this sender in arrival order (hello pieces and 0-RTT records that came early), so that a hello that turns out to be a valid
    /// 0-RTT ticket hello can be handed to a session whole. Bounded; once a limit is passed the hello is answered with the cookie round instead.
    dgrams: Vec<Vec<u8>>,
    bytes: usize,
    overflow: bool,
}

impl PendingHello {
    fn keep(&mut self, d: &[u8]) {
        if self.dgrams.len() >= MAX_PENDING_DGRAMS || self.bytes + d.len() > MAX_PENDING_BYTES {
            self.overflow = true;
        } else {
            self.bytes += d.len();
            self.dgrams.push(d.to_vec());
        }
    }
}

/// At most this many senders may have a first ClientHello in pieces at once, for at most this long, and each hello is at most this long.
const MAX_PENDING_HELLOS: usize = 64;
const PENDING_HELLO_TTL: Duration = Duration::from_secs(10);
/// A place is the sender's for at least this long; when the pool is full a newcomer then takes the place of the oldest entry that is older than this (so a flood of
/// spoofed first pieces can block newcomers for one second at a time, not ten, and each legitimate hello, whose pieces arrive within a round trip, still finds its place).
const PENDING_HELLO_MIN_RESIDENCY: Duration = Duration::from_secs(1);
const MAX_FIRST_HELLO: usize = 16_384;
/// ... and at most this many datagrams / bytes of them are kept per sender for a possible 0-RTT hello.
const MAX_PENDING_DGRAMS: usize = 12;
const MAX_PENDING_BYTES: usize = 16_384;

impl Listener13 {
    /// A listener for `config`. `now` is the caller's current time (the cookie secret is replaced every 60 seconds as time passes).
    /// Returns `DtlsError::Internal` if the random generator fails.
    pub fn new(config: &ServerConfig, now: Instant) -> Result<Listener13, DtlsError> {
        let current = random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?;
        let previous = random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?;
        Ok(Listener13 { cfg: config.shared_inner(), secrets: Mutex::new(Secrets { current, previous, rotated: now }), rotate_every: Duration::from_secs(60), opts: DtlsOptions::default(), pending: Mutex::new(std::collections::HashMap::new()) })
    }

    /// Sets the SRTP, fingerprint, connection-ID and padding options (see [`DtlsOptions`]) for sessions created after this call.
    pub fn set_options(&mut self, opts: DtlsOptions) {
        self.opts = opts;
    }

    /// HMAC-SHA-256 truncated to `COOKIE_TAG` bytes (RFC 2104 section 5: at least half the hash length and 80 bits): the cookie has to stay short so the
    /// HelloRetryRequest is not longer than the smallest ClientHello that is answered.
    fn mac(secret: &[u8; 32], peer: &[u8], body: &[u8]) -> [u8; COOKIE_TAG] {
        let mut data = Vec::with_capacity(16 + 2 + peer.len() + body.len());
        data.extend_from_slice(b"dtls13 cookie");
        data.extend_from_slice(&(peer.len() as u16).to_be_bytes());
        data.extend_from_slice(peer);
        data.extend_from_slice(body);
        let mut out = [0u8; COOKIE_TAG];
        out.copy_from_slice(&hmac::hmac_sha256(secret, &data).as_ref()[..COOKIE_TAG]);
        out
    }

    fn try_early(&self, ch: &ClientHello13, f: &frag::Fragment<'_>, seq: u64, datagrams: &[&[u8]], now: Instant) -> Option<Dtls13Server> {
        let cfg = &self.cfg;
        let alg = pick_suite(cfg, ch)?;
        // a usable key share must already be there: no HelloRetryRequest can be needed
        cfg.prefs.groups.iter().find(|g| ch.groups.contains(&g.code()) && ch.shares.iter().any(|(c, _)| *c == g.code()))?;
        let alpn = choose_alpn(cfg, ch).ok()?;
        let mut t = Transcript::new();
        t.select(alg.hash());
        let msg = frag::tls_form(&frag::encode_message(msg::CLIENT_HELLO, f.msg_seq, f.data));
        let sel = select_psk(cfg, ch, &msg, &t, alg, alpn.as_deref(), true, true).ok()??;
        if !sel.early_ok {
            return None;
        }
        let mut s = Dtls13Server::with_core(self.cfg.clone(), Core13::new(now, 0, 0));
        s.opts = self.opts.clone();
        s.preapproved = true;
        s.core.set_epoch0_seq(0);
        let _ = seq;
        for d in datagrams {
            let _ = s.handle_datagram(d, now);
        }
        Some(s)
    }

    fn current_secrets(&self, now: Instant) -> ([u8; 32], [u8; 32]) {
        let mut s = self.secrets.lock().unwrap();
        let elapsed = now.saturating_duration_since(s.rotated);
        if elapsed >= self.rotate_every {
            s.previous = if elapsed >= 2 * self.rotate_every { random::array_public::<32>().unwrap_or(s.previous) } else { s.current };
            if let Ok(n) = random::array_public::<32>() {
                s.current = n;
            }
            s.rotated = now;
        }
        (s.current, s.previous)
    }

    /// The first fragment of a ClientHello that is longer than one datagram. Only the second ClientHello of an exchange (the one that
    /// carries our cookie) is taken: its cookie is checked here and the rest of the hello is reassembled by the session, which gets this
    /// datagram and, from the caller, the ones that follow. A first ClientHello that is fragmented gets no answer (nothing could be
    /// remembered without state): FerroTLS clients keep their first hello in one datagram.
    fn accept_fragmented(&self, peer: &[u8], seq: u64, f: &frag::Fragment<'_>, datagram: &[u8], now: Instant) -> Accept13 {
        let Some(p) = client_hello_prefix(f.data) else { return Accept13::Ignore };
        if !p.versions.contains(&0xfefc) || f.msg_seq != 1 {
            return Accept13::Ignore;
        }
        let Some(c) = p.cookie.as_deref().filter(|c| c.len() > COOKIE_TAG) else { return Accept13::Ignore };
        let (cur, prev) = self.current_secrets(now);
        let (body, tag) = c.split_at(c.len() - COOKIE_TAG);
        if !(ct_eq(tag, &Self::mac(&cur, peer, body)) | ct_eq(tag, &Self::mac(&prev, peer, body))) {
            return Accept13::Ignore;
        }
        let Some(cd) = parse_cookie_body(body).filter(|cd| cd.session_id == p.session_id) else { return Accept13::Ignore };
        let mut s = Dtls13Server::with_core(self.cfg.clone(), Core13::new(now, 1, 1));
        s.opts = self.opts.clone();
        s.core.set_epoch0_seq(seq + 1);
        s.cookie = Some((cd, c.to_vec()));
        let _ = s.handle_datagram(datagram, now);
        Accept13::Session(Box::new(s))
    }

    /// `peer` identifies the sender (for example the socket address as bytes); `datagram` is what it sent.
    pub fn accept(&self, peer: &[u8], datagram: &[u8], now: Instant) -> Accept13 {
        let r = match rec13::next(datagram, 0) {
            Some((Rec::Plain(r), _)) => r,
            // a protected record from a sender whose hello is still being put together: possibly 0-RTT data that overtook the last piece
            Some((Rec::Cipher(_), _)) => return self.hold_early_record(peer, datagram, now),
            _ => return Accept13::Ignore,
        };
        if r.epoch != 0 || r.ty != super::record::CT_HANDSHAKE {
            return Accept13::Ignore;
        }
        let frs = frag::parse_fragments(r.body);
        let Some(f) = frs.first() else { return Accept13::Ignore };
        if f.ty != msg::CLIENT_HELLO {
            return Accept13::Ignore;
        }
        if f.off != 0 || f.data.len() != f.len {
            // a ClientHello in pieces: the first hello is put together here (bounded), the second one (with our cookie) is the session's job
            return if f.msg_seq == 0 {
                self.accept_pooled(peer, r.seq, &frs, datagram, now)
            } else if f.off == 0 {
                self.accept_fragmented(peer, r.seq, f, datagram, now)
            } else {
                Accept13::Ignore
            };
        }
        self.accept_complete(peer, r.seq, f, datagram, &[], now)
    }

    /// A protected record arrives from a sender we have a pending hello for: keep it (bounded) for the session that may come out of that hello. From anyone
    /// else it is ignored, as it always was.
    fn hold_early_record(&self, peer: &[u8], datagram: &[u8], now: Instant) -> Accept13 {
        let mut pool = self.pending.lock().unwrap();
        if let Some(e) = pool.get_mut(peer).filter(|e| now.saturating_duration_since(e.started) < PENDING_HELLO_TTL) {
            e.keep(datagram);
        }
        Accept13::Ignore
    }

    /// Fragments of a first ClientHello (no cookie can be in it): they are collected per sender, within the limits above, and once the hello is
    /// whole it is answered like any other (a stateless HelloRetryRequest; nothing of it is kept). A sender that sends no more is forgotten
    /// after `PENDING_HELLO_TTL`; when all places are taken, new senders are ignored, which never touches clients whose hello fits one datagram.
    fn accept_pooled(&self, peer: &[u8], seq: u64, frs: &[frag::Fragment<'_>], datagram: &[u8], now: Instant) -> Accept13 {
        let (whole, kept) = {
            let mut pool = self.pending.lock().unwrap();
            pool.retain(|_, p| now.saturating_duration_since(p.started) < PENDING_HELLO_TTL);
            if !pool.contains_key(peer) && pool.len() >= MAX_PENDING_HELLOS {
                let oldest = pool.iter().min_by_key(|(_, p)| p.started).filter(|(_, p)| now.saturating_duration_since(p.started) >= PENDING_HELLO_MIN_RESIDENCY).map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        pool.remove(&k);
                    }
                    None => return Accept13::Ignore,
                }
            }
            let entry = pool.entry(peer.to_vec()).or_insert_with(|| PendingHello { r: frag::Reassembler::new(0), started: now, dgrams: Vec::new(), bytes: 0, overflow: false });
            entry.keep(datagram);
            for f in frs.iter().filter(|f| f.ty == msg::CLIENT_HELLO && f.msg_seq == 0 && f.len <= MAX_FIRST_HELLO) {
                entry.r.feed(f);
            }
            match entry.r.take() {
                Some(m) => {
                    let e = pool.remove(peer);
                    (m, e.filter(|e| !e.overflow).map(|e| e.dgrams).unwrap_or_default())
                }
                None => return Accept13::Ignore,
            }
        };
        let frs = frag::parse_fragments(&whole);
        match frs.first() {
            Some(f) if f.off == 0 && f.data.len() == f.len => self.accept_complete(peer, seq, f, &[], &kept, now),
            _ => Accept13::Ignore,
        }
    }

    /// A whole ClientHello (`datagram` is what carried it when `single` is true; a hello put together from pieces has no single datagram, so the
    /// 0-RTT shortcut, which hands the datagram on to a session, is not taken for it).
    fn accept_complete(&self, peer: &[u8], seq: u64, f: &frag::Fragment<'_>, datagram: &[u8], pooled: &[Vec<u8>], now: Instant) -> Accept13 {
        let r = RecSeq { seq };
        let Ok(ch) = parse_client_hello13(f.data) else { return Accept13::Ignore };
        if !ch.versions.contains(&0xfefc) {
            return Accept13::Ignore; // a DTLS 1.2-only client: not ours
        }
        // 0-RTT without a cookie round trip: a ClientHello that carries a ticket we can open, with a valid binder, a plausible age and a binder
        // never seen before. The answer to such a hello is the small resumption flight (no certificates), not larger than the hello itself,
        // so skipping the cookie gives a spoofing sender nothing to amplify; and each binder works once, which also bounds the state kept.
        if ch.cookie.is_none() && ch.early_data && ch.psk.is_some() && f.msg_seq == 0 && self.cfg.early.is_some() && (!datagram.is_empty() || !pooled.is_empty()) {
            // one datagram, or the datagrams a hello in pieces (and the early records that overtook its last piece) arrived in
            let all: Vec<&[u8]> = if pooled.is_empty() { vec![datagram] } else { pooled.iter().map(Vec::as_slice).collect() };
            if let Some(s) = self.try_early(&ch, f, r.seq, &all, now) {
                return Accept13::Session(Box::new(s));
            }
        }
        let (cur, prev) = self.current_secrets(now);
        if let Some(c) = ch.cookie.as_deref().filter(|c| c.len() > COOKIE_TAG) {
            let (body, tag) = c.split_at(c.len() - COOKIE_TAG);
            if ct_eq(tag, &Self::mac(&cur, peer, body)) | ct_eq(tag, &Self::mac(&prev, peer, body)) {
                if let Some(cd) = parse_cookie_body(body) {
                    if f.msg_seq == 1 && cd.session_id == ch.session_id {
                        let mut s = Dtls13Server::with_core(self.cfg.clone(), Core13::new(now, 1, 1));
                        s.opts = self.opts.clone();
                        s.core.set_epoch0_seq(r.seq + 1);
                        s.cookie = Some((cd, c.to_vec()));
                        let _ = s.handle_datagram(datagram, now);
                        return Accept13::Session(Box::new(s));
                    }
                }
            }
            // an invalid or stale cookie: start the exchange again below
        }
        // choose what the HelloRetryRequest asks for
        let cfg = &self.cfg;
        let Some(alg) = pick_suite(cfg, &ch) else { return Accept13::Ignore };
        let usable = |g: &&Group| ch.groups.contains(&g.code());
        let (mut group, mut ask_share) = match cfg.prefs.groups.iter().find(|g| usable(g) && ch.shares.iter().any(|(c, _)| *c == g.code())) {
            Some(g) => (*g, false),
            None => match cfg.prefs.groups.iter().find(usable) {
                Some(g) => (*g, true),
                // a psk_ke hello without groups: the cookie names a group nobody will use
                None if ch.groups.is_empty() => match cfg.prefs.groups.first() {
                    Some(g) => (*g, false),
                    None => return Accept13::Ignore,
                },
                None => return Accept13::Ignore,
            },
        };
        // This round trip happens anyway (the cookie), so asking for the post-quantum hybrid costs nothing extra: if the client supports a
        // hybrid group that we prefer to the chosen one, the HelloRetryRequest asks for its share (too long for the first datagram).
        let rank = |g: &Group| cfg.prefs.groups.iter().position(|x| x == g);
        if let Some(h) = cfg.prefs.groups.iter().find(|g| g.is_hybrid() && ch.groups.contains(&g.code())).filter(|h| rank(h) < rank(&group)) {
            group = *h;
            ask_share = !ch.shares.iter().any(|(c, _)| *c == h.code());
        }
        let Some(req_digest) = request_digest(f.data) else { return Accept13::Ignore };
        let cd = CookieData { suite: hs::suite_code(alg), group: group.code(), ask_share, session_id: ch.session_id.clone(), req_digest, ch1_hash: alg.hash().digest(&frag::tls_form(&frag::encode_message(msg::CLIENT_HELLO, f.msg_seq, f.data))).as_slice().to_vec() };
        let body = cookie_body(&cd);
        let mut cookie = body.clone();
        cookie.extend_from_slice(&Self::mac(&cur, peer, &body));
        let hrr = server_hello_body(&hs::HRR_RANDOM, &ch.session_id, cd.suite, cd.ask_share.then_some(cd.group), None, Some(&cookie), None, None);
        let m = frag::encode_message(msg::SERVER_HELLO, f.msg_seq, &hrr);
        let reply = rec13::plain_record(super::record::CT_HANDSHAKE, r.seq, &m);
        // anti-amplification (RFC 9147 section 5.1 and the DoS discussion of RFC 6347): never answer a sender with more bytes than it sent. What it sent
        // is the datagram, or, for a hello that came in pieces, the pieces we kept (or at least the hello itself with its headers)
        let received = if !datagram.is_empty() { datagram.len() } else { pooled.iter().map(Vec::len).sum::<usize>().max(f.data.len() + 25) };
        if reply.len() > received {
            return Accept13::Ignore;
        }
        Accept13::Reply(reply)
    }
}

/// Looks for a usable ticket among the identities of the ClientHello `msg` (TLS form) and checks its binder; `prefix` is the transcript before
/// the ClientHello. A ticket that does not open, is stale or does not fit this connection (suite hash, server name, ALPN) is skipped and
/// the handshake runs in full; one that opens but carries a wrong binder ends the handshake (RFC 8446 section 4.2.11.2, `decrypt_error`).
fn select_psk(cfg: &conn::ServerConfig, chi: &ClientHello13, msg: &[u8], prefix: &Transcript, alg: Alg, alpn: Option<&[u8]>, allow_early: bool, check_replay: bool) -> Result<Option<PskSel>, hs::HsError> {
    let Some(offer) = &chi.psk else { return Ok(None) };
    // psk_dhe_ke needs a group to run in: a hello with neither supported_groups nor key_share that also offers psk_ke is served with psk_ke
    let (dhe, ke) = (chi.psk_modes.contains(&hs::PSK_DHE_KE) && !chi.groups.is_empty(), chi.psk_modes.contains(&0));
    if !dhe && !ke {
        return Ok(None);
    }
    let hash = alg.hash();
    let now = ticket::unix_now();
    for (i, (id, age)) in offer.identities.iter().enumerate() {
        // an external PSK (RFC 8446 section 4.2.11): the identity is known to us and its hash is the one of the suite we picked
        if let Some(p) = cfg.ext_psks.iter().find(|p| p.identity == *id) {
            // psk_dhe_ke whenever the client offers it; psk_ke (no forward secrecy) only for a PSK configured for it and a client that offers nothing better
            if p.suite().hash() != hash || !(dhe || p.ke != 0) {
                continue;
            }
            let ks = Ks::dtls(hash);
            let bk = ks.binder_key_external(&ks.early_secret_with(Some(&p.secret)));
            let cut = msg.len() - offer.binders_wire_len;
            let want = ks.finished(&bk, &prefix.hash_with(hash, &msg[..cut]));
            if !ct_eq(want.as_slice(), &offer.binders[i]) {
                return hs::err(alert::DECRYPT_ERROR, "PSK binder does not verify");
            }
            return Ok(Some(PskSel { idx: i as u16, psk: p.secret.clone(), early_ok: false, max_early: 0, external: Some(p.identity.clone()), ke: !dhe }));
        }
        let Some(keys) = &cfg.tickets else { continue };
        if !dhe {
            continue; // a resumption ticket is only taken with a key exchange
        }
        let Some(st) = keys.open(id) else { continue };
        if st.tls12_suite != 0 || st.suite.hash() != hash || !cfg.prefs.suites.contains(&st.suite) || !st.is_fresh(now, *age) || st.server_name.as_deref() != chi.server_name.as_deref() || st.alpn.as_deref() != alpn {
            continue;
        }
        let ks = Ks::dtls(hash);
        let bk = ks.binder_key(&ks.early_secret_with(Some(&st.psk)));
        let cut = msg.len() - offer.binders_wire_len;
        let want = ks.finished(&bk, &prefix.hash_with(hash, &msg[..cut]));
        if !ct_eq(want.as_slice(), &offer.binders[i]) {
            return hs::err(alert::DECRYPT_ERROR, "PSK binder does not verify");
        }
        // single use of a sealed ticket, after the binder verified (see TicketKeys::consume); the listener's pre-check of a hello has already run
        // `check_replay` false for the same hello, so the store is only touched once per handshake
        if check_replay && !keys.consume(id, &st) {
            continue;
        }
        // 0-RTT (RFC 8446 sections 4.2.10 and 8.2): the first identity only, a ticket that allows it, the very suite it was issued under,
        // a reported age that matches our clock, and a binder never seen before (checked last: it records the binder)
        let early_ok = allow_early
            && i == 0
            && chi.early_data
            && st.max_early > 0
            && st.suite == alg
            && cfg.early.as_ref().is_some_and(|e| {
                let actual_ms = now.saturating_sub(st.issued).saturating_mul(1000);
                let reported_ms = u64::from(age.wrapping_sub(st.age_add));
                actual_ms.abs_diff(reported_ms) <= e.window_ms + 1000 && (!check_replay || e.guard.first_use(&offer.binders[i]))
            });
        let max_early = cfg.early.as_ref().map_or(0, |e| e.max.min(st.max_early));
        return Ok(Some(PskSel { idx: i as u16, psk: st.psk, early_ok, max_early, external: None, ke: false }));
    }
    Ok(None)
}

struct PskSel {
    idx: u16,
    psk: Secret,
    early_ok: bool,
    max_early: u32,
    /// the identity of the external PSK that was taken (None for a resumption ticket)
    external: Option<Vec<u8>>,
    /// taken in psk_ke mode: no key share is answered and no key exchange runs
    ke: bool,
}

/// The application protocol this server picks for a ClientHello (`Err` when the client offered some and none matches).
/// The cipher suite: our first choice among those the client offers, except that a suite whose hash fits an external PSK the client offered
/// (and we know) comes first, so a PSK bound to SHA-384 is not passed over just because we prefer a SHA-256 suite (RFC 8446 section 4.2.11).
fn pick_suite(cfg: &conn::ServerConfig, ch: &ClientHello13) -> Option<Alg> {
    let common = |a: &&Alg| ch.suites.contains(&hs::suite_code(**a));
    if let Some(offer) = &ch.psk {
        let known = |hash_of: Alg| offer.identities.iter().any(|(id, _)| cfg.ext_psks.iter().any(|p| p.identity == *id && p.suite().hash() == hash_of.hash()));
        if let Some(a) = cfg.prefs.suites.iter().filter(common).copied().find(|a| known(*a)) {
            return Some(a);
        }
    }
    cfg.prefs.suites.iter().find(common).copied()
}

fn choose_alpn(cfg: &conn::ServerConfig, chi: &ClientHello13) -> Result<Option<Vec<u8>>, (u8, DtlsError)> {
    match (&chi.alpn, cfg.alpn.is_empty()) {
        (Some(client), false) => Ok(Some(cfg.alpn.iter().find(|p| client.contains(p)).cloned().ok_or((alert::NO_APPLICATION_PROTOCOL, DtlsError::Incompatible("no application protocol in common with the client")))?)),
        _ => Ok(None),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Hello,
    HelloRetried,
    ClientCertificate,
    CertificateVerify,
    Finished,
    Done,
}

struct Pending {
    t: Transcript,
    alg: Alg,
    ks: Ks,
    c_hs: Secret,
    c_ap: Secret,
    master: Secret,
    exporter: Secret,
    group: Group,
    server_name: Option<String>,
    alpn: Option<Vec<u8>>,
    srtp: Option<SrtpProfile>,
    peer_chain: Vec<Vec<u8>>,
    client_verified: bool,
    require_client: bool,
    resumed: bool,
    /// issue NewSessionTickets once the client Finished is in
    issue: bool,
    /// the client offered post_handshake_auth
    pha: bool,
    /// the identity of the external PSK this handshake used
    ext_psk: Option<Vec<u8>>,
    psk_ke: bool,
}

/// Post-handshake client authentication (RFC 8446 section 4.6.2): the handshake state a request builds on, the request in flight and the outcome.
struct PostAuth {
    /// the transcript through the client Finished, the client handshake traffic secret and the suite's key schedule
    base: Option<(Transcript, Secret, Ks, Alg)>,
    /// the open request: its context, the transcript through the CertificateRequest and what has arrived so far
    open: Option<OpenRequest>,
    state: PostAuthState,
}

struct OpenRequest {
    context: Vec<u8>,
    t: Transcript,
    next: Next,
    chain: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Certificate,
    CertificateVerify,
    Finished,
}

/// Where post-handshake client authentication stands on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostAuthState {
    /// Not asked (yet).
    None = 0,
    /// A CertificateRequest is out; the client's answer is awaited.
    Requested = 1,
    /// The client proved its certificate; `peer_certificates()` shows it.
    Authenticated = 2,
    /// The client answered without a certificate and the policy does not require one.
    Declined = 3,
}

pub(crate) struct Info13 {
    pub alpn: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub peer_chain: Vec<Vec<u8>>,
    pub alg: Alg,
    pub group: Group,
    pub ks: Ks,
    pub exporter: Secret,
    pub srtp: Option<SrtpProfile>,
    pub resumed: bool,
    pub psk_identity: Option<Vec<u8>>,
    pub psk_ke: bool,
}

/// A DTLS 1.3 (RFC 9147) server session. It is a sans-IO state machine: it does no network I/O and has no clock of its own.
///
/// The caller passes each received datagram to `handle_datagram`, then sends every datagram that `poll_transmit` returns, and keeps a timer for the
/// time `poll_timeout` reports, calling `handle_timeout` when it is reached. Once `is_handshaking` is `false` (and `error` is `None`),
/// `write` queues application data as datagrams and `read` returns what the peer sent.
/// Get one from [`Listener13::accept`] (with a cookie exchange) or [`Dtls13Server::new_without_cookie_exchange`].
pub struct Dtls13Server {
    pub(crate) core: Core13,
    cfg: Arc<conn::ServerConfig>,
    stage: Stage,
    p: Option<Pending>,
    opts: DtlsOptions,
    /// Stateless exchange: what the validated cookie says (and the cookie itself, echoed in the rebuilt HelloRetryRequest).
    cookie: Option<(CookieData, Vec<u8>)>,
    /// The listener already recorded this ClientHello's binder (0-RTT replay check) and skipped the cookie exchange for it.
    preapproved: bool,
    early_accepted: bool,
    /// Stateful exchange: suite and group announced in a HelloRetryRequest we sent from this session.
    retry: Option<(Alg, Group)>,
    t0: Transcript,
    pub(crate) info: Option<Info13>,
    post: PostAuth,
}

impl Dtls13Server {
    fn with_core(cfg: Arc<conn::ServerConfig>, core: Core13) -> Dtls13Server {
        Dtls13Server { core, cfg, stage: Stage::Hello, p: None, opts: DtlsOptions::default(), cookie: None, preapproved: false, early_accepted: false, retry: None, t0: Transcript::new(), info: None, post: PostAuth { base: None, open: None, state: PostAuthState::None } }
    }

    /// A server session with no cookie exchange in front of it (the peer address is already trusted). A group mismatch is still
    /// answered with a (cookie-less) HelloRetryRequest. On an open network use `Listener13`.
    pub fn new_without_cookie_exchange(config: &ServerConfig, now: Instant) -> Dtls13Server {
        Dtls13Server::with_core(config.shared_inner(), Core13::new(now, 0, 0))
    }

    /// Sets the SRTP, fingerprint, connection-ID and padding options (see [`DtlsOptions`]). Call before the first datagram is handled.
    pub fn set_options(&mut self, opts: DtlsOptions) {
        self.opts = opts;
    }
    /// Sets the largest datagram this session builds, in bytes (clamped to 256..=65000; default 1200).
    /// Handshake messages are split to fit it; an application write that does not fit fails with `DtlsError::TooLarge`. Affects datagrams built after the call.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.core.mtu = mtu.clamp(256, 65_000);
    }
    /// Sets the retransmission timing (see [`Timing`](super::Timing)); the default is 1 s first wait, doubling up to 60 s, 7 retransmissions.
    pub fn set_timing(&mut self, t: super::core::Timing) {
        self.core.timing = t;
    }

    /// Feeds one received datagram to the session; `now` is the caller's current time.
    /// The datagram may hold several records. Records that fail to authenticate or repeat an earlier one are dropped silently. An error is fatal: the session is finished (a fatal alert, if one was queued, is still available from `poll_transmit`). Call `poll_transmit` after every call.
    pub fn handle_datagram(&mut self, data: &[u8], now: Instant) -> Result<(), DtlsError> {
        self.core.handle_datagram(data, now)?;
        self.run()?;
        while self.core.redeliver()? {
            self.run()?;
        }
        Ok(())
    }

    /// Tells the session that time has advanced to `now` (call it when the time from `poll_timeout` is reached).
    /// If the retransmission deadline has passed, the last flight is queued again for `poll_transmit`; before the deadline it does nothing. Returns `DtlsError::Timeout` (and the session fails) once the retransmission limit in [`Timing`](super::Timing) is used up.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsError> {
        self.core.handle_timeout(now).map_err(|e| {
            self.core.failed = Some(e.clone());
            e
        })
    }

    fn run(&mut self) -> Result<(), DtlsError> {
        let mut produced = false;
        loop {
            if let Some(e) = &self.core.failed {
                return Err(e.clone());
            }
            let class = match self.stage {
                Stage::Hello | Stage::HelloRetried => Class::Hello,
                Stage::Done => Class::App,
                _ => Class::Handshake,
            };
            let Some(m) = self.core.take(class) else { break };
            match self.step(m) {
                Ok(p) => produced |= p,
                Err((a, e)) => return Err(self.core.fail(a, e)),
            }
        }
        self.core.after_input(produced).map_err(|e| self.core.fail(alert::INTERNAL_ERROR, e))
    }

    fn step(&mut self, m: Vec<u8>) -> Result<bool, (u8, DtlsError)> {
        let ty = m[0];
        let mis = |reason: &'static str| (alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved(reason));
        match self.stage {
            Stage::Hello | Stage::HelloRetried => {
                if ty != msg::CLIENT_HELLO {
                    return Err(mis("expected ClientHello"));
                }
                self.on_client_hello(m)
            }
            Stage::ClientCertificate => {
                if ty != msg::CERTIFICATE {
                    return Err(mis("expected the client Certificate"));
                }
                let p = self.p.as_mut().unwrap();
                let chain = hs::parse_client_certificate(frag::body(&m)).map_err(err_of)?;
                if chain.is_empty() && p.require_client {
                    return Err((alert::CERTIFICATE_REQUIRED, DtlsError::PeerMisbehaved("a client certificate is required")));
                }
                p.t.update(&frag::tls_form(&m));
                if chain.is_empty() {
                    p.peer_chain = chain;
                    self.stage = Stage::Finished;
                    return Ok(false);
                }
                self.verify_client_chain(&chain)?;
                let p = self.p.as_mut().unwrap();
                p.peer_chain = chain;
                p.client_verified = true;
                self.stage = Stage::CertificateVerify;
                Ok(false)
            }
            Stage::CertificateVerify => {
                if ty != msg::CERTIFICATE_VERIFY {
                    return Err(mis("expected the client CertificateVerify"));
                }
                let (scheme, sig) = hs::parse_certificate_verify_any(frag::body(&m)).map_err(err_of)?;
                hs::check_offered_scheme(scheme, &hs::VERIFY_SIG_ALGS).map_err(err_of)?;
                let p = self.p.as_mut().unwrap();
                let leaf = cert::Certificate::parse(&p.peer_chain[0]).map_err(|_| internal("client certificate no longer parses"))?;
                let content = hs::client_cert_verify_content(p.t.hash().as_slice());
                if !cert::verify_tls13_signature(&leaf.key, scheme, &content, &sig) {
                    return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("client CertificateVerify signature is invalid")));
                }
                p.t.update(&frag::tls_form(&m));
                self.stage = Stage::Finished;
                Ok(false)
            }
            Stage::Finished => {
                if ty != msg::FINISHED {
                    return Err(mis("expected Finished"));
                }
                self.on_client_finished(m)?;
                Ok(true)
            }
            Stage::Done => match ty {
                msg::CERTIFICATE | msg::CERTIFICATE_VERIFY | msg::FINISHED if self.post.open.is_some() => self.on_post_answer(ty, m).map(|_| false),
                msg::KEY_UPDATE => self.core.on_key_update(frag::body(&m)).map(|_| false),
                msg::REQUEST_CONNECTION_ID => self.core.on_request_connection_id(frag::body(&m)).map(|_| false),
                msg::NEW_CONNECTION_ID => self.core.on_new_connection_id(frag::body(&m)).map(|_| false),
                _ => Err(mis("unexpected post-handshake message")),
            },
        }
    }

    fn verify_client_chain(&mut self, chain: &[Vec<u8>]) -> Result<(), (u8, DtlsError)> {
        if let Some(fp) = &self.opts.peer_fingerprint {
            if !fp.matches(&chain[0]) {
                return Err((alert::BAD_CERTIFICATE, DtlsError::Certificate("the client certificate does not match the pinned fingerprint".into())));
            }
            return Ok(());
        }
        let Some(policy) = &self.cfg.client_cert else { return Err(internal("client certificate without a policy")) };
        let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let now = policy.now.unwrap_or_else(cert::now_unix);
        cert::verify_client_chain_rev(&refs, &policy.roots, now, policy.revocation.as_deref().unwrap_or(&cert::Revocation::none()))
            .map(|_| ())
            .map_err(|e| (e.alert(), DtlsError::Certificate(e.to_string())))
    }

    fn on_client_hello(&mut self, m: Vec<u8>) -> Result<bool, (u8, DtlsError)> {
        let chi = parse_client_hello13(frag::body(&m)).map_err(err_of)?;
        if !chi.versions.contains(&0xfefc) {
            return Err((alert::PROTOCOL_VERSION, DtlsError::Incompatible("the client does not offer DTLS 1.3")));
        }
        let cfg = self.cfg.clone();
        let validated = self.cookie.take();
        if let Some((cd, _)) = &validated {
            if request_digest(frag::body(&m)).as_deref() != Some(cd.req_digest.as_slice()) {
                return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the second ClientHello differs from the first")));
            }
        }
        // suite and group: from the validated cookie, or chosen now
        let (alg, group) = match (&validated, self.retry) {
            (Some((cd, _)), _) => {
                let alg = hs::alg_from_suite(cd.suite).filter(|a| cfg.prefs.suites.contains(a) && chi.suites.contains(&cd.suite)).ok_or((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("the cookie's cipher suite is no longer acceptable")))?;
                let group = Group::from_code(cd.group).ok_or(internal("cookie group"))?;
                (alg, group)
            }
            (None, Some(r)) => r,
            (None, None) => {
                let Some(alg) = pick_suite(&cfg, &chi) else {
                    return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no cipher suite in common with the client")));
                };
                let group = cfg.prefs.groups.iter().copied().find(|g| chi.groups.contains(&g.code()) && chi.shares.iter().any(|(c, _)| *c == g.code()));
                let group = match group {
                    Some(g) => g,
                    None if chi.groups.is_empty() => cfg.prefs.groups.first().copied().ok_or((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no key-exchange group configured")))?,
                    None => match cfg.prefs.groups.iter().copied().find(|g| chi.groups.contains(&g.code())) {
                        Some(g) => {
                            // a share for the group we want is missing: a stateful HelloRetryRequest
                            let hrr = server_hello_body(&hs::HRR_RANDOM, &chi.session_id, hs::suite_code(alg), Some(g.code()), None, None, None, None);
                            let hrr_msg = self.core.message(msg::SERVER_HELLO, &hrr);
                            self.t0.update(&frag::tls_form(&m));
                            self.t0.restart_for_hello_retry(alg.hash());
                            self.t0.update(&frag::tls_form(&hrr_msg));
                            self.core.flight_delivered();
                            self.core.send_flight(vec![(0, hrr_msg)], true).map_err(|e| (alert::INTERNAL_ERROR, e))?;
                            self.retry = Some((alg, g));
                            self.stage = Stage::HelloRetried;
                            return Ok(true);
                        }
                        None => return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no key-exchange group in common with the client"))),
                    },
                };
                (alg, group)
            }
        };
        let share = chi.shares.iter().find(|(c, _)| *c == group.code()).map(|(_, k)| k);
        // After a retry that asked for a new share the client sends exactly that one (RFC 8446 section 4.1.2); a cookie-only retry repeats its shares.
        if chi.shares.len() != 1 && validated.as_ref().is_some_and(|(cd, _)| cd.ask_share) {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the second ClientHello changed its key shares")));
        }
        let hash = alg.hash();
        // transcript: after a HelloRetryRequest the synthetic message_hash, the HelloRetryRequest and this ClientHello
        let mut t = Transcript::new();
        if let Some((cd, cookie)) = &validated {
            t.restart_from_hash(hash, &cd.ch1_hash);
            let hrr = server_hello_body(&hs::HRR_RANDOM, &cd.session_id, cd.suite, cd.ask_share.then_some(cd.group), None, Some(cookie), None, None);
            t.update(&frag::tls_form(&frag::encode_message(msg::SERVER_HELLO, 0, &hrr)));
        } else if self.retry.is_some() {
            t = std::mem::replace(&mut self.t0, Transcript::new());
        } else {
            t.select(hash);
        }
        // ALPN is part of what a ticket is bound to, so it is chosen before the ticket is looked at
        let alpn = choose_alpn(&cfg, &chi)?;
        // never skip client authentication: a session that asks for a client certificate is not resumed (and gets no tickets)
        let ask_client = self.opts.peer_fingerprint.is_some() || cfg.client_cert.as_ref().map_or(false, |c| !c.post_handshake);
        let psk = if ask_client { None } else { select_psk(&cfg, &chi, &frag::tls_form(&m), &t, alg, alpn.as_deref(), validated.is_none() && self.retry.is_none(), !self.preapproved).map_err(err_of)? };
        let resumed = psk.is_some();
        let psk_idx = psk.as_ref().map(|p| p.idx);
        let early_ok = psk.as_ref().is_some_and(|p| p.early_ok);
        let early_max = psk.as_ref().map_or(0, |p| p.max_early);
        let ext_psk_id = psk.as_ref().and_then(|p| p.external.clone());
        let psk_ke = psk.as_ref().is_some_and(|p| p.ke);
        let psk = psk.map(|p| p.psk);
        t.update(&frag::tls_form(&m));
        let th_client_hello = t.hash();
        // key exchange
        let (eph, shared) = if psk_ke {
            (None, crate::tls::kx::Shared::zeros(hash.len())) // no key exchange: the (EC)DHE input is a string of zeros (RFC 8446 section 7.1)
        } else {
            if chi.groups.is_empty() {
                return Err((alert::MISSING_EXTENSION, DtlsError::PeerMisbehaved("no supported_groups and no usable pre-shared key")));
            }
            let Some(share) = share else {
                return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("no key share for the group of the HelloRetryRequest")));
            };
            let Ok(Some((eph, shared))) = Ephemeral::accept(group, share) else {
                return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("invalid key share")));
            };
            (Some(eph), shared)
        };
        // certificate, ALPN, SRTP
        let no_alpn: Vec<Vec<u8>> = Vec::new();
        let schemes: Vec<u16> = chi.sig_algs.iter().copied().filter(|s| hs::VERIFY_SIG_ALGS.contains(s)).collect();
        let picked = match cfg.pick(chi.server_name.as_deref(), &schemes, chi.alpn.as_ref().unwrap_or(&no_alpn)) {
            Ok(p) => Some(p),
            Err(_) if resumed => None, // the certificate plays no part in a resumed handshake
            Err(PickFail::UnrecognizedName) => return Err((alert::UNRECOGNIZED_NAME, DtlsError::Incompatible("no certificate for the requested server name"))),
            Err(PickFail::NoScheme) if chi.sig_algs_absent => return Err((alert::MISSING_EXTENSION, DtlsError::PeerMisbehaved("signature_algorithms missing (required unless a pre-shared key is used)"))),
            Err(PickFail::NoScheme) => return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no signature scheme in common with the client"))),
        };
        let sni_matched = picked.as_ref().map_or(false, |p| p.2);
        let mut srtp_sel = None;
        let mut cid_ext: Option<Vec<u8>> = None;
        if !self.opts.srtp.is_empty() {
            if let Some(d) = &chi.use_srtp {
                let offered = srtp::parse_offer(d).map_err(|r| (alert::DECODE_ERROR, DtlsError::PeerMisbehaved(r)))?;
                srtp_sel = srtp::choose(&self.opts.srtp, &offered);
            }
            if srtp_sel.is_none() && self.opts.srtp_required {
                return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no SRTP profile in common with the client")));
            }
        }
        // ServerHello (epoch 0) and the encrypted flight (epoch 2)
        // connection ID (RFC 9146): used only when the client offered it and we are configured for it; our ID is random and goes to the client in the ServerHello
        if let (Some(want), Some(n)) = (&chi.cid, self.opts.connection_id) {
            let n = n.min(srtp::MAX_CID);
            let mine = random::array_public::<32>().map_err(|_| internal("random generator"))?;
            self.core.set_cids(Some(&mine[..n]), Some(want), true);
            cid_ext = Some(mine[..n].to_vec());
        }
        let srandom = random::array_public::<32>().map_err(|_| internal("random generator"))?;
        let sh = self.core.message(msg::SERVER_HELLO, &server_hello_body(&srandom, &chi.session_id, hs::suite_code(alg), eph.as_ref().map(|_| group.code()), eph.as_ref().map(|e| e.public()), None, psk_idx, cid_ext.as_deref()));
        t.update(&frag::tls_form(&sh));
        let ks = Ks::dtls(hash);
        let early = ks.early_secret_with(psk.as_ref());
        if early_ok {
            // client_early_traffic_secret over the ClientHello alone; the epoch 1 records of the client are read from now on
            let ces = ks.derive(&early, "c e traffic", &th_client_hello);
            self.core.rx.push(Opener13::new(&ks.traffic_keys(&ces, alg), EPOCH_EARLY));
            self.core.early_limit = early_max as usize;
            self.early_accepted = true;
        }
        let hs_secret = ks.handshake_secret(&early, shared.as_slice());
        let th = t.hash();
        let c_hs = ks.derive(&hs_secret, "c hs traffic", &th);
        let s_hs = ks.derive(&hs_secret, "s hs traffic", &th);
        crate::tls::keylog::log_handshake13(&cfg.prefs.key_log, &chi.random, &c_hs, &s_hs);
        self.core.push_tx(Sealer13::new(&ks.traffic_keys(&s_hs, alg), EPOCH_HANDSHAKE));
        self.core.rx.push(Opener13::new(&ks.traffic_keys(&c_hs, alg), EPOCH_HANDSHAKE));
        let mut items: Vec<(u16, Vec<u8>)> = vec![(0, sh)];
        let mut add = |core: &mut Core13, t: &mut Transcript, ty: u8, body: &[u8]| {
            let mm = core.message(ty, body);
            t.update(&frag::tls_form(&mm));
            items.push((EPOCH_HANDSHAKE, mm));
        };
        // EncryptedExtensions: server_name ack, ALPN, use_srtp
        let mut e = Vec::new();
        if sni_matched {
            put_ext(&mut e, ext::SERVER_NAME, &[]);
        }
        if early_ok {
            put_ext(&mut e, ext::EARLY_DATA, &[]);
        }
        if let Some(p) = &alpn {
            let mut names = Vec::new();
            put_vec8(&mut names, p);
            let mut list = Vec::new();
            put_vec16(&mut list, &names);
            put_ext(&mut e, ext::ALPN, &list);
        }
        if let Some(sel) = srtp_sel {
            put_ext(&mut e, srtp::EXT_USE_SRTP, &srtp::encode_selected(sel));
        }
        let mut ee = Vec::new();
        put_vec16(&mut ee, &e);
        add(&mut self.core, &mut t, msg::ENCRYPTED_EXTENSIONS, &ee);
        if ask_client {
            let subjects = cfg.client_cert.as_ref().map(|c| c.roots.subjects()).unwrap_or_default();
            let refs: Vec<&[u8]> = subjects.iter().map(|s| &s[..]).collect();
            let cr = hs::certificate_request(&hs::VERIFY_SIG_ALGS, None, &refs);
            add(&mut self.core, &mut t, msg::CERTIFICATE_REQUEST, &cr[4..]);
        }
        if let (false, Some((picked, scheme, _))) = (resumed, picked) {
        let id = picked.id();
        let _ = is_rsa_scheme(scheme);
        let chain: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
        add(&mut self.core, &mut t, msg::CERTIFICATE, &hs::certificate_chain(&chain)[4..]);
        let content = hs::server_cert_verify_content(t.hash().as_slice());
        let sig = id.key.sign(scheme, &content).map_err(|_| internal("server signing failed"))?;
        add(&mut self.core, &mut t, msg::CERTIFICATE_VERIFY, &hs::certificate_verify_any(scheme, &sig)[4..]);
        }
        let fin = hs::finished(ks.finished(&s_hs, &t.hash()).as_slice());
        add(&mut self.core, &mut t, msg::FINISHED, &fin[4..]);
        let th_sf = t.hash();
        let master = ks.master_secret(&hs_secret);
        let c_ap = ks.derive(&master, "c ap traffic", &th_sf);
        let s_ap = ks.derive(&master, "s ap traffic", &th_sf);
        let exporter = ks.derive(&master, "exp master", &th_sf);
        crate::tls::keylog::log_application13(&cfg.prefs.key_log, &chi.random, &c_ap, &s_ap, &crate::tls::keylog::Exporter::V13 { hash, secret: exporter.clone() });
        // application keys: the server writes from now on in epoch 3 (data is released only after the client Finished)
        self.core.push_tx(Sealer13::new(&ks.traffic_keys(&s_ap, alg), EPOCH_APP));
        self.core.rx.push(Opener13::new(&ks.traffic_keys(&c_ap, alg), EPOCH_APP));
        self.core.install_app_secrets(ks, alg, s_ap.clone(), c_ap.clone());
        self.p = Some(Pending {
            t,
            alg,
            ks,
            c_hs,
            c_ap,
            master,
            exporter,
            group,
            server_name: chi.server_name.clone(),
            alpn: alpn.clone(),
            srtp: srtp_sel,
            peer_chain: Vec::new(),
            client_verified: false,
            require_client: self.opts.peer_fingerprint.is_some() || cfg.client_cert.as_ref().map_or(false, |c| c.required),
            resumed,
            issue: !ask_client && cfg.tickets.is_some() && chi.psk_modes.contains(&hs::PSK_DHE_KE),
            pha: chi.post_handshake_auth,
            ext_psk: ext_psk_id,
            psk_ke,
        });
        self.core.flight_delivered();
        self.stage = if ask_client { Stage::ClientCertificate } else { Stage::Finished };
        self.core.send_flight(items, true).map_err(|e| (alert::INTERNAL_ERROR, e))?;
        Ok(true)
    }

    fn on_client_finished(&mut self, m: Vec<u8>) -> Result<(), (u8, DtlsError)> {
        let p = self.p.as_mut().unwrap();
        let hash = p.alg.hash();
        let got = hs::parse_finished(frag::body(&m), hash.len()).map_err(err_of)?;
        if !ct_eq(got, p.ks.finished(&p.c_hs, &p.t.hash()).as_slice()) {
            return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("client Finished does not verify")));
        }
        if !p.peer_chain.is_empty() && !p.client_verified {
            return Err(internal("client certificate not verified"));
        }
        p.t.update(&frag::tls_form(&m));
        // tickets for a later resumption (RFC 8446 section 4.6.1): the PSK of each comes from the resumption secret and its own nonce
        let mut tickets = Vec::new();
        if let (true, Some(keys)) = (p.issue, &self.cfg.tickets) {
            let rm = p.ks.resumption_master(&p.master, &p.t.hash());
            let max_early = self.cfg.early.as_ref().map_or(0, |e| e.max);
            for n in 0..ticket::TICKETS_PER_CONNECTION as u8 {
                let nonce = [n];
                let age_add = u32::from_be_bytes(random::array_public::<4>().map_err(|_| internal("random generator"))?);
                let state = TicketState { suite: p.alg, psk: p.ks.resumption_psk(&rm, &nonce), age_add, issued: ticket::unix_now(), lifetime: keys.lifetime(), server_name: p.server_name.clone(), alpn: p.alpn.clone(), tls12_suite: 0, max_early };
                let sealed = keys.seal(&state).map_err(|_| internal("sealing a ticket"))?;
                tickets.push(hs::new_session_ticket_early(keys.lifetime(), age_add, &nonce, &sealed, max_early)[4..].to_vec());
            }
        }
        self.core.rx.retain(|o| o.epoch() != EPOCH_EARLY); // epoch 1 is not accepted any longer once the handshake is over
        let p = self.p.take().unwrap();
        let _ = (&p.c_ap, &p.master);
        if p.pha && (self.cfg.client_cert.is_some() || self.opts.peer_fingerprint.is_some()) {
            self.post.base = Some((p.t.clone(), p.c_hs.clone(), p.ks, p.alg));
        }
        self.info = Some(Info13 { alpn: p.alpn, server_name: p.server_name, peer_chain: p.peer_chain, alg: p.alg, group: p.group, ks: p.ks, exporter: p.exporter, srtp: p.srtp, resumed: p.resumed && p.ext_psk.is_none(), psk_identity: p.ext_psk, psk_ke: p.psk_ke });
        self.stage = Stage::Done;
        self.core.flight_delivered(); // the client Finished answers our flight; it is acknowledged below
        self.core.ack_soon();
        self.core.mark_established();
        self.core.send_post_handshake(msg::NEW_SESSION_TICKET, &tickets).map_err(|e| (alert::INTERNAL_ERROR, e))?;
        Ok(())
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
    /// The fatal error that ended this session, or `None` while it is healthy.
    pub fn error(&self) -> Option<&DtlsError> {
        self.core.failed.as_ref()
    }
    /// The identity of the external PSK (`ServerConfig::with_external_psk`) that authenticated this client, if one did; no certificates were exchanged then.
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.info.as_ref().and_then(|i| i.psk_identity.as_deref())
    }
    /// Whether the external PSK was taken in `psk_ke` mode: no key exchange ran, so the session has no forward secrecy (and `key_exchange_group` names a group that was not used).
    pub fn psk_ke(&self) -> bool {
        self.info.as_ref().map_or(false, |i| i.psk_ke)
    }
    /// Whether this connection resumed an earlier session from a ticket (no certificates were exchanged).
    pub fn resumed(&self) -> bool {
        self.info.as_ref().map_or(false, |i| i.resumed)
    }
    /// 0-RTT data the client sent with its ClientHello (and the server accepted), one datagram at a time. REPLAYABLE: see `ServerConfig::with_early_data`.
    pub fn read_early(&mut self) -> Option<Vec<u8>> {
        self.core.take_early()
    }
    /// The connection ID (RFC 9146) the peer must put in the records it sends us (route datagrams by it), when one was negotiated.
    pub fn connection_id(&self) -> Option<&[u8]> {
        self.core.cid_negotiated().then(|| self.core.rx_cid())
    }
    /// The IDs (RFC 9146) the peer may put in records to us: the negotiated one first, then those issued by `provide_connection_ids` or in answer
    /// to the peer's RequestConnectionId. A server that routes by ID registers all of them. Empty when no ID was negotiated.
    pub fn connection_ids(&self) -> Vec<&[u8]> {
        if self.core.cid_negotiated() { self.core.rx_cids() } else { Vec::new() }
    }
    /// RequestConnectionId (RFC 9147 section 9): asks the peer for `num` spare IDs to send with (answered with NewConnectionId, `spare_connection_ids`
    /// counts them). Needs a negotiated, non-empty peer ID; one open request at a time; fails while a KeyUpdate or an earlier such message is still
    /// being delivered (try again after the next `handle_datagram`).
    pub fn request_connection_ids(&mut self, num: u8) -> Result<(), DtlsError> {
        self.core.request_connection_ids(num)
    }
    /// NewConnectionId: issues `count` (1 to 8) fresh random IDs for the peer to send with; with `immediate` it must switch to the first at once,
    /// else they are spares. They are accepted from now on (see `connection_ids`). Needs a negotiated non-empty ID of ours; one message at a time.
    pub fn provide_connection_ids(&mut self, count: usize, immediate: bool) -> Result<(), DtlsError> {
        self.core.provide_connection_ids(count, immediate)
    }
    /// How many of the IDs we issued have been retired (the peer went on to a later one and left this one unused for 30 seconds).
    pub fn retired_connection_ids(&self) -> usize {
        self.core.retired_cids()
    }
    /// How many spare connection IDs of the peer are available to `use_next_connection_id`.
    pub fn spare_connection_ids(&self) -> usize {
        self.core.spare_cids()
    }
    /// Sends from now on with the next spare ID of the peer (RFC 9147 section 9: use a new one when sending on a new path). `false`: none left.
    pub fn use_next_connection_id(&mut self) -> bool {
        self.core.use_next_connection_id()
    }
    /// The connection ID we put in the records we send, or `None` when none was negotiated.
    pub fn peer_connection_id(&self) -> Option<&[u8]> {
        self.core.cid_negotiated().then(|| self.core.tx_cid())
    }
    /// Whether this server accepted early data on this connection (see `read_early`).
    pub fn early_data_accepted(&self) -> bool {
        self.early_accepted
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
    /// Starts a KeyUpdate (RFC 9147 section 8.2); see [`Dtls13Client::key_update`](super::Dtls13Client::key_update).
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), DtlsError> {
        self.core.key_update(request_peer)
    }
    /// The epoch application data is currently sent in.
    pub fn send_epoch(&self) -> Option<u16> {
        self.core.send_epoch()
    }
    /// Takes the next received application-data message (one datagram's payload), or `None` when none is waiting.
    pub fn read(&mut self) -> Option<Vec<u8>> {
        self.core.read()
    }
    /// Starts an orderly close: queues a `close_notify` alert for `poll_transmit` (only if the handshake had finished) and makes later `write` calls fail with `DtlsError::Closed`. It does not wait for the peer.
    pub fn close(&mut self) {
        self.core.close()
    }
    /// `true` once the peer's `close_notify` alert has been received.
    pub fn peer_closed(&self) -> bool {
        self.core.peer_closed()
    }
    /// The IANA code of the negotiated cipher suite (for example 0x1301), or `None` before the handshake finishes.
    pub fn cipher_suite(&self) -> Option<u16> {
        self.info.as_ref().map(|i| hs::suite_code(i.alg))
    }
    /// The IANA code of the negotiated key-exchange group (for example 23 for secp256r1), or `None` before the handshake finishes.
    pub fn key_exchange_group(&self) -> Option<u16> {
        self.info.as_ref().map(|i| i.group.code())
    }
    /// The protocol name of the finished handshake, `"DTLS 1.2"` or `"DTLS 1.3"`; `None` before it finishes.
    pub fn protocol(&self) -> Option<&'static str> {
        self.info.as_ref().map(|_| "DTLS 1.3")
    }
    /// The application protocol (ALPN) both sides agreed on, as bytes, or `None` if none was negotiated or the handshake is unfinished.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.info.as_ref().and_then(|i| i.alpn.as_deref())
    }
    /// The server name (SNI) the client asked for, or `None` if it sent none or the handshake is unfinished.
    pub fn server_name(&self) -> Option<&str> {
        self.info.as_ref().and_then(|i| i.server_name.as_deref())
    }
    /// Asks the client for a certificate after the handshake (RFC 8446 section 4.6.2). Needs a finished DTLS 1.3 handshake in which the client
    /// offered `post_handshake_auth`, a client-certificate policy (or a pinned fingerprint) on this side, no earlier request still open, and no
    /// KeyUpdate or other flight in delivery. The answer is checked as it arrives; `post_auth_state()` and `peer_certificates()` show the result,
    /// and a client that proves a bad certificate ends the connection with a fatal alert. The request is retransmitted until it is acknowledged;
    /// there is no timeout on the answer itself.
    pub fn request_client_auth(&mut self) -> Result<(), DtlsError> {
        if let Some(e) = &self.core.failed {
            return Err(e.clone());
        }
        if self.stage != Stage::Done {
            return Err(DtlsError::NotConnected);
        }
        let Some((t, _, _, _)) = &self.post.base else {
            return Err(DtlsError::Incompatible("the client did not offer post_handshake_auth (or this side has no client-certificate policy)"));
        };
        if self.post.open.is_some() {
            return Err(DtlsError::Internal("a client-authentication request is already open"));
        }
        let mut context = [0u8; 8];
        context.copy_from_slice(&random::array_public::<8>().map_err(|_| DtlsError::Internal("random generator"))?);
        let subjects = self.cfg.client_cert.as_ref().map(|c| c.roots.subjects()).unwrap_or_default();
        let refs: Vec<&[u8]> = subjects.iter().map(|x| &x[..]).collect();
        let cr = hs::certificate_request_ctx(&context, &hs::VERIFY_SIG_ALGS, None, &refs);
        let mut t = t.clone();
        t.update(&cr);
        self.core.send_post_messages(&[(msg::CERTIFICATE_REQUEST, cr[4..].to_vec())])?;
        self.post.open = Some(OpenRequest { context: context.to_vec(), t, next: Next::Certificate, chain: Vec::new() });
        self.post.state = PostAuthState::Requested;
        Ok(())
    }

    /// Where post-handshake client authentication stands.
    pub fn post_auth_state(&self) -> PostAuthState {
        self.post.state
    }

    /// The client's answer to a post-handshake CertificateRequest, message by message.
    fn on_post_answer(&mut self, ty: u8, m: Vec<u8>) -> Result<(), (u8, DtlsError)> {
        let mis = |reason: &'static str| (alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved(reason));
        let (base_hash_len, ks, _c_hs) = {
            let (_, c_hs, ks, alg) = self.post.base.as_ref().ok_or_else(|| internal("no post-handshake state"))?;
            (alg.hash().len(), *ks, c_hs.clone())
        };
        let open = self.post.open.as_mut().ok_or_else(|| internal("no open request"))?;
        match (open.next, ty) {
            (Next::Certificate, msg::CERTIFICATE) => {
                let chain = hs::parse_client_certificate_ctx(frag::body(&m), &open.context).map_err(err_of)?;
                open.t.update(&frag::tls_form(&m));
                if chain.is_empty() {
                    if self.cfg.client_cert.as_ref().map_or(false, |c| c.required) || self.opts.peer_fingerprint.is_some() {
                        return Err((alert::CERTIFICATE_REQUIRED, DtlsError::PeerMisbehaved("the client answered the certificate request with no certificate")));
                    }
                    open.next = Next::Finished;
                } else {
                    open.next = Next::CertificateVerify;
                    open.chain = chain.clone();
                    self.verify_client_chain(&chain)?;
                }
                Ok(())
            }
            (Next::CertificateVerify, msg::CERTIFICATE_VERIFY) => {
                let (scheme, sig) = hs::parse_certificate_verify_any(frag::body(&m)).map_err(err_of)?;
                hs::check_offered_scheme(scheme, &hs::VERIFY_SIG_ALGS).map_err(err_of)?;
                let leaf = cert::Certificate::parse(&open.chain[0]).map_err(|_| internal("client certificate no longer parses"))?;
                let content = hs::client_cert_verify_content(open.t.hash().as_slice());
                if !cert::verify_tls13_signature(&leaf.key, scheme, &content, &sig) {
                    return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("client CertificateVerify signature is invalid")));
                }
                open.t.update(&frag::tls_form(&m));
                open.next = Next::Finished;
                Ok(())
            }
            (Next::Finished, msg::FINISHED) => {
                let got = hs::parse_finished(frag::body(&m), base_hash_len).map_err(err_of)?;
                let key = self.core.app_recv_secret().ok_or_else(|| internal("no application secret"))?;
                if !ct_eq(got, ks.finished(&key, &open.t.hash()).as_slice()) {
                    return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("client Finished does not verify")));
                }
                let done = self.post.open.take().unwrap();
                if done.chain.is_empty() {
                    self.post.state = PostAuthState::Declined;
                } else {
                    if let Some(i) = self.info.as_mut() {
                        i.peer_chain = done.chain;
                    }
                    self.post.state = PostAuthState::Authenticated;
                }
                Ok(())
            }
            _ => Err(mis("unexpected message in the answer to a CertificateRequest")),
        }
    }

    /// The peer's certificate chain, each entry one DER-encoded certificate (leaf first); empty when the peer sent none or the handshake is unfinished.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.info.as_ref().map_or(&[], |i| &i.peer_chain)
    }
    /// The DTLS-SRTP profile agreed with the peer, or `None` when none was offered or agreed (or the handshake is unfinished).
    pub fn srtp_profile(&self) -> Option<SrtpProfile> {
        self.info.as_ref().and_then(|i| i.srtp)
    }
    /// The DTLS-SRTP keys (RFC 5764 section 4.2) once the handshake has finished and a profile was agreed; `None` otherwise.
    pub fn srtp_keys(&self) -> Option<SrtpKeys> {
        let i = self.info.as_ref()?;
        let p = i.srtp?;
        let mut out = vec![0u8; SrtpKeys::export_len(p)];
        i.ks.export(&i.exporter, std::str::from_utf8(srtp::EXPORT_LABEL).ok()?, None, &mut out);
        Some(SrtpKeys::split(p, &out))
    }
    /// Derives `out.len()` bytes of keying material from the finished handshake for the given `label` and optional `context` (a TLS exporter, RFC 5705 / RFC 8446 section 7.5).
    /// Both peers get the same bytes for the same inputs. Fails with `DtlsError::NotConnected` before the handshake finishes and `DtlsError::Config` for a label, context or length that is not allowed.
    pub fn export_keying_material(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), DtlsError> {
        let i = self.info.as_ref().ok_or(DtlsError::NotConnected)?;
        let label = std::str::from_utf8(label).map_err(|_| DtlsError::Config("exporter label must be text".into()))?;
        if label.is_empty() || label.len() > 200 || context.map_or(false, |c| c.len() > 0xffff) || out.len() > 0xff00 {
            return Err(DtlsError::Config("bad exporter label, context or length".into()));
        }
        i.ks.export(&i.exporter, label, context, out);
        Ok(())
    }
}

#[allow(dead_code)]
fn _unused(_: HashAlg) {}
