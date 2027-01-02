//! DTLS 1.2 server: the stateless cookie exchange (`Listener`, RFC 6347 section 4.2.1) and the per-peer handshake (`DtlsServer`).

use super::core::{Core, DtlsError, Item, Timing};
use super::frag;
use super::record::{self, Opener, Sealer, CT_HANDSHAKE, VERSION};
use crate::api::ServerConfig;
use crate::tls::cert;
use crate::tls::conn::{self, PickFail};
use super::srtp::{self, DtlsOptions, SrtpKeys, SrtpProfile};
use crate::tls::handshake::{self as hs, alert, msg};
use crate::tls::hs12 as h12;
use crate::tls::keylog::Exporter;
use crate::tls::keysched::Transcript;
use crate::tls::kx::{Ephemeral, Group};
use crate::tls::tls12::{self as t12};
use crate::tls::util::ct_eq;
use crate::tls::{hmac, random};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HELLO_VERIFY_REQUEST: u8 = 3;

fn is_rsa_scheme(sc: u16) -> bool {
    matches!(sc, hs::SIG_RSA_PSS_RSAE_SHA256 | hs::SIG_RSA_PSS_RSAE_SHA384 | hs::SIG_RSA_PSS_RSAE_SHA512 | hs::SIG_RSA_PKCS1_SHA256 | hs::SIG_RSA_PKCS1_SHA384 | hs::SIG_RSA_PKCS1_SHA512)
}

/// What `Listener::accept` decided about the first datagram from an address.
pub enum Accept {
    /// Send this HelloVerifyRequest datagram back; no state was kept.
    Reply(Vec<u8>),
    /// The ClientHello carried a valid cookie: here is the session (it has already consumed the datagram). Route the peer's later
    /// datagrams to it.
    Session(Box<DtlsServer>),
    /// Not a usable ClientHello (garbage, fragmented first hello, wrong version): drop it.
    Ignore,
}

struct Secrets {
    current: [u8; 32],
    previous: [u8; 32],
    rotated: Instant,
}

/// Cookie exchange in front of the handshake: a client has to prove it receives packets at its address before the server spends
/// memory or signing work on it, and before it sends a flight larger than the request (RFC 6347 section 4.2.1, amplification).
/// The cookie is an HMAC-SHA-256 over the peer's address (the opaque bytes the application passes) and the ClientHello's parameters,
/// keyed with a secret that is replaced every minute; the previous secret is still accepted for one more minute.
pub struct Listener {
    cfg: Arc<conn::ServerConfig>,
    secrets: Mutex<Secrets>,
    rotate_every: Duration,
    opts: DtlsOptions,
    sentinel: bool,
}

impl Listener {
    /// A listener for `config`. `now` is the caller's current time (the cookie secret is replaced every 60 seconds as time passes).
    /// Returns `DtlsError::Internal` if the random generator fails.
    pub fn new(config: &ServerConfig, now: Instant) -> Result<Listener, DtlsError> {
        let current = random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?;
        let previous = random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?;
        Ok(Listener { cfg: config.shared_inner(), secrets: Mutex::new(Secrets { current, previous, rotated: now }), rotate_every: Duration::from_secs(60), opts: DtlsOptions::default(), sentinel: false })
    }

    fn cookie(secret: &[u8; 32], peer: &[u8], hello_without_cookie: &[u8]) -> [u8; 32] {
        let mut data = Vec::with_capacity(2 + peer.len() + hello_without_cookie.len());
        data.extend_from_slice(&(peer.len() as u16).to_be_bytes());
        data.extend_from_slice(peer);
        data.extend_from_slice(hello_without_cookie);
        let mut out = [0u8; 32];
        out.copy_from_slice(hmac::hmac_sha256(secret, &data).as_ref());
        out
    }

    /// DTLS-SRTP and fingerprint options for the sessions this listener creates.
    pub fn set_options(&mut self, opts: DtlsOptions) {
        self.opts = opts;
    }

    /// Sessions mark their ServerHello.random with the downgrade sentinel (RFC 8446 section 4.1.3). Used when the same server also speaks DTLS 1.3.
    pub(crate) fn mark_downgrade(&mut self) {
        self.sentinel = true;
    }

    /// `peer` identifies the sender (for example the socket address as bytes); `datagram` is what it sent.
    pub fn accept(&self, peer: &[u8], datagram: &[u8], now: Instant) -> Accept {
        // only an unfragmented ClientHello in one epoch-0 record is considered at this stage
        let recs = record::split_datagram(datagram, 0);
        let Some(r) = recs.first() else { return Accept::Ignore };
        if r.epoch != 0 || r.ty != CT_HANDSHAKE {
            return Accept::Ignore;
        }
        let frs = frag::parse_fragments(r.body);
        let Some(f) = frs.first() else { return Accept::Ignore };
        if f.ty != msg::CLIENT_HELLO || f.off != 0 || f.data.len() != f.len {
            return Accept::Ignore;
        }
        let b = f.data;
        // version(2) random(32) session_id<0..32> cookie<0..255> rest
        let mut rd = hs::Rd(b);
        let (Ok(ver), Ok(_)) = (rd.u16(), rd.take(32)) else { return Accept::Ignore };
        let Ok(sid) = rd.vec8() else { return Accept::Ignore };
        let after_sid = 2 + 32 + 1 + sid.len();
        let Ok(cookie) = rd.vec8() else { return Accept::Ignore };
        let rest_at = after_sid + 1 + cookie.len();
        if ver >> 8 != 0xfe || ver > 0xfefd || rest_at > b.len() {
            return Accept::Ignore;
        }
        let mut hello = b[..after_sid].to_vec();
        hello.extend_from_slice(&b[rest_at..]);
        let (cur, prev) = {
            let mut s = self.secrets.lock().unwrap();
            let elapsed = now.saturating_duration_since(s.rotated);
            if elapsed >= self.rotate_every {
                // one period: the current secret becomes the previous one; two or more: both are replaced
                s.previous = if elapsed >= 2 * self.rotate_every { random::array_public::<32>().unwrap_or(s.previous) } else { s.current };
                if let Ok(n) = random::array_public::<32>() {
                    s.current = n;
                }
                s.rotated = now;
            }
            (s.current, s.previous)
        };
        let valid = cookie.len() == 32 && (ct_eq(cookie, &Self::cookie(&cur, peer, &hello)) | ct_eq(cookie, &Self::cookie(&prev, peer, &hello)));
        if !valid {
            let mut body = Vec::new();
            body.extend_from_slice(&VERSION);
            hs::put_vec8(&mut body, &Self::cookie(&cur, peer, &hello));
            let m = frag::encode_message(HELLO_VERIFY_REQUEST, f.msg_seq, &body);
            // RFC 6347 section 4.2.1: the HelloVerifyRequest carries the record sequence number of the ClientHello it answers
            return Accept::Reply(record::encode_record(CT_HANDSHAKE, 0, r.seq, &m));
        }
        let mut s = DtlsServer::with_core(self.cfg.clone(), Core::new(now, f.msg_seq, f.msg_seq));
        s.opts = self.opts.clone();
        s.sentinel = self.sentinel;
        // the client has seen our HelloVerifyRequest (record number r.seq) and its replay window would drop a repeat
        s.core.set_epoch0_seq(r.seq + 1);
        match s.handle_datagram(datagram, now) {
            Ok(()) => Accept::Session(Box::new(s)),
            // a ClientHello with a valid cookie that the server cannot serve: the session carries the alert and the error
            Err(_) => Accept::Session(Box::new(s)),
        }
    }
}

enum Stage {
    Hello,
    ClientCertificate,
    KeyExchange,
    CertificateVerify,
    Finished,
    Done,
}

struct Pending {
    t: Transcript,
    log: Vec<u8>,
    suite: t12::Suite12,
    group: Group,
    crandom: [u8; 32],
    srandom: [u8; 32],
    server_name: Option<String>,
    alpn: Option<Vec<u8>>,
    eph: Option<Ephemeral>,
    master: Option<crate::tls::hashalg::Secret>,
    /// The client offered extended_master_secret (false only with `DtlsOptions::allow_no_ems`).
    ems: bool,
    tx_keys: Option<t12::Keys12>,
    peer_chain: Vec<Vec<u8>>,
    /// The client's chain was verified and a CertificateVerify has to follow.
    client_verified: bool,
    srtp: Option<SrtpProfile>,
}

pub(crate) struct Info {
    pub alpn: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub peer_chain: Vec<Vec<u8>>,
    pub srtp: Option<SrtpProfile>,
    pub suite: t12::Suite12,
    pub group: Group,
    pub exporter: Exporter,
}

/// A DTLS 1.2 server session. It is a sans-IO state machine: it does no network I/O and has no clock of its own.
///
/// The caller passes each received datagram to `handle_datagram`, then sends every datagram that `poll_transmit` returns, and keeps a timer for the
/// time `poll_timeout` reports, calling `handle_timeout` when it is reached. Once `is_handshaking` is `false` (and `error` is `None`),
/// `write` queues application data as datagrams and `read` returns what the peer sent.
/// Get one from [`Listener::accept`] (with a cookie exchange) or [`DtlsServer::new_without_cookie_exchange`].
pub struct DtlsServer {
    pub(crate) core: Core,
    cfg: Arc<conn::ServerConfig>,
    stage: Stage,
    p: Option<Pending>,
    opts: DtlsOptions,
    sentinel: bool,
    pub(crate) info: Option<Info>,
}

fn err_of(e: hs::HsError) -> (u8, DtlsError) {
    (e.alert, DtlsError::PeerMisbehaved(e.reason))
}

fn internal(m: &'static str) -> (u8, DtlsError) {
    (alert::INTERNAL_ERROR, DtlsError::Internal(m))
}

impl DtlsServer {
    fn with_core(cfg: Arc<conn::ServerConfig>, core: Core) -> DtlsServer {
        DtlsServer { core, cfg, stage: Stage::Hello, p: None, opts: DtlsOptions::default(), sentinel: false, info: None }
    }

    /// A server session with no cookie exchange: for links whose peer address is already trusted (a point-to-point link, a
    /// connection set up over another channel). On an open network use `Listener`, which also limits reflection and amplification.
    pub fn new_without_cookie_exchange(config: &ServerConfig, now: Instant) -> DtlsServer {
        DtlsServer::with_core(config.shared_inner(), Core::new(now, 0, 0))
    }

    /// DTLS-SRTP and fingerprint options. Call before the first datagram is handled.
    pub fn set_options(&mut self, opts: DtlsOptions) {
        self.opts = opts;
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
            if let Some(e) = self.core.failed.clone() {
                return Err(e);
            }
            // the client's Finished is only taken after its ChangeCipherSpec
            if matches!(self.stage, Stage::Finished) && self.core.reasm.peek_type() == Some(msg::FINISHED) && !self.core.ccs_seen {
                break;
            }
            let Some(m) = self.core.reasm.take() else { break };
            match self.step(m) {
                Ok(p) => produced |= p,
                Err((a, e)) => return Err(self.core.fail(a, e)),
            }
        }
        self.core.maybe_retransmit_on_duplicate(produced).map_err(|e| self.core.fail(alert::INTERNAL_ERROR, e))
    }

    fn note(&mut self, m: &[u8]) {
        let p = self.p.as_mut().unwrap();
        p.t.update(m);
        p.log.extend_from_slice(m);
    }

    fn step(&mut self, m: Vec<u8>) -> Result<bool, (u8, DtlsError)> {
        let mis = |r: &'static str| (alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved(r));
        let ty = m[0];
        match self.stage {
            Stage::Hello => {
                if ty != msg::CLIENT_HELLO {
                    return Err(mis("expected ClientHello"));
                }
                self.on_client_hello(m)?;
                Ok(true)
            }
            Stage::ClientCertificate => {
                if ty != msg::CERTIFICATE {
                    return Err(mis("expected the client Certificate"));
                }
                let required = self.opts.peer_fingerprint.is_some() || self.cfg.client_cert.as_ref().map_or(false, |c| c.required);
                let chain = h12::parse_certificate12(frag::body(&m)).map_err(err_of)?;
                if chain.is_empty() && required {
                    return Err((alert::HANDSHAKE_FAILURE, DtlsError::PeerMisbehaved("a client certificate is required")));
                }
                self.p.as_mut().unwrap().peer_chain = chain;
                self.note(&m);
                self.stage = Stage::KeyExchange;
                Ok(false)
            }
            Stage::KeyExchange => {
                if ty != h12::msg::CLIENT_KEY_EXCHANGE {
                    return Err(mis("expected ClientKeyExchange"));
                }
                self.on_client_key_exchange(m)?;
                Ok(false)
            }
            Stage::CertificateVerify => {
                if ty != msg::CERTIFICATE_VERIFY {
                    return Err(mis("expected CertificateVerify"));
                }
                let (sch, sig) = h12::parse_certificate_verify12(frag::body(&m)).map_err(err_of)?;
                hs::check_offered_scheme(sch, &h12::sig_algs12()).map_err(err_of)?;
                let p = self.p.as_mut().unwrap();
                if !p.client_verified || p.peer_chain.is_empty() {
                    return Err(internal("no verified client certificate"));
                }
                let leaf = cert::Certificate::parse(&p.peer_chain[0]).map_err(|_| internal("client certificate no longer parses"))?;
                if !cert::verify_tls12_signature(&leaf.key, sch, &p.log, &sig) {
                    return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("client CertificateVerify signature is invalid")));
                }
                self.note(&m);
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
            Stage::Done => Ok(false),
        }
    }

    fn on_client_hello(&mut self, m: Vec<u8>) -> Result<(), (u8, DtlsError)> {
        // strip the cookie (it was checked by the Listener, or the application chose to skip the exchange) and present the rest to
        // the TLS 1.2 ClientHello parser
        let b = frag::body(&m);
        let mut rd = hs::Rd(b);
        let ver = rd.u16().map_err(err_of)?;
        if ver >> 8 != 0xfe || ver > 0xfefd {
            return Err((alert::PROTOCOL_VERSION, DtlsError::Incompatible("the client does not offer DTLS 1.2")));
        }
        rd.take(32).map_err(err_of)?;
        let sid = rd.vec8().map_err(err_of)?.len();
        let cookie_at = 2 + 32 + 1 + sid;
        let cookie_len = rd.vec8().map_err(err_of)?.len();
        let mut tls = vec![3u8, 3];
        tls.extend_from_slice(&b[2..cookie_at]);
        tls.extend_from_slice(&b[cookie_at + 1 + cookie_len..]);
        let chi = h12::parse_client_hello12_ems(&tls, self.opts.allow_no_ems).map_err(err_of)?;
        let cfg = self.cfg.clone();
        let alpn_choice: Result<Option<Vec<u8>>, ()> = match (&chi.alpn, cfg.alpn.is_empty()) {
            (Some(client), false) => cfg.alpn.iter().find(|p| client.contains(p)).cloned().map(Some).ok_or(()),
            _ => Ok(None),
        };
        let usable = |auth: t12::Auth| cfg.prefs.suites.iter().any(|a| t12::SUITES12.iter().any(|s| s.alg == *a && s.auth == auth && chi.suites.contains(&s.code)));
        let (ecdsa_ok, rsa_ok) = (usable(t12::Auth::Ecdsa), usable(t12::Auth::Rsa));
        let schemes: Vec<u16> = chi.sig_algs.iter().copied().filter(|&sc| if is_rsa_scheme(sc) { rsa_ok } else { ecdsa_ok }).collect();
        let no_alpn: Vec<Vec<u8>> = Vec::new();
        let (picked, scheme, sni_matched) = match cfg.pick_with(chi.server_name.as_deref(), &schemes, chi.alpn.as_ref().unwrap_or(&no_alpn), true) {
            Ok(p) => p,
            Err(PickFail::UnrecognizedName) => return Err((alert::UNRECOGNIZED_NAME, DtlsError::Incompatible("no certificate for the requested server name"))),
            Err(PickFail::NoScheme) => return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no signature scheme in common with the client"))),
        };
        let id = picked.id();
        let auth = if is_rsa_scheme(scheme) { t12::Auth::Rsa } else { t12::Auth::Ecdsa };
        let Some(suite) = cfg.prefs.suites.iter().find_map(|a| t12::SUITES12.iter().find(|s| s.alg == *a && s.auth == auth && chi.suites.contains(&s.code))).map(|s| *s) else {
            return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no cipher suite in common with the client")));
        };
        let Some(group) = cfg.prefs.groups.iter().copied().find(|g| g.tls12_ok() && chi.groups.contains(&g.code())) else {
            return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no key-exchange group in common with the client")));
        };
        let alpn = match alpn_choice {
            Ok(a) => a,
            Err(()) => return Err((alert::NO_APPLICATION_PROTOCOL, DtlsError::Incompatible("no application protocol in common with the client"))),
        };
        let hash = suite.hash();
        let mut t = Transcript::new();
        t.select(hash);
        let mut srandom = random::array_public::<32>().map_err(|_| internal("random generator"))?;
        if self.sentinel {
            srandom[24..].copy_from_slice(b"DOWNGRD\x01"); // a server that also speaks 1.3 and ends up at 1.2 says so; a 1.3-capable client aborts
        }
        let mut p = Pending {
            t,
            log: Vec::new(),
            suite,
            group,
            crandom: chi.random,
            srandom,
            server_name: chi.server_name.clone(),
            alpn: alpn.clone(),
            eph: None,
            master: None,
            ems: chi.ems,
            tx_keys: None,
            peer_chain: Vec::new(),
            client_verified: false,
            srtp: None,
        };
        p.t.update(&m);
        p.log.extend_from_slice(&m);
        let send_status = chi.status_request && id.ocsp.is_some();
        let mut items: Vec<Item> = Vec::new();
        let mut add = |core: &mut Core, p: &mut Pending, ty: u8, body: &[u8]| {
            let msg = core.message(ty, body);
            p.t.update(&msg);
            p.log.extend_from_slice(&msg);
            items.push(Item::Hs { epoch: 0, msg });
        };
        let mut sh = h12::server_hello12_full(&srandom, suite.code, alpn.as_deref(), sni_matched, send_status, &[], false, chi.secure_reneg, chi.ems);
        sh[4..6].copy_from_slice(&VERSION); // the shared builder writes 0x0303
        if !self.opts.srtp.is_empty() {
            if let Some(d) = &chi.use_srtp {
                let offered = srtp::parse_offer(d).map_err(|r| (alert::DECODE_ERROR, DtlsError::PeerMisbehaved(r)))?;
                p.srtp = srtp::choose(&self.opts.srtp, &offered);
            }
            match p.srtp {
                Some(sel) => {
                    let mut body = sh[4..].to_vec();
                    srtp::append_extension(&mut body, srtp::EXT_USE_SRTP, &srtp::encode_selected(sel));
                    sh.truncate(4);
                    sh.extend_from_slice(&body);
                }
                None if self.opts.srtp_required => return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("no SRTP profile in common with the client"))),
                None => {}
            }
        }
        // connection_id (RFC 9146): only when the client offered it and we are configured for it; our ID is random and goes to the client in the ServerHello
        if let (Some(d), Some(n)) = (&chi.connection_id, self.opts.connection_id) {
            let mut r = hs::Rd(d);
            let want = r.vec8().map_err(err_of)?.to_vec();
            r.done().map_err(err_of)?;
            let n = n.min(srtp::MAX_CID);
            let mine = random::array_public::<32>().map_err(|_| (alert::INTERNAL_ERROR, DtlsError::Internal("random generator")))?;
            self.core.set_cids(Some(&mine[..n]), Some(&want), true);
            let mut v = Vec::new();
            hs::put_vec8(&mut v, &mine[..n]);
            let mut body = sh[4..].to_vec();
            srtp::append_extension(&mut body, srtp::EXT_CONNECTION_ID, &v);
            sh.truncate(4);
            sh.extend_from_slice(&body);
        }
        add(&mut self.core, &mut p, msg::SERVER_HELLO, &sh[4..]);
        let chain: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
        add(&mut self.core, &mut p, msg::CERTIFICATE, &h12::certificate12(&chain)[4..]);
        if send_status {
            if let Some(r) = &id.ocsp {
                add(&mut self.core, &mut p, h12::msg::CERTIFICATE_STATUS, &h12::certificate_status(r)[4..]);
            }
        }
        let eph = Ephemeral::generate(group).map_err(|_| internal("random generator"))?;
        let params = h12::ske_params(group.code(), eph.public());
        let sig = id.key.sign(scheme, &h12::ske_signed(&chi.random, &srandom, &params)).map_err(|_| internal("server signing failed"))?;
        add(&mut self.core, &mut p, h12::msg::SERVER_KEY_EXCHANGE, &h12::server_key_exchange(&params, scheme, &sig)[4..]);
        if self.opts.peer_fingerprint.is_some() || cfg.client_cert.is_some() {
            let subjects = cfg.client_cert.as_ref().map(|c| c.roots.subjects()).unwrap_or_default();
            let cr = h12::certificate_request12(&h12::sig_algs12(), &subjects);
            add(&mut self.core, &mut p, msg::CERTIFICATE_REQUEST, &cr[4..]);
        }
        add(&mut self.core, &mut p, h12::msg::SERVER_HELLO_DONE, &[]);
        p.eph = Some(eph);
        self.stage = if cfg.client_cert.is_some() || self.opts.peer_fingerprint.is_some() { Stage::ClientCertificate } else { Stage::KeyExchange };
        self.p = Some(p);
        self.core.send_flight(items, true).map_err(|e| (alert::INTERNAL_ERROR, e))
    }

    fn on_client_key_exchange(&mut self, m: Vec<u8>) -> Result<(), (u8, DtlsError)> {
        let point = h12::parse_client_key_exchange(frag::body(&m)).map_err(err_of)?;
        self.note(&m);
        let cfg = self.cfg.clone();
        let p = self.p.as_mut().unwrap();
        let eph = p.eph.take().ok_or_else(|| internal("missing ephemeral key"))?;
        let Some(pms) = eph.agree(&point) else {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the client sent an invalid key-exchange value")));
        };
        let hash = p.suite.hash();
        let master = if p.ems { t12::extended_master_secret(hash, pms.as_slice(), p.t.hash().as_slice()) } else { t12::legacy_master_secret(hash, pms.as_slice(), &p.crandom, &p.srandom) };
        drop((pms, eph));
        if let Some(fp) = &self.opts.peer_fingerprint {
            let Some(leaf) = p.peer_chain.first() else {
                return Err((alert::HANDSHAKE_FAILURE, DtlsError::PeerMisbehaved("a client certificate is required")));
            };
            if !fp.matches(leaf) {
                return Err((alert::BAD_CERTIFICATE, DtlsError::Certificate("the client certificate does not match the pinned fingerprint".into())));
            }
            p.client_verified = true;
        } else if let Some(policy) = &cfg.client_cert {
            if !p.peer_chain.is_empty() {
                let refs: Vec<&[u8]> = p.peer_chain.iter().map(Vec::as_slice).collect();
                let now = policy.now.unwrap_or_else(cert::now_unix);
                cert::verify_client_chain_rev(&refs, &policy.roots, now, policy.revocation.as_deref().unwrap_or(&cert::Revocation::none()))
                    .map_err(|e| (e.alert(), DtlsError::Certificate(e.to_string())))?;
                p.client_verified = true;
            }
        }
        crate::tls::keylog::log_master12(&cfg.prefs.key_log, &p.crandom, &master);
        let (ck, sk) = t12::key_block(p.suite, master.as_slice(), &p.crandom, &p.srandom);
        self.core.rx = Some(Opener::new(&ck, 1));
        p.tx_keys = Some(sk);
        p.master = Some(master);
        self.stage = if p.client_verified { Stage::CertificateVerify } else { Stage::Finished };
        Ok(())
    }

    fn on_client_finished(&mut self, m: Vec<u8>) -> Result<(), (u8, DtlsError)> {
        let p = self.p.as_mut().unwrap();
        let hash = p.suite.hash();
        let got = hs::parse_finished(frag::body(&m), 12).map_err(err_of)?;
        let master = p.master.clone().ok_or_else(|| internal("missing master secret"))?;
        if !ct_eq(got, &t12::verify_data(hash, master.as_slice(), true, p.t.hash().as_slice())) {
            return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("client Finished does not verify")));
        }
        p.t.update(&m);
        let sk = p.tx_keys.take().ok_or_else(|| internal("missing keys"))?;
        self.core.install_tx(Sealer::new(&sk, 1));
        let fin_body = hs::finished(&t12::verify_data(hash, master.as_slice(), false, p.t.hash().as_slice()));
        let fin = self.core.message(msg::FINISHED, &fin_body[4..]);
        let p = self.p.take().unwrap();
        self.info = Some(Info {
            alpn: p.alpn,
            server_name: p.server_name,
            peer_chain: p.peer_chain,
            srtp: p.srtp,
            suite: p.suite,
            group: p.group,
            exporter: Exporter::V12 { hash, master, client_random: p.crandom, server_random: p.srandom },
        });
        self.stage = Stage::Done;
        // the last flight: no timer; a repeated client flight makes us send it again
        self.core.send_flight(vec![Item::Ccs, Item::Hs { epoch: 1, msg: fin }], false).map_err(|e| (alert::INTERNAL_ERROR, e))?;
        self.core.mark_established();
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
    /// The fatal error that ended this session, if any (a session returned by `Listener::accept` can already carry one).
    pub fn error(&self) -> Option<&DtlsError> {
        self.core.failed.as_ref()
    }
    /// DTLS 1.2 sessions are never resumed.
    pub fn resumed(&self) -> bool {
        false
    }
    /// The connection ID (RFC 9146) the client must put in the records it sends us, when one was negotiated.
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
    /// The application protocol (ALPN) both sides agreed on, as bytes, or `None` if none was negotiated or the handshake is unfinished.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.info.as_ref().and_then(|i| i.alpn.as_deref())
    }
    /// The server name (SNI) the client asked for, or `None` if it sent none or the handshake is unfinished.
    pub fn server_name(&self) -> Option<&str> {
        self.info.as_ref().and_then(|i| i.server_name.as_deref())
    }
    /// The peer's certificate chain, each entry one DER-encoded certificate (leaf first); empty when the peer sent none or the handshake is unfinished.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.info.as_ref().map_or(&[], |i| &i.peer_chain)
    }
    /// The SRTP profile agreed with the client (`None`: none offered or agreed).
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
    /// Derives `out.len()` bytes of keying material from the finished handshake for the given `label` and optional `context` (a TLS exporter, RFC 5705 / RFC 8446 section 7.5).
    /// Both peers get the same bytes for the same inputs. Fails with `DtlsError::NotConnected` before the handshake finishes and `DtlsError::Config` for a label, context or length that is not allowed.
    pub fn export_keying_material(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), DtlsError> {
        let i = self.info.as_ref().ok_or(DtlsError::NotConnected)?;
        i.exporter.export(label, context, out).map_err(|_| DtlsError::Config("bad exporter label, context or length".into()))
    }
}
