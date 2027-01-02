//! DTLS 1.3 client handshake (RFC 9147 with the TLS 1.3 flow of RFC 8446): ECDHE key exchange, HelloRetryRequest with cookie,
//! certificate authentication of the server (chain or pinned fingerprint), optional client certificate, resumption with a
//! `psk_dhe_ke` ticket (RFC 9147 with RFC 8446 section 4.6.1 and 4.2.11), no 0-RTT.

use super::core::DtlsError;
use super::core13::{Class, Core13, EPOCH_APP, EPOCH_EARLY, EPOCH_HANDSHAKE};
use super::frag;
use super::ks13::Ks;
use super::rec13::{Opener13, Sealer13};
use super::srtp::{self, DtlsOptions, SrtpKeys, SrtpProfile};
use crate::api::{self, ClientConfig, PeerName};
use crate::tls::aead::Alg;
use crate::tls::cert;
use crate::tls::conn::VerifyConfig;
use crate::tls::handshake::{self as hs, alert, ext, msg, put_ext, put_u16, put_vec16, put_vec8};
use crate::tls::hashalg::{HashAlg, Secret};
use crate::tls::keysched::Transcript;
use crate::tls::kx::{Ephemeral, Group};
use crate::tls::ticket::{ClientTicket, TicketStore};
use crate::tls::util::ct_eq;
use std::sync::Arc;
use std::time::Instant;

pub(crate) const V12: [u8; 2] = [0xfe, 0xfd];
pub(crate) const V13: [u8; 2] = [0xfe, 0xfc];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// First ClientHello sent; a HelloRetryRequest or the ServerHello is next.
    Hello,
    /// Second ClientHello sent; the ServerHello is next.
    HelloRetried,
    EncryptedExtensions,
    CertificateOrRequest,
    Certificate,
    CertificateVerify,
    Finished,
    Done,
}

struct Offer {
    random: [u8; 32],
    suites: Vec<Alg>,
    groups: Vec<Group>,
    alpn: Vec<Vec<u8>>,
    sni: Option<String>,
    srtp: Vec<SrtpProfile>,
    /// the `psk_key_exchange_modes` offered (empty: none); 0 is psk_ke, 1 is psk_dhe_ke
    modes: Vec<u8>,
    /// connection_id extension (RFC 9146): the ID we want in the records we receive
    cid: Option<Vec<u8>>,
    /// the PSK offered is an external one (no ticket age, "ext binder")
    ext_psk: bool,
    /// further external PSKs offered after the first one (the one in `Hand::ticket`); identity index 1.. of the pre_shared_key extension
    extra: Vec<ClientTicket>,
    /// post_handshake_auth (RFC 8446 section 4.2.6): a client identity is configured, so the server may ask for it after the handshake
    pha: bool,
    /// A hello that also offers DTLS 1.2 (see `Dtls13Client::new_dual`): the 1.2 suites and groups that go in next to the 1.3 ones
    dual: Option<Dual13>,
}

struct Dual13 {
    suites12: Vec<u16>,
    groups12: Vec<Group>,
}

struct Hand {
    t: Transcript,
    alg: Option<Alg>,
    #[allow(dead_code)] // recorded for debugging, not read
    group_sent: Group,
    hrr_group: Option<Group>,
    ks: Option<Ks>,
    hs_secret: Option<Secret>,
    c_hs: Option<Secret>,
    s_hs: Option<Secret>,
    chain: Vec<Vec<u8>>,
    leaf_verified: bool,
    request: Option<(Vec<u16>, Vec<Vec<u8>>)>,
    alpn: Option<Vec<u8>>,
    srtp: Option<SrtpProfile>,
    /// the ticket offered in the ClientHello(s); dropped when the server does not pick it
    ticket: Option<ClientTicket>,
    resumed: bool,
    /// the PSK was taken in psk_ke mode: no key exchange ran
    psk_ke: bool,
    /// 0-RTT: offered in the first ClientHello, then accepted or not by the server's EncryptedExtensions
    early_offered: bool,
    #[allow(dead_code)] // recorded for debugging, not read
    early_sent: usize,
    early_accepted: Option<bool>,
}

/// The handshake state that post-handshake client authentication builds on (RFC 8446 section 4.4.4: the Finished key is the client handshake
/// traffic secret; the transcript runs through the client Finished).
struct PostBase {
    t: Transcript,
    #[allow(dead_code)] // kept with the other handshake secrets of the post-handshake base
    c_hs: Secret,
    ks: Ks,
}

/// What a NewSessionTicket needs to become a PSK.
struct Res {
    ks: Ks,
    alg: Alg,
    rm: Secret,
    alpn: Option<Vec<u8>>,
    chain: Vec<Vec<u8>>,
}

pub(crate) struct Info13 {
    pub alpn: Option<Vec<u8>>,
    pub server_name: String,
    pub peer_chain: Vec<Vec<u8>>,
    pub alg: Alg,
    pub group: Group,
    pub ks: Ks,
    pub exporter: Secret,
    pub srtp: Option<SrtpProfile>,
}

/// A DTLS 1.3 (RFC 9147) client session. It is a sans-IO state machine: it does no network I/O and has no clock of its own.
///
/// The caller passes each received datagram to `handle_datagram`, then sends every datagram that `poll_transmit` returns, and keeps a timer for the
/// time `poll_timeout` reports, calling `handle_timeout` when it is reached. Once `is_handshaking` is `false` (and `error` is `None`),
/// `write` queues application data as datagrams and `read` returns what the peer sent.
/// Create it with [`Dtls13Client::new`]; the first ClientHello is already queued for `poll_transmit`.
pub struct Dtls13Client {
    pub(crate) core: Core13,
    vc: VerifyConfig,
    offer: Offer,
    eph: Ephemeral,
    /// The hybrid share a hello with early data carries next to the plain one (see `build`); dropped when the ServerHello has chosen.
    eph_hybrid: Option<Ephemeral>,
    stage: Stage,
    h: Hand,
    opts: DtlsOptions,
    pub(crate) info: Option<Info13>,
    store: Option<(Arc<TicketStore>, String)>,
    res: Option<Res>,
    /// What a post-handshake CertificateRequest is answered from: the transcript through our Finished and the client handshake traffic secret.
    post: Option<PostBase>,
    /// dual hello only: what a DTLS 1.2 client needs to take over when the server answers in DTLS 1.2
    fallback: Option<super::client::Dual12>,
}

fn err_of(e: hs::HsError) -> (u8, DtlsError) {
    (e.alert, DtlsError::PeerMisbehaved(e.reason))
}

fn internal(m: &'static str) -> (u8, DtlsError) {
    (alert::INTERNAL_ERROR, DtlsError::Internal(m))
}

fn tls_form(m: &[u8]) -> Vec<u8> {
    frag::tls_form(m)
}

/// Writes the binder of `tk` into a ClientHello message (DTLS form) whose body ends with the placeholder binder list: a Finished-style MAC
/// under the binder key over the transcript so far and the TLS-form ClientHello up to, but excluding, the binder list (RFC 8446 section 4.2.11.2).
fn bind(msg: &mut [u8], t: &Transcript, tks: &[&ClientTicket], external: bool) {
    // every binder covers the ClientHello up to the binder list as a whole (RFC 8446 section 4.2.11.2); each PSK uses the hash of its own
    let list: usize = tks.iter().map(|k| 1 + k.suite.hash().len()).sum();
    let tls = tls_form(msg);
    let cut = tls.len() - (2 + list);
    let mut at = msg.len() - list;
    for tk in tks {
        let hash = tk.suite.hash();
        let ks = Ks::dtls(hash);
        let early = ks.early_secret_with(Some(&tk.psk));
        let bk = if external { ks.binder_key_external(&early) } else { ks.binder_key(&early) };
        let binder = ks.finished(&bk, &t.hash_with(hash, &tls[..cut]));
        at += 1;
        msg[at..at + hash.len()].copy_from_slice(binder.as_slice());
        at += hash.len();
    }
}

/// A DTLS 1.3 ClientHello body (RFC 9147 section 5.3). With `psk` the body ends in the pre_shared_key extension with a zeroed binder.
fn client_hello_body(o: &Offer, shares: &[&Ephemeral], cookie: Option<&[u8]>, psks: &[&ClientTicket], early: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&V12);
    b.extend_from_slice(&o.random);
    put_vec8(&mut b, &[]); // legacy_session_id
    put_vec8(&mut b, &[]); // legacy_cookie (the cookie of DTLS 1.3 is an extension)
    let mut suites = Vec::new();
    for a in o.suites.iter().filter(|a| hs::suite_code(**a) != 0) {
        put_u16(&mut suites, hs::suite_code(*a));
    }
    if let Some(d) = &o.dual {
        for c in &d.suites12 {
            put_u16(&mut suites, *c);
        }
    }
    put_vec16(&mut b, &suites);
    put_vec8(&mut b, &[0]);
    let mut e = Vec::new();
    if o.dual.is_some() {
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &[4, V13[0], V13[1], 0xfe, 0xfd]); // DTLS 1.3, then 1.2
    } else {
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &[2, V13[0], V13[1]]);
    }
    // The cookie goes first so that a server which checks it on the first fragment of a fragmented ClientHello finds it there.
    if let Some(c) = cookie {
        let mut l = Vec::new();
        put_vec16(&mut l, c);
        put_ext(&mut e, ext::COOKIE, &l);
    }
    if let Some(name) = &o.sni {
        let mut sni = vec![0u8];
        put_vec16(&mut sni, name.as_bytes());
        let mut list = Vec::new();
        put_vec16(&mut list, &sni);
        put_ext(&mut e, ext::SERVER_NAME, &list);
    }
    // a hello that offers psk_ke only names neither groups nor shares (RFC 8446 section 9.2: both or neither); a dual hello still needs the groups for DTLS 1.2
    let psk_ke_only = o.ext_psk && o.modes == [0] && o.dual.is_none();
    let mut gs = Vec::new();
    for g in &o.groups {
        put_u16(&mut gs, g.code());
    }
    if let Some(d) = &o.dual {
        for g in d.groups12.iter().filter(|g| !o.groups.contains(g)) {
            put_u16(&mut gs, g.code());
        }
    }
    if !psk_ke_only {
        let mut l = Vec::new();
        put_vec16(&mut l, &gs);
        put_ext(&mut e, ext::SUPPORTED_GROUPS, &l);
    }
    let mut sigs = Vec::new();
    let sig_list = if o.dual.is_some() { crate::tls::hs12::sig_algs12() } else { hs::VERIFY_SIG_ALGS.to_vec() };
    for s in sig_list {
        put_u16(&mut sigs, s);
    }
    let mut l = Vec::new();
    put_vec16(&mut l, &sigs);
    put_ext(&mut e, ext::SIGNATURE_ALGORITHMS, &l);
    if !psk_ke_only {
        let mut entries = Vec::new();
        for share in shares {
            put_u16(&mut entries, share.group().code());
            put_vec16(&mut entries, share.public());
        }
        let mut l = Vec::new();
        put_vec16(&mut l, &entries);
        put_ext(&mut e, ext::KEY_SHARE, &l);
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
    if !o.srtp.is_empty() {
        put_ext(&mut e, srtp::EXT_USE_SRTP, &srtp::encode_offer(&o.srtp));
    }
    if let Some(c) = &o.cid {
        let mut v = Vec::new();
        put_vec8(&mut v, c);
        put_ext(&mut e, srtp::EXT_CONNECTION_ID, &v);
    }
    if o.dual.is_some() {
        // what a DTLS 1.2 server looks for (a DTLS 1.3 server ignores these)
        put_ext(&mut e, ext::EXTENDED_MASTER_SECRET, &[]);
        put_ext(&mut e, ext::RENEGOTIATION_INFO, &[0]);
        put_ext(&mut e, ext::EC_POINT_FORMATS, &[1, 0]);
    }
    if o.pha {
        put_ext(&mut e, ext::POST_HANDSHAKE_AUTH, &[]);
    }
    if !o.modes.is_empty() {
        let mut v = vec![o.modes.len() as u8];
        v.extend_from_slice(&o.modes);
        put_ext(&mut e, ext::PSK_KEY_EXCHANGE_MODES, &v);
    }
    if early && !psks.is_empty() {
        put_ext(&mut e, ext::EARLY_DATA, &[]);
    }
    if !psks.is_empty() {
        // the last extension (RFC 8446 section 4.2.11)
        let mut ids = Vec::new();
        let mut binders = Vec::new();
        for tk in psks {
            put_vec16(&mut ids, &tk.identity);
            // an external PSK has no age (RFC 8446 section 4.2.11: obfuscated_ticket_age is zero for it)
            ids.extend_from_slice(&if o.ext_psk { 0 } else { tk.obfuscated_age() }.to_be_bytes());
            put_vec8(&mut binders, &vec![0u8; tk.suite.hash().len()]);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &ids);
        put_vec16(&mut body, &binders);
        put_ext(&mut e, ext::PRE_SHARED_KEY, &body);
    }
    put_vec16(&mut b, &e);
    b
}

/// What a ServerHello or HelloRetryRequest says.
struct ServerHello13 {
    random: [u8; 32],
    session_id_len: usize,
    suite: u16,
    selected_version: Option<[u8; 2]>,
    group: Option<u16>,
    share: Option<Vec<u8>>,
    cookie: Option<Vec<u8>>,
    psk: Option<u16>,
    cid: Option<Vec<u8>>,
}

fn parse_server_hello(body: &[u8]) -> Result<ServerHello13, hs::HsError> {
    let mut r = hs::Rd(body);
    if r.u16()? != 0xfefd {
        return hs::err(alert::ILLEGAL_PARAMETER, "legacy_version of a DTLS 1.3 ServerHello must be DTLS 1.2");
    }
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id_len = r.vec8()?.len();
    let suite = r.u16()?;
    if r.u8()? != 0 {
        return hs::err(alert::ILLEGAL_PARAMETER, "compression selected");
    }
    let block = r.vec16()?;
    r.done()?;
    let exts = hs::parse_extensions(block)?;
    let mut sh = ServerHello13 { random, session_id_len, suite, selected_version: None, group: None, share: None, cookie: None, psk: None, cid: None };
    for (ty, data) in &exts {
        match *ty {
            ext::SUPPORTED_VERSIONS => {
                if data.len() != 2 {
                    return hs::err(alert::DECODE_ERROR, "malformed supported_versions");
                }
                sh.selected_version = Some([data[0], data[1]]);
            }
            ext::KEY_SHARE => {
                let mut d = hs::Rd(data);
                sh.group = Some(d.u16()?);
                if !d.is_empty() {
                    sh.share = Some(d.vec16()?.to_vec());
                }
                d.done()?;
            }
            ext::PRE_SHARED_KEY => {
                let mut d = hs::Rd(data);
                sh.psk = Some(d.u16()?);
                d.done()?;
            }
            ext::COOKIE => {
                let mut d = hs::Rd(data);
                sh.cookie = Some(d.vec16()?.to_vec());
                d.done()?;
            }
            srtp::EXT_CONNECTION_ID => {
                let mut d = hs::Rd(data);
                sh.cid = Some(d.vec8()?.to_vec());
                d.done()?;
            }
            _ => return hs::err(alert::UNSUPPORTED_EXTENSION, "unsolicited extension in ServerHello"),
        }
    }
    Ok(sh)
}

impl Dtls13Client {
    /// A DTLS 1.3 client for the server `name`, with default [`DtlsOptions`]. The first ClientHello is queued: call `poll_transmit`.
    /// `now` is the caller's current time, which starts the retransmission timer.
    pub fn new(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant) -> Result<Dtls13Client, DtlsError> {
        Dtls13Client::new_with(config, name, now, DtlsOptions::default())
    }

    /// As `new`, with DTLS-SRTP and/or a pinned server certificate (`DtlsOptions`).
    pub fn new_with(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions) -> Result<Dtls13Client, DtlsError> {
        Dtls13Client::new_with_early_data(config, name, now, opts, &[])
    }

    /// As `new_with`, and when a resumption ticket that allows early data is at hand and `early` fits its limit, sends `early` as 0-RTT data
    /// (RFC 9147 section 5.7, epoch 1) right behind the ClientHello. Early data is NOT forward secret and can be replayed by an attacker
    /// (the server only makes that harder); use it for requests that are safe to repeat. After the handshake `early_data_accepted()` says
    /// whether the server took it; if not (or if `early_data_offered()` is false) the application must send the data again with `write`.
    pub fn new_with_early_data(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions, early: &[u8]) -> Result<Dtls13Client, DtlsError> {
        Dtls13Client::build(config, name, now, opts, early, false)
    }

    /// A client whose ClientHello offers DTLS 1.3 and DTLS 1.2 at once (supported_versions lists both, the 1.2 cipher suites and extensions ride along).
    /// It is a normal DTLS 1.3 client until the server answers in DTLS 1.2; `AutoClient::new_dual` then hands the handshake to a DTLS 1.2 client
    /// that continues with the very same ClientHello. No early data.
    pub(crate) fn new_dual(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions) -> Result<Dtls13Client, DtlsError> {
        Dtls13Client::build(config, name, now, opts, &[], true)
    }

    fn build(config: Arc<ClientConfig>, name: PeerName<'static>, now: Instant, opts: DtlsOptions, early: &[u8], dual: bool) -> Result<Dtls13Client, DtlsError> {
        if opts.srtp_required && opts.srtp.is_empty() {
            return Err(DtlsError::Config("srtp_required without any SRTP profile".into()));
        }
        let vc = api::verify_config(&config, &name, None, false);
        // The hybrid group's key share (1216 bytes) does not fit a datagram next to the rest of the ClientHello, so it is only listed in
        // supported_groups; the first hello carries a share of the first plain group. A server that prefers the hybrid answers the
        // cookie round with a HelloRetryRequest that asks for it, and the second hello (fragmented) carries it.
        let groups: Vec<Group> = vc.prefs.groups.iter().copied().collect();
        let Some(first) = groups.iter().copied().find(|g| !g.is_hybrid()) else {
            return Err(DtlsError::Config("no key-exchange group usable with DTLS 1.3".into()));
        };
        let suites: Vec<Alg> = vc.prefs.suites.iter().copied().filter(|a| hs::KNOWN_SUITES.contains(a)).collect();
        if suites.is_empty() {
            return Err(DtlsError::Config("no cipher suite usable with DTLS 1.3".into()));
        }
        let random = crate::tls::random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?;
        let eph = Ephemeral::generate(first).map_err(|_| DtlsError::Internal("random generator"))?;
        let sni = (!cert::host_is_ip(&vc.server_name)).then(|| vc.server_name.clone());
        // tickets of DTLS 1.3 live under their own key: a TLS ticket of the same server is never offered here, and a pinned connection only
        // resumes sessions that were authenticated by the same pin
        let store = vc.resumption.clone().map(|s| {
            let key = match &opts.peer_fingerprint {
                Some(fp) => format!("dtls13-pin:{}:{:?}", vc.server_name, fp),
                None => format!("dtls13:{}", crate::tls::conn::verify_ticket_key(&vc)),
            };
            (s, key)
        });
        let mut ticket = store.as_ref().and_then(|(s, k)| s.take(k)).filter(|k| k.tls12_suite == 0 && suites.contains(&k.suite));
        // no resumption ticket: an external PSK takes its place, when a suite with its hash is on offer
        let mut ext_list: Vec<ClientTicket> = Vec::new();
        let mut kes: Vec<u8> = Vec::new();
        if ticket.is_none() {
            for p in &vc.ext_psks {
                if let Some(suite) = suites.iter().copied().find(|a| a.hash() == p.suite().hash()) {
                    ext_list.push(ClientTicket { identity: p.identity.clone(), age_add: 0, received: Instant::now(), lifetime: u32::MAX, psk: p.secret.clone(), suite, alpn: None, tls12_suite: 0, max_early: 0, peer_chain: Vec::new(), external: true });
                    kes.push(p.ke);
                }
            }
        }
        let ext_psk = !ext_list.is_empty();
        let mut extra: Vec<ClientTicket> = Vec::new();
        if ext_psk {
            let mut it = ext_list.into_iter();
            ticket = it.next();
            extra = it.collect();
        }
        let cid = match opts.connection_id {
            None => None,
            Some(n) if n <= srtp::MAX_CID => Some(crate::tls::random::array_public::<32>().map_err(|_| DtlsError::Internal("random generator"))?[..n].to_vec()),
            Some(_) => return Err(DtlsError::Config("connection_id longer than 32 bytes".into())),
        };
        let dual_offer = if dual {
            let suites12 = crate::tls::tls12::offered_codes(&vc.prefs.suites);
            let groups12: Vec<Group> = vc.prefs.groups.iter().copied().filter(|g| g.tls12_ok()).collect();
            if suites12.is_empty() || groups12.is_empty() {
                return Err(DtlsError::Config("no cipher suite or group usable with DTLS 1.2".into()));
            }
            Some(Dual13 { suites12, groups12 })
        } else {
            None
        };
        let offer = Offer { random, suites, groups, alpn: vc.alpn.clone(), sni, srtp: opts.srtp.clone(), modes: if ext_psk {
            // the modes are those of the whole hello: psk_dhe_ke unless every PSK is psk_ke only, psk_ke when any PSK allows it
            match (kes.iter().any(|k| *k < 2), kes.iter().any(|k| *k >= 1)) {
                (true, true) => vec![hs::PSK_DHE_KE, 0],
                (true, false) => vec![hs::PSK_DHE_KE],
                _ => vec![0],
            }
        } else if store.is_some() {
            vec![hs::PSK_DHE_KE]
        } else {
            Vec::new()
        },
        ext_psk, extra, cid: cid.clone(), pha: vc.client_auth().any(), dual: dual_offer };
        let mut core = Core13::new(now, 0, 0);
        core.accept_plain_alert = true;
        let mut t = Transcript::new();
        let early_offered = !early.is_empty() && ticket.as_ref().is_some_and(|k| k.max_early as usize >= early.len());
        // A hello that carries early data also carries the hybrid share (listed first) next to the plain one: it then needs two datagrams, which a FerroTLS
        // listener takes together with the early records (a plain-only server just uses the plain share). Without early data the hybrid group is still
        // asked for through the cookie round, as before.
        let eph_hybrid = match offer.groups.iter().copied().find(|g| g.is_hybrid()) {
            Some(g) if early_offered => Some(Ephemeral::generate(g).map_err(|_| DtlsError::Internal("random generator"))?),
            _ => None,
        };
        let shares: Vec<&Ephemeral> = eph_hybrid.iter().chain(std::iter::once(&eph)).collect();
        let all: Vec<&ClientTicket> = ticket.iter().chain(offer.extra.iter()).collect();
        let mut ch = core.message(msg::CLIENT_HELLO, &client_hello_body(&offer, &shares, None, &all, early_offered));
        if !all.is_empty() {
            bind(&mut ch, &t, &all, ext_psk);
        }
        t.update(&tls_form(&ch));
        let fallback = dual.then(|| super::client::Dual12 { config: config.clone(), name: name.clone(), opts: opts.clone(), ch_body: frag::body(&ch).to_vec(), random, cid: cid.clone() });
        core.send_flight(vec![(0, ch)], true)?;
        if let (true, Some(tk)) = (early_offered, &ticket) {
            // client_early_traffic_secret = Derive-Secret(early_secret, "c e traffic", ClientHello) (RFC 8446 section 7.1)
            let hash = tk.suite.hash();
            let ks = Ks::dtls(hash);
            let ces = ks.derive(&ks.early_secret_with(Some(&tk.psk)), "c e traffic", &t.hash_with(hash, &[]));
            core.push_tx(Sealer13::new(&ks.traffic_keys(&ces, tk.suite), EPOCH_EARLY));
            core.write_early(early)?;
        }
        let h = Hand { t, alg: None, group_sent: first, hrr_group: None, ks: None, hs_secret: None, c_hs: None, s_hs: None, chain: Vec::new(), leaf_verified: false, request: None, alpn: None, srtp: None, ticket, resumed: false, psk_ke: false, early_offered, early_sent: if early_offered { early.len() } else { 0 }, early_accepted: None };
        if let Some(c) = &cid {
            core.set_cids(Some(c), None, false);
        }
        Ok(Dtls13Client { core, vc, offer, eph, eph_hybrid, stage: Stage::Hello, h, opts, info: None, store, res: None, post: None, fallback })
    }

    /// A dual client that has seen no answer yet (or only nothing at all) and may still turn into a DTLS 1.2 client.
    pub(crate) fn fallback_pending(&self) -> bool {
        self.fallback.is_some() && self.stage == Stage::Hello && self.core.failed.is_none()
    }

    pub(crate) fn take_fallback(&mut self) -> Option<super::client::Dual12> {
        self.fallback.take()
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
                if ty != msg::SERVER_HELLO {
                    return Err(mis("expected ServerHello"));
                }
                self.on_server_hello(m)
            }
            Stage::EncryptedExtensions => {
                if ty != msg::ENCRYPTED_EXTENSIONS {
                    return Err(mis("expected EncryptedExtensions"));
                }
                self.on_encrypted_extensions(&m)?;
                self.note(&m);
                // a resumed session has no certificates: the server's Finished follows
                self.stage = if self.h.resumed { Stage::Finished } else { Stage::CertificateOrRequest };
                Ok(false)
            }
            Stage::CertificateOrRequest => match ty {
                msg::CERTIFICATE_REQUEST => {
                    let r = hs::parse_certificate_request(frag::body(&m)).map_err(err_of)?;
                    self.h.request = Some((r.sig_algs, r.authorities));
                    self.note(&m);
                    self.stage = Stage::Certificate;
                    Ok(false)
                }
                _ => {
                    self.stage = Stage::Certificate;
                    self.step(m)
                }
            },
            Stage::Certificate => {
                if ty != msg::CERTIFICATE {
                    return Err(mis("expected Certificate"));
                }
                let chain = hs::parse_certificate_chain(frag::body(&m)).map_err(err_of)?;
                if chain.is_empty() {
                    return Err((alert::BAD_CERTIFICATE, DtlsError::PeerMisbehaved("empty certificate list")));
                }
                self.h.chain = chain;
                self.note(&m);
                self.stage = Stage::CertificateVerify;
                Ok(false)
            }
            Stage::CertificateVerify => {
                if ty != msg::CERTIFICATE_VERIFY {
                    return Err(mis("expected CertificateVerify"));
                }
                self.on_certificate_verify(&m)?;
                self.note(&m);
                self.stage = Stage::Finished;
                Ok(false)
            }
            Stage::Finished => {
                if ty != msg::FINISHED {
                    return Err(mis("expected Finished"));
                }
                self.on_finished(m)?;
                Ok(true)
            }
            Stage::Done => match ty {
                msg::NEW_SESSION_TICKET => self.on_ticket(frag::body(&m)).map(|_| false),
                msg::CERTIFICATE_REQUEST => self.on_post_request(&m).map(|_| false),
                msg::KEY_UPDATE => self.core.on_key_update(frag::body(&m)).map(|_| false),
                msg::REQUEST_CONNECTION_ID => self.core.on_request_connection_id(frag::body(&m)).map(|_| false),
                msg::NEW_CONNECTION_ID => self.core.on_new_connection_id(frag::body(&m)).map(|_| false),
                _ => Err(mis("unexpected post-handshake message")),
            },
        }
    }

    /// A CertificateRequest after the handshake (RFC 8446 section 4.6.2): answer with Certificate (echoing the request's context),
    /// CertificateVerify and Finished, all under the application keys, over a transcript that is the handshake's plus these messages. With
    /// no usable identity the answer is an empty Certificate and a Finished. A client that offered no `post_handshake_auth` treats the request
    /// as a protocol error; one that is still delivering a flight of its own cannot answer now, and ignores the request.
    fn on_post_request(&mut self, m: &[u8]) -> Result<(), (u8, DtlsError)> {
        let Some(base) = &self.post else { return Err((alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved("CertificateRequest without post_handshake_auth"))) };
        let (ctx, req) = hs::parse_certificate_request_ctx(frag::body(m)).map_err(err_of)?;
        if ctx.is_empty() {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("post-handshake CertificateRequest with an empty context")));
        }
        if !self.core.post_idle() {
            return Ok(());
        }
        let mut t = base.t.clone();
        t.update(&tls_form(m));
        let chosen = self.vc.client_auth().pick(&req.sig_algs, &req.authorities);
        let usable = chosen.as_deref().and_then(|id| hs::select_signature_scheme(id.key.schemes(), &req.sig_algs).map(|s| (id, s)));
        let mut parts: Vec<(u8, Vec<u8>)> = Vec::new();
        let body = match usable {
            Some((id, _)) => hs::certificate_chain_ctx(&ctx, &id.chain.iter().map(Vec::as_slice).collect::<Vec<_>>()),
            None => hs::certificate_chain_ctx(&ctx, &[]),
        };
        // the transcript takes the messages in their TLS form; the sequence numbers are the core's, so build them there, then hash
        let mut pending: Vec<(u8, Vec<u8>)> = vec![(msg::CERTIFICATE, body[4..].to_vec())];
        // sign over the transcript that ends with our Certificate
        let cert_tls = hs::message(msg::CERTIFICATE, &pending[0].1);
        t.update(&cert_tls);
        if let Some((id, scheme)) = usable {
            let content = hs::client_cert_verify_content(t.hash().as_slice());
            let sig = id.key.sign(scheme, &content).map_err(|_| internal("client signing failed"))?;
            let cv = hs::certificate_verify_any(scheme, &sig);
            t.update(&cv);
            pending.push((msg::CERTIFICATE_VERIFY, cv[4..].to_vec()));
        }
        // Finished key of a post-handshake answer: the CURRENT client application traffic secret (RFC 8446 section 4.4)
        let key = self.core.app_send_secret().ok_or_else(|| internal("no application secret"))?;
        let fin = hs::finished(base.ks.finished(&key, &t.hash()).as_slice());
        pending.push((msg::FINISHED, fin[4..].to_vec()));
        parts.extend(pending);
        self.core.send_post_messages(&parts).map_err(|e| (alert::INTERNAL_ERROR, e))?;
        Ok(())
    }

    /// A NewSessionTicket (RFC 8446 section 4.6.1): keep it, with the PSK derived from the resumption secret, for a later connection.
    fn on_ticket(&mut self, body: &[u8]) -> Result<(), (u8, DtlsError)> {
        let nst = hs::parse_new_session_ticket(body).map_err(err_of)?;
        let (Some((store, key)), Some(r)) = (&self.store, &self.res) else { return Ok(()) };
        if nst.lifetime == 0 {
            return Ok(());
        }
        let psk = r.ks.resumption_psk(&r.rm, &nst.nonce);
        store.put(
            key,
            ClientTicket { identity: nst.ticket, age_add: nst.age_add, received: Instant::now(), lifetime: nst.lifetime, psk, suite: r.alg, alpn: r.alpn.clone(), tls12_suite: 0, max_early: nst.max_early, peer_chain: r.chain.clone(), external: false },
        );
        Ok(())
    }

    fn note(&mut self, m: &[u8]) {
        self.h.t.update(&tls_form(m));
    }

    fn on_server_hello(&mut self, m: Vec<u8>) -> Result<bool, (u8, DtlsError)> {
        let sh = parse_server_hello(frag::body(&m)).map_err(err_of)?;
        if sh.session_id_len != 0 {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server echoed a session id we did not send")));
        }
        if sh.selected_version != Some(V13) {
            return Err((alert::PROTOCOL_VERSION, DtlsError::Incompatible("the server did not select DTLS 1.3")));
        }
        let Some(alg) = hs::alg_from_suite(sh.suite).filter(|a| self.offer.suites.contains(a)) else {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server selected a cipher suite that was not offered")));
        };
        if sh.random == hs::HRR_RANDOM {
            return self.on_retry(m, sh, alg);
        }
        if self.h.alg.is_some() && self.h.alg != Some(alg) {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server changed its cipher suite after the HelloRetryRequest")));
        }
        if sh.cookie.is_some() {
            return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("cookie in a ServerHello")));
        }
        let resumed = match sh.psk {
            None => false,
            Some(idx) => {
                if self.h.ticket.is_none() {
                    return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("pre_shared_key in a ServerHello that answers no offer")));
                }
                let idx = usize::from(idx);
                if idx > self.offer.extra.len() {
                    return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server selected a PSK identity that was not offered")));
                }
                if idx > 0 {
                    // the server took one of the further PSKs: it becomes the one the handshake runs on
                    self.h.ticket = Some(self.offer.extra.remove(idx - 1));
                }
                self.offer.extra.clear();
                let tk = self.h.ticket.as_ref().expect("a ticket");
                if tk.suite.hash() != alg.hash() {
                    return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server selected a cipher suite with another hash than the ticket's")));
                }
                true
            }
        };
        let hash = alg.hash();
        let shared = match (sh.group, sh.share) {
            (Some(gc), Some(share)) => {
                if let Some(h) = self.eph_hybrid.take_if(|h| h.group().code() == gc) {
                    self.eph = h; // the server chose the hybrid share we sent along
                }
                self.eph_hybrid = None;
                if gc != self.eph.group().code() {
                    return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server answered in a group we sent no share for")));
                }
                let Some(shared) = self.eph.agree(&share) else {
                    return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server sent an invalid key share")));
                };
                shared
            }
            // psk_ke (RFC 8446 section 4.2.9): the server took the PSK without a key exchange; only legitimate when we offered that mode (the (EC)DHE
            // input is then a string of zeros, section 7.1)
            (None, None) if resumed && self.offer.modes.contains(&0) && self.offer.ext_psk => {
                self.eph_hybrid = None;
                crate::tls::kx::Shared::zeros(hash.len())
            }
            _ => return Err((alert::MISSING_EXTENSION, DtlsError::PeerMisbehaved("ServerHello without key_share"))),
        };
        if self.h.alg.is_none() {
            self.h.t.select(hash);
        }
        self.h.t.update(&tls_form(&m));
        let ks = Ks::dtls(hash);
        let th = self.h.t.hash();
        let psk = if resumed { self.h.ticket.as_ref().map(|k| k.psk.clone()) } else { None };
        let early = ks.early_secret_with(psk.as_ref());
        let hs_secret = ks.handshake_secret(&early, shared.as_slice());
        let c_hs = ks.derive(&hs_secret, "c hs traffic", &th);
        let s_hs = ks.derive(&hs_secret, "s hs traffic", &th);
        crate::tls::keylog::log_handshake13(&self.vc.prefs.key_log, &self.offer.random, &c_hs, &s_hs);
        // connection_id (RFC 9146): the server's ID goes into our records from now on and every record to us must carry ours; if it did not answer, no IDs at all
        match (&self.offer.cid, sh.cid.as_ref()) {
            (Some(mine), Some(theirs)) => self.core.set_cids(Some(mine), Some(theirs), true),
            (Some(_), None) => self.core.set_cids(Some(&[]), Some(&[]), false),
            (None, Some(_)) => return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("unsolicited connection_id"))),
            (None, None) => {}
        }
        self.core.rx.push(Opener13::new(&ks.traffic_keys(&s_hs, alg), EPOCH_HANDSHAKE));
        self.core.push_tx(Sealer13::new(&ks.traffic_keys(&c_hs, alg), EPOCH_HANDSHAKE));
        self.core.tx.retain(|s| s.epoch() != EPOCH_EARLY); // nothing more is sent early
        self.core.flight_delivered(); // the ServerHello answers our ClientHello
        self.core.accept_plain_alert = false;
        self.h.alg = Some(alg);
        self.h.psk_ke = sh.group.is_none();
        self.h.resumed = resumed;
        if !resumed {
            self.h.ticket = None; // not accepted: a full handshake
        }
        self.h.ks = Some(ks);
        self.h.hs_secret = Some(hs_secret);
        self.h.c_hs = Some(c_hs);
        self.h.s_hs = Some(s_hs);
        self.stage = Stage::EncryptedExtensions;
        Ok(false)
    }

    fn on_retry(&mut self, m: Vec<u8>, sh: ServerHello13, alg: Alg) -> Result<bool, (u8, DtlsError)> {
        if self.stage != Stage::Hello {
            return Err((alert::UNEXPECTED_MESSAGE, DtlsError::PeerMisbehaved("a second HelloRetryRequest")));
        }
        // the cookie is optional (RFC 8446 section 4.2.2); when present it is echoed
        let cookie = sh.cookie.filter(|c| !c.is_empty());
        let group = match sh.group {
            Some(gc) => Group::from_code(gc).filter(|g| self.offer.groups.contains(g)),
            None => Some(self.eph.group()),
        };
        let Some(group) = group else {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("HelloRetryRequest for a group we did not offer")));
        };
        if self.offer.ext_psk && self.offer.modes == [0] && self.offer.dual.is_none() && sh.group.is_some() {
            return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("HelloRetryRequest for a group in a hello that named none")));
        }
        if sh.share.is_some() {
            return Err((alert::DECODE_ERROR, DtlsError::PeerMisbehaved("a key share in a HelloRetryRequest")));
        }
        if sh.psk.is_some() {
            return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("pre_shared_key in a HelloRetryRequest")));
        }
        self.h.t.restart_for_hello_retry(alg.hash());
        self.h.alg = Some(alg);
        self.h.t.update(&tls_form(&m));
        self.eph_hybrid = None;
        if group != self.eph.group() {
            self.eph = Ephemeral::generate(group).map_err(|_| internal("random generator"))?;
        }
        self.h.hrr_group = Some(group);
        // a PSK of another hash than the one the server now selected cannot be offered again (RFC 8446 section 4.1.4)
        let mut all: Vec<ClientTicket> = self.h.ticket.take().into_iter().chain(std::mem::take(&mut self.offer.extra)).filter(|k| k.suite.hash() == alg.hash()).collect();
        self.h.ticket = if all.is_empty() { None } else { Some(all.remove(0)) };
        self.offer.extra = all;
        // early data cannot follow a HelloRetryRequest (RFC 8446 section 4.2.10): the second ClientHello does not offer it
        if self.h.early_offered {
            self.h.early_accepted = Some(false);
            self.core.tx.retain(|s| s.epoch() != EPOCH_EARLY);
        }
        let all: Vec<&ClientTicket> = self.h.ticket.iter().chain(self.offer.extra.iter()).collect();
        let mut ch = self.core.message(msg::CLIENT_HELLO, &client_hello_body(&self.offer, &[&self.eph], cookie.as_deref(), &all, false));
        if !all.is_empty() {
            bind(&mut ch, &self.h.t, &all, self.offer.ext_psk);
        }
        self.h.t.update(&tls_form(&ch));
        self.core.send_flight(vec![(0, ch)], true).map_err(|e| (alert::INTERNAL_ERROR, e))?;
        self.stage = Stage::HelloRetried;
        Ok(true)
    }

    fn on_encrypted_extensions(&mut self, m: &[u8]) -> Result<(), (u8, DtlsError)> {
        let mut r = hs::Rd(frag::body(m));
        let block = r.vec16().map_err(err_of)?;
        r.done().map_err(err_of)?;
        for (ty, data) in hs::parse_extensions(block).map_err(err_of)? {
            match ty {
                ext::SERVER_NAME => {
                    if self.offer.sni.is_none() || !data.is_empty() {
                        return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("unsolicited server_name")));
                    }
                }
                ext::ALPN => {
                    let list = hs::parse_alpn_list(data).map_err(err_of)?;
                    if list.len() != 1 || !self.offer.alpn.contains(&list[0]) {
                        return Err((alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved("the server selected an ALPN protocol that was not offered")));
                    }
                    self.h.alpn = Some(list[0].clone());
                }
                ext::EARLY_DATA => {
                    if !self.h.early_offered || self.h.early_accepted == Some(false) || !self.h.resumed || !data.is_empty() {
                        return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("unsolicited early_data")));
                    }
                    self.h.early_accepted = Some(true);
                }
                // A server may list the groups it supports (RFC 8446 section 4.2.7); it is informational only.
                ext::SUPPORTED_GROUPS => {}
                srtp::EXT_USE_SRTP => {
                    if self.offer.srtp.is_empty() {
                        return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("unsolicited use_srtp")));
                    }
                    self.h.srtp = Some(srtp::parse_selected(data, &self.offer.srtp).map_err(|r| (alert::ILLEGAL_PARAMETER, DtlsError::PeerMisbehaved(r)))?);
                }
                _ => return Err((alert::UNSUPPORTED_EXTENSION, DtlsError::PeerMisbehaved("unsolicited extension in EncryptedExtensions"))),
            }
        }
        if self.h.early_offered && self.h.early_accepted.is_none() {
            self.h.early_accepted = Some(false);
        }
        if self.h.srtp.is_none() && self.opts.srtp_required {
            return Err((alert::HANDSHAKE_FAILURE, DtlsError::Incompatible("the server did not agree on an SRTP profile")));
        }
        Ok(())
    }

    fn on_certificate_verify(&mut self, m: &[u8]) -> Result<(), (u8, DtlsError)> {
        let refs: Vec<&[u8]> = self.h.chain.iter().map(Vec::as_slice).collect();
        let now = self.vc.now.unwrap_or_else(cert::now_unix);
        let leaf = if let Some(fp) = &self.opts.peer_fingerprint {
            if !fp.matches(refs[0]) {
                return Err((alert::BAD_CERTIFICATE, DtlsError::Certificate("the certificate does not match the pinned fingerprint".into())));
            }
            cert::Certificate::parse(refs[0]).map_err(|_| (alert::BAD_CERTIFICATE, DtlsError::Certificate("the pinned certificate does not parse".into())))?
        } else {
            let chk = self.vc.checks(None);
            match cert::verify_server_chain_checks(&refs, &self.vc.roots, now, &self.vc.server_name, &chk) {
                Ok(l) => l,
                Err(e) => return Err((e.alert(), DtlsError::Certificate(e.to_string()))),
            }
        };
        let (scheme, sig) = hs::parse_certificate_verify_any(frag::body(m)).map_err(err_of)?;
        hs::check_offered_scheme(scheme, &hs::VERIFY_SIG_ALGS).map_err(err_of)?;
        let content = hs::server_cert_verify_content(self.h.t.hash().as_slice());
        if !cert::verify_tls13_signature(&leaf.key, scheme, &content, &sig) {
            return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("CertificateVerify signature is invalid")));
        }
        self.h.leaf_verified = true;
        Ok(())
    }

    fn on_finished(&mut self, m: Vec<u8>) -> Result<(), (u8, DtlsError)> {
        let (ks, alg) = (self.h.ks.unwrap(), self.h.alg.unwrap());
        let hash = alg.hash();
        let got = hs::parse_finished(frag::body(&m), hash.len()).map_err(err_of)?;
        let s_hs = self.h.s_hs.clone().unwrap();
        if !ct_eq(got, ks.finished(&s_hs, &self.h.t.hash()).as_slice()) {
            return Err((alert::DECRYPT_ERROR, DtlsError::PeerMisbehaved("server Finished does not verify")));
        }
        if !self.h.leaf_verified && !self.h.resumed {
            return Err(internal("Finished before the server was authenticated"));
        }
        self.note(&m);
        let th_sf = self.h.t.hash();
        let hs_secret = self.h.hs_secret.take().unwrap();
        let master = ks.master_secret(&hs_secret);
        let c_ap = ks.derive(&master, "c ap traffic", &th_sf);
        let s_ap = ks.derive(&master, "s ap traffic", &th_sf);
        let exporter = ks.derive(&master, "exp master", &th_sf);
        // our flight: [Certificate, CertificateVerify] when asked, then Finished, all in the handshake epoch
        let mut items: Vec<(u16, Vec<u8>)> = Vec::new();
        if let Some((sigs, authorities)) = self.h.request.take() {
            let chosen = self.vc.client_auth().pick(&sigs, &authorities);
            let usable = chosen.as_deref().and_then(|id| hs::select_signature_scheme(id.key.schemes(), &sigs).map(|s| (id, s)));
            let body = match usable {
                Some((id, _)) => {
                    let c: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
                    hs::certificate_chain(&c)
                }
                None => hs::certificate_chain(&[]),
            };
            let cm = self.core.message(msg::CERTIFICATE, &body[4..]);
            self.note(&cm);
            items.push((EPOCH_HANDSHAKE, cm));
            if let Some((id, scheme)) = usable {
                let content = hs::client_cert_verify_content(self.h.t.hash().as_slice());
                let sig = id.key.sign(scheme, &content).map_err(|_| internal("client signing failed"))?;
                let cv = self.core.message(msg::CERTIFICATE_VERIFY, &hs::certificate_verify_any(scheme, &sig)[4..]);
                self.note(&cv);
                items.push((EPOCH_HANDSHAKE, cv));
            }
        }
        let c_hs = self.h.c_hs.clone().unwrap();
        let fin = self.core.message(msg::FINISHED, &hs::finished(ks.finished(&c_hs, &self.h.t.hash()).as_slice())[4..]);
        self.note(&fin);
        if self.offer.pha {
            self.post = Some(PostBase { t: self.h.t.clone(), c_hs: c_hs.clone(), ks });
        }
        items.push((EPOCH_HANDSHAKE, fin));
        self.core.rx.push(Opener13::new(&ks.traffic_keys(&s_ap, alg), EPOCH_APP));
        self.core.push_tx(Sealer13::new(&ks.traffic_keys(&c_ap, alg), EPOCH_APP));
        self.core.install_app_secrets(ks, alg, c_ap.clone(), s_ap.clone());
        crate::tls::keylog::log_application13(&self.vc.prefs.key_log, &self.offer.random, &c_ap, &s_ap, &crate::tls::keylog::Exporter::V13 { hash, secret: exporter.clone() });
        let sh_srtp = self.h.srtp;
        let th_cf = self.h.t.hash();
        let rm = ks.resumption_master(&master, &th_cf);
        // a resumed session shows the certificates of the connection that produced the ticket
        let peer_chain = if self.h.resumed { self.h.ticket.take().map(|k| k.peer_chain).unwrap_or_default() } else { std::mem::take(&mut self.h.chain) };
        self.res = Some(Res { ks, alg, rm, alpn: self.h.alpn.clone(), chain: peer_chain.clone() });
        self.info = Some(Info13 {
            alpn: self.h.alpn.take(),
            server_name: self.vc.server_name.clone(),
            peer_chain,
            alg,
            group: self.eph.group(),
            ks,
            exporter,
            srtp: sh_srtp,
        });
        self.stage = Stage::Done;
        // the flight stays until the server acknowledges the Finished
        self.core.send_flight(items, true).map_err(|e| (alert::INTERNAL_ERROR, e))?;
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
    /// The fatal error that ended this session, or `None` while it is healthy.
    pub fn error(&self) -> Option<&DtlsError> {
        self.core.failed.as_ref()
    }
    /// Whether this connection resumed an earlier session from a ticket (no certificates were exchanged).
    pub fn resumed(&self) -> bool {
        self.h.resumed && !self.offer.ext_psk
    }
    /// Whether the server took the external PSK (`ClientConfig::with_external_psk`) and authenticated this connection with it: no certificates were exchanged.
    pub fn used_external_psk(&self) -> bool {
        self.h.resumed && self.offer.ext_psk
    }
    /// Whether the external PSK was taken in `psk_ke` mode: no key exchange ran, so the session has no forward secrecy.
    pub fn psk_ke(&self) -> bool {
        self.h.resumed && self.h.psk_ke
    }
    /// Whether early data went out with the ClientHello (a usable ticket allowed it and it fitted).
    pub fn early_data_offered(&self) -> bool {
        self.h.early_offered
    }
    /// The connection ID (RFC 9146) the server must put in the records it sends us, when one was negotiated.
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
    /// `Some(true)` when the server accepted the early data, `Some(false)` when it did not (send it again with `write`), `None` while unknown or when none was offered.
    pub fn early_data_accepted(&self) -> Option<bool> {
        self.h.early_accepted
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
    /// Starts a KeyUpdate (RFC 9147 section 8.2): after the peer acknowledges it, application data is sent under fresh keys.
    /// `request_peer` asks the peer to refresh its sending keys too. Fails while the handshake or an earlier KeyUpdate is still
    /// being delivered (try again after the next `handle_datagram`). Keys are also refreshed automatically before the AEAD record limit.
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), DtlsError> {
        self.core.key_update(request_peer)
    }
    /// The epoch application data is currently sent in (3 after the handshake, one more after each completed KeyUpdate).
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
    /// RFC 8446 section 7.5 exporter with the DTLS 1.3 label prefix (usable once the handshake finished).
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

/// Does this datagram open the answer of a DTLS 1.2 server to a dual ClientHello: a HelloVerifyRequest, or a ServerHello without
/// `supported_versions` (a DTLS 1.3 ServerHello and a HelloRetryRequest always carry it)? Unclear datagrams count as "no".
pub(crate) fn answers_in_dtls12(datagram: &[u8]) -> bool {
    let d = datagram;
    // plaintext record: type 22, epoch 0, then a handshake header (type, length, message_seq, fragment_offset, fragment_length)
    if d.len() < 25 || d[0] != super::record::CT_HANDSHAKE || d[3] != 0 || d[4] != 0 {
        return false;
    }
    let rec_len = u16::from_be_bytes([d[11], d[12]]) as usize;
    if d.len() < 13 + rec_len || rec_len < 12 {
        return false;
    }
    let u24 = |i: usize| ((d[i] as usize) << 16) | ((d[i + 1] as usize) << 8) | d[i + 2] as usize;
    match d[13] {
        3 => true,
        2 => {
            let (len, off, flen) = (u24(14), u24(19), u24(22));
            if off != 0 || flen != len || rec_len < 12 + len {
                return false;
            }
            // a DTLS 1.2 ServerHello carries extensions a 1.3 parser rejects, so only look for supported_versions
            let mut r = hs::Rd(&d[25..25 + len]);
            let exts = (|| {
                r.u16().ok()?; // legacy_version
                r.take(32).ok()?; // random
                r.vec8().ok()?; // session id
                r.u16().ok()?; // cipher suite
                r.u8().ok()?; // compression
                if r.is_empty() {
                    return Some(Vec::new()); // a ServerHello without any extension
                }
                hs::parse_extensions(r.vec16().ok()?).ok()
            })();
            match exts {
                Some(e) => hs::find(&e, ext::SUPPORTED_VERSIONS).is_none(),
                None => false,
            }
        }
        _ => false,
    }
}
