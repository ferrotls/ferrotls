//! Encrypted Client Hello, client side (draft-ietf-tls-esni, ECHConfig version 0xfe0d): configuration parsing, building
//! the encrypted ClientHelloInner inside a ClientHelloOuter, the server's acceptance signal, and retry configurations.
//!
//! Scope: HPKE suite DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 only; TLS 1.3
//! only (a ClientHelloInner never offers TLS 1.2); no outer-extension compression (the inner hello carries its extensions
//! in full, which is always allowed); no GREASE; no resumption with ECH (no PSK is offered in either hello).
//!
//! Failure is closed: when the server does not confirm ECH, the connection is never used for the real name. The handshake
//! is completed against the config's `public_name` (so the server's retry configurations are authenticated), and then
//! abandoned with the `ech_required` alert; the application decides whether to retry with the configurations it was given.

use super::aead::Alg;
use super::handshake::{alert, err, find, message, msg, parse_extensions, put_u16, put_vec16, put_vec8, HsError, Rd};
use super::hashalg::{hkdf_extract, HashAlg};
use super::hpke::{self, Context};
use super::keysched::{hkdf_expand_label, Transcript};

/// Extension type of `encrypted_client_hello`, and the ECHConfig version this code speaks.
pub const EXT_ECH: u16 = 0xfe0d;
pub const VERSION: u16 = 0xfe0d;
/// Alert sent when the server did not accept ECH (RFC 9849 / the draft: `ech_required`).
pub const ALERT_ECH_REQUIRED: u8 = 121;
/// Bytes of acceptance confirmation in ServerHello.random / the HelloRetryRequest extension.
pub const CONFIRM_LEN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchError {
    /// The ECHConfigList is malformed.
    Malformed(&'static str),
    /// Well-formed, but no entry is usable (unknown version, unsupported HPKE suite, mandatory extension, bad public_name).
    NoUsableConfig,
}

impl std::fmt::Display for EchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EchError::Malformed(w) => write!(f, "malformed ECHConfigList: {w}"),
            EchError::NoUsableConfig => f.write_str("no usable ECH configuration (version, HPKE suite, extensions or public name)"),
        }
    }
}
impl std::error::Error for EchError {}

/// One ECHConfig of version 0xfe0d (parsed; `raw` is the exact serialization the HPKE info string covers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfig {
    pub raw: Vec<u8>,
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    /// (kdf_id, aead_id) pairs the server accepts.
    pub suites: Vec<(u16, u16)>,
    pub max_name_len: u8,
    pub public_name: String,
}

/// A public name must be an ASCII DNS host name (RFC 9849 section 4.1: letters, digits and hyphens in labels of 1 to 63
/// characters, no leading or trailing hyphen, no trailing dot, at most 253 characters) and not an IP address.
pub fn valid_public_name(n: &str) -> bool {
    if n.is_empty() || n.len() > 253 || super::cert::host_is_ip(n) {
        return false;
    }
    let labels: Vec<&str> = n.split('.').collect();
    // an all-numeric final label would make this look like an IPv4 address in some parsers
    if labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    labels.iter().all(|l| {
        (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-') && !l.ends_with('-')
    })
}

fn parse_config(contents: &[u8], raw: Vec<u8>) -> Result<Option<EchConfig>, EchError> {
    let m = |w| EchError::Malformed(w);
    let mut r = Rd(contents);
    let config_id = r.u8().map_err(|_| m("config_id"))?;
    let kem_id = r.u16().map_err(|_| m("kem_id"))?;
    let public_key = r.vec16().map_err(|_| m("public_key"))?.to_vec();
    let suites_raw = r.vec16().map_err(|_| m("cipher_suites"))?;
    if suites_raw.len() < 4 || suites_raw.len() % 4 != 0 {
        return Err(m("cipher_suites length"));
    }
    let suites = suites_raw.chunks(4).map(|c| (u16::from_be_bytes([c[0], c[1]]), u16::from_be_bytes([c[2], c[3]]))).collect();
    let max_name_len = r.u8().map_err(|_| m("maximum_name_length"))?;
    let name = r.vec8().map_err(|_| m("public_name"))?;
    if name.is_empty() {
        return Err(m("empty public_name"));
    }
    let exts = r.vec16().map_err(|_| m("extensions"))?;
    r.done().map_err(|_| m("trailing bytes in ECHConfig"))?;
    // extensions are well-formed; a mandatory one (high bit of the type) that we do not understand voids the config
    let mut er = Rd(exts);
    while !er.is_empty() {
        let ty = er.u16().map_err(|_| m("extension type"))?;
        er.vec16().map_err(|_| m("extension data"))?;
        if ty & 0x8000 != 0 {
            return Ok(None);
        }
    }
    // public_name must be a valid DNS host name, not an IP literal (RFC 9849 section 4.1)
    let Ok(public_name) = String::from_utf8(name.to_vec()) else { return Ok(None) };
    if !valid_public_name(&public_name) {
        return Ok(None);
    }
    Ok(Some(EchConfig { raw, config_id, kem_id, public_key, suites, max_name_len, public_name }))
}

/// Parses an ECHConfigList; entries with another version are skipped, entries of ours that cannot be used are skipped.
/// Structural damage anywhere is an error.
pub fn parse_list(list: &[u8]) -> Result<Vec<EchConfig>, EchError> {
    let mut outer = Rd(list);
    let body = outer.vec16().map_err(|_| EchError::Malformed("list length"))?;
    outer.done().map_err(|_| EchError::Malformed("trailing bytes after the list"))?;
    let mut r = Rd(body);
    let mut out = Vec::new();
    while !r.is_empty() {
        let version = r.u16().map_err(|_| EchError::Malformed("version"))?;
        let contents = r.vec16().map_err(|_| EchError::Malformed("config length"))?;
        if version != VERSION {
            continue;
        }
        let mut raw = version.to_be_bytes().to_vec();
        put_vec16(&mut raw, contents);
        if let Some(c) = parse_config(contents, raw)? {
            out.push(c);
        }
    }
    Ok(out)
}

/// The first config (in the server's order) with a KEM, KDF and AEAD we implement, and the KDF and AEAD to use.
pub fn select(configs: &[EchConfig]) -> Option<(&EchConfig, hpke::Kdf, Alg)> {
    for c in configs {
        match hpke::Kem::from_id(c.kem_id) {
            Some(k) if hpke::valid_public_key(k, &c.public_key) => {}
            _ => continue,
        }
        // prefer the order the config lists, among suites we can do
        for &(kdf, aead) in &c.suites {
            if let (Some(k), Some(a)) = (hpke::Kdf::from_id(kdf), hpke::aead_from_code(aead)) {
                return Some((c, k, a));
            }
        }
    }
    None
}

/// Parses `list` and selects a usable config, as `ClientConfig::with_ech` does.
pub fn choose(list: &[u8]) -> Result<EchSetup, EchError> {
    let configs = parse_list(list)?;
    let (c, kdf, aead) = select(&configs).ok_or(EchError::NoUsableConfig)?;
    Ok(EchSetup { config: c.clone(), kdf, aead })
}

/// A chosen ECH configuration (immutable; shared between connections).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchSetup {
    pub config: EchConfig,
    pub kdf: hpke::Kdf,
    pub aead: Alg,
}

// ------------------------------------------------------------------------------------------------ offering

/// Per-connection ECH state of a client: the HPKE sender context and what is needed to build and recognize hellos.
pub struct Offer {
    setup: EchSetup,
    ctx: Context,
    enc: Vec<u8>,
    /// The first ClientHelloOuter's ECH extension body, reused verbatim if the server rejects ECH in a HelloRetryRequest.
    pub first_outer_ext: Vec<u8>,
    sent: u32,
}

impl Offer {
    pub fn new(setup: &EchSetup) -> Result<Offer, HsError> {
        let kem = hpke::Kem::from_id(setup.config.kem_id).ok_or(HsError { alert: alert::INTERNAL_ERROR, reason: "ECH KEM" })?;
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&setup.config.raw);
        let (enc, ctx) = hpke::setup_base_s_suite(kem, setup.kdf, &setup.config.public_key, &info, setup.aead).map_err(|_| HsError { alert: alert::INTERNAL_ERROR, reason: "HPKE setup for ECH failed" })?;
        Ok(Offer { setup: setup.clone(), ctx, enc, first_outer_ext: Vec::new(), sent: 0 })
    }

    pub fn public_name(&self) -> &str {
        &self.setup.config.public_name
    }

    /// The (empty) extension body of ClientHelloInner.
    pub fn inner_ext_body() -> Vec<u8> {
        vec![1]
    }

    /// The extension body of ClientHelloOuter with `payload`; the encapsulated key is sent in the first outer hello only.
    pub fn outer_ext_body(&self, first: bool, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0]; // type: outer
        put_u16(&mut b, self.setup.kdf.id());
        put_u16(&mut b, hpke::aead_code(self.setup.aead));
        b.push(self.setup.config.config_id);
        put_vec16(&mut b, if first { &self.enc } else { &[] });
        put_vec16(&mut b, payload);
        b
    }

    /// Length of the encrypted payload for an encoded (padded) inner hello of `n` bytes.
    pub fn payload_len(n: usize) -> usize {
        n + 16 // the AEAD tag of every suite here
    }

    /// Encrypts one padded EncodedClientHelloInner with `aad` = ClientHelloOuter with a zeroed payload of the same length.
    pub fn seal(&mut self, aad: &[u8], padded_inner: &[u8]) -> Result<Vec<u8>, HsError> {
        self.sent += 1;
        self.ctx.seal(aad, padded_inner).map_err(|_| HsError { alert: alert::INTERNAL_ERROR, reason: "HPKE seal failed" })
    }

    /// Pads `encoded` (an EncodedClientHelloInner) the way the draft prescribes: the server name is brought up to
    /// `maximum_name_length`, then the whole thing to a multiple of 32 bytes.
    pub fn pad(&self, encoded: &mut Vec<u8>, sni_len: Option<usize>) {
        let max = usize::from(self.setup.config.max_name_len);
        let d = match sni_len {
            Some(n) => max.saturating_sub(n),
            None => max + 9, // no server_name extension: hide the (9 byte) overhead of one as well
        };
        encoded.extend(std::iter::repeat_n(0u8, d));
        let l = encoded.len();
        let n = 31 - (l.max(1) - 1) % 32;
        encoded.extend(std::iter::repeat_n(0u8, n));
    }
}

/// EncodedClientHelloInner from a ClientHelloInner message built with an empty legacy_session_id: the body (no
/// handshake header). No extension is compressed, so this is the body as is.
pub fn encoded_inner(inner_msg_with_empty_sid: &[u8]) -> Vec<u8> {
    inner_msg_with_empty_sid[4..].to_vec()
}

/// As `encoded_inner`, but the longest run of consecutive extensions that the ClientHelloOuter repeats unchanged (and in the same
/// order) is replaced by one `ech_outer_extensions` (RFC 9849 section 5.1). The server rebuilds exactly the inner hello the client
/// hashed. The server name, `encrypted_client_hello`, `cookie`, `early_data` and `pre_shared_key` are never compressed.
pub fn encoded_inner_compressed(inner_msg_with_empty_sid: &[u8], outer_msg: &[u8]) -> Vec<u8> {
    let plain = encoded_inner(inner_msg_with_empty_sid);
    let (Some((head, inner_exts)), Some((_, outer_exts))) = (split_hello(inner_msg_with_empty_sid), split_hello(outer_msg)) else { return plain };
    // eligible[i] = position in the outer list of an identical extension
    let eligible: Vec<Option<usize>> = inner_exts
        .iter()
        .map(|(t, d)| {
            if matches!(*t, 0 | EXT_ECH | 41 | 42 | 44) {
                return None;
            }
            outer_exts.iter().position(|(ot, od)| ot == t && od == d)
        })
        .collect();
    // longest-saving run with increasing outer positions
    let mut best: Option<(usize, usize, usize)> = None; // (start, end, saved)
    let mut i = 0;
    while i < eligible.len() {
        let Some(first) = eligible[i] else { i += 1; continue };
        let mut j = i + 1;
        let mut last = first;
        while j < eligible.len() && eligible[j].is_some_and(|p| p > last) {
            last = eligible[j].unwrap_or(0);
            j += 1;
        }
        let bytes: usize = inner_exts[i..j].iter().map(|(_, d)| 4 + d.len()).sum();
        let cost = 4 + 1 + 2 * (j - i);
        if bytes > cost && best.map_or(true, |(_, _, s)| bytes - cost > s) {
            best = Some((i, j, bytes - cost));
        }
        i = j;
    }
    let Some((a, b, _)) = best else { return plain };
    let mut block = Vec::new();
    for (t, d) in &inner_exts[..a] {
        put_u16(&mut block, *t);
        put_vec16(&mut block, d);
    }
    let mut list = Vec::new();
    for (t, _) in &inner_exts[a..b] {
        put_u16(&mut list, *t);
    }
    let mut body = Vec::new();
    put_vec8(&mut body, &list);
    put_u16(&mut block, EXT_OUTER_EXTENSIONS);
    put_vec16(&mut block, &body);
    for (t, d) in &inner_exts[b..] {
        put_u16(&mut block, *t);
        put_vec16(&mut block, d);
    }
    let mut out = head;
    put_vec16(&mut out, &block);
    out
}

/// A ClientHello message split into everything before the extension block and its extensions.
#[allow(clippy::type_complexity)]
fn split_hello(m: &[u8]) -> Option<(Vec<u8>, Vec<(u16, Vec<u8>)>)> {
    let mut r = Rd(m.get(4..)?);
    r.u16().ok()?;
    r.take(32).ok()?;
    r.vec8().ok()?;
    r.vec16().ok()?;
    r.vec8().ok()?;
    let head_len = m.len() - 4 - r.0.len();
    let block = r.vec16().ok()?;
    let mut e = Rd(block);
    let mut exts = Vec::new();
    while !e.is_empty() {
        let t = e.u16().ok()?;
        let d = e.vec16().ok()?;
        exts.push((t, d.to_vec()));
    }
    Some((m[4..4 + head_len].to_vec(), exts))
}

// ------------------------------------------------------------------------------------------------ GREASE

/// A GREASE `encrypted_client_hello` extension body (RFC 9849 section 6.2): looks like a ClientHelloOuter extension for
/// an X25519 config but is random, so that a server (or observer) cannot tell clients that use ECH from those that do not.
/// A second hello after a HelloRetryRequest repeats the extension byte for byte.
pub struct Grease {
    config_id: u8,
    aead: u16,
    payload_len: usize,
    enc: [u8; hpke::NENC],
}

impl Grease {
    pub fn new() -> std::io::Result<Grease> {
        let r = super::random::array_public::<4>()?;
        Ok(Grease {
            config_id: r[0],
            aead: if r[1] & 1 == 0 { hpke::AEAD_AES_128_GCM } else { hpke::AEAD_CHACHA20_POLY1305 },
            // the sizes of padded inner hellos plus the 16 byte tag
            payload_len: 144 + 32 * usize::from(r[2] & 3),
            enc: super::random::array_public::<{ hpke::NENC }>()?,
        })
    }

    /// The extension body (the same bytes are used again in a second hello after a HelloRetryRequest).
    pub fn body(&self) -> std::io::Result<Vec<u8>> {
        let mut payload = vec![0u8; self.payload_len];
        super::random::fill(&mut payload)?;
        let mut b = vec![0];
        put_u16(&mut b, hpke::KDF_HKDF_SHA256);
        put_u16(&mut b, self.aead);
        b.push(self.config_id);
        put_vec16(&mut b, &self.enc);
        put_vec16(&mut b, &payload);
        Ok(b)
    }
}

// ------------------------------------------------------------------------------------------------ acceptance

fn zero_confirmation(msg: &mut [u8], at: usize) {
    msg[at..at + CONFIRM_LEN].fill(0);
}

/// The acceptance signal the server must have put in ServerHello.random[24..] (RFC 9849 section 7.2): the first eight bytes of
/// HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), "ech accept confirmation", transcript, 8) where the
/// transcript is ClientHelloInner..ServerHello with those eight bytes zeroed.
pub fn server_hello_confirmation(inner_random: &[u8; 32], transcript: &Transcript, alg: HashAlg, server_hello: &[u8]) -> Option<[u8; CONFIRM_LEN]> {
    // message header (4) + legacy_version (2) + random (32): the last eight bytes of the random
    let at = 4 + 2 + 24;
    if server_hello.len() < at + CONFIRM_LEN {
        return None;
    }
    let mut sh = server_hello.to_vec();
    zero_confirmation(&mut sh, at);
    Some(confirm(inner_random, &transcript.hash_with(alg, &sh), "ech accept confirmation", alg))
}

/// The same for a HelloRetryRequest, whose signal is the body of its encrypted_client_hello extension
/// ("hrr ech accept confirmation").
pub fn hrr_confirmation(inner_random: &[u8; 32], transcript: &Transcript, alg: HashAlg, hrr: &[u8]) -> Option<[u8; CONFIRM_LEN]> {
    let at = hrr_confirmation_offset(hrr)?;
    let mut m = hrr.to_vec();
    zero_confirmation(&mut m, at);
    Some(confirm(inner_random, &transcript.hash_with(alg, &m), "hrr ech accept confirmation", alg))
}

fn confirm(inner_random: &[u8; 32], th: &super::hashalg::Secret, label: &str, alg: HashAlg) -> [u8; CONFIRM_LEN] {
    let prk = hkdf_extract(alg, &vec![0u8; alg.len()], inner_random);
    let mut out = [0u8; CONFIRM_LEN];
    hkdf_expand_label(alg, prk.as_slice(), label, th.as_slice(), &mut out).expect("short label and context");
    out
}

/// Offset in a HelloRetryRequest message of the eight confirmation bytes of its encrypted_client_hello extension.
pub fn hrr_confirmation_offset(hrr: &[u8]) -> Option<usize> {
    let body = hrr.get(4..)?;
    let mut r = Rd(body);
    r.u16().ok()?;
    r.take(32).ok()?;
    r.vec8().ok()?;
    r.u16().ok()?;
    r.u8().ok()?;
    let block = r.vec16().ok()?;
    let exts = parse_extensions(block).ok()?;
    let d = find(&exts, EXT_ECH)?;
    if d.len() != CONFIRM_LEN {
        return None;
    }
    Some(d.as_ptr() as usize - hrr.as_ptr() as usize)
}

/// The eight confirmation bytes of a HelloRetryRequest's encrypted_client_hello extension, if it has a well-formed one.
pub fn hrr_signal(hrr: &[u8]) -> Option<[u8; CONFIRM_LEN]> {
    let at = hrr_confirmation_offset(hrr)?;
    hrr[at..at + CONFIRM_LEN].try_into().ok()
}

/// Compares an acceptance signal with the expected one in constant time.
pub fn same_signal(a: &[u8; CONFIRM_LEN], b: &[u8; CONFIRM_LEN]) -> bool {
    super::util::ct_eq(a, b)
}

/// `retry_configs` of an EncryptedExtensions ech extension: kept only when it parses as an ECHConfigList.
pub fn valid_retry_configs(list: &[u8]) -> bool {
    parse_list(list).is_ok()
}

// ------------------------------------------------------------------------------------------------ server side

/// Extension type of `ech_outer_extensions` (inside an EncodedClientHelloInner only).
pub const EXT_OUTER_EXTENSIONS: u16 = 0xfd00;

/// One ECH key a client-facing server holds: the config it publishes, the matching private key, and whether the config is
/// handed to clients that were rejected (`retry_configs`).
pub struct ServerKey {
    pub config: EchConfig,
    sk: Vec<u8>,
    pub retry: bool,
}

impl Drop for ServerKey {
    fn drop(&mut self) {
        super::util::zeroize(&mut self.sk);
    }
}

/// The ECH keys of a server.
pub struct ServerKeys {
    keys: Vec<ServerKey>,
    /// ECHConfigList of the keys marked for retry.
    retry_list: Vec<u8>,
}

impl ServerKeys {
    /// `entries`: (one serialized ECHConfig, its private key (32 bytes for X25519 and P-256, 48 for P-384), send as retry config). Each config must be of a version
    /// and HPKE suite this code speaks and its public key must belong to the private key.
    pub fn new<K: AsRef<[u8]>>(entries: &[(Vec<u8>, K, bool)]) -> Result<ServerKeys, String> {
        let mut keys = Vec::new();
        for (raw, sk, retry) in entries {
            let sk = sk.as_ref();
            let mut list = Vec::new();
            put_vec16(&mut list, raw);
            let cfgs = parse_list(&list).map_err(|e| e.to_string())?;
            let [cfg] = <[EchConfig; 1]>::try_from(cfgs).map_err(|_| "each entry must be exactly one usable ECHConfig".to_string())?;
            if select(std::slice::from_ref(&cfg)).is_none() {
                return Err("the ECHConfig uses a KEM or HPKE suite that is not supported".into());
            }
            let kem = hpke::Kem::from_id(cfg.kem_id).ok_or("the ECHConfig uses a KEM that is not supported")?;
            if hpke::public_key(kem, sk).as_deref() != Some(cfg.public_key.as_slice()) {
                return Err("the ECH private key does not belong to the ECHConfig's public key".into());
            }
            keys.push(ServerKey { config: cfg, sk: sk.to_vec(), retry: *retry });
        }
        if keys.is_empty() {
            return Err("no ECH keys".into());
        }
        let mut body = Vec::new();
        for k in keys.iter().filter(|k| k.retry) {
            body.extend_from_slice(&k.config.raw);
        }
        let mut retry_list = Vec::new();
        put_vec16(&mut retry_list, &body);
        Ok(ServerKeys { keys, retry_list })
    }

    /// The ECHConfigList sent as `retry_configs` to rejected clients (empty list when no key is marked for retry).
    pub fn retry_list(&self) -> Option<&[u8]> {
        (self.retry_list.len() > 2).then_some(self.retry_list.as_slice())
    }
}

/// What a server found in a ClientHello about ECH.
pub enum ServerEch {
    /// No `encrypted_client_hello` extension.
    Absent,
    /// An outer extension that this server could not open (no such config, or the payload does not decrypt): the hello is
    /// processed as it is and the client gets `retry_configs`.
    Rejected,
    /// The hello was an ECH outer hello and was decrypted: continue with `inner`.
    Accepted(Box<ServerAccepted>),
    /// The hello itself is a ClientHelloInner (a backend server behind a client-facing one): confirm acceptance.
    Inner,
}

pub struct ServerAccepted {
    ctx: Context,
    config_id: u8,
    kdf: u16,
    aead: u16,
    /// The reconstructed ClientHelloInner (handshake message with header).
    pub inner: Vec<u8>,
}

struct Outer<'a> {
    sid: &'a [u8],
    suites: &'a [u8],
    comp: &'a [u8],
    /// (type, data, offset of data in the message)
    exts: Vec<(u16, &'a [u8], usize)>,
}

fn parse_outer<'a>(m: &'a [u8]) -> Result<Outer<'a>, HsError> {
    if m.len() < 4 || m[0] != msg::CLIENT_HELLO {
        return err(alert::INTERNAL_ERROR, "not a ClientHello");
    }
    let mut r = Rd(&m[4..]);
    r.u16()?;
    r.take(32)?;
    let sid = r.vec8()?;
    let suites = r.vec16()?;
    let comp = r.vec8()?;
    let block = r.vec16()?;
    r.done()?;
    let mut exts = Vec::new();
    let mut e = Rd(block);
    while !e.is_empty() {
        let ty = e.u16()?;
        let data = e.vec16()?;
        exts.push((ty, data, data.as_ptr() as usize - m.as_ptr() as usize));
    }
    Ok(Outer { sid, suites, comp, exts })
}

/// Test hook for the fuzzers: rebuilds the inner hello from an (attacker chosen) EncodedClientHelloInner and an outer hello message.
#[doc(hidden)]
pub fn rebuild_inner_for_fuzz(outer_msg: &[u8], encoded: &[u8]) -> Result<Vec<u8>, HsError> {
    let outer = parse_outer(outer_msg)?;
    rebuild_inner(&outer, encoded)
}

/// Rebuilds a ClientHelloInner message from its decrypted, padded encoding and the outer hello it was inside of.
fn rebuild_inner(outer: &Outer<'_>, encoded: &[u8]) -> Result<Vec<u8>, HsError> {
    let mut r = Rd(encoded);
    let version = r.u16()?;
    let random = r.take(32)?;
    if !r.vec8()?.is_empty() {
        return err(alert::ILLEGAL_PARAMETER, "EncodedClientHelloInner has a legacy_session_id");
    }
    let suites = r.vec16()?;
    let comp = r.vec8()?;
    let block = r.vec16()?;
    if r.0.iter().any(|b| *b != 0) {
        return err(alert::ILLEGAL_PARAMETER, "non-zero padding in EncodedClientHelloInner");
    }
    let mut out = Vec::new();
    let mut seen: Vec<u16> = Vec::new();
    let mut push = |out: &mut Vec<u8>, ty: u16, data: &[u8]| -> Result<(), HsError> {
        if seen.contains(&ty) {
            return err(alert::ILLEGAL_PARAMETER, "duplicate extension in ClientHelloInner");
        }
        seen.push(ty);
        put_u16(out, ty);
        put_vec16(out, data);
        Ok(())
    };
    let mut cursor = 0usize; // position in the outer extension list: references must follow its order
    let mut compressed = false;
    let mut e = Rd(block);
    while !e.is_empty() {
        let ty = e.u16()?;
        let data = e.vec16()?;
        if ty != EXT_OUTER_EXTENSIONS {
            push(&mut out, ty, data)?;
            continue;
        }
        if std::mem::replace(&mut compressed, true) {
            return err(alert::ILLEGAL_PARAMETER, "two ech_outer_extensions");
        }
        let mut d = Rd(data);
        let list = d.vec8()?;
        d.done()?;
        if list.is_empty() || list.len() % 2 != 0 {
            return err(alert::DECODE_ERROR, "malformed ech_outer_extensions");
        }
        for c in list.chunks(2) {
            let want = u16::from_be_bytes([c[0], c[1]]);
            if want == EXT_ECH {
                return err(alert::ILLEGAL_PARAMETER, "ech_outer_extensions refers to encrypted_client_hello");
            }
            let Some(pos) = outer.exts[cursor..].iter().position(|(t, _, _)| *t == want) else {
                return err(alert::ILLEGAL_PARAMETER, "ech_outer_extensions names an extension that is not in the outer hello (or out of order)");
            };
            let (t, d, _) = outer.exts[cursor + pos];
            cursor += pos + 1;
            push(&mut out, t, d)?;
        }
    }
    let mut body = Vec::new();
    put_u16(&mut body, version);
    body.extend_from_slice(random);
    put_vec8(&mut body, outer.sid);
    put_vec16(&mut body, suites);
    put_vec8(&mut body, comp);
    put_vec16(&mut body, &out);
    // the inner hello must say it is one
    let exts = parse_extensions(&out)?;
    if find(&exts, EXT_ECH) != Some(&[1][..]) {
        return err(alert::ILLEGAL_PARAMETER, "ClientHelloInner without the inner encrypted_client_hello extension");
    }
    let _ = outer.suites;
    let _ = outer.comp;
    Ok(message(msg::CLIENT_HELLO, &body))
}

/// The AAD of an outer hello: the whole message body with the payload bytes zeroed.
fn outer_aad(m: &[u8], payload_at: usize, payload_len: usize) -> Vec<u8> {
    let mut a = m[4..].to_vec();
    a[payload_at - 4..payload_at - 4 + payload_len].fill(0);
    a
}

/// Parsed outer ECH extension.
struct OuterExt<'a> {
    kdf: u16,
    aead: u16,
    config_id: u8,
    enc: &'a [u8],
    payload: &'a [u8],
    payload_at: usize,
}

fn parse_outer_ext<'a>(data: &'a [u8], at: usize) -> Result<OuterExt<'a>, HsError> {
    let mut r = Rd(data);
    let kdf = r.u16()?;
    let aead = r.u16()?;
    let config_id = r.u8()?;
    let enc = r.vec16()?;
    let payload = r.vec16()?;
    r.done()?;
    Ok(OuterExt { kdf, aead, config_id, enc, payload, payload_at: at + (payload.as_ptr() as usize - data.as_ptr() as usize) })
}

/// Looks at a first ClientHello: is there ECH, and if it is an outer hello for one of `keys`, decrypt it. A server without keys
/// (`None`) still recognizes an inner hello (it may be a backend behind a client-facing server) and ignores outer ones.
pub fn server_open(keys: Option<&ServerKeys>, m: &[u8]) -> Result<ServerEch, HsError> {
    let outer = match parse_outer(m) {
        Ok(o) => o,
        // not this function's business on a server without ECH keys: the ordinary parsing reports (or tolerates) it
        Err(_) if keys.is_none() => return Ok(ServerEch::Absent),
        Err(e) => return Err(e),
    };
    let Some((_, data, at)) = outer.exts.iter().find(|(t, _, _)| *t == EXT_ECH).copied() else {
        return Ok(ServerEch::Absent);
    };
    match data.first() {
        Some(1) if data.len() == 1 => return Ok(ServerEch::Inner),
        Some(1) => return err(alert::DECODE_ERROR, "inner encrypted_client_hello extension is not empty"),
        Some(0) => {}
        _ => return err(alert::DECODE_ERROR, "unknown encrypted_client_hello type"),
    }
    let Some(keys) = keys else { return Ok(ServerEch::Rejected) };
    let ext = parse_outer_ext(&data[1..], at + 1)?;
    let (Some(aead), Some(kdf)) = (hpke::aead_from_code(ext.aead), hpke::Kdf::from_id(ext.kdf)) else { return Ok(ServerEch::Rejected) };
    let aad = outer_aad(m, ext.payload_at, ext.payload.len());
    // config_ids are only a hint and may repeat: try every key that matches
    let mut opened = None;
    for k in keys.keys.iter().filter(|k| k.config.config_id == ext.config_id && k.config.suites.contains(&(ext.kdf, ext.aead))) {
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&k.config.raw);
        let Some(kem) = hpke::Kem::from_id(k.config.kem_id) else { continue };
        let Ok(mut ctx) = hpke::setup_base_r_suite(kem, kdf, ext.enc, &k.sk, &info, aead) else { continue };
        if let Ok(encoded) = ctx.open(&aad, ext.payload) {
            opened = Some((ctx, encoded));
            break;
        }
    }
    let Some((ctx, encoded)) = opened else { return Ok(ServerEch::Rejected) };
    let inner = rebuild_inner(&outer, &encoded)?;
    Ok(ServerEch::Accepted(Box::new(ServerAccepted { ctx, config_id: ext.config_id, kdf: ext.kdf, aead: ext.aead, inner })))
}

impl ServerAccepted {
    /// The second ClientHello after a HelloRetryRequest: its outer hello must repeat the extension (empty `enc`) and carries
    /// the next encrypted inner hello. Returns the reconstructed inner message.
    pub fn open_second(&mut self, m: &[u8]) -> Result<Vec<u8>, HsError> {
        let outer = parse_outer(m)?;
        let Some((_, data, at)) = outer.exts.iter().find(|(t, _, _)| *t == EXT_ECH).copied() else {
            return err(alert::MISSING_EXTENSION, "second ClientHello without encrypted_client_hello");
        };
        if data.first() != Some(&0) {
            return err(alert::ILLEGAL_PARAMETER, "second ClientHello changed the encrypted_client_hello type");
        }
        let ext = parse_outer_ext(&data[1..], at + 1)?;
        if ext.kdf != self.kdf || ext.aead != self.aead || ext.config_id != self.config_id || !ext.enc.is_empty() {
            return err(alert::ILLEGAL_PARAMETER, "second ClientHello changed the encrypted_client_hello parameters");
        }
        let aad = outer_aad(m, ext.payload_at, ext.payload.len());
        let Ok(encoded) = self.ctx.open(&aad, ext.payload) else {
            return err(alert::DECRYPT_ERROR, "the second encrypted ClientHello does not decrypt");
        };
        rebuild_inner(&outer, &encoded)
    }
}

/// An ECHConfig (one entry, serialized) and its private key, freshly generated for the X25519 KEM. For servers that publish
/// their own configurations and for tests.
pub fn generate_config(public_name: &str, config_id: u8, max_name_len: u8) -> std::io::Result<(Vec<u8>, [u8; 32])> {
    let (raw, sk) = generate_config_kem(hpke::Kem::X25519, public_name, config_id, max_name_len)?;
    Ok((raw, sk.try_into().map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "private key length"))?))
}

/// As `generate_config`, for the given KEM (the private key is 32 bytes for X25519 and P-256, 48 for P-384).
pub fn generate_config_kem(kem: hpke::Kem, public_name: &str, config_id: u8, max_name_len: u8) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    generate_config_suite(kem, hpke::Kdf::Sha256, public_name, config_id, max_name_len)
}

/// As `generate_config_kem`, with the HPKE KDF the config offers (HKDF-SHA256 is the default everywhere else).
pub fn generate_config_suite(kem: hpke::Kem, kdf: hpke::Kdf, public_name: &str, config_id: u8, max_name_len: u8) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    assert!(valid_public_name(public_name));
    let (sk, pk) = hpke::generate_key_pair(kem).map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "key generation failed"))?;
    let mut c = vec![config_id];
    put_u16(&mut c, kem.id());
    put_vec16(&mut c, &pk);
    let mut suites = Vec::new();
    for a in [hpke::AEAD_AES_128_GCM, hpke::AEAD_AES_256_GCM, hpke::AEAD_CHACHA20_POLY1305] {
        put_u16(&mut suites, kdf.id());
        put_u16(&mut suites, a);
    }
    put_vec16(&mut c, &suites);
    c.push(max_name_len);
    put_vec8(&mut c, public_name.as_bytes());
    put_vec16(&mut c, &[]);
    let mut raw = VERSION.to_be_bytes().to_vec();
    put_vec16(&mut raw, &c);
    Ok((raw, sk))
}

/// An ECHConfigList of the given serialized configs, for publishing.
pub fn config_list(configs: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = configs.concat();
    let mut l = Vec::new();
    put_vec16(&mut l, &body);
    l
}
