//! TLS 1.3 handshake message encoding and strict decoding (RFC 8446 section 4), restricted to the
//! FerroTLS profile: TLS_CHACHA20_POLY1305_SHA256 / TLS_AES_128_GCM_SHA256, x25519, Ed25519, ECDSA, RSA-PSS, no PSK.
//!
//! Every parser works on untrusted network bytes: lengths are bounds-checked, trailing bytes are
//! errors, duplicate extensions are errors, and each failure carries the alert a peer should get.

use super::aead::Alg;

pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;
pub const SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// TLS_AES_128_GCM_SHA256: the suite RFC 8446 section 9.1 requires every implementation to have.
pub const SUITE_AES_128_GCM_SHA256: u16 = 0x1301;
pub const SUITE_AES_256_GCM_SHA384: u16 = 0x1302;
pub const SUITE_AES_128_CCM_SHA256: u16 = 0x1304;
pub const SUITE_AES_128_CCM_8_SHA256: u16 = 0x1305;

pub fn suite_code(alg: Alg) -> u16 {
    match alg {
        Alg::ChaCha20Poly1305 => SUITE_CHACHA20_POLY1305_SHA256,
        Alg::Aes128Gcm => SUITE_AES_128_GCM_SHA256,
        Alg::Aes256Gcm => SUITE_AES_256_GCM_SHA384,
        Alg::Aes128Ccm => SUITE_AES_128_CCM_SHA256,
        Alg::Aes128Ccm8 => SUITE_AES_128_CCM_8_SHA256,
        // RFC 7251 suites of TLS 1.2 / DTLS 1.2 only: TLS 1.3 has no AES-256-CCM suite. 0 is TLS_NULL_WITH_NULL_NULL: never offered, never matched.
        Alg::Aes256Ccm | Alg::Aes256Ccm8 => 0,
    }
}

pub fn alg_from_suite(code: u16) -> Option<Alg> {
    match code {
        SUITE_CHACHA20_POLY1305_SHA256 => Some(Alg::ChaCha20Poly1305),
        SUITE_AES_128_GCM_SHA256 => Some(Alg::Aes128Gcm),
        SUITE_AES_256_GCM_SHA384 => Some(Alg::Aes256Gcm),
        SUITE_AES_128_CCM_SHA256 => Some(Alg::Aes128Ccm),
        SUITE_AES_128_CCM_8_SHA256 => Some(Alg::Aes128Ccm8),
        _ => None,
    }
}

/// Default suite preference of a server (and the order a client lists them): ChaCha20-Poly1305 first, because it is
/// constant time in plain software everywhere; then the RFC 8446 mandatory TLS_AES_128_GCM_SHA256; then AES-256.
pub const DEFAULT_SUITES: [Alg; 3] = [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm];

/// Every suite this code can run, including the opt-in AES-CCM ones (a server or client enables those with `set_suites`/`with_suites`).
pub const KNOWN_SUITES: [Alg; 5] = [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::Aes128Ccm, Alg::Aes128Ccm8];

/// The first suite in `preference` that the peer offered (`offered` are raw suite codes).
pub fn choose_suite(offered: &[u16], preference: &[Alg]) -> Option<Alg> {
    preference.iter().copied().find(|a| offered.contains(&suite_code(*a)))
}

pub use super::kx::{GROUP_SECP256R1, GROUP_SECP384R1, GROUP_X25519};
pub const SIG_ED25519: u16 = 0x0807;
pub const SIG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub const SIG_ECDSA_SECP384R1_SHA384: u16 = 0x0503;
// RSASSA-PSS with an rsaEncryption key (RFC 8446 section 4.2.3); salt length = digest length, MGF1 over the same hash
pub const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SIG_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const SIG_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
// RSASSA-PKCS1-v1_5 is allowed in certificate CHAINS only (never for CertificateVerify in TLS 1.3)
pub const SIG_RSA_PKCS1_SHA256: u16 = 0x0401;
pub const SIG_RSA_PKCS1_SHA384: u16 = 0x0501;
pub const SIG_RSA_PKCS1_SHA512: u16 = 0x0601;

/// signature_algorithms a certificate-verifying client offers: schemes it can check in CertificateVerify.
pub const VERIFY_SIG_ALGS: [u16; 6] = [
    SIG_ED25519,
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_ECDSA_SECP384R1_SHA384,
    SIG_RSA_PSS_RSAE_SHA256,
    SIG_RSA_PSS_RSAE_SHA384,
    SIG_RSA_PSS_RSAE_SHA512,
];
/// signature_algorithms_cert such a client offers: what it can check on certificates in the chain.
pub const VERIFY_CERT_SIG_ALGS: [u16; 6] = [
    SIG_ED25519,
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_ECDSA_SECP384R1_SHA384,
    SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA384,
    SIG_RSA_PKCS1_SHA512,
];

pub mod ext {
    pub const SERVER_NAME: u16 = 0;
    pub const SUPPORTED_GROUPS: u16 = 10;
    pub const ALPN: u16 = 16;
    pub const USE_SRTP: u16 = 14;
    pub const CONNECTION_ID: u16 = 54;
    pub const CERTIFICATE_AUTHORITIES: u16 = 47;
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    pub const SIGNATURE_ALGORITHMS_CERT: u16 = 50;
    pub const PRE_SHARED_KEY: u16 = 41;
    pub const SUPPORTED_VERSIONS: u16 = 43;
    pub const KEY_SHARE: u16 = 51;
    pub const COOKIE: u16 = 44;
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    pub const EC_POINT_FORMATS: u16 = 11;
    pub const EXTENDED_MASTER_SECRET: u16 = 23;
    pub const RENEGOTIATION_INFO: u16 = 0xff01;
    pub const STATUS_REQUEST: u16 = 5;
    pub const SESSION_TICKET: u16 = 35;
    pub const ECH: u16 = 0xfe0d;
    pub const EARLY_DATA: u16 = 42;
    /// post_handshake_auth (RFC 8446 section 4.2.6): an empty ClientHello extension.
    pub const POST_HANDSHAKE_AUTH: u16 = 49;
    /// compress_certificate (RFC 8879): `CertificateCompressionAlgorithm algorithms<2..2^8-2>`.
    pub const COMPRESS_CERTIFICATE: u16 = 27;
    /// delegated_credential (RFC 9345): in a ClientHello a `SignatureScheme supported_signature_algorithm<2..2^16-2>`, in a Certificate
    /// entry a `DelegatedCredential`.
    pub const DELEGATED_CREDENTIAL: u16 = 34;
    /// quic_transport_parameters (RFC 9001 section 8.2).
    pub const QUIC_TRANSPORT_PARAMETERS: u16 = 0x39;
}

/// psk_key_exchange_modes value for psk_dhe_ke (RFC 8446 section 4.2.9), the only mode this crate offers or accepts.
pub const PSK_DHE_KE: u8 = 1;

pub mod msg {
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const NEW_SESSION_TICKET: u8 = 4;
    pub const END_OF_EARLY_DATA: u8 = 5;
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    /// CompressedCertificate (RFC 8879 section 4).
    pub const COMPRESSED_CERTIFICATE: u8 = 25;
    pub const CERTIFICATE_REQUEST: u8 = 13;
    pub const CERTIFICATE_VERIFY: u8 = 15;
    pub const FINISHED: u8 = 20;
    pub const KEY_UPDATE: u8 = 24;
    pub const REQUEST_CONNECTION_ID: u8 = 9;
    pub const NEW_CONNECTION_ID: u8 = 10;
}

pub mod alert {
    pub const CLOSE_NOTIFY: u8 = 0;
    pub const UNEXPECTED_MESSAGE: u8 = 10;
    pub const TOO_MANY_CIDS_REQUESTED: u8 = 52;
    pub const BAD_RECORD_MAC: u8 = 20;
    pub const RECORD_OVERFLOW: u8 = 22;
    pub const HANDSHAKE_FAILURE: u8 = 40;
    pub const BAD_CERTIFICATE: u8 = 42;
    pub const ILLEGAL_PARAMETER: u8 = 47;
    pub const DECODE_ERROR: u8 = 50;
    pub const DECRYPT_ERROR: u8 = 51;
    pub const PROTOCOL_VERSION: u8 = 70;
    pub const INTERNAL_ERROR: u8 = 80;
    pub const MISSING_EXTENSION: u8 = 109;
    pub const UNSUPPORTED_EXTENSION: u8 = 110;
    pub const UNRECOGNIZED_NAME: u8 = 112;
    pub const CERTIFICATE_REQUIRED: u8 = 116;
    pub const NO_APPLICATION_PROTOCOL: u8 = 120;
    pub const INAPPROPRIATE_FALLBACK: u8 = 86;
}

/// A protocol violation: the alert to send and a short reason for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsError {
    pub alert: u8,
    pub reason: &'static str,
}

pub(crate) fn err<T>(alert: u8, reason: &'static str) -> Result<T, HsError> {
    Err(HsError { alert, reason })
}

/// Largest handshake message accepted (header excluded). Bounds memory use per connection.
pub const MAX_HANDSHAKE_BODY: usize = 1 << 16;

/// HelloRetryRequest "random" (RFC 8446 section 4.1.3): the SHA-256 of "HelloRetryRequest".
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];
/// Downgrade sentinels in the last 8 bytes of ServerHello.random (RFC 8446 section 4.1.3).
const DOWNGRADE_TLS12: [u8; 8] = *b"DOWNGRD\x01";
const DOWNGRADE_TLS11: [u8; 8] = *b"DOWNGRD\x00";

// ---------------------------------------------------------------------------------------------
// reading
// ---------------------------------------------------------------------------------------------

pub(crate) struct Rd<'a>(pub(crate) &'a [u8]);

impl<'a> Rd<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], HsError> {
        if self.0.len() < n {
            return err(alert::DECODE_ERROR, "truncated message");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, HsError> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, HsError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub(crate) fn vec8(&mut self) -> Result<&'a [u8], HsError> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    pub(crate) fn vec16(&mut self) -> Result<&'a [u8], HsError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    pub(crate) fn vec24(&mut self) -> Result<&'a [u8], HsError> {
        let b = self.take(3)?;
        self.take((b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize)
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn done(&self) -> Result<(), HsError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            err(alert::DECODE_ERROR, "trailing bytes after message")
        }
    }
}

pub(super) type Ext<'a> = (u16, &'a [u8]);

/// Parses an extension block body (already stripped of its 2-byte length); duplicates are illegal.
pub(crate) fn parse_extensions(block: &[u8]) -> Result<Vec<Ext<'_>>, HsError> {
    let mut r = Rd(block);
    let mut out: Vec<Ext> = Vec::new();
    while !r.is_empty() {
        let ty = r.u16()?;
        let data = r.vec16()?;
        if out.iter().any(|(t, _)| *t == ty) {
            return err(alert::ILLEGAL_PARAMETER, "duplicate extension");
        }
        out.push((ty, data));
    }
    Ok(out)
}

/// status_request of a ClientHello (RFC 6066 section 8): `Some(data)` -> whether it asks for OCSP.
pub(crate) fn parse_status_request(d: Option<&[u8]>) -> Result<bool, HsError> {
    let Some(d) = d else { return Ok(false) };
    let mut r = Rd(d);
    let ty = r.u8()?;
    if ty != 1 {
        return Ok(false); // a status type this crate does not serve
    }
    r.vec16()?; // responder_id_list
    r.vec16()?; // request_extensions
    r.done()?;
    Ok(true)
}

pub(crate) fn find<'a>(exts: &[Ext<'a>], ty: u16) -> Option<&'a [u8]> {
    exts.iter().find(|(t, _)| *t == ty).map(|(_, d)| *d)
}

/// vec of u16 values, length prefix already removed.
pub(crate) fn u16_list(data: &[u8]) -> Result<Vec<u16>, HsError> {
    if data.len() % 2 != 0 {
        return err(alert::DECODE_ERROR, "odd-length u16 list");
    }
    Ok(data
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

// ---------------------------------------------------------------------------------------------
// writing
// ---------------------------------------------------------------------------------------------

pub(crate) fn put_u16(o: &mut Vec<u8>, v: u16) {
    o.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_vec8(o: &mut Vec<u8>, b: &[u8]) {
    o.push(b.len() as u8);
    o.extend_from_slice(b);
}
pub(crate) fn put_vec16(o: &mut Vec<u8>, b: &[u8]) {
    put_u16(o, b.len() as u16);
    o.extend_from_slice(b);
}
pub(crate) fn put_vec24(o: &mut Vec<u8>, b: &[u8]) {
    o.extend_from_slice(&(b.len() as u32).to_be_bytes()[1..]);
    o.extend_from_slice(b);
}
pub(crate) fn put_ext(o: &mut Vec<u8>, ty: u16, data: &[u8]) {
    put_u16(o, ty);
    put_vec16(o, data);
}

/// Handshake message framing: type(1) || length(3) || body.
pub fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![ty];
    put_vec24(&mut o, body);
    o
}

// ---------------------------------------------------------------------------------------------
// ClientHello
// ---------------------------------------------------------------------------------------------

/// Pinned-key / test form: X25519 only, suites ChaCha20-Poly1305 and AES-128-GCM, Ed25519 only.
pub fn client_hello(
    random: &[u8; 32],
    session_id: &[u8],
    x25519_share: &[u8; 32],
    server_name: Option<&str>,
) -> Vec<u8> {
    client_hello_ext(
        random,
        session_id,
        x25519_share,
        server_name,
        &[SIG_ED25519],
        None,
        &[],
    )
}

fn sig_scheme_list(algs: &[u16]) -> Vec<u8> {
    let mut inner = Vec::new();
    for a in algs {
        put_u16(&mut inner, *a);
    }
    let mut v = Vec::new();
    put_vec16(&mut v, &inner);
    v
}

/// Everything a ClientHello says. `groups` is the supported_groups list in preference order; `shares` are the
/// key_share entries actually sent (a subsequence of `groups`, possibly empty to ask the server for a
/// HelloRetryRequest). `cookie` is echoed from a HelloRetryRequest (RFC 8446 section 4.2.2).
pub struct ClientHelloParams<'a> {
    pub random: &'a [u8; 32],
    pub session_id: &'a [u8],
    pub suites: &'a [Alg],
    pub groups: &'a [u16],
    pub shares: &'a [(u16, &'a [u8])],
    pub server_name: Option<&'a str>,
    pub sig_algs: &'a [u16],
    pub sig_algs_cert: Option<&'a [u16]>,
    pub alpn: &'a [Vec<u8>],
    pub cookie: Option<&'a [u8]>,
    /// Resumption: ticket identities with their obfuscated ages; the binders are zero placeholders until
    /// `set_binders` fills them in (RFC 8446 section 4.2.11.2).
    pub psk: Option<PskParams<'a>>,
    /// TLS 1.2 compatibility: extra (ECDHE+AEAD) cipher suite codes. Non-empty also adds TLS 1.2 to supported_versions
    /// and the extended_master_secret, renegotiation_info and ec_point_formats extensions.
    pub tls12_suites: &'a [u16],
    /// Offer TLS 1.3. `false` (only with `tls12_suites`) makes a TLS 1.2-only hello: no 1.3 suites, key share or PSK.
    pub tls13: bool,
    /// Offer status_request (OCSP stapling, RFC 6066 section 8): an empty responder list and no request extensions.
    pub ocsp: bool,
    /// TLS 1.2 session tickets (RFC 5077): `Some(&[])` offers ticket support, `Some(ticket)` also offers that ticket for
    /// resumption. Only added to hellos that offer TLS 1.2.
    pub ticket12: Option<&'a [u8]>,
    /// Body of an encrypted_client_hello extension to include (inner `[1]` or a ClientHelloOuter's payload); `None` sends none.
    pub ech: Option<&'a [u8]>,
    /// Offer 0-RTT: an empty `early_data` extension (the caller sets it only together with a PSK; a ClientHelloOuter repeats the
    /// inner hello's extension without carrying the PSK, RFC 9849 section 6.1).
    pub early_data: bool,
    /// psk_key_exchange_modes to announce; empty means psk_dhe_ke only (the default, RFC 8446 section 4.2.9).
    pub psk_modes: &'a [u8],
    /// Offer post_handshake_auth (RFC 8446 section 4.2.6): an empty extension; the server may ask for a certificate later.
    pub pha: bool,
    /// Offer compress_certificate with zlib (RFC 8879): the server may then send a CompressedCertificate. TLS 1.3 only.
    pub cert_comp: bool,
    /// Offer delegated_credential (RFC 9345) with these signature schemes (empty: do not offer). TLS 1.3 only.
    pub dc_algs: &'a [u16],
}

#[derive(Clone, Copy)]
pub struct PskParams<'a> {
    pub identities: &'a [(&'a [u8], u32)],
    /// Output length of the PSK's hash (also the binder length).
    pub hash_len: usize,
}

/// Bytes at the end of a ClientHello occupied by the binder list for `n` identities (the part that the binders do
/// not cover).
pub fn binders_wire_len(n: usize, hash_len: usize) -> usize {
    2 + n * (1 + hash_len)
}

/// Writes the real binders over the placeholders at the end of a ClientHello built with `PskParams`.
pub fn set_binders(ch: &mut [u8], binders: &[&[u8]]) {
    let hl = binders.first().map_or(0, |b| b.len());
    let start = ch.len() - binders_wire_len(binders.len(), hl) + 2;
    for (i, b) in binders.iter().enumerate() {
        let at = start + i * (1 + hl);
        assert_eq!(ch[at] as usize, b.len());
        ch[at + 1..at + 1 + b.len()].copy_from_slice(b);
    }
}

pub fn build_client_hello(p: &ClientHelloParams<'_>) -> Vec<u8> {
    build_client_hello_ext(p, None)
}

/// As `build_client_hello`, with a quic_transport_parameters extension (RFC 9001) when `quic_tp` is given.
pub fn build_client_hello_ext(p: &ClientHelloParams<'_>, quic_tp: Option<&[u8]>) -> Vec<u8> {
    assert!(p.session_id.len() <= 32);
    assert!((!p.suites.is_empty() || !p.tls12_suites.is_empty()) && !p.groups.is_empty());
    let mut b = Vec::new();
    put_u16(&mut b, TLS12);
    b.extend_from_slice(p.random);
    put_vec8(&mut b, p.session_id);
    let mut suites = Vec::new();
    for a in p.suites.iter().filter(|a| p.tls13 && suite_code(**a) != 0) {
        put_u16(&mut suites, suite_code(*a));
    }
    for c in p.tls12_suites {
        put_u16(&mut suites, *c);
    }
    put_vec16(&mut b, &suites);
    put_vec8(&mut b, &[0]); // compression: null only
    let mut e = Vec::new();
    if let Some(name) = p.server_name {
        let mut sni = Vec::new();
        sni.push(0); // host_name
        put_vec16(&mut sni, name.as_bytes());
        let mut list = Vec::new();
        put_vec16(&mut list, &sni);
        put_ext(&mut e, ext::SERVER_NAME, &list);
    }
    if p.ocsp {
        // status_request: ocsp, no responder ids, no request extensions
        put_ext(&mut e, ext::STATUS_REQUEST, &[1, 0, 0, 0, 0]);
    }
    // Order: what a ClientHelloOuter and its ClientHelloInner share comes in one block (so that the inner one can name it in
    // ech_outer_extensions instead of repeating it), then what differs.
    if p.tls12_suites.is_empty() {
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &[2, (TLS13 >> 8) as u8, TLS13 as u8]);
    } else if !p.tls13 {
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &[2, (TLS12 >> 8) as u8, TLS12 as u8]);
    } else {
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &[4, (TLS13 >> 8) as u8, TLS13 as u8, (TLS12 >> 8) as u8, TLS12 as u8]);
    }
    if !p.alpn.is_empty() {
        // application_layer_protocol_negotiation (RFC 7301): ProtocolName protocol_name_list<2..2^16-1>
        let mut names = Vec::new();
        for a in p.alpn {
            assert!(!a.is_empty() && a.len() <= 255);
            put_vec8(&mut names, a);
        }
        let mut list = Vec::new();
        put_vec16(&mut list, &names);
        put_ext(&mut e, ext::ALPN, &list);
    }
    let mut entries = Vec::new();
    for (g, key) in p.shares.iter().filter(|_| p.tls13) {
        put_u16(&mut entries, *g);
        put_vec16(&mut entries, key);
    }
    let mut shares = Vec::new();
    put_vec16(&mut shares, &entries);
    if p.tls13 {
        put_ext(&mut e, ext::KEY_SHARE, &shares);
    }
    if p.tls13 {
        // psk_key_exchange_modes is always sent (RFC 8446 section 4.2.9): servers issue session tickets only to clients
        // that announce it, so without it a first connection could never obtain a ticket. Comes before pre_shared_key.
        if p.psk_modes.is_empty() {
            put_ext(&mut e, ext::PSK_KEY_EXCHANGE_MODES, &[1, PSK_DHE_KE]);
        } else {
            let mut m = vec![p.psk_modes.len() as u8];
            m.extend_from_slice(p.psk_modes);
            put_ext(&mut e, ext::PSK_KEY_EXCHANGE_MODES, &m);
        }
    }
    if p.tls13 && p.pha {
        put_ext(&mut e, ext::POST_HANDSHAKE_AUTH, &[]);
    }
    if p.tls13 && p.cert_comp {
        put_ext(&mut e, ext::COMPRESS_CERTIFICATE, &[2, (CERT_COMP_ZLIB >> 8) as u8, CERT_COMP_ZLIB as u8]);
    }
    if p.tls13 && !p.dc_algs.is_empty() {
        put_ext(&mut e, ext::DELEGATED_CREDENTIAL, &sig_scheme_list(p.dc_algs));
    }
    put_ext(&mut e, ext::SIGNATURE_ALGORITHMS, &sig_scheme_list(p.sig_algs));
    let mut groups = Vec::new();
    let mut inner = Vec::new();
    for g in p.groups {
        put_u16(&mut inner, *g);
    }
    put_vec16(&mut groups, &inner);
    put_ext(&mut e, ext::SUPPORTED_GROUPS, &groups);
    if !p.tls12_suites.is_empty() {
        put_ext(&mut e, ext::EXTENDED_MASTER_SECRET, &[]);
        put_ext(&mut e, ext::RENEGOTIATION_INFO, &[0]);
        put_ext(&mut e, ext::EC_POINT_FORMATS, &[1, 0]);
    }
    if let (Some(tk), false) = (p.ticket12, p.tls12_suites.is_empty()) {
        assert!(tk.len() <= 0xffff);
        put_ext(&mut e, ext::SESSION_TICKET, tk);
    }
    if let Some(cert_algs) = p.sig_algs_cert {
        put_ext(&mut e, ext::SIGNATURE_ALGORITHMS_CERT, &sig_scheme_list(cert_algs));
    }
    if let Some(body) = p.ech {
        put_ext(&mut e, ext::ECH, body);
    }
    if let Some(c) = p.cookie {
        assert!(!c.is_empty() && c.len() <= 0xffff);
        let mut v = Vec::new();
        put_vec16(&mut v, c);
        put_ext(&mut e, ext::COOKIE, &v);
    }
    if p.early_data && p.tls13 {
        put_ext(&mut e, ext::EARLY_DATA, &[]);
    }
    if let Some(tp) = quic_tp {
        put_ext(&mut e, ext::QUIC_TRANSPORT_PARAMETERS, tp);
    }
    if let Some(psk) = p.psk.as_ref().filter(|_| p.tls13) {
        assert!(!psk.identities.is_empty() && (32..=255).contains(&psk.hash_len));
        let mut ids = Vec::new();
        let mut binders = Vec::new();
        for (id, age) in psk.identities {
            assert!(!id.is_empty());
            put_vec16(&mut ids, id);
            ids.extend_from_slice(&age.to_be_bytes());
            put_vec8(&mut binders, &vec![0u8; psk.hash_len]);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &ids);
        put_vec16(&mut body, &binders);
        put_ext(&mut e, ext::PRE_SHARED_KEY, &body);
    }
    put_vec16(&mut b, &e);
    message(msg::CLIENT_HELLO, &b)
}

/// ClientHello with an explicit `signature_algorithms` list and, when `sig_algs_cert` is given,
/// a `signature_algorithms_cert` extension (RFC 8446 section 4.2.3). `client_hello` is the
/// pinned-key form (Ed25519 only, no `signature_algorithms_cert`). X25519 is the only group offered.
pub fn client_hello_ext(
    random: &[u8; 32],
    session_id: &[u8],
    x25519_share: &[u8; 32],
    server_name: Option<&str>,
    sig_algs: &[u16],
    sig_algs_cert: Option<&[u16]>,
    alpn: &[Vec<u8>],
) -> Vec<u8> {
    build_client_hello(&ClientHelloParams {
            psk_modes: &[],
            pha: false,
            cert_comp: false,
            dc_algs: &[],
        random,
        session_id,
        suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm],
        groups: &[GROUP_X25519],
        shares: &[(GROUP_X25519, x25519_share)],
        server_name,
        sig_algs,
        sig_algs_cert,
        alpn,
        cookie: None,
        psk: None,
        tls12_suites: &[],
        ocsp: false,
        tls13: true,
     ticket12: None, ech: None, early_data: false })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    /// The cipher suites the client offered, as raw codes in its order (unknown ones included).
    pub suites: Vec<u16>,
    /// The AEAD (cipher suite) selected with `DEFAULT_SUITES`; a server with its own preference uses `choose_suite`.
    pub alg: Alg,
    /// `supported_groups`, in the client's order (unknown groups included).
    pub groups: Vec<u16>,
    /// The key_share entries sent, as (group, key_exchange), in order. May be empty (a request for HelloRetryRequest).
    pub shares: Vec<(u16, Vec<u8>)>,
    /// The cookie of a second ClientHello after HelloRetryRequest (RFC 8446 section 4.2.2).
    pub cookie: Option<Vec<u8>>,
    /// The client's `signature_algorithms`, in its order. Which one is used depends on the server's key
    /// (`select_signature_scheme`); it is not an error here for a scheme to be missing.
    pub sig_algs: Vec<u16>,
    /// The client sent no `signature_algorithms` (allowed only with a `pre_shared_key` offer): a handshake that needs a certificate must
    /// then fail with `missing_extension`.
    pub sig_algs_absent: bool,
    /// The host name from `server_name` (lower case, one trailing dot removed), if the client sent a
    /// usable one. IP literals and syntactically odd names are ignored, not errors (RFC 6066 section 3).
    pub server_name: Option<String>,
    /// The `application_layer_protocol_negotiation` list in the client's order; `None` when absent.
    pub alpn: Option<Vec<Vec<u8>>>,
    /// The `pre_shared_key` offer (resumption tickets), if any.
    pub psk: Option<PskOffer>,
    /// The `psk_key_exchange_modes` the client listed (empty when the extension is absent).
    pub psk_modes: Vec<u8>,
    /// The client asked for a stapled OCSP response (status_request with status_type ocsp).
    pub status_request: bool,
    /// The client sent an (empty) `early_data` extension: it will send 0-RTT data if the server accepts it.
    pub early_data: bool,
    /// The client sent the (empty) `post_handshake_auth` extension.
    pub post_handshake_auth: bool,
    /// The algorithms of the client's compress_certificate extension (empty: not sent).
    pub cert_comp: Vec<u16>,
    /// The signature schemes of the client's delegated_credential extension (empty: not sent).
    pub delegated_credential: Vec<u16>,
}

/// The body of a `pre_shared_key` extension of a ClientHello (RFC 8446 section 4.2.11): identities with their obfuscated ages and the binders.
pub fn parse_psk_offer(d: &[u8]) -> Result<PskOffer, HsError> {
    let mut pr = Rd(d);
    let ids_block = pr.vec16()?;
    let binders_block = pr.vec16()?;
    pr.done()?;
    let mut ir = Rd(ids_block);
    let mut identities = Vec::new();
    while !ir.is_empty() {
        let id = ir.vec16()?;
        let age = ir.take(4)?;
        if id.is_empty() {
            return err(alert::DECODE_ERROR, "empty PSK identity");
        }
        identities.push((id.to_vec(), u32::from_be_bytes([age[0], age[1], age[2], age[3]])));
    }
    let mut br = Rd(binders_block);
    let mut binders = Vec::new();
    while !br.is_empty() {
        let b = br.vec8()?;
        if b.len() < 32 {
            return err(alert::DECODE_ERROR, "PSK binder shorter than 32 bytes");
        }
        binders.push(b.to_vec());
    }
    if identities.is_empty() || identities.len() > 32 {
        return err(alert::DECODE_ERROR, "pre_shared_key must carry between 1 and 32 identities");
    }
    if identities.len() != binders.len() {
        return err(alert::ILLEGAL_PARAMETER, "pre_shared_key identities and binders differ in number");
    }
    Ok(PskOffer { identities, binders, binders_wire_len: 2 + binders_block.len() })
}

/// A parsed `pre_shared_key` extension of a ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub struct PskOffer {
    /// (identity, obfuscated_ticket_age), most preferred first.
    pub identities: Vec<(Vec<u8>, u32)>,
    pub binders: Vec<Vec<u8>>,
    /// Size of the binder list at the very end of the ClientHello message: the binders cover everything before it.
    pub binders_wire_len: usize,
}

/// The extension types of a ClientHello body in the order sent, without the ones the RFC lets change between the first and the
/// second ClientHello (key_share, pre_shared_key, early_data, cookie, padding; RFC 8446 section 4.1.2). `None` if the body does not parse.
pub fn client_hello_stable_ext_order(body: &[u8]) -> Option<Vec<u16>> {
    let mut r = Rd(body);
    r.u16().ok()?;
    r.take(32).ok()?;
    r.vec8().ok()?;
    r.vec16().ok()?;
    r.vec8().ok()?;
    let block = r.vec16().ok()?;
    let exts = parse_extensions(block).ok()?;
    Some(exts.into_iter().map(|(t, _)| t).filter(|t| !matches!(*t, ext::KEY_SHARE | ext::PRE_SHARED_KEY | ext::EARLY_DATA | ext::COOKIE | 21)).collect())
}

impl ClientHello {
    /// The key_exchange bytes the client sent for `group`.
    pub fn share(&self, group: u16) -> Option<&[u8]> {
        self.shares.iter().find(|(g, _)| *g == group).map(|(_, k)| k.as_slice())
    }

    /// Everything the RFC requires to stay the same between the first and second ClientHello (RFC 8446 section
    /// 4.1.2); only the key_share (and cookie) may differ.
    pub fn same_request_as(&self, first: &ClientHello) -> bool {
        self.random == first.random
            && self.session_id == first.session_id
            && self.suites == first.suites
            && self.groups == first.groups
            && self.sig_algs == first.sig_algs
            && self.server_name == first.server_name
            && self.alpn == first.alpn
    }
}

/// `server_name` extension of a ClientHello (RFC 6066 section 3). The list structure must be well formed
/// (that is an error); the name itself only has to be usable, otherwise it is ignored.
pub(crate) fn parse_server_name(data: &[u8]) -> Result<Option<String>, HsError> {
    let mut r = Rd(data);
    let list = r.vec16()?;
    r.done()?;
    if list.is_empty() {
        return err(alert::DECODE_ERROR, "empty server_name list");
    }
    let mut lr = Rd(list);
    let mut host: Option<&[u8]> = None;
    while !lr.is_empty() {
        let name_type = lr.u8()?;
        if name_type != 0 {
            // only host_name is defined and an unknown type cannot even be skipped
            return err(alert::DECODE_ERROR, "unknown server_name type");
        }
        let name = lr.vec16()?;
        if host.is_some() {
            return err(alert::ILLEGAL_PARAMETER, "more than one host_name");
        }
        host = Some(name);
    }
    let Some(name) = host else { return Ok(None) };
    if name.is_empty() {
        // HostName is opaque <1..2^16-1> (RFC 6066 section 3): an empty one is a syntax error, not a bad value
        return err(alert::DECODE_ERROR, "empty host_name");
    }
    if !name.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return err(alert::ILLEGAL_PARAMETER, "host_name is not printable ASCII");
    }
    let s = std::str::from_utf8(name).unwrap().to_ascii_lowercase();
    let s = s.strip_suffix('.').unwrap_or(&s).to_string();
    if super::cert::host_is_ip(&s) || super::cert::validate_host(&s).is_err() {
        return Ok(None);
    }
    Ok(Some(s))
}

/// `application_layer_protocol_negotiation` of a ClientHello (RFC 7301 section 3.1).
pub(crate) fn parse_alpn_list(data: &[u8]) -> Result<Vec<Vec<u8>>, HsError> {
    let mut r = Rd(data);
    let list = r.vec16()?;
    r.done()?;
    if list.is_empty() {
        return err(alert::DECODE_ERROR, "empty protocol_name_list");
    }
    let mut lr = Rd(list);
    let mut out = Vec::new();
    while !lr.is_empty() {
        let name = lr.vec8()?;
        if name.is_empty() {
            return err(alert::ILLEGAL_PARAMETER, "empty protocol name");
        }
        out.push(name.to_vec());
    }
    Ok(out)
}

/// Parses and validates a ClientHello BODY for the FerroTLS profile. Unknown extensions are ignored
/// (as the RFC requires of servers); a PSK offer is ignored too, since FerroTLS does not resume sessions yet (planned).
/// Group negotiation is not decided here: `shares` may lack any group the server accepts (HelloRetryRequest).
pub fn parse_client_hello(body: &[u8]) -> Result<ClientHello, HsError> {
    let mut r = Rd(body);
    let _legacy_version = r.u16()?; // ignored: supported_versions decides
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id = r.vec8()?;
    if session_id.len() > 32 {
        return err(
            alert::ILLEGAL_PARAMETER,
            "legacy_session_id longer than 32 bytes",
        );
    }
    let suites = r.vec16()?;
    if suites.len() < 2 {
        return err(alert::DECODE_ERROR, "empty cipher suite list");
    }
    let suites = u16_list(suites)?;
    let compression = r.vec8()?;
    if compression.is_empty() {
        return err(alert::DECODE_ERROR, "empty compression list");
    }
    if r.is_empty() {
        return err(alert::MISSING_EXTENSION, "no extensions");
    }
    let ext_block = r.vec16()?;
    r.done()?;
    let exts = parse_extensions(ext_block)?;

    let Some(versions) = find(&exts, ext::SUPPORTED_VERSIONS) else {
        return err(
            alert::PROTOCOL_VERSION,
            "supported_versions missing: TLS 1.3 not offered",
        );
    };
    let mut vr = Rd(versions);
    let list = vr.vec8()?;
    vr.done()?;
    if list.is_empty() || list.len() % 2 != 0 {
        return err(alert::DECODE_ERROR, "bad supported_versions list");
    }
    if !u16_list(list)?.contains(&TLS13) {
        return err(alert::PROTOCOL_VERSION, "client does not offer TLS 1.3");
    }
    let Some(alg) = choose_suite(&suites, &KNOWN_SUITES) else {
        return err(
            alert::HANDSHAKE_FAILURE,
            "no supported cipher suite offered (need TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256 or TLS_AES_256_GCM_SHA384)",
        );
    };
    // RFC 8446 section 4.1.2: exactly one byte, zero; anything else is illegal_parameter.
    if compression != [0u8] {
        return err(
            alert::ILLEGAL_PARAMETER,
            "legacy_compression_methods must be exactly [0]",
        );
    }
    let server_name = match find(&exts, ext::SERVER_NAME) {
        Some(d) => parse_server_name(d)?,
        None => None,
    };
    let alpn = match find(&exts, ext::ALPN) {
        Some(d) => Some(parse_alpn_list(d)?),
        None => None,
    };
    // RFC 8446 section 4.2.3: only a client that wants a certificate must send signature_algorithms; a PSK-only ClientHello (Mbed TLS sends
    // one) may leave it out. Without a PSK offer it is still required; with one, the lack is judged once it is known whether a
    // certificate is needed (`ClientHello::sig_algs_absent`, checked where the certificate is picked).
    let (sig_list, sig_algs_absent) = match find(&exts, ext::SIGNATURE_ALGORITHMS) {
        Some(sigs) => {
            let mut sr = Rd(sigs);
            let l = u16_list(sr.vec16()?)?;
            sr.done()?;
            (l, false)
        }
        None if find(&exts, ext::PRE_SHARED_KEY).is_some() => (Vec::new(), true),
        None => return err(alert::MISSING_EXTENSION, "signature_algorithms missing"),
    };
    // RFC 8446 section 9.2: supported_groups and key_share are for (EC)DHE; a PSK-only (psk_ke) ClientHello may leave both out (Mbed TLS
    // does). Allowed only together with a `pre_shared_key` offer, and only both or neither: the server then needs psk_ke to be usable,
    // which `conn.rs` checks (`missing_extension` otherwise).
    let psk_offered = find(&exts, ext::PRE_SHARED_KEY).is_some();
    let groups_ext = find(&exts, ext::SUPPORTED_GROUPS);
    let shares_ext = find(&exts, ext::KEY_SHARE);
    let no_kx = psk_offered && groups_ext.is_none() && shares_ext.is_none();
    let (group_list, shares_ext) = if no_kx {
        (Vec::new(), None)
    } else {
        let Some(groups) = groups_ext else {
            return err(alert::MISSING_EXTENSION, "supported_groups missing");
        };
        let mut gr = Rd(groups);
        let group_list = u16_list(gr.vec16()?)?;
        gr.done()?;
        if group_list.is_empty() {
            return err(alert::DECODE_ERROR, "empty supported_groups");
        }
        if shares_ext.is_none() {
            return err(alert::MISSING_EXTENSION, "key_share missing");
        }
        (group_list, shares_ext)
    };
    let shares = shares_ext.unwrap_or(&[0, 0][..]);
    let mut kr = Rd(shares);
    let entries = kr.vec16()?;
    kr.done()?;
    let mut er = Rd(entries);
    let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut last_pos: Option<usize> = None;
    while !er.is_empty() {
        let group = er.u16()?;
        let key = er.vec16()?;
        if shares.iter().any(|(g, _)| *g == group) {
            return err(alert::ILLEGAL_PARAMETER, "duplicate key_share group");
        }
        // RFC 8446 section 4.2.8: each share must be for a group listed in supported_groups, in the same order
        let Some(pos) = group_list.iter().position(|g| *g == group) else {
            return err(alert::ILLEGAL_PARAMETER, "key_share for a group that is not in supported_groups");
        };
        if last_pos.is_some_and(|l| pos < l) {
            return err(alert::ILLEGAL_PARAMETER, "key_share entries are not in supported_groups order");
        }
        last_pos = Some(pos);
        if let Some(g) = super::kx::Group::from_code(group) {
            if key.len() != g.share_len() {
                return err(alert::ILLEGAL_PARAMETER, "key_share has the wrong length for its group");
            }
        }
        shares.push((group, key.to_vec()));
    }
    let cookie = match find(&exts, ext::COOKIE) {
        Some(d) => {
            let mut cr = Rd(d);
            let c = cr.vec16()?;
            cr.done()?;
            if c.is_empty() {
                return err(alert::DECODE_ERROR, "empty cookie");
            }
            Some(c.to_vec())
        }
        None => None,
    };
    let psk_modes = match find(&exts, ext::PSK_KEY_EXCHANGE_MODES) {
        Some(d) => {
            let mut mr = Rd(d);
            let m = mr.vec8()?;
            mr.done()?;
            if m.is_empty() {
                return err(alert::DECODE_ERROR, "empty psk_key_exchange_modes");
            }
            m.to_vec()
        }
        None => Vec::new(),
    };
    let psk = match find(&exts, ext::PRE_SHARED_KEY) {
        None => None,
        Some(d) => {
            // RFC 8446 section 4.2.11: it must be the last extension
            if exts.last().map(|(t, _)| *t) != Some(ext::PRE_SHARED_KEY) {
                return err(alert::ILLEGAL_PARAMETER, "pre_shared_key is not the last extension");
            }
            if psk_modes.is_empty() {
                return err(alert::MISSING_EXTENSION, "pre_shared_key without psk_key_exchange_modes");
            }
            Some(parse_psk_offer(d)?)
        }
    };
    Ok(ClientHello {
        random,
        session_id: session_id.to_vec(),
        suites,
        alg,
        groups: group_list,
        shares,
        cookie,
        sig_algs: sig_list,
        sig_algs_absent,
        server_name,
        alpn,
        psk,
        psk_modes,
        post_handshake_auth: match find(&exts, ext::POST_HANDSHAKE_AUTH) {
            None => false,
            Some(d) if d.is_empty() => true,
            Some(_) => return err(alert::DECODE_ERROR, "post_handshake_auth is not empty"),
        },
        cert_comp: match find(&exts, ext::COMPRESS_CERTIFICATE) {
            None => Vec::new(),
            Some(d) => parse_cert_comp_algs(d)?,
        },
        delegated_credential: match find(&exts, ext::DELEGATED_CREDENTIAL) {
            None => Vec::new(),
            Some(d) => parse_dc_algs(d)?,
        },
        status_request: parse_status_request(find(&exts, ext::STATUS_REQUEST))?,
        early_data: match find(&exts, ext::EARLY_DATA) {
            None => false,
            Some([]) => true,
            Some(_) => return err(alert::DECODE_ERROR, "early_data in ClientHello must be empty"),
        },
    })
}

// ---------------------------------------------------------------------------------------------
// ServerHello
// ---------------------------------------------------------------------------------------------

fn server_hello_body(random: &[u8; 32], session_id_echo: &[u8], alg: Alg, ext_block: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    put_u16(&mut b, TLS12);
    b.extend_from_slice(random);
    put_vec8(&mut b, session_id_echo);
    put_u16(&mut b, suite_code(alg));
    b.push(0); // compression
    put_vec16(&mut b, ext_block);
    message(msg::SERVER_HELLO, &b)
}

/// ServerHello for any group: `share` is the server's key_exchange for `group`.
pub fn server_hello_group(
    random: &[u8; 32],
    session_id_echo: &[u8],
    group: u16,
    share: &[u8],
    alg: Alg,
) -> Vec<u8> {
    server_hello_psk(random, session_id_echo, group, share, alg, None)
}

/// ServerHello for a PSK handshake without key exchange (psk_ke, RFC 8446 section 4.2.9): the PSK and no key_share.
pub fn server_hello_psk_ke(random: &[u8; 32], session_id_echo: &[u8], alg: Alg, psk: u16) -> Vec<u8> {
    let mut e = Vec::new();
    put_ext(&mut e, ext::SUPPORTED_VERSIONS, &TLS13.to_be_bytes());
    put_ext(&mut e, ext::PRE_SHARED_KEY, &psk.to_be_bytes());
    server_hello_body(random, session_id_echo, alg, &e)
}

/// ServerHello that also selects PSK identity `psk` (resumption, RFC 8446 section 4.2.11).
pub fn server_hello_psk(
    random: &[u8; 32],
    session_id_echo: &[u8],
    group: u16,
    share: &[u8],
    alg: Alg,
    psk: Option<u16>,
) -> Vec<u8> {
    let mut e = Vec::new();
    put_ext(&mut e, ext::SUPPORTED_VERSIONS, &TLS13.to_be_bytes());
    let mut ks = Vec::new();
    put_u16(&mut ks, group);
    put_vec16(&mut ks, share);
    put_ext(&mut e, ext::KEY_SHARE, &ks);
    if let Some(i) = psk {
        put_ext(&mut e, ext::PRE_SHARED_KEY, &i.to_be_bytes());
    }
    server_hello_body(random, session_id_echo, alg, &e)
}

pub fn server_hello(
    random: &[u8; 32],
    session_id_echo: &[u8],
    x25519_share: &[u8; 32],
    alg: Alg,
) -> Vec<u8> {
    server_hello_group(random, session_id_echo, GROUP_X25519, x25519_share, alg)
}

/// HelloRetryRequest (RFC 8446 section 4.1.4): a ServerHello with the fixed random that names the group the client
/// must send a share for (and optionally a cookie to echo).
pub fn hello_retry_request(session_id_echo: &[u8], alg: Alg, group: u16, cookie: Option<&[u8]>) -> Vec<u8> {
    hello_retry_request_ech(session_id_echo, alg, group, cookie, false)
}

/// As `hello_retry_request`; `ech` adds an encrypted_client_hello extension with eight zero bytes, to be replaced by the acceptance
/// confirmation (RFC 9849 section 7.2.1).
pub fn hello_retry_request_ech(session_id_echo: &[u8], alg: Alg, group: u16, cookie: Option<&[u8]>, ech: bool) -> Vec<u8> {
    hello_retry_request_opt(session_id_echo, alg, Some(group), cookie, ech)
}

/// As `hello_retry_request_ech`, with no group: a request that only asks the client to echo a cookie (RFC 8446 section 4.2.2).
pub fn hello_retry_request_opt(session_id_echo: &[u8], alg: Alg, group: Option<u16>, cookie: Option<&[u8]>, ech: bool) -> Vec<u8> {
    let mut e = Vec::new();
    put_ext(&mut e, ext::SUPPORTED_VERSIONS, &TLS13.to_be_bytes());
    if let Some(g) = group {
        put_ext(&mut e, ext::KEY_SHARE, &g.to_be_bytes());
    }
    if let Some(c) = cookie {
        let mut v = Vec::new();
        put_vec16(&mut v, c);
        put_ext(&mut e, ext::COOKIE, &v);
    }
    if ech {
        put_ext(&mut e, ext::ECH, &[0u8; 8]);
    }
    server_hello_body(&HRR_RANDOM, session_id_echo, alg, &e)
}

/// What a client learns from the first server message.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerHelloMsg {
    /// A real ServerHello: the server's share for `group` and the selected suite.
    Hello { group: u16, share: Vec<u8>, alg: Alg, psk: Option<u16> },
    /// A HelloRetryRequest: send a new ClientHello with a share for `group` (when present) and `cookie` (when present).
    Retry { alg: Alg, group: Option<u16>, cookie: Option<Vec<u8>> },
}

/// What the client offered, so that anything else in the reply can be rejected (RFC 8446 section 4.2).
pub struct Offer<'a> {
    pub session_id: &'a [u8],
    pub suites: &'a [Alg],
    /// supported_groups as sent.
    pub groups: &'a [u16],
    /// The groups for which a key_share entry was sent in THIS ClientHello.
    pub shared_groups: &'a [u16],
    /// A HelloRetryRequest is acceptable only in reply to the first ClientHello.
    pub allow_retry: bool,
    /// After a HelloRetryRequest the server must keep the suite it chose there.
    pub required_suite: Option<Alg>,
    /// How many PSK identities this ClientHello offered (0: a pre_shared_key in the reply is an error).
    pub psk_identities: usize,
    /// psk_ke was offered: a ServerHello may then answer with a PSK and no key_share (RFC 8446 section 4.2.9).
    pub psk_ke: bool,
    /// An encrypted_client_hello extension was offered: a HelloRetryRequest may carry the server's acceptance signal.
    pub ech: bool,
}

/// Parses a ServerHello or HelloRetryRequest BODY against what was offered.
pub fn parse_server_hello_msg(body: &[u8], offer: &Offer<'_>) -> Result<ServerHelloMsg, HsError> {
    let mut r = Rd(body);
    if r.u16()? != TLS12 {
        return err(alert::ILLEGAL_PARAMETER, "ServerHello legacy_version is not 0x0303");
    }
    let random = r.take(32)?;
    let is_retry = random == HRR_RANDOM;
    if is_retry && !offer.allow_retry {
        return err(alert::UNEXPECTED_MESSAGE, "a second HelloRetryRequest");
    }
    if !is_retry && (random[24..] == DOWNGRADE_TLS12 || random[24..] == DOWNGRADE_TLS11) {
        return err(alert::ILLEGAL_PARAMETER, "downgrade sentinel in ServerHello.random");
    }
    if r.vec8()? != offer.session_id {
        return err(alert::ILLEGAL_PARAMETER, "legacy_session_id_echo mismatch");
    }
    let alg = match alg_from_suite(r.u16()?) {
        Some(a) if offer.suites.contains(&a) => a,
        _ => return err(alert::ILLEGAL_PARAMETER, "server chose a cipher suite that was not offered"),
    };
    if offer.required_suite.is_some_and(|s| s != alg) {
        return err(alert::ILLEGAL_PARAMETER, "server changed the cipher suite after HelloRetryRequest");
    }
    if r.u8()? != 0 {
        return err(alert::ILLEGAL_PARAMETER, "non-null compression selected");
    }
    let ext_block = r.vec16()?;
    r.done()?;
    let exts = parse_extensions(ext_block)?;
    for (ty, _) in &exts {
        let allowed = *ty == ext::SUPPORTED_VERSIONS
            || *ty == ext::KEY_SHARE
            || (is_retry && *ty == ext::COOKIE)
            || (is_retry && offer.ech && *ty == ext::ECH)
            || (!is_retry && *ty == ext::PRE_SHARED_KEY && offer.psk_identities > 0);
        if !allowed {
            return err(alert::UNSUPPORTED_EXTENSION, "ServerHello carries an extension that was not offered");
        }
    }
    match find(&exts, ext::SUPPORTED_VERSIONS) {
        Some(v) if v == TLS13.to_be_bytes() => {}
        Some(_) => return err(alert::ILLEGAL_PARAMETER, "server selected a version other than TLS 1.3"),
        None => return err(alert::MISSING_EXTENSION, "supported_versions missing from ServerHello"),
    }
    if is_retry {
        let group = match find(&exts, ext::KEY_SHARE) {
            Some(d) => {
                let arr: [u8; 2] = d.try_into().map_err(|_| HsError {
                    alert: alert::DECODE_ERROR,
                    reason: "HelloRetryRequest key_share is not a single group",
                })?;
                let g = u16::from_be_bytes(arr);
                if !offer.groups.contains(&g) {
                    return err(alert::ILLEGAL_PARAMETER, "HelloRetryRequest names a group that was not offered");
                }
                if offer.shared_groups.contains(&g) {
                    return err(alert::ILLEGAL_PARAMETER, "HelloRetryRequest asks for a group the client already sent");
                }
                Some(g)
            }
            None => None,
        };
        let cookie = match find(&exts, ext::COOKIE) {
            Some(d) => {
                let mut cr = Rd(d);
                let c = cr.vec16()?;
                cr.done()?;
                if c.is_empty() {
                    return err(alert::DECODE_ERROR, "empty cookie");
                }
                Some(c.to_vec())
            }
            None => None,
        };
        // RFC 8446 section 4.1.4: a HelloRetryRequest that would change nothing must be rejected
        if group.is_none() && cookie.is_none() {
            return err(alert::ILLEGAL_PARAMETER, "HelloRetryRequest does not change the ClientHello");
        }
        return Ok(ServerHelloMsg::Retry { alg, group, cookie });
    }
    // psk_ke: no key_share, only a PSK (group 0 and an empty share stand for "no key exchange")
    let (group, key): (u16, &[u8]) = match find(&exts, ext::KEY_SHARE) {
        None if offer.psk_ke && find(&exts, ext::PRE_SHARED_KEY).is_some() => (0, &[]),
        None => return err(alert::MISSING_EXTENSION, "key_share missing from ServerHello"),
        Some(ks) => {
            let mut kr = Rd(ks);
            let group = kr.u16()?;
            if !offer.shared_groups.contains(&group) {
                return err(alert::ILLEGAL_PARAMETER, "server key_share is for a group that was not offered");
            }
            let key = kr.vec16()?;
            kr.done()?;
            if let Some(g) = super::kx::Group::from_code(group) {
                if key.len() != g.server_share_len() {
                    return err(alert::ILLEGAL_PARAMETER, "server key share has the wrong length for its group");
                }
            }
            (group, key)
        }
    };
    let psk = match find(&exts, ext::PRE_SHARED_KEY) {
        Some(d) => {
            let arr: [u8; 2] = d.try_into().map_err(|_| HsError {
                alert: alert::DECODE_ERROR,
                reason: "ServerHello pre_shared_key is not a single identity index",
            })?;
            let i = u16::from_be_bytes(arr);
            if usize::from(i) >= offer.psk_identities {
                return err(alert::ILLEGAL_PARAMETER, "server selected a PSK identity that was not offered");
            }
            Some(i)
        }
        None => None,
    };
    Ok(ServerHelloMsg::Hello { group, share: key.to_vec(), alg, psk })
}

/// X25519-only helper kept for callers that offered exactly the pinned-key profile (ChaCha20-Poly1305 and
/// AES-128-GCM, X25519): returns the server's X25519 share. A HelloRetryRequest is an error here.
pub fn parse_server_hello(
    body: &[u8],
    offered_session_id: &[u8],
) -> Result<([u8; 32], Alg), HsError> {
    let offer = Offer {
        session_id: offered_session_id,
        suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm],
        groups: &[GROUP_X25519],
        shared_groups: &[GROUP_X25519],
        allow_retry: false,
        required_suite: None,
        psk_identities: 0,
        psk_ke: false,
        ech: false,
    };
    match parse_server_hello_msg(body, &offer) {
        Ok(ServerHelloMsg::Hello { share, alg, .. }) => {
            let share: [u8; 32] = share.try_into().map_err(|_| HsError {
                alert: alert::ILLEGAL_PARAMETER,
                reason: "server x25519 share is not 32 bytes",
            })?;
            Ok((share, alg))
        }
        Ok(ServerHelloMsg::Retry { .. }) => err(alert::HANDSHAKE_FAILURE, "HelloRetryRequest is not supported by this helper"),
        Err(e) if e.alert == alert::UNEXPECTED_MESSAGE && e.reason.contains("HelloRetryRequest") => {
            err(alert::HANDSHAKE_FAILURE, "HelloRetryRequest is not supported by this helper")
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------------
// EncryptedExtensions, Certificate, CertificateVerify, Finished
// ---------------------------------------------------------------------------------------------

pub fn encrypted_extensions() -> Vec<u8> {
    message(msg::ENCRYPTED_EXTENSIONS, &[0, 0])
}

/// EncryptedExtensions carrying an empty `server_name` (acknowledging that the name guided the choice of
/// certificate, RFC 6066 section 3) and/or the selected ALPN protocol (RFC 7301 section 3.1).
pub fn encrypted_extensions_with(sni_ack: bool, alpn: Option<&[u8]>) -> Vec<u8> {
    encrypted_extensions_early(sni_ack, alpn, false)
}

/// As `encrypted_extensions_with`; `early_data` accepts the client's 0-RTT data (an empty extension).
pub fn encrypted_extensions_early(sni_ack: bool, alpn: Option<&[u8]>, early_data: bool) -> Vec<u8> {
    encrypted_extensions_retry(sni_ack, alpn, early_data, None)
}

/// As `encrypted_extensions_early`; `retry_configs` (an ECHConfigList) is sent in an encrypted_client_hello extension to a client
/// whose ECH was not accepted.
pub fn encrypted_extensions_retry(sni_ack: bool, alpn: Option<&[u8]>, early_data: bool, retry_configs: Option<&[u8]>) -> Vec<u8> {
    let mut e = Vec::new();
    if let Some(list) = retry_configs {
        put_ext(&mut e, ext::ECH, list);
    }
    if early_data {
        put_ext(&mut e, ext::EARLY_DATA, &[]);
    }
    if sni_ack {
        put_ext(&mut e, ext::SERVER_NAME, &[]);
    }
    if let Some(proto) = alpn {
        let mut names = Vec::new();
        put_vec8(&mut names, proto);
        let mut list = Vec::new();
        put_vec16(&mut list, &names);
        put_ext(&mut e, ext::ALPN, &list);
    }
    let mut b = Vec::new();
    put_vec16(&mut b, &e);
    message(msg::ENCRYPTED_EXTENSIONS, &b)
}

/// Like `parse_encrypted_extensions`, and also returns the ALPN protocol the server selected. The server
/// may only select, as exactly one name, a protocol in `offered`; with nothing offered any ALPN is unsolicited.
pub fn parse_encrypted_extensions_alpn(
    body: &[u8],
    offered: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, HsError> {
    parse_encrypted_extensions_ech(body, offered, false, false).map(|(a, _, _)| a)
}

/// As `parse_encrypted_extensions_alpn`; when `ech_offered`, an encrypted_client_hello extension is allowed and its
/// `retry_configs` (an ECHConfigList) are returned.
pub fn parse_encrypted_extensions_ech(
    body: &[u8],
    offered: &[Vec<u8>],
    ech_offered: bool,
    early_offered: bool,
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>, bool), HsError> {
    let mut retry = None;
    let mut early = false;
    let mut r = Rd(body);
    let block = r.vec16()?;
    r.done()?;
    let mut selected = None;
    for (ty, data) in parse_extensions(block)? {
        match ty {
            ext::SERVER_NAME if data.is_empty() => {}
            ext::SERVER_NAME => {
                return err(
                    alert::DECODE_ERROR,
                    "server_name in EncryptedExtensions must be empty",
                )
            }
            ext::SUPPORTED_GROUPS => {}
            ext::ALPN if !offered.is_empty() => {
                let mut d = Rd(data);
                let list = d.vec16()?;
                d.done()?;
                let mut lr = Rd(list);
                let name = lr.vec8()?;
                lr.done()?; // exactly one protocol
                if !offered.iter().any(|o| o == name) {
                    return err(
                        alert::ILLEGAL_PARAMETER,
                        "server selected an ALPN protocol that was not offered",
                    );
                }
                selected = Some(name.to_vec());
            }
            ext::EARLY_DATA if early_offered && data.is_empty() && !early => early = true,
            ext::EARLY_DATA if early_offered => return err(alert::ILLEGAL_PARAMETER, "malformed early_data in EncryptedExtensions"),
            ext::ECH if ech_offered => {
                if retry.is_some() {
                    return err(alert::ILLEGAL_PARAMETER, "duplicate encrypted_client_hello");
                }
                retry = Some(data.to_vec());
            }
            _ => {
                return err(
                    alert::UNSUPPORTED_EXTENSION,
                    "extension not offered or not allowed in EncryptedExtensions",
                )
            }
        }
    }
    Ok((selected, retry, early))
}

/// Accepts only extensions the client offered and that are legal here (server_name, supported_groups).
pub fn parse_encrypted_extensions(body: &[u8]) -> Result<(), HsError> {
    let mut r = Rd(body);
    let block = r.vec16()?;
    r.done()?;
    for (ty, data) in parse_extensions(block)? {
        match ty {
            ext::SERVER_NAME if data.is_empty() => {}
            ext::SERVER_NAME => {
                return err(
                    alert::DECODE_ERROR,
                    "server_name in EncryptedExtensions must be empty",
                )
            }
            ext::SUPPORTED_GROUPS => {}
            _ => {
                return err(
                    alert::UNSUPPORTED_EXTENSION,
                    "extension not offered or not allowed in EncryptedExtensions",
                )
            }
        }
    }
    Ok(())
}

/// A server Certificate carrying the whole chain, leaf first.
pub fn certificate_chain(chain: &[&[u8]]) -> Vec<u8> {
    certificate_chain_ctx(&[], chain)
}

/// A Certificate that echoes a `certificate_request_context` (the answer to a post-handshake CertificateRequest).
pub fn certificate_chain_ctx(context: &[u8], chain: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for cert_der in chain {
        put_vec24(&mut list, cert_der);
        put_vec16(&mut list, &[]); // no per-certificate extensions
    }
    let mut b = Vec::new();
    put_vec8(&mut b, context);
    put_vec24(&mut b, &list);
    message(msg::CERTIFICATE, &b)
}

/// Like `certificate_chain`, with a stapled OCSP response in the leaf's entry (RFC 8446 section 4.4.2.1).
pub fn certificate_chain_status(chain: &[&[u8]], ocsp: Option<&[u8]>) -> Vec<u8> {
    certificate_chain_dc(chain, ocsp, None)
}

/// Like `certificate_chain_status`, plus a delegated credential (RFC 9345, the encoded `DelegatedCredential`) in the leaf's entry.
pub fn certificate_chain_dc(chain: &[&[u8]], ocsp: Option<&[u8]>, dc: Option<&[u8]>) -> Vec<u8> {
    let mut list = Vec::new();
    for (i, cert_der) in chain.iter().enumerate() {
        put_vec24(&mut list, cert_der);
        let mut exts = Vec::new();
        if let (0, Some(resp)) = (i, ocsp) {
            let mut body = vec![1]; // status_type: ocsp
            put_vec24(&mut body, resp);
            put_ext(&mut exts, ext::STATUS_REQUEST, &body);
        }
        if let (0, Some(d)) = (i, dc) {
            put_ext(&mut exts, ext::DELEGATED_CREDENTIAL, d);
        }
        put_vec16(&mut list, &exts);
    }
    let mut b = vec![0]; // empty certificate_request_context
    put_vec24(&mut b, &list);
    message(msg::CERTIFICATE, &b)
}

pub fn certificate(cert_der: &[u8]) -> Vec<u8> {
    let mut list = Vec::new();
    put_vec24(&mut list, cert_der);
    put_vec16(&mut list, &[]); // no per-certificate extensions
    let mut b = vec![0]; // empty certificate_request_context
    put_vec24(&mut b, &list);
    message(msg::CERTIFICATE, &b)
}

/// RFC 8446 section 4.4.2: Certificate entry extensions answer extensions the client offered (status_request,
/// signed_certificate_timestamp). This client offers neither, so any extension there is unsolicited
/// (section 4.2: an unsolicited extension is an unsupported_extension error).
fn no_certificate_extensions(block: &[u8]) -> Result<(), HsError> {
    if !parse_extensions(block)?.is_empty() {
        return err(alert::UNSUPPORTED_EXTENSION, "unsolicited extension in a Certificate entry");
    }
    Ok(())
}

/// Returns the DER of the first (leaf) certificate; later entries are structurally validated and ignored.
/// zlib, the only certificate compression algorithm this crate implements (RFC 8879 section 3).
pub const CERT_COMP_ZLIB: u16 = 1;

/// The body of a compress_certificate extension: a non-empty list of u16 algorithm codes with a one-byte length prefix.
pub fn parse_cert_comp_algs(d: &[u8]) -> Result<Vec<u16>, HsError> {
    if d.is_empty() || d[0] as usize != d.len() - 1 || d.len() < 3 || d.len() % 2 != 1 {
        return err(alert::DECODE_ERROR, "malformed compress_certificate");
    }
    u16_list(&d[1..])
}

/// The body of a ClientHello delegated_credential extension (RFC 9345 section 4.1.1): a `SignatureScheme` list with a two-byte length, never empty.
pub fn parse_dc_algs(d: &[u8]) -> Result<Vec<u16>, HsError> {
    if d.len() < 4 || d.len() % 2 != 0 || u16::from_be_bytes([d[0], d[1]]) as usize != d.len() - 2 {
        return err(alert::DECODE_ERROR, "malformed delegated_credential");
    }
    u16_list(&d[2..])
}

/// A CompressedCertificate message (RFC 8879 section 4) holding `certificate_msg_body` (the Certificate body, without handshake
/// header) compressed with zlib.
pub fn compressed_certificate(certificate_msg_body: &[u8]) -> Vec<u8> {
    let c = super::deflate::compress_zlib(certificate_msg_body);
    let mut b = Vec::new();
    put_u16(&mut b, CERT_COMP_ZLIB);
    b.extend_from_slice(&(certificate_msg_body.len() as u32).to_be_bytes()[1..]);
    put_vec24(&mut b, &c);
    message(msg::COMPRESSED_CERTIFICATE, &b)
}

/// Decodes the body of a CompressedCertificate and returns the Certificate body. Refuses an algorithm that was not offered,
/// an announced length of 0 or above `MAX_HANDSHAKE_BODY` (so nothing larger than a Certificate we would accept is ever
/// produced), a stream that does not decompress to exactly the announced length, and trailing bytes.
pub fn decompress_certificate(body: &[u8], offered_zlib: bool) -> Result<Vec<u8>, HsError> {
    if body.len() < 8 {
        return err(alert::DECODE_ERROR, "truncated CompressedCertificate");
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let ulen = (body[2] as usize) << 16 | (body[3] as usize) << 8 | body[4] as usize;
    let clen = (body[5] as usize) << 16 | (body[6] as usize) << 8 | body[7] as usize;
    if body.len() != 8 + clen {
        return err(alert::DECODE_ERROR, "CompressedCertificate length mismatch");
    }
    if alg != CERT_COMP_ZLIB || !offered_zlib {
        // RFC 8879 section 4: an algorithm that was not offered is illegal_parameter
        return err(alert::ILLEGAL_PARAMETER, "certificate compression algorithm not offered");
    }
    if ulen == 0 || ulen > MAX_HANDSHAKE_BODY {
        return err(alert::BAD_CERTIFICATE, "unreasonable uncompressed_length");
    }
    match super::inflate::inflate_zlib(&body[8..], ulen) {
        Ok(v) if v.len() == ulen => Ok(v),
        _ => err(alert::BAD_CERTIFICATE, "the compressed certificate does not decompress to the announced length"),
    }
}

pub fn parse_certificate(body: &[u8]) -> Result<Vec<u8>, HsError> {
    let mut r = Rd(body);
    if !r.vec8()?.is_empty() {
        return err(
            alert::ILLEGAL_PARAMETER,
            "non-empty certificate_request_context in a server Certificate",
        );
    }
    let list = r.vec24()?;
    r.done()?;
    let mut lr = Rd(list);
    let mut first: Option<Vec<u8>> = None;
    while !lr.is_empty() {
        let cert = lr.vec24()?;
        if cert.is_empty() {
            return err(alert::DECODE_ERROR, "empty certificate");
        }
        no_certificate_extensions(lr.vec16()?)?;
        if first.is_none() {
            first = Some(cert.to_vec());
        }
    }
    first.ok_or(HsError {
        alert: alert::BAD_CERTIFICATE,
        reason: "empty certificate list",
    })
}

/// Every certificate of a server Certificate message, leaf first (DER). Per-certificate extensions are
/// structurally validated and ignored. Use this when the chain is to be verified; `parse_certificate`
/// is the pinned-key form that keeps only the leaf.
pub fn parse_certificate_chain(body: &[u8]) -> Result<Vec<Vec<u8>>, HsError> {
    parse_certificate_chain_status(body, false).map(|(c, _)| c)
}

/// The server's chain and, when `ocsp_offered`, the OCSP response stapled in the leaf's entry. Entry extensions
/// other than a status_request that was offered are unsolicited (RFC 8446 section 4.4.2); status_request on a later
/// entry is accepted and ignored.
pub fn parse_certificate_chain_status(body: &[u8], ocsp_offered: bool) -> Result<(Vec<Vec<u8>>, Option<Vec<u8>>), HsError> {
    let (chain, staple, _) = parse_certificate_chain_dc(body, ocsp_offered, false)?;
    Ok((chain, staple))
}

/// Like `parse_certificate_chain_status`; with `dc_offered` the leaf's entry may also carry a delegated_credential extension (RFC 9345),
/// returned undecoded. On any other entry, or when not offered, it is an unsolicited extension.
pub fn parse_certificate_chain_dc(body: &[u8], ocsp_offered: bool, dc_offered: bool) -> Result<(Vec<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>), HsError> {
    let mut r = Rd(body);
    if !r.vec8()?.is_empty() {
        return err(
            alert::ILLEGAL_PARAMETER,
            "non-empty certificate_request_context in a server Certificate",
        );
    }
    let list = r.vec24()?;
    r.done()?;
    let mut lr = Rd(list);
    let mut chain = Vec::new();
    let mut staple = None;
    let mut dc: Option<Vec<u8>> = None;
    while !lr.is_empty() {
        let cert = lr.vec24()?;
        if cert.is_empty() {
            return err(alert::DECODE_ERROR, "empty certificate");
        }
        for (ty, data) in parse_extensions(lr.vec16()?)? {
            if ty == ext::DELEGATED_CREDENTIAL && dc_offered && chain.is_empty() {
                if dc.is_some() || data.is_empty() {
                    return err(alert::ILLEGAL_PARAMETER, "bad delegated_credential in a Certificate entry");
                }
                dc = Some(data.to_vec());
                continue;
            }
            if ty != ext::STATUS_REQUEST || !ocsp_offered {
                return err(alert::UNSUPPORTED_EXTENSION, "unsolicited extension in a Certificate entry");
            }
            let mut sr = Rd(data);
            if sr.u8()? != 1 {
                return err(alert::ILLEGAL_PARAMETER, "status_request with an unknown status type");
            }
            let resp = sr.vec24()?;
            sr.done()?;
            if resp.is_empty() {
                return err(alert::DECODE_ERROR, "empty OCSP response");
            }
            if chain.is_empty() {
                staple = Some(resp.to_vec());
            }
        }
        chain.push(cert.to_vec());
    }
    if chain.is_empty() {
        return err(alert::BAD_CERTIFICATE, "empty certificate list");
    }
    Ok((chain, staple, dc))
}

/// CertificateVerify of any scheme: (SignatureScheme, signature). The caller must check that the
/// scheme was offered (`check_offered_scheme`) and verify the signature.
pub fn parse_certificate_verify_any(body: &[u8]) -> Result<(u16, Vec<u8>), HsError> {
    let mut r = Rd(body);
    let scheme = r.u16()?;
    let sig = r.vec16()?.to_vec();
    r.done()?;
    if sig.is_empty() {
        return err(alert::DECODE_ERROR, "empty CertificateVerify signature");
    }
    Ok((scheme, sig))
}

/// A server must sign with one of the schemes in our `signature_algorithms` (RFC 8446 section 4.4.3).
pub fn check_offered_scheme(scheme: u16, offered: &[u16]) -> Result<(), HsError> {
    if offered.contains(&scheme) {
        Ok(())
    } else {
        err(
            alert::ILLEGAL_PARAMETER,
            "CertificateVerify uses a signature scheme that was not offered",
        )
    }
}

/// CertificateVerify for any signature scheme.
pub fn certificate_verify_any(scheme: u16, signature: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    put_u16(&mut b, scheme);
    put_vec16(&mut b, signature);
    message(msg::CERTIFICATE_VERIFY, &b)
}

/// The first scheme in the server's preference order that the client offered (RFC 8446 section 4.2.3).
pub fn select_signature_scheme(server: &[u16], client: &[u16]) -> Option<u16> {
    server.iter().copied().find(|s| client.contains(s))
}

pub fn certificate_verify(signature: &[u8; 64]) -> Vec<u8> {
    let mut b = Vec::new();
    put_u16(&mut b, SIG_ED25519);
    put_vec16(&mut b, signature);
    message(msg::CERTIFICATE_VERIFY, &b)
}

pub fn parse_certificate_verify(body: &[u8]) -> Result<[u8; 64], HsError> {
    let mut r = Rd(body);
    if r.u16()? != SIG_ED25519 {
        return err(
            alert::ILLEGAL_PARAMETER,
            "CertificateVerify uses a signature scheme that was not offered",
        );
    }
    let sig = r.vec16()?;
    r.done()?;
    sig.try_into().map_err(|_| HsError {
        alert: alert::DECODE_ERROR,
        reason: "Ed25519 signature is not 64 bytes",
    })
}

/// The exact bytes the server signs (RFC 8446 section 4.4.3): 64 spaces, context string, 0x00, transcript hash.
pub fn server_cert_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut c = vec![0x20u8; 64];
    c.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    c.push(0);
    c.extend_from_slice(transcript_hash);
    c
}

/// The bytes a TLS client signs in its CertificateVerify (RFC 8446 section 4.4.3): like the server's, with the
/// context string "TLS 1.3, client CertificateVerify" and the hash of the transcript up to and including
/// the client's Certificate.
pub fn client_cert_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut c = vec![0x20u8; 64];
    c.extend_from_slice(b"TLS 1.3, client CertificateVerify");
    c.push(0);
    c.extend_from_slice(transcript_hash);
    c
}

/// A handshake CertificateRequest (RFC 8446 section 4.3.2): empty request context, the schemes the server
/// can verify (`signature_algorithms`, mandatory), optionally the ones it accepts on certificates in the
/// chain, and optionally the DER subject names of the CAs it trusts (a hint, left out when it would not fit).
pub fn certificate_request(
    sig_algs: &[u16],
    sig_algs_cert: Option<&[u16]>,
    authorities: &[&[u8]],
) -> Vec<u8> {
    certificate_request_ctx(&[], sig_algs, sig_algs_cert, authorities)
}

/// A CertificateRequest with a `certificate_request_context`: empty in the handshake, non-empty and unique for a post-handshake request
/// (RFC 8446 section 4.6.2), which the client echoes in its Certificate.
pub fn certificate_request_ctx(
    context: &[u8],
    sig_algs: &[u16],
    sig_algs_cert: Option<&[u16]>,
    authorities: &[&[u8]],
) -> Vec<u8> {
    certificate_request_full(context, sig_algs, sig_algs_cert, authorities, false)
}

/// A handshake CertificateRequest that, with `accept_zlib`, also carries a compress_certificate extension (RFC 8879 section 4.1):
/// the server will take a zlib CompressedCertificate from the client.
pub fn certificate_request_compressible(
    sig_algs: &[u16],
    sig_algs_cert: Option<&[u16]>,
    authorities: &[&[u8]],
    accept_zlib: bool,
) -> Vec<u8> {
    certificate_request_full(&[], sig_algs, sig_algs_cert, authorities, accept_zlib)
}

fn certificate_request_full(
    context: &[u8],
    sig_algs: &[u16],
    sig_algs_cert: Option<&[u16]>,
    authorities: &[&[u8]],
    accept_zlib: bool,
) -> Vec<u8> {
    let mut e = Vec::new();
    if accept_zlib {
        put_ext(&mut e, ext::COMPRESS_CERTIFICATE, &[2, 0, CERT_COMP_ZLIB as u8]);
    }
    put_ext(
        &mut e,
        ext::SIGNATURE_ALGORITHMS,
        &sig_scheme_list(sig_algs),
    );
    if let Some(cert_algs) = sig_algs_cert {
        put_ext(
            &mut e,
            ext::SIGNATURE_ALGORITHMS_CERT,
            &sig_scheme_list(cert_algs),
        );
    }
    let mut names = Vec::new();
    for dn in authorities {
        put_vec16(&mut names, dn);
    }
    if !names.is_empty() && names.len() <= 0xff00 {
        let mut list = Vec::new();
        put_vec16(&mut list, &names);
        put_ext(&mut e, ext::CERTIFICATE_AUTHORITIES, &list);
    }
    let mut b = Vec::new();
    put_vec8(&mut b, context);
    put_vec16(&mut b, &e);
    message(msg::CERTIFICATE_REQUEST, &b)
}

/// What a server asks of a client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRequest {
    /// Schemes the server can verify in the client's CertificateVerify.
    pub sig_algs: Vec<u16>,
    /// Schemes the server accepts on certificates in the client's chain, if it said.
    pub sig_algs_cert: Option<Vec<u16>>,
    /// DER subject names of the CAs the server trusts (a hint; empty when absent).
    pub authorities: Vec<Vec<u8>>,
    /// Certificate compression algorithms the server accepts for the client's Certificate (RFC 8879 section 4.1; empty when absent).
    pub cert_comp: Vec<u16>,
}

fn parse_scheme_list(data: &[u8]) -> Result<Vec<u16>, HsError> {
    let mut r = Rd(data);
    let list = u16_list(r.vec16()?)?;
    r.done()?;
    if list.is_empty() {
        return err(alert::DECODE_ERROR, "empty signature scheme list");
    }
    Ok(list)
}

pub fn parse_certificate_request(body: &[u8]) -> Result<CertRequest, HsError> {
    let (ctx, req) = parse_certificate_request_ctx(body)?;
    if !ctx.is_empty() {
        return err(
            alert::ILLEGAL_PARAMETER,
            "non-empty certificate_request_context in a handshake CertificateRequest",
        );
    }
    Ok(req)
}

/// A CertificateRequest with its `certificate_request_context` (empty in the handshake; non-empty after it).
pub fn parse_certificate_request_ctx(body: &[u8]) -> Result<(Vec<u8>, CertRequest), HsError> {
    let mut r = Rd(body);
    let ctx = r.vec8()?.to_vec();
    let block = r.vec16()?;
    r.done()?;
    let exts = parse_extensions(block)?;
    let Some(sigs) = find(&exts, ext::SIGNATURE_ALGORITHMS) else {
        return err(
            alert::MISSING_EXTENSION,
            "CertificateRequest without signature_algorithms",
        );
    };
    let sig_algs = parse_scheme_list(sigs)?;
    let sig_algs_cert = match find(&exts, ext::SIGNATURE_ALGORITHMS_CERT) {
        Some(d) => Some(parse_scheme_list(d)?),
        None => None,
    };
    let mut authorities = Vec::new();
    if let Some(d) = find(&exts, ext::CERTIFICATE_AUTHORITIES) {
        let mut ar = Rd(d);
        let list = ar.vec16()?;
        ar.done()?;
        let mut lr = Rd(list);
        while !lr.is_empty() {
            let dn = lr.vec16()?;
            if dn.is_empty() {
                return err(alert::DECODE_ERROR, "empty distinguished name");
            }
            authorities.push(dn.to_vec());
        }
        if authorities.is_empty() {
            return err(alert::DECODE_ERROR, "empty certificate_authorities");
        }
    }
    let cert_comp = match find(&exts, ext::COMPRESS_CERTIFICATE) {
        Some(d) => parse_cert_comp_algs(d)?,
        None => Vec::new(),
    };
    Ok((
        ctx,
        CertRequest {
            sig_algs,
            sig_algs_cert,
            authorities,
            cert_comp,
        },
    ))
}

/// The Certificate message a client answers a CertificateRequest with: the chain it offers (leaf first),
/// DER. An EMPTY list is legal and means "I have no suitable certificate"; no CertificateVerify follows it.
pub fn parse_client_certificate(body: &[u8]) -> Result<Vec<Vec<u8>>, HsError> {
    parse_client_certificate_ctx(body, &[])
}

/// Like `parse_client_certificate`, for an answer to a request that had this `certificate_request_context`.
pub fn parse_client_certificate_ctx(body: &[u8], context: &[u8]) -> Result<Vec<Vec<u8>>, HsError> {
    let mut r = Rd(body);
    if r.vec8()? != context {
        return err(
            alert::ILLEGAL_PARAMETER,
            "client Certificate does not echo the certificate_request_context",
        );
    }
    let list = r.vec24()?;
    r.done()?;
    let mut lr = Rd(list);
    let mut chain = Vec::new();
    while !lr.is_empty() {
        let cert = lr.vec24()?;
        if cert.is_empty() {
            return err(alert::DECODE_ERROR, "empty certificate");
        }
        parse_extensions(lr.vec16()?)?;
        chain.push(cert.to_vec());
    }
    Ok(chain)
}

pub fn finished(verify_data: &[u8]) -> Vec<u8> {
    message(msg::FINISHED, verify_data)
}

/// `hash_len` is the output length of the negotiated suite's hash (32 or 48): anything else is a decoding error.
pub fn parse_finished(body: &[u8], hash_len: usize) -> Result<&[u8], HsError> {
    if body.len() != hash_len {
        return err(alert::DECODE_ERROR, "Finished has the wrong length for the negotiated hash");
    }
    Ok(body)
}

/// NewSessionTicket (RFC 8446 section 4.6.1) without extensions (no early_data).
/// EndOfEarlyData (RFC 8446 section 4.5): sent under the early traffic key to end the 0-RTT data.
pub fn end_of_early_data() -> Vec<u8> {
    message(msg::END_OF_EARLY_DATA, &[])
}

pub fn new_session_ticket(lifetime: u32, age_add: u32, nonce: &[u8], ticket: &[u8]) -> Vec<u8> {
    new_session_ticket_early(lifetime, age_add, nonce, ticket, 0)
}

/// As `new_session_ticket`, with an `early_data` extension carrying `max_early` (RFC 8446 section 4.6.1) when it is not 0.
pub fn new_session_ticket_early(lifetime: u32, age_add: u32, nonce: &[u8], ticket: &[u8], max_early: u32) -> Vec<u8> {
    assert!(nonce.len() <= 255 && !ticket.is_empty() && ticket.len() <= 0xffff);
    let mut b = Vec::new();
    b.extend_from_slice(&lifetime.to_be_bytes());
    b.extend_from_slice(&age_add.to_be_bytes());
    put_vec8(&mut b, nonce);
    put_vec16(&mut b, ticket);
    let mut e = Vec::new();
    if max_early > 0 {
        put_ext(&mut e, ext::EARLY_DATA, &max_early.to_be_bytes());
    }
    put_vec16(&mut b, &e);
    message(msg::NEW_SESSION_TICKET, &b)
}

/// A parsed NewSessionTicket.
#[derive(Debug, PartialEq, Eq)]
pub struct NewSessionTicket {
    pub lifetime: u32,
    pub age_add: u32,
    pub nonce: Vec<u8>,
    pub ticket: Vec<u8>,
    /// `max_early_data_size` of the ticket's early_data extension (0 = none).
    pub max_early: u32,
}

/// Longest ticket lifetime a client may accept: seven days (RFC 8446 section 4.6.1).
pub const MAX_TICKET_LIFETIME: u32 = 604_800;

pub fn parse_new_session_ticket(body: &[u8]) -> Result<NewSessionTicket, HsError> {
    let mut r = Rd(body);
    let lt = r.take(4)?;
    let aa = r.take(4)?;
    let lifetime = u32::from_be_bytes([lt[0], lt[1], lt[2], lt[3]]);
    let age_add = u32::from_be_bytes([aa[0], aa[1], aa[2], aa[3]]);
    let nonce = r.vec8()?.to_vec();
    let ticket = r.vec16()?.to_vec();
    let exts = r.vec16()?;
    r.done()?;
    let mut max_early = 0;
    let mut seen_early = false;
    for (ty, data) in parse_extensions(exts)? {
        if ty == ext::EARLY_DATA {
            if std::mem::replace(&mut seen_early, true) {
                return err(alert::ILLEGAL_PARAMETER, "duplicate early_data in NewSessionTicket");
            }
            let a: [u8; 4] = data.try_into().map_err(|_| HsError { alert: alert::DECODE_ERROR, reason: "early_data in NewSessionTicket is not a 32-bit size" })?;
            max_early = u32::from_be_bytes(a);
        }
    }
    if ticket.is_empty() {
        return err(alert::DECODE_ERROR, "empty ticket");
    }
    if lifetime > MAX_TICKET_LIFETIME {
        return err(alert::ILLEGAL_PARAMETER, "ticket lifetime above seven days");
    }
    Ok(NewSessionTicket { lifetime, age_add, nonce, ticket, max_early })
}

pub fn parse_key_update(body: &[u8]) -> Result<bool, HsError> {
    // RFC 8446 section 4.6.3: a request_update value other than 0 and 1 is illegal_parameter; a body that is not exactly one byte is a
    // message that cannot be decoded (section 6: decode_error). tlsfuzzer test-tls13-keyupdate.py "empty KeyUpdate message" / "large KeyUpdate message".
    match body {
        [0] => Ok(false),
        [1] => Ok(true),
        [_] => err(alert::ILLEGAL_PARAMETER, "bad KeyUpdate request_update"),
        _ => err(alert::DECODE_ERROR, "KeyUpdate body is not one byte"),
    }
}

// ---------------------------------------------------------------------------------------------
// reassembly of handshake messages from records
// ---------------------------------------------------------------------------------------------

/// Collects handshake-record payloads and yields whole messages (raw bytes, header included).
#[derive(Default)]
pub struct HsBuf {
    data: Vec<u8>,
}

impl HsBuf {
    pub fn new() -> Self {
        HsBuf { data: Vec::new() }
    }
    pub fn push(&mut self, fragment: &[u8]) {
        self.data.extend_from_slice(fragment);
    }
    /// True when no partial message is buffered. Must hold whenever the record protection changes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
    /// The next complete message, or None if more bytes are needed.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, HsError> {
        if self.data.len() < 4 {
            return Ok(None);
        }
        let len =
            (self.data[1] as usize) << 16 | (self.data[2] as usize) << 8 | self.data[3] as usize;
        if len > MAX_HANDSHAKE_BODY {
            return err(alert::DECODE_ERROR, "handshake message too large");
        }
        if self.data.len() < 4 + len {
            return Ok(None);
        }
        let rest = self.data.split_off(4 + len);
        Ok(Some(std::mem::replace(&mut self.data, rest)))
    }
}

pub fn parse_alert(body: &[u8]) -> Result<(u8, u8), HsError> {
    match body {
        [level, desc] => Ok((*level, *desc)),
        // RFC 8446 section 5.4: an Alert record with zero-length content ends the connection with unexpected_message
        [] => err(alert::UNEXPECTED_MESSAGE, "empty alert record"),
        _ => err(alert::DECODE_ERROR, "malformed alert"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(m: &[u8]) -> &[u8] {
        let len = (m[1] as usize) << 16 | (m[2] as usize) << 8 | m[3] as usize;
        assert_eq!(m.len(), 4 + len);
        &m[4..]
    }

    fn ch() -> Vec<u8> {
        client_hello(&[7; 32], &[9; 32], &[5; 32], Some("host.example"))
    }

    #[test]
    fn client_hello_roundtrip() {
        for sni in [None, Some("a"), Some("host.example")] {
            for sid in [&[][..], &[1u8; 32][..], &[2u8; 5][..]] {
                let m = client_hello(&[7; 32], sid, &[5; 32], sni);
                assert_eq!(m[0], msg::CLIENT_HELLO);
                let p = parse_client_hello(body(&m)).unwrap();
                assert_eq!(
                    p,
                    ClientHello {
                        random: [7; 32],
                        session_id: sid.to_vec(),
                        suites: vec![SUITE_CHACHA20_POLY1305_SHA256, SUITE_AES_128_GCM_SHA256],
                        alg: Alg::ChaCha20Poly1305,
                        groups: vec![GROUP_X25519],
                        shares: vec![(GROUP_X25519, vec![5; 32])],
                        cookie: None,
                        sig_algs: vec![SIG_ED25519],
                        sig_algs_absent: false,
                        // "a" is a valid single-label name; the others carry what was sent
                        server_name: sni.map(str::to_string),
                        alpn: None,
                        psk: None,
                        psk_modes: vec![PSK_DHE_KE],
                        status_request: false,
                        early_data: false,
                        post_handshake_auth: false,
                        cert_comp: Vec::new(),
                        delegated_credential: Vec::new(),
                    }
                );
            }
        }
    }

    #[test]
    fn server_hello_roundtrip_and_strictness() {
        let m = server_hello(&[3; 32], &[9; 32], &[8; 32], Alg::ChaCha20Poly1305);
        assert_eq!(
            parse_server_hello(body(&m), &[9; 32]).unwrap(),
            ([8; 32], Alg::ChaCha20Poly1305)
        );
        // session id echo must match what was sent
        assert_eq!(
            parse_server_hello(body(&m), &[1; 32]).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        assert_eq!(
            parse_server_hello(body(&m), &[]).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
    }

    #[test]
    fn server_hello_rejections() {
        let good = server_hello(&[3; 32], &[9; 32], &[8; 32], Alg::ChaCha20Poly1305);
        let b = body(&good).to_vec();
        // HelloRetryRequest
        let mut hrr = b.clone();
        hrr[2..34].copy_from_slice(&HRR_RANDOM);
        assert_eq!(
            parse_server_hello(&hrr, &[9; 32]).unwrap_err().alert,
            alert::HANDSHAKE_FAILURE
        );
        // downgrade sentinel
        for s in [DOWNGRADE_TLS12, DOWNGRADE_TLS11] {
            let mut d = b.clone();
            d[2 + 24..2 + 32].copy_from_slice(&s);
            assert_eq!(
                parse_server_hello(&d, &[9; 32]).unwrap_err().alert,
                alert::ILLEGAL_PARAMETER
            );
        }
        // wrong legacy_version, wrong suite, compression
        let mut v = b.clone();
        v[1] = 2;
        assert!(parse_server_hello(&v, &[9; 32]).is_err());
        let suite_at = 2 + 32 + 1 + 32;
        let mut s = b.clone();
        s[suite_at + 1] = 0x02; // TLS_AES_256_GCM_SHA384: never offered
        assert_eq!(
            parse_server_hello(&s, &[9; 32]).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        // TLS_AES_128_GCM_SHA256 was offered, so a server may select it
        let mut aes = b.clone();
        aes[suite_at + 1] = 0x01;
        assert_eq!(
            parse_server_hello(&aes, &[9; 32]).unwrap().1,
            Alg::Aes128Gcm
        );
        let mut c = b.clone();
        c[suite_at + 2] = 1;
        assert!(parse_server_hello(&c, &[9; 32]).is_err());
        // trailing byte
        let mut t = b.clone();
        t.push(0);
        assert!(parse_server_hello(&t, &[9; 32]).is_err());
        // an extension that was never offered (pre_shared_key)
        let mut e = Vec::new();
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &TLS13.to_be_bytes());
        let mut ks = Vec::new();
        put_u16(&mut ks, GROUP_X25519);
        put_vec16(&mut ks, &[8; 32]);
        put_ext(&mut e, ext::KEY_SHARE, &ks);
        put_ext(&mut e, ext::PRE_SHARED_KEY, &[0, 0]);
        let mut x = b[..suite_at + 3].to_vec();
        put_vec16(&mut x, &e);
        assert_eq!(
            parse_server_hello(&x, &[9; 32]).unwrap_err().alert,
            alert::UNSUPPORTED_EXTENSION
        );
    }

    #[test]
    fn client_hello_negotiation_failures() {
        let good = ch();
        let b = body(&good).to_vec();
        // cut the ClientHello at every length: must fail cleanly
        for n in 0..b.len() {
            assert!(parse_client_hello(&b[..n]).is_err(), "prefix {n}");
        }
        let mut t = b.clone();
        t.push(0);
        assert!(parse_client_hello(&t).is_err(), "trailing byte");
        // suites vector: [ChaCha20-Poly1305, AES-128-GCM]
        let suites_at = 2 + 32 + 1 + 32 + 2;
        assert_eq!(&b[suites_at..suites_at + 4], &[0x13, 0x03, 0x13, 0x01]);
        let with = |s: [u8; 4]| {
            let mut a = b.clone();
            a[suites_at..suites_at + 4].copy_from_slice(&s);
            parse_client_hello(&a)
        };
        // only suites we do not implement: handshake_failure (the CCM suites are implemented, opt-in at the server's policy)
        assert_eq!(
            with([0x13, 0x06, 0xc0, 0x2f]).unwrap_err().alert,
            alert::HANDSHAKE_FAILURE
        );
        assert_eq!(with([0x13, 0x04, 0x13, 0x05]).unwrap().alg, Alg::Aes128Ccm);
        // TLS_AES_256_GCM_SHA384 is implemented, alone or after an unknown suite
        assert_eq!(with([0x13, 0x02, 0x13, 0x04]).unwrap().alg, Alg::Aes256Gcm);
        // AES-128-GCM alone is acceptable; if both are offered the server prefers ChaCha20-Poly1305
        assert_eq!(with([0x13, 0x01, 0x13, 0x01]).unwrap().alg, Alg::Aes128Gcm);
        assert_eq!(
            with([0x13, 0x01, 0x13, 0x03]).unwrap().alg,
            Alg::ChaCha20Poly1305
        );
        // no supported_versions -> protocol_version; TLS 1.2-only -> protocol_version
        let tamper_ext = |ty: u16, to: u16| {
            let mut m = b.clone();
            let needle = ty.to_be_bytes();
            let pos = m.windows(2).rposition(|w| w == needle).unwrap();
            m[pos..pos + 2].copy_from_slice(&to.to_be_bytes());
            m
        };
        assert_eq!(
            parse_client_hello(&tamper_ext(ext::SUPPORTED_VERSIONS, 0xfafa))
                .unwrap_err()
                .alert,
            alert::PROTOCOL_VERSION
        );
        let mut tls12 = b.clone();
        let p = tls12
            .windows(5)
            .position(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02])
            .unwrap();
        tls12[p + 5..p + 7].copy_from_slice(&[0x03, 0x03]);
        assert_eq!(
            parse_client_hello(&tls12).unwrap_err().alert,
            alert::PROTOCOL_VERSION
        );
        // missing signature_algorithms / supported_groups / key_share
        assert_eq!(
            parse_client_hello(&tamper_ext(ext::SIGNATURE_ALGORITHMS, 0xfafa))
                .unwrap_err()
                .alert,
            alert::MISSING_EXTENSION
        );
        assert_eq!(
            parse_client_hello(&tamper_ext(ext::SUPPORTED_GROUPS, 0xfafa))
                .unwrap_err()
                .alert,
            alert::MISSING_EXTENSION
        );
        assert_eq!(
            parse_client_hello(&tamper_ext(ext::KEY_SHARE, 0xfafa))
                .unwrap_err()
                .alert,
            alert::MISSING_EXTENSION
        );
        // a key share for a group that supported_groups does not list is illegal (a HelloRetryRequest is only for a
        // listed group without a share; see group_and_retry_tests)
        let mut g = b.clone();
        let p = g
            .windows(6)
            .rposition(|w| w[..2] == [0x00, 0x1d] && w[2..4] == [0x00, 0x20])
            .unwrap();
        g[p..p + 2].copy_from_slice(&[0x00, 0x17]); // secp256r1
        assert_eq!(
            parse_client_hello(&g).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
    }

    #[test]
    fn client_hello_must_offer_the_profile_not_merely_the_extensions() {
        let good = ch();
        let b = body(&good).to_vec();
        let patch = |needle: &[u8], at: usize, to: &[u8]| {
            let mut m = b.clone();
            let p = m
                .windows(needle.len())
                .position(|w| w == needle)
                .expect("pattern present");
            m[p + at..p + at + to.len()].copy_from_slice(to);
            m
        };
        // signature_algorithms without Ed25519 (rsa_pss_rsae_sha256 only) is a valid ClientHello; whether the
        // server can serve it depends on its key, which is decided by select_signature_scheme
        let m = patch(
            &[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07],
            6,
            &[0x08, 0x04],
        );
        let hello = parse_client_hello(&m).unwrap();
        assert_eq!(hello.sig_algs, vec![SIG_RSA_PSS_RSAE_SHA256]);
        assert_eq!(
            select_signature_scheme(&[SIG_ED25519], &hello.sig_algs),
            None
        );
        assert_eq!(
            select_signature_scheme(&[SIG_RSA_PSS_RSAE_SHA256], &hello.sig_algs),
            Some(SIG_RSA_PSS_RSAE_SHA256)
        );
        // a key share for x25519 although supported_groups lists only secp256r1: illegal_parameter (RFC 8446 section 4.2.8)
        let m = patch(
            &[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d],
            6,
            &[0x00, 0x17],
        );
        assert_eq!(
            parse_client_hello(&m).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        // compression methods that do not include null: [1] instead of [0]
        let comp_at = 2 + 32 + 33 + 6 + 1; // legacy_version, random, session id, suites (2+4), then the vec8 length
        let mut m = b.clone();
        m[comp_at] = 1;
        assert_eq!(
            parse_client_hello(&m).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        // legacy_session_id longer than 32 bytes
        let long = client_hello(&[7; 32], &[1; 32], &[5; 32], None);
        let mut m = body(&long).to_vec();
        m[2 + 32] = 33;
        m.insert(2 + 32 + 1, 0xaa);
        assert_eq!(
            parse_client_hello(&m).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        // supported_versions lists only TLS 1.2 and TLS 1.1 -> protocol_version
        let m = patch(
            &[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04],
            5,
            &[0x03, 0x02],
        );
        assert_eq!(
            parse_client_hello(&m).unwrap_err().alert,
            alert::PROTOCOL_VERSION
        );
        // key share entry with a 31-byte value for x25519
        let mut m = b.clone();
        let p = m
            .windows(4)
            .rposition(|w| w == [0x00, 0x1d, 0x00, 0x20])
            .unwrap();
        m[p + 3] = 0x1f;
        assert!(parse_client_hello(&m).is_err());
    }

    #[test]
    fn unknown_extensions_are_ignored_and_duplicates_rejected() {
        let rebuild = |extra: &[(u16, Vec<u8>)]| {
            let good = ch();
            let b = body(&good);
            // legacy_version(2) random(32) session_id(1+32) suites(2+4) compression(1+1) ext_len(2)
            let ext_start = 2 + 32 + 33 + 6 + 2 + 2;
            let old_len = u16::from_be_bytes([b[ext_start - 2], b[ext_start - 1]]) as usize;
            assert_eq!(ext_start + old_len, b.len());
            let mut e = b[ext_start..].to_vec();
            for (t, d) in extra {
                put_ext(&mut e, *t, d);
            }
            let mut m = b[..ext_start - 2].to_vec();
            put_vec16(&mut m, &e);
            m
        };
        assert!(parse_client_hello(&rebuild(&[(0x7a7a, vec![1, 2, 3])])).is_ok());
        assert_eq!(
            parse_client_hello(&rebuild(&[(ext::SUPPORTED_VERSIONS, vec![2, 3, 4])]))
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
        assert_eq!(
            parse_client_hello(&rebuild(&[(0x7a7a, vec![]), (0x7a7a, vec![])]))
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
    }

    #[test]
    fn unsolicited_certificate_entry_extensions_are_refused() {
        // one certificate entry carrying a status_request (OCSP) extension nobody asked for
        let mk = |ext: &[u8]| {
            let mut list = Vec::new();
            put_vec24(&mut list, b"cert");
            put_vec16(&mut list, ext);
            let mut b = vec![0];
            put_vec24(&mut b, &list);
            b
        };
        assert!(parse_certificate(&mk(&[])).is_ok());
        assert!(parse_certificate_chain(&mk(&[])).is_ok());
        let ocsp = [0, 5, 0, 1, 0];
        assert_eq!(parse_certificate(&mk(&ocsp)).unwrap_err().alert, alert::UNSUPPORTED_EXTENSION);
        assert_eq!(parse_certificate_chain(&mk(&ocsp)).unwrap_err().alert, alert::UNSUPPORTED_EXTENSION);
        let unknown = [0, 0x7f, 0, 0];
        assert_eq!(parse_certificate_chain(&mk(&unknown)).unwrap_err().alert, alert::UNSUPPORTED_EXTENSION);
    }

    #[test]
    fn client_hello_always_announces_psk_modes() {
        let m = client_hello(&[7; 32], &[], &[5; 32], None);
        assert_eq!(parse_client_hello(body(&m)).unwrap().psk_modes, vec![PSK_DHE_KE]);
    }

    #[test]
    fn encrypted_extensions_rules() {
        assert!(parse_encrypted_extensions(body(&encrypted_extensions())).is_ok());
        let mk = |exts: &[(u16, &[u8])]| {
            let mut e = Vec::new();
            for (t, d) in exts {
                put_ext(&mut e, *t, d);
            }
            let mut b = Vec::new();
            put_vec16(&mut b, &e);
            b
        };
        assert!(parse_encrypted_extensions(&mk(&[(ext::SERVER_NAME, &[])])).is_ok());
        assert!(parse_encrypted_extensions(&mk(&[(ext::SERVER_NAME, &[1])])).is_err());
        assert!(
            parse_encrypted_extensions(&mk(&[(ext::SUPPORTED_GROUPS, &[0, 2, 0, 0x1d])])).is_ok()
        );
        assert_eq!(
            parse_encrypted_extensions(&mk(&[(16, &[0, 0])]))
                .unwrap_err()
                .alert,
            alert::UNSUPPORTED_EXTENSION
        ); // ALPN was not offered
        assert_eq!(
            parse_encrypted_extensions(&mk(&[(0, &[]), (0, &[])]))
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
        assert!(parse_encrypted_extensions(&[0, 5, 0]).is_err());
    }

    #[test]
    fn certificate_rules() {
        let m = certificate(b"cert-bytes");
        assert_eq!(parse_certificate(body(&m)).unwrap(), b"cert-bytes");
        for n in 0..body(&m).len() {
            assert!(parse_certificate(&body(&m)[..n]).is_err(), "prefix {n}");
        }
        // non-empty context, empty list, empty cert
        let mut bad_ctx = body(&m).to_vec();
        bad_ctx.splice(0..1, [1, 0xaa]);
        assert_eq!(
            parse_certificate(&bad_ctx).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        assert_eq!(
            parse_certificate(&[0, 0, 0, 0]).unwrap_err().alert,
            alert::BAD_CERTIFICATE
        );
        assert!(parse_certificate(&[0, 0, 0, 5, 0, 0, 0, 0, 0]).is_err());
        // a second certificate after the first is accepted and ignored
        let mut list = Vec::new();
        for c in [&b"leaf"[..], &b"ca"[..]] {
            put_vec24(&mut list, c);
            put_vec16(&mut list, &[]);
        }
        let mut b = vec![0];
        put_vec24(&mut b, &list);
        assert_eq!(parse_certificate(&b).unwrap(), b"leaf");
    }

    #[test]
    fn certificate_verify_and_finished_rules() {
        let sig = [0xabu8; 64];
        let m = certificate_verify(&sig);
        assert_eq!(parse_certificate_verify(body(&m)).unwrap(), sig);
        let mut wrong_scheme = body(&m).to_vec();
        wrong_scheme[1] = 0x04; // rsa_pkcs1_sha256-ish
        assert_eq!(
            parse_certificate_verify(&wrong_scheme).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        assert!(parse_certificate_verify(&body(&m)[..body(&m).len() - 1]).is_err());
        let mut short = Vec::new();
        put_u16(&mut short, SIG_ED25519);
        put_vec16(&mut short, &[0; 63]);
        assert!(parse_certificate_verify(&short).is_err());
        assert_eq!(parse_finished(&[1; 32], 32).unwrap(), &[1; 32]);
        assert!(parse_finished(&[1; 31], 32).is_err() && parse_finished(&[1; 33], 32).is_err());
        assert_eq!(parse_finished(&[1; 48], 48).unwrap(), &[1; 48]);
        assert!(parse_finished(&[1; 32], 48).is_err() && parse_finished(&[1; 48], 32).is_err());
        assert_eq!(parse_key_update(&[0]), Ok(false));
        assert_eq!(parse_key_update(&[1]), Ok(true));
        assert!(
            parse_key_update(&[2]).is_err()
                && parse_key_update(&[]).is_err()
                && parse_key_update(&[0, 0]).is_err()
        );
        // the alert tells the two mistakes apart: a bad value is illegal_parameter, a wrong length is decode_error
        assert_eq!(parse_key_update(&[2]).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        assert_eq!(parse_key_update(&[]).unwrap_err().alert, alert::DECODE_ERROR);
        assert_eq!(parse_key_update(&[0, 0]).unwrap_err().alert, alert::DECODE_ERROR);
    }

    #[test]
    fn cert_verify_content_layout() {
        let c = server_cert_verify_content(&[0x11; 32]);
        assert_eq!(c.len(), 64 + 33 + 1 + 32);
        assert!(c[..64].iter().all(|&b| b == 0x20));
        assert_eq!(&c[64..97], b"TLS 1.3, server CertificateVerify");
        assert_eq!(c[97], 0);
        assert_eq!(&c[98..], &[0x11; 32]);
    }

    #[test]
    fn handshake_buffer_reassembles_and_splits() {
        let a = finished(&[1; 32]);
        let b = encrypted_extensions();
        let all: Vec<u8> = [a.clone(), b.clone()].concat();
        // feed one byte at a time
        let mut hb = HsBuf::new();
        let mut got = Vec::new();
        for byte in &all {
            hb.push(&[*byte]);
            while let Some(m) = hb.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, vec![a.clone(), b.clone()]);
        assert!(hb.is_empty());
        // two messages arriving in one push
        let mut hb = HsBuf::new();
        hb.push(&all);
        assert_eq!(hb.next_message().unwrap().unwrap(), a);
        assert!(!hb.is_empty());
        assert_eq!(hb.next_message().unwrap().unwrap(), b);
        assert_eq!(hb.next_message().unwrap(), None);
        // oversize message is refused before it is buffered in full
        let mut hb = HsBuf::new();
        hb.push(&[msg::CERTIFICATE, 0x01, 0x00, 0x01]);
        assert_eq!(hb.next_message().unwrap_err().alert, alert::DECODE_ERROR);
    }

    #[test]
    fn alert_parsing() {
        assert_eq!(parse_alert(&[2, 40]), Ok((2, 40)));
        assert!(
            parse_alert(&[2]).is_err()
                && parse_alert(&[2, 40, 0]).is_err()
                && parse_alert(&[]).map_err(|e| e.alert) == Err(alert::UNEXPECTED_MESSAGE)
        );
    }

    #[test]
    fn mutated_client_and_server_hellos_never_panic() {
        let (c, s) = (
            ch(),
            server_hello(&[3; 32], &[9; 32], &[8; 32], Alg::ChaCha20Poly1305),
        );
        let mut st = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for round in 0..40_000 {
            let src = if round % 2 == 0 { &c } else { &s };
            let mut m = body(src).to_vec();
            for _ in 0..(1 + next() % 5) {
                let i = (next() as usize) % m.len();
                m[i] = next() as u8;
            }
            if next() % 3 == 0 {
                m.truncate((next() as usize) % (m.len() + 1));
            }
            let _ = parse_client_hello(&m);
            let _ = parse_server_hello(&m, &[9; 32]);
            let _ = parse_certificate(&m);
            let _ = parse_encrypted_extensions(&m);
            let _ = parse_certificate_verify(&m);
        }
    }
}

#[cfg(test)]
mod verify_mode_tests {
    use super::*;

    fn find(h: &[u8], n: &[u8]) -> Option<usize> {
        h.windows(n.len()).position(|w| w == n)
    }
    fn cert_body(certs: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for c in certs {
            put_vec24(&mut list, c);
            put_vec16(&mut list, &[]);
        }
        let mut b = vec![0];
        put_vec24(&mut b, &list);
        b
    }

    #[test]
    fn verifying_client_hello_offers_the_right_lists_and_still_parses() {
        let m = client_hello_ext(
            &[1; 32],
            &[],
            &[2; 32],
            Some("example.com"),
            &VERIFY_SIG_ALGS,
            Some(&VERIFY_CERT_SIG_ALGS),
            &[],
        );
        parse_client_hello(&m[4..]).expect("our own server accepts it");
        // signature_algorithms: ed25519, ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256/384/512
        assert!(find(
            &m,
            &[
                0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x08, 0x07, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04,
                0x08, 0x05, 0x08, 0x06
            ]
        )
        .is_some());
        // signature_algorithms_cert: the same plus rsa_pkcs1_sha256/384/512 (certificate chains only)
        assert!(find(
            &m,
            &[
                0x00, 0x32, 0x00, 0x0e, 0x00, 0x0c, 0x08, 0x07, 0x04, 0x03, 0x05, 0x03, 0x04, 0x01,
                0x05, 0x01, 0x06, 0x01
            ]
        )
        .is_some());
        // the pinned-key form is untouched: Ed25519 only, no signature_algorithms_cert
        let p = client_hello(&[1; 32], &[], &[2; 32], Some("example.com"));
        assert_eq!(
            p,
            client_hello_ext(
                &[1; 32],
                &[],
                &[2; 32],
                Some("example.com"),
                &[SIG_ED25519],
                None,
                &[]
            )
        );
        assert!(find(&p, &[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07]).is_some());
        assert!(find(&p, &[0x00, 0x32, 0x00]).is_none());
    }

    #[test]
    fn signature_scheme_selection_follows_the_server_order() {
        let server = [
            SIG_RSA_PSS_RSAE_SHA256,
            SIG_RSA_PSS_RSAE_SHA384,
            SIG_RSA_PSS_RSAE_SHA512,
        ];
        // the client's order is irrelevant; the server's first acceptable scheme wins
        assert_eq!(
            select_signature_scheme(&server, &[SIG_RSA_PSS_RSAE_SHA512, SIG_RSA_PSS_RSAE_SHA256]),
            Some(SIG_RSA_PSS_RSAE_SHA256)
        );
        assert_eq!(
            select_signature_scheme(&server, &[SIG_RSA_PSS_RSAE_SHA512, SIG_ED25519]),
            Some(SIG_RSA_PSS_RSAE_SHA512)
        );
        assert_eq!(
            select_signature_scheme(&server, &[SIG_ED25519, SIG_ECDSA_SECP256R1_SHA256, 0x0401]),
            None
        );
        assert_eq!(select_signature_scheme(&server, &[]), None);
        assert_eq!(select_signature_scheme(&[], &[SIG_ED25519]), None);
        // the generic CertificateVerify builder frames scheme + signature exactly like the Ed25519 one
        assert_eq!(
            certificate_verify_any(SIG_ED25519, &[7u8; 64]),
            certificate_verify(&[7u8; 64])
        );
    }

    #[test]
    fn certificate_chain_parsing() {
        let (a, b, c) = (vec![1u8; 10], vec![2u8; 20], vec![3u8; 30]);
        let chain = parse_certificate_chain(&cert_body(&[&a, &b, &c])).unwrap();
        assert_eq!(chain, vec![a.clone(), b.clone(), c.clone()]);
        assert_eq!(
            parse_certificate(&cert_body(&[&a, &b, &c])).unwrap(),
            a,
            "pinned form keeps only the leaf"
        );
        // an empty list
        assert_eq!(
            parse_certificate_chain(&cert_body(&[])).unwrap_err().alert,
            alert::BAD_CERTIFICATE
        );
        // a server Certificate must carry an empty certificate_request_context
        let mut ctx = cert_body(&[&a]);
        ctx.splice(0..1, [1, 0xff]);
        assert_eq!(
            parse_certificate_chain(&ctx).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        // zero-length certificate entry
        assert_eq!(
            parse_certificate_chain(&cert_body(&[&[]]))
                .unwrap_err()
                .alert,
            alert::DECODE_ERROR
        );
        // trailing byte after the list, truncation at every length
        let ok = cert_body(&[&a, &b]);
        let mut trailing = ok.clone();
        trailing.push(0);
        assert!(parse_certificate_chain(&trailing).is_err());
        for n in 0..ok.len() {
            assert!(parse_certificate_chain(&ok[..n]).is_err(), "prefix {n}");
        }
        // a malformed per-certificate extension block
        let mut list = Vec::new();
        put_vec24(&mut list, &a);
        put_vec16(&mut list, &[0x00, 0x05, 0x00, 0x09, 0x01]);
        let mut bad_ext = vec![0];
        put_vec24(&mut bad_ext, &list);
        assert!(parse_certificate_chain(&bad_ext).is_err());
    }

    #[test]
    fn generic_certificate_verify_and_offered_scheme_rule() {
        let mut b = Vec::new();
        put_u16(&mut b, SIG_ECDSA_SECP256R1_SHA256);
        put_vec16(&mut b, &[1, 2, 3]);
        assert_eq!(
            parse_certificate_verify_any(&b).unwrap(),
            (0x0403, vec![1, 2, 3])
        );
        let mut trailing = b.clone();
        trailing.push(0);
        assert!(parse_certificate_verify_any(&trailing).is_err());
        for n in 0..b.len() {
            assert!(parse_certificate_verify_any(&b[..n]).is_err(), "prefix {n}");
        }
        let mut empty = Vec::new();
        put_u16(&mut empty, SIG_ED25519);
        put_vec16(&mut empty, &[]);
        assert_eq!(
            parse_certificate_verify_any(&empty).unwrap_err().alert,
            alert::DECODE_ERROR
        );

        for s in VERIFY_SIG_ALGS {
            check_offered_scheme(s, &VERIFY_SIG_ALGS).unwrap();
        }
        // PKCS#1 v1.5 (certificates only), SHA-1 schemes, ed448 and the rsa_pss_pss_* schemes (RSASSA-PSS keys) are not offered
        for s in [
            0x0401u16, 0x0501, 0x0201, 0x0203, 0x0808, 0x0809, 0x080a, 0x080b, 0,
        ] {
            assert_eq!(
                check_offered_scheme(s, &VERIFY_SIG_ALGS).unwrap_err().alert,
                alert::ILLEGAL_PARAMETER,
                "{s:#06x}"
            );
        }
        // the pinned client only offered Ed25519
        assert!(check_offered_scheme(SIG_ECDSA_SECP256R1_SHA256, &[SIG_ED25519]).is_err());
    }
}

#[cfg(test)]
mod sni_alpn_tests {
    use super::*;

    fn sni_ext(entries: &[(u8, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (ty, name) in entries {
            list.push(*ty);
            put_vec16(&mut list, name);
        }
        let mut d = Vec::new();
        put_vec16(&mut d, &list);
        d
    }
    fn alpn_ext(names: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for n in names {
            put_vec8(&mut list, n);
        }
        let mut d = Vec::new();
        put_vec16(&mut d, &list);
        d
    }

    #[test]
    fn server_name_parsing() {
        let ok = |n: &[u8]| parse_server_name(&sni_ext(&[(0, n)]));
        assert_eq!(ok(b"example.com"), Ok(Some("example.com".into())));
        assert_eq!(
            ok(b"Example.COM"),
            Ok(Some("example.com".into())),
            "lower-cased"
        );
        assert_eq!(
            ok(b"example.com."),
            Ok(Some("example.com".into())),
            "one trailing dot is dropped"
        );
        assert_eq!(ok(b"a"), Ok(Some("a".into())));
        // usable-or-ignored: IP literals (RFC 6066) and names that are not valid host names
        for ignored in [
            &b"127.0.0.1"[..],
            b"::1",
            b"2001:db8::1",
            b"-bad.example",
            b"a..b",
            b"a_b..c",
            &[b'a'; 64][..],
        ] {
            assert_eq!(
                ok(ignored),
                Ok(None),
                "{}",
                String::from_utf8_lossy(ignored)
            );
        }
        // malformed name bytes are an error
        assert_eq!(ok(b"").unwrap_err().alert, alert::DECODE_ERROR, "empty host_name is a syntax error");
        for bad in [
            &b"bad name"[..],
            b"nul\0byte",
            b"caf\xc3\xa9.example",
            b"tab\there",
        ] {
            assert_eq!(
                ok(bad).unwrap_err().alert,
                alert::ILLEGAL_PARAMETER,
                "{bad:?}"
            );
        }
        // list structure
        assert_eq!(
            parse_server_name(&sni_ext(&[])).unwrap_err().alert,
            alert::DECODE_ERROR,
            "empty list"
        );
        assert_eq!(
            parse_server_name(&sni_ext(&[(1, b"x")])).unwrap_err().alert,
            alert::DECODE_ERROR,
            "unknown name_type"
        );
        assert_eq!(
            parse_server_name(&sni_ext(&[(0, b"a.test"), (0, b"b.test")]))
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER,
            "two host_names"
        );
        let good = sni_ext(&[(0, b"example.com")]);
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse_server_name(&trailing).is_err());
        for n in 0..good.len() {
            assert!(parse_server_name(&good[..n]).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn alpn_list_parsing() {
        assert_eq!(
            parse_alpn_list(&alpn_ext(&[b"h2", b"http/1.1"])),
            Ok(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        );
        assert_eq!(
            parse_alpn_list(&alpn_ext(&[&[b'x'; 255]])).unwrap()[0].len(),
            255
        );
        assert_eq!(
            parse_alpn_list(&alpn_ext(&[])).unwrap_err().alert,
            alert::DECODE_ERROR
        );
        assert_eq!(
            parse_alpn_list(&alpn_ext(&[b"h2", b""])).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
        let good = alpn_ext(&[b"h2", b"http/1.1"]);
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse_alpn_list(&trailing).is_err());
        for n in 0..good.len() {
            assert!(parse_alpn_list(&good[..n]).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn client_hello_carries_sni_and_alpn() {
        let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let m = client_hello_ext(
            &[1; 32],
            &[],
            &[2; 32],
            Some("Host.Example"),
            &[SIG_ED25519],
            None,
            &alpn,
        );
        let p = parse_client_hello(&m[4..]).unwrap();
        assert_eq!(p.server_name.as_deref(), Some("host.example"));
        assert_eq!(p.alpn, Some(alpn));
        let m = client_hello_ext(&[1; 32], &[], &[2; 32], None, &[SIG_ED25519], None, &[]);
        let p = parse_client_hello(&m[4..]).unwrap();
        assert_eq!(
            (p.server_name, p.alpn),
            (None, None),
            "absent extensions stay absent"
        );
    }

    #[test]
    fn encrypted_extensions_with_alpn() {
        let body = |m: &[u8]| m[4..].to_vec();
        assert_eq!(
            encrypted_extensions(),
            encrypted_extensions_with(false, None)
        );
        let offered = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let m = encrypted_extensions_with(true, Some(b"h2"));
        assert_eq!(
            parse_encrypted_extensions_alpn(&body(&m), &offered),
            Ok(Some(b"h2".to_vec()))
        );
        assert_eq!(
            parse_encrypted_extensions_alpn(&body(&encrypted_extensions()), &offered),
            Ok(None)
        );
        // unsolicited: nothing was offered
        assert_eq!(
            parse_encrypted_extensions_alpn(&body(&m), &[])
                .unwrap_err()
                .alert,
            alert::UNSUPPORTED_EXTENSION
        );
        // not one of the offered protocols
        let other = encrypted_extensions_with(false, Some(b"spdy/3"));
        assert_eq!(
            parse_encrypted_extensions_alpn(&body(&other), &offered)
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
        assert_eq!(
            parse_encrypted_extensions_alpn(
                &body(&encrypted_extensions_with(false, Some(b"H2"))),
                &offered
            )
            .unwrap_err()
            .alert,
            alert::ILLEGAL_PARAMETER,
            "protocol names are case-sensitive bytes"
        );
        // more than one protocol, an empty one, and a duplicated extension
        let hand = |data: Vec<u8>, times: usize| {
            let mut e = Vec::new();
            for _ in 0..times {
                put_ext(&mut e, ext::ALPN, &data);
            }
            let mut b = Vec::new();
            put_vec16(&mut b, &e);
            b
        };
        assert!(parse_encrypted_extensions_alpn(
            &hand(alpn_ext(&[b"h2", b"http/1.1"]), 1),
            &offered
        )
        .is_err());
        assert_eq!(
            parse_encrypted_extensions_alpn(&hand(alpn_ext(&[b""]), 1), &offered)
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
        assert!(parse_encrypted_extensions_alpn(&hand(alpn_ext(&[b"h2"]), 2), &offered).is_err());
        // an empty ALPN list, truncation at every length
        assert!(parse_encrypted_extensions_alpn(&hand(alpn_ext(&[]), 1), &offered).is_err());
        let good = body(&m);
        for n in 0..good.len() {
            assert!(
                parse_encrypted_extensions_alpn(&good[..n], &offered).is_err(),
                "prefix {n}"
            );
        }
        // the old strict parser still refuses ALPN outright
        assert_eq!(
            parse_encrypted_extensions(&body(&m)).unwrap_err().alert,
            alert::UNSUPPORTED_EXTENSION
        );
    }
}

#[cfg(test)]
mod mtls_tests {
    use super::*;

    fn dn(n: u8, len: usize) -> Vec<u8> {
        let mut v = vec![0x30, len as u8 - 2];
        v.extend(vec![n; len - 2]);
        v
    }
    /// CertificateRequest body with the given context and raw extension block
    fn cr_body(context: &[u8], exts: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        put_vec8(&mut b, context);
        put_vec16(&mut b, exts);
        b
    }
    fn sigs_ext(algs: &[u16]) -> Vec<u8> {
        let mut e = Vec::new();
        put_ext(&mut e, ext::SIGNATURE_ALGORITHMS, &sig_scheme_list(algs));
        e
    }

    #[test]
    fn certificate_request_roundtrip() {
        let (a, b) = (dn(1, 30), dn(2, 40));
        let m = certificate_request(&VERIFY_SIG_ALGS, Some(&VERIFY_CERT_SIG_ALGS), &[&a, &b]);
        assert_eq!(m[0], msg::CERTIFICATE_REQUEST);
        let cr = parse_certificate_request(&m[4..]).unwrap();
        assert_eq!(cr.sig_algs, VERIFY_SIG_ALGS.to_vec());
        assert_eq!(cr.sig_algs_cert, Some(VERIFY_CERT_SIG_ALGS.to_vec()));
        assert_eq!(cr.authorities, vec![a, b]);
        // the minimum: just signature_algorithms
        let m = certificate_request(&[SIG_ED25519], None, &[]);
        assert_eq!(
            parse_certificate_request(&m[4..]).unwrap(),
            CertRequest {
                sig_algs: vec![SIG_ED25519],
                sig_algs_cert: None,
                authorities: vec![],
                cert_comp: vec![]
            }
        );
        // RFC 8879 section 4.1: the server says it accepts a compressed client Certificate
        let m = certificate_request_compressible(&[SIG_ED25519], None, &[], true);
        assert_eq!(parse_certificate_request(&m[4..]).unwrap().cert_comp, vec![CERT_COMP_ZLIB]);
        let m = certificate_request_compressible(&[SIG_ED25519], None, &[], false);
        assert!(parse_certificate_request(&m[4..]).unwrap().cert_comp.is_empty());
        // too many CA names to fit in the extension: it is left out (it is only a hint)
        let many: Vec<Vec<u8>> = (0..400).map(|i| dn(i as u8, 200)).collect();
        let refs: Vec<&[u8]> = many.iter().map(|d| d.as_slice()).collect();
        let m = certificate_request(&[SIG_ED25519], None, &refs);
        assert!(parse_certificate_request(&m[4..])
            .unwrap()
            .authorities
            .is_empty());
    }

    #[test]
    fn certificate_request_rules() {
        let good = sigs_ext(&[SIG_ED25519]);
        assert!(parse_certificate_request(&cr_body(&[], &good)).is_ok());
        // the request context must be empty during the handshake
        assert_eq!(
            parse_certificate_request(&cr_body(&[9], &good))
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
        // signature_algorithms is mandatory
        let mut other = Vec::new();
        put_ext(
            &mut other,
            ext::SIGNATURE_ALGORITHMS_CERT,
            &sig_scheme_list(&[SIG_ED25519]),
        );
        assert_eq!(
            parse_certificate_request(&cr_body(&[], &other))
                .unwrap_err()
                .alert,
            alert::MISSING_EXTENSION
        );
        assert_eq!(
            parse_certificate_request(&cr_body(&[], &[]))
                .unwrap_err()
                .alert,
            alert::MISSING_EXTENSION
        );
        // an empty scheme list, duplicate extensions, empty CA list / name
        assert_eq!(
            parse_certificate_request(&cr_body(&[], &sigs_ext(&[])))
                .unwrap_err()
                .alert,
            alert::DECODE_ERROR
        );
        let mut dup = good.clone();
        dup.extend(&good);
        assert!(parse_certificate_request(&cr_body(&[], &dup)).is_err());
        let mut empty_cas = good.clone();
        put_ext(&mut empty_cas, ext::CERTIFICATE_AUTHORITIES, &[0, 0]);
        assert!(parse_certificate_request(&cr_body(&[], &empty_cas)).is_err());
        let mut empty_dn = good.clone();
        put_ext(&mut empty_dn, ext::CERTIFICATE_AUTHORITIES, &[0, 2, 0, 0]);
        assert!(parse_certificate_request(&cr_body(&[], &empty_dn)).is_err());
        // unknown extensions are ignored; trailing bytes and truncation are errors
        let mut unknown = good.clone();
        put_ext(&mut unknown, 0xfe01, &[1, 2, 3]);
        assert!(parse_certificate_request(&cr_body(&[], &unknown)).is_ok());
        let body = cr_body(&[], &good);
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(parse_certificate_request(&trailing).is_err());
        for n in 0..body.len() {
            assert!(parse_certificate_request(&body[..n]).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn client_certificate_message() {
        let cert_msg = |context: &[u8], certs: &[&[u8]]| {
            let mut list = Vec::new();
            for c in certs {
                put_vec24(&mut list, c);
                put_vec16(&mut list, &[]);
            }
            let mut b = Vec::new();
            put_vec8(&mut b, context);
            put_vec24(&mut b, &list);
            b
        };
        // an empty list means "no certificate" and is legal here (it is not for a server)
        assert_eq!(parse_client_certificate(&cert_msg(&[], &[])), Ok(vec![]));
        assert_eq!(
            parse_certificate_chain(&cert_msg(&[], &[]))
                .unwrap_err()
                .alert,
            alert::BAD_CERTIFICATE
        );
        let (a, b) = (vec![1u8; 10], vec![2u8; 20]);
        assert_eq!(
            parse_client_certificate(&cert_msg(&[], &[&a, &b])),
            Ok(vec![a.clone(), b])
        );
        // what our builder produces for an empty chain parses as "no certificate"
        let empty = certificate_chain(&[]);
        assert_eq!(parse_client_certificate(&empty[4..]), Ok(vec![]));
        assert_eq!(
            parse_client_certificate(&cert_msg(&[1], &[&a]))
                .unwrap_err()
                .alert,
            alert::ILLEGAL_PARAMETER
        );
        assert_eq!(
            parse_client_certificate(&cert_msg(&[], &[&[]]))
                .unwrap_err()
                .alert,
            alert::DECODE_ERROR
        );
        let ok = cert_msg(&[], &[&a]);
        let mut trailing = ok.clone();
        trailing.push(0);
        assert!(parse_client_certificate(&trailing).is_err());
        for n in 0..ok.len() {
            assert!(parse_client_certificate(&ok[..n]).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn client_signs_a_different_context_than_the_server() {
        let h = [0xabu8; 32];
        let c = client_cert_verify_content(&h);
        assert_eq!(c.len(), 64 + 33 + 1 + 32);
        assert_eq!(&c[..64], &[0x20u8; 64][..]);
        assert_eq!(&c[64..97], b"TLS 1.3, client CertificateVerify");
        assert_eq!(c[97], 0);
        assert_eq!(&c[98..], &h);
        // a signature from one side can never be replayed as the other's CertificateVerify
        assert_ne!(c, server_cert_verify_content(&h));
        assert_eq!(
            &server_cert_verify_content(&h)[64..97],
            b"TLS 1.3, server CertificateVerify"
        );
    }
}

#[cfg(test)]
mod group_and_retry_tests {
    use super::*;

    fn body(m: &[u8]) -> &[u8] {
        &m[4..]
    }

    fn params<'a>(
        groups: &'a [u16],
        shares: &'a [(u16, &'a [u8])],
        cookie: Option<&'a [u8]>,
    ) -> ClientHelloParams<'a> {
        ClientHelloParams {
            psk_modes: &[],
            pha: false,
            cert_comp: false,
            dc_algs: &[],
            random: &[7; 32],
            session_id: &[],
            suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm],
            groups,
            shares,
            server_name: Some("host.example"),
            sig_algs: &[SIG_ED25519],
            sig_algs_cert: None,
            alpn: &[],
            cookie,
            psk: None,
            tls12_suites: &[],
            ocsp: false,
            tls13: true,
         ticket12: None, ech: None, early_data: false }
    }

    #[test]
    fn multi_group_client_hello_round_trips() {
        let (x, p) = ([1u8; 32], [4u8; 65]);
        let g = [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1];
        let m = build_client_hello(&params(&g, &[(GROUP_X25519, &x), (GROUP_SECP256R1, &p)], Some(b"ck")));
        let c = parse_client_hello(body(&m)).unwrap();
        assert_eq!(c.groups, g);
        assert_eq!(c.suites, vec![0x1303, 0x1301, 0x1302]);
        assert_eq!(c.share(GROUP_X25519), Some(&x[..]));
        assert_eq!(c.share(GROUP_SECP256R1), Some(&p[..]));
        assert_eq!(c.share(GROUP_SECP384R1), None);
        assert_eq!(c.cookie.as_deref(), Some(&b"ck"[..]));
    }

    #[test]
    fn empty_key_share_list_is_a_valid_request_for_a_retry() {
        let g = [GROUP_X25519, GROUP_SECP256R1];
        let c = parse_client_hello(body(&build_client_hello(&params(&g, &[], None)))).unwrap();
        assert!(c.shares.is_empty());
    }

    #[test]
    fn key_share_rules() {
        let (x, p) = ([1u8; 32], [4u8; 65]);
        let g = [GROUP_X25519, GROUP_SECP256R1];
        // a share for a group that supported_groups does not list
        let m = build_client_hello(&params(&[GROUP_X25519], &[(GROUP_SECP256R1, &p)], None));
        assert_eq!(parse_client_hello(body(&m)).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        // shares out of supported_groups order
        let m = build_client_hello(&params(&g, &[(GROUP_SECP256R1, &p), (GROUP_X25519, &x)], None));
        assert_eq!(parse_client_hello(body(&m)).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        // duplicate group
        let m = build_client_hello(&params(&g, &[(GROUP_X25519, &x), (GROUP_X25519, &x)], None));
        assert_eq!(parse_client_hello(body(&m)).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        // wrong length for a known group
        let m = build_client_hello(&params(&g, &[(GROUP_SECP256R1, &p[..64])], None));
        assert_eq!(parse_client_hello(body(&m)).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        // a share for a group we do not implement is carried, not an error (RFC 8446 section 4.2.8)
        let m = build_client_hello(&params(&[0x00fe, GROUP_X25519], &[(0x00fe, &[1, 2, 3])], None));
        let c = parse_client_hello(body(&m)).unwrap();
        assert_eq!(c.shares, vec![(0x00fe, vec![1, 2, 3])]);
        // ffdhe2048 is known since Step 179: a share of the wrong length is illegal_parameter, a 256-byte one is carried
        let m = build_client_hello(&params(&[0x0100, GROUP_X25519], &[(0x0100, &[1, 2, 3])], None));
        assert_eq!(parse_client_hello(body(&m)).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        let f = [7u8; 256];
        let m = build_client_hello(&params(&[0x0100, GROUP_X25519], &[(0x0100, &f)], None));
        assert_eq!(parse_client_hello(body(&m)).unwrap().shares, vec![(0x0100, f.to_vec())]);
    }

    #[test]
    fn same_request_ignores_only_shares_and_cookie() {
        let (x, p) = ([1u8; 32], [4u8; 65]);
        let g = [GROUP_X25519, GROUP_SECP256R1];
        let first = parse_client_hello(body(&build_client_hello(&params(&g, &[(GROUP_X25519, &x)], None)))).unwrap();
        let second = parse_client_hello(body(&build_client_hello(&params(&g, &[(GROUP_SECP256R1, &p)], Some(b"c"))))).unwrap();
        assert!(second.same_request_as(&first));
        let mut other = build_client_hello(&params(&g, &[(GROUP_X25519, &x)], None));
        other[6] ^= 1; // random
        let other = parse_client_hello(body(&other)).unwrap();
        assert!(!other.same_request_as(&first));
        let shares = [(GROUP_X25519, &x[..])];
        let narrower = ClientHelloParams { suites: &[Alg::Aes128Gcm], ..params(&g, &shares, None) };
        let narrower = parse_client_hello(body(&build_client_hello(&narrower))).unwrap();
        assert!(!narrower.same_request_as(&first), "a changed suite list must not pass");
    }

    fn offer<'a>(allow_retry: bool, required: Option<Alg>, shared: &'a [u16]) -> Offer<'a> {
        Offer {
            session_id: &[],
            suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm],
            groups: &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1],
            shared_groups: shared,
            allow_retry,
            required_suite: required,
            psk_identities: 0,
            psk_ke: false,
            ech: false,
        }
    }

    #[test]
    fn hello_retry_request_round_trips() {
        let m = hello_retry_request(&[], Alg::Aes256Gcm, GROUP_SECP256R1, Some(b"cookie"));
        assert_eq!(
            parse_server_hello_msg(body(&m), &offer(true, None, &[GROUP_X25519])).unwrap(),
            ServerHelloMsg::Retry { alg: Alg::Aes256Gcm, group: Some(GROUP_SECP256R1), cookie: Some(b"cookie".to_vec()) }
        );
        // the group only
        let m = hello_retry_request(&[], Alg::Aes128Gcm, GROUP_SECP384R1, None);
        assert_eq!(
            parse_server_hello_msg(body(&m), &offer(true, None, &[GROUP_X25519])).unwrap(),
            ServerHelloMsg::Retry { alg: Alg::Aes128Gcm, group: Some(GROUP_SECP384R1), cookie: None }
        );
    }

    #[test]
    fn hello_retry_request_rules() {
        let sh = |m: &[u8], o: &Offer<'_>| parse_server_hello_msg(body(m), o).unwrap_err();
        let o = offer(true, None, &[GROUP_X25519]);
        // a group that was never offered
        let m = hello_retry_request(&[], Alg::Aes128Gcm, 0x0100, None);
        assert_eq!(sh(&m, &o).alert, alert::ILLEGAL_PARAMETER);
        // a group the client already sent a share for
        let m = hello_retry_request(&[], Alg::Aes128Gcm, GROUP_X25519, None);
        assert_eq!(sh(&m, &o).alert, alert::ILLEGAL_PARAMETER);
        // it must change something: no key_share and no cookie
        let mut e = Vec::new();
        put_ext(&mut e, ext::SUPPORTED_VERSIONS, &TLS13.to_be_bytes());
        let m = server_hello_body(&HRR_RANDOM, &[], Alg::Aes128Gcm, &e);
        assert_eq!(sh(&m, &o).alert, alert::ILLEGAL_PARAMETER);
        // a cookie alone is a valid change
        let mut e2 = e.clone();
        let mut c = Vec::new();
        put_vec16(&mut c, b"x");
        put_ext(&mut e2, ext::COOKIE, &c);
        let m = server_hello_body(&HRR_RANDOM, &[], Alg::Aes128Gcm, &e2);
        assert!(matches!(
            parse_server_hello_msg(body(&m), &o).unwrap(),
            ServerHelloMsg::Retry { group: None, cookie: Some(_), .. }
        ));
        // a second HelloRetryRequest
        let m = hello_retry_request(&[], Alg::Aes128Gcm, GROUP_SECP256R1, None);
        assert_eq!(sh(&m, &offer(false, None, &[GROUP_SECP256R1])).alert, alert::UNEXPECTED_MESSAGE);
        // the suite must not change after the retry
        let m = server_hello_group(&[3; 32], &[], GROUP_SECP256R1, &[4; 65], Alg::Aes256Gcm);
        assert_eq!(
            sh(&m, &offer(false, Some(Alg::Aes128Gcm), &[GROUP_SECP256R1])).alert,
            alert::ILLEGAL_PARAMETER
        );
        // an extension that is not allowed in a HelloRetryRequest
        let mut e3 = e.clone();
        put_ext(&mut e3, ext::PRE_SHARED_KEY, &[0, 0]);
        let m = server_hello_body(&HRR_RANDOM, &[], Alg::Aes128Gcm, &e3);
        assert_eq!(sh(&m, &o).alert, alert::UNSUPPORTED_EXTENSION);
        // a key_share of the wrong size
        let mut e4 = Vec::new();
        put_ext(&mut e4, ext::SUPPORTED_VERSIONS, &TLS13.to_be_bytes());
        put_ext(&mut e4, ext::KEY_SHARE, &[0, 0x17, 0]);
        let m = server_hello_body(&HRR_RANDOM, &[], Alg::Aes128Gcm, &e4);
        assert_eq!(sh(&m, &o).alert, alert::DECODE_ERROR);
    }

    #[test]
    fn server_hello_for_every_group_and_suite() {
        let o = offer(false, None, &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]);
        for (g, len) in [(GROUP_X25519, 32), (GROUP_SECP256R1, 65), (GROUP_SECP384R1, 97)] {
            for alg in [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm] {
                let m = server_hello_group(&[3; 32], &[], g, &vec![4; len], alg);
                assert_eq!(
                    parse_server_hello_msg(body(&m), &o).unwrap(),
                    ServerHelloMsg::Hello { group: g, share: vec![4; len], alg, psk: None }
                );
                // a share of the wrong size for its group
                let bad = server_hello_group(&[3; 32], &[], g, &vec![4; len - 1], alg);
                assert_eq!(parse_server_hello_msg(body(&bad), &o).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
            }
        }
        // a group the client sent no share for
        let m = server_hello_group(&[3; 32], &[], GROUP_SECP384R1, &[4; 97], Alg::Aes128Gcm);
        assert_eq!(
            parse_server_hello_msg(body(&m), &offer(false, None, &[GROUP_X25519])).unwrap_err().alert,
            alert::ILLEGAL_PARAMETER
        );
    }

    #[test]
    fn suite_choice_follows_the_preference_list() {
        let offered = [0x1302u16, 0x1301, 0x1303];
        assert_eq!(choose_suite(&offered, &DEFAULT_SUITES), Some(Alg::ChaCha20Poly1305));
        assert_eq!(choose_suite(&offered, &[Alg::Aes256Gcm, Alg::Aes128Gcm]), Some(Alg::Aes256Gcm));
        assert_eq!(choose_suite(&[0x1304], &DEFAULT_SUITES), None);
        assert_eq!(choose_suite(&offered, &[]), None);
    }
}

#[cfg(test)]
mod psk_tests {
    use super::*;

    fn params<'a>(psk: Option<PskParams<'a>>) -> ClientHelloParams<'a> {
        ClientHelloParams {
            psk_modes: &[],
            pha: false,
            cert_comp: false,
            dc_algs: &[],
            random: &[7; 32],
            session_id: &[],
            suites: &[Alg::ChaCha20Poly1305],
            groups: &[GROUP_X25519],
            shares: &[(GROUP_X25519, &[5; 32])],
            server_name: None,
            sig_algs: &[SIG_ED25519],
            sig_algs_cert: None,
            alpn: &[],
            cookie: Some(b"c"),
            psk,
            tls12_suites: &[],
            ocsp: false,
            tls13: true,
         ticket12: None, ech: None, early_data: false }
    }

    fn with_psk(ids: &[(&[u8], u32)], hl: usize) -> Vec<u8> {
        build_client_hello(&params(Some(PskParams { identities: ids, hash_len: hl })))
    }

    #[test]
    fn psk_offer_round_trips_and_binders_cover_the_prefix() {
        let mut m = with_psk(&[(b"ticket-one", 7), (b"two", 9)], 32);
        let p = parse_client_hello(&m[4..]).unwrap();
        let o = p.psk.as_ref().unwrap();
        assert_eq!(o.identities, vec![(b"ticket-one".to_vec(), 7), (b"two".to_vec(), 9)]);
        assert_eq!(o.binders, vec![vec![0u8; 32]; 2]);
        assert_eq!(o.binders_wire_len, binders_wire_len(2, 32));
        assert_eq!(p.psk_modes, vec![PSK_DHE_KE]);
        let before = m[..m.len() - o.binders_wire_len].to_vec();
        let b1 = [1u8; 32];
        let b2 = [2u8; 32];
        set_binders(&mut m, &[&b1, &b2]);
        assert_eq!(&m[..m.len() - binders_wire_len(2, 32)], &before[..], "the part the binders cover is untouched");
        let p = parse_client_hello(&m[4..]).unwrap();
        assert_eq!(p.psk.unwrap().binders, vec![b1.to_vec(), b2.to_vec()]);
    }

    #[test]
    fn sha384_binders_have_48_bytes() {
        let m = with_psk(&[(b"t", 0)], 48);
        let p = parse_client_hello(&m[4..]).unwrap();
        assert_eq!(p.psk.unwrap().binders[0].len(), 48);
    }

    /// The ClientHello body with its extension block rebuilt by `f`.
    fn rewrite(m: &[u8], f: impl Fn(&mut Vec<(u16, Vec<u8>)>)) -> Vec<u8> {
        let body = &m[4..];
        let mut r = Rd(body);
        let head_len = {
            r.u16().unwrap();
            r.take(32).unwrap();
            r.vec8().unwrap();
            r.vec16().unwrap();
            r.vec8().unwrap();
            body.len() - r.0.len()
        };
        let exts = parse_extensions(r.vec16().unwrap()).unwrap();
        let mut v: Vec<(u16, Vec<u8>)> = exts.into_iter().map(|(t, d)| (t, d.to_vec())).collect();
        f(&mut v);
        let mut e = Vec::new();
        for (t, d) in &v {
            put_ext(&mut e, *t, d);
        }
        let mut out = body[..head_len].to_vec();
        put_vec16(&mut out, &e);
        message(msg::CLIENT_HELLO, &out)
    }

    /// RFC 8446 section 4.2.3: signature_algorithms is for clients that want a certificate. A PSK-only ClientHello without it (Mbed TLS
    /// sends one) parses and is flagged; without a PSK offer the extension stays required.
    #[test]
    fn psk_hello_may_leave_out_signature_algorithms() {
        let m = with_psk(&[(b"t", 0)], 32);
        let no_sigs = rewrite(&m, |v| v.retain(|(t, _)| *t != ext::SIGNATURE_ALGORITHMS));
        let p = parse_client_hello(&no_sigs[4..]).unwrap();
        assert!(p.sig_algs_absent && p.sig_algs.is_empty() && p.psk.is_some());
        assert!(!parse_client_hello(&m[4..]).unwrap().sig_algs_absent);
        let plain = build_client_hello(&params(None));
        let no_sigs_plain = rewrite(&plain, |v| v.retain(|(t, _)| *t != ext::SIGNATURE_ALGORITHMS));
        assert_eq!(parse_client_hello(&no_sigs_plain[4..]).unwrap_err().alert, alert::MISSING_EXTENSION);
    }

    /// RFC 8446 section 9.2: a PSK-only ClientHello may leave out supported_groups and key_share together; one without the other, or
    /// either one without a PSK offer, is still refused.
    #[test]
    fn psk_hello_may_leave_out_groups_and_key_share_together() {
        let m = with_psk(&[(b"t", 0)], 32);
        let none = rewrite(&m, |v| v.retain(|(t, _)| *t != ext::SUPPORTED_GROUPS && *t != ext::KEY_SHARE));
        let p = parse_client_hello(&none[4..]).unwrap();
        assert!(p.groups.is_empty() && p.shares.is_empty() && p.psk.is_some());
        let only_groups = rewrite(&m, |v| v.retain(|(t, _)| *t != ext::KEY_SHARE));
        assert_eq!(parse_client_hello(&only_groups[4..]).unwrap_err().alert, alert::MISSING_EXTENSION);
        let only_shares = rewrite(&m, |v| v.retain(|(t, _)| *t != ext::SUPPORTED_GROUPS));
        assert_eq!(parse_client_hello(&only_shares[4..]).unwrap_err().alert, alert::MISSING_EXTENSION);
        let plain = build_client_hello(&params(None));
        let plain_none = rewrite(&plain, |v| v.retain(|(t, _)| *t != ext::SUPPORTED_GROUPS && *t != ext::KEY_SHARE));
        assert_eq!(parse_client_hello(&plain_none[4..]).unwrap_err().alert, alert::MISSING_EXTENSION);
    }

    #[test]
    fn psk_must_be_last_and_come_with_modes() {
        let m = with_psk(&[(b"t", 0)], 32);
        let moved = rewrite(&m, |v| {
            let i = v.iter().position(|(t, _)| *t == ext::PRE_SHARED_KEY).unwrap();
            let x = v.remove(i);
            v.insert(0, x);
        });
        assert_eq!(parse_client_hello(&moved[4..]).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        let no_modes = rewrite(&m, |v| v.retain(|(t, _)| *t != ext::PSK_KEY_EXCHANGE_MODES));
        assert_eq!(parse_client_hello(&no_modes[4..]).unwrap_err().alert, alert::MISSING_EXTENSION);
        let empty_modes = rewrite(&m, |v| {
            for (t, d) in v.iter_mut() {
                if *t == ext::PSK_KEY_EXCHANGE_MODES {
                    *d = vec![0];
                }
            }
        });
        assert_eq!(parse_client_hello(&empty_modes[4..]).unwrap_err().alert, alert::DECODE_ERROR);
    }

    #[test]
    fn psk_identity_and_binder_counts_must_match() {
        let m = with_psk(&[(b"a", 0), (b"b", 0)], 32);
        let one_binder = rewrite(&m, |v| {
            for (t, d) in v.iter_mut() {
                if *t == ext::PRE_SHARED_KEY {
                    let ids_len = u16::from_be_bytes([d[0], d[1]]) as usize;
                    let mut nd = d[..2 + ids_len].to_vec();
                    put_vec16(&mut nd, &[{ 32u8 }].iter().chain([0u8; 32].iter()).copied().collect::<Vec<u8>>());
                    *d = nd;
                }
            }
        });
        assert_eq!(parse_client_hello(&one_binder[4..]).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        let short = rewrite(&m, |v| {
            for (t, d) in v.iter_mut() {
                if *t == ext::PRE_SHARED_KEY {
                    let ids_len = u16::from_be_bytes([d[0], d[1]]) as usize;
                    let mut nd = d[..2 + ids_len].to_vec();
                    let mut bl = Vec::new();
                    put_vec8(&mut bl, &[0u8; 31]);
                    put_vec8(&mut bl, &[0u8; 31]);
                    put_vec16(&mut nd, &bl);
                    *d = nd;
                }
            }
        });
        assert_eq!(parse_client_hello(&short[4..]).unwrap_err().alert, alert::DECODE_ERROR);
    }

    #[test]
    fn server_hello_psk_selection_is_bounded_by_the_offer() {
        let sh = server_hello_psk(&[3; 32], &[], GROUP_X25519, &[4; 32], Alg::ChaCha20Poly1305, Some(1));
        let offer = |n| Offer {
            session_id: &[],
            suites: &[Alg::ChaCha20Poly1305],
            groups: &[GROUP_X25519],
            shared_groups: &[GROUP_X25519],
            allow_retry: false,
            required_suite: None,
            psk_identities: n,
            psk_ke: false,
            ech: false,
        };
        assert_eq!(parse_server_hello_msg(&sh[4..], &offer(2)).unwrap(), ServerHelloMsg::Hello {
            group: GROUP_X25519,
            share: vec![4; 32],
            alg: Alg::ChaCha20Poly1305,
            psk: Some(1)
        });
        assert_eq!(parse_server_hello_msg(&sh[4..], &offer(1)).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        assert_eq!(parse_server_hello_msg(&sh[4..], &offer(0)).unwrap_err().alert, alert::UNSUPPORTED_EXTENSION);
    }

    #[test]
    fn new_session_ticket_round_trips_and_is_checked() {
        let m = new_session_ticket(3600, 0xdead_beef, &[0, 1], b"opaque ticket");
        assert_eq!(m[0], msg::NEW_SESSION_TICKET);
        let n = parse_new_session_ticket(&m[4..]).unwrap();
        assert_eq!(n, NewSessionTicket { lifetime: 3600, age_add: 0xdead_beef, nonce: vec![0, 1], ticket: b"opaque ticket".to_vec(), max_early: 0 });
        let too_long = new_session_ticket(MAX_TICKET_LIFETIME + 1, 0, &[], b"t");
        assert_eq!(parse_new_session_ticket(&too_long[4..]).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        let mut trunc = m[4..].to_vec();
        trunc.pop();
        assert!(parse_new_session_ticket(&trunc).is_err());
        let mut empty_ticket = Vec::new();
        empty_ticket.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(parse_new_session_ticket(&empty_ticket).is_err());
    }
}

// ---------------------------------------------------------------------------------------------
// QUIC (RFC 9001): the quic_transport_parameters extension
// ---------------------------------------------------------------------------------------------

/// The quic_transport_parameters of a ClientHello body (without the 4-byte message header): `None` when absent. A duplicate
/// extension is refused by the generic extension parser.
pub fn client_hello_quic_tp(body: &[u8]) -> Result<Option<Vec<u8>>, HsError> {
    let mut r = Rd(body);
    r.take(2)?; // legacy_version
    r.take(32)?; // random
    r.vec8()?; // legacy_session_id
    r.vec16()?; // cipher_suites
    r.vec8()?; // legacy_compression_methods
    let block = r.vec16()?;
    let exts = parse_extensions(block)?;
    Ok(find(&exts, ext::QUIC_TRANSPORT_PARAMETERS).map(<[u8]>::to_vec))
}

/// Appends a quic_transport_parameters extension to an EncryptedExtensions message.
pub fn encrypted_extensions_add_quic_tp(msg_bytes: &[u8], tp: &[u8]) -> Vec<u8> {
    let body = &msg_bytes[4..];
    let mut e = body[2..].to_vec();
    put_ext(&mut e, ext::QUIC_TRANSPORT_PARAMETERS, tp);
    let mut b = Vec::new();
    put_vec16(&mut b, &e);
    message(msg::ENCRYPTED_EXTENSIONS, &b)
}

/// Splits the quic_transport_parameters out of an EncryptedExtensions body (without the message header): the body without
/// that extension (so the ordinary parser sees what it knows) and the parameters, if present.
pub fn encrypted_extensions_split_quic_tp(body: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), HsError> {
    let mut r = Rd(body);
    let block = r.vec16()?;
    r.done()?;
    let mut rest = Vec::new();
    let mut tp = None;
    for (ty, data) in parse_extensions(block)? {
        if ty == ext::QUIC_TRANSPORT_PARAMETERS {
            tp = Some(data.to_vec());
        } else {
            put_ext(&mut rest, ty, data);
        }
    }
    let mut b = Vec::new();
    put_vec16(&mut b, &rest);
    Ok((b, tp))
}

#[cfg(test)]
mod cert_compression_tests {
    use super::*;

    fn body_of(m: &[u8]) -> &[u8] {
        assert_eq!(m[0], msg::COMPRESSED_CERTIFICATE);
        &m[4..]
    }

    #[test]
    fn a_compressed_certificate_round_trips() {
        let cert: Vec<u8> = (0..3000u32).map(|i| (i % 97) as u8).collect();
        let m = compressed_certificate(&cert);
        assert!(m.len() < cert.len());
        assert_eq!(decompress_certificate(body_of(&m), true).unwrap(), cert);
    }

    #[test]
    fn every_way_the_message_can_be_wrong_is_refused_with_the_right_alert() {
        let cert = vec![7u8; 2000];
        let m = compressed_certificate(&cert);
        let b = body_of(&m).to_vec();
        // not offered / unknown algorithm: illegal_parameter
        assert_eq!(decompress_certificate(&b, false).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        let mut x = b.clone();
        x[1] = 2; // brotli
        assert_eq!(decompress_certificate(&x, true).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        // announced length wrong in either direction, zero, or above the handshake cap: bad_certificate
        for ul in [1999usize, 2001, 0, MAX_HANDSHAKE_BODY + 1, 0xff_ffff] {
            let mut x = b.clone();
            x[2..5].copy_from_slice(&(ul as u32).to_be_bytes()[1..]);
            assert_eq!(decompress_certificate(&x, true).unwrap_err().alert, alert::BAD_CERTIFICATE, "{ul}");
        }
        // inner length field disagrees with the message length, truncation, trailing bytes: decode_error
        let mut x = b.clone();
        x.push(0);
        assert_eq!(decompress_certificate(&x, true).unwrap_err().alert, alert::DECODE_ERROR);
        assert_eq!(decompress_certificate(&b[..b.len() - 1], true).unwrap_err().alert, alert::DECODE_ERROR);
        assert_eq!(decompress_certificate(&b[..7], true).unwrap_err().alert, alert::DECODE_ERROR);
        // damaged zlib data (checksum): bad_certificate
        let mut x = b.clone();
        *x.last_mut().unwrap() ^= 1;
        assert_eq!(decompress_certificate(&x, true).unwrap_err().alert, alert::BAD_CERTIFICATE);
    }

    #[test]
    fn a_bomb_is_stopped_at_the_announced_length() {
        // 16 MiB of zeros compress to about 100 KB with our fixed-Huffman compressor (zlib makes about 16 KB); announce 1000 bytes: refused without producing the 16 MiB
        let c = crate::tls::deflate::compress_zlib(&vec![0u8; 16 << 20]);
        assert!(c.len() < 200_000 && c.len() * 100 < 16 << 20);
        let mut b = Vec::new();
        put_u16(&mut b, CERT_COMP_ZLIB);
        b.extend_from_slice(&1000u32.to_be_bytes()[1..]);
        put_vec24(&mut b, &c);
        assert_eq!(decompress_certificate(&b, true).unwrap_err().alert, alert::BAD_CERTIFICATE);
    }

    #[test]
    fn the_extension_body_is_checked() {
        assert_eq!(parse_cert_comp_algs(&[2, 0, 1]).unwrap(), vec![1]);
        assert_eq!(parse_cert_comp_algs(&[4, 0, 2, 0, 1]).unwrap(), vec![2, 1]);
        for bad in [&[][..], &[0], &[1, 0], &[2, 0], &[3, 0, 1, 0], &[2, 0, 1, 0], &[4, 0, 1]] {
            assert_eq!(parse_cert_comp_algs(bad).unwrap_err().alert, alert::DECODE_ERROR, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod delegated_credential_tests {
    use super::*;

    fn entry_with(exts: &[(u16, &[u8])], second: bool) -> Vec<u8> {
        let mut list = Vec::new();
        for i in 0..(if second { 2 } else { 1 }) {
            put_vec24(&mut list, &[0x30, 0x00]);
            let mut e = Vec::new();
            for (t, d) in exts {
                if i == 0 || second {
                    put_ext(&mut e, *t, d);
                }
            }
            put_vec16(&mut list, &e);
        }
        let mut b = vec![0];
        put_vec24(&mut b, &list);
        b
    }

    #[test]
    fn client_extension_lists() {
        assert_eq!(parse_dc_algs(&[0, 4, 0x04, 0x03, 0x08, 0x07]).unwrap(), vec![0x0403, 0x0807]);
        for bad in [&[][..], &[0, 0], &[0, 2, 4], &[0, 3, 4, 3, 8], &[0, 4, 4, 3], &[0, 2, 4, 3, 9], &[0, 5, 4, 3, 8, 7, 1]] {
            assert!(parse_dc_algs(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_credential_in_the_leaf_entry_is_returned_only_when_offered() {
        let body = entry_with(&[(ext::DELEGATED_CREDENTIAL, &[1, 2, 3])], false);
        let (chain, _, dc) = parse_certificate_chain_dc(&body, false, true).unwrap();
        assert_eq!((chain.len(), dc), (1, Some(vec![1, 2, 3])));
        assert_eq!(parse_certificate_chain_dc(&body, false, false).unwrap_err().alert, alert::UNSUPPORTED_EXTENSION, "unsolicited");
        assert_eq!(parse_certificate_chain_status(&body, true).unwrap_err().alert, alert::UNSUPPORTED_EXTENSION);
    }

    #[test]
    fn only_the_leaf_may_carry_one_and_only_once_and_not_empty() {
        let two = entry_with(&[(ext::DELEGATED_CREDENTIAL, &[1])], true);
        assert!(parse_certificate_chain_dc(&two, false, true).is_err(), "second entry carries one too");
        let twice = entry_with(&[(ext::DELEGATED_CREDENTIAL, &[1]), (ext::DELEGATED_CREDENTIAL, &[2])], false);
        assert!(parse_certificate_chain_dc(&twice, false, true).is_err());
        let empty = entry_with(&[(ext::DELEGATED_CREDENTIAL, &[])], false);
        assert_eq!(parse_certificate_chain_dc(&empty, false, true).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
    }

    #[test]
    fn the_server_message_carries_it_in_the_leaf_entry_only() {
        let a = [0x30u8, 0x00];
        let b = [0x30u8, 0x01, 0x00];
        let m = certificate_chain_dc(&[&a, &b], None, Some(&[9, 9]));
        let (chain, _, dc) = parse_certificate_chain_dc(&m[4..], false, true).unwrap();
        assert_eq!((chain.len(), dc), (2, Some(vec![9, 9])));
        assert_eq!(certificate_chain_dc(&[&a, &b], None, None), certificate_chain_status(&[&a, &b], None));
    }
}
