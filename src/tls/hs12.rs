//! TLS 1.2 handshake messages (RFC 5246) for the secure subset FerroTLS accepts: ECDHE (RFC 8422) with an AEAD
//! suite, the Extended Master Secret (RFC 7627) and secure renegotiation signalling (RFC 5746, never used).
//! Parsers are strict: anything unexpected is a fatal error, never ignored.

use super::handshake::{
    err, ext, find, message, parse_alpn_list, parse_extensions, parse_server_name, put_ext, put_u16, put_vec16, put_vec24,
    put_vec8, u16_list, HsError, Rd, TLS12, TLS13,
};
use super::handshake::alert;

pub mod msg {
    pub const SERVER_KEY_EXCHANGE: u8 = 12;
    pub const SERVER_HELLO_DONE: u8 = 14;
    pub const CLIENT_KEY_EXCHANGE: u8 = 16;
    pub const CERTIFICATE_STATUS: u8 = 22;
}

/// TLS_FALLBACK_SCSV (RFC 7507).
pub const FALLBACK_SCSV: u16 = 0x5600;
pub const MAX_CHAIN: usize = 10;

/// The versions a ClientHello offers.
pub struct ClientVersions {
    pub legacy: u16,
    pub supported: Option<Vec<u16>>,
    /// TLS_FALLBACK_SCSV is among the cipher suites (RFC 7507).
    pub fallback_scsv: bool,
}

impl ClientVersions {
    pub fn offers13(&self) -> bool {
        self.supported.as_ref().is_some_and(|s| s.contains(&TLS13))
    }
    pub fn offers12(&self) -> bool {
        match &self.supported {
            Some(s) => s.contains(&TLS12),
            None => self.legacy >= TLS12,
        }
    }
}

pub fn client_hello_versions(body: &[u8]) -> Result<ClientVersions, HsError> {
    let mut r = Rd(body);
    let legacy = r.u16()?;
    r.take(32)?;
    r.vec8()?;
    let fallback_scsv = r.vec16()?.chunks_exact(2).any(|c| u16::from_be_bytes([c[0], c[1]]) == FALLBACK_SCSV);
    r.vec8()?;
    if r.is_empty() {
        return Ok(ClientVersions { legacy, supported: None, fallback_scsv });
    }
    let exts = parse_extensions(r.vec16()?)?;
    r.done()?;
    let supported = match find(&exts, ext::SUPPORTED_VERSIONS) {
        None => None,
        Some(d) => {
            let mut vr = Rd(d);
            let list = vr.vec8()?;
            vr.done()?;
            if list.is_empty() || list.len() % 2 != 0 {
                return err(alert::DECODE_ERROR, "bad supported_versions list");
            }
            Some(u16_list(list)?)
        }
    };
    Ok(ClientVersions { legacy, supported, fallback_scsv })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello12 {
    pub random: [u8; 32],
    pub suites: Vec<u16>,
    pub server_name: Option<String>,
    pub alpn: Option<Vec<Vec<u8>>>,
    pub sig_algs: Vec<u16>,
    pub groups: Vec<u16>,
    /// The client offered TLS_FALLBACK_SCSV: it is retrying after a failed attempt with a higher version.
    pub fallback_scsv: bool,
    /// The client signalled secure renegotiation (RFC 5746): the SCSV or an empty renegotiation_info. Only then may the
    /// ServerHello carry renegotiation_info (section 3.6).
    pub secure_reneg: bool,
    /// The client asked for a stapled OCSP response.
    pub status_request: bool,
    /// The legacy_session_id the client sent (a resumption by ticket is accepted by echoing it).
    pub session_id: Vec<u8>,
    /// The client's session_ticket extension (RFC 5077): `None` when absent, empty when it only asks for a new ticket.
    pub session_ticket: Option<Vec<u8>>,
    /// The raw `use_srtp` extension data (RFC 5764), when present; only DTLS looks at it.
    pub use_srtp: Option<Vec<u8>>,
    /// The raw `connection_id` extension data (RFC 9146), when present; only DTLS looks at it.
    pub connection_id: Option<Vec<u8>>,
    /// The client sent extended_master_secret (RFC 7627). Always `true` unless the parser was told to allow a client without it.
    pub ems: bool,
}

pub fn parse_client_hello12(body: &[u8]) -> Result<ClientHello12, HsError> {
    parse_client_hello12_ems(body, false)
}

/// As `parse_client_hello12`; `allow_no_ems` accepts a hello without extended_master_secret (legacy master secret, no resumption).
pub fn parse_client_hello12_ems(body: &[u8], allow_no_ems: bool) -> Result<ClientHello12, HsError> {
    let mut r = Rd(body);
    if r.u16()? < TLS12 {
        return err(alert::PROTOCOL_VERSION, "client_version below TLS 1.2");
    }
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let session_id = r.vec8()?.to_vec();
    if session_id.len() > 32 {
        return err(alert::ILLEGAL_PARAMETER, "session_id longer than 32 bytes");
    }
    let suites = r.vec16()?;
    if suites.len() < 2 {
        return err(alert::DECODE_ERROR, "empty cipher suite list");
    }
    let suites = u16_list(suites)?;
    if !r.vec8()?.contains(&0) {
        return err(alert::ILLEGAL_PARAMETER, "the client does not offer the null compression method");
    }
    if r.is_empty() {
        return err(alert::HANDSHAKE_FAILURE, if allow_no_ems { "no extensions: signature_algorithms is required" } else { "no extensions: extended_master_secret is required" });
    }
    let block = r.vec16()?;
    r.done()?;
    let exts = parse_extensions(block)?;
    let ems = match find(&exts, ext::EXTENDED_MASTER_SECRET) {
        Some([]) => true,
        Some(_) => return err(alert::DECODE_ERROR, "extended_master_secret must be empty"),
        None if allow_no_ems => false,
        None => return err(alert::HANDSHAKE_FAILURE, "the client lacks extended_master_secret (RFC 7627), which TLS 1.2 here requires"),
    };
    if let Some(d) = find(&exts, ext::RENEGOTIATION_INFO) {
        if d != [0] {
            return err(alert::HANDSHAKE_FAILURE, "renegotiation_info of an initial handshake must be empty");
        }
    }
    let server_name = match find(&exts, ext::SERVER_NAME) {
        Some(d) => parse_server_name(d)?,
        None => None,
    };
    let alpn = match find(&exts, ext::ALPN) {
        Some(d) => Some(parse_alpn_list(d)?),
        None => None,
    };
    let Some(sigs) = find(&exts, ext::SIGNATURE_ALGORITHMS) else {
        return err(alert::HANDSHAKE_FAILURE, "signature_algorithms missing");
    };
    let mut sr = Rd(sigs);
    let sig_algs = u16_list(sr.vec16()?)?;
    sr.done()?;
    let Some(groups) = find(&exts, ext::SUPPORTED_GROUPS) else {
        return err(alert::HANDSHAKE_FAILURE, "supported_groups missing");
    };
    let mut gr = Rd(groups);
    let groups = u16_list(gr.vec16()?)?;
    gr.done()?;
    let fallback_scsv = suites.contains(&FALLBACK_SCSV);
    let secure_reneg = suites.contains(&0x00ff) || find(&exts, ext::RENEGOTIATION_INFO).is_some();
    let status_request = super::handshake::parse_status_request(find(&exts, ext::STATUS_REQUEST))?;
    let session_ticket = find(&exts, ext::SESSION_TICKET).map(<[u8]>::to_vec);
    let use_srtp = find(&exts, ext::USE_SRTP).map(<[u8]>::to_vec);
    let connection_id = find(&exts, ext::CONNECTION_ID).map(<[u8]>::to_vec);
    Ok(ClientHello12 { random, suites, server_name, alpn, sig_algs, groups, fallback_scsv, secure_reneg, status_request, session_id, session_ticket, use_srtp, connection_id, ems })
}

/// ServerHello of TLS 1.2 for a full handshake without tickets: no session id, the extensions we support, nothing else.
pub fn server_hello12(random: &[u8; 32], suite: u16, alpn: Option<&[u8]>, sni_matched: bool, status_ack: bool) -> Vec<u8> {
    server_hello12_ex(random, suite, alpn, sni_matched, status_ack, &[], false, true)
}

/// ServerHello of TLS 1.2. `session_id` is echoed only to accept a resumption; `ticket_ack` says a NewSessionTicket
/// follows (RFC 5077 section 3.2: an empty session_ticket extension).
pub fn server_hello12_ex(random: &[u8; 32], suite: u16, alpn: Option<&[u8]>, sni_matched: bool, status_ack: bool, session_id: &[u8], ticket_ack: bool, secure_reneg: bool) -> Vec<u8> {
    server_hello12_full(random, suite, alpn, sni_matched, status_ack, session_id, ticket_ack, secure_reneg, true)
}

/// As `server_hello12_ex`; `ems` false leaves out extended_master_secret (only for a client that did not offer it, opt-in).
pub fn server_hello12_full(random: &[u8; 32], suite: u16, alpn: Option<&[u8]>, sni_matched: bool, status_ack: bool, session_id: &[u8], ticket_ack: bool, secure_reneg: bool, ems: bool) -> Vec<u8> {
    let mut b = Vec::new();
    put_u16(&mut b, TLS12);
    b.extend_from_slice(random);
    put_vec8(&mut b, session_id);
    put_u16(&mut b, suite);
    b.push(0);
    let mut e = Vec::new();
    if secure_reneg {
        put_ext(&mut e, ext::RENEGOTIATION_INFO, &[0]);
    }
    if ems {
        put_ext(&mut e, ext::EXTENDED_MASTER_SECRET, &[]);
    }
    if sni_matched {
        put_ext(&mut e, ext::SERVER_NAME, &[]);
    }
    if status_ack {
        put_ext(&mut e, ext::STATUS_REQUEST, &[]);
    }
    if ticket_ack {
        put_ext(&mut e, ext::SESSION_TICKET, &[]);
    }
    if let Some(p) = alpn {
        let mut names = Vec::new();
        put_vec8(&mut names, p);
        let mut list = Vec::new();
        put_vec16(&mut list, &names);
        put_ext(&mut e, ext::ALPN, &list);
    }
    put_vec16(&mut b, &e);
    message(super::handshake::msg::SERVER_HELLO, &b)
}

type Head<'a> = (u16, [u8; 32], u16, Vec<(u16, &'a [u8])>, &'a [u8]);

fn server_hello_head(body: &[u8]) -> Result<Head<'_>, HsError> {
    let mut r = Rd(body);
    let legacy = r.u16()?;
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let sid = r.vec8()?;
    if sid.len() > 32 {
        return err(alert::ILLEGAL_PARAMETER, "session_id longer than 32 bytes");
    }
    let suite = r.u16()?;
    if r.u8()? != 0 {
        return err(alert::ILLEGAL_PARAMETER, "compression selected");
    }
    let exts = if r.is_empty() { Vec::new() } else { parse_extensions(r.vec16()?)? };
    r.done()?;
    Ok((legacy, random, suite, exts, sid))
}

/// True when a ServerHello selects TLS 1.3 (it carries supported_versions); false means TLS 1.2 or older.
pub fn server_hello_is_tls13(body: &[u8]) -> Result<bool, HsError> {
    let (_, _, _, exts, _) = server_hello_head(body)?;
    Ok(find(&exts, ext::SUPPORTED_VERSIONS).is_some())
}

pub struct ServerHello12 {
    pub random: [u8; 32],
    pub suite: u16,
    pub alpn: Option<Vec<u8>>,
    /// The server will send a CertificateStatus message (status_request acknowledged).
    pub status_ack: bool,
    /// The server accepts the offered ticket: it echoed the session id (abbreviated handshake follows).
    pub resumed: bool,
    /// The server will send a NewSessionTicket (empty session_ticket extension).
    pub ticket_ack: bool,
    /// The raw `use_srtp` extension data (DTLS-SRTP), when the server sent one and the caller offered it.
    pub srtp: Option<Vec<u8>>,
    /// The raw `connection_id` extension data (RFC 9146), when the server sent one and the caller offered it.
    pub connection_id: Option<Vec<u8>>,
    /// The server sent extended_master_secret. `false` only when the caller allowed a server without it.
    pub ems: bool,
}

/// Parses a TLS 1.2 ServerHello against what the client offered.
pub fn parse_server_hello12(
    body: &[u8],
    offered_suites: &[u16],
    offered_alpn: &[Vec<u8>],
    sni_sent: bool,
    sid_sent: &[u8],
    ocsp_offered: bool,
) -> Result<ServerHello12, HsError> {
    parse_server_hello12_ex(body, offered_suites, offered_alpn, sni_sent, sid_sent, ocsp_offered, false)
}

/// `ticket_offered`: the ClientHello carried a session_ticket extension (empty, or a ticket for resumption).
pub fn parse_server_hello12_ex(
    body: &[u8],
    offered_suites: &[u16],
    offered_alpn: &[Vec<u8>],
    sni_sent: bool,
    sid_sent: &[u8],
    ocsp_offered: bool,
    ticket_offered: bool,
) -> Result<ServerHello12, HsError> {
    parse_server_hello12_srtp(body, offered_suites, offered_alpn, sni_sent, sid_sent, ocsp_offered, ticket_offered, false, false)
}

/// As `parse_server_hello12_ex`; `srtp_offered` allows the `use_srtp` extension (DTLS-SRTP), returned raw in `srtp`.
pub fn parse_server_hello12_srtp(
    body: &[u8],
    offered_suites: &[u16],
    offered_alpn: &[Vec<u8>],
    sni_sent: bool,
    sid_sent: &[u8],
    ocsp_offered: bool,
    ticket_offered: bool,
    srtp_offered: bool,
    cid_offered: bool,
) -> Result<ServerHello12, HsError> {
    parse_server_hello12_full(body, offered_suites, offered_alpn, sni_sent, sid_sent, ocsp_offered, ticket_offered, srtp_offered, cid_offered, false)
}

/// As `parse_server_hello12_srtp`; `allow_no_ems` accepts a server that omits extended_master_secret in a FULL handshake
/// (the caller then derives the legacy master secret). A resumption without it is always refused.
pub fn parse_server_hello12_full(
    body: &[u8],
    offered_suites: &[u16],
    offered_alpn: &[Vec<u8>],
    sni_sent: bool,
    sid_sent: &[u8],
    ocsp_offered: bool,
    ticket_offered: bool,
    srtp_offered: bool,
    cid_offered: bool,
    allow_no_ems: bool,
) -> Result<ServerHello12, HsError> {
    let (legacy, random, suite, exts, sid) = server_hello_head(body)?;
    // Echoing our session id announces resumption: only meaningful when we offered a ticket (the server cannot have
    // another session of ours), and the TLS 1.3 compatibility id must not leak into a 1.2 full handshake.
    let resumed = !sid_sent.is_empty() && sid == sid_sent;
    if resumed && !ticket_offered {
        return err(alert::ILLEGAL_PARAMETER, "the server echoed the client's session id in a TLS 1.2 full handshake");
    }
    if legacy != TLS12 {
        return err(alert::PROTOCOL_VERSION, "the server selected a TLS version below 1.2");
    }
    if !offered_suites.contains(&suite) || super::tls12::suite12(suite).is_none() {
        return err(alert::ILLEGAL_PARAMETER, "the server selected a cipher suite that was not offered");
    }
    let (mut ems, mut reneg, mut alpn, mut status_ack, mut ticket_ack) = (false, false, None, false, false);
    let mut srtp: Option<Vec<u8>> = None;
    let mut connection_id: Option<Vec<u8>> = None;
    for (ty, data) in &exts {
        match *ty {
            ext::EXTENDED_MASTER_SECRET => {
                if !data.is_empty() {
                    return err(alert::DECODE_ERROR, "extended_master_secret must be empty");
                }
                ems = true;
            }
            ext::RENEGOTIATION_INFO => {
                if *data != [0] {
                    return err(alert::HANDSHAKE_FAILURE, "renegotiation_info of an initial handshake must be empty");
                }
                reneg = true;
            }
            ext::SERVER_NAME => {
                if !sni_sent || !data.is_empty() {
                    return err(alert::UNSUPPORTED_EXTENSION, "unsolicited server_name");
                }
            }
            ext::STATUS_REQUEST => {
                if !ocsp_offered || !data.is_empty() {
                    return err(alert::UNSUPPORTED_EXTENSION, "unsolicited or malformed status_request");
                }
                status_ack = true;
            }
            ext::SESSION_TICKET => {
                if !ticket_offered || !data.is_empty() {
                    return err(alert::UNSUPPORTED_EXTENSION, "unsolicited or malformed session_ticket");
                }
                ticket_ack = true;
            }
            ext::EC_POINT_FORMATS => {
                let mut r = Rd(data);
                if !r.vec8()?.contains(&0) {
                    return err(alert::ILLEGAL_PARAMETER, "the server does not support uncompressed points");
                }
                r.done()?;
            }
            ext::ALPN => {
                let mut r = Rd(data);
                let list = r.vec16()?;
                r.done()?;
                let mut lr = Rd(list);
                let name = lr.vec8()?;
                lr.done()?;
                if offered_alpn.is_empty() || !offered_alpn.iter().any(|p| p == name) {
                    return err(alert::ILLEGAL_PARAMETER, "the server selected an ALPN protocol that was not offered");
                }
                alpn = Some(name.to_vec());
            }
            ext::USE_SRTP => {
                if !srtp_offered || srtp.is_some() {
                    return err(alert::UNSUPPORTED_EXTENSION, "unsolicited or repeated use_srtp");
                }
                srtp = Some(data.to_vec());
            }
            ext::CONNECTION_ID => {
                if !cid_offered || connection_id.is_some() {
                    return err(alert::UNSUPPORTED_EXTENSION, "unsolicited or repeated connection_id");
                }
                connection_id = Some(data.to_vec());
            }
            _ => return err(alert::UNSUPPORTED_EXTENSION, "unsolicited extension in ServerHello"),
        }
    }
    if !ems && !(allow_no_ems && !resumed) {
        return err(alert::HANDSHAKE_FAILURE, "the server lacks extended_master_secret (RFC 7627), which TLS 1.2 here requires");
    }
    if !reneg {
        return err(alert::HANDSHAKE_FAILURE, "the server does not signal secure renegotiation (RFC 5746)");
    }
    Ok(ServerHello12 { random, suite, alpn, status_ack, resumed, ticket_ack, srtp, connection_id, ems })
}

/// CertificateStatus (RFC 6066 section 8): status_type ocsp and the OCSPResponse.
pub fn certificate_status(ocsp: &[u8]) -> Vec<u8> {
    let mut b = vec![1];
    put_vec24(&mut b, ocsp);
    message(msg::CERTIFICATE_STATUS, &b)
}

pub fn parse_certificate_status(body: &[u8]) -> Result<Vec<u8>, HsError> {
    let mut r = Rd(body);
    if r.u8()? != 1 {
        return err(alert::ILLEGAL_PARAMETER, "CertificateStatus with an unknown status type");
    }
    let resp = r.vec24()?;
    r.done()?;
    if resp.is_empty() {
        return err(alert::DECODE_ERROR, "empty OCSP response");
    }
    Ok(resp.to_vec())
}

/// Certificate message of TLS 1.2: a bare certificate_list.
pub fn certificate12(chain: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for c in chain {
        put_vec24(&mut list, c);
    }
    let mut b = Vec::new();
    put_vec24(&mut b, &list);
    message(super::handshake::msg::CERTIFICATE, &b)
}

pub fn parse_certificate12(body: &[u8]) -> Result<Vec<Vec<u8>>, HsError> {
    let mut r = Rd(body);
    let list = r.vec24()?;
    r.done()?;
    let mut lr = Rd(list);
    let mut chain = Vec::new();
    while !lr.is_empty() {
        let c = lr.vec24()?;
        if c.is_empty() {
            return err(alert::DECODE_ERROR, "empty certificate");
        }
        if chain.len() == MAX_CHAIN {
            return err(alert::ILLEGAL_PARAMETER, "certificate chain too long");
        }
        chain.push(c.to_vec());
    }
    Ok(chain)
}

/// ServerECDHParams: named_curve, group, point.
pub fn ske_params(group: u16, point: &[u8]) -> Vec<u8> {
    let mut p = vec![3];
    put_u16(&mut p, group);
    put_vec8(&mut p, point);
    p
}

/// What the server signs: client_random || server_random || ServerECDHParams.
pub fn ske_signed(client_random: &[u8; 32], server_random: &[u8; 32], params: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(64 + params.len());
    v.extend_from_slice(client_random);
    v.extend_from_slice(server_random);
    v.extend_from_slice(params);
    v
}

pub fn server_key_exchange(params: &[u8], scheme: u16, sig: &[u8]) -> Vec<u8> {
    let mut b = params.to_vec();
    put_u16(&mut b, scheme);
    put_vec16(&mut b, sig);
    message(msg::SERVER_KEY_EXCHANGE, &b)
}

pub struct Ske {
    pub group: u16,
    pub point: Vec<u8>,
    pub params: Vec<u8>,
    pub scheme: u16,
    pub sig: Vec<u8>,
}

pub fn parse_server_key_exchange(body: &[u8]) -> Result<Ske, HsError> {
    let mut r = Rd(body);
    if r.u8()? != 3 {
        return err(alert::ILLEGAL_PARAMETER, "ServerKeyExchange does not use a named curve");
    }
    let group = r.u16()?;
    let point = r.vec8()?;
    if point.is_empty() {
        return err(alert::DECODE_ERROR, "empty ECDH point");
    }
    let params = body[..body.len() - r.0.len()].to_vec();
    let scheme = r.u16()?;
    let sig = r.vec16()?;
    r.done()?;
    if sig.is_empty() {
        return err(alert::DECODE_ERROR, "empty signature");
    }
    Ok(Ske { group, point: point.to_vec(), params, scheme, sig: sig.to_vec() })
}

/// CertificateRequest of TLS 1.2: rsa_sign and ecdsa_sign, the signature schemes, and the acceptable CAs.
pub fn certificate_request12(sig_algs: &[u16], authorities: &[&[u8]]) -> Vec<u8> {
    let mut b = Vec::new();
    put_vec8(&mut b, &[1, 64]);
    let mut s = Vec::new();
    for a in sig_algs {
        put_u16(&mut s, *a);
    }
    put_vec16(&mut b, &s);
    let mut cas = Vec::new();
    for a in authorities {
        put_vec16(&mut cas, a);
    }
    put_vec16(&mut b, &cas);
    message(13, &b)
}

/// The signature schemes the server accepts for CertificateVerify.
pub fn parse_certificate_request12(body: &[u8]) -> Result<Vec<u16>, HsError> {
    parse_certificate_request12_full(body).map(|(s, _)| s)
}

/// Like `parse_certificate_request12`, also returning the DER names of the certificate authorities the server listed (a hint; may be empty).
pub fn parse_certificate_request12_full(body: &[u8]) -> Result<(Vec<u16>, Vec<Vec<u8>>), HsError> {
    let mut r = Rd(body);
    if r.vec8()?.is_empty() {
        return err(alert::DECODE_ERROR, "empty certificate_types");
    }
    let sigs = u16_list(r.vec16()?)?;
    let mut cr = Rd(r.vec16()?);
    let mut authorities = Vec::new();
    while !cr.is_empty() {
        authorities.push(cr.vec16()?.to_vec());
    }
    r.done()?;
    if sigs.is_empty() {
        return err(alert::DECODE_ERROR, "empty supported_signature_algorithms");
    }
    Ok((sigs, authorities))
}

pub fn client_key_exchange(point: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    put_vec8(&mut b, point);
    message(msg::CLIENT_KEY_EXCHANGE, &b)
}

pub fn parse_client_key_exchange(body: &[u8]) -> Result<Vec<u8>, HsError> {
    let mut r = Rd(body);
    let p = r.vec8()?;
    r.done()?;
    if p.is_empty() {
        return err(alert::DECODE_ERROR, "empty ECDH point");
    }
    Ok(p.to_vec())
}

pub fn server_hello_done() -> Vec<u8> {
    message(msg::SERVER_HELLO_DONE, &[])
}

/// Downgrade sentinels of RFC 8446 section 4.1.3 in the last eight bytes of a server random. A client that offered
/// TLS 1.3 must reject both (a TLS 1.3 server was pushed down); a TLS 1.2-only client rejects only the TLS 1.1 one.
pub fn has_downgrade_sentinel(server_random: &[u8; 32], offered_tls13: bool) -> bool {
    server_random[24..] == *b"DOWNGRD\x00" || (offered_tls13 && server_random[24..] == *b"DOWNGRD\x01")
}

pub fn set_downgrade_sentinel(server_random: &mut [u8; 32]) {
    server_random[24..].copy_from_slice(b"DOWNGRD\x01");
}

/// signature_algorithms of a TLS 1.2-capable verifier: the TLS 1.3 set plus RSASSA-PKCS1-v1_5 SHA-256/384 (SHA-1 is
/// never offered).
/// CertificateVerify of TLS 1.2 / DTLS 1.2 (RFC 5246 section 7.4.8): the signature vector may legally be empty, and then it is a
/// signature that does not verify (decrypt_error), not a syntax error as in the shared parser.
pub fn parse_certificate_verify12(body: &[u8]) -> Result<(u16, Vec<u8>), HsError> {
    match super::handshake::parse_certificate_verify_any(body) {
        Err(e) if e.reason == "empty CertificateVerify signature" => err(alert::DECRYPT_ERROR, "empty CertificateVerify signature"),
        other => other,
    }
}

pub fn sig_algs12() -> Vec<u16> {
    let mut v = super::handshake::VERIFY_SIG_ALGS.to_vec();
    v.push(super::handshake::SIG_RSA_PKCS1_SHA256);
    v.push(super::handshake::SIG_RSA_PKCS1_SHA384);
    v
}

/// NewSessionTicket of TLS 1.2 (RFC 5077 section 3.3): lifetime hint and the opaque ticket.
pub fn new_session_ticket12(lifetime_hint: u32, ticket: &[u8]) -> Vec<u8> {
    assert!(!ticket.is_empty() && ticket.len() <= 0xffff);
    let mut b = Vec::new();
    b.extend_from_slice(&lifetime_hint.to_be_bytes());
    put_vec16(&mut b, ticket);
    message(super::handshake::msg::NEW_SESSION_TICKET, &b)
}

/// (lifetime hint, ticket). An empty ticket is refused.
pub fn parse_new_session_ticket12(body: &[u8]) -> Result<(u32, Vec<u8>), HsError> {
    let mut r = Rd(body);
    let lt = r.take(4)?;
    let hint = u32::from_be_bytes([lt[0], lt[1], lt[2], lt[3]]);
    let ticket = r.vec16()?.to_vec();
    r.done()?;
    if ticket.is_empty() {
        return err(alert::DECODE_ERROR, "empty ticket");
    }
    Ok((hint, ticket))
}

#[cfg(test)]
mod ticket_tests {
    use super::*;

    #[test]
    fn new_session_ticket12_round_trips_and_rejects_malformed() {
        let m = new_session_ticket12(3600, b"opaque");
        assert_eq!(m[0], super::super::handshake::msg::NEW_SESSION_TICKET);
        assert_eq!(parse_new_session_ticket12(&m[4..]).unwrap(), (3600, b"opaque".to_vec()));
        assert!(parse_new_session_ticket12(&m[4..m.len() - 1]).is_err());
        let mut trailing = m[4..].to_vec();
        trailing.push(0);
        assert!(parse_new_session_ticket12(&trailing).is_err());
        let empty = [0, 0, 0, 1, 0, 0];
        assert_eq!(parse_new_session_ticket12(&empty).unwrap_err().alert, alert::DECODE_ERROR);
    }

    #[test]
    fn a_server_hello_cannot_ack_a_ticket_the_client_did_not_offer_or_echo_an_id_without_one() {
        let sid = [7u8; 32];
        let sh = server_hello12_ex(&[1; 32], 0xc02f, None, false, false, &sid, true, true);
        let offered = [0xc02f];
        assert!(parse_server_hello12_ex(&sh[4..], &offered, &[], false, &sid, false, false).is_err(), "unsolicited ticket and echoed id");
        let ok = parse_server_hello12_ex(&sh[4..], &offered, &[], false, &sid, false, true).unwrap();
        assert!(ok.resumed && ok.ticket_ack);
        // RFC 5246 section 7.4.8: an empty CertificateVerify signature is a signature that fails, not a syntax error
        let empty = [0x08, 0x04, 0, 0];
        assert_eq!(parse_certificate_verify12(&empty).unwrap_err().alert, alert::DECRYPT_ERROR);
        assert_eq!(parse_certificate_verify12(&[0x08, 0x04, 0, 1, 7]).unwrap(), (0x0804, vec![7]));
        // RFC 7507: the SCSV is seen even in a hello too old for the TLS 1.2 parser
        let mut old = vec![3, 2];
        old.extend_from_slice(&[0; 32]);
        old.push(0);
        old.extend_from_slice(&[0, 4, 0x56, 0x00, 0xc0, 0x2f]);
        old.extend_from_slice(&[1, 0]);
        assert!(client_hello_versions(&old).unwrap().fallback_scsv);
        old[35 + 3] = 0x01;
        assert!(!client_hello_versions(&old).unwrap().fallback_scsv);
        // RFC 5746 section 3.6: renegotiation_info only answers a client that signalled it
        let quiet = server_hello12_ex(&[1; 32], 0xc02f, None, false, false, &[], false, false);
        let loud = server_hello12_ex(&[1; 32], 0xc02f, None, false, false, &[], false, true);
        assert_eq!(loud.len(), quiet.len() + 5, "renegotiation_info is 5 bytes: type, length, one-byte empty vector");
        let full = server_hello12_ex(&[1; 32], 0xc02f, None, false, false, &[], true, true);
        let ok = parse_server_hello12_ex(&full[4..], &offered, &[], false, &sid, false, true).unwrap();
        assert!(!ok.resumed && ok.ticket_ack);
    }
}
