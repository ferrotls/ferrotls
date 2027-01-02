//! TLS 1.2 handshakes (RFC 5246) of the secure subset, run over the same `HsIo` as TLS 1.3. Entered from `client_run`
//! when the ServerHello selects TLS 1.2 and from `server_run` when the ClientHello does not offer TLS 1.3.
//!
//! Always: ECDHE with an AEAD suite, the extended master secret (RFC 7627), empty renegotiation_info (RFC 5746),
//! certificate chain verification before the ServerKeyExchange signature is trusted, the downgrade sentinel
//! (RFC 8446 section 4.1.3) checked by clients and set by servers, TLS_FALLBACK_SCSV honoured (RFC 7507). Never: static
//! RSA key exchange, CBC/MAC suites, compression, renegotiation, session-ID resumption. Resumption works only by
//! stateless session tickets (RFC 5077) sealed by the server (`ServerConfig` tickets), never together with client
//! certificates; the resumed master secret is the extended one of the original handshake (RFC 7627 section 5.3).

use super::*;
use crate::tls::hs12 as h12;
use crate::tls::tls12::{self as t12, Opener12, Sealer12};

fn note(t: &mut Transcript, log: &mut Vec<u8>, m: &[u8]) {
    t.update(m);
    log.extend_from_slice(m);
}

fn fail(reason: &'static str, a: u8) -> HsError {
    HsError { alert: a, reason }
}

/// RSA schemes (PSS and PKCS#1) need an RSA suite; everything else (ECDSA, Ed25519) an ECDSA suite.
fn is_rsa_scheme(sc: u16) -> bool {
    matches!(sc, hs::SIG_RSA_PSS_RSAE_SHA256 | hs::SIG_RSA_PSS_RSAE_SHA384 | hs::SIG_RSA_PSS_RSAE_SHA512 | hs::SIG_RSA_PKCS1_SHA256 | hs::SIG_RSA_PKCS1_SHA384 | hs::SIG_RSA_PKCS1_SHA512)
}

fn key_auth(k: &cert::PublicKey<'_>) -> t12::Auth {
    match k {
        cert::PublicKey::Rsa { .. } => t12::Auth::Rsa,
        _ => t12::Auth::Ecdsa,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn client_run12(
    mut h: HsIo,
    v: &VerifyConfig,
    sni: Option<&str>,
    alpn: &[Vec<u8>],
    prefs: &Prefs,
    mut t: Transcript,
    ch: Vec<u8>,
    sh_msg: Vec<u8>,
    crandom: [u8; 32],
    eph: Ephemeral,
    offered: &[u16],
    sid_sent: &[u8],
    tickets: Tickets12<'_>,
    ech_public: Option<&str>,
) -> Result<Established, TlsError> {
    let sh = match h12::parse_server_hello12_full(&sh_msg[4..], offered, alpn, sni.is_some(), sid_sent, v.ocsp != crate::tls::conn::OcspMode::Off, tickets.offered_ext, false, false, prefs.allow_no_ems) {
        Ok(s) => s,
        Err(e) => return Err(h.fatal(e)),
    };
    // No leftover check here: in TLS 1.2 the server's whole first flight (Certificate, ServerKeyExchange, ...
    // ServerHelloDone) is in the same epoch as the ServerHello and many servers pack it into one record.
    // a TLS 1.3-capable client that is served TLS 1.2 checks the server did not merely pretend to lack 1.3
    if h12::has_downgrade_sentinel(&sh.random, prefs.tls13) {
        return Err(h.fatal(fail("downgrade detected: the server random carries the TLS downgrade sentinel", alert::ILLEGAL_PARAMETER)));
    }
    if sh.resumed {
        return client_resume12(h, prefs, t, sh_msg, crandom, sh, sni, tickets).await;
    }
    let suite = t12::suite12(sh.suite).expect("checked by parse_server_hello12");
    let hash = suite.hash();
    let mut log = Vec::new();
    // `t` already holds the ClientHello (hashed with both candidate hashes); `log` keeps the raw messages for a
    // client CertificateVerify
    log.extend_from_slice(&ch);
    t.select(hash);
    note(&mut t, &mut log, &sh_msg);

    // Certificate
    let m = h.expect(msg::CERTIFICATE, "expected Certificate").await?;
    let chain = match h12::parse_certificate12(&m[4..]) {
        Ok(c) if !c.is_empty() => c,
        Ok(_) => return Err(h.fatal(fail("empty certificate list", alert::BAD_CERTIFICATE))),
        Err(e) => return Err(h.fatal(e)),
    };
    note_only(&mut t, &mut log, &m);
    // [CertificateStatus] ServerKeyExchange (the staple is needed before the chain can be judged)
    let mut m = h.recv_message().await?;
    let mut staple: Option<Vec<u8>> = None;
    if m[0] == h12::msg::CERTIFICATE_STATUS {
        if !sh.status_ack {
            return Err(h.fatal(fail("unsolicited CertificateStatus", alert::UNEXPECTED_MESSAGE)));
        }
        staple = match h12::parse_certificate_status(&m[4..]) {
            Ok(r) => Some(r),
            Err(e) => return Err(h.fatal(e)),
        };
        note_only(&mut t, &mut log, &m);
        m = h.recv_message().await?;
    }
    if m[0] != h12::msg::SERVER_KEY_EXCHANGE {
        return Err(h.fatal(fail("expected ServerKeyExchange", alert::UNEXPECTED_MESSAGE)));
    }
    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let now = v.now.unwrap_or_else(cert::now_unix);
    let chk = v.checks(staple.as_deref());
    let leaf = match cert::verify_server_chain_checks(&refs, &v.roots, now, ech_public.unwrap_or(&v.server_name), &chk) {
        Ok(l) => l,
        Err(e) => {
            let _ = h.fatal(fail("certificate verification failed", e.alert()));
            return Err(TlsError::Certificate(e));
        }
    };
    if key_auth(&leaf.key) != suite.auth {
        return Err(h.fatal(fail("the certificate key does not fit the cipher suite", alert::ILLEGAL_PARAMETER)));
    }

    // ServerKeyExchange (already received above)
    let ske = match h12::parse_server_key_exchange(&m[4..]) {
        Ok(s) => s,
        Err(e) => return Err(h.fatal(e)),
    };
    note_only(&mut t, &mut log, &m);
    let Some(group) = Group::from_code(ske.group).filter(|g| g.tls12_ok() && prefs.groups.contains(g)) else {
        return Err(h.fatal(fail("the server chose a key-exchange group that was not offered", alert::ILLEGAL_PARAMETER)));
    };
    if let Err(e) = hs::check_offered_scheme(ske.scheme, &h12::sig_algs12()) {
        return Err(h.fatal(e));
    }
    let signed = h12::ske_signed(&crandom, &sh.random, &ske.params);
    if !cert::verify_tls12_signature(&leaf.key, ske.scheme, &signed, &ske.sig) {
        return Err(h.fatal(fail("ServerKeyExchange signature is invalid", alert::DECRYPT_ERROR)));
    }

    // [CertificateRequest] ServerHelloDone
    let mut m = h.recv_message().await?;
    let mut request: Option<(Vec<u16>, Vec<Vec<u8>>)> = None;
    if m[0] == msg::CERTIFICATE_REQUEST {
        request = Some(match h12::parse_certificate_request12_full(&m[4..]) {
            Ok(s) => s,
            Err(e) => return Err(h.fatal(e)),
        });
        note_only(&mut t, &mut log, &m);
        m = h.recv_message().await?;
    }
    if m[0] != h12::msg::SERVER_HELLO_DONE || m.len() != 4 {
        return Err(h.fatal(fail("expected ServerHelloDone", alert::UNEXPECTED_MESSAGE)));
    }
    note_only(&mut t, &mut log, &m);
    h.require_no_leftover()?;

    // our flight
    let eph = if eph.group() == group { eph } else { Ephemeral::generate(group).map_err(TlsError::Rng)? };
    let Some(pms) = eph.agree(&ske.point) else {
        return Err(h.fatal(fail("the server sent an invalid key-exchange value", alert::ILLEGAL_PARAMETER)));
    };
    let mut sign_with = None;
    // an ECH-rejected connection never presents a client certificate: it is only run to authenticate the public name
    let chosen = match &request {
        Some((sigs, authorities)) if ech_public.is_none() => v.client_auth().pick(sigs, authorities),
        _ => None,
    };
    if let Some((sigs, _)) = &request {
        let id = chosen.as_deref();
        let usable = id.and_then(|id| hs::select_signature_scheme(id.key.schemes12(), sigs).map(|s| (id, s)));
        let cm = match usable {
            Some((id, _)) => {
                let c: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
                h12::certificate12(&c)
            }
            None => h12::certificate12(&[]),
        };
        h.send_plain(ContentType::Handshake, [3, 3], &cm)?;
        note_only(&mut t, &mut log, &cm);
        sign_with = usable;
    }
    let cke = h12::client_key_exchange(eph.public());
    h.send_plain(ContentType::Handshake, [3, 3], &cke)?;
    note_only(&mut t, &mut log, &cke);
    // Extended master secret: the session hash covers everything up to and including ClientKeyExchange
    // (opt-in, `allow_no_ems`: a server without the extension gets the legacy master secret and no ticket is kept)
    let master = if sh.ems { t12::extended_master_secret(hash, pms.as_slice(), t.hash().as_slice()) } else { t12::legacy_master_secret(hash, pms.as_slice(), &crandom, &sh.random) };
    drop((pms, eph));
    if let Some((id, scheme)) = sign_with {
        let sig = match id.key.sign(scheme, &log) {
            Ok(s) => s,
            Err(_) => return Err(h.fatal(fail("client signing failed", alert::INTERNAL_ERROR))),
        };
        let cv = hs::certificate_verify_any(scheme, &sig);
        h.send_plain(ContentType::Handshake, [3, 3], &cv)?;
        note_only(&mut t, &mut log, &cv);
    }
    crate::tls::keylog::log_master12(&prefs.key_log, &crandom, &master);
    let (ck, sk) = t12::key_block(suite, master.as_slice(), &crandom, &sh.random);
    h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?;
    h.sealer = Some(Tx::V12(Sealer12::new(&ck)));
    let cfin = hs::finished(&t12::verify_data(hash, master.as_slice(), true, t.hash().as_slice()));
    h.send_hs(&cfin)?;
    t.update(&cfin);
    drop(ck);

    // the server's [NewSessionTicket] (RFC 5077 section 3.3), CCS and Finished
    let mut new_ticket = None;
    if sh.ticket_ack {
        new_ticket = Some(recv_new_ticket(&mut h, &mut t).await?);
    }
    h.recv_ccs().await?;
    h.opener = Some(Rx::V12(Opener12::new(&sk)));
    let m = h.expect(msg::FINISHED, "expected Finished").await?;
    let got = match hs::parse_finished(&m[4..], 12) {
        Ok(g) => g,
        Err(e) => return Err(h.fatal(e)),
    };
    if !ct_eq(got, &t12::verify_data(hash, master.as_slice(), false, t.hash().as_slice())) {
        return Err(h.fatal(fail("server Finished does not verify", alert::DECRYPT_ERROR)));
    }
    h.require_no_leftover()?;
    if let Some(public_name) = ech_public {
        // The server answered the ClientHelloOuter with TLS 1.2, which cannot confirm ECH: it is a rejection. The handshake
        // was completed against the public name; now it is abandoned (TLS 1.2 has no retry_configs).
        let _ = h.fatal(HsError { alert: crate::tls::ech::ALERT_ECH_REQUIRED, reason: "the server did not accept Encrypted Client Hello" });
        return Err(TlsError::EchRejected { retry_configs: None, public_name: public_name.to_string() });
    }
    let rx = h.opener.take().expect("installed above");
    let tx = h.sealer.take().expect("installed above");
    if let (Some((hint, ticket)), Some((store, key)), true) = (new_ticket, &tickets.store, sh.ems) {
        file_ticket(store, key, hint, ticket, suite.code, suite.alg, master.clone(), sh.alpn.clone(), chain.clone());
    }
    Ok(Established {
        pha: None,
        rx,
        tx,
        info: SessionInfo {
            cert_compressed: false,
            client_cert_compressed: false,
            delegated_credential: false,
            psk_identity: None,
            psk_external: false,
            psk_ke: false,
            alpn: sh.alpn,
            server_name: sni.map(str::to_string),
            peer_chain: chain.clone(),
            suite: Some(suite.alg),
            group: Some(group),
            hello_retry: false,
            resumed: false,
            tls12: true,
            ech_accepted: false,
            early_accepted: false,
            early_sent: 0,
            early_data: Vec::new(),
            exporter: Some(crate::tls::keylog::Exporter::V12 { hash, master: master.clone(), client_random: crandom, server_random: sh.random }),
        },
        resumption: None,
        post: Vec::new(),
    })
}


/// The server's NewSessionTicket before its ChangeCipherSpec; it is part of the handshake transcript.
async fn recv_new_ticket(h: &mut HsIo, t: &mut Transcript) -> Result<(u32, Vec<u8>), TlsError> {
    let m = h.expect(msg::NEW_SESSION_TICKET, "expected NewSessionTicket").await?;
    let r = match h12::parse_new_session_ticket12(&m[4..]) {
        Ok(r) => r,
        Err(e) => return Err(h.fatal(e)),
    };
    t.update(&m);
    Ok(r)
}

/// Keeps a ticket for the next connection. A hint of 0 means "unspecified" (RFC 5077): the default lifetime applies.
#[allow(clippy::too_many_arguments)]
fn file_ticket(store: &TicketStore, key: &str, hint: u32, ticket: Vec<u8>, code: u16, alg: Alg, master: Secret, alpn: Option<Vec<u8>>, chain: Vec<Vec<u8>>) {
    let lifetime = if hint == 0 { ticket::DEFAULT_LIFETIME_SECS } else { hint.min(hs::MAX_TICKET_LIFETIME) };
    store.put(
        key,
        ClientTicket { identity: ticket, age_add: 0, received: Instant::now(), lifetime, psk: master, suite: alg, alpn, tls12_suite: code, max_early: 0, peer_chain: chain, external: false },
    );
}

/// Abbreviated handshake, client side (RFC 5077 section 3.4): ServerHello echoed our session id, so the server accepted
/// the ticket. The master secret is the one in the ticket; fresh randoms give fresh keys. The certificate is not sent or
/// checked again: the ticket carries the trust decision of the connection that produced it (the store key covers the
/// server name and the trust anchors).
#[allow(clippy::too_many_arguments)]
async fn client_resume12(
    mut h: HsIo,
    prefs: &Prefs,
    mut t: Transcript,
    sh_msg: Vec<u8>,
    crandom: [u8; 32],
    sh: h12::ServerHello12,
    sni: Option<&str>,
    tickets: Tickets12<'_>,
) -> Result<Established, TlsError> {
    let Some(old) = tickets.offered else {
        return Err(h.fatal(fail("the server resumed a session we offered no ticket for", alert::ILLEGAL_PARAMETER)));
    };
    let Some(suite) = t12::suite12(sh.suite).filter(|s| s.code == old.tls12_suite) else {
        return Err(h.fatal(fail("the server resumed with a different cipher suite than the session had", alert::ILLEGAL_PARAMETER)));
    };
    let hash = suite.hash();
    t.select(hash);
    t.update(&sh_msg);
    let ClientTicket { psk: master, peer_chain, .. } = old;
    crate::tls::keylog::log_master12(&prefs.key_log, &crandom, &master);
    let (ck, sk) = t12::key_block(suite, master.as_slice(), &crandom, &sh.random);
    let mut new_ticket = None;
    if sh.ticket_ack {
        new_ticket = Some(recv_new_ticket(&mut h, &mut t).await?);
    }
    // the server speaks first: CCS and Finished
    h.recv_ccs().await?;
    h.opener = Some(Rx::V12(Opener12::new(&sk)));
    let m = h.expect(msg::FINISHED, "expected Finished").await?;
    let got = match hs::parse_finished(&m[4..], 12) {
        Ok(g) => g,
        Err(e) => return Err(h.fatal(e)),
    };
    if !ct_eq(got, &t12::verify_data(hash, master.as_slice(), false, t.hash().as_slice())) {
        return Err(h.fatal(fail("server Finished does not verify", alert::DECRYPT_ERROR)));
    }
    t.update(&m);
    h.require_no_leftover()?;
    h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?;
    h.sealer = Some(Tx::V12(Sealer12::new(&ck)));
    let cfin = hs::finished(&t12::verify_data(hash, master.as_slice(), true, t.hash().as_slice()));
    h.send_hs(&cfin)?;
    drop(ck);
    let rx = h.opener.take().expect("installed above");
    let tx = h.sealer.take().expect("installed above");
    if let (Some((hint, ticket)), Some((store, key))) = (new_ticket, &tickets.store) {
        file_ticket(store, key, hint, ticket, suite.code, suite.alg, master.clone(), sh.alpn.clone(), peer_chain.clone());
    }
    Ok(Established {
        pha: None,
        rx,
        tx,
        info: SessionInfo {
            cert_compressed: false,
            client_cert_compressed: false,
            delegated_credential: false,
            psk_identity: None,
            psk_external: false,
            psk_ke: false,
            alpn: sh.alpn,
            server_name: sni.map(str::to_string),
            peer_chain,
            suite: Some(suite.alg),
            group: None,
            hello_retry: false,
            resumed: true,
            tls12: true,
            ech_accepted: false,
            early_accepted: false,
            early_sent: 0,
            early_data: Vec::new(),
            exporter: Some(crate::tls::keylog::Exporter::V12 { hash, master, client_random: crandom, server_random: sh.random }),
        },
        resumption: None,
        post: Vec::new(),
    })
}

/// A new sealed TLS 1.2 ticket for `master`: the opaque bytes and the lifetime hint (seconds left). `None` when the
/// session has no time left or the random generator fails.
fn seal_ticket12(keys: &ticket::TicketKeys, master: &Secret, suite: &t12::Suite12, server_name: Option<&str>, alpn: Option<&[u8]>, issued: u64, lifetime: u32) -> Option<(u32, Vec<u8>)> {
    let left = issued.saturating_add(u64::from(lifetime)).saturating_sub(ticket::unix_now());
    if left == 0 {
        return None;
    }
    let state = TicketState {
        suite: suite.alg,
        psk: master.clone(),
        age_add: 0,
        issued,
        lifetime,
        server_name: server_name.map(str::to_string),
        alpn: alpn.map(<[u8]>::to_vec),
        tls12_suite: suite.code,
        max_early: 0,
    };
    let sealed = keys.seal(&state).ok()?;
    Some((u32::try_from(left).unwrap_or(u32::MAX), sealed))
}

fn note_only(t: &mut Transcript, log: &mut Vec<u8>, m: &[u8]) {
    note(t, log, m);
}

pub(super) async fn server_run12(mut h: HsIo, cfg: &ServerConfig, m1: Vec<u8>) -> Result<Established, TlsError> {
    let chi = match h12::parse_client_hello12_ems(&m1[4..], cfg.prefs.allow_no_ems) {
        Ok(c) => c,
        Err(e) => return Err(h.fatal(e)),
    };
    h.require_no_leftover()?;
    // RFC 7507: this server speaks TLS 1.3, so a client that falls back below it is being attacked or is broken
    if chi.fallback_scsv {
        return Err(h.fatal(fail("inappropriate fallback: the client retried with a lower version", alert::INAPPROPRIATE_FALLBACK)));
    }
    let alpn_choice: Result<Option<Vec<u8>>, ()> = match (&chi.alpn, cfg.alpn.is_empty()) {
        (Some(client), false) => cfg.alpn.iter().find(|p| client.contains(p)).cloned().map(Some).ok_or(()),
        _ => Ok(None),
    };
    // Session tickets (RFC 5077): never together with client certificates, so a resumption cannot skip client auth.
    let keys = if cfg.client_cert.is_none() && chi.session_ticket.is_some() && chi.ems { cfg.tickets.as_ref() } else { None };
    if let (Some(keys), Ok(alpn), Some(offered)) = (keys, &alpn_choice, &chi.session_ticket) {
        let now = ticket::unix_now();
        let usable = keys.open(offered).filter(|st| {
            st.tls12_suite != 0
                && st.is_fresh(now, st.age_add)
                && chi.suites.contains(&st.tls12_suite)
                && cfg.prefs.suites.contains(&st.suite)
                && t12::suite12(st.tls12_suite).is_some_and(|s| s.alg == st.suite)
                && st.server_name.as_deref() == chi.server_name.as_deref()
                && st.alpn.as_deref() == alpn.as_deref()
                && !chi.session_id.is_empty()
        });
        if let Some(st) = usable {
            return server_resume12(h, cfg, keys, &chi, m1, st).await;
        }
    }
    // choose the identity and the suite together: only signature schemes whose key type has an offered, allowed suite
    let usable = |auth: t12::Auth| {
        cfg.prefs.suites.iter().any(|a| t12::SUITES12.iter().any(|s| s.alg == *a && s.auth == auth && chi.suites.contains(&s.code)))
    };
    let (ecdsa_ok, rsa_ok) = (usable(t12::Auth::Ecdsa), usable(t12::Auth::Rsa));
    let schemes: Vec<u16> = chi.sig_algs.iter().copied().filter(|&sc| if is_rsa_scheme(sc) { rsa_ok } else { ecdsa_ok }).collect();
    let no_alpn: Vec<Vec<u8>> = Vec::new();
    let (picked, scheme, sni_matched) = match cfg.pick_with(chi.server_name.as_deref(), &schemes, chi.alpn.as_ref().unwrap_or(&no_alpn), true) {
        Ok(p) => p,
        Err(PickFail::UnrecognizedName) => return Err(h.fatal(fail("no certificate for the requested server name", alert::UNRECOGNIZED_NAME))),
        Err(PickFail::NoScheme) => {
            return Err(h.fatal(fail("no signature scheme in common with the client", alert::HANDSHAKE_FAILURE)));
        }
    };
    let id = picked.id();
    let auth = if is_rsa_scheme(scheme) { t12::Auth::Rsa } else { t12::Auth::Ecdsa };
    let Some(suite) = cfg
        .prefs
        .suites
        .iter()
        .find_map(|a| t12::SUITES12.iter().find(|s| s.alg == *a && s.auth == auth && chi.suites.contains(&s.code)))
        .map(|s| *s)
    else {
        return Err(h.fatal(fail("no TLS 1.2 cipher suite in common with the client", alert::HANDSHAKE_FAILURE)));
    };
    let Some(group) = cfg.prefs.groups.iter().copied().find(|g| g.tls12_ok() && chi.groups.contains(&g.code())) else {
        return Err(h.fatal(fail("no key exchange group in common with the client", alert::HANDSHAKE_FAILURE)));
    };
    let alpn = match alpn_choice {
        Ok(a) => a,
        Err(()) => return Err(h.fatal(fail("no application protocol in common with the client", alert::NO_APPLICATION_PROTOCOL))),
    };
    let hash = suite.hash();
    let mut t = Transcript::new();
    t.select(hash);
    let mut log = Vec::new();
    note(&mut t, &mut log, &m1);

    let mut srandom = random::array_public::<32>().map_err(TlsError::Rng)?;
    h12::set_downgrade_sentinel(&mut srandom); // RFC 8446 section 4.1.3: we support TLS 1.3 but are negotiating 1.2
    let send_status = chi.status_request && id.ocsp.is_some();
    let issue = keys.is_some(); // the client offered tickets and this server issues them
    let sh = h12::server_hello12_full(&srandom, suite.code, alpn.as_deref(), sni_matched, send_status, &[], issue, chi.secure_reneg, chi.ems);
    h.send_plain(ContentType::Handshake, [3, 3], &sh)?;
    note(&mut t, &mut log, &sh);
    let chain: Vec<&[u8]> = id.chain.iter().map(Vec::as_slice).collect();
    let cm = h12::certificate12(&chain);
    h.send_plain(ContentType::Handshake, [3, 3], &cm)?;
    note(&mut t, &mut log, &cm);
    if send_status {
        if let Some(r) = &id.ocsp {
            let cs = h12::certificate_status(r);
            h.send_plain(ContentType::Handshake, [3, 3], &cs)?;
            note(&mut t, &mut log, &cs);
        }
    }

    let eph = Ephemeral::generate(group).map_err(TlsError::Rng)?;
    let params = h12::ske_params(group.code(), eph.public());
    let sig = match id.key.sign(scheme, &h12::ske_signed(&chi.random, &srandom, &params)) {
        Ok(s) => s,
        Err(_) => return Err(h.fatal(fail("server signing failed", alert::INTERNAL_ERROR))),
    };
    let ske = h12::server_key_exchange(&params, scheme, &sig);
    h.send_plain(ContentType::Handshake, [3, 3], &ske)?;
    note(&mut t, &mut log, &ske);
    if let Some(policy) = &cfg.client_cert {
        let cr = h12::certificate_request12(&h12::sig_algs12(), &policy.roots.subjects());
        h.send_plain(ContentType::Handshake, [3, 3], &cr)?;
        note(&mut t, &mut log, &cr);
    }
    let done = h12::server_hello_done();
    h.send_plain(ContentType::Handshake, [3, 3], &done)?;
    note(&mut t, &mut log, &done);

    // the client's flight
    let mut peer_chain: Vec<Vec<u8>> = Vec::new();
    if let Some(policy) = &cfg.client_cert {
        let m = h.expect(msg::CERTIFICATE, "expected client Certificate").await?;
        peer_chain = match h12::parse_certificate12(&m[4..]) {
            Ok(c) => c,
            Err(e) => return Err(h.fatal(e)),
        };
        note(&mut t, &mut log, &m);
        if peer_chain.is_empty() && policy.required {
            return Err(h.fatal(fail("a client certificate is required", alert::HANDSHAKE_FAILURE)));
        }
    }
    let m = h.expect(h12::msg::CLIENT_KEY_EXCHANGE, "expected ClientKeyExchange").await?;
    let point = match h12::parse_client_key_exchange(&m[4..]) {
        Ok(p) => p,
        Err(e) => return Err(h.fatal(e)),
    };
    note(&mut t, &mut log, &m);
    let Some(pms) = eph.agree(&point) else {
        return Err(h.fatal(fail("the client sent an invalid key-exchange value", alert::ILLEGAL_PARAMETER)));
    };
    let master = if chi.ems { t12::extended_master_secret(hash, pms.as_slice(), t.hash().as_slice()) } else { t12::legacy_master_secret(hash, pms.as_slice(), &chi.random, &srandom) };
    drop((pms, eph));
    if let Some(policy) = &cfg.client_cert {
        if !peer_chain.is_empty() {
            let refs: Vec<&[u8]> = peer_chain.iter().map(Vec::as_slice).collect();
            let now = policy.now.unwrap_or_else(cert::now_unix);
            let leaf = match cert::verify_client_chain_rev(&refs, &policy.roots, now, policy.revocation.as_deref().unwrap_or(&cert::Revocation::none())) {
                Ok(l) => l,
                Err(e) => {
                    let _ = h.fatal(fail("client certificate verification failed", e.alert()));
                    return Err(TlsError::Certificate(e));
                }
            };
            let m = h.expect(msg::CERTIFICATE_VERIFY, "expected client CertificateVerify").await?;
            let (sch, sig) = match h12::parse_certificate_verify12(&m[4..]) {
                Ok(x) => x,
                Err(e) => return Err(h.fatal(e)),
            };
            if let Err(e) = hs::check_offered_scheme(sch, &h12::sig_algs12()) {
                return Err(h.fatal(e));
            }
            if !cert::verify_tls12_signature(&leaf.key, sch, &log, &sig) {
                return Err(h.fatal(fail("client CertificateVerify signature is invalid", alert::DECRYPT_ERROR)));
            }
            note(&mut t, &mut log, &m);
        }
    }
    crate::tls::keylog::log_master12(&cfg.prefs.key_log, &chi.random, &master);
    let (ck, sk) = t12::key_block(suite, master.as_slice(), &chi.random, &srandom);
    h.recv_ccs().await?;
    h.opener = Some(Rx::V12(Opener12::new(&ck)));
    let m = h.expect(msg::FINISHED, "expected client Finished").await?;
    let got = match hs::parse_finished(&m[4..], 12) {
        Ok(g) => g,
        Err(e) => return Err(h.fatal(e)),
    };
    if !ct_eq(got, &t12::verify_data(hash, master.as_slice(), true, t.hash().as_slice())) {
        return Err(h.fatal(fail("client Finished does not verify", alert::DECRYPT_ERROR)));
    }
    t.update(&m);
    h.require_no_leftover()?;
    if let Some(keys) = keys {
        // we promised a NewSessionTicket in the ServerHello, so one is sent (before the ChangeCipherSpec, in the clear)
        let Some((hint, sealed)) = seal_ticket12(keys, &master, &suite, chi.server_name.as_deref(), alpn.as_deref(), ticket::unix_now(), keys.lifetime()) else {
            return Err(h.fatal(fail("sealing the session ticket failed", alert::INTERNAL_ERROR)));
        };
        let nst = h12::new_session_ticket12(hint, &sealed);
        h.send_plain(ContentType::Handshake, [3, 3], &nst)?;
        t.update(&nst);
    }
    h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?;
    h.sealer = Some(Tx::V12(Sealer12::new(&sk)));
    let sfin = hs::finished(&t12::verify_data(hash, master.as_slice(), false, t.hash().as_slice()));
    h.send_hs(&sfin)?;
    let rx = h.opener.take().expect("installed above");
    let tx = h.sealer.take().expect("installed above");
    Ok(Established {
        pha: None,
        rx,
        tx,
        info: SessionInfo {
            cert_compressed: false,
            client_cert_compressed: false,
            delegated_credential: false,
            psk_identity: None,
            psk_external: false,
            psk_ke: false,
            alpn,
            server_name: chi.server_name.clone(),
            peer_chain,
            suite: Some(suite.alg),
            group: Some(group),
            hello_retry: false,
            resumed: false,
            tls12: true,
            ech_accepted: false,
            early_accepted: false,
            early_sent: 0,
            early_data: Vec::new(),
            exporter: Some(crate::tls::keylog::Exporter::V12 { hash, master: master.clone(), client_random: chi.random, server_random: srandom }),
        },
        resumption: None,
        post: Vec::new(),
    })
}

/// Abbreviated handshake, server side (RFC 5077 section 3.4): the ticket opened and fits this ClientHello. The session
/// id is echoed to say so; the server speaks first (a new ticket, CCS, Finished). The new ticket keeps the original
/// issue time, so a chain of resumptions can never outlive the first handshake's ticket lifetime.
async fn server_resume12(mut h: HsIo, cfg: &ServerConfig, keys: &ticket::TicketKeys, chi: &h12::ClientHello12, m1: Vec<u8>, st: TicketState) -> Result<Established, TlsError> {
    let suite = t12::suite12(st.tls12_suite).expect("checked by the caller");
    let hash = suite.hash();
    let mut t = Transcript::new();
    t.select(hash);
    t.update(&m1);
    let mut srandom = random::array_public::<32>().map_err(TlsError::Rng)?;
    h12::set_downgrade_sentinel(&mut srandom);
    let alpn = st.alpn.clone();
    let sh = h12::server_hello12_ex(&srandom, suite.code, alpn.as_deref(), false, false, &chi.session_id, true, chi.secure_reneg);
    h.send_plain(ContentType::Handshake, [3, 3], &sh)?;
    t.update(&sh);
    let master = st.psk.clone();
    crate::tls::keylog::log_master12(&cfg.prefs.key_log, &chi.random, &master);
    let (ck, sk) = t12::key_block(suite, master.as_slice(), &chi.random, &srandom);
    // we said a ticket follows, so one does; with no lifetime left it is a dead one-second ticket rather than a protocol error
    let (hint, sealed) = seal_ticket12(keys, &master, &suite, st.server_name.as_deref(), alpn.as_deref(), st.issued, st.lifetime)
        .ok_or_else(|| h.fatal(fail("sealing the session ticket failed", alert::INTERNAL_ERROR)))?;
    let nst = h12::new_session_ticket12(hint, &sealed);
    h.send_plain(ContentType::Handshake, [3, 3], &nst)?;
    t.update(&nst);
    h.send_plain(ContentType::ChangeCipherSpec, [3, 3], &[1])?;
    h.sealer = Some(Tx::V12(Sealer12::new(&sk)));
    let sfin = hs::finished(&t12::verify_data(hash, master.as_slice(), false, t.hash().as_slice()));
    h.send_hs(&sfin)?;
    t.update(&sfin);
    drop(sk);
    h.recv_ccs().await?;
    h.opener = Some(Rx::V12(Opener12::new(&ck)));
    let m = h.expect(msg::FINISHED, "expected client Finished").await?;
    let got = match hs::parse_finished(&m[4..], 12) {
        Ok(g) => g,
        Err(e) => return Err(h.fatal(e)),
    };
    if !ct_eq(got, &t12::verify_data(hash, master.as_slice(), true, t.hash().as_slice())) {
        return Err(h.fatal(fail("client Finished does not verify", alert::DECRYPT_ERROR)));
    }
    h.require_no_leftover()?;
    let rx = h.opener.take().expect("installed above");
    let tx = h.sealer.take().expect("installed above");
    Ok(Established {
        pha: None,
        rx,
        tx,
        info: SessionInfo {
            cert_compressed: false,
            client_cert_compressed: false,
            delegated_credential: false,
            psk_identity: None,
            psk_external: false,
            psk_ke: false,
            alpn,
            server_name: chi.server_name.clone(),
            peer_chain: Vec::new(),
            suite: Some(suite.alg),
            group: None,
            hello_retry: false,
            resumed: true,
            tls12: true,
            ech_accepted: false,
            early_accepted: false,
            early_sent: 0,
            early_data: Vec::new(),
            exporter: Some(crate::tls::keylog::Exporter::V12 { hash, master, client_random: chi.random, server_random: srandom }),
        },
        resumption: None,
        post: Vec::new(),
    })
}
