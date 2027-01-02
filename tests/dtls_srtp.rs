//! DTLS-SRTP (RFC 5764) and certificate-fingerprint pinning (WebRTC style). OpenSSL interop for `use_srtp` is in scripts/interop_dtls.sh.

use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig};
use ferrotls::dtls::srtp::EXPORT_LABEL;
use ferrotls::dtls::{Accept, DtlsClient, DtlsError, DtlsOptions, DtlsServer, Fingerprint, FingerprintAlg, Listener, SrtpProfile};
use ferrotls::tls::conn::generate_identity_ecdsa;
use ferrotls::tls::pem::pem_decode;
use std::sync::Arc;
use std::time::Instant;

struct Peer {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
}

fn self_signed(name: &str) -> Peer {
    let (cert_pem, key_pem) = generate_identity_ecdsa(&[name]).unwrap();
    let der = pem_decode("CERTIFICATE", &cert_pem).unwrap();
    Peer { cert_pem, key_pem, der }
}

fn fp(p: &Peer) -> Fingerprint {
    Fingerprint::of_certificate(FingerprintAlg::Sha256, &p.der)
}

struct Outcome {
    client: DtlsClient,
    server: DtlsServer,
    client_err: Option<DtlsError>,
    server_err: Option<DtlsError>,
}

/// A lossless in-memory network between a client and a listener-created server.
fn run(cc: ClientConfig, copts: DtlsOptions, sc: ServerConfig, sopts: DtlsOptions) -> Outcome {
    let now = Instant::now();
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let mut client = DtlsClient::new_with(Arc::new(cc), name, now, copts).unwrap();
    let mut listener = Listener::new(&sc, now).unwrap();
    listener.set_options(sopts);
    let mut server: Option<DtlsServer> = None;
    let (mut client_err, mut server_err) = (None, None);
    for _ in 0..40 {
        let mut moved = false;
        while let Some(d) = client.poll_transmit() {
            moved = true;
            match server.as_mut() {
                Some(s) => {
                    if server_err.is_none() {
                        if let Err(e) = s.handle_datagram(&d, now) {
                            server_err = Some(e);
                        }
                    }
                }
                None => match listener.accept(b"peer", &d, now) {
                    Accept::Reply(r) => {
                        if client_err.is_none() {
                            if let Err(e) = client.handle_datagram(&r, now) {
                                client_err = Some(e);
                            }
                        }
                    }
                    Accept::Session(s) => server = Some(*s),
                    Accept::Ignore => {}
                },
            }
        }
        if let Some(s) = server.as_mut() {
            while let Some(d) = s.poll_transmit() {
                moved = true;
                if std::env::var("DBG").is_ok() { eprintln!("server->client {} bytes", d.len()); }
                if client_err.is_none() {
                    let r = client.handle_datagram(&d, now);
                    if std::env::var("DBG").is_ok() { eprintln!("client handled: {:?} hs={}", r, client.is_handshaking()); }
                    if let Err(e) = r {
                        client_err = Some(e);
                    }
                }
            }
        }
        if std::env::var("DBG").is_ok() {
            eprintln!("iter moved={moved} chs={} shs={:?}", client.is_handshaking(), server.as_ref().map(|s| s.is_handshaking()));
        }
        if !moved {
            if std::env::var("DBG").is_ok() {
                eprintln!("timeouts: client {:?} server {:?}", client.poll_timeout().map(|t| t.saturating_duration_since(now)), server.as_ref().and_then(|s| s.poll_timeout()).map(|t| t.saturating_duration_since(now)));
            }
            break;
        }
    }
    let server = server.expect("the listener accepted the client");
    let server_err = server_err.or_else(|| server.error().cloned());
    if std::env::var("DBG").is_ok() {
        eprintln!("client hs {} err {:?}; server hs {} err {:?}", client.is_handshaking(), client_err, server.is_handshaking(), server_err);
    }
    Outcome { client, server, client_err, server_err }
}

fn ca_configs() -> (ClientConfig, ServerConfig) {
    use ferrotls::tls::conn::{generate_local_ca, issue_identity};
    let (ca, ca_key) = generate_local_ca("srtp test CA", &["localhost"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let mut r = ferrotls::api::TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&ca).unwrap());
    (ClientConfig::new(&r).unwrap(), ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap())
}

fn srtp(p: &[SrtpProfile]) -> DtlsOptions {
    DtlsOptions { srtp: p.to_vec(), ..Default::default() }
}

#[test]
fn profile_is_negotiated_by_server_preference_and_both_sides_derive_the_same_keys() {
    let (cc, sc) = ca_configs();
    let mut o = run(cc, srtp(&[SrtpProfile::Aes128CmSha1_80, SrtpProfile::AeadAes128Gcm]), sc, srtp(&[SrtpProfile::AeadAes128Gcm, SrtpProfile::Aes128CmSha1_80]));
    assert!(o.client_err.is_none() && o.server_err.is_none(), "{:?} {:?}", o.client_err, o.server_err);
    assert_eq!(o.client.srtp_profile(), Some(SrtpProfile::AeadAes128Gcm));
    assert_eq!(o.server.srtp_profile(), Some(SrtpProfile::AeadAes128Gcm));
    let (ck, sk) = (o.client.srtp_keys().unwrap(), o.server.srtp_keys().unwrap());
    assert_eq!(ck, sk);
    assert_eq!((ck.client_write_key.len(), ck.server_write_key.len(), ck.client_write_salt.len(), ck.server_write_salt.len()), (16, 16, 12, 12));
    assert_ne!(ck.client_write_key, ck.server_write_key);
    // the same bytes come out of the generic exporter with the RFC 5764 label
    let mut raw = [0u8; 56];
    o.client.export_keying_material(EXPORT_LABEL, None, &mut raw).unwrap();
    assert_eq!(&raw[..16], &ck.client_write_key[..]);
    assert_eq!(&raw[16..32], &ck.server_write_key[..]);
    assert_eq!(&raw[32..44], &ck.client_write_salt[..]);
    assert_eq!(&raw[44..56], &ck.server_write_salt[..]);
    // the handshake still carries data
    o.client.write(b"rtp-ish").unwrap();
    while let Some(d) = o.client.poll_transmit() {
        o.server.handle_datagram(&d, Instant::now()).unwrap();
    }
    assert_eq!(o.server.read().as_deref(), Some(&b"rtp-ish"[..]));
}

#[test]
fn a_loss_free_handshake_needs_no_retransmission() {
    // the harness never advances a clock: if the handshake completes, nothing waited for a timer
    let (cc, sc) = ca_configs();
    let o = run(cc, DtlsOptions::default(), sc, DtlsOptions::default());
    assert!(o.client_err.is_none() && o.server_err.is_none());
    assert!(!o.client.is_handshaking() && !o.server.is_handshaking(), "the handshake stalled until a timer");
}

#[test]
fn every_profile_has_its_rfc_key_and_salt_lengths() {
    for (p, k, s) in [(SrtpProfile::Aes128CmSha1_80, 16, 14), (SrtpProfile::Aes128CmSha1_32, 16, 14), (SrtpProfile::AeadAes128Gcm, 16, 12), (SrtpProfile::AeadAes256Gcm, 32, 12)] {
        let (cc, sc) = ca_configs();
        let o = run(cc, srtp(&[p]), sc, srtp(&[p]));
        assert!(o.client_err.is_none() && o.server_err.is_none());
        let keys = o.client.srtp_keys().unwrap();
        assert_eq!((keys.client_write_key.len(), keys.client_write_salt.len()), (k, s), "{p:?}");
        assert_eq!(keys, o.server.srtp_keys().unwrap());
    }
}

#[test]
fn no_common_profile_continues_without_srtp_unless_required() {
    let (cc, sc) = ca_configs();
    let o = run(cc, srtp(&[SrtpProfile::Aes128CmSha1_80]), sc, srtp(&[SrtpProfile::AeadAes256Gcm]));
    assert!(o.client_err.is_none() && o.server_err.is_none());
    assert!(o.client.srtp_profile().is_none() && o.server.srtp_profile().is_none());
    assert!(o.client.srtp_keys().is_none());

    let (cc, sc) = ca_configs();
    let o = run(cc, srtp(&[SrtpProfile::Aes128CmSha1_80]), sc, DtlsOptions { srtp: vec![SrtpProfile::AeadAes256Gcm], srtp_required: true, ..Default::default() });
    assert!(matches!(o.server_err, Some(DtlsError::Incompatible(_))), "{:?}", o.server_err);
    assert!(o.client.is_handshaking() || o.client_err.is_some());

    // a client that requires SRTP of a server that does not do it
    let (cc, sc) = ca_configs();
    let o = run(cc, DtlsOptions { srtp: vec![SrtpProfile::Aes128CmSha1_80], srtp_required: true, ..Default::default() }, sc, DtlsOptions::default());
    assert!(matches!(o.client_err, Some(DtlsError::Incompatible(_))), "{:?}", o.client_err);
}

#[test]
fn srtp_is_off_when_only_one_side_asks_for_it() {
    let (cc, sc) = ca_configs();
    let o = run(cc, DtlsOptions::default(), sc, srtp(&[SrtpProfile::Aes128CmSha1_80]));
    assert!(o.client_err.is_none() && o.server_err.is_none());
    assert!(o.client.srtp_profile().is_none() && o.server.srtp_profile().is_none());
}

#[test]
fn webrtc_style_mutual_fingerprint_pinning() {
    let (a, b) = (self_signed("alice"), self_signed("bob"));
    let cc = ClientConfig::for_pinned_peers().with_identity(pem_load::certs(&a.cert_pem).unwrap(), pem_load::private_key(&a.key_pem).unwrap().unwrap()).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&b.cert_pem).unwrap(), pem_load::private_key(&b.key_pem).unwrap().unwrap()).unwrap();
    let copts = DtlsOptions { srtp: vec![SrtpProfile::AeadAes128Gcm], srtp_required: true, peer_fingerprint: Some(fp(&b)), connection_id: None, ..Default::default() };
    let sopts = DtlsOptions { srtp: vec![SrtpProfile::AeadAes128Gcm], srtp_required: true, peer_fingerprint: Some(fp(&a)), connection_id: None, ..Default::default() };
    let o = run(cc, copts, sc, sopts);
    assert!(o.client_err.is_none() && o.server_err.is_none(), "{:?} {:?}", o.client_err, o.server_err);
    assert!(!o.client.is_handshaking() && !o.server.is_handshaking());
    assert_eq!(o.client.srtp_keys().unwrap(), o.server.srtp_keys().unwrap());
    assert_eq!(o.server.peer_certificates()[0], a.der);
    assert_eq!(o.client.peer_certificates()[0], b.der);
}

#[test]
fn a_certificate_that_is_not_the_pinned_one_is_refused_on_both_sides() {
    let (a, b, evil) = (self_signed("alice"), self_signed("bob"), self_signed("evil"));
    let mk = |client_cert: &Peer| ClientConfig::for_pinned_peers().with_identity(pem_load::certs(&client_cert.cert_pem).unwrap(), pem_load::private_key(&client_cert.key_pem).unwrap().unwrap()).unwrap();
    let server = |p: &Peer| ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    // the server presents `evil`, the client pinned bob
    let o = run(mk(&a), DtlsOptions { peer_fingerprint: Some(fp(&b)), ..Default::default() }, server(&evil), DtlsOptions { peer_fingerprint: Some(fp(&a)), ..Default::default() });
    assert!(matches!(o.client_err, Some(DtlsError::Certificate(_))), "{:?}", o.client_err);
    assert!(o.client.is_handshaking() || o.client_err.is_some());
    // the client presents `evil`, the server pinned alice
    let o = run(mk(&evil), DtlsOptions { peer_fingerprint: Some(fp(&b)), ..Default::default() }, server(&b), DtlsOptions { peer_fingerprint: Some(fp(&a)), ..Default::default() });
    assert!(matches!(o.server_err, Some(DtlsError::Certificate(_))), "{:?}", o.server_err);
    // a pinning server needs a client certificate at all
    let nocert = ClientConfig::for_pinned_peers();
    let o = run(nocert, DtlsOptions { peer_fingerprint: Some(fp(&b)), ..Default::default() }, server(&b), DtlsOptions { peer_fingerprint: Some(fp(&a)), ..Default::default() });
    assert!(o.server_err.is_some(), "a missing client certificate must fail when a fingerprint is pinned");
}

#[test]
fn a_pinned_only_client_config_trusts_nobody_without_a_fingerprint() {
    let b = self_signed("bob");
    let sc = ServerConfig::new(pem_load::certs(&b.cert_pem).unwrap(), pem_load::private_key(&b.key_pem).unwrap().unwrap()).unwrap();
    let o = run(ClientConfig::for_pinned_peers(), DtlsOptions::default(), sc, DtlsOptions::default());
    assert!(matches!(o.client_err, Some(DtlsError::Certificate(_))), "{:?}", o.client_err);
}

#[test]
fn fingerprint_text_round_trips_and_bad_input_is_refused() {
    let p = self_signed("x");
    let f = fp(&p);
    let text = f.to_sdp();
    assert!(text.starts_with("sha-256 ") && text.len() == 8 + 32 * 3 - 1);
    assert_eq!(Fingerprint::parse_sdp(&text).unwrap(), f);
    assert_eq!(Fingerprint::parse_sdp(&text.to_ascii_lowercase().replacen("sha-256", "SHA-256", 1)).unwrap(), f);
    assert!(f.matches(&p.der));
    assert!(!f.matches(b"another certificate"));
    for bad in ["", "sha-256", "sha-1 AA:BB", "md5 00", "sha-256 AA:BB", "sha-256 ZZ", &text.replace(':', "")] {
        assert!(Fingerprint::parse_sdp(bad).is_err(), "{bad}");
    }
}
