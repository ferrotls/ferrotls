//! What a web browser needs from a FerroTLS server: a key type it accepts for server authentication (not Ed25519),
//! a well-formed certificate with subjectAltName, and tolerance for the browser's ClientHello (post-quantum hybrid
//! key share, many extensions).

use ferrotls::tls::aead::Alg;
use ferrotls::tls::conn::{generate_identity, generate_identity_ecdsa, ServerConfig, TlsError};
use ferrotls::tls::engine::Engine;
use ferrotls::tls::handshake as hs;
use ferrotls::tls::kx::Ephemeral;
use ferrotls::tls::kx::Group;

/// A ClientHello shaped like Firefox's: X25519MLKEM768 first (`mlkem_share` is its key share), X25519 second,
/// signature algorithms without Ed25519, ALPN h2 and http/1.1, a session id.
fn browser_hello(sig_algs: &[u16]) -> Vec<u8> {
    let real = Ephemeral::generate(Group::X25519MlKem768).unwrap();
    browser_hello_with(sig_algs, real.public())
}

fn browser_hello_with(sig_algs: &[u16], mlkem: &[u8]) -> Vec<u8> {
    let x = Ephemeral::generate(Group::X25519).unwrap();
    let m = hs::build_client_hello(&hs::ClientHelloParams {
        psk_modes: &[],
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        random: &[3; 32],
        session_id: &[9; 32],
        suites: &[Alg::Aes128Gcm, Alg::ChaCha20Poly1305, Alg::Aes256Gcm],
        groups: &[0x11ec, hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1, 0x0019, 0x0100, 0x0101],
        shares: &[(0x11ec, mlkem), (hs::GROUP_X25519, x.public())],
        server_name: Some("localhost"),
        sig_algs,
        sig_algs_cert: None,
        alpn: &[b"h2".to_vec(), b"http/1.1".to_vec()],
        cookie: None,
        psk: None,
        tls12_suites: &[],
        ocsp: false,
        tls13: true,
     ticket12: None, ech: None, early_data: false });
    let mut rec = vec![22, 3, 1, (m.len() >> 8) as u8, m.len() as u8];
    rec.extend(m);
    rec
}

const FIREFOX_SIGS: [u16; 8] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501];

fn server_flight(cfg: &ServerConfig, hello: &[u8]) -> Result<Vec<u8>, TlsError> {
    let mut e = Engine::server(cfg).unwrap();
    e.feed(hello);
    e.process()?;
    Ok(e.take_output())
}

#[test]
fn ed25519_identity_cannot_serve_a_browser_and_says_why() {
    let (cert, key, _pin) = generate_identity("localhost").unwrap();
    let cfg = ServerConfig::from_pem(&cert, &key).unwrap();
    let err = server_flight(&cfg, &browser_hello(&FIREFOX_SIGS)).unwrap_err();
    match err {
        TlsError::Protocol(p) => {
            assert_eq!(p.alert, hs::alert::HANDSHAKE_FAILURE, "browsers show this as SSL_ERROR_NO_CYPHER_OVERLAP");
            assert!(p.reason.contains("ECDSA P-256"), "the error tells what to do: {}", p.reason);
        }
        other => panic!("{other}"),
    }
}

#[test]
fn ecdsa_identity_answers_a_browser_hello_with_the_hybrid_group() {
    let (cert, key) = generate_identity_ecdsa(&["localhost", "127.0.0.1", "::1"]).unwrap();
    let cfg = ServerConfig::from_pem(&cert, &key).unwrap();
    let flight = server_flight(&cfg, &browser_hello(&FIREFOX_SIGS)).expect("handshake proceeds");
    // ServerHello (plain record), compatibility CCS, then the protected flight
    assert_eq!(&flight[..3], &[22, 3, 3]);
    let sh_len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
    let sh = &flight[5..5 + sh_len];
    let parsed = hs::parse_server_hello_msg(
        &sh[4..],
        &hs::Offer {
            session_id: &[9; 32],
            suites: &[Alg::Aes128Gcm, Alg::ChaCha20Poly1305, Alg::Aes256Gcm],
            groups: &[0x11ec, hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1, 0x0019, 0x0100, 0x0101],
            shared_groups: &[0x11ec, hs::GROUP_X25519],
            allow_retry: false,
            required_suite: None,
            psk_identities: 0,
            psk_ke: false,
            ech: false,
        },
    )
    .unwrap();
    // the browser offered X25519MLKEM768 first and sent a share for it: the server now answers with the hybrid
    match parsed {
        hs::ServerHelloMsg::Hello { group: 0x11ec, share, .. } => assert_eq!(share.len(), 1088 + 32),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_invalid_hybrid_share_is_an_illegal_parameter_not_a_silent_downgrade() {
    let (cert, key) = generate_identity_ecdsa(&["localhost"]).unwrap();
    let cfg = ServerConfig::from_pem(&cert, &key).unwrap();
    let mut share = Ephemeral::generate(Group::X25519MlKem768).unwrap().public().to_vec();
    share[0] = 0xff;
    share[1] |= 0x0f; // an ML-KEM coefficient >= q
    match server_flight(&cfg, &browser_hello_with(&FIREFOX_SIGS, &share)).unwrap_err() {
        TlsError::Protocol(p) => assert_eq!(p.alert, hs::alert::ILLEGAL_PARAMETER),
        other => panic!("{other}"),
    }
}

#[test]
fn ecdsa_identity_signs_with_ecdsa_and_never_ed25519() {
    let (cert, key) = generate_identity_ecdsa(&["localhost"]).unwrap();
    let cfg = ServerConfig::from_pem(&cert, &key).unwrap();
    assert!(server_flight(&cfg, &browser_hello(&[0x0403])).is_ok());
    // a client that accepts only Ed25519 gets a clean refusal
    assert!(server_flight(&cfg, &browser_hello(&[hs::SIG_ED25519])).is_err());
}

#[test]
fn identity_names_are_checked() {
    assert!(generate_identity_ecdsa(&[]).is_err());
    assert!(generate_identity_ecdsa(&[""]).is_err());
}

#[test]
fn two_identities_one_server_ed25519_for_pinned_clients_ecdsa_for_browsers() {
    let (c1, k1, _) = generate_identity("localhost").unwrap();
    let (c2, k2) = generate_identity_ecdsa(&["localhost"]).unwrap();
    let mut cfg = ServerConfig::from_pem(&c1, &k1).unwrap();
    cfg.add_identity_pem(&c2, &k2).unwrap();
    assert!(server_flight(&cfg, &browser_hello(&FIREFOX_SIGS)).is_ok(), "the browser gets the ECDSA identity");
}

// ---- local CA: what makes a browser show a secure connection ----

use ferrotls::tls::cert::TrustStore;
use ferrotls::tls::conn::{generate_local_ca, issue_identity, VerifyConfig};
use std::sync::Arc;

/// Runs a client and a server engine against each other; Ok when both finish the handshake.
fn handshake(client: &mut Engine, server: &mut Engine) -> Result<(), TlsError> {
    for _ in 0..20 {
        client.process()?;
        server.feed(&client.take_output());
        server.process()?;
        client.feed(&server.take_output());
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

fn local_ca_setup(names: &[&str]) -> (String, ServerConfig) {
    let (ca, ca_key) = generate_local_ca("FerroTLS Test CA", &["localhost", "127.0.0.1", "::1"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, names).unwrap();
    (ca, ServerConfig::from_pem(&cert, &key).unwrap())
}

#[test]
fn ca_issued_identity_verifies_against_the_ca_as_trust_anchor() {
    let (ca, scfg) = local_ca_setup(&["localhost", "127.0.0.1"]);
    let roots = Arc::new(TrustStore::from_pem_bundle(&ca));
    for name in ["localhost", "127.0.0.1"] {
        let vcfg = VerifyConfig::new(roots.clone(), name);
        let mut c = Engine::client_verified(&vcfg).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn ca_issued_identity_is_refused_for_a_name_it_does_not_cover() {
    let (ca, scfg) = local_ca_setup(&["localhost"]);
    let roots = Arc::new(TrustStore::from_pem_bundle(&ca));
    let vcfg = VerifyConfig::new(roots, "127.0.0.1");
    let mut c = Engine::client_verified(&vcfg).unwrap();
    let mut s = Engine::server(&scfg).unwrap();
    assert!(handshake(&mut c, &mut s).is_err());
}

#[test]
fn an_unrelated_ca_is_not_trusted() {
    let (_, scfg) = local_ca_setup(&["localhost"]);
    let (other_ca, _) = generate_local_ca("Other CA", &["localhost"]).unwrap();
    let vcfg = VerifyConfig::new(Arc::new(TrustStore::from_pem_bundle(&other_ca)), "localhost");
    let mut c = Engine::client_verified(&vcfg).unwrap();
    let mut s = Engine::server(&scfg).unwrap();
    assert!(handshake(&mut c, &mut s).is_err());
}

#[test]
fn the_ca_is_always_name_constrained_and_issuance_checks_its_inputs() {
    assert!(generate_local_ca("x", &[]).is_err(), "an unconstrained CA is refused");
    assert!(generate_local_ca("", &["localhost"]).is_err());
    let (ca, key) = generate_local_ca("CA", &["localhost"]).unwrap();
    assert!(issue_identity(&ca, &key, &[]).is_err());
    let (other_ca, other_key) = generate_local_ca("CA2", &["localhost"]).unwrap();
    assert!(issue_identity(&ca, &other_key, &["localhost"]).is_err(), "key must match the CA certificate");
    assert!(issue_identity(&other_ca, &key, &["localhost"]).is_err());
    // a leaf is not a CA
    let (leaf, leaf_key) = issue_identity(&ca, &key, &["localhost"]).unwrap();
    assert!(issue_identity(&leaf, &leaf_key, &["localhost"]).is_err());
}
