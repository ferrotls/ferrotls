//! A hand-built TLS 1.3 client (from FerroTLS' own public building blocks) against the REAL server with
//! client authentication switched on. It performs the whole exchange honestly except for one deliberate
//! mistake in the client Certificate / CertificateVerify / Finished step. The server must refuse every
//! variant with the right alert, and that alert must be readable by the client (the server sends it under
//! its application keys, after a lingering close). `Honest` proves the harness itself works.

use ferrotls::tls::cert::{Certificate, TrustStore};
use ferrotls::tls::conn::{accept, ClientCertPolicy, ServerConfig};
use ferrotls::tls::handshake as hs;
use ferrotls::tls::key::PrivateKey;
use ferrotls::tls::keysched as ks;
use ferrotls::tls::pem::pem_decode;
use ferrotls::tls::random;
use ferrotls::tls::record::{
    read_record, ContentType, RecordOpener, RecordSealer, MAX_CIPHERTEXT, MAX_PLAINTEXT,
};
use ferrotls::tls::x25519;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn pem(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/pki/{name}.pem",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
fn der(name: &str) -> Vec<u8> {
    pem_decode("CERTIFICATE", &pem(name)).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Evil {
    Honest,
    /// an empty Certificate (no certificate at all)
    NoCertificate,
    /// a valid chain, signed by ANOTHER P-256 key
    WrongKey,
    FlippedBit,
    /// signs the SERVER's CertificateVerify context (a reflection / cross-protocol replay)
    ServerContext,
    /// signs the right context over the wrong transcript hash
    WrongTranscript,
    /// a scheme the CertificateRequest did not list (rsa_pss_pss_sha256)
    SchemeNotOffered,
    /// ed25519 was listed, but the certificate holds a P-256 key
    SchemeKeyMismatch,
    EmptySignature,
    /// Certificate with a chain, then Finished: no CertificateVerify
    SkipCertificateVerify,
    /// no Certificate at all: Finished right away
    SkipCertificate,
    /// the Finished is computed over the transcript WITHOUT the client Certificate/CertificateVerify
    FinishedIgnoresClientAuth,
    /// a Finished that does not verify
    BadFinished,
    /// the Certificate repeats the (empty) request context with a non-empty one
    NonEmptyContext,
    /// Certificate sent twice
    CertificateTwice,
    /// valid signature, but the chain is from an unrelated CA
    UntrustedChain,
    /// valid signature, but the certificate is for serverAuth only
    WrongPurposeChain,
    /// RFC 8879: a correct zlib CompressedCertificate (the server's CertificateRequest invited it)
    CompressedHonest,
    /// RFC 8879: a CompressedCertificate to a server that did not offer compression
    CompressedUninvited,
    /// a compressed Certificate whose announced uncompressed length is one too many
    CompressedLengthLies,
    /// a compressed Certificate announcing 16 MiB
    CompressedBomb,
    /// algorithm 2 (brotli), which the CertificateRequest did not list
    CompressedUnknownAlgorithm,
    /// compressed data that is not a zlib stream
    CompressedGarbage,
}

/// The client Certificate message the mode calls for.
fn cert_msg(mode: Evil, chain: &[&[u8]]) -> Vec<u8> {
    let plain = hs::certificate_chain(chain);
    let mut m = hs::compressed_certificate(&plain[4..]);
    match mode {
        Evil::CompressedHonest | Evil::CompressedUninvited => m,
        Evil::CompressedLengthLies => {
            let n = u32::from_be_bytes([0, m[6], m[7], m[8]]) + 1;
            m[6..9].copy_from_slice(&n.to_be_bytes()[1..]);
            m
        }
        Evil::CompressedBomb => {
            m[6..9].copy_from_slice(&(16u32 << 20).to_be_bytes()[1..]);
            m
        }
        Evil::CompressedUnknownAlgorithm => {
            m[4..6].copy_from_slice(&2u16.to_be_bytes());
            m
        }
        Evil::CompressedGarbage => {
            let n = m.len();
            for b in m[13..n].iter_mut() {
                *b = 0xa5;
            }
            m
        }
        _ => plain,
    }
}

type ServerOutcome = Result<usize, String>; // number of client certificates seen

fn server(required: bool, compression: bool) -> ServerConfig {
    let mut cfg = ServerConfig::from_pem(
        &format!("{}{}", pem("ed-leaf"), pem("ed-int")),
        &pem("ed-leaf.key"),
    )
    .unwrap();
    let mut roots = TrustStore::new();
    roots.add_der(&der("ec256-root")).unwrap();
    let mut p = ClientCertPolicy::new(Arc::new(roots), required);
    p.now = Some(Certificate::parse(&der("ed-root")).unwrap().not_before + 86_400);
    cfg.set_client_cert_policy(Some(p));
    cfg.set_cert_compression(compression);
    cfg
}

/// Runs the client against the server; returns (alert the client received, how the server ended).
fn run(mode: Evil, required: bool) -> (Option<u8>, ServerOutcome) {
    // the compression modes talk to a server that has compression switched on, except `CompressedUninvited`
    let on = matches!(mode, Evil::CompressedHonest | Evil::CompressedLengthLies | Evil::CompressedBomb | Evil::CompressedUnknownAlgorithm | Evil::CompressedGarbage);
    let cfg = server(required, on);
    let expected_cas: Vec<Vec<u8>> = {
        let mut r = TrustStore::new();
        r.add_der(&der("ec256-root")).unwrap();
        r.subjects().iter().map(|s| s.to_vec()).collect()
    };
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || -> ServerOutcome {
        match accept(l.accept().unwrap().0, &cfg) {
            Ok(mut t) => {
                let n = t.peer_certificates().len();
                let mut b = [0u8; 8];
                let _ = t.read(&mut b); // until the client goes away
                Ok(n)
            }
            Err(e) => Err(match e {
                ferrotls::tls::conn::TlsError::Protocol(p) => format!("alert {}", p.alert),
                other => other.to_string(),
            }),
        }
    });

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // ---- ClientHello / ServerHello
    let eph = random::array::<32>().unwrap();
    let ch = hs::client_hello_ext(
        &random::array::<32>().unwrap(),
        &[],
        &x25519::x25519_base(&eph),
        None,
        &hs::VERIFY_SIG_ALGS,
        Some(&hs::VERIFY_CERT_SIG_ALGS),
        &[],
    );
    let mut rec = vec![22, 3, 1];
    rec.extend((ch.len() as u16).to_be_bytes());
    rec.extend(&ch);
    s.write_all(&rec).unwrap();
    let (hdr, sh) = read_record(&mut s, MAX_PLAINTEXT).unwrap();
    assert_eq!(hdr[0], 22);
    let (server_share, alg) = hs::parse_server_hello(&sh[4..], &[]).unwrap();
    let mut t = ks::Transcript::new();
    const H: ferrotls::tls::hashalg::HashAlg = ferrotls::tls::hashalg::HashAlg::Sha256;
    t.update(&ch);
    t.update(&sh);
    t.select(H);
    let shared = x25519::shared_secret(&eph, &server_share).unwrap();
    let hs_secret = ks::handshake_secret(H, &ks::early_secret(H, None), &shared);
    let th = t.hash();
    let s_hs = ks::derive_secret(H, &hs_secret, "s hs traffic", &th);
    let c_hs = ks::derive_secret(H, &hs_secret, "c hs traffic", &th);
    let mut opener = RecordOpener::new(&ks::traffic_keys(&s_hs, alg));
    let mut sealer = RecordSealer::new(&ks::traffic_keys(&c_hs, alg));

    // ---- the server flight: EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify, Finished
    let mut flight = Vec::new();
    while flight.last().map(|m: &Vec<u8>| m[0]) != Some(hs::msg::FINISHED) {
        let (hdr, body) = read_record(&mut s, MAX_CIPHERTEXT).unwrap();
        let (ty, data) = opener.open(&hdr, &body).unwrap();
        assert_eq!(ty, ContentType::Handshake);
        flight.push(data);
    }
    let types: Vec<u8> = flight.iter().map(|m| m[0]).collect();
    assert_eq!(
        types,
        [
            hs::msg::ENCRYPTED_EXTENSIONS,
            hs::msg::CERTIFICATE_REQUEST,
            hs::msg::CERTIFICATE,
            hs::msg::CERTIFICATE_VERIFY,
            hs::msg::FINISHED
        ]
    );
    let cr = hs::parse_certificate_request(&flight[1][4..]).unwrap();
    assert_eq!(cr.sig_algs, hs::VERIFY_SIG_ALGS.to_vec());
    assert_eq!(cr.sig_algs_cert, Some(hs::VERIFY_CERT_SIG_ALGS.to_vec()));
    assert_eq!(!cr.cert_comp.is_empty(), on, "the CertificateRequest invites a compressed certificate only when the server has compression on");
    assert_eq!(
        cr.authorities, expected_cas,
        "the CertificateRequest names the CAs the server trusts"
    );
    for m in &flight {
        t.update(m);
    }
    let th_sfin = t.hash();
    // after its Finished the server writes under its application keys
    let master = ks::master_secret(H, &hs_secret);
    let s_ap = ks::derive_secret(H, &master, "s ap traffic", &th_sfin);
    let mut ap_opener = RecordOpener::new(&ks::traffic_keys(&s_ap, alg));

    // ---- the client's answer, with one deliberate mistake
    let key_of = |name: &str| PrivateKey::from_pem(&pem(&format!("{name}.key"))).unwrap();
    let (chain_names, signer): (Vec<&str>, PrivateKey) = match mode {
        Evil::UntrustedChain => (vec!["cl-other"], key_of("cl-other")),
        Evil::WrongPurposeChain => (vec!["ec256-leaf", "ec256-int"], key_of("ec256-leaf")),
        Evil::WrongKey => (vec!["cl-ec256", "ec256-int"], key_of("ec256-leaf")), // another P-256 key
        _ => (vec!["cl-ec256", "ec256-int"], key_of("cl-ec256")),
    };
    let chain: Vec<Vec<u8>> = chain_names.iter().map(|n| der(n)).collect();
    let chain_refs: Vec<&[u8]> = chain.iter().map(|c| c.as_slice()).collect();
    let mut send = |m: &[u8], t: &mut ks::Transcript| {
        let r = sealer.seal(ContentType::Handshake, m).unwrap();
        let _ = s.write_all(&r);
        t.update(m);
    };
    let ecdsa = hs::SIG_ECDSA_SECP256R1_SHA256;
    match mode {
        Evil::NoCertificate => send(&hs::certificate_chain(&[]), &mut t),
        Evil::SkipCertificate => {}
        Evil::NonEmptyContext => {
            let mut body = vec![1, 0xaa];
            body.extend([0, 0, 0]); // empty certificate_list
            send(&hs::message(hs::msg::CERTIFICATE, &body), &mut t);
        }
        _ => {
            send(&cert_msg(mode, &chain_refs), &mut t);
            if mode == Evil::CertificateTwice {
                send(&hs::certificate_chain(&chain_refs), &mut t);
            }
            if mode != Evil::SkipCertificateVerify && mode != Evil::CertificateTwice {
                let th_cert = t.hash();
                let content = match mode {
                    Evil::ServerContext => hs::server_cert_verify_content(&th_cert),
                    Evil::WrongTranscript => hs::client_cert_verify_content(&[0u8; 32]),
                    _ => hs::client_cert_verify_content(&th_cert),
                };
                let cv = match mode {
                    Evil::SchemeNotOffered => {
                        hs::certificate_verify_any(0x0809, &signer.sign(ecdsa, &content).unwrap())
                    }
                    Evil::SchemeKeyMismatch => hs::certificate_verify_any(
                        hs::SIG_ED25519,
                        &signer.sign(ecdsa, &content).unwrap(),
                    ),
                    Evil::EmptySignature => hs::certificate_verify_any(ecdsa, &[]),
                    Evil::FlippedBit => {
                        let mut sig = signer.sign(ecdsa, &content).unwrap();
                        let last = sig.len() - 1;
                        sig[last] ^= 1;
                        hs::certificate_verify_any(ecdsa, &sig)
                    }
                    _ => hs::certificate_verify_any(ecdsa, &signer.sign(ecdsa, &content).unwrap()),
                };
                send(&cv, &mut t);
            }
        }
    }
    let verify_data = match mode {
        Evil::FinishedIgnoresClientAuth => ks::finished_verify_data(H, &c_hs, &th_sfin),
        Evil::BadFinished => ferrotls::tls::keysched::Secret::from_slice(&[0x42u8; 32]),
        _ => ks::finished_verify_data(H, &c_hs, &t.hash()),
    };
    send(&hs::finished(&verify_data), &mut t);

    // ---- what comes back: an alert (under the server application keys), or nothing
    let alert = match read_record(&mut s, MAX_CIPHERTEXT) {
        Ok((hdr, body)) => match ap_opener.open(&hdr, &body) {
            Ok((ContentType::Alert, data)) => Some(data[1]),
            Ok((other, _)) => panic!("unexpected {other:?} record"),
            Err(e) => {
                panic!("the server's reply does not decrypt under its application keys: {e:?}")
            }
        },
        Err(_) => None, // timeout or close: the server accepted us and is waiting
    };
    s.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    drop(s);
    (alert, srv.join().unwrap())
}

#[test]
fn the_harness_itself_authenticates_a_client() {
    let (alert, server) = run(Evil::Honest, true);
    assert_eq!(alert, None);
    assert_eq!(server, Ok(2), "the server saw the 2-certificate chain");
}

#[test]
fn a_client_without_a_certificate() {
    // optional: served; required: certificate_required (116)
    assert_eq!(run(Evil::NoCertificate, false), (None, Ok(0)));
    assert_eq!(
        run(Evil::NoCertificate, true),
        (Some(116), Err("alert 116".to_string()))
    );
}

#[test]
fn forged_or_malformed_client_authentication_is_refused_with_the_right_alert() {
    for (mode, alert) in [
        (Evil::WrongKey, 51),
        (Evil::FlippedBit, 51),
        (Evil::ServerContext, 51),
        (Evil::WrongTranscript, 51),
        (Evil::SchemeKeyMismatch, 51),
        (Evil::FinishedIgnoresClientAuth, 51),
        (Evil::BadFinished, 51),
        (Evil::SchemeNotOffered, 47),
        (Evil::NonEmptyContext, 47),
        (Evil::EmptySignature, 50),
        (Evil::SkipCertificateVerify, 10),
        (Evil::SkipCertificate, 10),
        (Evil::CertificateTwice, 10),
    ] {
        // the same refusal whether client certificates are required or merely optional
        for required in [true, false] {
            let (got, server) = run(mode, required);
            assert_eq!(
                got,
                Some(alert),
                "{mode:?} (required={required}): alert seen by the client"
            );
            assert_eq!(
                server,
                Err(format!("alert {alert}")),
                "{mode:?} (required={required})"
            );
        }
    }
}

#[test]
fn certificates_that_do_not_qualify_are_refused_even_with_a_valid_signature() {
    let (got, server) = run(Evil::UntrustedChain, true);
    assert_eq!(got, Some(48));
    assert_eq!(
        server,
        Err(format!(
            "certificate verification failed: {}",
            ferrotls::tls::cert::CertError::UnknownIssuer
        ))
    );
    let (got, server) = run(Evil::WrongPurposeChain, true);
    assert_eq!(got, Some(42));
    assert_eq!(
        server,
        Err(format!(
            "certificate verification failed: {}",
            ferrotls::tls::cert::CertError::ExtendedKeyUsage
        ))
    );
}

/// RFC 8879 section 4.1 on the server side, against a hand-built client: an invited, correct CompressedCertificate is accepted;
/// an uninvited one, an unlisted algorithm, a wrong announced length, a 16 MiB announcement and a corrupt stream are refused
/// with the alert the RFC and the Step 183 decoder prescribe.
#[test]
fn a_compressed_client_certificate_is_accepted_only_when_invited_and_correct() {
    assert_eq!(run(Evil::CompressedHonest, true), (None, Ok(2)), "invited and correct: the chain arrives");
    for (mode, alert) in [
        (Evil::CompressedUninvited, 10u8),          // unexpected_message: the server did not offer it
        (Evil::CompressedUnknownAlgorithm, 47),     // illegal_parameter
        (Evil::CompressedLengthLies, 42),           // bad_certificate (RFC 8879 section 4.2)
        (Evil::CompressedBomb, 42),
        (Evil::CompressedGarbage, 42),
    ] {
        let (got, outcome) = run(mode, true);
        assert_eq!(outcome, Err(format!("alert {alert}")), "{mode:?}: the server's own outcome");
        assert_eq!(got, Some(alert), "{mode:?}: the alert the client receives");
    }
}
