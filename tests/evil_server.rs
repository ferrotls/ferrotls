//! A hand-built TLS 1.3 server (from FerroTLS' own public building blocks) that presents a VALID,
//! trusted certificate chain but misbehaves in the CertificateVerify / Finished step. The verifying
//! client must refuse every variant with the right alert; `Honest` proves the harness itself works.

use ferrotls::tls::cert::{Certificate, TrustStore};
use ferrotls::tls::conn::{connect_verified, TlsError, VerifyConfig};
use ferrotls::tls::ed25519;
use ferrotls::tls::handshake as hs;
use ferrotls::tls::keysched as ks;
use ferrotls::tls::pem::pem_decode;
use ferrotls::tls::random;
use ferrotls::tls::record::{
    read_record, ContentType, RecordOpener, RecordSealer, MAX_CIPHERTEXT, MAX_PLAINTEXT,
};
use ferrotls::tls::x25519;
use ferrotls::tls::x509::pkcs8_ed25519_decode;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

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

#[derive(Clone, Copy, Debug)]
enum Evil {
    Honest,
    /// signed by a different Ed25519 key than the certificate's
    WrongKey,
    FlippedBit,
    /// scheme the client never offered (rsa_pss_pss_sha256: needs an RSASSA-PSS key)
    SchemeNotOffered,
    /// ecdsa_secp256r1_sha256 was offered, but the certificate holds an Ed25519 key
    SchemeKeyMismatch,
    /// rsa_pss_rsae_sha256 WAS offered, but the certificate holds an Ed25519 key
    PssSchemeWithEd25519Key,
    /// valid signature over the wrong transcript hash
    WrongTranscript,
    EmptySignature,
    /// no CertificateVerify at all: Finished follows the Certificate directly
    SkipCertificateVerify,
    // ---- ALPN (RFC 7301): the client offers per `client_alpn`; these EncryptedExtensions are not legal
    /// control: selects "h2" out of what the client offered
    AlpnHonest,
    /// selects "h2" although the client only offered "http/1.1"
    AlpnNotOffered,
    /// lists two protocols
    AlpnTwoProtocols,
    /// an empty protocol name
    AlpnEmptyName,
    /// sends ALPN although the client offered none
    AlpnUnsolicited,
}

/// What the verifying client offers via ALPN against this server.
fn client_alpn(mode: Evil) -> Vec<&'static [u8]> {
    match mode {
        Evil::AlpnHonest => vec![b"h2", b"http/1.1"],
        Evil::AlpnNotOffered | Evil::AlpnTwoProtocols | Evil::AlpnEmptyName => vec![b"http/1.1"],
        _ => vec![],
    }
}

/// An EncryptedExtensions message with one ALPN extension whose extension_data is `data`.
fn alpn_ee(names: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for n in names {
        list.push(n.len() as u8);
        list.extend(*n);
    }
    let mut data = (list.len() as u16).to_be_bytes().to_vec();
    data.extend(list);
    let mut ext = vec![0x00, 0x10];
    ext.extend((data.len() as u16).to_be_bytes());
    ext.extend(data);
    let mut body = (ext.len() as u16).to_be_bytes().to_vec();
    body.extend(ext);
    hs_msg(hs::msg::ENCRYPTED_EXTENSIONS, &body)
}

fn hs_msg(ty: u8, body: &[u8]) -> Vec<u8> {
    hs::message(ty, body)
}

fn cert_verify(scheme: u16, sig: &[u8]) -> Vec<u8> {
    let mut b = scheme.to_be_bytes().to_vec();
    b.extend((sig.len() as u16).to_be_bytes());
    b.extend(sig);
    hs_msg(hs::msg::CERTIFICATE_VERIFY, &b)
}

/// Serves one handshake; returns what the client sent back: "finished" or "alert N".
fn serve(mut s: TcpStream, mode: Evil) -> String {
    let (hdr, body) = read_record(&mut s, MAX_PLAINTEXT).unwrap();
    assert_eq!(hdr[0], 22, "ClientHello record");
    let chi = hs::parse_client_hello(&body[4..]).unwrap();
    let mut t = ks::Transcript::new();
    const H: ferrotls::tls::hashalg::HashAlg = ferrotls::tls::hashalg::HashAlg::Sha256;
    t.update(&body);
    t.select(H);

    let eph = random::array::<32>().unwrap();
    let eph_pub = x25519::x25519_base(&eph);
    let shared = x25519::shared_secret(&eph, chi.share(hs::GROUP_X25519).unwrap().try_into().unwrap()).unwrap();
    let sh = hs::server_hello(
        &random::array::<32>().unwrap(),
        &chi.session_id,
        &eph_pub,
        chi.alg,
    );
    t.update(&sh);
    let mut rec = vec![22, 3, 3];
    rec.extend((sh.len() as u16).to_be_bytes());
    rec.extend(&sh);
    let _ = s.write_all(&rec);

    let hs_secret = ks::handshake_secret(H, &ks::early_secret(H, None), &shared);
    let th = t.hash();
    let s_hs = ks::derive_secret(H, &hs_secret, "s hs traffic", &th);
    let c_hs = ks::derive_secret(H, &hs_secret, "c hs traffic", &th);
    let mut sealer = RecordSealer::new(&ks::traffic_keys(&s_hs, chi.alg));
    let mut opener = RecordOpener::new(&ks::traffic_keys(&c_hs, chi.alg));
    let mut send = |m: &[u8], t: &mut ks::Transcript| {
        let r = sealer.seal(ContentType::Handshake, m).unwrap();
        let _ = s.write_all(&r);
        t.update(m);
    };

    let ee = match mode {
        Evil::AlpnHonest | Evil::AlpnNotOffered | Evil::AlpnUnsolicited => alpn_ee(&[b"h2"]),
        Evil::AlpnTwoProtocols => alpn_ee(&[b"http/1.1", b"h2"]),
        Evil::AlpnEmptyName => alpn_ee(&[b""]),
        _ => hs::encrypted_extensions(),
    };
    send(&ee, &mut t);
    send(&hs::certificate(&der("ed-leaf")), &mut t);

    let seed =
        pkcs8_ed25519_decode(&pem_decode("PRIVATE KEY", &pem("ed-leaf.key")).unwrap()).unwrap();
    let content = hs::server_cert_verify_content(&t.hash());
    let honest = ed25519::sign(&seed, &content);
    let cv = match mode {
        Evil::Honest
        | Evil::AlpnHonest
        | Evil::AlpnNotOffered
        | Evil::AlpnTwoProtocols
        | Evil::AlpnEmptyName
        | Evil::AlpnUnsolicited => Some(cert_verify(hs::SIG_ED25519, &honest)),
        Evil::WrongKey => {
            let sig = ed25519::sign(&[9u8; 32], &content);
            Some(cert_verify(hs::SIG_ED25519, &sig))
        }
        Evil::FlippedBit => {
            let mut sig = honest;
            sig[10] ^= 0x04;
            Some(cert_verify(hs::SIG_ED25519, &sig))
        }
        Evil::SchemeNotOffered => Some(cert_verify(0x0809, &honest)),
        Evil::SchemeKeyMismatch => Some(cert_verify(hs::SIG_ECDSA_SECP256R1_SHA256, &honest)),
        Evil::PssSchemeWithEd25519Key => Some(cert_verify(hs::SIG_RSA_PSS_RSAE_SHA256, &honest)),
        Evil::WrongTranscript => {
            let sig = ed25519::sign(&seed, &hs::server_cert_verify_content(&[0u8; 32]));
            Some(cert_verify(hs::SIG_ED25519, &sig))
        }
        Evil::EmptySignature => Some(cert_verify(hs::SIG_ED25519, &[])),
        Evil::SkipCertificateVerify => None,
    };
    if let Some(cv) = cv {
        send(&cv, &mut t);
    }
    let fin = hs::finished(&ks::finished_verify_data(H, &s_hs, &t.hash()));
    send(&fin, &mut t);

    // the client sends a middlebox-compatibility ChangeCipherSpec (RFC 8446 appendix D.4) before its Finished
    let (hdr, body) = loop {
        let (hdr, body) = read_record(&mut s, MAX_CIPHERTEXT).unwrap();
        if hdr[0] != 20 {
            break (hdr, body);
        }
        assert_eq!(body, [1], "compatibility ChangeCipherSpec is a single 0x01 byte");
    };
    let (ty, data) = opener.open(&hdr, &body).unwrap();
    match ty {
        ContentType::Alert => format!("alert {}", data[1]),
        ContentType::Handshake if data[0] == hs::msg::FINISHED => "finished".into(),
        other => format!("unexpected {other:?}"),
    }
}

fn run(mode: Evil) -> (Result<(), String>, String) {
    let (client, server) = run_alpn(mode);
    (client.map(|_| ()), server)
}

/// Like `run`; on success also returns the ALPN protocol the client ended up with.
fn run_alpn(mode: Evil) -> (Result<Option<Vec<u8>>, String>, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || serve(l.accept().unwrap().0, mode));
    let mut roots = TrustStore::new();
    roots.add_der(&der("ed-int")).unwrap();
    let mut cfg = VerifyConfig::new(Arc::new(roots), "ferro.test").with_alpn(&client_alpn(mode));
    cfg.now = Some(Certificate::parse(&der("ed-root")).unwrap().not_before + 86_400);
    let stream = TcpStream::connect(addr).unwrap();
    // keep the socket open until the server has read our reply (closing early can RST the alert away)
    let _keep = stream.try_clone().unwrap();
    let client = match connect_verified(stream, &cfg) {
        Ok(t) => Ok(t.alpn_protocol().map(<[u8]>::to_vec)),
        Err(TlsError::Protocol(e)) => Err(format!("{} (alert {})", e.reason, e.alert)),
        Err(other) => Err(other.to_string()),
    };
    (client, srv.join().unwrap())
}

#[test]
fn the_harness_itself_completes_a_handshake() {
    let (client, server) = run(Evil::Honest);
    assert_eq!(client, Ok(()));
    assert_eq!(server, "finished");
}

#[test]
fn bad_certificate_verify_messages_are_refused_with_the_right_alert() {
    for (mode, alert) in [
        (Evil::WrongKey, 51),
        (Evil::FlippedBit, 51),
        (Evil::SchemeKeyMismatch, 51),
        (Evil::PssSchemeWithEd25519Key, 51),
        (Evil::WrongTranscript, 51),
        (Evil::SchemeNotOffered, 47),
        (Evil::EmptySignature, 50),
        (Evil::SkipCertificateVerify, 10),
    ] {
        let (client, server) = run(mode);
        let err = client.expect_err(&format!("{mode:?} must be refused"));
        assert!(
            err.ends_with(&format!("(alert {alert})")),
            "{mode:?}: {err}"
        );
        assert_eq!(server, format!("alert {alert}"), "{mode:?}");
    }
}

#[test]
fn alpn_must_be_exactly_one_offered_protocol() {
    // control: the same harness, with a legal selection, negotiates h2
    let (client, server) = run_alpn(Evil::AlpnHonest);
    assert_eq!(client, Ok(Some(b"h2".to_vec())));
    assert_eq!(server, "finished");
    for (mode, alert) in [
        (Evil::AlpnNotOffered, 47), // illegal_parameter: not one of the offered protocols
        (Evil::AlpnTwoProtocols, 50), // decode_error: the server must name exactly one
        (Evil::AlpnEmptyName, 47),
        (Evil::AlpnUnsolicited, 110), // unsupported_extension: the client offered nothing
    ] {
        let (client, server) = run_alpn(mode);
        let err = client.expect_err(&format!("{mode:?} must be refused"));
        assert!(
            err.ends_with(&format!("(alert {alert})")),
            "{mode:?}: {err}"
        );
        assert_eq!(server, format!("alert {alert}"), "{mode:?}");
    }
}
