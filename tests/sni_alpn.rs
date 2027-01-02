//! SNI-based identity selection and ALPN (RFC 6066 section 3, RFC 7301). Every identity in the
//! `sni-*` fixtures has its own root, so which certificate was served is visible from which root the
//! client had to trust. OpenSSL checks the same things in `scripts/interop_openssl.sh`.

use ferrotls::tls::cert::{Certificate, TrustStore};
use ferrotls::tls::conn::{
    accept, connect, connect_verified, Choice, ClientConfig, ServerConfig, TlsError, VerifyConfig,
};
use ferrotls::tls::handshake as hs;
use ferrotls::tls::pem::pem_decode;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const ED: u16 = hs::SIG_ED25519;
const EC: u16 = hs::SIG_ECDSA_SECP256R1_SHA256;
const PSS: u16 = hs::SIG_RSA_PSS_RSAE_SHA256;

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
fn now() -> u64 {
    Certificate::parse(&der("sni-a-root")).unwrap().not_before + 86_400
}

/// Identities in this order: 0 sni-b (Ed25519, the default, b.sni.test), 1 sni-w (ECDSA, *.sni.test),
/// 2 sni-x (ECDSA, exact.sni.test), 3 sni-a (ECDSA, a.sni.test), 4 sni-arsa (RSA, a.sni.test).
fn multi() -> ServerConfig {
    let mut cfg = ServerConfig::from_pem(&pem("sni-b-leaf"), &pem("sni-b-leaf.key")).unwrap();
    for n in ["sni-w", "sni-x", "sni-a", "sni-arsa"] {
        cfg.add_identity_pem(&pem(&format!("{n}-leaf")), &pem(&format!("{n}-leaf.key")))
            .unwrap();
    }
    cfg
}

#[test]
fn choose_follows_name_then_exactness_then_scheme() {
    let cfg = multi();
    let all = [ED, EC, PSS];
    let id = |index, scheme, sni_matched| Choice::Identity {
        index,
        scheme,
        sni_matched,
    };
    // names: an exact dNSName beats a wildcard even when the wildcard identity was added first
    assert_eq!(cfg.choose(Some("b.sni.test"), &all), id(0, ED, true));
    assert_eq!(cfg.choose(Some("exact.sni.test"), &all), id(2, EC, true));
    assert_eq!(
        cfg.choose(Some("other.sni.test"), &all),
        id(1, EC, true),
        "wildcard"
    );
    assert_eq!(
        cfg.choose(Some("a.sni.test"), &all),
        id(3, EC, true),
        "same name twice: the first added"
    );
    // the same name served with the key type the client can use
    assert_eq!(cfg.choose(Some("a.sni.test"), &[PSS]), id(4, PSS, true));
    assert_eq!(
        cfg.choose(Some("a.sni.test"), &[PSS, EC]),
        id(3, EC, true),
        "the server's order, not the client's"
    );
    assert_eq!(
        cfg.choose(Some("a.sni.test"), &[ED]),
        Choice::NoScheme,
        "a covering identity exists but cannot sign for this client"
    );
    // exact.sni.test is covered by identities 1 and 2, neither of which signs RSA-PSS; the RSA identity does
    // not cover the name, so it must not be served in their place
    assert_eq!(cfg.choose(Some("exact.sni.test"), &[PSS]), Choice::NoScheme);
}

#[test]
fn choose_for_names_nothing_covers() {
    let mut cfg = multi();
    let all = [ED, EC, PSS];
    let id = |index, scheme, sni_matched| Choice::Identity {
        index,
        scheme,
        sni_matched,
    };
    // a wildcard covers exactly one label: these are covered by nothing -> the default, not the wildcard
    for host in [
        "sni.test",
        "deep.a.sni.test",
        "unknown.example",
        "b.sni.test.evil.example",
    ] {
        assert_eq!(cfg.choose(Some(host), &all), id(0, ED, false), "{host}");
    }
    // no SNI at all: the first identity that can sign for the client
    assert_eq!(cfg.choose(None, &all), id(0, ED, false));
    assert_eq!(cfg.choose(None, &[EC]), id(1, EC, false));
    assert_eq!(cfg.choose(None, &[PSS]), id(4, PSS, false));
    assert_eq!(cfg.choose(None, &[]), Choice::NoScheme);
    // refusing unknown names is opt-in, and never applies when there is no SNI
    cfg.set_reject_unknown_sni(true);
    assert_eq!(
        cfg.choose(Some("unknown.example"), &all),
        Choice::UnrecognizedName
    );
    assert_eq!(cfg.choose(Some("sni.test"), &all), Choice::UnrecognizedName);
    assert_eq!(cfg.choose(Some("b.sni.test"), &all), id(0, ED, true));
    assert_eq!(cfg.choose(None, &all), id(0, ED, false));
}

#[test]
fn an_identity_without_a_dns_name_can_only_be_the_default() {
    let mut cfg = multi();
    // the self-signed generate_identity certificate has no subjectAltName
    let (c, k, _) = ferrotls::tls::conn::generate_identity("no-san").unwrap();
    assert!(cfg
        .add_identity_pem(&c, &k)
        .unwrap_err()
        .contains("no dNSName"));
    assert!(
        ServerConfig::from_pem(&c, &k).is_ok(),
        "as the default identity it is fine"
    );
}

/// Serves one connection: returns the SNI and ALPN the server saw, or how the handshake failed.
type ServerResult = Result<(Option<String>, Option<Vec<u8>>), String>;
fn serve(cfg: ServerConfig) -> (std::net::SocketAddr, JoinHandle<ServerResult>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let mut t = match accept(l.accept().unwrap().0, &cfg) {
            Ok(t) => t,
            Err(TlsError::Protocol(e)) => return Err(format!("alert {}", e.alert)),
            Err(e) => return Err(e.to_string()),
        };
        let seen = (
            t.server_name().map(str::to_string),
            t.alpn_protocol().map(<[u8]>::to_vec),
        );
        let mut b = [0u8; 16];
        if let Ok(n) = t.read(&mut b) {
            let _ = t.write_all(&b[..n]);
        }
        let _ = t.read(&mut b);
        Ok(seen)
    });
    (addr, h)
}

/// A certificate-verifying client trusting only `root`; returns its view of the ALPN result.
fn verified(
    addr: std::net::SocketAddr,
    host: &str,
    root: &str,
    alpn: &[&[u8]],
) -> (Result<Option<Vec<u8>>, TlsError>, TcpStream) {
    let mut roots = TrustStore::new();
    roots.add_der(&der(root)).unwrap();
    let mut cfg = VerifyConfig::new(Arc::new(roots), host).with_alpn(alpn);
    cfg.now = Some(now());
    let stream = TcpStream::connect(addr).unwrap();
    let keep = stream.try_clone().unwrap(); // see tests/verify_mode.rs
    let r = connect_verified(stream, &cfg).map(|mut t| {
        t.write_all(b"ping").unwrap();
        let mut b = [0u8; 8];
        let n = t.read(&mut b).unwrap();
        assert_eq!(&b[..n], b"ping");
        let _ = t.writer().close_notify();
        t.alpn_protocol().map(<[u8]>::to_vec)
    });
    (r, keep)
}

#[test]
fn the_certificate_that_is_served_depends_on_the_requested_name() {
    for (host, root) in [
        ("a.sni.test", "sni-a-root"),
        ("A.SNI.test", "sni-a-root"),
        ("b.sni.test", "sni-b-root"),
        ("exact.sni.test", "sni-x-root"),
        ("other.sni.test", "sni-w-root"),
        ("zzz.sni.test", "sni-w-root"),
    ] {
        let (addr, srv) = serve(multi());
        let (r, _keep) = verified(addr, host, root, &[]);
        r.unwrap_or_else(|e| panic!("{host} with {root}: {e}"));
        let (sni, alpn) = srv.join().unwrap().unwrap();
        assert_eq!(sni.as_deref(), Some(host.to_ascii_lowercase().as_str()));
        assert_eq!(alpn, None);
    }
    // and not another one: the certificates differ by root
    for (host, wrong_root) in [
        ("a.sni.test", "sni-w-root"),
        ("exact.sni.test", "sni-w-root"),
        ("other.sni.test", "sni-a-root"),
    ] {
        let (addr, srv) = serve(multi());
        let (r, _keep) = verified(addr, host, wrong_root, &[]);
        assert!(
            matches!(
                r,
                Err(TlsError::Certificate(
                    ferrotls::tls::cert::CertError::UnknownIssuer
                ))
            ),
            "{host} under {wrong_root}: {:?}",
            r.err()
        );
        let _ = srv.join().unwrap();
    }
}

#[test]
fn unmatched_unusable_or_missing_names_get_the_default_identity() {
    let cfg0 = multi();
    let pin = cfg0.pin().expect("the default identity is Ed25519");
    let pin_for = || pin.clone();
    for (sni, expect_seen) in [
        (Some("unknown.example"), Some("unknown.example")),
        (Some("sni.test"), Some("sni.test")),
        (Some("127.0.0.1"), None), // an IP literal is ignored
        (None, None),
    ] {
        let (addr, srv) = serve(multi());
        let mut t = connect(
            TcpStream::connect(addr).unwrap(),
            &ClientConfig {
                pin: pin_for(),
                server_name: sni.map(str::to_string),
                alpn: vec![],
                identity: None,
                extra_identities: Vec::new(),
                identity_resolver: None,
                prefs: Default::default(),
            resumption: None,
            },
        )
        .unwrap_or_else(|e| panic!("{sni:?}: {e}"));
        t.write_all(b"ping").unwrap();
        let _ = t.writer().close_notify();
        let (seen, _) = srv.join().unwrap().unwrap();
        assert_eq!(seen.as_deref(), expect_seen, "{sni:?}");
    }
    // with rejection on, an unknown name is refused with unrecognized_name (112); no SNI and known names still work
    let mut strict = multi();
    strict.set_reject_unknown_sni(true);
    let (addr, srv) = serve(strict);
    let r = connect(
        TcpStream::connect(addr).unwrap(),
        &ClientConfig {
            pin: pin_for(),
            server_name: Some("unknown.example".into()),
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        },
    );
    assert!(matches!(r, Err(TlsError::Alert(112))), "{:?}", r.err());
    assert_eq!(srv.join().unwrap(), Err("alert 112".to_string()));
}

#[test]
fn alpn_follows_the_servers_preference() {
    type Case<'a> = (&'a [&'a [u8]], &'a [&'a [u8]], Option<&'a [u8]>); // server, client, expected
    let mut cases: Vec<Case> = vec![
        (&[b"h2", b"http/1.1"], &[b"http/1.1", b"h2"], Some(b"h2")), // server prefers h2
        (
            &[b"http/1.1", b"h2"],
            &[b"h2", b"http/1.1"],
            Some(b"http/1.1"),
        ),
        (&[b"h2"], &[b"h2"], Some(b"h2")),
        (&[b"h2", b"x"], &[b"x"], Some(b"x")),
        (&[], &[b"h2"], None), // server speaks none: ALPN ignored, handshake continues
        (&[b"h2"], &[], None), // client offers none
    ];
    cases.push((&[&[b'p'; 255]], &[&[b'p'; 255]], Some(&[b'p'; 255])));
    for (server_protos, client_protos, expect) in cases {
        let mut cfg = multi();
        cfg.set_alpn(server_protos).unwrap();
        let (addr, srv) = serve(cfg);
        let (r, _keep) = verified(addr, "b.sni.test", "sni-b-root", client_protos);
        assert_eq!(
            r.unwrap_or_else(|e| panic!("{server_protos:?}/{client_protos:?}: {e}"))
                .as_deref(),
            expect
        );
        assert_eq!(
            srv.join().unwrap().unwrap().1.as_deref(),
            expect,
            "server's view"
        );
    }
}

#[test]
fn no_common_protocol_is_refused_with_no_application_protocol() {
    for (server_protos, client_protos) in [
        (&[&b"h2"[..]][..], &[&b"http/1.1"[..]][..]),
        (&[b"H2"], &[b"h2"]),
        (&[b"h2", b"h3"], &[b"spdy", b"h"]),
    ] {
        let mut cfg = multi();
        cfg.set_alpn(server_protos).unwrap();
        let (addr, srv) = serve(cfg);
        let (r, _keep) = verified(addr, "b.sni.test", "sni-b-root", client_protos);
        assert!(matches!(r, Err(TlsError::Alert(120))), "{:?}", r.err());
        assert_eq!(srv.join().unwrap(), Err("alert 120".to_string()));
    }
}

#[test]
fn pinned_client_and_split_streams_see_the_protocol_too() {
    let mut cfg = multi();
    cfg.set_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let pin = cfg.pin().unwrap();
    let (addr, srv) = serve(cfg);
    let t = connect(
        TcpStream::connect(addr).unwrap(),
        &ClientConfig {
            pin,
            server_name: Some("b.sni.test".into()),
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        }
        .with_alpn(&[b"http/1.1", b"h2"]),
    )
    .unwrap();
    assert_eq!(t.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(
        t.server_name(),
        Some("b.sni.test"),
        "client side: the name it sent"
    );
    let (reader, mut writer) = t.split();
    assert_eq!(
        reader.alpn_protocol(),
        Some(&b"h2"[..]),
        "still known after split()"
    );
    writer.write_all(b"x").unwrap();
    let _ = writer.close_notify();
    assert_eq!(srv.join().unwrap().unwrap().1.as_deref(), Some(&b"h2"[..]));
}

#[test]
fn unusable_alpn_or_names_fail_before_a_byte_is_sent() {
    let too_long = vec![b'a'; 256];
    let many: Vec<Vec<u8>> = (0..400)
        .map(|i| format!("proto-{i:0200}").into_bytes())
        .collect();
    for (what, list) in [
        ("empty name", vec![b"h2".to_vec(), vec![]]),
        ("256-byte name", vec![too_long]),
        ("list over 65535 bytes", many),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (_, _, pin) = ferrotls::tls::conn::generate_identity("x").unwrap();
        let mut cfg = ClientConfig {
            pin,
            server_name: None,
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        };
        cfg.alpn = list.clone();
        assert!(
            matches!(connect(c, &cfg), Err(TlsError::Config(_))),
            "{what}"
        );
        let c2 = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut v = VerifyConfig::new(Arc::new(TrustStore::new()), "x.test");
        v.alpn = list;
        assert!(
            matches!(connect_verified(c2, &v), Err(TlsError::Config(_))),
            "{what} (verified)"
        );
        let mut b = [0u8; 8];
        assert_eq!(
            s.read(&mut b).unwrap(),
            0,
            "{what}: nothing may reach the wire"
        );
    }
    // server side validation
    let mut cfg = multi();
    assert!(cfg.set_alpn(&[b""]).is_err());
    assert!(cfg.set_alpn(&[&[b'a'; 256]]).is_err());
    assert!(cfg.set_alpn(&[b"h2"]).is_ok());
}

/// A raw client that sends `ClientHello` (with `sni` / `alpn`), derives the handshake keys from the
/// server's ServerHello and returns the decrypted EncryptedExtensions message the server sent.
fn server_encrypted_extensions(cfg: ServerConfig, sni: Option<&str>, alpn: &[Vec<u8>]) -> Vec<u8> {
    use ferrotls::tls::keysched as ks;
    use ferrotls::tls::record::{
        read_record, ContentType, RecordOpener, MAX_CIPHERTEXT, MAX_PLAINTEXT,
    };
    use ferrotls::tls::x25519;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let _ = accept(l.accept().unwrap().0, &cfg);
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let eph = [7u8; 32];
    let ch = hs::client_hello_ext(
        &[1; 32],
        &[],
        &x25519::x25519_base(&eph),
        sni,
        &[ED, EC, PSS],
        None,
        alpn,
    );
    let mut rec = vec![22, 3, 1];
    rec.extend((ch.len() as u16).to_be_bytes());
    rec.extend(&ch);
    c.write_all(&rec).unwrap();

    let (hdr, sh) = read_record(&mut c, MAX_PLAINTEXT).unwrap();
    assert_eq!(hdr[0], 22, "ServerHello expected");
    let (server_share, alg) = hs::parse_server_hello(&sh[4..], &[]).unwrap();
    let mut t = ks::Transcript::new();
    const H: ferrotls::tls::hashalg::HashAlg = ferrotls::tls::hashalg::HashAlg::Sha256;
    t.update(&ch);
    t.update(&sh);
    t.select(H);
    let shared = x25519::shared_secret(&eph, &server_share).unwrap();
    let hs_secret = ks::handshake_secret(H, &ks::early_secret(H, None), &shared);
    let s_hs = ks::derive_secret(H, &hs_secret, "s hs traffic", &t.hash());
    let mut opener = RecordOpener::new(&ks::traffic_keys(&s_hs, alg));
    loop {
        let (hdr, body) = read_record(&mut c, MAX_CIPHERTEXT).unwrap();
        if hdr[0] == 20 {
            continue; // change_cipher_spec compatibility record
        }
        let (ty, data) = opener.open(&hdr, &body).unwrap();
        assert_eq!(ty, ContentType::Handshake);
        assert_eq!(
            data[0],
            hs::msg::ENCRYPTED_EXTENSIONS,
            "first encrypted message"
        );
        drop(c);
        let _ = srv.join();
        return data;
    }
}

#[test]
fn encrypted_extensions_acknowledge_the_name_and_carry_the_selected_protocol() {
    let protos = |p: &[&[u8]]| p.iter().map(|x| x.to_vec()).collect::<Vec<_>>();
    let server = |alpn: &[&[u8]]| {
        let mut c = multi();
        c.set_alpn(alpn).unwrap();
        c
    };
    // name covered by an identity + an ALPN match: an empty server_name AND the protocol
    assert_eq!(
        server_encrypted_extensions(
            server(&[b"h2", b"http/1.1"]),
            Some("a.sni.test"),
            &protos(&[b"http/1.1", b"h2"])
        ),
        hs::encrypted_extensions_with(true, Some(b"h2"))
    );
    // a name nothing covers (the default identity is served) is NOT acknowledged
    assert_eq!(
        server_encrypted_extensions(server(&[b"h2"]), Some("unknown.example"), &protos(&[b"h2"])),
        hs::encrypted_extensions_with(false, Some(b"h2"))
    );
    // no SNI, no ALPN offered by the client, ALPN not configured on the server: nothing to say
    assert_eq!(
        server_encrypted_extensions(multi(), None, &[]),
        hs::encrypted_extensions()
    );
    assert_eq!(
        server_encrypted_extensions(server(&[b"h2"]), Some("b.sni.test"), &[]),
        hs::encrypted_extensions_with(true, None),
        "ALPN configured but not offered: no protocol, the name is still acknowledged"
    );
    assert_eq!(
        server_encrypted_extensions(multi(), Some("b.sni.test"), &protos(&[b"h2"])),
        hs::encrypted_extensions_with(true, None),
        "ALPN offered but not configured: ignored"
    );
    // an IP-literal SNI is ignored like no SNI at all
    assert_eq!(
        server_encrypted_extensions(multi(), Some("127.0.0.1"), &[]),
        hs::encrypted_extensions()
    );
}
