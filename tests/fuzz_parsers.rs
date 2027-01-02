//! Mutation fuzzing of every parser that sees bytes from the network or from files, without third-party code: a
//! seeded xorshift generator mutates valid inputs (bit flips, truncation, insertion, splicing between seeds, length-field
//! damage) and every parser must return normally (Ok or Err) and never panic or hang. This finds panics, not logic
//! errors, and is not a coverage-guided fuzzer. Scale with FERRO_FUZZ_ITERS (default 20000 per target) and vary the
//! seed with FERRO_FUZZ_SEED.

use ferrotls::tls::aead::Alg;
use ferrotls::tls::cert::{self, Certificate, TrustStore};
use ferrotls::tls::conn::generate_identity;
use ferrotls::tls::handshake as hs;
use ferrotls::tls::keysched::{self as ks, Transcript};
use ferrotls::tls::pem;
use ferrotls::tls::record::{ContentType, RecordOpener, RecordSealer};
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + rng.below(4) {
        if v.is_empty() {
            v.push(rng.next() as u8);
            continue;
        }
        match rng.below(8) {
            0 => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            2 => v.truncate(rng.below(v.len() + 1)),
            3 => {
                let i = rng.below(v.len() + 1);
                for _ in 0..1 + rng.below(8) {
                    v.insert(i, rng.next() as u8);
                }
            }
            4 => {
                // splice a chunk of another seed
                let o = &seeds[rng.below(seeds.len())];
                if !o.is_empty() {
                    let a = rng.below(o.len());
                    let b = a + rng.below(o.len() - a + 1);
                    let at = rng.below(v.len() + 1);
                    let tail = v.split_off(at);
                    v.extend_from_slice(&o[a..b]);
                    v.extend(tail);
                }
            }
            5 => {
                // damage a plausible length field: set two adjacent bytes to an extreme
                let i = rng.below(v.len());
                v[i] = [0, 0xff, 0x7f, 1][rng.below(4)];
                if i + 1 < v.len() {
                    v[i + 1] = [0, 0xff, 0x80, 2][rng.below(4)];
                }
            }
            6 => {
                let i = rng.below(v.len());
                let n = rng.below(v.len() - i + 1).min(16);
                for b in &mut v[i..i + n] {
                    *b = 0xff;
                }
            }
            _ => {
                let i = rng.below(v.len());
                let n = rng.below(v.len() - i + 1);
                let chunk = v[i..i + n].to_vec();
                v.splice(i..i, chunk);
            }
        }
        if v.len() > 1 << 17 {
            v.truncate(1 << 17);
        }
    }
    v
}

fn iters() -> usize {
    std::env::var("FERRO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

fn seed() -> u64 {
    std::env::var("FERRO_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x9e37_79b9_7f4a_7c15)
}

/// Runs `target` on mutated inputs; a panic fails the test and prints the input as hex for reproduction.
fn fuzz(name: &str, seeds: Vec<Vec<u8>>, target: impl Fn(&[u8])) {
    fuzz_n(name, iters(), seeds, target)
}

/// As `fuzz` with an explicit iteration count (for targets that do an elliptic-curve operation per input and are slow).
fn fuzz_n(name: &str, n: usize, seeds: Vec<Vec<u8>>, target: impl Fn(&[u8])) {
    let mut rng = Rng(seed() ^ name.bytes().fold(0u64, |a, b| a.rotate_left(5) ^ u64::from(b)) | 1);
    for s in &seeds {
        target(s); // the seeds themselves must be handled
    }
    for i in 0..n {
        let base = seeds[rng.below(seeds.len())].clone();
        let input = mutate(&mut rng, &seeds, &base);
        if catch_unwind(AssertUnwindSafe(|| target(&input))).is_err() {
            let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
            panic!("{name}: panic on input #{i} ({} bytes): {hex}", input.len());
        }
    }
}

fn body(m: &[u8]) -> Vec<u8> {
    m[4..].to_vec()
}

fn sample_hellos() -> Vec<Vec<u8>> {
    let share32 = [5u8; 32];
    let share65 = {
        let mut v = vec![4u8];
        v.extend([6u8; 64]);
        v
    };
    let ids: [(&[u8], u32); 2] = [(b"ticket-a", 1), (b"ticket-b", 2)];
    let mk = |shares: &[(u16, &[u8])], cookie: Option<&[u8]>, psk: Option<hs::PskParams>, alpn: &[Vec<u8>], sni: Option<&str>| {
        body(&hs::build_client_hello(&hs::ClientHelloParams {
        psk_modes: &[],
        pha: false,
        cert_comp: false,
        dc_algs: &[],
            random: &[7; 32],
            session_id: &[9; 32],
            suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm],
            groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1],
            shares,
            server_name: sni,
            sig_algs: &hs::VERIFY_SIG_ALGS,
            sig_algs_cert: Some(&hs::VERIFY_CERT_SIG_ALGS),
            alpn,
            cookie,
            psk,
            tls12_suites: &[],
            ocsp: false,
            tls13: true,
         ticket12: None, ech: None, early_data: false }))
    };
    vec![
        mk(&[(hs::GROUP_X25519, &share32)], None, None, &[], None),
        mk(&[], None, None, &[b"h2".to_vec(), b"http/1.1".to_vec()], Some("example.test")),
        mk(&[(hs::GROUP_SECP256R1, &share65)], Some(b"cookie"), None, &[], Some("a.example")),
        mk(&[(hs::GROUP_X25519, &share32)], None, Some(hs::PskParams { identities: &ids, hash_len: 32 }), &[], Some("x.test")),
    ]
}

#[test]
fn fuzz_client_hello() {
    fuzz("client_hello", sample_hellos(), |b| {
        if let Ok(ch) = hs::parse_client_hello(b) {
            let _ = ch.same_request_as(&ch);
            let _ = ch.share(hs::GROUP_X25519);
        }
    });
}

#[test]
fn fuzz_server_hello_and_retry() {
    let sh = |psk| body(&hs::server_hello_psk(&[3; 32], &[9; 32], hs::GROUP_X25519, &[4; 32], Alg::Aes256Gcm, psk));
    let seeds = vec![
        sh(None),
        sh(Some(0)),
        body(&hs::hello_retry_request(&[9; 32], Alg::Aes128Gcm, hs::GROUP_SECP256R1, Some(b"ck"))),
        body(&hs::hello_retry_request(&[], Alg::ChaCha20Poly1305, hs::GROUP_SECP384R1, None)),
    ];
    fuzz("server_hello", seeds, |b| {
        for retry in [true, false] {
            let _ = hs::parse_server_hello_msg(
                b,
                &hs::Offer {
                    session_id: &[9; 32],
                    suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm],
                    groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1],
                    shared_groups: &[hs::GROUP_X25519],
                    allow_retry: retry,
                    required_suite: None,
                    psk_identities: 2,
                    psk_ke: false,
                    ech: false,
                },
            );
        }
        let _ = hs::parse_server_hello(b, &[9; 32]);
    });
}

#[test]
fn fuzz_other_handshake_messages() {
    let (cert_pem, _k, _p) = generate_identity("fuzz.test").unwrap();
    let der = pem::pem_decode("CERTIFICATE", &cert_pem).unwrap();
    let seeds = vec![
        body(&hs::encrypted_extensions_with(true, Some(b"h2"))),
        body(&hs::certificate_chain(&[&der, &der])),
        body(&hs::certificate(&der)),
        body(&hs::certificate_verify_any(hs::SIG_ED25519, &[1u8; 64])),
        body(&hs::certificate_request(&hs::VERIFY_SIG_ALGS, Some(&hs::VERIFY_CERT_SIG_ALGS), &[&[0x30, 0x00][..]])),
        body(&hs::finished(&[3u8; 32])),
        body(&hs::new_session_ticket(3600, 5, &[0], b"ticket-bytes")),
        vec![1],
        vec![2, 40],
    ];
    fuzz("handshake_messages", seeds, |b| {
        let _ = hs::parse_encrypted_extensions(b);
        let _ = hs::parse_encrypted_extensions_alpn(b, &[b"h2".to_vec()]);
        let _ = hs::parse_certificate(b);
        let _ = hs::parse_certificate_chain(b);
        let _ = hs::parse_client_certificate(b);
        let _ = hs::parse_certificate_verify_any(b);
        let _ = hs::parse_certificate_verify(b);
        let _ = hs::parse_certificate_request(b);
        let _ = hs::parse_finished(b, 32);
        let _ = hs::parse_new_session_ticket(b);
        let _ = hs::parse_key_update(b);
        let _ = hs::parse_alert(b);
    });
}

#[test]
fn fuzz_handshake_reassembly() {
    let msgs = hs::message(hs::msg::FINISHED, &[1u8; 32]);
    let seeds = vec![msgs.clone(), [msgs.clone(), msgs].concat(), hs::message(hs::msg::KEY_UPDATE, &[0])];
    fuzz("hsbuf", seeds, |b| {
        let mut buf = hs::HsBuf::new();
        for chunk in b.chunks(7) {
            buf.push(chunk);
            while let Ok(Some(_)) = buf.next_message() {}
        }
    });
}

#[test]
fn fuzz_certificates_and_keys() {
    let (cert_pem, key_pem, _p) = generate_identity("fuzz.test").unwrap();
    let der = pem::pem_decode("CERTIFICATE", &cert_pem).unwrap();
    let key_der = pem::pem_decode("PRIVATE KEY", &key_pem).unwrap();
    fuzz("x509", vec![der.clone(), key_der.clone()], |b| {
        let _ = Certificate::parse(b);
        let _ = cert::parse_public_key(b);
        let _ = ferrotls::tls::x509::parse_ed25519_certificate(b);
        let _ = ferrotls::tls::x509::ed25519_public_key_from_certificate(b);
        let roots = TrustStore::new();
        let _ = cert::verify_server_chain(&[b], &roots, 1_700_000_000, "fuzz.test");
        let _ = cert::verify_client_chain(&[b, b], &roots, 1_700_000_000);
    });
}

/// RSA private keys (PKCS#8 and PKCS#1) with their CRT parameters: damaged key files must be refused or, if they still load,
/// must sign correctly (the signature verifies with the key's own public part), whatever happened to p, q, dp, dq, qinv.
#[test]
fn fuzz_rsa_private_keys_and_crt_parameters() {
    use ferrotls::tls::handshake::SIG_RSA_PSS_RSAE_SHA256;
    use ferrotls::tls::key::PrivateKey;
    let pkcs8_pem = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pki/rsa-leaf.key.pem")).unwrap();
    let pkcs8 = pem::pem_decode("PRIVATE KEY", &pkcs8_pem).unwrap();
    // the PKCS#1 form is inside the PKCS#8 wrapper: find it through the parser's own output by re-encoding is not available, so
    // seed with the PKCS#8 file and its PEM text; the parser accepts both through `from_pem`
    let checked = std::cell::Cell::new(0usize);
    fuzz_n("rsa_key", 2500, vec![pkcs8.clone(), pkcs8_pem.clone().into_bytes()], |b| {
        let mut loaded = Vec::new();
        if let Ok(k) = PrivateKey::from_pkcs8(b) {
            loaded.push(k);
        }
        if let Ok(k) = PrivateKey::from_pem(&String::from_utf8_lossy(b)) {
            loaded.push(k);
        }
        for k in loaded {
            if let PrivateKey::Rsa { n, e, .. } = &k {
                let sig = k.sign(SIG_RSA_PSS_RSAE_SHA256, b"fuzz message").expect("a key that loaded must sign");
                assert!(ferrotls::crypto::rsa::verify_pss(n, e, ferrotls::crypto::rsa::Hash::Sha256, b"fuzz message", &sig, 32), "signature of a loaded key must verify");
                checked.set(checked.get() + 1);
            }
        }
    });
    eprintln!("rsa_key: {} damaged-but-loadable keys signed and verified", checked.get());
}

#[test]
fn fuzz_pem_and_key_parsers() {
    let (cert_pem, key_pem, _p) = generate_identity("fuzz.test").unwrap();
    let seeds = vec![cert_pem.into_bytes(), key_pem.into_bytes(), b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec()];
    fuzz("pem", seeds, |b| {
        let text = String::from_utf8_lossy(b).into_owned();
        let _ = pem::pem_decode("CERTIFICATE", &text);
        let _ = pem::pem_decode("PRIVATE KEY", &text);
        let _ = ferrotls::tls::key::PrivateKey::from_pem(&text);
        let _ = TrustStore::from_pem_bundle(&text);
        let _ = ferrotls::tls::conn::ServerConfig::from_pem(&text, &text);
        let _ = ferrotls::tls::conn::Pin::parse(&text);
    });
}

#[test]
fn fuzz_record_layer() {
    // valid encrypted records, then damaged ones: the opener may only return errors
    let keys = ks::traffic_keys(&ks::Secret::from_slice(&[7u8; 32]), Alg::ChaCha20Poly1305);
    let mut sealer = RecordSealer::new(&keys);
    let seeds: Vec<Vec<u8>> = (0..3)
        .map(|i| sealer.seal(ContentType::ApplicationData, &vec![i as u8; 20 + i * 100]).unwrap())
        .collect();
    fuzz("records", seeds, |b| {
        let mut opener = RecordOpener::new(&keys);
        if b.len() >= 5 {
            let hdr: [u8; 5] = b[..5].try_into().unwrap();
            let _ = opener.open(&hdr, &b[5..]);
        }
        let mut cur = std::io::Cursor::new(b.to_vec());
        let _ = ferrotls::tls::record::read_record(&mut cur, 1 << 14);
    });
}

#[test]
fn fuzz_ticket_opening() {
    use ferrotls::tls::ticket::TicketKeys;
    let keys = TicketKeys::from_secrets(&[1; 32], Some(&[2; 32]));
    let seeds = vec![vec![0u8; 80], vec![0xffu8; 200], vec![]];
    fuzz("tickets", seeds, |b| {
        assert!(keys.open(b).is_none(), "random bytes must never open as a ticket");
    });
    let _ = Transcript::new();
}

/// Whole-connection fuzzing: damaged ClientHello records (and damaged follow-up bytes) sent to a real server over
/// loopback. The server must end each handshake with an error or success, never panic or hang past its deadline.
#[test]
fn fuzz_server_with_damaged_client_bytes() {
    use ferrotls::tls::conn::{accept_with_timeout, ServerConfig};
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    let (cert, key, _) = generate_identity("fuzz.test").unwrap();
    let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    scfg.enable_session_tickets().unwrap();
    let hellos = sample_hellos();
    let records: Vec<Vec<u8>> = hellos
        .iter()
        .map(|b| {
            let mut m = vec![1u8, 0, (b.len() >> 8) as u8, b.len() as u8];
            m.extend(b);
            let mut r = vec![22, 3, 1, (m.len() >> 8) as u8, m.len() as u8];
            r.extend(m);
            r
        })
        .collect();
    let n: usize = std::env::var("FERRO_FUZZ_CONN_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let mut rng = Rng(seed() | 1);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    for i in 0..n {
        let base = records[rng.below(records.len())].clone();
        let input = mutate(&mut rng, &records, &base);
        let c = std::thread::spawn(move || {
            if let Ok(mut s) = TcpStream::connect(addr) {
                let _ = s.write_all(&input);
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let (s, _) = l.accept().unwrap();
        let r = catch_unwind(AssertUnwindSafe(|| accept_with_timeout(s, &scfg, Some(Duration::from_millis(150))).map(|_| ())));
        assert!(r.is_ok(), "server panicked on connection fuzz iteration {i}");
        c.join().unwrap();
    }
}

/// The same damaged-ClientHello fuzzing without sockets: the engine must return normally for any input and any
/// chunking, and once failed must stay failed.
#[test]
fn fuzz_engine_server_in_memory() {
    use ferrotls::tls::conn::ServerConfig;
    use ferrotls::tls::engine::Engine;
    let (cert, key, _) = generate_identity("fuzz.test").unwrap();
    let mut scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    scfg.enable_session_tickets().unwrap();
    let records: Vec<Vec<u8>> = sample_hellos()
        .iter()
        .map(|b| {
            let mut m = vec![1u8, 0, (b.len() >> 8) as u8, b.len() as u8];
            m.extend(b);
            let mut r = vec![22, 3, 1, (m.len() >> 8) as u8, m.len() as u8];
            r.extend(m);
            r
        })
        .collect();
    let mut rng = Rng(seed() ^ 0x1234_5678 | 1);
    for i in 0..iters() / 4 {
        let base = records[rng.below(records.len())].clone();
        let input = mutate(&mut rng, &records, &base);
        let chunk = 1 + rng.below(200);
        let r = catch_unwind(AssertUnwindSafe(|| {
            let mut e = Engine::server(&scfg).unwrap();
            let mut failed = false;
            for piece in input.chunks(chunk) {
                e.feed(piece);
                match e.process() {
                    Ok(()) => assert!(!failed, "a failed engine recovered"),
                    Err(_) => failed = true,
                }
                let _ = e.take_output();
            }
            e.feed_eof();
            let _ = e.process();
        }));
        assert!(r.is_ok(), "engine panicked on iteration {i}: {:02x?}", input);
    }
}

// ---- TLS 1.2 ----

#[test]
fn fuzz_tls12_messages() {
    use ferrotls::tls::hs12;
    let hello12 = |suites: &[u16], tls13: bool| {
        body(&hs::build_client_hello(&hs::ClientHelloParams {
        psk_modes: &[],
        pha: false,
        cert_comp: false,
        dc_algs: &[],
            random: &[7; 32],
            session_id: &[],
            suites: &[Alg::ChaCha20Poly1305],
            groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1],
            shares: &[(hs::GROUP_X25519, &[5u8; 32])],
            server_name: Some("host.example"),
            sig_algs: &hs::VERIFY_SIG_ALGS,
            sig_algs_cert: None,
            alpn: &[b"h2".to_vec()],
            cookie: None,
            psk: None,
            tls12_suites: suites,
            ocsp: false,
            tls13,
         ticket12: None, ech: None, early_data: false }))
    };
    let sh = body(&hs12::server_hello12(&[3; 32], 0xc02f, Some(b"h2"), true, false));
    let ske = {
        let params = hs12::ske_params(hs::GROUP_X25519, &[4u8; 32]);
        body(&hs12::server_key_exchange(&params, hs::SIG_ECDSA_SECP256R1_SHA256, &[0x30; 70]))
    };
    let cert = body(&hs12::certificate12(&[&[1u8; 40][..], &[2u8; 60][..]]));
    let creq = body(&hs12::certificate_request12(&hs12::sig_algs12(), &[&[9u8; 20][..]]));
    let cke = body(&hs12::client_key_exchange(&[4u8; 65]));
    fuzz(
        "tls12 client hello + versions",
        vec![hello12(&[0xc02f, 0xcca9, 0x5600], false), hello12(&[0xc02b], true), sample_hellos().remove(0)],
        |b| {
            let _ = hs12::client_hello_versions(b);
            let _ = hs12::parse_client_hello12(b);
        },
    );
    fuzz("tls12 server messages", vec![sh, ske, cert, creq, cke], |b| {
        let _ = hs12::server_hello_is_tls13(b);
        let _ = hs12::parse_server_hello12(b, &[0xc02f, 0xcca9], &[b"h2".to_vec()], true, &[7u8; 32], true);
        let _ = hs12::parse_server_key_exchange(b);
        let _ = hs12::parse_certificate12(b);
        let _ = hs12::parse_certificate_request12(b);
        let _ = hs12::parse_client_key_exchange(b);
    });
}

#[test]
fn fuzz_tls12_record_layer() {
    use ferrotls::tls::tls12::{Keys12, Opener12, Sealer12};
    for alg in [Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::ChaCha20Poly1305] {
        let k = || Keys12 { alg, key: [7; 32], iv: [9; 12] };
        let mut s = Sealer12::new(&k());
        let seeds: Vec<Vec<u8>> = (0..4).map(|i| s.seal(ContentType::ApplicationData, &vec![i as u8; 10 + i * 7]).unwrap()).collect();
        fuzz("tls12 record opener", seeds, |b| {
            if b.len() < 5 {
                return;
            }
            let mut o = Opener12::new(&k());
            let hdr: [u8; 5] = b[..5].try_into().unwrap();
            let _ = o.open(&hdr, &b[5..]);
        });
    }
}

/// Live TLS 1.2 handshakes with ONE network chunk mutated per run (either direction). A handshake covers every message
/// with the Finished MACs, so a mutated run must fail on at least one side or be a true no-op (then both sides must
/// agree and carry data correctly). Nothing may panic or loop.
#[test]
fn fuzz_tls12_live_handshake_with_one_mutated_chunk() {
    use ferrotls::tls::cert::TrustStore;
    use ferrotls::tls::conn::{generate_local_ca, issue_identity, ServerConfig, VerifyConfig};
    use ferrotls::tls::engine::Engine;
    use std::sync::Arc;
    let (ca, cak) = generate_local_ca("fuzz CA", &["localhost"]).unwrap();
    let (cert, key) = issue_identity(&ca, &cak, &["localhost"]).unwrap();
    let roots = Arc::new(TrustStore::from_pem_bundle(&ca));
    let scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    let mut v = VerifyConfig::new(roots, "localhost");
    v.prefs.tls13 = false;
    let runs = std::env::var("FERRO_FUZZ_HS_RUNS").ok().and_then(|x| x.parse().ok()).unwrap_or(400usize);
    let mut rng = Rng(seed() ^ 0x1212_1212_aaaa_5555);
    let (mut failed_runs, mut clean_runs) = (0, 0);
    for run in 0..runs {
        let mutate_at = rng.below(4); // which chunk of the exchange gets damaged
        let mut c = Engine::client_verified(&v).unwrap();
        let mut s = Engine::server(&scfg).unwrap();
        let mut chunk_no = 0usize;
        let mut mutated = false;
        let mut original: Vec<Vec<u8>> = Vec::new();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let mut errs = (false, false);
            for _ in 0..12 {
                if !errs.0 {
                    errs.0 = c.process().is_err();
                }
                let mut out = c.take_output();
                if !out.is_empty() {
                    if chunk_no == mutate_at && !mutated {
                        original.push(out.clone());
                        out = mutate(&mut rng, &[out.clone()], &out);
                        original.push(out.clone()); // the mutated version follows the original
                        mutated = true;
                    }
                    chunk_no += 1;
                    s.feed(&out);
                }
                if !errs.1 {
                    errs.1 = s.process().is_err();
                }
                let mut out = s.take_output();
                if !out.is_empty() {
                    if chunk_no == mutate_at && !mutated {
                        original.push(out.clone());
                        out = mutate(&mut rng, &[out.clone()], &out);
                        mutated = true;
                    }
                    chunk_no += 1;
                    c.feed(&out);
                }
                if (!c.is_handshaking() && !s.is_handshaking()) || (errs.0 && errs.1) {
                    break;
                }
            }
            if !errs.0 {
                errs.0 = c.process().is_err();
            }
            errs
        }));
        let errs = match res {
            Ok(e) => e,
            Err(_) => panic!("run {run}: panic with chunk {mutate_at} mutated (original: {:02x?})", original),
        };
        assert!(mutated, "run {run}: the exchange had fewer chunks than expected");
        let both_done = !c.is_handshaking() && !s.is_handshaking() && !c.is_failed() && !s.is_failed();
        if both_done {
            // a no-op mutation (e.g. an ignored record-header byte): the session must still be sound
            clean_runs += 1;
            c.write(b"ping").unwrap();
            s.feed(&c.take_output());
            // bytes appended after the last handshake record are the start of a record that never completes: the
            // handshake is over, and the damage shows (as an error, never as accepted data) when the next record arrives
            let appended = original.len() == 2 && original[1].len() > original[0].len() && original[1].starts_with(&original[0]);
            if appended {
                match s.process() {
                    Err(_) => continue,
                    Ok(_) => {
                        let mut b = [0u8; 8];
                        assert_eq!(s.read(&mut b), 0, "run {run}: appended garbage must not turn into data");
                        continue;
                    }
                }
            }
            s.process().unwrap_or_else(|e| panic!("run {run} (chunk {mutate_at} mutated, original {original:02x?}): {e}"));
            let mut b = [0u8; 8];
            let n = s.read(&mut b);
            assert_eq!(&b[..n], b"ping", "run {run}: a handshake that completed must carry data intact");
        } else {
            failed_runs += 1;
            // a client that never saw a valid server Finished must not consider the session established
            assert!(c.is_handshaking() || c.is_failed() || errs.0, "run {run}: client in an impossible state");
        }
    }
    eprintln!("tls12 live fuzz: {runs} runs, {failed_runs} failed as they must, {clean_runs} no-op mutations");
    assert!(failed_runs > runs / 2, "most mutated handshakes must fail");
}

// ------------------------------------------------------------------------------------------------ ECH and HPKE (steps 24 to 35)

mod ech_fuzz {
    use super::*;
    use ferrotls::api::{self, pem_load, ClientConfig, ClientSession, PeerName, SecureStream, TrustRoots};
    use ferrotls::tls::ech::{self, ServerKeys};
    use ferrotls::tls::hpke::{self, Kdf, Kem};
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};

    const KEMS: [(api::EchKem, Kem); 5] = [
        (api::EchKem::X25519, Kem::X25519),
        (api::EchKem::P256, Kem::P256),
        (api::EchKem::P384, Kem::P384),
        (api::EchKem::P521, Kem::P521),
        (api::EchKem::X448, Kem::X448),
    ];

    fn configs() -> Vec<(Vec<u8>, Vec<u8>)> {
        KEMS.iter().enumerate().map(|(i, (k, _))| api::generate_ech_config_with("public.example", 10 + i as u8, 32, *k).unwrap()).collect()
    }

    fn keys(cfgs: &[(Vec<u8>, Vec<u8>)]) -> ServerKeys {
        let entries: Vec<(Vec<u8>, Vec<u8>, bool)> = cfgs.iter().cloned().map(|(c, k)| (c, k, true)).collect();
        ServerKeys::new(&entries).unwrap()
    }

    /// The ClientHello handshake messages a real ECH client sends to each of the configs (captured from a loopback socket).
    fn real_ech_hellos(cfgs: &[(Vec<u8>, Vec<u8>)]) -> Vec<Vec<u8>> {
        let (ca_pem, _) = ferrotls::tls::conn::generate_local_ca("fuzz CA", &["localhost"]).unwrap();
        let mut roots = TrustRoots::empty();
        roots.add_parsable_certificates(pem_load::certs(&ca_pem).unwrap());
        let mut out = Vec::new();
        for (cfg, _) in cfgs {
            let list = api::ech_config_list(&[cfg]);
            let cc = std::sync::Arc::new(ClientConfig::new(&roots).unwrap().tls13_only().with_ech(&list).unwrap());
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let h = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                s.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
                let mut hdr = [0u8; 5];
                s.read_exact(&mut hdr).unwrap();
                let mut body = vec![0u8; u16::from_be_bytes([hdr[3], hdr[4]]) as usize];
                s.read_exact(&mut body).unwrap();
                body
            });
            let sock = TcpStream::connect(addr).unwrap();
            let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
            let mut tls = SecureStream::new(ClientSession::new(cc, name).unwrap(), sock);
            let _ = std::io::Write::write_all(&mut tls, b"x");
            out.push(h.join().unwrap());
        }
        out
    }

    #[test]
    fn fuzz_ech_server_open_with_real_hellos() {
        let cfgs = configs();
        let hellos = real_ech_hellos(&cfgs);
        let k = keys(&cfgs);
        // the unmutated hellos are accepted by the matching key (so the mutations start from the deep path)
        for h in &hellos {
            assert!(matches!(ech::server_open(Some(&k), h), Ok(ech::ServerEch::Accepted(_))));
        }
        fuzz_n("ech_server_open", iters().min(1500), hellos.clone(), |b| {
            let _ = ech::server_open(Some(&k), b);
            let _ = ech::server_open(None, b);
        });
    }

    #[test]
    fn fuzz_ech_inner_reconstruction_with_attacker_chosen_plaintext() {
        // outer hello and inner hellos of the shapes the encoder produces, including outer-extension compression
        let share32 = [5u8; 32];
        let ext = vec![0u8, 0, 1, 0, 1, 7, 0, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
        let mk = |sid: &[u8], alpn: &[Vec<u8>], sni: Option<&str>, ech_ext: Option<&[u8]>| {
            hs::build_client_hello(&hs::ClientHelloParams {
        psk_modes: &[],
        pha: false,
        cert_comp: false,
        dc_algs: &[],
                random: &[7; 32],
                session_id: sid,
                suites: &[Alg::ChaCha20Poly1305, Alg::Aes128Gcm],
                groups: &[hs::GROUP_X25519],
                shares: &[(hs::GROUP_X25519, &share32)],
                server_name: sni,
                sig_algs: &hs::VERIFY_SIG_ALGS,
                sig_algs_cert: Some(&hs::VERIFY_CERT_SIG_ALGS),
                alpn,
                cookie: None,
                psk: None,
                tls12_suites: &[],
                ocsp: false,
                tls13: true,
                ticket12: None,
                ech: ech_ext,
                early_data: false,
            })
        };
        let alpn = [b"h2".to_vec()];
        let outer = mk(&[9; 32], &alpn, Some("public.example"), Some(&ext));
        let inner = mk(&[], &alpn, Some("secret.example"), Some(&[1]));
        let plain = ech::encoded_inner(&inner);
        let compressed = ech::encoded_inner_compressed(&inner, &outer);
        assert!(ech::rebuild_inner_for_fuzz(&outer, &plain).is_ok());
        assert!(ech::rebuild_inner_for_fuzz(&outer, &compressed).is_ok());
        let seeds = vec![plain.clone(), compressed.clone()];
        fuzz("ech_rebuild_encoded", seeds, |b| {
            let _ = ech::rebuild_inner_for_fuzz(&outer, b);
        });
        // and the outer hello damaged around a valid encoding
        fuzz("ech_rebuild_outer", vec![outer.clone(), mk(&[9; 32], &[], None, Some(&ext))], |b| {
            let _ = ech::rebuild_inner_for_fuzz(b, &compressed);
            let _ = ech::rebuild_inner_for_fuzz(b, &plain);
        });
    }

    #[test]
    fn fuzz_ech_config_lists_and_server_keys() {
        let cs = configs();
        let mut seeds: Vec<Vec<u8>> = cs.iter().map(|(c, _)| api::ech_config_list(&[c])).collect();
        seeds.push(api::ech_config_list(&cs.iter().map(|(c, _)| c.as_slice()).collect::<Vec<_>>()));
        for kdf in [api::EchKdf::HkdfSha384, api::EchKdf::HkdfSha512] {
            let (c, _) = api::generate_ech_config_suite("public.example", 99, 32, api::EchKem::P384, kdf).unwrap();
            seeds.push(api::ech_config_list(&[&c]));
        }
        let key = cs[1].1.clone();
        fuzz("ech_config_list", seeds, |b| {
            let _ = ech::parse_list(b);
            let _ = ech::choose(b);
            // a single mutated config with each kind of key: refusing is fine, panicking is not
            if b.len() > 2 {
                for k in [&key[..], &cs[0].1[..], &cs[4].1[..], &[][..]] {
                    let _ = ServerKeys::new(&[(b[2..].to_vec(), k.to_vec(), true)]);
                }
            }
        });
    }

    #[test]
    fn fuzz_hpke_peer_inputs_for_every_kem() {
        for (_, kem) in KEMS {
            let (sk, pk) = hpke::generate_key_pair(kem).unwrap();
            let (enc, _) = hpke::setup_base_s_kem(kem, &pk, b"i", Alg::Aes128Gcm).unwrap();
            let mut ct = {
                let (_, mut s) = hpke::setup_base_s_kem(kem, &pk, b"i", Alg::Aes128Gcm).unwrap();
                s.seal(b"a", b"payload").unwrap()
            };
            ct.truncate(ct.len());
            let seeds = vec![enc.clone(), pk.clone(), vec![0u8; kem.nenc()], vec![0xffu8; kem.nenc()], vec![4u8; kem.nenc()]];
            for kdf in [Kdf::Sha256, Kdf::Sha512] {
                fuzz_n(&format!("hpke_{kem:?}_{kdf:?}"), iters().min(400), seeds.clone(), |b| {
                    // as the recipient (enc comes from the network) and as the sender (the public key comes from a config)
                    if let Ok(mut r) = hpke::setup_base_r_suite(kem, kdf, b, &sk, b"i", Alg::ChaCha20Poly1305) {
                        let _ = r.open(b"a", &ct);
                    }
                    let _ = hpke::setup_base_s_suite(kem, kdf, b, b"i", Alg::Aes256Gcm);
                    let _ = hpke::valid_public_key(kem, b);
                });
            }
        }
    }

    /// Damaged real ECH ClientHellos sent to a live server that holds ECH keys: every connection must end with an error or success,
    /// never a panic or a hang past the deadline.
    #[test]
    fn fuzz_server_with_ech_keys_and_damaged_ech_hellos() {
        use ferrotls::tls::conn::{accept_with_timeout, generate_identity, ServerConfig as TlsServer};
        use std::io::Write;
        use std::time::Duration;
        let cfgs = configs();
        let hellos = real_ech_hellos(&cfgs);
        let records: Vec<Vec<u8>> = hellos
            .iter()
            .map(|m| {
                let mut r = vec![22, 3, 1, (m.len() >> 8) as u8, m.len() as u8];
                r.extend(m);
                r
            })
            .collect();
        let (cert, key, _) = generate_identity("fuzz.test").unwrap();
        let mut scfg = TlsServer::from_pem(&cert, &key).unwrap();
        scfg.enable_session_tickets().unwrap();
        scfg.enable_ech(keys(&cfgs));
        let n: usize = std::env::var("FERRO_FUZZ_CONN_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
        let mut rng = Rng(seed() | 1);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        for i in 0..n {
            let base = records[rng.below(records.len())].clone();
            let input = mutate(&mut rng, &records, &base);
            let c = std::thread::spawn(move || {
                if let Ok(mut s) = TcpStream::connect(addr) {
                    let _ = s.write_all(&input);
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let (s, _) = l.accept().unwrap();
            let r = catch_unwind(AssertUnwindSafe(|| accept_with_timeout(s, &scfg, Some(Duration::from_millis(150))).map(|_| ())));
            assert!(r.is_ok(), "ECH server panicked on connection fuzz iteration {i}");
            c.join().unwrap();
        }
    }
}
