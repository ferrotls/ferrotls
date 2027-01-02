//! Coverage-guided fuzzer for FerroTLS' parsers and the handshake engines. Dev tool, no dependencies.
//!
//! Coverage comes from LLVM's own SanitizerCoverage instrumentation (inline 8-bit counters), which `rustc` can add to
//! this build with `-C passes=sancov-module`; this file only reads the counters. Inputs that reach a counter bucket
//! nobody reached before are kept and mutated further. A panic (or an aborting debug assertion) is a finding: the
//! input is written to `fuzz-artifacts/`. Run through `scripts/fuzz.sh`.
//!
//!   fuzz <target> <seconds> [seed]        targets: see TARGETS
//!   fuzz <target> --replay <file>         run one input (for a saved crash)
use ferrotls::tls::aead::Alg;
use ferrotls::tls::cert::{Certificate, Revocation, TrustStore, UnknownStatus};
use ferrotls::tls::conn::{generate_identity_ecdsa, ServerConfig, VerifyConfig};
use ferrotls::tls::engine::Engine;
use ferrotls::tls::handshake as hs;
use ferrotls::tls::hs12;
use ferrotls::tls::mlkem;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- coverage counters (SanitizerCoverage)

static RANGES: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
static TOTAL: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    let (s, e) = (start as usize, stop as usize);
    let mut r = RANGES.lock().unwrap();
    if s < e && !r.iter().any(|&(a, _)| a == s) {
        r.push((s, e));
        TOTAL.fetch_add(e - s, Ordering::SeqCst);
    }
}

/// Zeroes every counter.
fn reset() {
    for &(s, e) in RANGES.lock().unwrap().iter() {
        // SAFETY: the range is the counter section LLVM registered for this process; bytes are plain u8 counters
        unsafe { std::ptr::write_bytes(s as *mut u8, 0, e - s) };
    }
}

fn bucket(n: u8) -> u8 {
    match n {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=127 => 32,
        _ => 64,
    }
}

/// Merges the counters of the last run into `seen`; true when any (counter, bucket) pair is new.
fn merge(seen: &mut Vec<u8>) -> bool {
    let ranges = RANGES.lock().unwrap();
    if seen.is_empty() {
        seen.resize(TOTAL.load(Ordering::SeqCst), 0);
    }
    let (mut idx, mut new) = (0usize, false);
    for &(s, e) in ranges.iter() {
        for p in s..e {
            // SAFETY: as in `reset`
            let c = unsafe { *(p as *const u8) };
            if c != 0 {
                let b = bucket(c);
                if seen[idx] & b == 0 {
                    seen[idx] |= b;
                    new = true;
                }
            }
            idx += 1;
        }
    }
    new
}

// ---------------------------------------------------------------- mutation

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
        (self.next() % n.max(1) as u64) as usize
    }
}

const INTERESTING: [u8; 10] = [0, 1, 2, 3, 0x7f, 0x80, 0xfe, 0xff, 0x10, 0x20];

fn mutate(rng: &mut Rng, corpus: &[Vec<u8>], base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + rng.below(4) {
        if v.is_empty() {
            v.push(rng.next() as u8);
            continue;
        }
        let n = v.len();
        match rng.below(10) {
            0 => v[rng.below(n)] ^= 1 << rng.below(8),
            1 => v[rng.below(n)] = rng.next() as u8,
            2 => v[rng.below(n)] = INTERESTING[rng.below(INTERESTING.len())],
            3 => v.truncate(rng.below(n + 1)),
            4 => {
                let i = rng.below(n + 1);
                for _ in 0..1 + rng.below(8) {
                    v.insert(i, rng.next() as u8);
                }
            }
            5 => {
                let o = &corpus[rng.below(corpus.len())];
                if !o.is_empty() {
                    let a = rng.below(o.len());
                    let b = a + rng.below(o.len() - a + 1);
                    let at = rng.below(v.len() + 1);
                    let tail = v.split_off(at);
                    v.extend_from_slice(&o[a..b]);
                    v.extend(tail);
                }
            }
            6 => {
                // length fields: make two adjacent bytes extreme
                let i = rng.below(n);
                v[i] = [0, 0xff, 0x7f, 1][rng.below(4)];
                if i + 1 < n {
                    v[i + 1] = [0, 0xff, 0x80, 2][rng.below(4)];
                }
            }
            7 => {
                let i = rng.below(n);
                let k = rng.below(n - i + 1).min(16);
                v[i..i + k].fill(0xff);
            }
            8 => {
                let i = rng.below(n);
                let k = rng.below(n - i + 1);
                let chunk = v[i..i + k].to_vec();
                v.splice(i..i, chunk);
            }
            _ => {
                let i = rng.below(n);
                let k = rng.below(n - i + 1).min(32);
                v.drain(i..i + k);
            }
        }
        if v.len() > 1 << 16 {
            v.truncate(1 << 16);
        }
    }
    v
}

/// One ECH key pair per process, shared by the seed generator and the target (the hellos only decrypt under their own key).
fn ech_material() -> &'static (Vec<u8>, Vec<u8>) {
    static M: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    M.get_or_init(|| ferrotls::tls::ech::generate_config_kem(ferrotls::tls::hpke::Kem::P256, "public.example", 5, 32).unwrap())
}

/// A real ECH ClientHello record from an in-memory client, for the config of `ech_material`.
fn ech_hello_record() -> Vec<u8> {
    let (cfg, _) = ech_material();
    let list = ferrotls::tls::ech::config_list(&[cfg]);
    let mut v = VerifyConfig::new(Arc::new(TrustStore::new()), "secret.example");
    v.ech = Some(ferrotls::tls::ech::choose(&list).unwrap());
    let mut c = Engine::client_verified(&v).unwrap();
    c.process().ok();
    c.take_output()
}

// ---------------------------------------------------------------- targets

fn body(m: &[u8]) -> Vec<u8> {
    m[4..].to_vec()
}

fn fixture(p: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/{p}", env!("CARGO_MANIFEST_DIR"))).unwrap_or_default()
}

fn pem_der(p: &str) -> Vec<u8> {
    let t = String::from_utf8(fixture(p)).unwrap_or_default();
    ferrotls::tls::pem::pem_decode("CERTIFICATE", &t).unwrap_or_default()
}

fn client_hello_seed(ocsp: bool) -> Vec<u8> {
    let x = ferrotls::tls::kx::Ephemeral::generate(ferrotls::tls::kx::Group::X25519).unwrap();
    body(&hs::build_client_hello(&hs::ClientHelloParams {
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        psk_modes: &[],
        random: &[3; 32],
        session_id: &[9; 32],
        suites: &[Alg::Aes128Gcm, Alg::ChaCha20Poly1305, Alg::Aes256Gcm],
        groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1],
        shares: &[(hs::GROUP_X25519, x.public())],
        server_name: Some("example.test"),
        sig_algs: &hs::VERIFY_SIG_ALGS,
        sig_algs_cert: None,
        alpn: &[b"h2".to_vec(), b"http/1.1".to_vec()],
        cookie: None,
        psk: None,
        tls12_suites: &[0xc02f, 0xc030, 0xcca9],
        ocsp,
        tls13: true,
     ticket12: None, ech: None, early_data: false }))
}

/// First flights of a real in-memory handshake: (client hello record, server flight 1 records).
fn flights() -> (Vec<u8>, Vec<u8>, ServerConfig) {
    let (cert, key) = generate_identity_ecdsa(&["localhost"]).unwrap();
    let scfg = ServerConfig::from_pem(&cert, &key).unwrap();
    let mut roots = TrustStore::new();
    roots.add_der(&ferrotls::tls::pem::pem_decode("CERTIFICATE", &cert).unwrap()).ok();
    let v = VerifyConfig::new(Arc::new(roots), "localhost");
    let mut c = Engine::client_verified(&v).unwrap();
    let mut s = Engine::server(&scfg).unwrap();
    c.process().ok();
    let ch = c.take_output();
    s.feed(&ch);
    s.process().ok();
    let sf = s.take_output();
    drop(s);
    (ch, sf, scfg)
}

/// A TLS 1.2 ClientHello that offers a valid ticket (sealed under the fixed key the engine targets use), so the fuzzer
/// starts inside the abbreviated-handshake code instead of having to guess a sealed ticket.
fn ticket_hello12() -> Vec<u8> {
    use ferrotls::tls::hashalg::Secret;
    use ferrotls::tls::ticket::{unix_now, TicketKeys, TicketState};
    let keys = TicketKeys::from_secrets(&TICKET_SECRET, None);
    let st = TicketState {
        suite: Alg::Aes128Gcm,
        psk: Secret::from_slice(&[7u8; 48]),
        age_add: 0,
        issued: unix_now(),
        lifetime: 3600,
        server_name: Some("localhost".into()),
        alpn: None,
        tls12_suite: 0xc02f,
        max_early: 0,
    };
    let ticket = keys.seal(&st).unwrap();
    hs::build_client_hello(&hs::ClientHelloParams {
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        psk_modes: &[],
        random: &[3; 32],
        session_id: &[9; 32],
        suites: &[],
        groups: &[hs::GROUP_X25519, hs::GROUP_SECP256R1],
        shares: &[],
        server_name: Some("localhost"),
        sig_algs: &hs12::sig_algs12(),
        sig_algs_cert: None,
        alpn: &[],
        cookie: None,
        psk: None,
        tls12_suites: &[0xc02f],
        ocsp: false,
        tls13: false,
        ticket12: Some(&ticket),
        ech: None,
        early_data: false,
    })
}

const TICKET_SECRET: [u8; 32] = [5; 32];

type Target = (&'static str, fn() -> Vec<Vec<u8>>, fn(&[u8]));

fn offer<'a>(groups: &'a [u16], suites: &'a [Alg]) -> hs::Offer<'a> {
    hs::Offer { session_id: &[9; 32], suites, groups, shared_groups: groups, allow_retry: true, required_suite: None, psk_identities: 0, psk_ke: false, ech: false }
}

/// STARTTLS target helper: a stream that serves fixed bytes and discards writes.
struct MemIo {
    rx: Vec<u8>,
    pos: usize,
}
impl std::io::Read for MemIo {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.rx.len() - self.pos);
        b[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
impl std::io::Write for MemIo {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---- DTLS 1.2: datagram, record and fragment parsers, and a server/client fed arbitrary datagrams
fn dtls_server_cfg() -> &'static ferrotls::api::ServerConfig {
    static C: std::sync::OnceLock<ferrotls::api::ServerConfig> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let (cert, key) = generate_identity_ecdsa(&["localhost"]).unwrap();
        ferrotls::api::ServerConfig::new(ferrotls::api::pem_load::certs(&cert).unwrap(), ferrotls::api::pem_load::private_key(&key).unwrap().unwrap()).unwrap().with_session_tickets(None).unwrap().with_early_data(1024).unwrap()
    })
}

fn dtls_client_cfg() -> Arc<ferrotls::api::ClientConfig> {
    let (ca, _) = ferrotls::tls::conn::generate_local_ca("fuzz CA", &["localhost"]).unwrap();
    let mut r = ferrotls::api::TrustRoots::empty();
    r.add_parsable_certificates(ferrotls::api::pem_load::certs(&ca).unwrap());
    Arc::new(ferrotls::api::ClientConfig::new(&r).unwrap())
}

fn dtls_client_hello() -> Vec<u8> {
    let cfg = dtls_client_cfg();
    let name = ferrotls::api::PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let o = ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() };
    let mut c = ferrotls::dtls::DtlsClient::new_with(cfg, name, std::time::Instant::now(), o).unwrap();
    c.poll_transmit().unwrap_or_default()
}

fn dtls_seeds() -> Vec<Vec<u8>> {
    let ch = dtls_client_hello();
    let mut v = vec![ch.clone(), vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], vec![0; 40]];
    // a fragmented message as seed for the reassembler
    let body: Vec<u8> = (0..200u8).collect();
    let m = ferrotls::dtls::frag::encode_message(11, 0, &body);
    for f in ferrotls::dtls::frag::fragments(&m, 60) {
        v.push(ferrotls::dtls::record::encode_record(22, 0, 1, &f));
    }
    v
}

fn dtls_feed(d: &[u8]) {
    let now = std::time::Instant::now();
    let _ = ferrotls::dtls::record::split_datagram(d, 4);
    let _ = ferrotls::dtls::frag::parse_fragments(d);
    let mut l = ferrotls::dtls::Listener::new(dtls_server_cfg(), now).unwrap();
    l.set_options(ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() });
    let _ = l.accept(b"fuzz-peer", d, now);
    let mut s = ferrotls::dtls::DtlsServer::new_without_cookie_exchange(dtls_server_cfg(), now);
    s.set_options(ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() });
    let _ = s.handle_datagram(d, now);
    let _ = s.handle_datagram(d, now);
    while s.poll_transmit().is_some() {}
    let name = ferrotls::api::PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let mut c = ferrotls::dtls::DtlsClient::new_with(dtls_client_cfg(), name, now, ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() }).unwrap();
    let _ = c.handle_datagram(d, now);
    let _ = c.handle_datagram(d, now);
    while c.poll_transmit().is_some() {}
}

// ---- DTLS 1.3: unified-header records, the stateless ClientHello listener, and a server/client fed arbitrary datagrams
fn dtls13_client_hello() -> Vec<u8> {
    let name = ferrotls::api::PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let o = ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() };
    let mut c = ferrotls::dtls::Dtls13Client::new_with(dtls_client_cfg(), name, std::time::Instant::now(), o).unwrap();
    c.poll_transmit().unwrap_or_default()
}

fn dtls13_seeds() -> Vec<Vec<u8>> {
    let mut v = vec![dtls13_client_hello(), vec![0x2e, 0, 1, 0, 20, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9], vec![0x20, 1, 2, 3], vec![26, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], vec![0; 40]];
    let body: Vec<u8> = (0..200u8).collect();
    let m = ferrotls::dtls::frag::encode_message(11, 0, &body);
    for f in ferrotls::dtls::frag::fragments(&m, 60) {
        v.push(ferrotls::dtls::record::encode_record(22, 0, 1, &f));
    }
    // a first ClientHello in pieces (collected by the listener)
    let ch = dtls13_client_hello();
    for (i, f) in ferrotls::dtls::frag::fragments(&ch[13..], 60).into_iter().enumerate() {
        v.push(ferrotls::dtls::rec13::plain_record(22, i as u64, &f));
    }
    // a HelloVerifyRequest and a bare DTLS 1.2 ServerHello: what makes a dual client fall back to DTLS 1.2
    let hvr = ferrotls::dtls::frag::encode_message(3, 0, &[0xfe, 0xfd, 4, 1, 2, 3, 4]);
    v.push(ferrotls::dtls::record::encode_record(22, 0, 0, &hvr));
    let mut sh = vec![0xfe, 0xfd];
    sh.extend_from_slice(&[7u8; 32]);
    sh.extend_from_slice(&[0, 0xc0, 0x2b, 0, 0, 5, 0xff, 1, 0, 1, 0]);
    let m = ferrotls::dtls::frag::encode_message(2, 0, &sh);
    v.push(ferrotls::dtls::record::encode_record(22, 0, 0, &m));
    v
}

fn dtls13_feed(d: &[u8]) {
    let now = std::time::Instant::now();
    let mut rest = d;
    while let Some((_, r)) = ferrotls::dtls::rec13::next(rest, 4) {
        rest = r;
    }
    let _ = ferrotls::dtls::auto::offers_dtls13(d);
    let a = ferrotls::dtls::AutoListener::new(dtls_server_cfg(), now).unwrap();
    let _ = a.accept(b"fuzz-peer", d, now);
    let l = ferrotls::dtls::Listener13::new(dtls_server_cfg(), now).unwrap();
    let _ = l.accept(b"fuzz-peer", d, now);
    let mut s = ferrotls::dtls::Dtls13Server::new_without_cookie_exchange(dtls_server_cfg(), now);
    s.set_options(ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() });
    let _ = s.handle_datagram(d, now);
    let _ = s.handle_datagram(d, now);
    while s.poll_transmit().is_some() {}
    let name = ferrotls::api::PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let mut c = ferrotls::dtls::Dtls13Client::new_with(dtls_client_cfg(), name.clone(), now, ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() }).unwrap();
    let _ = c.handle_datagram(d, now);
    let _ = c.handle_datagram(d, now);
    while c.poll_transmit().is_some() {}
    // a client that offers both versions and may fall back to DTLS 1.2
    let mut c = ferrotls::dtls::AutoClient::new_dual(dtls_client_cfg(), name, now, ferrotls::dtls::DtlsOptions { connection_id: Some(4), ..Default::default() }).unwrap();
    let _ = c.handle_datagram(d, now);
    let _ = c.handle_datagram(d, now);
    while c.poll_transmit().is_some() {}
}

static TARGETS: &[Target] = &[
    ("dtls_datagram", dtls_seeds, dtls_feed),
    ("dtls13_datagram", dtls13_seeds, dtls13_feed),
    ("client_hello", || vec![client_hello_seed(false), client_hello_seed(true)], |d| {
        let _ = hs::parse_client_hello(d);
    }),
    ("client_hello12", || vec![client_hello_seed(false), body(&ticket_hello12())], |d| {
        let _ = hs12::parse_client_hello12(d);
        let _ = hs12::client_hello_versions(d);
    }),
    ("server_hello", || {
        let (_, sf, _) = flights();
        vec![if sf.len() > 9 { sf[9..].to_vec() } else { vec![0; 40] }, hs::server_hello_group(&[3; 32], &[9; 32], hs::GROUP_X25519, &[5; 32], Alg::Aes128Gcm)[4..].to_vec()]
    }, |d| {
        let g = [hs::GROUP_X25519, hs::GROUP_SECP256R1, hs::GROUP_SECP384R1, 0x11ec];
        let _ = hs::parse_server_hello_msg(d, &offer(&g, &[Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::ChaCha20Poly1305]));
        let _ = hs12::parse_server_hello12(d, &[0xc02f, 0xc030, 0xcca9], &[b"h2".to_vec()], true, &[9; 32], true);
        let _ = hs12::server_hello_is_tls13(d);
    }),
    ("tls13_messages", || vec![vec![0, 0, 0, 0, 0], vec![0; 40], vec![1; 70]], |d| {
        let _ = hs::parse_certificate_chain_status(d, true);
        let _ = hs::parse_encrypted_extensions(d);
        let _ = hs::parse_certificate_request(d);
        let _ = hs::parse_new_session_ticket(d);
        let _ = hs::parse_finished(d, 32);
    }),
    ("tls12_messages", || vec![vec![3, 0, 23, 65, 4, 0, 0], vec![0; 40]], |d| {
        let _ = hs12::parse_server_key_exchange(d);
        let _ = hs12::parse_certificate_status(d);
        let _ = hs12::parse_certificate_request12(d);
        let _ = hs12::parse_certificate12(d);
    }),
    ("x509", || {
        let mut v: Vec<Vec<u8>> = ["ec256-root", "ec256-int", "ec256-leaf", "rsa-leaf", "rsa-int", "ed-leaf", "ec384-leaf", "nc-leaf", "nc-int", "mixed-leaf", "bad-unknown-crit", "sha1-leaf"].iter().map(|n| pem_der(&format!("pki/{n}.pem"))).collect();
        v.retain(|c| !c.is_empty());
        v
    }, |d| {
        if let Ok(c) = Certificate::parse(d) {
            let _ = c.san_dns.len();
        }
        let _ = ferrotls::tls::cert::parse_public_key(d);
        let mut t = TrustStore::new();
        let _ = t.add_der(d);
    }),
    ("crl", || {
        let v: Vec<Vec<u8>> = ["int-revokes-leaf", "root-revokes-int", "int-empty", "impostor-revokes-nothing"].iter().filter_map(|n| {
            let t = String::from_utf8(fixture(&format!("crl/{n}.pem"))).ok()?;
            ferrotls::tls::pem::pem_decode("X509 CRL", &t).ok()
        }).collect();
        if v.is_empty() { vec![vec![0x30, 0]] } else { v }
    }, |d| {
        let mut r = Revocation::new(UnknownStatus::Allow);
        let _ = r.add_crl_der(d);
    }),
    ("ocsp", || {
        let v: Vec<Vec<u8>> = ["good", "revoked", "unknown", "delegated", "good-short", "impostor"].iter().map(|n| fixture(&format!("ocsp/{n}.der"))).filter(|b| !b.is_empty()).collect();
        if v.is_empty() { vec![vec![0x30, 0]] } else { v }
    }, |d| {
        use ferrotls::tls::cert::{verify_server_chain_checks, Checks};
        let (leaf, int, root) = (pem_der("pki/ec256-leaf.pem"), pem_der("pki/ec256-int.pem"), pem_der("pki/ec256-root.pem"));
        let mut roots = TrustStore::new();
        let _ = roots.add_der(&root);
        let rev = Revocation::none();
        let chk = Checks { rev: &rev, ocsp: Some(d), require_ocsp: true };
        let _ = verify_server_chain_checks(&[&leaf, &int], &roots, ferrotls::tls::cert::now_unix(), "ferro.test", &chk);
    }),
    ("engine_server", || {
        let (ch, _, _) = flights();
        let t12 = ticket_hello12();
        let mut rec = vec![22, 3, 1, (t12.len() >> 8) as u8, t12.len() as u8];
        rec.extend_from_slice(&t12);
        vec![ch, rec, vec![22, 3, 1, 0, 4, 1, 0, 0, 0]]
    }, |d| {
        thread_local!(static CFG: ServerConfig = {
            let (cert, key) = generate_identity_ecdsa(&["localhost"]).unwrap();
            let mut cfg = ServerConfig::from_pem(&cert, &key).unwrap();
            cfg.set_session_ticket_keys(&TICKET_SECRET, None);
            cfg
        });
        CFG.with(|cfg| {
            let mut e = Engine::server(cfg).unwrap();
            for chunk in d.chunks(1 + d.len() / 3) {
                e.feed(chunk);
                if e.process().is_err() {
                    break;
                }
            }
        });
    }),
    ("ech_server", || {
        let h = ech_hello_record();
        vec![h.clone(), h[..h.len() / 2].to_vec()]
    }, |d| {
        thread_local!(static CFG: ServerConfig = {
            let (cert, key) = generate_identity_ecdsa(&["localhost"]).unwrap();
            let mut cfg = ServerConfig::from_pem(&cert, &key).unwrap();
            let (c, k) = ech_material();
            cfg.enable_ech(ferrotls::tls::ech::ServerKeys::new(&[(c.clone(), k.clone(), true)]).unwrap());
            cfg
        });
        CFG.with(|cfg| {
            let mut e = Engine::server(cfg).unwrap();
            for chunk in d.chunks(1 + d.len() / 3) {
                e.feed(chunk);
                if e.process().is_err() {
                    break;
                }
            }
        });
    }),
    ("ech_rebuild", || {
        let inner = client_hello_seed(false);
        let mut msg = vec![1u8, 0, (inner.len() >> 8) as u8, inner.len() as u8];
        msg.extend(&inner);
        vec![ferrotls::tls::ech::encoded_inner(&msg), ferrotls::tls::ech::encoded_inner_compressed(&msg, &msg)]
    }, |d| {
        let outer = client_hello_seed(false);
        let mut m = vec![1u8, 0, (outer.len() >> 8) as u8, outer.len() as u8];
        m.extend(&outer);
        let _ = ferrotls::tls::ech::rebuild_inner_for_fuzz(&m, d);
    }),
    ("hpke_inputs", || {
        let (_, pk) = ferrotls::tls::hpke::generate_key_pair(ferrotls::tls::hpke::Kem::P256).unwrap();
        vec![pk, vec![4u8; 65], vec![0u8; 32]]
    }, |d| {
        use ferrotls::tls::hpke::{self, Kdf, Kem};
        for kem in [Kem::X25519, Kem::P256, Kem::P384, Kem::P521, Kem::X448] {
            let _ = hpke::valid_public_key(kem, d);
            if d.len() == kem.nenc() {
                let sk = vec![1u8; kem.nsk()];
                let _ = hpke::setup_base_r_suite(kem, Kdf::Sha256, d, &sk, b"i", Alg::Aes128Gcm);
            }
        }
    }),
    ("engine_client", || {
        let (_, sf, _) = flights();
        vec![sf, vec![22, 3, 3, 0, 4, 2, 0, 0, 0]]
    }, |d| {
        let v = VerifyConfig::new(Arc::new(TrustStore::new()), "localhost");
        let mut e = Engine::client_verified(&v).unwrap();
        let _ = e.process();
        e.take_output();
        for chunk in d.chunks(1 + d.len() / 3) {
            e.feed(chunk);
            if e.process().is_err() {
                break;
            }
        }
    }),
    ("starttls_replies", || vec![
        b"220 ok\r\n250-a\r\n250 STARTTLS\r\n220 go\r\n".to_vec(),
        b"* OK hi\r\n* CAPABILITY STARTTLS\r\na001 OK\r\na002 OK go\r\n".to_vec(),
        b"+OK hi\r\n+OK go\r\n".to_vec(),
        vec![0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
    ], |d| {
        use ferrotls::starttls::*;
        let mk = || Plain::new(MemIo { rx: d.to_vec(), pos: 0 });
        let _ = smtp_negotiate(&mut mk(), "x");
        let _ = imap_negotiate(&mut mk());
        let _ = pop3_negotiate(&mut mk());
        let _ = ldap_negotiate(&mut mk());
    }),
    ("compressed_certificate", || {
        let body: Vec<u8> = (0..800u32).map(|i| (i % 61) as u8).collect();
        let m = hs::compressed_certificate(&body);
        vec![m[4..].to_vec(), hs::compressed_certificate(&[1u8; 5])[4..].to_vec()]
    }, |d| {
        // the Certificate body is never longer than the handshake cap and, if returned, has the announced length
        if let Ok(v) = hs::decompress_certificate(d, true) {
            assert!(!v.is_empty() && v.len() <= hs::MAX_HANDSHAKE_BODY);
            assert_eq!(v.len(), (d[2] as usize) << 16 | (d[3] as usize) << 8 | d[4] as usize);
        }
        let _ = hs::decompress_certificate(d, false);
        let _ = hs::parse_cert_comp_algs(d);
    }),
    ("inflate_zlib", || vec![
        vec![120, 218, 3, 0, 0, 0, 0, 1],
        vec![120, 218, 203, 72, 205, 201, 201, 87, 200, 64, 39, 1, 104, 3, 8, 177],
        vec![120, 218, 29, 143, 217, 17, 0, 49, 8, 66, 107, 85, 228, 232, 191, 130, 37, 251, 97, 198, 232, 19, 148, 154, 220, 96, 149, 243, 222, 156, 9, 99, 17, 96, 230, 14, 160, 250, 182, 58, 114, 63, 171, 38, 75, 49, 66, 130, 121, 229, 113, 35, 131, 219, 139, 218, 121, 76, 165, 36, 136, 15, 173, 26, 139, 174, 231, 218, 117, 117, 163, 10, 123, 97, 97, 234, 151, 74, 41, 124, 189, 53, 170, 188, 161, 86, 243, 108, 200, 50, 249, 179, 106, 171, 19, 245, 0, 174, 124, 89, 147, 115, 157, 191, 50, 141, 94, 129, 30, 227, 168, 254, 167, 238, 70, 63, 157, 183, 133, 96, 171, 87, 185, 96, 107, 173, 67, 182, 47, 181, 53, 106, 78, 207, 115, 65, 102, 115, 28, 244, 38, 94, 166, 192, 235, 102, 7, 252, 0, 77, 127, 118, 2],
        vec![120, 156, 237, 193, 49, 1, 0, 0, 0, 194, 160, 218, 139, 111, 13, 15, 160, 0, 0, 128, 119, 3, 108, 228, 126, 140],
        vec![120, 1, 1, 0, 2, 255, 253, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 227, 108, 255, 1],
        vec![120, 1, 75, 203, 172, 72, 77, 81, 72, 202, 201, 79, 206, 86, 72, 73, 44, 73, 84, 72, 67, 8, 0, 0, 149, 187, 10, 81],
    ], |d| {
        // limits must hold for any input: never more than max_out bytes, and a stream that decodes must decode the same with a larger limit
        for max in [0usize, 1, 64, 4096] {
            if let Ok(v) = ferrotls::tls::inflate::inflate_zlib(d, max) {
                assert!(v.len() <= max);
                assert_eq!(ferrotls::tls::inflate::inflate_zlib(d, 1 << 20).as_deref(), Ok(&v[..]));
            }
        }
    }),
    ("mlkem", || {
        let (dk, ek) = mlkem::keygen().unwrap();
        let (ct, _) = mlkem::encaps(&ek).unwrap().unwrap();
        let mut dk_bytes = dk.to_bytes().to_vec();
        dk_bytes.truncate(2400);
        vec![ct.to_vec(), ek.to_vec(), dk_bytes]
    }, |d| {
        let _ = mlkem::ek_is_valid(d);
        let _ = mlkem::encaps_with(d, &[7; 32]);
        let _ = mlkem::DecapsKey::from_bytes_checked(d);
        thread_local!(static DK: mlkem::DecapsKey = mlkem::keygen().unwrap().0);
        DK.with(|k| {
            let _ = k.decaps(d);
        });
        let _ = ferrotls::tls::kx::Ephemeral::accept(ferrotls::tls::kx::Group::X25519MlKem768, d);
    }),
];

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let Some(name) = a.get(1) else {
        eprintln!("targets: {}", TARGETS.iter().map(|t| t.0).collect::<Vec<_>>().join(" "));
        std::process::exit(2);
    };
    let Some(&(_, seeds_fn, target)) = TARGETS.iter().find(|t| t.0 == name) else {
        eprintln!("unknown target {name}");
        std::process::exit(2);
    };
    std::panic::set_hook(Box::new(|_| {})); // findings are reported by the loop, not by the default hook
    if a.get(2).map(String::as_str) == Some("--replay") {
        let data = std::fs::read(a.get(3).expect("file")).expect("read");
        match catch_unwind(AssertUnwindSafe(|| target(&data))) {
            Ok(()) => println!("no panic"),
            Err(_) => {
                println!("PANIC");
                std::process::exit(1)
            }
        }
        return;
    }
    let secs: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);
    let seed: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mut rng = Rng(seed | 1);
    let mut corpus = seeds_fn();
    assert!(!corpus.is_empty(), "no seeds");
    let mut seen = Vec::new();
    // the seeds themselves must work, and give the first coverage
    for s in corpus.clone() {
        reset();
        let _ = catch_unwind(AssertUnwindSafe(|| target(&s)));
        merge(&mut seen);
    }
    let (start, mut execs, mut crashes) = (Instant::now(), 0u64, 0u32);
    let mut last_report = Instant::now();
    let mut crash_keys: Vec<u64> = Vec::new();
    while start.elapsed() < Duration::from_secs(secs) {
        let base = corpus[rng.below(corpus.len())].clone();
        let input = mutate(&mut rng, &corpus, &base);
        reset();
        let r = catch_unwind(AssertUnwindSafe(|| target(&input)));
        execs += 1;
        if r.is_err() {
            let key = input.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3));
            if !crash_keys.contains(&key) {
                crash_keys.push(key);
                crashes += 1;
                let _ = std::fs::create_dir_all("fuzz-artifacts");
                let f = format!("fuzz-artifacts/{name}-crash-{key:016x}");
                let _ = std::fs::write(&f, &input);
                println!("CRASH  saved {f} ({} bytes)", input.len());
            }
        } else if merge(&mut seen) && corpus.len() < 5000 {
            corpus.push(input);
        }
        if last_report.elapsed() > Duration::from_secs(5) {
            let covered = seen.iter().filter(|b| **b != 0).count();
            println!("{name}: {execs} execs, corpus {}, counters hit {covered}/{}, crashes {crashes}", corpus.len(), TOTAL.load(Ordering::SeqCst));
            last_report = Instant::now();
        }
    }
    let covered = seen.iter().filter(|b| **b != 0).count();
    println!("{name}: done, {execs} execs ({:.0}/s), corpus {}, counters hit {covered}/{}, crashes {crashes}", execs as f64 / start.elapsed().as_secs_f64(), corpus.len(), TOTAL.load(Ordering::SeqCst));
    std::process::exit(if crashes > 0 { 1 } else { 0 });
}
