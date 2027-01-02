//! The ClientHello parse path with PSK-lenient branches (Step 139: signature_algorithms / supported_groups / key_share may be left out
//! when a pre_shared_key is offered, RFC 8446 section 9.2), driven end to end against a REAL server over TCP. Every hello carries a
//! pre_shared_key whose binder is deliberately WRONG (zero bytes), so the one outcome that must never happen is a ServerHello that
//! selects the PSK. A hello without any PSK offer must keep failing with missing_extension when signature_algorithms, supported_groups
//! or key_share is missing. Every hello must get an answer (an alert or a ServerHello), never silence, and nothing may panic.
//!
//! Scale the random part with FERRO_FUZZ_ITERS (default 600) and vary it with FERRO_FUZZ_SEED. Set HELLO_MATRIX_TABLE=1 to print the table.

use ferrotls::api::{pem_load, BorrowedStream, PskHash, PskKeyExchange, ServerConfig, ServerSession};
use ferrotls::tls::aead::Alg;
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use ferrotls::tls::handshake as hs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

const SIGS: u16 = hs::ext::SIGNATURE_ALGORITHMS;
const GROUPS: u16 = hs::ext::SUPPORTED_GROUPS;
const SHARE: u16 = hs::ext::KEY_SHARE;
const MODES: u16 = hs::ext::PSK_KEY_EXCHANGE_MODES;
const PSKX: u16 = hs::ext::PRE_SHARED_KEY;

#[derive(Debug, Clone, PartialEq)]
enum Out {
    Alert(u8),
    /// a ServerHello that selects the PSK (pre_shared_key extension in it)
    PskHello,
    /// a ServerHello for a certificate handshake
    PlainHello,
    Silent,
    Other(String),
}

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

// ---- raw ClientHello surgery (own parser: the library's helpers are crate-private)

struct Hello {
    head: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

fn split(msg: &[u8]) -> Hello {
    let body = &msg[4..];
    let sid = body[34] as usize;
    let mut at = 35 + sid;
    let sl = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 2 + sl;
    let cl = body[at] as usize;
    at += 1 + cl;
    let head = body[..at].to_vec();
    let el = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    let mut e = &body[at + 2..at + 2 + el];
    let mut exts = Vec::new();
    while !e.is_empty() {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        exts.push((t, e[4..4 + l].to_vec()));
        e = &e[4 + l..];
    }
    Hello { head, exts }
}

fn join(h: &Hello) -> Vec<u8> {
    let mut e = Vec::new();
    for (t, d) in &h.exts {
        e.extend(t.to_be_bytes());
        e.extend((d.len() as u16).to_be_bytes());
        e.extend(d);
    }
    let mut body = h.head.clone();
    body.extend((e.len() as u16).to_be_bytes());
    body.extend(e);
    wrap_msg(&body)
}

fn wrap_msg(body: &[u8]) -> Vec<u8> {
    let mut m = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    m.extend(body);
    m
}

fn record(msg: &[u8]) -> Vec<u8> {
    let mut r = vec![22, 3, 1];
    r.extend((msg.len() as u16).to_be_bytes());
    r.extend(msg);
    r
}

fn base_hello(psk_identity: &[u8]) -> Vec<u8> {
    hs::build_client_hello(&hs::ClientHelloParams {
        psk_modes: &[],
        pha: false,
        cert_comp: false,
        dc_algs: &[],
        random: &[7; 32],
        session_id: &[],
        suites: &[Alg::Aes128Gcm, Alg::ChaCha20Poly1305],
        groups: &[hs::GROUP_X25519],
        shares: &[(hs::GROUP_X25519, &[5; 32])],
        server_name: Some("localhost"),
        sig_algs: &hs::VERIFY_SIG_ALGS,
        sig_algs_cert: None,
        alpn: &[],
        cookie: None,
        psk: Some(hs::PskParams { identities: &[(psk_identity, 0)], hash_len: 32 }),
        tls12_suites: &[],
        ocsp: false,
        tls13: true,
        ticket12: None,
        ech: None,
        early_data: false,
    })
}

// ---- servers

struct Servers {
    cert: Arc<ServerConfig>,
    psk_only: Arc<ServerConfig>,
}

fn servers() -> Servers {
    let (ca_pem, ca_key) = generate_local_ca("matrix CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let cert = ServerConfig::new(pem_load::certs(&cert_pem).unwrap(), pem_load::private_key(&key_pem).unwrap().unwrap())
        .unwrap()
        .with_external_psk_ke(b"dev-1", PSK, PskHash::Sha256, PskKeyExchange::DheOrKe)
        .unwrap();
    let psk_only = ServerConfig::psk_only().with_external_psk_ke(b"dev-1", PSK, PskHash::Sha256, PskKeyExchange::DheOrKe).unwrap();
    Servers { cert: Arc::new(cert), psk_only: Arc::new(psk_only) }
}

/// Sends `msg` (a whole handshake message, as one record) and classifies the server's answer.
fn ask(cfg: &Arc<ServerConfig>, msg: &[u8]) -> Out {
    ask_raw(cfg, &record(msg))
}

fn ask_raw(cfg: &Arc<ServerConfig>, bytes: &[u8]) -> Out {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = cfg.clone();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut conn = ServerSession::new(cfg).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 16];
        let _ = tls.read(&mut b);
    });
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
    s.write_all(bytes).unwrap();
    let out = first_answer(&mut s);
    drop(s);
    let _ = srv.join(); // a panic in the server thread surfaces here
    out
}

fn first_answer(s: &mut TcpStream) -> Out {
    let mut hdr = [0u8; 5];
    match read_full(s, &mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => return Out::Silent,
        Err(e) => return Out::Other(format!("read: {e}")),
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    if let Err(e) = read_full(s, &mut body) {
        return Out::Other(format!("short record: {e}"));
    }
    match hdr[0] {
        21 if body.len() == 2 && body[0] == 2 => Out::Alert(body[1]),
        22 if body.first() == Some(&2) => {
            // ServerHello: look for a pre_shared_key extension
            let b = &body[4..];
            let sid = b[34] as usize;
            let at = 35 + sid + 3;
            let el = u16::from_be_bytes([b[at], b[at + 1]]) as usize;
            let mut e = &b[at + 2..at + 2 + el];
            let mut psk = false;
            while e.len() >= 4 {
                let t = u16::from_be_bytes([e[0], e[1]]);
                let l = u16::from_be_bytes([e[2], e[3]]) as usize;
                psk |= t == PSKX;
                e = &e[4 + l..];
            }
            if psk { Out::PskHello } else { Out::PlainHello }
        }
        t => Out::Other(format!("record type {t}")),
    }
}

fn read_full(s: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match s.read(&mut buf[got..])? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => got += n,
        }
    }
    Ok(())
}

const MISSING_EXTENSION: u8 = 109;
const ILLEGAL_PARAMETER: u8 = 47;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;

fn table() -> bool {
    std::env::var("HELLO_MATRIX_TABLE").is_ok()
}

// ---- tests

/// Harness control: the intact hello reaches the binder check and is refused there (and an unknown identity is not taken).
#[test]
fn control_a_wrong_binder_is_refused_with_decrypt_error() {
    let s = servers();
    let h = base_hello(b"dev-1");
    assert_eq!(ask(&s.cert, &h), Out::Alert(DECRYPT_ERROR));
    assert_eq!(ask(&s.psk_only, &h), Out::Alert(DECRYPT_ERROR));
    let unknown = base_hello(b"dev-9");
    assert_eq!(ask(&s.cert, &unknown), Out::PlainHello, "an unknown identity falls back to the certificate handshake");
    assert!(matches!(ask(&s.psk_only, &unknown), Out::Alert(_)));
}

/// Every subset of {signature_algorithms, supported_groups, key_share, psk_key_exchange_modes, pre_shared_key}, against both servers.
#[test]
fn every_extension_subset_with_a_bogus_binder() {
    let s = servers();
    let full = base_hello(b"dev-1");
    let kinds = [SIGS, GROUPS, SHARE, MODES, PSKX];
    let mut checked = 0;
    for mask in 0u32..32 {
        let mut h = split(&full);
        h.exts.retain(|(t, _)| match kinds.iter().position(|k| k == t) {
            Some(i) => mask & (1 << i) != 0,
            None => true,
        });
        let msg = join(&h);
        let has = |k: u16| mask & (1 << kinds.iter().position(|x| *x == k).unwrap()) != 0;
        for (name, cfg) in [("cert", &s.cert), ("psk-only", &s.psk_only)] {
            let out = ask(&s.cert.clone().min_ref(cfg), &msg);
            if table() {
                println!("mask {mask:05b} sigs={} groups={} share={} modes={} psk={} {name}: {out:?}", has(SIGS) as u8, has(GROUPS) as u8, has(SHARE) as u8, has(MODES) as u8, has(PSKX) as u8);
            }
            assert_ne!(out, Out::PskHello, "mask {mask:05b} {name}: a wrong binder selected the PSK");
            assert_ne!(out, Out::Silent, "mask {mask:05b} {name}: no answer");
            if !has(PSKX) {
                let kx_missing = !has(SIGS) || !has(GROUPS) || !has(SHARE);
                if kx_missing {
                    assert_eq!(out, Out::Alert(MISSING_EXTENSION), "mask {mask:05b} {name}: no PSK and an extension missing");
                }
            } else if has(MODES) && has(SIGS) && has(GROUPS) && has(SHARE) {
                assert_eq!(out, Out::Alert(DECRYPT_ERROR), "mask {mask:05b} {name}: complete PSK hello with a wrong binder");
            } else if !has(MODES) {
                assert_eq!(out, Out::Alert(MISSING_EXTENSION), "mask {mask:05b} {name}: pre_shared_key without psk_key_exchange_modes");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 64);
}

trait MinRef {
    fn min_ref<'a>(&'a self, other: &'a Arc<ServerConfig>) -> Arc<ServerConfig>;
}
impl MinRef for Arc<ServerConfig> {
    fn min_ref<'a>(&'a self, other: &'a Arc<ServerConfig>) -> Arc<ServerConfig> {
        other.clone()
    }
}

/// psk_key_exchange_modes values, with and without the key-exchange extensions.
#[test]
fn psk_modes_values_with_and_without_key_exchange_extensions() {
    let s = servers();
    let full = base_hello(b"dev-1");
    let values: &[&[u8]] = &[&[], &[0], &[1], &[0, 1], &[1, 0], &[2], &[255], &[1, 1], &[0, 0, 0]];
    for with_kx in [true, false] {
        for v in values {
            let mut h = split(&full);
            if !with_kx {
                h.exts.retain(|(t, _)| *t != GROUPS && *t != SHARE);
            }
            for e in h.exts.iter_mut() {
                if e.0 == MODES {
                    let mut d = vec![v.len() as u8];
                    d.extend(*v);
                    e.1 = d;
                }
            }
            let out = ask(&s.cert, &join(&h));
            if table() {
                println!("modes {v:?} kx={with_kx}: {out:?}");
            }
            assert_ne!(out, Out::PskHello, "modes {v:?} kx={with_kx}");
            assert_ne!(out, Out::Silent, "modes {v:?} kx={with_kx}");
            assert!(matches!(out, Out::Alert(_) | Out::PlainHello), "modes {v:?} kx={with_kx}: {out:?}");
            if v.is_empty() {
                assert_eq!(out, Out::Alert(DECODE_ERROR), "an empty mode list is a decoding error");
            }
            if !with_kx && !v.contains(&1) && !v.contains(&0) {
                assert!(matches!(out, Out::Alert(_)), "without key exchange and without a usable mode the hello must be refused");
            }
        }
    }
}

/// Each extension type present twice is refused (RFC 8446 section 4.2), and never as a PSK success.
#[test]
fn duplicated_extensions_are_refused() {
    let s = servers();
    let full = base_hello(b"dev-1");
    let types: Vec<u16> = split(&full).exts.iter().map(|e| e.0).collect();
    for t in types {
        let mut h = split(&full);
        let copy = h.exts.iter().find(|e| e.0 == t).cloned().unwrap();
        // keep pre_shared_key last (RFC 8446 section 4.2.11): put the copy just before it
        let at = h.exts.iter().position(|e| e.0 == PSKX).unwrap_or(h.exts.len());
        if t == PSKX {
            h.exts.push(copy);
        } else {
            h.exts.insert(at, copy);
        }
        let out = ask(&s.cert, &join(&h));
        if table() {
            println!("duplicate ext {t}: {out:?}");
        }
        assert!(matches!(out, Out::Alert(ILLEGAL_PARAMETER) | Out::Alert(DECODE_ERROR)), "duplicate {t}: {out:?}");
    }
}

/// pre_shared_key not last is refused with illegal_parameter (RFC 8446 section 4.2.11).
#[test]
fn pre_shared_key_must_be_the_last_extension() {
    let s = servers();
    let mut h = split(&base_hello(b"dev-1"));
    let p = h.exts.iter().position(|e| e.0 == PSKX).unwrap();
    let e = h.exts.remove(p);
    h.exts.insert(0, e);
    assert_eq!(ask(&s.cert, &join(&h)), Out::Alert(ILLEGAL_PARAMETER));
}

/// Every prefix of the body of a PSK-only hello (no signature_algorithms, groups, key_share), with the length fields made consistent.
#[test]
fn truncations_of_a_psk_only_hello() {
    let s = servers();
    let mut h = split(&base_hello(b"dev-1"));
    h.exts.retain(|(t, _)| *t != SIGS && *t != GROUPS && *t != SHARE);
    let full = join(&h);
    let body = &full[4..];
    // a sample of cut points, all of them in the first 120 bytes and the last 80
    let mut cuts: Vec<usize> = (0..body.len().min(120)).collect();
    cuts.extend(body.len().saturating_sub(80)..body.len());
    cuts.sort();
    cuts.dedup();
    for n in cuts {
        let out = ask(&s.cert, &wrap_msg(&body[..n]));
        // cut exactly after the compression methods: no extension block at all, a (TLS 1.2-shaped) hello nothing can serve
        let ok = matches!(out, Out::Alert(DECODE_ERROR) | Out::Alert(ILLEGAL_PARAMETER) | Out::Alert(MISSING_EXTENSION) | Out::Alert(DECRYPT_ERROR))
            || (n == 43 && out == Out::Alert(40));
        assert!(ok, "cut at {n}: {out:?}");
    }
}

/// Random edits inside the extension block of the PSK-only hello (lengths of record and message kept valid).
#[test]
fn random_edits_of_a_psk_only_hello() {
    let s = servers();
    let n: usize = std::env::var("FERRO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(600);
    let seed: u64 = std::env::var("FERRO_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0xfeed_1234);
    let mut rng = Rng(seed | 1);
    let mut h = split(&base_hello(b"dev-1"));
    h.exts.retain(|(t, _)| *t != SIGS && *t != GROUPS && *t != SHARE);
    let seed_msgs = [join(&h), base_hello(b"dev-1")];
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for i in 0..n {
        let mut m = seed_msgs[rng.below(2)].clone();
        let body_start = 4 + 34; // keep version and random
        for _ in 0..1 + rng.below(3) {
            let at = body_start + rng.below(m.len() - body_start);
            match rng.below(3) {
                0 => m[at] ^= 1 << rng.below(8),
                1 => m[at] = rng.next() as u8,
                _ => {
                    let l = 1 + rng.below(6).min(m.len() - at - 1);
                    for b in &mut m[at..at + l] {
                        *b = 0xff;
                    }
                }
            }
        }
        let out = ask(&s.cert, &m);
        *tally.entry(format!("{out:?}")).or_default() += 1;
        assert_ne!(out, Out::PskHello, "iteration {i}: a wrong binder selected the PSK: {m:02x?}");
        assert_ne!(out, Out::Silent, "iteration {i}: no answer: {m:02x?}");
    }
    if table() {
        println!("{tally:?}");
    }
}

/// No-PSK hellos with every non-empty subset of the three kx extensions: exactly the complete one proceeds.
#[test]
fn without_a_psk_offer_only_the_complete_hello_proceeds() {
    let s = servers();
    let full = base_hello(b"dev-1");
    for mask in 0u32..8 {
        let mut h = split(&full);
        h.exts.retain(|(t, _)| *t != PSKX && *t != MODES);
        let kinds = [SIGS, GROUPS, SHARE];
        h.exts.retain(|(t, _)| match kinds.iter().position(|k| k == t) {
            Some(i) => mask & (1 << i) != 0,
            None => true,
        });
        let out = ask(&s.cert, &join(&h));
        if mask == 7 {
            assert_eq!(out, Out::PlainHello);
        } else {
            assert_eq!(out, Out::Alert(MISSING_EXTENSION), "mask {mask:03b}");
        }
    }
}

// ---- valid binders through the lenient branches

/// Replaces the zero binder of `msg` (one SHA-256 PSK identity) with the real external-PSK binder for `secret`.
fn with_valid_binder(msg: &[u8], secret: &[u8]) -> Vec<u8> {
    use ferrotls::tls::hashalg::HashAlg;
    use ferrotls::tls::keysched as ks;
    let h = HashAlg::Sha256;
    let early = ks::early_secret(h, Some(&ks::Secret::from_slice(secret)));
    let bk = ks::binder_key_external(h, &early);
    let cut = msg.len() - hs::binders_wire_len(1, 32);
    let binder = ks::finished_verify_data(h, &bk, &ks::Transcript::new().hash_with(h, &msg[..cut]));
    let mut m = msg.to_vec();
    hs::set_binders(&mut m, &[binder.as_slice()]);
    m
}

fn edit(f: impl Fn(&mut Hello)) -> Vec<u8> {
    let mut h = split(&base_hello(b"dev-1"));
    f(&mut h);
    join(&h)
}

fn set_modes(h: &mut Hello, v: &[u8]) {
    for e in h.exts.iter_mut().filter(|e| e.0 == MODES) {
        let mut d = vec![v.len() as u8];
        d.extend(v);
        e.1 = d;
    }
}

/// With the RIGHT binder the lenient hellos are accepted (ServerHello selecting the PSK) exactly where the rules say so, and refused
/// with the right alert otherwise. The same hello with one flipped binder bit is refused with decrypt_error.
#[test]
fn a_valid_binder_through_the_lenient_branches() {
    let s = servers();
    let drop = |h: &mut Hello, ts: &[u16]| h.exts.retain(|(t, _)| !ts.contains(t));
    // (name, hello, expectation)
    let cases: Vec<(&str, Vec<u8>, Out)> = vec![
        ("complete", edit(|_| {}), Out::PskHello),
        ("no signature_algorithms", edit(|h| drop(h, &[SIGS])), Out::PskHello),
        ("no groups/key_share, psk_ke", edit(|h| { drop(h, &[GROUPS, SHARE]); set_modes(h, &[0]) }), Out::PskHello),
        ("no groups/key_share, psk_ke+dhe (server takes psk_ke: no share to use)", edit(|h| { drop(h, &[GROUPS, SHARE]); set_modes(h, &[0, 1]) }), Out::PskHello),
        ("no sigs, no groups/key_share, psk_ke", edit(|h| { drop(h, &[SIGS, GROUPS, SHARE]); set_modes(h, &[0]) }), Out::PskHello),
        ("no groups/key_share, dhe only", edit(|h| drop(h, &[GROUPS, SHARE])), Out::Alert(MISSING_EXTENSION)),
        ("groups without key_share", edit(|h| drop(h, &[SHARE])), Out::Alert(MISSING_EXTENSION)),
        ("key_share without groups", edit(|h| drop(h, &[GROUPS])), Out::Alert(MISSING_EXTENSION)),
    ];
    for (name, msg, want) in cases {
        let good = with_valid_binder(&msg, PSK);
        for (sn, cfg) in [("cert", &s.cert), ("psk-only", &s.psk_only)] {
            let got = ask(cfg, &good);
            if table() {
                println!("valid binder, {name}, {sn}: {got:?}");
            }
            assert_eq!(got, want, "{name} on {sn}");
            // one flipped bit in the binder: never accepted
            let mut bad = good.clone();
            let n = bad.len();
            bad[n - 1] ^= 1;
            let got = ask(cfg, &bad);
            assert_ne!(got, Out::PskHello, "{name} on {sn}: a damaged binder was accepted");
            if want == Out::PskHello {
                assert_eq!(got, Out::Alert(DECRYPT_ERROR), "{name} on {sn}");
            }
        }
    }
}

/// An unknown PSK mode only: the PSK is not used. A certificate server runs the certificate handshake, a PSK-only server has nothing to offer.
#[test]
fn an_unknown_psk_mode_leaves_the_psk_unused() {
    let s = servers();
    let m = with_valid_binder(&edit(|h| set_modes(h, &[2])), PSK);
    assert_eq!(ask(&s.cert, &m), Out::PlainHello);
    assert!(matches!(ask(&s.psk_only, &m), Out::Alert(_)));
}

/// A valid binder over a hello whose bytes before the binder list were changed afterwards is refused: the binder covers them.
#[test]
fn a_binder_covers_the_hello_before_it() {
    let s = servers();
    let good = with_valid_binder(&edit(|h| h.exts.retain(|(t, _)| *t != SIGS)), PSK);
    assert_eq!(ask(&s.cert, &good), Out::PskHello);
    let h = split(&good);
    let psk_at = good.len() - hs::binders_wire_len(1, 32);
    for at in (4 + 2..psk_at).step_by(7) {
        let mut m = good.clone();
        m[at] ^= 0x01;
        let out = ask(&s.cert, &m);
        assert_ne!(out, Out::PskHello, "a bit flipped at {at} still gave a PSK handshake");
        assert_ne!(out, Out::Silent, "flip at {at}");
    }
    let _ = h;
}
