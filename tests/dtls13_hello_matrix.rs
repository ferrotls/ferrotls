//! The DTLS 1.3 server's ClientHello path (`src/dtls/server13.rs`, including the Step 139 leniency for PSK-only hellos) driven with hand-edited
//! first flights, the DTLS counterpart of `tests/hello_extension_matrix.rs`. The first datagram of a real client that offers an external PSK is
//! taken apart, edited (extensions removed, modes changed, duplicated, truncated, random bytes) and sent to a server without cookie exchange.
//! Hellos carry either the client's real binder (recomputed after the edit) or a damaged one. Invariants: a damaged binder never gets a
//! ServerHello that selects the PSK; a valid binder gets one exactly where the rules allow; nothing panics; no hello is left unanswered.
//!
//! FERRO_FUZZ_ITERS (default 600) and FERRO_FUZZ_SEED scale the random part; DTLS_MATRIX_TABLE=1 prints the table.

use ferrotls::api::{pem_load, ClientConfig, PeerName, PskHash, PskKeyExchange, ServerConfig, TrustRoots};
use ferrotls::dtls::{Dtls13Client, Dtls13Server};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use ferrotls::tls::handshake as hs;
use ferrotls::tls::hashalg::HashAlg;
use std::sync::Arc;
use std::time::Instant;

const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
const SIGS: u16 = hs::ext::SIGNATURE_ALGORITHMS;
const GROUPS: u16 = hs::ext::SUPPORTED_GROUPS;
const SHARE: u16 = hs::ext::KEY_SHARE;
const MODES: u16 = hs::ext::PSK_KEY_EXCHANGE_MODES;
const PSKX: u16 = hs::ext::PRE_SHARED_KEY;
const MISSING_EXTENSION: u8 = 109;
const DECRYPT_ERROR: u8 = 51;

#[derive(Debug, Clone, PartialEq)]
enum Out {
    Alert(u8),
    PskHello,
    PlainHello,
    /// handle_datagram failed (or nothing came back) without an alert datagram
    Failed(String),
    Silent,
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

struct Env {
    cert: ServerConfig,
    psk_only: ServerConfig,
    /// the first datagram of a client that offers the PSK (psk_dhe_ke)
    first: Vec<u8>,
}

fn env() -> Env {
    let (ca_pem, ca_key) = generate_local_ca("dtls matrix CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let mk = |s: ServerConfig| s.with_external_psk_ke(b"dev-1", PSK, PskHash::Sha256, PskKeyExchange::DheOrKe).unwrap();
    let cert = mk(ServerConfig::new(pem_load::certs(&cert_pem).unwrap(), pem_load::private_key(&key_pem).unwrap().unwrap()).unwrap());
    let psk_only = mk(ServerConfig::psk_only());
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&ca_pem).unwrap());
    let cc = ClientConfig::new(&roots).unwrap().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap();
    let mut c = Dtls13Client::new(Arc::new(cc), PeerName::try_from("localhost").unwrap().to_owned(), Instant::now()).unwrap();
    let first = c.poll_transmit().expect("the client's first datagram");
    Env { cert, psk_only, first }
}

// ---- the datagram: record header (13) + handshake header (12) + ClientHello body

fn body_of(d: &[u8]) -> Vec<u8> {
    assert!(d[0] == 22 && d[13] == 1, "a ClientHello record");
    let len = (d[14] as usize) << 16 | (d[15] as usize) << 8 | d[16] as usize;
    assert_eq!(d.len(), 25 + len, "one unfragmented hello");
    d[25..].to_vec()
}

fn rebuild(d: &[u8], body: &[u8]) -> Vec<u8> {
    let mut o = d[..25].to_vec();
    let n = body.len();
    o[14..17].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    o[22..25].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    o[11..13].copy_from_slice(&((n + 12) as u16).to_be_bytes());
    o.extend_from_slice(body);
    o
}

struct Hello {
    prefix: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

fn split(b: &[u8]) -> Hello {
    let mut i = 2 + 32;
    for _ in 0..2 {
        i += 1 + b[i] as usize; // session id, cookie
    }
    i += 2 + u16::from_be_bytes([b[i], b[i + 1]]) as usize;
    i += 1 + b[i] as usize;
    let el = u16::from_be_bytes([b[i], b[i + 1]]) as usize;
    let mut e = &b[i + 2..i + 2 + el];
    let mut exts = vec![];
    while !e.is_empty() {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        exts.push((t, e[4..4 + l].to_vec()));
        e = &e[4 + l..];
    }
    Hello { prefix: b[..i].to_vec(), exts }
}

fn join(h: &Hello) -> Vec<u8> {
    let mut e = vec![];
    for (t, d) in &h.exts {
        e.extend_from_slice(&t.to_be_bytes());
        e.extend_from_slice(&(d.len() as u16).to_be_bytes());
        e.extend_from_slice(d);
    }
    let mut o = h.prefix.clone();
    o.extend_from_slice(&(e.len() as u16).to_be_bytes());
    o.extend_from_slice(&e);
    o
}

/// HKDF-Expand-Label with the DTLS 1.3 prefix "dtls13" (RFC 9147 section 5.9), one SHA-256 block of output, written here from the RFC
/// (HMAC from FerroCrypto only), so the library's own key schedule is not the oracle.
fn expand_label(secret: &[u8], label: &str, ctx: &[u8]) -> [u8; 32] {
    let full = format!("dtls13{label}");
    let mut info = 32u16.to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend(full.as_bytes());
    info.push(ctx.len() as u8);
    info.extend(ctx);
    info.push(1);
    ferrocrypto::mac::hmac_sha256(secret, &info)
}

/// The binder of `body` (a ClientHello body with one SHA-256 identity) for `secret`; the transcript is the TLS-form message (type, 24-bit
/// length, body) up to the binder list (RFC 9147 section 5.2).
fn set_binder(body: &mut Vec<u8>, secret: &[u8]) {
    let h = HashAlg::Sha256;
    let early = ferrocrypto::mac::hmac_sha256(&[0u8; 32], secret); // HKDF-Extract(salt 0, PSK)
    let empty = h.digest(b"");
    let bk = expand_label(&early, "ext binder", empty.as_slice());
    let fk = expand_label(&bk, "finished", b"");
    let mut msg = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    msg.extend_from_slice(body);
    let cut = msg.len() - hs::binders_wire_len(1, 32);
    let th = h.digest(&msg[..cut]);
    let binder = ferrocrypto::mac::hmac_sha256(&fk, th.as_slice());
    let n = body.len();
    body[n - 32..].copy_from_slice(&binder);
}

fn set_modes(h: &mut Hello, v: &[u8]) {
    for e in h.exts.iter_mut().filter(|e| e.0 == MODES) {
        let mut d = vec![v.len() as u8];
        d.extend(v);
        e.1 = d;
    }
}

/// An edited hello datagram; `valid` recomputes the binder, otherwise the binder is damaged.
fn edited(env: &Env, valid: bool, f: impl Fn(&mut Hello)) -> Vec<u8> {
    let mut h = split(&body_of(&env.first));
    f(&mut h);
    let mut body = join(&h);
    if h.exts.iter().any(|e| e.0 == PSKX) {
        set_binder(&mut body, PSK);
        if !valid {
            let n = body.len();
            body[n - 1] ^= 1;
        }
    }
    rebuild(&env.first, &body)
}

// ---- the answer

fn ask(cfg: &ServerConfig, dgram: &[u8]) -> Out {
    let now = Instant::now();
    let mut s = Dtls13Server::new_without_cookie_exchange(cfg, now);
    let r = s.handle_datagram(dgram, now);
    let mut out = None;
    while let Some(d) = s.poll_transmit() {
        if out.is_some() {
            continue;
        }
        if d.len() >= 15 && d[0] == 21 && d[3] == 0 && d[4] == 0 {
            out = Some(Out::Alert(d[14]));
        } else if d.len() >= 25 && d[0] == 22 && d[3] == 0 && d[4] == 0 && d[13] == 2 {
            out = Some(if server_hello_has_psk(&d[25..]) { Out::PskHello } else { Out::PlainHello });
        }
    }
    match (out, r) {
        (Some(o), _) => o,
        (None, Err(e)) => Out::Failed(format!("{e:?}")),
        (None, Ok(())) => Out::Silent,
    }
}

fn server_hello_has_psk(b: &[u8]) -> bool {
    let sid = b[34] as usize;
    let at = 35 + sid + 3;
    let el = u16::from_be_bytes([b[at], b[at + 1]]) as usize;
    let mut e = &b[at + 2..at + 2 + el];
    while e.len() >= 4 {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        if t == PSKX {
            return true;
        }
        e = &e[4 + l..];
    }
    false
}

fn table() -> bool {
    std::env::var("DTLS_MATRIX_TABLE").is_ok()
}

fn both<'a>(e: &'a Env) -> [(&'static str, &'a ServerConfig); 2] {
    [("cert", &e.cert), ("psk-only", &e.psk_only)]
}

// ---- tests

#[test]
fn control_the_unedited_hello_is_taken_and_a_damaged_binder_is_not() {
    let e = env();
    for (n, cfg) in both(&e) {
        assert_eq!(ask(cfg, &e.first), Out::PskHello, "{n}: the real first flight");
        let m = edited(&e, false, |_| {});
        assert_eq!(ask(cfg, &m), Out::Alert(DECRYPT_ERROR), "{n}: damaged binder");
        let m = edited(&e, true, |_| {});
        assert_eq!(ask(cfg, &m), Out::PskHello, "{n}: recomputed binder equals the client's");
    }
}

/// Every subset of the five extensions, with a valid and with a damaged binder, on both servers.
#[test]
fn every_extension_subset() {
    let e = env();
    let kinds = [SIGS, GROUPS, SHARE, MODES, PSKX];
    for mask in 0u32..32 {
        let has = |k: u16| mask & (1 << kinds.iter().position(|x| *x == k).unwrap()) != 0;
        for valid in [true, false] {
            let m = edited(&e, valid, |h| {
                h.exts.retain(|(t, _)| match kinds.iter().position(|k| k == t) {
                    Some(i) => mask & (1 << i) != 0,
                    None => true,
                })
            });
            for (n, cfg) in both(&e) {
                let out = ask(cfg, &m);
                if table() {
                    println!("mask {mask:05b} sigs={} groups={} share={} modes={} psk={} valid={valid} {n}: {out:?}", has(SIGS) as u8, has(GROUPS) as u8, has(SHARE) as u8, has(MODES) as u8, has(PSKX) as u8);
                }
                assert_ne!(out, Out::Silent, "mask {mask:05b} valid={valid} {n}: no answer");
                if !valid {
                    assert_ne!(out, Out::PskHello, "mask {mask:05b} {n}: a damaged binder selected the PSK");
                }
                if !has(PSKX) && (!has(SIGS) || !has(GROUPS) || !has(SHARE)) {
                    assert!(matches!(out, Out::Alert(MISSING_EXTENSION) | Out::Failed(_)), "mask {mask:05b} {n}: no PSK and an extension missing: {out:?}");
                }
                if valid && has(PSKX) && has(MODES) && has(GROUPS) == has(SHARE) {
                    // the lenient shapes: with the right binder the PSK is taken when the mode fits
                    let kx = has(GROUPS);
                    if kx {
                        assert_eq!(out, Out::PskHello, "mask {mask:05b} {n}");
                    } else {
                        // no groups and no key_share, modes [dhe]: no key exchange possible
                        assert!(matches!(out, Out::Alert(MISSING_EXTENSION) | Out::Failed(_)), "mask {mask:05b} {n}: {out:?}");
                    }
                }
            }
        }
    }
}

/// psk_ke through the lenient branch, valid binder.
#[test]
fn psk_ke_without_groups_and_key_share() {
    let e = env();
    let drop = |h: &mut Hello, ts: &[u16]| h.exts.retain(|(t, _)| !ts.contains(t));
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("psk_ke only, no groups/share", edited(&e, true, |h| { drop(h, &[GROUPS, SHARE]); set_modes(h, &[0]) }), true),
        ("psk_ke only, no sigs/groups/share", edited(&e, true, |h| { drop(h, &[SIGS, GROUPS, SHARE]); set_modes(h, &[0]) }), true),
        ("psk_ke+dhe, no groups/share", edited(&e, true, |h| { drop(h, &[GROUPS, SHARE]); set_modes(h, &[0, 1]) }), true),
        ("dhe only, no groups/share", edited(&e, true, |h| { drop(h, &[GROUPS, SHARE]); set_modes(h, &[1]) }), false),
        ("dhe, no sigs", edited(&e, true, |h| drop(h, &[SIGS])), true),
    ];
    for (name, m, accepted) in cases {
        for (n, cfg) in both(&e) {
            let out = ask(cfg, &m);
            if table() {
                println!("{name}, {n}: {out:?}");
            }
            if accepted {
                assert_eq!(out, Out::PskHello, "{name} on {n}");
            } else {
                assert!(matches!(out, Out::Alert(MISSING_EXTENSION) | Out::Failed(_)), "{name} on {n}: {out:?}");
            }
        }
    }
}

#[test]
fn mode_values_and_duplicates_and_truncations() {
    let e = env();
    let values: &[&[u8]] = &[&[], &[0], &[1], &[0, 1], &[2], &[255], &[1, 1]];
    for v in values {
        for valid in [true, false] {
            let m = edited(&e, valid, |h| set_modes(h, v));
            for (n, cfg) in both(&e) {
                let out = ask(cfg, &m);
                assert_ne!(out, Out::Silent, "modes {v:?} {n}");
                if !valid {
                    assert_ne!(out, Out::PskHello, "modes {v:?} {n}");
                }
            }
        }
    }
    // each extension twice (the copy goes before pre_shared_key, which stays last)
    let types: Vec<u16> = split(&body_of(&e.first)).exts.iter().map(|x| x.0).collect();
    for t in types {
        let m = edited(&e, true, |h| {
            let copy = h.exts.iter().find(|x| x.0 == t).cloned().unwrap();
            let at = h.exts.iter().position(|x| x.0 == PSKX).unwrap_or(h.exts.len());
            if t == PSKX { h.exts.push(copy) } else { h.exts.insert(at, copy) }
        });
        for (n, cfg) in both(&e) {
            let out = ask(cfg, &m);
            if table() {
                println!("duplicate {t} {n}: {out:?}");
            }
            assert_ne!(out, Out::PskHello, "duplicate extension {t} on {n}");
            assert_ne!(out, Out::Silent, "duplicate extension {t} on {n}");
        }
    }
    // truncations of the body, lengths consistent
    let body = body_of(&e.first);
    for cut in (0..body.len()).filter(|c| *c < 120 || *c + 80 > body.len()) {
        let m = rebuild(&e.first, &body[..cut]);
        for (n, cfg) in both(&e) {
            let out = ask(cfg, &m);
            assert_ne!(out, Out::PskHello, "cut {cut} {n}");
            assert_ne!(out, Out::Silent, "cut {cut} {n}");
        }
    }
}

#[test]
fn random_edits() {
    let e = env();
    let n: usize = std::env::var("FERRO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(600);
    let seed: u64 = std::env::var("FERRO_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0xd715_0013);
    let mut rng = Rng(seed | 1);
    let mut lean = split(&body_of(&e.first));
    lean.exts.retain(|(t, _)| *t != SIGS && *t != GROUPS && *t != SHARE);
    let mut lean_body = join(&lean);
    set_binder(&mut lean_body, PSK);
    let seeds: [Vec<u8>; 2] = [rebuild(&e.first, &lean_body), e.first.clone()];
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for i in 0..n {
        let mut d = seeds[rng.below(2)].clone();
        for _ in 0..1 + rng.below(3) {
            let at = 25 + 34 + rng.below(d.len() - 25 - 34);
            match rng.below(3) {
                0 => d[at] ^= 1 << rng.below(8),
                1 => d[at] = rng.next() as u8,
                _ => d[at] = 0xff,
            }
        }
        let cfg = if rng.below(2) == 0 { &e.cert } else { &e.psk_only };
        let out = ask(cfg, &d);
        *tally.entry(format!("{out:?}")).or_default() += 1;
        assert_ne!(out, Out::Silent, "iteration {i}: no answer: {d:02x?}");
        // every byte after the random is covered by the binder: a changed hello must not give a PSK handshake
        let changed = seeds.iter().all(|sd| sd[25..] != d[25..]);
        if changed {
            assert_ne!(out, Out::PskHello, "iteration {i}: an edited hello selected the PSK: {d:02x?}");
        }
    }
    if table() {
        println!("{tally:?}");
    }
}
