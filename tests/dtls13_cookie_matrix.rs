//! The stateless cookie round trip of the DTLS 1.3 listener (`Listener13`) with hand-edited hellos. A real client that offers an external PSK
//! is run through the listener: first ClientHello -> HelloRetryRequest with cookie -> second ClientHello (cookie, real binder over the
//! transcript with the retry). Then the datagrams are damaged: every cookie byte, the cookie removed, a replay from another address, an
//! expired cookie, extensions dropped / duplicated, truncations, random edits. Invariants: a first ClientHello never opens a session (the
//! listener keeps no state before a valid cookie); a second hello that differs from the real one never ends in a ServerHello that selects the
//! PSK; the unedited one does; every datagram is answered or dropped, never a panic, and an accepted session never stays silent.
//!
//! FERRO_FUZZ_ITERS (default 600), FERRO_FUZZ_SEED; DTLS_MATRIX_TABLE=1 prints details.

use ferrotls::api::{pem_load, ClientConfig, PeerName, PskHash, PskKeyExchange, ServerConfig, TrustRoots};
use ferrotls::dtls::{Accept13, Dtls13Client, Listener13};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
const PEER: &[u8] = b"10.0.0.1:5000";
const COOKIE: u16 = 44;
const PSKX: u16 = 41;

#[derive(Debug, Clone, PartialEq)]
enum Out {
    Ignored,
    Retry,
    Alert(u8),
    PskHello,
    PlainHello,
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

struct Run {
    listener: Listener13,
    d1: Vec<u8>,
    d2: Vec<u8>,
    hrr: Vec<u8>,
    now: Instant,
    /// the whole exchange with the unedited hellos finished with the PSK
    control_done: bool,
}

fn setup() -> Run {
    let (ca_pem, ca_key) = generate_local_ca("cookie matrix CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&cert_pem).unwrap(), pem_load::private_key(&key_pem).unwrap().unwrap())
        .unwrap()
        .with_external_psk_ke(b"dev-1", PSK, PskHash::Sha256, PskKeyExchange::DheOrKe)
        .unwrap();
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&ca_pem).unwrap());
    let cc = ClientConfig::new(&roots).unwrap().with_external_psk(b"dev-1", PSK, PskHash::Sha256).unwrap().with_groups(&[ferrotls::api::KeyExchangeGroup::X25519]).unwrap(); // one datagram per hello
    let now = Instant::now();
    let listener = Listener13::new(&sc, now).unwrap();
    let mut c = Dtls13Client::new(Arc::new(cc), PeerName::try_from("localhost").unwrap().to_owned(), now).unwrap();
    let d1 = c.poll_transmit().unwrap();
    let hrr = match listener.accept(PEER, &d1, now) {
        Accept13::Reply(r) => r,
        _ => panic!("the first hello must be answered with a HelloRetryRequest"),
    };
    c.handle_datagram(&hrr, now).unwrap();
    let d2 = c.poll_transmit().unwrap();
    // control: the real second hello opens a session, and the handshake finishes with the PSK
    let mut s = match listener.accept(PEER, &d2, now) {
        Accept13::Session(s) => s,
        _ => panic!("the real second hello must open a session"),
    };
    for _ in 0..30 {
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(&d, now).unwrap();
        }
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(&d, now).unwrap();
        }
    }
    let control_done = !c.is_handshaking() && !s.is_handshaking() && c.used_external_psk() && s.psk_identity() == Some(&b"dev-1"[..]);
    Run { listener, d1, d2, hrr, now, control_done }
}

fn classify(a: Accept13, now: Instant) -> Out {
    match a {
        Accept13::Ignore => Out::Ignored,
        Accept13::Reply(_) => Out::Retry,
        Accept13::Session(mut s) => {
            let mut out = Out::Silent;
            while let Some(d) = s.poll_transmit() {
                if out != Out::Silent {
                    continue;
                }
                if d.len() >= 15 && d[0] == 21 && d[3] == 0 && d[4] == 0 {
                    out = Out::Alert(d[14]);
                } else if d.len() >= 25 && d[0] == 22 && d[3] == 0 && d[4] == 0 && d[13] == 2 {
                    out = if has_psk(&d[25..]) { Out::PskHello } else { Out::PlainHello };
                }
            }
            let _ = now;
            out
        }
    }
}

fn has_psk(b: &[u8]) -> bool {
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

fn body_of(d: &[u8]) -> Vec<u8> {
    assert!(d[0] == 22 && d[13] == 1);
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
        i += 1 + b[i] as usize;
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

fn table() -> bool {
    std::env::var("DTLS_MATRIX_TABLE").is_ok()
}

#[test]
fn control_the_real_exchange_works_and_a_first_hello_never_opens_a_session() {
    let r = setup();
    assert!(r.control_done, "the unedited exchange must finish with the PSK");
    // the first hello, any number of times, only ever gets a retry; no state, no session
    for _ in 0..3 {
        assert_eq!(classify(r.listener.accept(PEER, &r.d1, r.now), r.now), Out::Retry);
    }
    // the second hello, unedited, selects the PSK
    assert_eq!(classify(r.listener.accept(PEER, &r.d2, r.now), r.now), Out::PskHello);
}

#[test]
fn the_cookie_is_bound_to_the_sender_and_to_time() {
    let r = setup();
    let other = classify(r.listener.accept(b"10.0.0.2:5000", &r.d2, r.now), r.now);
    assert!(matches!(other, Out::Retry | Out::Ignored), "another address must not use the cookie: {other:?}");
    let later = r.now + Duration::from_secs(150);
    let old = classify(r.listener.accept(PEER, &r.d2, later), later);
    assert!(matches!(old, Out::Retry | Out::Ignored), "an expired cookie must not open a session: {old:?}");
}

#[test]
fn every_cookie_byte_and_the_missing_cookie() {
    let r = setup();
    let h = split(&body_of(&r.d2));
    let ci = h.exts.iter().position(|e| e.0 == COOKIE).expect("the second hello carries a cookie");
    let len = h.exts[ci].1.len();
    for at in 0..len {
        for bit in [0x01u8, 0x80] {
            let mut h2 = Hello { prefix: h.prefix.clone(), exts: h.exts.clone() };
            h2.exts[ci].1[at] ^= bit;
            let d = rebuild(&r.d2, &join(&h2));
            let out = classify(r.listener.accept(PEER, &d, r.now), r.now);
            assert!(matches!(out, Out::Retry | Out::Ignored), "cookie byte {at} ^ {bit:#x}: {out:?}");
        }
    }
    let mut h2 = Hello { prefix: h.prefix.clone(), exts: h.exts.clone() };
    h2.exts.remove(ci);
    let out = classify(r.listener.accept(PEER, &rebuild(&r.d2, &join(&h2)), r.now), r.now);
    assert!(matches!(out, Out::Retry | Out::Ignored), "no cookie: {out:?}");
    // an empty cookie and a cookie of the wrong length
    for c in [vec![0u8, 0], vec![0, 1, 7], vec![0, 4, 1, 2, 3, 4]] {
        let mut h2 = Hello { prefix: h.prefix.clone(), exts: h.exts.clone() };
        h2.exts[ci].1 = c.clone();
        let out = classify(r.listener.accept(PEER, &rebuild(&r.d2, &join(&h2)), r.now), r.now);
        assert!(matches!(out, Out::Retry | Out::Ignored), "cookie {c:?}: {out:?}");
    }
}

/// Edited second hellos: the cookie stays valid (it is checked over the first hello's hash, not over this one), so the session may start; what
/// it does with the hello must never be a PSK handshake, because the binder covers the whole hello.
#[test]
fn edited_second_hellos_never_select_the_psk() {
    let r = setup();
    let body = body_of(&r.d2);
    let h = split(&body);
    let mut n = 0;
    let mut check = |name: &str, d: Vec<u8>| {
        let out = classify(r.listener.accept(PEER, &d, r.now), r.now);
        if table() {
            println!("{name}: {out:?}");
        }
        assert_ne!(out, Out::PskHello, "{name}: an edited second hello selected the PSK");
        n += 1;
    };
    // each extension dropped, each duplicated (copy before pre_shared_key), each cut to half
    for (i, e) in h.exts.iter().enumerate() {
        let mut a = Hello { prefix: h.prefix.clone(), exts: h.exts.clone() };
        a.exts.remove(i);
        check(&format!("drop ext {}", e.0), rebuild(&r.d2, &join(&a)));
        let mut b = Hello { prefix: h.prefix.clone(), exts: h.exts.clone() };
        let at = b.exts.iter().position(|x| x.0 == PSKX).unwrap_or(b.exts.len());
        b.exts.insert(at, e.clone());
        check(&format!("dup ext {}", e.0), rebuild(&r.d2, &join(&b)));
        let mut c = Hello { prefix: h.prefix.clone(), exts: h.exts.clone() };
        let l = c.exts[i].1.len() / 2;
        c.exts[i].1.truncate(l);
        check(&format!("halve ext {}", e.0), rebuild(&r.d2, &join(&c)));
    }
    // every truncation of the body, lengths consistent
    for cut in 0..body.len() {
        check(&format!("cut {cut}"), rebuild(&r.d2, &body[..cut]));
    }
    assert!(n > 100);
}

#[test]
fn random_edits_of_both_hellos() {
    let r = setup();
    let iters: usize = std::env::var("FERRO_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(600);
    let seed: u64 = std::env::var("FERRO_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0xc00c_1e13);
    let mut rng = Rng(seed | 1);
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for i in 0..iters {
        let second = rng.below(2) == 1;
        let mut d = if second { r.d2.clone() } else { r.d1.clone() };
        for _ in 0..1 + rng.below(3) {
            let at = 25 + 34 + rng.below(d.len() - 25 - 34);
            match rng.below(3) {
                0 => d[at] ^= 1 << rng.below(8),
                1 => d[at] = rng.next() as u8,
                _ => d[at] = 0xff,
            }
        }
        let changed = if second { d[25..] != r.d2[25..] } else { d[25..] != r.d1[25..] };
        let out = classify(r.listener.accept(PEER, &d, r.now), r.now);
        *tally.entry(format!("{second} {out:?}")).or_default() += 1;
        if !second {
            // no cookie, so no session whatever the bytes say
            assert!(matches!(out, Out::Retry | Out::Ignored), "iteration {i}: a first-hello edit gave {out:?}: {d:02x?}");
        } else if changed {
            assert_ne!(out, Out::PskHello, "iteration {i}: edited second hello selected the PSK: {d:02x?}");
        }
        assert_ne!(out, Out::Silent, "iteration {i}: an accepted session stayed silent: {d:02x?}");
    }
    if table() {
        println!("{tally:?}");
    }
}

// ---- second hellos with a binder that is valid for what they say

/// HKDF-Expand-Label with the DTLS 1.3 prefix, one SHA-256 block, from the RFC with FerroCrypto's HMAC only.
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

fn tls_form(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![ty, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    m.extend_from_slice(body);
    m
}

/// Writes the binder of the second hello `body`: the transcript is message_hash(first hello) || HelloRetryRequest || this hello up to the
/// binder list (RFC 8446 section 4.4.1, RFC 9147 section 5.2).
fn bind_second(r: &Run, body: &mut Vec<u8>) {
    use ferrotls::tls::hashalg::HashAlg;
    let h = HashAlg::Sha256;
    let ch1 = tls_form(1, &body_of(&r.d1));
    let mh = tls_form(254, h.digest(&ch1).as_slice());
    let hrr_body = {
        let d = &r.hrr;
        assert!(d[0] == 22 && d[13] == 2);
        let len = (d[14] as usize) << 16 | (d[15] as usize) << 8 | d[16] as usize;
        d[25..25 + len].to_vec()
    };
    let hrr = tls_form(2, &hrr_body);
    let early = ferrocrypto::mac::hmac_sha256(&[0u8; 32], PSK);
    let bk = expand_label(&early, "ext binder", h.digest(b"").as_slice());
    let fk = expand_label(&bk, "finished", b"");
    let msg = tls_form(1, body);
    let cut = msg.len() - (2 + 33); // one 32-byte binder: u16 list length + u8 length + 32
    let mut t = mh;
    t.extend_from_slice(&hrr);
    t.extend_from_slice(&msg[..cut]);
    let binder = ferrocrypto::mac::hmac_sha256(&fk, h.digest(&t).as_slice());
    let n = body.len();
    body[n - 32..].copy_from_slice(&binder);
}

fn second_with(r: &Run, f: impl Fn(&mut Hello)) -> Vec<u8> {
    let mut h = split(&body_of(&r.d2));
    f(&mut h);
    let mut body = join(&h);
    bind_second(r, &mut body);
    rebuild(&r.d2, &body)
}

/// The oracle works: the unedited second hello with a recomputed binder selects the PSK, and with one binder bit flipped it does not.
#[test]
fn control_a_recomputed_second_binder_matches_the_clients() {
    let r = setup();
    let d = second_with(&r, |_| {});
    assert_eq!(classify(r.listener.accept(PEER, &d, r.now), r.now), Out::PskHello);
    let mut bad = d.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert_eq!(classify(r.listener.accept(PEER, &bad, r.now), r.now), Out::Alert(51));
}

/// A second hello that differs from the first in a way RFC 8446 section 4.1.2 does not allow, with a binder that is valid for what it says.
/// The listener keeps no state, so the cookie carries a digest of the first hello's request part; the session refuses the change with
/// illegal_parameter (or the hello is dropped when it no longer parses as a hello this server serves). Never a PSK handshake, never silence.
#[test]
fn a_different_second_hello_with_a_valid_binder_is_refused() {
    let r = setup();
    let types: Vec<u16> = split(&body_of(&r.d2)).exts.iter().map(|e| e.0).collect();
    for t in types.iter().copied().filter(|t| *t != PSKX && *t != COOKIE) {
        let d = second_with(&r, |h| h.exts.retain(|e| e.0 != t));
        let out = classify(r.listener.accept(PEER, &d, r.now), r.now);
        if table() {
            println!("drop {t}: {out:?}");
        }
        assert_ne!(out, Out::Silent, "drop ext {t}");
        if t == 51 {
            continue; // the key_share may change; whether a hello without any is served is decided elsewhere
        }
        assert_ne!(out, Out::PskHello, "drop ext {t}: a changed request was served");
        assert!(matches!(out, Out::Alert(47) | Out::Ignored | Out::Retry), "drop ext {t}: {out:?}");
    }
    // the fields before the extensions: random, session id would change the cookie binding, cipher suites, compression
    let mut prefix_changes: Vec<(&str, Box<dyn Fn(&mut Hello)>)> = vec![];
    prefix_changes.push(("random", Box::new(|h| h.prefix[2] ^= 0xff)));
    prefix_changes.push(("legacy_version", Box::new(|h| h.prefix[1] ^= 0x01)));
    let suites_at = |h: &Hello| {
        let sid = h.prefix[34] as usize;
        let ck = h.prefix[35 + sid] as usize;
        35 + sid + 1 + ck
    };
    prefix_changes.push(("cipher suite order", Box::new(move |h| {
        let at = suites_at(h);
        let n = u16::from_be_bytes([h.prefix[at], h.prefix[at + 1]]) as usize;
        let (a, b) = (at + 2, at + 2 + n - 2);
        for i in 0..2 {
            h.prefix.swap(a + i, b + i);
        }
    })));
    for (name, f) in &prefix_changes {
        let d = second_with(&r, |h| f(h));
        let out = classify(r.listener.accept(PEER, &d, r.now), r.now);
        if table() {
            println!("change {name}: {out:?}");
        }
        assert_ne!(out, Out::PskHello, "{name}: a changed request was served");
        assert_ne!(out, Out::Silent, "{name}");
    }
    // what RFC 8446 section 4.1.2 allows to change does not trip the check: padding added (the binder is recomputed over it)
    let d = second_with(&r, |h| {
        let at = h.exts.iter().position(|e| e.0 == PSKX).unwrap();
        h.exts.insert(at, (21, vec![0; 7]));
    });
    assert_eq!(classify(r.listener.accept(PEER, &d, r.now), r.now), Out::PskHello, "padding may be added");
    // the order of the repeated extensions is not part of the check (wolfSSL reorders two of them in its second hello)
    let d = second_with(&r, |h| {
        let a = h.exts.iter().position(|e| e.0 == 43).unwrap();
        let b = h.exts.iter().position(|e| e.0 == 45).unwrap();
        h.exts.swap(a, b);
    });
    assert_eq!(classify(r.listener.accept(PEER, &d, r.now), r.now), Out::PskHello, "extension order may differ");
}

/// Anti-amplification: a first ClientHello shorter than the HelloRetryRequest it would get is dropped; at the size of the answer (padding
/// extension) it is answered, and the answer is never longer than the datagram that asked for it.
#[test]
fn a_hello_shorter_than_the_retry_request_is_not_answered() {
    let r = setup();
    let hrr_len = match r.listener.accept(PEER, &r.d1, r.now) {
        Accept13::Reply(x) => x.len(),
        _ => panic!("the real first hello is answered"),
    };
    // a lean hello: only what a retry needs
    let lean = |pad: usize| {
        let mut h = split(&body_of(&r.d1));
        h.exts.retain(|e| matches!(e.0, 43 | 10 | 13 | 51));
        for e in h.exts.iter_mut() {
            match e.0 {
                13 => e.1 = vec![0, 2, 8, 7],  // one signature scheme (ed25519)
                10 => e.1 = vec![0, 2, 0, 29], // one group (x25519)
                _ => {}
            }
        }
        if pad > 0 {
            h.exts.push((21, vec![0; pad - 4]));
        }
        rebuild(&r.d1, &join(&h))
    };
    let base = lean(0);
    assert!(base.len() < hrr_len, "the lean hello ({}) must be shorter than the answer ({hrr_len}) for this test", base.len());
    assert!(matches!(r.listener.accept(PEER, &base, r.now), Accept13::Ignore), "a hello shorter than the answer gets none");
    let exact = lean(hrr_len - base.len()); // the padding extension (header 4 + body) grows the datagram to hrr_len
    assert_eq!(exact.len(), hrr_len);
    match r.listener.accept(PEER, &exact, r.now) {
        Accept13::Reply(x) => assert!(x.len() <= exact.len(), "answer {} longer than the request {}", x.len(), exact.len()),
        _ => panic!("a hello as long as the answer is answered"),
    }
    let short = lean(hrr_len - base.len() - 1);
    assert_eq!(short.len(), hrr_len - 1);
    assert!(matches!(r.listener.accept(PEER, &short, r.now), Accept13::Ignore), "one byte too short");
}
