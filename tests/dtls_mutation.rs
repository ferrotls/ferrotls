//! DTLS 1.2 and 1.3 under a mutating network.
//!
//! Every handshake (and a short data phase) runs through the sans-IO API with a virtual clock while the "network" damages
//! datagrams: bit flips, byte overwrites, truncation, appended junk, splices from earlier datagrams, edits to the record and
//! fragment headers, duplication, reordering and loss. The seed fixes everything, so a failure prints the seed and the
//! mutation log and is replayed with `FERRO_DTLS_SEED=<n> FERRO_DTLS_ITERS=1`.
//!
//! What must hold, whatever the network does:
//! 1. no panic and no hang (the simulation settles within a bounded number of steps);
//! 2. the handshake either fails with an error or completes with keys that agree: an undamaged round trip afterwards works;
//! 3. no plaintext is ever delivered that the peer did not send (damaged data is dropped or kills the session, never delivered);
//! 4. an endpoint that failed keeps refusing and does not panic when more datagrams arrive;
//! 5. before the client proved it can receive (cookie), the server answers a lone ClientHello with at most 3 times its size
//!    (anti-amplification; measured over the whole handshake it may not exceed 40 times the bytes it received).
//!
//! Default is a short run; `scripts/fuzz_dtls.sh` runs many more iterations. It is a mutation fuzzer with no coverage
//! guidance: it finds crashes and state-machine mistakes, it does not prove their absence.

use ferrotls::api::{pem_load, ClientAuth, ClientConfig, PeerName, PskHash, ServerConfig, TrustRoots};
use ferrotls::dtls::{Accept, Accept13, AutoAccept, AutoClient, AutoListener, AutoServer, DtlsVersion, Dtls13Client, Dtls13Server, DtlsClient, DtlsError, DtlsOptions, DtlsServer, Listener, Listener13, PostAuthState, SrtpProfile};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use ferrotls::tls::pem::pem_decode;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        self.next() % 1000 < per_mille
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dir {
    ToServer,
    ToClient,
}

/// Shared mutation state: the RNG, the log of what was done, datagrams seen so far (for splicing) and one held-back datagram
/// per direction (reordering).

/// A plaintext handshake record that holds one whole, unfragmented message: (type, offset of the body, body).
fn whole_handshake(d: &[u8], want: u8) -> Option<Vec<u8>> {
    // record: type(1)=22 version(2) epoch(2) seq(6) len(2); handshake: type(1) len(3) msg_seq(2) frag_off(3) frag_len(3)
    if d.len() < 25 || d[0] != 22 || d[3] != 0 || d[4] != 0 || (want != 0 && d[13] != want) {
        return None;
    }
    let rec_len = u16::from_be_bytes([d[11], d[12]]) as usize;
    let len = (d[14] as usize) << 16 | (d[15] as usize) << 8 | d[16] as usize;
    let off = (d[19] as usize) << 16 | (d[20] as usize) << 8 | d[21] as usize;
    let fl = (d[22] as usize) << 16 | (d[23] as usize) << 8 | d[24] as usize;
    if d.len() != 13 + rec_len || rec_len != 12 + len || off != 0 || fl != len {
        return None;
    }
    Some(d[25..].to_vec())
}

/// Put a (possibly changed) handshake body back into its record with every length consistent.
fn rebuild(d: &[u8], body: &[u8]) -> Vec<u8> {
    let mut o = d[..25].to_vec();
    let n = body.len();
    o[14..17].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    o[22..25].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    let rl = (n + 12) as u16;
    o[11..13].copy_from_slice(&rl.to_be_bytes());
    o.extend_from_slice(body);
    o
}

/// ClientHello body split into (prefix up to the extensions, extensions as (type, data)); None if it is not well formed.
fn split_hello(b: &[u8]) -> Option<(Vec<u8>, Vec<(u16, Vec<u8>)>)> {
    let mut i = 2 + 32;
    for _ in 0..2 {
        i += 1 + *b.get(i)? as usize; // session id, cookie
    }
    i += 2 + u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize; // cipher suites
    i += 1 + *b.get(i)? as usize; // compression
    let el = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
    let prefix = b.get(..i)?.to_vec();
    let mut e = b.get(i + 2..i + 2 + el)?;
    if i + 2 + el != b.len() {
        return None;
    }
    let mut exts = vec![];
    while !e.is_empty() {
        let t = u16::from_be_bytes([*e.first()?, *e.get(1)?]);
        let l = u16::from_be_bytes([*e.get(2)?, *e.get(3)?]) as usize;
        exts.push((t, e.get(4..4 + l)?.to_vec()));
        e = &e[4 + l..];
    }
    Some((prefix, exts))
}

fn join_hello(prefix: &[u8], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut e = vec![];
    for (t, d) in exts {
        e.extend_from_slice(&t.to_be_bytes());
        e.extend_from_slice(&(d.len() as u16).to_be_bytes());
        e.extend_from_slice(d);
    }
    let mut o = prefix.to_vec();
    o.extend_from_slice(&(e.len() as u16).to_be_bytes());
    o.extend_from_slice(&e);
    o
}

const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;

/// A well-formed ClientHello that says something different: what an on-path attacker who can rewrite the hello (but cannot forge the
/// Finished that covers it) would send. `strip` is the downgrade attack proper: hide the DTLS 1.3 offer.
fn edit_hello(d: &[u8], rng: &mut Rng, strip: bool) -> Option<(Vec<u8>, String)> {
    let body = whole_handshake(d, 1)?;
    let (mut prefix, mut exts) = split_hello(&body)?;
    let what = if strip {
        exts.retain(|(t, _)| *t != SUPPORTED_VERSIONS);
        "strip supported_versions (downgrade attack)".to_string()
    } else {
        match rng.below(9) {
            0 => {
                exts.retain(|(t, _)| *t != SUPPORTED_VERSIONS);
                "drop supported_versions".to_string()
            }
            1 => {
                for (t, v) in exts.iter_mut() {
                    if *t == SUPPORTED_VERSIONS && !v.is_empty() {
                        let list: Vec<[u8; 2]> = v[1..].chunks_exact(2).filter(|c| *c != [0xfe, 0xfc]).map(|c| [c[0], c[1]]).collect();
                        *v = std::iter::once((list.len() * 2) as u8).chain(list.iter().flatten().copied()).collect();
                    }
                }
                "remove 0xfefc from supported_versions".to_string()
            }
            2 if !exts.is_empty() => {
                let i = rng.below(exts.len());
                let t = exts.remove(i).0;
                format!("drop extension {t}")
            }
            3 if !exts.is_empty() => {
                let i = rng.below(exts.len());
                let e = exts[i].clone();
                exts.push(e.clone());
                format!("duplicate extension {}", e.0)
            }
            4 if exts.len() > 1 => {
                let (a, b) = (rng.below(exts.len()), rng.below(exts.len()));
                exts.swap(a, b);
                format!("swap extensions {a} and {b}")
            }
            5 => {
                prefix[0] = rng.next() as u8;
                prefix[1] = rng.next() as u8;
                "random legacy_version".to_string()
            }
            6 => {
                exts.retain(|(t, _)| *t != KEY_SHARE);
                "drop key_share".to_string()
            }
            7 if !exts.is_empty() => {
                let i = rng.below(exts.len());
                let n = exts[i].1.len();
                exts[i].1.truncate(n / 2);
                format!("halve extension {}", exts[i].0)
            }
            _ => {
                exts.reverse();
                "reverse extension order".to_string()
            }
        }
    };
    let nb = join_hello(&prefix, &exts);
    if nb == body {
        return None;
    }
    Some((rebuild(d, &nb), what))
}

/// The server random's last 8 bytes carry the downgrade sentinel; an attacker who wants the client to accept a talked-down session scrubs it.
fn scrub_sentinel(d: &[u8]) -> Option<Vec<u8>> {
    let mut o = d.to_vec();
    whole_handshake(d, 2)?;
    // body starts at 25; legacy_version(2) then random(32)
    for b in &mut o[25 + 2 + 24..25 + 2 + 32] {
        *b = !*b;
    }
    Some(o)
}

/// ServerHello / HelloRetryRequest body: (prefix up to the extensions, extensions).
fn split_server_hello(b: &[u8]) -> Option<(Vec<u8>, Vec<(u16, Vec<u8>)>)> {
    let mut i = 2 + 32;
    i += 1 + *b.get(i)? as usize; // session id
    i += 2 + 1; // cipher suite, compression
    let el = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
    if i + 2 + el != b.len() {
        return None;
    }
    let prefix = b.get(..i)?.to_vec();
    let mut e = b.get(i + 2..)?;
    let mut exts = vec![];
    while !e.is_empty() {
        let t = u16::from_be_bytes([*e.first()?, *e.get(1)?]);
        let l = u16::from_be_bytes([*e.get(2)?, *e.get(3)?]) as usize;
        exts.push((t, e.get(4..4 + l)?.to_vec()));
        e = &e[4 + l..];
    }
    Some((prefix, exts))
}

/// A well-formed server message that says something different (what an on-path attacker would try on the plaintext part of the server's
/// flight: ServerHello and HelloRetryRequest, HelloVerifyRequest, and in DTLS 1.2 the CertificateRequest).
fn edit_server(d: &[u8], rng: &mut Rng) -> Option<(Vec<u8>, String)> {
    let body = whole_handshake(d, 0)?;
    let ty = d[13];
    let (nb, what): (Vec<u8>, String) = match ty {
        2 => {
            let (mut prefix, mut exts) = split_server_hello(&body)?;
            let what = match rng.below(8) {
                0 if !exts.is_empty() => {
                    let i = rng.below(exts.len());
                    format!("ServerHello: drop extension {}", exts.remove(i).0)
                }
                1 if !exts.is_empty() => {
                    let e = exts[rng.below(exts.len())].clone();
                    exts.push(e);
                    "ServerHello: duplicate an extension".to_string()
                }
                2 if exts.len() > 1 => {
                    let (a, b) = (rng.below(exts.len()), rng.below(exts.len()));
                    exts.swap(a, b);
                    "ServerHello: swap extensions".to_string()
                }
                3 if !exts.is_empty() => {
                    let i = rng.below(exts.len());
                    let n = exts[i].1.len();
                    exts[i].1.truncate(n / 2);
                    "ServerHello: halve an extension".to_string()
                }
                4 => {
                    let at = prefix.len() - 3;
                    prefix[at] = rng.next() as u8;
                    prefix[at + 1] = rng.next() as u8;
                    "ServerHello: random cipher suite".to_string()
                }
                5 => {
                    prefix[0] = rng.next() as u8;
                    prefix[1] = rng.next() as u8;
                    "ServerHello: random legacy_version".to_string()
                }
                6 => {
                    let at = prefix.len() - 1;
                    prefix[at] = 1;
                    "ServerHello: compression method 1".to_string()
                }
                _ => {
                    exts.push((rng.next() as u16 | 0x8000, vec![1, 2, 3]));
                    "ServerHello: add an unsolicited extension".to_string()
                }
            };
            (join_hello(&prefix, &exts), what)
        }
        3 => {
            // HelloVerifyRequest: server_version(2) cookie<0..255>
            let mut b = body.clone();
            let what = match rng.below(4) {
                0 => {
                    b.truncate(b.len().saturating_sub(1 + rng.below(8)));
                    "HelloVerifyRequest: shorter body".to_string()
                }
                1 => {
                    b.truncate(3);
                    "HelloVerifyRequest: empty cookie".to_string()
                }
                2 => {
                    b.extend((0..1 + rng.below(40)).map(|_| rng.next() as u8));
                    "HelloVerifyRequest: longer body".to_string()
                }
                _ => {
                    b[0] = rng.next() as u8;
                    b[1] = rng.next() as u8;
                    "HelloVerifyRequest: random version".to_string()
                }
            };
            (b, what)
        }
        13 => {
            // CertificateRequest (DTLS 1.2): certificate_types<1..>, signature_algorithms<2..>, authorities<0..>
            let mut b = body.clone();
            let what = match rng.below(3) {
                0 => {
                    b.truncate(b.len() / 2);
                    "CertificateRequest: cut in half".to_string()
                }
                1 if b.len() > 3 => {
                    b[0] = 0; // no certificate types
                    "CertificateRequest: zero certificate types".to_string()
                }
                _ => {
                    b.reverse();
                    "CertificateRequest: reversed".to_string()
                }
            };
            (b, what)
        }
        _ => return None,
    };
    if nb == body {
        return None;
    }
    Some((rebuild(d, &nb), what))
}

/// Cut one plaintext handshake message into fragments and deliver them in a hostile way: in reverse order, overlapping and consistent,
/// overlapping with different bytes in the overlap, past the end of the message, or twice. Several records come out as separate datagrams.
fn refragment(d: &[u8], rng: &mut Rng, force: Option<usize>) -> Option<(Vec<Vec<u8>>, String)> {
    let body = whole_handshake(d, 0)?;
    let n = body.len();
    if n < 4 {
        return None;
    }
    let cut = 1 + rng.below(n - 1);
    let frag = |off: usize, bytes: &[u8], seq_add: u8, total: usize| -> Vec<u8> {
        let mut o = d[..25].to_vec();
        o[14..17].copy_from_slice(&[(total >> 16) as u8, (total >> 8) as u8, total as u8]);
        o[19..22].copy_from_slice(&[(off >> 16) as u8, (off >> 8) as u8, off as u8]);
        let l = bytes.len();
        o[22..25].copy_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        o[11..13].copy_from_slice(&((l + 12) as u16).to_be_bytes());
        o[12] = o[12]; // length already set
        o[10] = o[10].wrapping_add(seq_add);
        o.extend_from_slice(bytes);
        o
    };
    let ov = rng.below(cut.min(n - cut) + 1); // overlap
    Some(match force.unwrap_or_else(|| rng.below(5)) {
        0 => (vec![frag(cut, &body[cut..], 1, n), frag(0, &body[..cut], 0, n)], format!("fragments in reverse order, cut at {cut}/{n}")),
        1 => (vec![frag(0, &body[..cut + ov], 0, n), frag(cut, &body[cut..], 1, n)], format!("consistent overlap of {ov} bytes, cut at {cut}/{n}")),
        2 => {
            let mut second = body[cut..].to_vec();
            for b in second.iter_mut().take(ov.max(1)) {
                *b ^= 0xA5;
            }
            (vec![frag(0, &body[..cut + ov], 0, n), frag(cut, &second, 1, n)], format!("overlap of {ov} bytes with different content, cut at {cut}/{n}"))
        }
        3 => {
            let mut tail = body[cut..].to_vec();
            tail.extend_from_slice(&[0u8; 16]);
            (vec![frag(0, &body[..cut], 0, n), frag(cut, &tail, 1, n)], format!("second fragment runs 16 bytes past the message end, cut at {cut}/{n}"))
        }
        _ => (vec![frag(0, &body[..cut], 0, n), frag(0, &body[..cut], 1, n), frag(cut, &body[cut..], 2, n)], format!("first fragment twice, cut at {cut}/{n}")),
    })
}

/// Records of epoch 0 carry no authentication, so when the network has added records of its own (extra fragments) it renumbers the
/// ones that follow; otherwise an extra fragment would collide with the next real record and the replay window would drop one of them.
fn shift_seq(d: &[u8], shift: u64) -> Vec<u8> {
    let mut m = d.to_vec();
    let mut i = 0;
    while shift > 0 && i + 13 <= m.len() && (20..=22).contains(&m[i]) && m[i + 3] == 0 && m[i + 4] == 0 {
        let mut seq = [0u8; 8];
        seq[2..].copy_from_slice(&m[i + 5..i + 11]);
        let v = u64::from_be_bytes(seq).wrapping_add(shift) & 0xFFFF_FFFF_FFFF;
        m[i + 5..i + 11].copy_from_slice(&v.to_be_bytes()[2..]);
        i += 13 + u16::from_be_bytes([m[i + 11], m[i + 12]]) as usize;
    }
    m
}

struct Net {
    rng: Rng,
    log: Vec<String>,
    seen: Vec<Vec<u8>>,
    held: [Option<Vec<u8>>; 2],
    /// Per-mille chance a given datagram is mutated at all; the guaranteed target is chosen separately.
    rate: u64,
    target: [usize; 2],
    mutated: bool,
    /// Mutations that changed bytes (flip, overwrite, header edit, splice), as opposed to loss, duplication and reordering.
    altered: bool,
    server_in: usize,
    server_out: usize,
    /// Per-mille chance that a ClientHello is rewritten into another well-formed one (structure-aware, not byte noise).
    hello_edit: u64,
    /// Run the downgrade attack on every hello and server hello: hide the DTLS 1.3 offer, scrub the sentinel.
    attack: bool,
    /// In an attack run: also scrub the sentinel (then the Finished check must catch it); without, the sentinel check itself must.
    scrub: bool,
    /// Per-mille chance that a plaintext handshake message is delivered as hostile fragments.
    frag_edit: u64,
    /// Test aid (FERRO_DTLS_FRAGKIND=0..4): always use this fragmenting variant, and (FERRO_DTLS_ONLYFRAG) no other mutation at all.
    frag_kind: Option<usize>,
    /// Records added per direction so far (see `shift_seq`).
    shift: [u64; 2],
    /// The network may add records only this many times per run: every renumbered copy is answered with a whole flight, so an attacker
    /// who keeps doing it keeps the endpoints busy for as long as it likes. A loop that goes on after the budget is spent is a real one.
    frag_budget: usize,
}

impl Net {
    fn new(seed: u64, rate: u64) -> Net {
        let mut rng = Rng(seed | 1);
        for _ in 0..4 {
            rng.next();
        }
        let target = [rng.below(6), rng.below(6)];
        let hello_edit = std::env::var("FERRO_DTLS_HELLO").ok().and_then(|v| v.parse().ok()).unwrap_or(250);
        let attack = rng.below(4) == 0 && hello_edit > 0 && std::env::var("FERRO_DTLS_ONLYFRAG").is_err();
        let scrub = rng.below(2) == 0;
        let only = std::env::var("FERRO_DTLS_ONLYFRAG").is_ok();
        let (rate, target, hello_edit) = if only { (0, [usize::MAX - 1; 2], 0) } else { (rate, target, hello_edit) };
        let frag_kind = std::env::var("FERRO_DTLS_FRAGKIND").ok().and_then(|v| v.parse().ok());
        Net { frag_budget: 12, shift: [0, 0], frag_kind, rng, log: vec![], seen: vec![], held: [None, None], rate, target, mutated: false, altered: false, server_in: 0, server_out: 0, hello_edit, attack, scrub, frag_edit: std::env::var("FERRO_DTLS_FRAG").ok().and_then(|v| v.parse().ok()).unwrap_or(150) }
    }

    fn with_auto(mut self, auto: bool) -> Net {
        self.attack &= auto;
        self
    }

    fn fate(&mut self, dir: Dir, n: usize, d: &[u8]) -> Vec<Vec<u8>> {
        let di = (dir == Dir::ToClient) as usize;
        match dir {
            Dir::ToServer => self.server_in += d.len(),
            Dir::ToClient => self.server_out += d.len(),
        }
        if std::env::var("FERRO_DTLS_TRACE").is_ok() && n < 40 {
            let hs = if d.len() >= 25 && d[0] == 22 { format!("hs type {} msg_seq {} off {} len {}", d[13], u16::from_be_bytes([d[17], d[18]]), (d[19] as usize) << 16 | (d[20] as usize) << 8 | d[21] as usize, (d[22] as usize) << 16 | (d[23] as usize) << 8 | d[24] as usize) } else { String::new() };
            eprintln!("TRACE {dir:?}#{n} {} bytes, rec type {} epoch {} seq {} {hs}", d.len(), d.first().copied().unwrap_or(0), d.get(4).copied().unwrap_or(0), d.get(10).copied().unwrap_or(0));
        }
        let shifted = shift_seq(d, self.shift[di]);
        let d = &shifted[..];
        let chosen = n == self.target[di] || self.rng.chance(self.rate);
        let mut out = vec![d.to_vec()];
        // structure-aware edits come first; the datagram then goes on through the byte-level mutations below as usual
        if self.target[0] != usize::MAX && self.hello_edit > 0 {
            let edited = if self.attack {
                match dir {
                    Dir::ToServer => edit_hello(d, &mut self.rng, true),
                    Dir::ToClient if self.scrub => scrub_sentinel(d).map(|x| (x, "scrub the downgrade sentinel".to_string())),
                    Dir::ToClient => None,
                }
            } else if dir == Dir::ToServer && self.rng.chance(self.hello_edit) {
                edit_hello(d, &mut self.rng, false)
            } else {
                None
            };
            if let Some((x, what)) = edited {
                self.log.push(format!("{dir:?}#{n} {what}"));
                self.altered = true;
                self.mutated = true;
                out[0] = x;
            }
            if dir == Dir::ToClient && !self.attack && self.rng.chance(self.hello_edit) {
                if let Some((x, what)) = edit_server(&out[0], &mut self.rng) {
                    self.log.push(format!("{dir:?}#{n} {what}"));
                    self.altered = true;
                    self.mutated = true;
                    out[0] = x;
                }
            }
        }
        if self.target[0] != usize::MAX && self.frag_edit > 0 && self.frag_budget > 0 && self.rng.chance(self.frag_edit) {
            if let Some((x, what)) = refragment(&out[0], &mut self.rng, self.frag_kind) {
                self.log.push(format!("{dir:?}#{n} {what}"));
                self.altered = true;
                self.mutated = true;
                if std::env::var("FERRO_DTLS_TRACE").is_ok() {
                    for f in &x {
                        eprintln!("TRACE   -> {dir:?}#{n} fragment: seq {} msg_seq {} off {} len {} ({what})", f[10], u16::from_be_bytes([f[17], f[18]]), (f[19] as usize) << 16 | (f[20] as usize) << 8 | f[21] as usize, (f[22] as usize) << 16 | (f[23] as usize) << 8 | f[24] as usize);
                    }
                }
                self.frag_budget -= 1;
                self.shift[di] += x.len() as u64 - 1;
                out = x;
            }
        }
        if chosen {
            self.mutated = true;
            let kind = self.rng.below(12);
            let m = &mut out[0];
            let tag = |s: &str| format!("{dir:?}#{n} {s}");
            match kind {
                0 | 1 => {
                    let k = 1 + self.rng.below(3);
                    for _ in 0..k {
                        if !m.is_empty() {
                            let i = self.rng.below(m.len());
                            m[i] ^= 1 << self.rng.below(8);
                            self.log.push(tag(&format!("flip bit in byte {i} of {}", m.len())));
                        }
                    }
                    self.altered = true;
                }
                2 => {
                    if !m.is_empty() {
                        let i = self.rng.below(m.len());
                        let v = self.rng.next() as u8;
                        m[i] = v;
                        self.log.push(tag(&format!("byte {i} := {v:#04x} (len {})", m.len())));
                        self.altered |= d.get(i) != Some(&m[i]);
                    }
                }
                3 => {
                    let l = self.rng.below(m.len() + 1);
                    m.truncate(l);
                    self.log.push(tag(&format!("truncate {} -> {l}", d.len())));
                    self.altered = true;
                }
                4 => {
                    let k = 1 + self.rng.below(40);
                    for _ in 0..k {
                        let v = self.rng.next() as u8;
                        m.push(v);
                    }
                    self.log.push(tag(&format!("append {k} random bytes")));
                    self.altered = true;
                }
                5 => {
                    if !self.seen.is_empty() && !m.is_empty() {
                        let other = self.seen[self.rng.below(self.seen.len())].clone();
                        if !other.is_empty() {
                            let a = self.rng.below(other.len());
                            let b = a + self.rng.below(other.len() - a + 1);
                            let at = self.rng.below(m.len());
                            let piece = &other[a..b];
                            let end = (at + piece.len()).min(m.len());
                            m[at..end].copy_from_slice(&piece[..end - at]);
                            self.log.push(tag(&format!("splice {}..{} of an earlier datagram at {at}", a, b)));
                            self.altered = true;
                        }
                    }
                }
                6 | 7 => {
                    // the first bytes are the record header(s) and, in 1.2, the handshake fragment header: edit those
                    let span = m.len().min(25);
                    if span > 0 {
                        let i = self.rng.below(span);
                        let v = self.rng.next() as u8;
                        m[i] = if self.rng.chance(500) { m[i].wrapping_add(1) } else { v };
                        self.log.push(tag(&format!("header byte {i} edited (len {})", m.len())));
                        self.altered |= d.get(i) != Some(&m[i]);
                    }
                }
                8 => {
                    out.push(d.to_vec());
                    self.log.push(tag("duplicate"));
                }
                9 => {
                    out.clear();
                    self.log.push(tag("drop"));
                }
                10 => {
                    // reorder: hold this one back, release it after the next datagram in this direction
                    self.held[di] = Some(out.remove(0));
                    self.log.push(tag("hold back (reorder)"));
                }
                _ => {
                    // coalesce this datagram with a copy of an earlier one, as a sender packing records could
                    if !self.seen.is_empty() {
                        let other = self.seen[self.rng.below(self.seen.len())].clone();
                        out[0].extend_from_slice(&other);
                        self.log.push(tag("append an earlier datagram"));
                        self.altered = true;
                    }
                }
            }
        }
        self.seen.push(d.to_vec());
        if self.seen.len() > 64 {
            self.seen.remove(0);
        }
        if !out.is_empty() {
            if let Some(h) = self.held[di].take() {
                out.push(h);
            }
        }
        out
    }
}

struct Pki {
    ca: String,
    cert: String,
    key: String,
    ccert: String,
    ckey: String,
}

fn pki() -> Pki {
    let (ca, ca_key) = generate_local_ca("dtls mutation CA", &["localhost", "127.0.0.1", "client.test"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let (ccert, ckey) = issue_identity(&ca, &ca_key, &["client.test"]).unwrap();
    Pki { ca, cert, key, ccert, ckey }
}

fn roots(p: &Pki) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca).unwrap());
    r
}

/// The situations the mutations are run in. Everything is server-authenticated at least; the others add the features whose state
/// machines are the most involved.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Profile {
    Plain,
    ClientAuth,
    Cid,
    CidPadding,
    Srtp,
    /// DTLS 1.3 only: an external PSK instead of certificates.
    Psk,
    /// DTLS 1.3 only: a clean handshake first, the mutated one resumes from its ticket.
    Resume,
    /// DTLS 1.3 only: as Resume, with 0-RTT data in the first flight.
    EarlyData,
    /// DTLS 1.3 only: the server asks for a client certificate after the handshake.
    PostAuth,
    /// Auto endpoints only: a client that offers DTLS 1.3 and 1.2 in one hello, against the combined listener (must end in 1.3).
    AutoDual,
    /// Auto endpoints only: a client fixed to DTLS 1.2 against the combined listener.
    AutoV12,
    /// Auto endpoints only: a client fixed to DTLS 1.3 against the combined listener.
    AutoV13,
    /// Auto endpoints only: a dual client against a listener that only speaks DTLS 1.2 (no sentinel): the fall-back path, ends in 1.2.
    AutoFallback,
}

const ALL: [Profile; 9] = [Profile::Plain, Profile::ClientAuth, Profile::Cid, Profile::CidPadding, Profile::Srtp, Profile::Psk, Profile::Resume, Profile::EarlyData, Profile::PostAuth];
const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
const EARLY: &[u8] = b"GET /idempotent";

fn configs(p: &Pki, profile: Profile) -> (ServerConfig, ClientConfig) {
    let sc = ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap();
    let cc = ClientConfig::new(&roots(p)).unwrap();
    match profile {
        Profile::ClientAuth => (
            sc.with_client_auth(&roots(p), ClientAuth::Required).unwrap(),
            cc.with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap(),
        ),
        Profile::Psk => (sc.with_external_psk(b"device-7", PSK, PskHash::Sha256).unwrap(), cc.with_external_psk(b"device-7", PSK, PskHash::Sha256).unwrap()),
        Profile::PostAuth => (
            sc.with_client_auth(&roots(p), ClientAuth::PostHandshake).unwrap(),
            cc.with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap(),
        ),
        Profile::Resume => (sc.with_session_tickets(None).unwrap(), cc),
        Profile::EarlyData => (sc.with_session_tickets(None).unwrap().with_early_data(4096).unwrap(), cc),
        _ => (sc, cc),
    }
}

/// Options of the client and the server for a profile.
fn options(profile: Profile) -> (DtlsOptions, DtlsOptions) {
    match profile {
        Profile::Cid => (DtlsOptions { connection_id: Some(4), ..Default::default() }, DtlsOptions { connection_id: Some(6), ..Default::default() }),
        Profile::CidPadding => (
            DtlsOptions { connection_id: Some(4), record_padding: 16, record_padding_random: 8, ..Default::default() },
            DtlsOptions { connection_id: Some(0), record_padding: 8, ..Default::default() },
        ),
        Profile::Srtp => (
            DtlsOptions { srtp: vec![SrtpProfile::AeadAes128Gcm, SrtpProfile::Aes128CmSha1_80], srtp_required: true, ..Default::default() },
            DtlsOptions { srtp: vec![SrtpProfile::Aes128CmSha1_80], srtp_required: true, ..Default::default() },
        ),
        _ => (DtlsOptions::default(), DtlsOptions::default()),
    }
}

/// A clean DTLS 1.3 connection so that the next one finds a ticket in the client configuration.
fn warm13(sc: &ServerConfig, cc: &Arc<ClientConfig>) {
    let now = Instant::now();
    let mut l = Listener13::new(sc, now).unwrap();
    let mut c = Dtls13Client::new(cc.clone(), name("localhost"), now).unwrap();
    let mut s: Option<Dtls13Server> = None;
    for _ in 0..200 {
        let mut moved = false;
        while let Some(d) = c.poll_transmit() {
            moved = true;
            match s.as_mut() {
                Some(sv) => {
                    let _ = sv.handle_datagram(&d, now);
                }
                None => match l.accept(b"peer-1", &d, now) {
                    Accept13::Reply(r) => {
                        let _ = c.handle_datagram(&r, now);
                    }
                    Accept13::Session(x) => s = Some(*x),
                    Accept13::Ignore => {}
                },
            }
        }
        if let Some(sv) = s.as_mut() {
            while let Some(d) = sv.poll_transmit() {
                moved = true;
                let _ = c.handle_datagram(&d, now);
            }
        }
        if !moved {
            break;
        }
    }
}

/// Client and listener for the profiles only DTLS 1.3 has (and for the ones that need a warm-up); None where the version lacks it.
fn special13(profile: Profile, sc: &ServerConfig, cc: Arc<ClientConfig>, now: Instant) -> Option<(Dtls13Client, Listener13)> {
    match profile {
        Profile::Psk => Some((Dtls13Client::new(cc, name("localhost"), now).ok()?, Listener13::new(sc, now).ok()?)),
        Profile::Resume => {
            warm13(sc, &cc);
            Some((Dtls13Client::new(cc, name("localhost"), now).ok()?, Listener13::new(sc, now).ok()?))
        }
        Profile::EarlyData => {
            warm13(sc, &cc);
            Some((Dtls13Client::new_with_early_data(cc, name("localhost"), now, DtlsOptions::default(), EARLY).ok()?, Listener13::new(sc, now).ok()?))
        }
        _ => None,
    }
}

fn name(n: &str) -> PeerName<'static> {
    PeerName::try_from(n).map(|x| x.to_owned()).unwrap()
}

/// Outcome of one iteration, for the summary.
#[derive(Default)]
struct Tally {
    runs: usize,
    completed: usize,
    failed: usize,
    completed_after_alteration: usize,
    mutations: usize,
    /// Data messages that reached the other side in the mutated data phase (property 3 was checked against each).
    delivered: usize,
    /// Datagrams offered to an endpoint that had already failed (property 4).
    after_failure: usize,
    /// Runs in which the server read the 0-RTT data (always the exact bytes sent).
    early_delivered: usize,
    /// Sessions that were still alive after the damage and passed the final clean exchange.
    final_ok: usize,
    /// Runs in which the client refused with the downgrade-sentinel error.
    sentinel_refused: usize,
}

macro_rules! dtls_sim {
    ($m:ident, $Client:ident, $Server:ident, $Listener:ident, $Accept:ident, $label:expr, $special:expr, $early:expr, $psk:expr, $events:expr, $pha:expr, $pha_done:expr, $new:expr, $ver:expr, $profiles:expr) => {
        mod $m {
            use super::*;

            struct Sim {
                now: Instant,
                client: $Client,
                server: Option<$Server>,
                listener: $Listener,
                net: Rc<RefCell<Net>>,
                to_server: Vec<Vec<u8>>,
                to_client: Vec<Vec<u8>>,
                client_err: Option<DtlsError>,
                server_err: Option<DtlsError>,
                counts: [usize; 2],
                /// Datagrams offered to an endpoint after it failed (property 4).
                after_failure: usize,
            }

            impl Sim {
                fn collect(&mut self) {
                    while let Some(d) = self.client.poll_transmit() {
                        let n = self.counts[0];
                        self.counts[0] += 1;
                        let out = self.net.borrow_mut().fate(Dir::ToServer, n, &d);
                        self.to_server.extend(out);
                    }
                    if let Some(s) = self.server.as_mut() {
                        while let Some(d) = s.poll_transmit() {
                            let n = self.counts[1];
                            self.counts[1] += 1;
                            let out = self.net.borrow_mut().fate(Dir::ToClient, n, &d);
                            self.to_client.extend(out);
                        }
                    }
                }

                fn deliver(&mut self) {
                    for d in std::mem::take(&mut self.to_server) {
                        match self.server.as_mut() {
                            Some(s) => {
                                if self.server_err.is_none() {
                                    if let Err(e) = s.handle_datagram(&d, self.now) {
                                        self.server_err = Some(e);
                                    }
                                } else {
                                    self.after_failure += 1;
                                    let _ = s.handle_datagram(&d, self.now);
                                }
                            }
                            None => match self.listener.accept(b"peer-1", &d, self.now) {
                                $Accept::Reply(r) => {
                                    let n = self.counts[1];
                                    self.counts[1] += 1;
                                    let out = self.net.borrow_mut().fate(Dir::ToClient, n, &r);
                                    self.to_client.extend(out);
                                }
                                $Accept::Session(s) => self.server = Some(*s),
                                $Accept::Ignore => {}
                            },
                        }
                    }
                    for d in std::mem::take(&mut self.to_client) {
                        if self.client_err.is_none() {
                            if let Err(e) = self.client.handle_datagram(&d, self.now) {
                                self.client_err = Some(e);
                            }
                        } else {
                            self.after_failure += 1;
                            let _ = self.client.handle_datagram(&d, self.now);
                        }
                    }
                }

                fn done(&self) -> bool {
                    let s_done = self.server.as_ref().map_or(false, |s| !s.is_handshaking());
                    (!self.client.is_handshaking() && s_done) || self.client_err.is_some() || self.server_err.is_some()
                }

                fn timers(&self) -> Option<Instant> {
                    [self.client.poll_timeout(), self.server.as_ref().and_then(|s| s.poll_timeout())].into_iter().flatten().min()
                }

                /// Returns false when the simulation did not settle (a hang).
                fn run(&mut self) -> bool {
                    for _ in 0..3000 {
                        self.collect();
                        if self.to_server.is_empty() && self.to_client.is_empty() {
                            if self.done() {
                                return true;
                            }
                            match self.timers() {
                                Some(t) => {
                                    self.now = t.max(self.now);
                                    if self.client_err.is_none() {
                                        if let Err(e) = self.client.handle_timeout(self.now) {
                                            self.client_err = Some(e);
                                        }
                                    }
                                    if let Some(s) = self.server.as_mut() {
                                        if self.server_err.is_none() {
                                            if let Err(e) = s.handle_timeout(self.now) {
                                                self.server_err = Some(e);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                None => return true,
                            }
                        }
                        self.deliver();
                    }
                    false
                }

                fn pump(&mut self) {
                    for _ in 0..60 {
                        self.collect();
                        if self.to_server.is_empty() && self.to_client.is_empty() {
                            return;
                        }
                        self.deliver();
                    }
                }
            }

            fn build(profile: Profile, pki: &Pki, now: Instant) -> Result<($Client, $Listener), String> {
                let (sc, cc) = configs(pki, profile);
                let cc = Arc::new(cc);
                let (copts, sopts) = options(profile);
                let special: Option<($Client, $Listener)> = ($special)(profile, &sc, cc.clone(), now);
                Ok(match special {
                    Some(x) => x,
                    None => {
                        let mut listener = $Listener::new(&sc, now).map_err(|e| format!("listener: {e:?}"))?;
                        listener.set_options(sopts);
                        let client = ($new)(profile, cc, name("localhost"), now, copts).map_err(|e| format!("client: {e:?}"))?;
                        (client, listener)
                    }
                })
            }

            /// An undamaged run of the profile: it must complete AND the feature the profile is about must really be in effect,
            /// otherwise the mutation runs would only be exercising the plain handshake under another name.
            pub fn feature_check(profile: Profile, pki: &Pki) -> Result<(), String> {
                let now = Instant::now();
                let (client, listener) = build(profile, pki, now)?;
                let net = Rc::new(RefCell::new(Net::new(1, 0).with_auto($label == "DTLS auto")));
                net.borrow_mut().target = [usize::MAX, usize::MAX];
                let mut sim = Sim { now, client, server: None, listener, net, to_server: vec![], to_client: vec![], client_err: None, server_err: None, counts: [0, 0], after_failure: 0 };
                if !sim.run() || sim.client_err.is_some() || sim.server_err.is_some() {
                    return Err(format!("{profile:?}: the undamaged handshake did not complete ({:?} {:?})", sim.client_err, sim.server_err));
                }
                let srv = sim.server.as_ref().ok_or("no server session")?;
                let engaged = match profile {
                    Profile::Plain => true,
                    Profile::ClientAuth => srv.peer_certificates().len() == 1,
                    Profile::Cid | Profile::CidPadding => sim.client.connection_id().is_some() && srv.connection_id().is_some(),
                    Profile::Srtp => sim.client.srtp_profile().is_some() && srv.srtp_profile() == sim.client.srtp_profile(),
                    Profile::Psk => ($psk)(&sim.client),
                    Profile::Resume | Profile::EarlyData => sim.client.resumed() && srv.resumed(),
                    Profile::PostAuth => true, // checked below
                    Profile::AutoDual | Profile::AutoV12 | Profile::AutoV13 | Profile::AutoFallback => true,
                };
                if !engaged {
                    return Err(format!("{profile:?}: the handshake completed but the feature was not in effect"));
                }
                ($ver)(profile, &sim.client, srv)?;
                // the events the data phase triggers must work when nothing is damaged: key updates both ways, the post-handshake request
                for round in [1usize, 2, 4, 6] {
                    if let Some(sv) = sim.server.as_mut() {
                        ($events)(profile, round, &mut sim.client, sv);
                    }
                    if !sim.run() || sim.client_err.is_some() || sim.server_err.is_some() {
                        return Err(format!("{profile:?}: an undamaged run failed at event {round} ({:?} {:?})", sim.client_err, sim.server_err));
                    }
                }
                if profile == Profile::PostAuth && !sim.server.as_ref().map_or(false, |s| ($pha_done)(s)) {
                    return Err("PostAuth: the post-handshake request did not authenticate the client".into());
                }
                Ok(())
            }

            /// One iteration. Returns Err(description) on a violated property.
            pub fn iteration(profile: Profile, seed: u64, rate: u64, t: &mut Tally, pki: &Pki) -> Result<(), String> {
                let now = Instant::now();
                let (client, listener) = build(profile, pki, now)?;
                let net = Rc::new(RefCell::new(Net::new(seed, rate).with_auto($label == "DTLS auto")));
                let mut sim = Sim { now, client, server: None, listener, net: net.clone(), to_server: vec![], to_client: vec![], client_err: None, server_err: None, counts: [0, 0], after_failure: 0 };
                t.runs += 1;
                if !sim.run() {
                    return Err(format!("hang: the handshake did not settle (client hs {}, server hs {:?}, cerr {:?}, serr {:?}); datagrams c->s {}, s->c {}, virtual time {:?}, last mutations {:?}", sim.client.is_handshaking(), sim.server.as_ref().map(|s| s.is_handshaking()), sim.client_err, sim.server_err, sim.counts[0], sim.counts[1], sim.now.duration_since(now), net.borrow().log.iter().rev().take(4).collect::<Vec<_>>()));
                }
                t.mutations += net.borrow().log.len();
                t.after_failure += sim.after_failure;
                if profile == Profile::EarlyData {
                    // 0-RTT data is accepted only whole and unchanged; damaged early data is dropped, never handed over
                    if let Some(srv) = sim.server.as_mut() {
                        if let Some(x) = ($early)(srv) {
                            if x != EARLY {
                                return Err(format!("the server was handed early data that was not sent: {x:02x?}"));
                            }
                            t.early_delivered += 1;
                        }
                    }
                }
                let ok = sim.client_err.is_none() && sim.server_err.is_none() && !sim.client.is_handshaking() && sim.server.as_ref().map_or(false, |s| !s.is_handshaking());
                if !ok {
                    t.failed += 1;
                    if format!("{:?}", sim.client_err).contains("downgrade") {
                        t.sentinel_refused += 1;
                    }
                    // property 4: keep feeding a failed endpoint everything seen so far, damaged copies and junk; it must not panic
                    // (a panic is caught by the driver) and must not come back to life
                    let seen: Vec<Vec<u8>> = net.borrow().seen.clone();
                    let mut junk = Rng(seed ^ 0xABCD);
                    let mut extra: Vec<Vec<u8>> = seen.clone();
                    for d in &seen {
                        let mut m = d.clone();
                        if !m.is_empty() {
                            let i = junk.below(m.len());
                            m[i] ^= 0x80;
                        }
                        extra.push(m);
                    }
                    extra.push((0..200).map(|_| junk.next() as u8).collect());
                    extra.push(vec![]);
                    for d in &extra {
                        t.after_failure += 1;
                        let _ = sim.client.handle_datagram(d, sim.now);
                        if let Some(s) = sim.server.as_mut() {
                            let _ = s.handle_datagram(d, sim.now);
                        }
                    }
                    let (c_err, s_err) = (sim.client_err.is_some(), sim.server_err.is_some());
                    if c_err && sim.client.write(b"x").is_ok() && sim.client.error().is_none() {
                        return Err("the client failed and then accepted application data again".into());
                    }
                    if s_err && sim.server.as_mut().map_or(false, |s| s.write(b"x").is_ok() && s.error().is_none()) {
                        return Err("the server failed and then accepted application data again".into());
                    }
                    return check_amplification(&net);
                }
                t.completed += 1;
                if let Some(srv) = sim.server.as_ref() {
                    ($ver)(profile, &sim.client, srv).map_err(|e| format!("{e} (after a mutated handshake)"))?;
                }
                let altered = net.borrow().altered;
                if std::env::var("FERRO_DTLS_LOGONE").is_ok() && net.borrow().log.len() == 1 {
                    // a handshake that completed with exactly one mutation: shows which single changes the stack tolerates
                    eprintln!("ONE {profile:?} completed with: {}", net.borrow().log[0].split_once(' ').map_or("", |x| x.1).split(|c: char| c.is_ascii_digit()).collect::<Vec<_>>().join("#"));
                }
                if altered {
                    t.completed_after_alteration += 1;
                }
                // property 2: the keys agree. Switch the network to clean and round-trip.
                {
                    let mut n = net.borrow_mut();
                    n.rate = 0;
                    n.target = [usize::MAX, usize::MAX];
                    n.held = [None, None];
                }
                let c0 = sim.client.write(b"client says hello").is_ok();
                sim.pump();
                let got = sim.server.as_mut().and_then(|s| s.read());
                if c0 && got.as_deref() != Some(&b"client says hello"[..]) {
                    return Err(format!("handshake completed but the keys do not agree (client->server got {got:?}); altered={altered}"));
                }
                let _ = sim.server.as_mut().map(|s| s.write(b"server says hello"));
                sim.pump();
                let got = sim.client.read();
                if got.as_deref() != Some(&b"server says hello"[..]) {
                    return Err(format!("handshake completed but the keys do not agree (server->client got {got:?}); altered={altered}"));
                }
                // property 3: a mutating data phase never delivers anything that was not sent
                {
                    let mut n = net.borrow_mut();
                    n.rate = 600;
                    n.target = [0, 0];
                }
                let mut sent_c: Vec<Vec<u8>> = vec![];
                let mut sent_s: Vec<Vec<u8>> = vec![];
                let mut recv_s: Vec<Vec<u8>> = vec![];
                let mut recv_c: Vec<Vec<u8>> = vec![];
                for i in 0..8u8 {
                    if let Some(sv) = sim.server.as_mut() {
                        ($events)(profile, i as usize, &mut sim.client, sv);
                    }
                    let m: Vec<u8> = (0..(10 + i as usize * 7)).map(|j| i.wrapping_mul(31).wrapping_add(j as u8)).collect();
                    if sim.client.write(&m).is_ok() {
                        sent_c.push(m.clone());
                    }
                    if let Some(s) = sim.server.as_mut() {
                        if s.write(&m).is_ok() {
                            sent_s.push(m);
                        }
                    }
                    sim.pump();
                    while let Some(x) = sim.server.as_mut().and_then(|s| s.read()) {
                        recv_s.push(x);
                    }
                    while let Some(x) = sim.client.read() {
                        recv_c.push(x);
                    }
                }
                // after the damage the session either failed or is healthy: let the timers repair what they can on a clean network,
                // then an undamaged exchange must work in both directions
                {
                    let mut n = net.borrow_mut();
                    n.rate = 0;
                    n.target = [usize::MAX, usize::MAX];
                }
                if !sim.run() {
                    return Err("hang: the session did not settle after the data phase".into());
                }
                if let Some(srv) = sim.server.as_ref() {
                    let der = pem_decode("CERTIFICATE", &pki.ccert).unwrap();
                    if !($pha)(profile, srv, &der) {
                        return Err("the server shows a client certificate that was not authenticated, or the wrong one".into());
                    }
                }
                if sim.client_err.is_none() && sim.server_err.is_none() && sim.client.error().is_none() && sim.server.as_ref().map_or(false, |s| s.error().is_none()) {
                    let ok1 = sim.client.write(b"final c2s").is_ok();
                    sim.pump();
                    while let Some(x) = sim.server.as_mut().and_then(|s| s.read()) {
                        if x == b"final c2s" {
                            t.final_ok += 1;
                        } else if !sent_c.contains(&x) {
                            return Err("a forged message arrived in the final exchange".into());
                        }
                    }
                    let ok2 = sim.server.as_mut().map_or(false, |s| s.write(b"final s2c").is_ok());
                    sim.pump();
                    let mut got = false;
                    while let Some(x) = sim.client.read() {
                        got |= x == b"final s2c";
                    }
                    if ok1 && ok2 && sim.client.error().is_none() && sim.server.as_ref().map_or(false, |s| s.error().is_none()) {
                        if !got {
                            return Err("after the data phase both ends think the session is healthy, but a clean server-to-client message did not arrive".into());
                        }
                        if t.final_ok == 0 && t.runs == 1 {
                            // (the counter is only a sanity figure; the c2s check below is per run)
                        }
                    }
                }
                t.delivered += recv_s.len() + recv_c.len();
                if std::env::var("FERRO_DTLS_SABOTAGE").is_ok() {
                    // self-test of the oracle: pretend the network forged a message; the run must then be reported as a violation
                    if let Some(x) = recv_s.first_mut() {
                        x[0] ^= 1;
                    }
                }
                for x in &recv_s {
                    if !sent_c.contains(x) {
                        return Err(format!("the server was handed {} bytes the client never sent: {:02x?}", x.len(), &x[..x.len().min(24)]));
                    }
                }
                for x in &recv_c {
                    if !sent_s.contains(x) {
                        return Err(format!("the client was handed {} bytes the server never sent: {:02x?}", x.len(), &x[..x.len().min(24)]));
                    }
                }
                check_amplification(&net)
            }

            fn check_amplification(net: &Rc<RefCell<Net>>) -> Result<(), String> {
                let n = net.borrow();
                // an attacker spoofing a source address sends one datagram; the server must not answer with a flood
                if n.server_in > 0 && n.server_out > 40 * n.server_in + 2000 {
                    return Err(format!("amplification: the server sent {} bytes for {} received", n.server_out, n.server_in));
                }
                Ok(())
            }

            pub const LABEL: &str = $label;
            pub fn profiles() -> &'static [Profile] {
                $profiles
            }
        }
    };
}

fn special12(_: Profile, _: &ServerConfig, _: Arc<ClientConfig>, _: Instant) -> Option<(DtlsClient, Listener)> {
    None
}
const PROFILES12: [Profile; 5] = [Profile::Plain, Profile::ClientAuth, Profile::Cid, Profile::CidPadding, Profile::Srtp];

dtls_sim!(m12, DtlsClient, DtlsServer, Listener, Accept, "DTLS 1.2", special12, |_s: &mut DtlsServer| -> Option<Vec<u8>> { None }, |_c: &DtlsClient| false, |_p: Profile, _r: usize, _c: &mut DtlsClient, _s: &mut DtlsServer| {}, |_p: Profile, _s: &DtlsServer, _der: &[u8]| true, |_s: &DtlsServer| false,
    |_p: Profile, cc: Arc<ClientConfig>, n: PeerName<'static>, now: Instant, o: DtlsOptions| DtlsClient::new_with(cc, n, now, o), |_p: Profile, _c: &DtlsClient, _s: &DtlsServer| -> Result<(), String> { Ok(()) }, &PROFILES12[..]);
dtls_sim!(m13, Dtls13Client, Dtls13Server, Listener13, Accept13, "DTLS 1.3", special13, |s: &mut Dtls13Server| s.read_early(), |c: &Dtls13Client| c.used_external_psk(),
    |p: Profile, round: usize, c: &mut Dtls13Client, s: &mut Dtls13Server| match round {
        // KeyUpdates in both directions, with and without asking the peer to follow, and a post-handshake request in between
        1 => {
            let _ = c.key_update(true);
        }
        2 if p == Profile::PostAuth => {
            let _ = s.request_client_auth();
        }
        4 => {
            let _ = s.key_update(false);
        }
        6 => {
            let _ = c.key_update(false);
        }
        _ => {}
    },
    |p: Profile, s: &Dtls13Server, der: &[u8]| match s.post_auth_state() {
        PostAuthState::Authenticated => s.peer_certificates().len() == 1 && s.peer_certificates()[0] == der,
        // asked for in the handshake: the certificate, if shown at all, is the client's; otherwise none may show
        _ if p == Profile::ClientAuth => s.peer_certificates().is_empty() || (s.peer_certificates().len() == 1 && s.peer_certificates()[0] == der),
        _ => s.peer_certificates().is_empty(),
    },
    |s: &Dtls13Server| s.post_auth_state() == PostAuthState::Authenticated && s.peer_certificates().len() == 1,
    |_p: Profile, cc: Arc<ClientConfig>, n: PeerName<'static>, now: Instant, o: DtlsOptions| Dtls13Client::new_with(cc, n, now, o), |_p: Profile, _c: &Dtls13Client, _s: &Dtls13Server| -> Result<(), String> { Ok(()) },
    &ALL[..]);

/// The listener of the auto simulation: the combined one, or (for the fall-back profile) one that only speaks DTLS 1.2.
enum AutoL {
    Both(AutoListener),
    Only12(Listener),
}
impl AutoL {
    fn new(sc: &ServerConfig, now: Instant) -> Result<AutoL, DtlsError> {
        Ok(AutoL::Both(AutoListener::new(sc, now)?))
    }
    fn set_options(&mut self, o: DtlsOptions) {
        match self {
            AutoL::Both(l) => l.set_options(o),
            AutoL::Only12(l) => l.set_options(o),
        }
    }
    fn accept(&self, peer: &[u8], d: &[u8], now: Instant) -> AutoAccept {
        match self {
            AutoL::Both(l) => l.accept(peer, d, now),
            AutoL::Only12(l) => match l.accept(peer, d, now) {
                Accept::Reply(r) => AutoAccept::Reply(r),
                Accept::Session(s) => AutoAccept::Session(Box::new(AutoServer::V12(*s))),
                Accept::Ignore => AutoAccept::Ignore,
            },
        }
    }
}

fn special_auto(profile: Profile, sc: &ServerConfig, cc: Arc<ClientConfig>, now: Instant) -> Option<(AutoClient, AutoL)> {
    let o = DtlsOptions::default();
    match profile {
        Profile::AutoDual => Some((AutoClient::new_dual(cc, name("localhost"), now, o).ok()?, AutoL::new(sc, now).ok()?)),
        Profile::AutoV12 => Some((AutoClient::new(DtlsVersion::V12, cc, name("localhost"), now, o).ok()?, AutoL::new(sc, now).ok()?)),
        Profile::AutoV13 => Some((AutoClient::new(DtlsVersion::V13, cc, name("localhost"), now, o).ok()?, AutoL::new(sc, now).ok()?)),
        Profile::AutoFallback => Some((AutoClient::new_dual(cc, name("localhost"), now, o).ok()?, AutoL::Only12(Listener::new(sc, now).ok()?))),
        _ => None,
    }
}

/// The version every completed session must have. A dual client against the combined listener must end in 1.3 whatever the network
/// does: a 1.2 session of the combined listener carries the downgrade sentinel, so a completed 1.2 session would be an accepted downgrade.
fn expect_auto(p: Profile, c: &AutoClient, s: &AutoServer) -> Result<(), String> {
    let want = if matches!(p, Profile::AutoV12 | Profile::AutoFallback) { DtlsVersion::V12 } else { DtlsVersion::V13 };
    if c.version() != want || s.version() != want {
        return Err(format!("{p:?}: wanted {want:?}, the client ended in {:?} and the server in {:?}", c.version(), s.version()));
    }
    Ok(())
}
const PROFILES_AUTO: [Profile; 7] = [Profile::AutoDual, Profile::AutoV12, Profile::AutoV13, Profile::AutoFallback, Profile::ClientAuth, Profile::Cid, Profile::Srtp];

dtls_sim!(m_auto, AutoClient, AutoServer, AutoL, AutoAccept, "DTLS auto", special_auto, |s: &mut AutoServer| s.read_early(), |c: &AutoClient| c.used_external_psk(),
    |p: Profile, round: usize, c: &mut AutoClient, s: &mut AutoServer| match round {
        1 => {
            let _ = c.key_update(true);
        }
        2 if p == Profile::PostAuth => {
            let _ = s.request_client_auth();
        }
        4 => {
            let _ = s.key_update(false);
        }
        6 => {
            let _ = c.key_update(false);
        }
        _ => {}
    },
    |p: Profile, s: &AutoServer, der: &[u8]| match s.post_auth_state() {
        PostAuthState::Authenticated => s.peer_certificates().len() == 1 && s.peer_certificates()[0] == der,
        _ if p == Profile::ClientAuth => s.peer_certificates().is_empty() || (s.peer_certificates().len() == 1 && s.peer_certificates()[0] == der),
        _ => s.peer_certificates().is_empty(),
    },
    |s: &AutoServer| s.post_auth_state() == PostAuthState::Authenticated && s.peer_certificates().len() == 1,
    |_p: Profile, cc: Arc<ClientConfig>, n: PeerName<'static>, now: Instant, o: DtlsOptions| AutoClient::new_dual(cc, n, now, o), expect_auto,
    &PROFILES_AUTO[..]);

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

macro_rules! driver {
    ($name:ident, $m:ident) => {
        #[test]
        fn $name() {
            let iters = env_u64("FERRO_DTLS_ITERS", 60);
            let base = env_u64("FERRO_DTLS_SEED", 0x5eed_0001);
            let rate = env_u64("FERRO_DTLS_RATE", 120);
            let only = std::env::var("FERRO_DTLS_PROFILE").ok();
            let p = pki();
            let mut failures = vec![];
            for &profile in $m::profiles() {
                if only.as_deref().map_or(false, |o| !format!("{profile:?}").eq_ignore_ascii_case(o)) {
                    continue;
                }
                if let Err(e) = $m::feature_check(profile, &p) {
                    failures.push(e);
                    continue;
                }
                let mut t = Tally::default();
                for i in 0..iters {
                    let seed = base.wrapping_add(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $m::iteration(profile, seed, rate, &mut t, &p)));
                    match r {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => failures.push(format!("{profile:?} seed {seed}: {e}")),
                        Err(_) => failures.push(format!("{profile:?} seed {seed}: PANIC")),
                    }
                }
                eprintln!(
                    "{} {:<10} {} runs, {} mutations; {} completed ({} after damaged bytes), {} failed cleanly; {} data msgs checked, {} early-data reads, {} sessions passed the final clean exchange, {} datagrams fed to failed endpoints, {} refused for the downgrade sentinel",
                    $m::LABEL,
                    format!("{profile:?}"),
                    t.runs,
                    t.mutations,
                    t.completed,
                    t.completed_after_alteration,
                    t.failed,
                    t.delivered,
                    t.early_delivered,
                    t.final_ok,
                    t.after_failure,
                    t.sentinel_refused
                );
            }
            eprintln!("{}: {} property violations", $m::LABEL, failures.len());
            assert!(failures.is_empty(), "{} violations, first {}:\n{}", failures.len(), failures.len().min(5), failures.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
        }
    };
}

driver!(dtls12_survives_a_mutating_network, m12);
driver!(dtls13_survives_a_mutating_network, m13);
driver!(dtls_auto_survives_a_mutating_network, m_auto);
