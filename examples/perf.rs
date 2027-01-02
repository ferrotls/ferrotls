//! Dev-only measurements that `bench` does not make: heap memory per connection, memory per session-cache entry, many concurrent
//! connections, resumption rates and TLS 1.2 vs 1.3 handshake rates. Everything runs in memory (no sockets), so the numbers are the
//! library's own cost, not the kernel's. Heap numbers come from a counting global allocator in this file: they are bytes requested
//! from the allocator by Rust code (live), not resident memory (RSS), and they do not include socket buffers.
//!   perf mem [pairs]            heap bytes per established connection (client + server), TLS 1.3 and 1.2
//!   perf allocs [pairs]         which allocation sizes stay alive per established pair (where the memory goes)
//!   perf cache [entries]        heap bytes per session-cache entry on the server
//!   perf conc [pairs] [rounds]  many connections open at once: setup time, then ping-pong rounds over all of them
//!   perf resume [seconds]       handshakes per second: full, ticket resumption, cache resumption; TLS 1.3 and 1.2
//!   perf threads [seconds]      full handshakes per second with 1, 2, 4 worker threads sharing one server config
use ferrotls::api::{pem_load, ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
// live allocation count per exact size class (sizes up to 64 KiB, in 16-byte classes), used by `perf allocs`
static BY_SIZE: [AtomicUsize; 4097] = [const { AtomicUsize::new(0) }; 4097];
fn bucket(size: usize) -> usize {
    ((size + 15) / 16).min(4096)
}
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let now = LIVE.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(now, Relaxed);
            BY_SIZE[bucket(l.size())].fetch_add(1, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        BY_SIZE[bucket(l.size())].fetch_sub(1, Relaxed);
        LIVE.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            BY_SIZE[bucket(l.size())].fetch_add(1, Relaxed);
            let now = LIVE.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(now, Relaxed);
        }
        p
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            BY_SIZE[bucket(l.size())].fetch_sub(1, Relaxed);
            BY_SIZE[bucket(new)].fetch_add(1, Relaxed);
            if new >= l.size() {
                let now = LIVE.fetch_add(new - l.size(), Relaxed) + (new - l.size());
                PEAK.fetch_max(now, Relaxed);
            } else {
                LIVE.fetch_sub(l.size() - new, Relaxed);
            }
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

fn live() -> usize {
    LIVE.load(Relaxed)
}

struct Pki {
    ca: String,
    cert: String,
    key: String,
}

fn pki() -> Pki {
    let (ca, ca_key) = generate_local_ca("perf CA", &["localhost"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    Pki { ca, cert, key }
}

fn server(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap()
}

fn client(p: &Pki, tls12: bool) -> ClientConfig {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca).unwrap());
    let c = ClientConfig::new(&r).unwrap();
    if tls12 { c.tls12_only() } else { c }
}

fn name() -> PeerName<'static> {
    PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()
}

/// Moves everything `a` has queued into `b` and lets `b` process it.
fn shuttle(a: &mut ferrotls::api::Session, b: &mut ferrotls::api::Session) {
    let mut wire = Vec::new();
    while a.has_output() {
        a.send_to(&mut wire).unwrap();
    }
    let mut rd = &wire[..];
    while !rd.is_empty() {
        b.recv_from(&mut rd).unwrap();
        b.advance().unwrap();
    }
}

fn handshake(sc: &Arc<ServerConfig>, cc: &Arc<ClientConfig>) -> (ClientSession, ServerSession) {
    let mut c = ClientSession::new(cc.clone(), name()).unwrap();
    let mut s = ServerSession::new(sc.clone()).unwrap();
    for _ in 0..20 {
        shuttle(&mut c, &mut s);
        shuttle(&mut s, &mut c);
        if !c.is_handshaking() && !s.is_handshaking() && !c.has_output() && !s.has_output() {
            return (c, s);
        }
    }
    panic!("handshake did not finish");
}

fn ping(c: &mut ClientSession, s: &mut ServerSession) {
    c.writer().write_all(b"ping").unwrap();
    shuttle(c, s);
    let mut b = [0u8; 4];
    s.reader().read_exact(&mut b).unwrap();
    s.writer().write_all(&b).unwrap();
    shuttle(s, c);
    c.reader().read_exact(&mut b).unwrap();
}

fn rss_kib() -> usize {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|t| t.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))).unwrap_or(0)
}

fn kib1(b: isize) -> String {
    format!("{:.1} KiB", b as f64 / 1024.0)
}

fn kib(b: usize) -> String {
    format!("{:.1} KiB", b as f64 / 1024.0)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: usize| a.get(i).and_then(|v| v.parse().ok()).unwrap_or(d);
    let p = pki();
    match a.get(1).map(String::as_str) {
        Some("mem") => {
            let n = arg(2, 1000);
            for (label, tls12) in [("TLS 1.3", false), ("TLS 1.2", true)] {
                let sc = Arc::new(server(&p));
                let cc = Arc::new(client(&p, tls12));
                let _warm = handshake(&sc, &cc); // first use may allocate tables lazily
                let base = live();
                PEAK.store(base, Relaxed);
                let rss0 = rss_kib();
                let before_vec = live(); // taken before the Vecs: the session structs are stored inline in them and are part of the cost
                let mut cs = Vec::with_capacity(n);
                let mut ss = Vec::with_capacity(n);
                for _ in 0..n {
                    let (c, s) = handshake(&sc, &cc);
                    cs.push(c);
                    ss.push(s);
                }
                let both = live() as isize - before_vec as isize;
                let peak = PEAK.load(Relaxed) - base;
                let rss_after = rss_kib();
                drop(cs);
                drop(ss);
                // The client/server split is deliberately not reported: sessions share allocations through their configs, so attributing
                // bytes to one side by dropping the other gave a negative number for the server in TLS 1.2. Only the pair total is a measurement.
                println!("{label}: {n} idle established connections: {} of heap per client+server pair (live bytes, counting allocator); process-wide heap peak while building {} ({} per pair incl. handshake scratch); RSS {} -> {} MiB ({} per pair incl. allocator slack)",
                    kib1(both / n as isize), kib(peak), kib(peak / n), rss0 / 1024, rss_after / 1024, kib1(((rss_after as isize - rss0 as isize) * 1024) / n as isize));
            }
        }
        Some("allocs") => {
            // which allocation sizes stay alive per established TLS 1.3 / 1.2 pair (differences of live counts, per pair)
            let n = arg(2, 1000);
            println!("inline size of ClientSession / ServerSession: {} / {} bytes", std::mem::size_of::<ClientSession>(), std::mem::size_of::<ServerSession>());
            for (label, tls12) in [("TLS 1.3", false), ("TLS 1.2", true)] {
                let sc = Arc::new(server(&p));
                let cc = Arc::new(client(&p, tls12));
                let _warm = handshake(&sc, &cc);
                let snap = |_: ()| -> Vec<isize> { BY_SIZE.iter().map(|a| a.load(Relaxed) as isize).collect() };
                let before = snap(());
                let mut keep = Vec::with_capacity(n);
                for _ in 0..n {
                    keep.push(handshake(&sc, &cc));
                }
                let after = snap(());
                println!("{label}: live allocations per pair that were not there before (size class -> count per pair), total {}:", kib(live() / 1));
                let mut rows: Vec<(usize, f64)> = (0..4097).filter(|i| after[*i] != before[*i]).map(|i| (i * 16, (after[i] - before[i]) as f64 / n as f64)).collect();
                rows.sort_by(|a, b| (b.0 as f64 * b.1.abs()).partial_cmp(&(a.0 as f64 * a.1.abs())).unwrap());
                for (sz, c) in rows.iter().take(12) {
                    println!("   <= {sz:>5} B : {c:>6.2} per pair = {:>7.0} B", *sz as f64 * c);
                }
                drop(keep);
            }
        }
        Some("cache") => {
            let n = arg(2, 2000);
            let sc = Arc::new(server(&p).with_session_cache(n, false, Some(3600)).unwrap());
            let cc0 = Arc::new(client(&p, false));
            drop(handshake(&sc, &cc0)); // warm
            let empty = live();
            // every handshake uses a fresh client config, so every one stores a new cache entry; clients are dropped again
            for _ in 0..n {
                let cc = Arc::new(client(&p, false));
                let (mut c, mut s) = handshake(&sc, &cc);
                ping(&mut c, &mut s); // tickets are delivered after the handshake
            }
            let full = live();
            println!("session cache: {n} entries stored -> server-side heap grew by {} in total = about {} per entry (includes the config's bookkeeping; bounded at capacity {n})",
                kib(full.saturating_sub(empty)), format!("{} B", full.saturating_sub(empty) / n));
        }
        Some("conc") => {
            let n = arg(2, 2000);
            let rounds = arg(3, 5);
            let sc = Arc::new(server(&p));
            let cc = Arc::new(client(&p, false));
            drop(handshake(&sc, &cc));
            let t = Instant::now();
            let mut v: Vec<(ClientSession, ServerSession)> = (0..n).map(|_| handshake(&sc, &cc)).collect();
            let setup = t.elapsed().as_secs_f64();
            println!("{n} connections open at once: set up in {setup:.2}s = {:.0} handshakes/s; one thread, both sides", n as f64 / setup);
            let t = Instant::now();
            let mut lat = Vec::with_capacity(n * rounds);
            for _ in 0..rounds {
                for (c, s) in v.iter_mut() {
                    let t1 = Instant::now();
                    ping(c, s);
                    lat.push(t1.elapsed().as_secs_f64() * 1e6);
                }
            }
            let el = t.elapsed().as_secs_f64();
            lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let pct = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
            println!("{} ping-pong exchanges over {n} live connections in {el:.2}s = {:.0}/s; round trip (both sides, in memory) p50 {:.0} us, p99 {:.0} us, max {:.0} us",
                lat.len(), lat.len() as f64 / el, pct(0.5), pct(0.99), lat[lat.len() - 1]);
            for (c, _) in v.iter_mut() {
                c.close();
            }
        }
        Some("resume") => {
            let secs = arg(2, 5) as u64;
            for (label, tls12) in [("TLS 1.3", false), ("TLS 1.2", true)] {
                let run = |what: &str, sc: Arc<ServerConfig>, fresh_client: bool| {
                    let cc = Arc::new(client(&p, tls12));
                    let (mut c, mut s) = handshake(&sc, &cc);
                    ping(&mut c, &mut s);
                    let (mut n, mut resumed) = (0u64, 0u64);
                    let t = Instant::now();
                    while t.elapsed() < Duration::from_secs(secs) {
                        let cc2 = if fresh_client { Arc::new(client(&p, tls12)) } else { cc.clone() };
                        let (mut c, mut s) = handshake(&sc, &cc2);
                        ping(&mut c, &mut s);
                        n += 1;
                        resumed += (c.resumed() == Some(true)) as u64;
                    }
                    println!("{label} {what}: {:.0} handshakes/s ({resumed} of {n} resumed)", n as f64 / t.elapsed().as_secs_f64());
                };
                run("full handshakes (new client state each time)", Arc::new(server(&p)), true);
                run("ticket resumption", Arc::new(server(&p).with_session_tickets(None).unwrap()), false);
                run("cache resumption", Arc::new(server(&p).with_session_cache(1024, false, Some(3600)).unwrap()), false);
            }
        }
        Some("threads") => {
            let secs = arg(2, 4) as u64;
            for threads in [1usize, 2, 4] {
                let sc = Arc::new(server(&p));
                let cc = Arc::new(client(&p, false));
                let total = Arc::new(AtomicUsize::new(0));
                let t = Instant::now();
                let hs: Vec<_> = (0..threads)
                    .map(|_| {
                        let (sc, cc, total) = (sc.clone(), cc.clone(), total.clone());
                        std::thread::spawn(move || {
                            let t = Instant::now();
                            while t.elapsed() < Duration::from_secs(secs) {
                                let (mut c, mut s) = handshake(&sc, &cc);
                                ping(&mut c, &mut s);
                                total.fetch_add(1, Relaxed);
                            }
                        })
                    })
                    .collect();
                for h in hs {
                    h.join().unwrap();
                }
                println!("{threads} thread(s): {:.0} full handshakes/s in total (client + server both run in these threads; this machine has {} CPUs)",
                    total.load(Relaxed) as f64 / t.elapsed().as_secs_f64(), std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
            }
        }
        _ => eprintln!("usage: perf mem|cache|conc|resume|threads ..."),
    }
}
