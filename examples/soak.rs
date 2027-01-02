//! Soak test driver (Step 186, scripts/soak.sh). Two modes:
//!
//!   soak server <addr:port> <dir>
//!       (listens on <addr:port> without client authentication and on port+1 with optional client certificates: a server that asks for
//!       them issues no tickets, by design). A thread-per-connection echo server with everything switched on (TLS 1.2 and 1.3, tickets, certificate compression,
//!       optional client certificates, ALPN). Prints one `STAT ...` line every 10 s to stdout: connections accepted / finished /
//!       with a failed handshake or read, how many were TLS 1.2, resumed, certificate-compressed, with a client certificate,
//!       and the process's own RSS (kB), open file descriptors and threads. `<dir>` holds cert.pem, key.pem, ca.pem, ca-key.pem,
//!       client.pem, client-key.pem (generated on first start).
//!
//!   soak client <addr:port> <dir> <seconds> <threads> <seed>
//!       Drives that server with a random mix of well-behaved and badly-behaved connections (see `scenario`), for the given
//!       time, then prints a per-scenario summary. A well-behaved scenario that fails is counted as UNEXPECTED; the exit code is 1
//!       if any occurred.
//!
//!   soak inproc <dir> <seconds> <threads> <seed>
//!       No sockets: QUIC handshakes through the `QuicTls` hook (with resumption and 0-RTT, with and without client certificate, and
//!       failing ones), and DTLS 1.3 through a simulated lossy network (0, 3 and 10 percent loss, duplicated datagrams, garbage sent
//!       to the listener, KeyUpdate, client certificates). Same STAT lines as the server mode (12 s idle first, then the load, then a
//!       25 s drain), so the same analysis applies (scripts/soak.sh does both).
//!
//! Development tool: it proves nothing about security, only that resources (memory, descriptors, threads) do not pile up and that
//! nothing breaks under a long mixed load.

use ferrotls::api::{identity, pem_load, BorrowedStream, ClientAuth, ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, TrustRoots};
use ferrotls::dtls::{Accept13, Dtls13Client, Dtls13Server, Listener13};
use ferrotls::quic::handshake::{ClientParams, ServerParams};
use ferrotls::quic::{Level, QuicTls};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

static ACCEPTED: AtomicU64 = AtomicU64::new(0);
static FINISHED: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static TLS12: AtomicU64 = AtomicU64::new(0);
static RESUMED: AtomicU64 = AtomicU64::new(0);
static COMPRESSED: AtomicU64 = AtomicU64::new(0);
static CLIENTCERT: AtomicU64 = AtomicU64::new(0);
static EARLY: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicU64 = AtomicU64::new(0);

fn status_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok())))
        .unwrap_or(0)
}

fn fds() -> u64 {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count() as u64).unwrap_or(0)
}

fn load_pki(dir: &Path) -> (String, String, String, String, String) {
    std::fs::create_dir_all(dir).unwrap();
    if !dir.join("cert.pem").exists() {
        let (ca, ca_key) = identity::local_ca("FerroTLS soak CA", &["localhost", "127.0.0.1", "::1", "soak-client"]).unwrap();
        let (cert, key) = identity::issue(&ca, &ca_key, &["localhost", "127.0.0.1", "::1"]).unwrap();
        let (ccert, ckey) = identity::issue(&ca, &ca_key, &["soak-client"]).unwrap();
        for (n, v) in [("ca.pem", &ca), ("ca-key.pem", &ca_key), ("cert.pem", &cert), ("key.pem", &key), ("client.pem", &ccert), ("client-key.pem", &ckey)] {
            std::fs::write(dir.join(n), v).unwrap();
        }
    }
    let r = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
    (r("ca.pem"), r("cert.pem"), r("key.pem"), r("client.pem"), r("client-key.pem"))
}

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    r
}

fn serve(mut sock: TcpStream, cfg: Arc<ServerConfig>) {
    ACTIVE.fetch_add(1, Relaxed);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(mut conn) = ServerSession::new(cfg) else {
        FAILED.fetch_add(1, Relaxed);
        ACTIVE.fetch_sub(1, Relaxed);
        return;
    };
    let mut ok = true;
    {
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut buf = [0u8; 16384];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tls.write_all(&buf[..n]).and_then(|_| tls.flush()).is_err() {
                        ok = false;
                        break;
                    }
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
    }
    if conn.protocol().is_some() {
        if conn.protocol() == Some("TLS 1.2") {
            TLS12.fetch_add(1, Relaxed);
        }
        if conn.resumed() == Some(true) {
            RESUMED.fetch_add(1, Relaxed);
        }
        if conn.early_data_accepted() == Some(true) {
            EARLY.fetch_add(1, Relaxed);
        }
        if conn.certificate_compressed() {
            COMPRESSED.fetch_add(1, Relaxed);
        }
        if conn.peer_certificates().is_some_and(|c| !c.is_empty()) {
            CLIENTCERT.fetch_add(1, Relaxed);
        }
    }
    if ok {
        FINISHED.fetch_add(1, Relaxed);
        conn.close();
        let _ = conn.pump(&mut sock);
    } else {
        FAILED.fetch_add(1, Relaxed);
    }
    ACTIVE.fetch_sub(1, Relaxed);
}

/// The client-authentication listener: the same host, port + 1.
fn mtls_addr(addr: &str) -> String {
    let (h, p) = addr.rsplit_once(':').unwrap();
    format!("{h}:{}", p.parse::<u16>().unwrap() + 1)
}

fn server(addr: &str, dir: &Path) {
    let (ca, cert, key, _, _) = load_pki(dir);
    let base = || {
        ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap())
            .unwrap()
            .with_alpn(&[b"http/1.1"])
            .unwrap()
            .with_certificate_compression()
            .with_session_tickets(Some(300))
            .unwrap()
            .with_early_data(16384)
            .unwrap()
    };
    // tickets are never issued by a server that asks for client certificates (by design), so the two live on two ports
    let cfg = Arc::new(base());
    let cfg_mtls = Arc::new(base().with_client_auth(&roots(&ca), ClientAuth::Optional).unwrap());
    let l = TcpListener::bind(addr).unwrap();
    let l2 = TcpListener::bind(mtls_addr(addr)).unwrap();
    eprintln!("listening on {} (no client authentication) and {} (client certificates optional)", l.local_addr().unwrap(), l2.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l2.incoming() {
            let Ok(s) = s else { continue };
            ACCEPTED.fetch_add(1, Relaxed);
            let cfg = cfg_mtls.clone();
            std::thread::spawn(move || serve(s, cfg));
        }
    });
    let t0 = Instant::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(10));
        println!(
            "STAT t={} accepted={} finished={} failed={} active={} tls12={} resumed={} compressed={} clientcert={} early={} rss_kb={} fds={} threads={}",
            t0.elapsed().as_secs(),
            ACCEPTED.load(Relaxed),
            FINISHED.load(Relaxed),
            FAILED.load(Relaxed),
            ACTIVE.load(Relaxed),
            TLS12.load(Relaxed),
            RESUMED.load(Relaxed),
            COMPRESSED.load(Relaxed),
            CLIENTCERT.load(Relaxed),
            EARLY.load(Relaxed),
            status_kb("VmRSS:"),
            fds(),
            status_kb("Threads:")
        );
        let _ = std::io::stdout().flush();
    });
    for s in l.incoming() {
        let Ok(s) = s else { continue };
        ACCEPTED.fetch_add(1, Relaxed);
        let cfg = cfg.clone();
        std::thread::spawn(move || serve(s, cfg));
    }
}

// ---------------------------------------------------------------------------------------------------------------- client

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Cfgs {
    ca: String,
    plain: Arc<ClientConfig>,
    comp: Arc<ClientConfig>,
    mtls: Arc<ClientConfig>,
    mtls_comp: Arc<ClientConfig>,
    tls12: Arc<ClientConfig>,
    tls12_mtls: Arc<ClientConfig>,
}

/// One echo exchange of `total` bytes in 16 KiB steps; checks every byte comes back. Returns (resumed, compressed).
fn echo(cfg: &Arc<ClientConfig>, addr: &str, total: usize, rng: &mut Rng, close: bool) -> Result<(Option<bool>, bool), String> {
    let mut sock = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(20))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(20))).ok();
    let mut conn = ClientSession::new(cfg.clone(), PeerName::try_from("localhost".to_string()).unwrap()).map_err(|e| format!("session: {e}"))?;
    {
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut sent = 0;
        let mut chunk = vec![0u8; 16384];
        let mut back = vec![0u8; 16384];
        while sent < total {
            let n = (total - sent).min(chunk.len());
            for b in chunk[..n].iter_mut() {
                *b = rng.next() as u8;
            }
            tls.write_all(&chunk[..n]).map_err(|e| format!("write: {e}"))?;
            tls.flush().map_err(|e| format!("flush: {e}"))?;
            tls.read_exact(&mut back[..n]).map_err(|e| format!("read: {e}"))?;
            if back[..n] != chunk[..n] {
                return Err("echo mismatch".into());
            }
            sent += n;
        }
    }
    let r = (conn.resumed(), conn.certificate_compressed());
    if close {
        conn.close();
        let _ = conn.pump(&mut sock);
    }
    Ok(r)
}

const NAMES: [&str; 12] = [
    "plain", "compressed", "mtls", "mtls+compressed", "tls12", "tls12+mtls", "resume x2", "large 1 MiB", "abort: garbage", "abort: idle then drop",
    "0-RTT then echo", "KeyUpdate x4 mid-stream",
];

fn scenario(i: usize, c: &Cfgs, addr: &str, rng: &mut Rng) -> Result<(), String> {
    let small = 1 + rng.below(3000) as usize;
    let m = mtls_addr(addr);
    let m = m.as_str();
    match i {
        0 => echo(&c.plain, addr, small, rng, true).map(|_| ()),
        1 => {
            let fresh = Arc::new(ClientConfig::new(&roots(&c.ca)).unwrap().offer_certificate_compression());
            let (res, comp) = echo(&fresh, addr, small, rng, true)?;
            // a resumed handshake has no Certificate message at all, so nothing to compress
            if !comp && res != Some(true) {
                return Err("certificate was not compressed".into());
            }
            Ok(())
        }
        2 => echo(&c.mtls, m, small, rng, true).map(|_| ()),
        3 => echo(&c.mtls_comp, m, small, rng, true).map(|_| ()),
        4 => echo(&c.tls12, addr, small, rng, true).map(|_| ()),
        5 => echo(&c.tls12_mtls, m, small, rng, true).map(|_| ()),
        6 => {
            // a fresh config has its own ticket store: first connection full, second must resume
            let cfg = Arc::new(ClientConfig::new(&roots(&c.ca)).unwrap());
            echo(&cfg, addr, small, rng, true)?;
            let (res, _) = echo(&cfg, addr, small, rng, true)?;
            if res != Some(true) {
                return Err(format!("second connection did not resume ({res:?})"));
            }
            Ok(())
        }
        7 => echo(&c.comp, addr, 1 << 20, rng, true).map(|_| ()),
        8 => {
            // not TLS at all, or a ClientHello cut off; the server must just drop it. Never an error on our side.
            if let Ok(mut s) = TcpStream::connect(addr) {
                let n = 1 + rng.below(600) as usize;
                let junk: Vec<u8> = (0..n).map(|k| if k == 0 { 0x16 } else { rng.next() as u8 }).collect();
                let _ = s.write_all(&junk);
                let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = s.read(&mut [0u8; 64]);
            }
            Ok(())
        }
        10 => {
            // first connection: full handshake and a ticket; second: 0-RTT data offered (accepted or not, both are fine, the echo must work)
            let cfg = Arc::new(ClientConfig::new(&roots(&c.ca)).unwrap().tls13_only());
            echo(&cfg, addr, small, rng, true)?;
            let mut sock = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
            sock.set_read_timeout(Some(Duration::from_secs(20))).ok();
            sock.set_write_timeout(Some(Duration::from_secs(20))).ok();
            let early = b"0-RTT hello".to_vec();
            let mut conn = ClientSession::new_with_early_data(cfg, PeerName::try_from("localhost".to_string()).unwrap(), early.clone()).map_err(|e| format!("session: {e}"))?;
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            // if the early data was not delivered it has to be sent again as ordinary data: after the handshake we do not know yet, so the
            // echo below simply checks the ordinary stream; the early bytes are echoed only if they were not accepted (never both)
            tls.write_all(b"after").map_err(|e| format!("write: {e}"))?;
            tls.flush().map_err(|e| format!("flush: {e}"))?;
            let mut back = [0u8; 5];
            tls.read_exact(&mut back).map_err(|e| format!("read: {e}"))?;
            if &back != b"after" {
                return Err(format!("echo mismatch after 0-RTT: {back:?}"));
            }
            drop(tls);
            match conn.early_data_accepted() {
                Some(true) | Some(false) => {}
                None => return Err("no 0-RTT verdict after the handshake".into()),
            }
            if conn.resumed() != Some(true) {
                return Err("0-RTT attempt was not a resumption".into());
            }
            Ok(())
        }
        11 => {
            let mut sock = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
            sock.set_read_timeout(Some(Duration::from_secs(20))).ok();
            sock.set_write_timeout(Some(Duration::from_secs(20))).ok();
            let mut conn = ClientSession::new(c.plain.clone(), PeerName::try_from("localhost".to_string()).unwrap()).map_err(|e| format!("session: {e}"))?;
            for round in 0..8 {
                {
                    let mut tls = BorrowedStream::new(&mut conn, &mut sock);
                    let n = 1 + rng.below(5000) as usize;
                    let data: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                    tls.write_all(&data).map_err(|e| format!("write {round}: {e}"))?;
                    tls.flush().map_err(|e| format!("flush {round}: {e}"))?;
                    let mut back = vec![0u8; n];
                    tls.read_exact(&mut back).map_err(|e| format!("read {round}: {e}"))?;
                    if back != data {
                        return Err(format!("echo mismatch in round {round}"));
                    }
                }
                if round % 2 == 1 && conn.protocol() == Some("TLS 1.3") {
                    conn.rotate_keys().map_err(|e| format!("rotate_keys: {e}"))?;
                }
            }
            conn.close();
            let _ = conn.pump(&mut sock);
            Ok(())
        }
        _ => {
            if let Ok(mut s) = TcpStream::connect(addr) {
                std::thread::sleep(Duration::from_millis(500 + rng.below(1500)));
                let _ = s.write_all(&[0x16, 3, 1]);
            }
            Ok(())
        }
    }
}

fn client(addr: &str, dir: &Path, secs: u64, threads: usize, seed: u64) -> i32 {
    let (ca, _, _, ccert, ckey) = load_pki(dir);
    let mk = |comp: bool, mtls: bool, t12: bool| {
        let mut c = ClientConfig::new(&roots(&ca)).unwrap();
        if comp {
            c = c.offer_certificate_compression();
        }
        if mtls {
            c = c.with_identity(pem_load::certs(&ccert).unwrap(), pem_load::private_key(&ckey).unwrap().unwrap()).unwrap();
        }
        if t12 {
            c = c.tls12_only();
        }
        Arc::new(c)
    };
    let cfgs = Arc::new(Cfgs {
        ca: ca.clone(),
        plain: mk(false, false, false),
        comp: mk(true, false, false),
        mtls: mk(false, true, false),
        mtls_comp: mk(true, true, false),
        tls12: mk(false, false, true),
        tls12_mtls: mk(false, true, true),
    });
    let deadline = Instant::now() + Duration::from_secs(secs);
    let counts: Arc<Vec<(AtomicU64, AtomicU64)>> = Arc::new((0..NAMES.len()).map(|_| (AtomicU64::new(0), AtomicU64::new(0))).collect());
    let first_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hs: Vec<_> = (0..threads)
        .map(|t| {
            let (cfgs, counts, fe, addr) = (cfgs.clone(), counts.clone(), first_errors.clone(), addr.to_string());
            std::thread::spawn(move || {
                let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) ^ (t as u64 + 1).wrapping_mul(0xD1B54A32D192ED03) | 1);
                while Instant::now() < deadline {
                    // weights: mostly short good connections, some bad ones, a few large
                    let i = match rng.below(100) {
                        0..=24 => 0,
                        25..=39 => 1,
                        40..=49 => 2,
                        50..=57 => 3,
                        58..=67 => 4,
                        68..=73 => 5,
                        74..=79 => 6,
                        80..=81 => 7,
                        82..=87 => 8,
                        88..=90 => 9,
                        91..=95 => 10,
                        _ => 11,
                    };
                    match scenario(i, &cfgs, &addr, &mut rng) {
                        Ok(()) => counts[i].0.fetch_add(1, Relaxed),
                        Err(e) => {
                            let mut f = fe.lock().unwrap();
                            if f.len() < 20 {
                                f.push(format!("{}: {e}", NAMES[i]));
                            }
                            counts[i].1.fetch_add(1, Relaxed)
                        }
                    };
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let mut bad = 0;
    for (i, n) in NAMES.iter().enumerate() {
        let (ok, err) = (counts[i].0.load(Relaxed), counts[i].1.load(Relaxed));
        bad += err;
        println!("SCENARIO {n:<24} ok={ok} UNEXPECTED_FAILURES={err}");
    }
    for e in first_errors.lock().unwrap().iter() {
        println!("FIRST ERROR {e}");
    }
    println!("CLIENT TOTAL unexpected_failures={bad}");
    (bad > 0) as i32
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("server") if a.len() == 4 => server(&a[2], Path::new(&a[3])),
        Some("inproc") if a.len() == 6 => std::process::exit(inproc(Path::new(&a[2]), a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap())),
        Some("client") if a.len() == 7 => std::process::exit(client(&a[2], Path::new(&a[3]), a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap())),
        _ => {
            eprintln!("usage: soak server <addr:port> <dir> | soak client <addr:port> <dir> <seconds> <threads> <seed>");
            std::process::exit(2);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------- in-process

fn quic_run(c: &mut QuicTls, s: &mut QuicTls) -> Result<(), String> {
    let hops = |from: &mut QuicTls, to: &mut QuicTls| -> Result<(), String> {
        while from.poll_event().is_some() {}
        for (l, d) in from.take_handshake_data() {
            to.read_handshake(l, &d).map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    for _ in 0..24 {
        c.advance().map_err(|e| e.to_string())?;
        hops(c, s)?;
        s.advance().map_err(|e| e.to_string())?;
        hops(s, c)?;
        if c.is_complete() && s.is_complete() {
            // one more round: the NewSessionTicket and the client's last flight
            c.advance().map_err(|e| e.to_string())?;
            hops(c, s)?;
            s.advance().map_err(|e| e.to_string())?;
            hops(s, c)?;
            c.advance().map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    Err("QUIC handshake did not complete in 24 rounds".into())
}

struct Pk {
    ca: String,
    cert: String,
    key: String,
    ccert: String,
    ckey: String,
}

fn q_server(p: &Pk, early: bool, mtls: bool, comp: bool) -> Arc<ServerConfig> {
    let mut c = ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap())
        .unwrap()
        .with_alpn(&[b"h3"])
        .unwrap()
        .with_session_ticket_keys(&[7u8; 32], None, Some(600))
        .unwrap();
    if early {
        c = c.with_early_data(1).unwrap();
    }
    if mtls {
        c = c.with_client_auth(&roots(&p.ca), ClientAuth::Required).unwrap();
    }
    if comp {
        c = c.with_certificate_compression();
    }
    Arc::new(c)
}

fn q_client(p: &Pk, mtls: bool, comp: bool, trust_ca: bool) -> Arc<ClientConfig> {
    let mut c = ClientConfig::new(&roots(if trust_ca { &p.ca } else { &p.cert })).unwrap().tls13_only().with_alpn(&[b"h3"]).unwrap();
    if mtls {
        c = c.with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap();
    }
    if comp {
        c = c.offer_certificate_compression();
    }
    Arc::new(c)
}

fn quic_scenario(kind: u64, p: &Pk, rng: &mut Rng) -> Result<(), String> {
    let nm = || PeerName::try_from("localhost".to_string()).unwrap();
    let tp = |n: u8| vec![n, 0, 1, 2];
    match kind {
        0 => {
            let (mtls, comp) = (rng.below(2) == 0, rng.below(2) == 0);
            let mut c = QuicTls::client(ClientParams { config: q_client(p, mtls, comp, true), server_name: nm(), early_data: false }, tp(1)).map_err(|e| e.to_string())?;
            let mut s = QuicTls::server(ServerParams { config: q_server(p, false, mtls, comp) }, tp(2)).map_err(|e| e.to_string())?;
            quic_run(&mut c, &mut s)?;
            if c.certificate_compressed() != comp || c.client_certificate_compressed() != (comp && mtls) {
                return Err(format!("compression flags wrong (comp {comp} mtls {mtls}): {} {}", c.certificate_compressed(), c.client_certificate_compressed()));
            }
            Ok(())
        }
        1 => {
            let cc = q_client(p, false, false, true);
            let sc = q_server(p, true, false, false);
            for round in 0..2 {
                let mut c = QuicTls::client(ClientParams { config: cc.clone(), server_name: nm(), early_data: true }, tp(1)).map_err(|e| e.to_string())?;
                let mut s = QuicTls::server(ServerParams { config: sc.clone() }, tp(2)).map_err(|e| e.to_string())?;
                quic_run(&mut c, &mut s)?;
                if round == 1 {
                    if !(c.resumed() && s.resumed()) {
                        return Err("second QUIC connection did not resume".into());
                    }
                    if c.early_data_accepted() != Some(true) || s.early_data_accepted() != Some(true) {
                        return Err(format!("0-RTT not accepted: {:?} {:?}", c.early_data_accepted(), s.early_data_accepted()));
                    }
                    EARLY.fetch_add(1, Relaxed);
                    RESUMED.fetch_add(1, Relaxed);
                }
            }
            Ok(())
        }
        _ => {
            // untrusted server certificate: must fail on the client with an alert, never panic or complete
            let mut c = QuicTls::client(ClientParams { config: q_client(p, false, false, false), server_name: nm(), early_data: false }, tp(1)).map_err(|e| e.to_string())?;
            let mut s = QuicTls::server(ServerParams { config: q_server(p, false, false, false) }, tp(2)).map_err(|e| e.to_string())?;
            match quic_run(&mut c, &mut s) {
                Ok(()) => Err("handshake with an untrusted server certificate completed".into()),
                Err(_) if c.is_failed() && c.alert().is_some() => Ok(()),
                Err(e) => Err(format!("failed without an alert: {e}")),
            }
        }
    }
}

type Fate = Box<dyn FnMut(bool, &[u8]) -> Vec<Vec<u8>>>;

struct Sim {
    now: Instant,
    client: Dtls13Client,
    server: Option<Dtls13Server>,
    listener: Listener13,
    fate: Fate,
    to_server: Vec<Vec<u8>>,
    to_client: Vec<Vec<u8>>,
    errs: [Option<String>; 2],
}

impl Sim {
    fn collect(&mut self) {
        while let Some(d) = self.client.poll_transmit() {
            let o = (self.fate)(true, &d);
            self.to_server.extend(o);
        }
        if let Some(s) = self.server.as_mut() {
            while let Some(d) = s.poll_transmit() {
                let o = (self.fate)(false, &d);
                self.to_client.extend(o);
            }
        }
    }
    fn deliver(&mut self) {
        for d in std::mem::take(&mut self.to_server) {
            match self.server.as_mut() {
                Some(s) => {
                    if self.errs[1].is_none() {
                        if let Err(e) = s.handle_datagram(&d, self.now) {
                            self.errs[1] = Some(e.to_string());
                        }
                    }
                }
                None => match self.listener.accept(b"peer-1", &d, self.now) {
                    Accept13::Reply(r) => {
                        let o = (self.fate)(false, &r);
                        self.to_client.extend(o);
                    }
                    Accept13::Session(x) => self.server = Some(*x),
                    Accept13::Ignore => {}
                },
            }
        }
        for d in std::mem::take(&mut self.to_client) {
            if self.errs[0].is_none() {
                if let Err(e) = self.client.handle_datagram(&d, self.now) {
                    self.errs[0] = Some(e.to_string());
                }
            }
        }
    }
    fn timers(&self) -> Option<Instant> {
        [self.client.poll_timeout(), self.server.as_ref().and_then(|s| s.poll_timeout())].into_iter().flatten().min()
    }
    fn run(&mut self) -> Result<(), String> {
        for _ in 0..6000 {
            self.collect();
            if self.to_server.is_empty() && self.to_client.is_empty() {
                let done = !self.client.is_handshaking() && self.server.as_ref().is_some_and(|s| !s.is_handshaking());
                if self.errs[0].is_some() || self.errs[1].is_some() || (done && self.timers().is_none()) {
                    break; // finished, or failed; when finished all acknowledgements have settled (no timer left)
                }
                match self.timers() {
                    Some(t) => {
                        self.now = t.max(self.now);
                        if let Err(e) = self.client.handle_timeout(self.now) {
                            self.errs[0] = Some(e.to_string());
                        }
                        if let Some(s) = self.server.as_mut() {
                            if let Err(e) = s.handle_timeout(self.now) {
                                self.errs[1] = Some(e.to_string());
                            }
                        }
                        continue;
                    }
                    None => break,
                }
            }
            self.deliver();
        }
        if let Some(e) = self.errs[0].clone().or(self.errs[1].clone()) {
            return Err(e);
        }
        if self.client.is_handshaking() || self.server.as_ref().is_none_or(|s| s.is_handshaking()) {
            return Err("DTLS handshake did not finish".into());
        }
        Ok(())
    }
    fn pump(&mut self) {
        for _ in 0..50 {
            self.collect();
            if self.to_server.is_empty() && self.to_client.is_empty() {
                return;
            }
            self.deliver();
        }
    }
    fn echo(&mut self, n: usize) -> Result<(), String> {
        let msg: Vec<u8> = (0..n).map(|i| (i * 7 + n) as u8).collect();
        self.client.write(&msg).map_err(|e| e.to_string())?;
        self.pump();
        let got = self.server.as_mut().unwrap().read().ok_or_else(|| "DTLS: server read nothing".to_string())?;
        if got != msg {
            return Err("DTLS: server received different bytes".into());
        }
        self.server.as_mut().unwrap().write(&got).map_err(|e| e.to_string())?;
        self.pump();
        if self.client.read().as_deref() != Some(&msg[..]) {
            return Err("DTLS: client got no or different echo".into());
        }
        Ok(())
    }
}

fn dtls_scenario(kind: u64, p: &Pk, rng: &mut Rng) -> Result<(), String> {
    let now = Instant::now();
    let mtls = kind == 4;
    let mut sc = ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap();
    if mtls {
        sc = sc.with_client_auth(&roots(&p.ca), ClientAuth::Required).unwrap();
    }
    let mut cc = ClientConfig::new(&roots(&p.ca)).unwrap();
    if mtls {
        cc = cc.with_identity(pem_load::certs(&p.ccert).unwrap(), pem_load::private_key(&p.ckey).unwrap().unwrap()).unwrap();
    }
    let listener = Listener13::new(&sc, now).map_err(|e| e.to_string())?;
    let client = Dtls13Client::new(Arc::new(cc), PeerName::try_from("localhost".to_string()).unwrap(), now).map_err(|e| e.to_string())?;
    let loss = [0u64, 3, 10][(kind % 3) as usize];
    let mut r2 = Rng(rng.next() | 1);
    let fate: Fate = Box::new(move |_, d| {
        if r2.below(100) < loss {
            vec![]
        } else if r2.below(100) < 3 {
            vec![d.to_vec(), d.to_vec()]
        } else {
            vec![d.to_vec()]
        }
    });
    let mut sim = Sim { now, client, server: None, listener, fate, to_server: vec![], to_client: vec![], errs: [None, None] };
    if kind == 5 {
        // garbage first: the listener must ignore it without state
        for _ in 0..5 {
            let n = 1 + rng.below(200) as usize;
            let g: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            let _ = sim.listener.accept(b"peer-1", &g, now);
        }
    }
    sim.run().map_err(|e| format!("kind {kind} loss {loss}%: {e}"))?;
    sim.fate = Box::new(|_, d| vec![d.to_vec()]);
    sim.echo(1 + rng.below(900) as usize)?;
    sim.client.key_update(true).map_err(|e| e.to_string())?;
    sim.pump();
    sim.echo(1 + rng.below(900) as usize)?;
    sim.server.as_mut().unwrap().key_update(true).map_err(|e| e.to_string())?;
    sim.pump();
    sim.echo(1 + rng.below(900) as usize)?;
    sim.client.close();
    sim.pump();
    Ok(())
}

fn inproc(dir: &Path, secs: u64, threads: usize, seed: u64) -> i32 {
    let (ca, cert, key, ccert, ckey) = load_pki(dir);
    let p = Arc::new(Pk { ca, cert, key, ccert, ckey });
    let t0 = Instant::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(10));
        println!(
            "STAT t={} accepted={} finished={} failed={} active={} tls12=0 resumed={} compressed=0 clientcert=0 early={} rss_kb={} fds={} threads={}",
            t0.elapsed().as_secs(),
            ACCEPTED.load(Relaxed),
            FINISHED.load(Relaxed),
            FAILED.load(Relaxed),
            ACTIVE.load(Relaxed),
            RESUMED.load(Relaxed),
            EARLY.load(Relaxed),
            status_kb("VmRSS:"),
            fds(),
            status_kb("Threads:")
        );
        let _ = std::io::stdout().flush();
    });
    std::thread::sleep(Duration::from_secs(12));
    let names = ["quic full", "quic 0-RTT resumption", "quic untrusted server", "dtls13 no loss", "dtls13 mtls", "dtls13 garbage first", "dtls13 3% loss", "dtls13 10% loss"];
    let deadline = Instant::now() + Duration::from_secs(secs);
    let counts: Arc<Vec<(AtomicU64, AtomicU64)>> = Arc::new((0..names.len()).map(|_| (AtomicU64::new(0), AtomicU64::new(0))).collect());
    let first = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hs: Vec<_> = (0..threads)
        .map(|t| {
            let (p, counts, first) = (p.clone(), counts.clone(), first.clone());
            std::thread::spawn(move || {
                let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) ^ (t as u64 + 1).wrapping_mul(0xD1B54A32D192ED03) | 1);
                while Instant::now() < deadline {
                    let i = rng.below(names.len() as u64) as usize;
                    ACCEPTED.fetch_add(1, Relaxed);
                    let r = match i {
                        0..=2 => quic_scenario(i as u64, &p, &mut rng),
                        3 => dtls_scenario(0, &p, &mut rng),
                        4 => dtls_scenario(4, &p, &mut rng),
                        5 => dtls_scenario(5, &p, &mut rng),
                        6 => dtls_scenario(1, &p, &mut rng),
                        _ => dtls_scenario(2, &p, &mut rng),
                    };
                    match r {
                        Ok(()) => {
                            FINISHED.fetch_add(1, Relaxed);
                            counts[i].0.fetch_add(1, Relaxed);
                        }
                        Err(e) => {
                            FAILED.fetch_add(1, Relaxed);
                            counts[i].1.fetch_add(1, Relaxed);
                            let mut f = first.lock().unwrap();
                            if f.len() < 20 {
                                f.push(format!("{}: {e}", names[i]));
                            }
                        }
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let mut bad = 0;
    for (i, n) in names.iter().enumerate() {
        let (ok, err) = (counts[i].0.load(Relaxed), counts[i].1.load(Relaxed));
        bad += err;
        println!("SCENARIO {n:<24} ok={ok} UNEXPECTED_FAILURES={err}");
    }
    for e in first.lock().unwrap().iter() {
        println!("FIRST ERROR {e}");
    }
    println!("INPROC TOTAL unexpected_failures={bad}");
    std::thread::sleep(Duration::from_secs(25)); // drain: the last STAT lines show the idle level again
    (bad > 0) as i32
}
