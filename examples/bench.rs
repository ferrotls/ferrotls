//! Dev-only benchmark (not part of the library). In-process FerroTLS client and server over loopback TCP.
//!   bench bulk <chacha|aes128|aes256> [MiB]      record-layer throughput, client -> server, TLS 1.3
//!   bench hs <x25519|mlkem|p256> [seconds]       full handshakes per second (client and server on one machine, 1 thread each)
//!   bench serve <addr> <cert.pem> <key.pem>      handshake-only server for external clients (e.g. `openssl s_time`)
//! Numbers depend heavily on the machine and on noise from other processes; read them as rough, not as a ranking.
use ferrotls::tls::aead::Alg;
use ferrotls::tls::conn::{accept, connect, generate_identity, ClientConfig, Prefs, ServerConfig};
use ferrotls::tls::kx::Group;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn prefs(suite: Option<Alg>, group: Option<Group>) -> Prefs {
    let mut p = Prefs::default();
    if let Some(s) = suite { p.suites = vec![s]; }
    if let Some(g) = group { p.groups = vec![g]; }
    p
}

fn server_cfg(suite: Option<Alg>, group: Option<Group>, cert: &str, key: &str) -> ServerConfig {
    let mut cfg = ServerConfig::from_pem(cert, key).unwrap();
    let p = prefs(suite, group);
    cfg.set_suites(&p.suites).unwrap();
    cfg.set_groups(&p.groups).unwrap();
    cfg
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (cert, key, pin) = generate_identity("ferrotls.test").unwrap();
    match a.get(1).map(String::as_str) {
        Some("bulk") => {
            let suite = match a[2].as_str() { "chacha" => Alg::ChaCha20Poly1305, "aes128" => Alg::Aes128Gcm, "aes256" => Alg::Aes256Gcm, _ => panic!("suite") };
            let mib: usize = a.get(3).and_then(|v| v.parse().ok()).unwrap_or(256);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let cfg = server_cfg(Some(suite), None, &cert, &key);
            let srv = std::thread::spawn(move || {
                let (s, _) = l.accept().unwrap();
                let mut t = accept(s, &cfg).unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0usize;
                loop { match t.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => total += n } }
                total
            });
            let ccfg = ClientConfig { pin: pin.clone(), server_name: None, alpn: vec![], identity: None, extra_identities: Vec::new(), identity_resolver: None, prefs: prefs(Some(suite), None), resumption: None };
            let mut t = connect(TcpStream::connect(addr).unwrap(), &ccfg).unwrap();
            let chunk = vec![0x5au8; 16 * 1024];
            let n = mib * 64;
            let start = Instant::now();
            for _ in 0..n { t.write_all(&chunk).unwrap(); }
            t.flush().unwrap();
            let _ = t.writer().close_notify();
            let got = srv.join().unwrap();
            let el = start.elapsed().as_secs_f64();
            println!("bulk {} : {} MiB in {:.2}s = {:.0} MiB/s (server received {} bytes)", a[2], mib, el, mib as f64 / el, got);
        }
        Some("hs") => {
            let group = match a[2].as_str() { "x25519" => Group::X25519, "mlkem" => Group::X25519MlKem768, "p256" => Group::Secp256r1, _ => panic!("group") };
            let secs: u64 = a.get(3).and_then(|v| v.parse().ok()).unwrap_or(10);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let cfg = Arc::new(server_cfg(None, Some(group), &cert, &key));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (st, c2) = (stop.clone(), cfg.clone());
            let srv = std::thread::spawn(move || {
                let mut n = 0u64;
                while let Ok((s, _)) = l.accept() {
                    if st.load(std::sync::atomic::Ordering::Relaxed) { break; }
                    if let Ok(mut t) = accept(s, &c2) { let mut b = [0u8; 1]; let _ = t.read(&mut b); n += 1; }
                }
                n
            });
            let ccfg = ClientConfig { pin: pin.clone(), server_name: None, alpn: vec![], identity: None, extra_identities: Vec::new(), identity_resolver: None, prefs: prefs(None, Some(group)), resumption: None };
            let start = Instant::now();
            let mut done = 0u64;
            while start.elapsed() < Duration::from_secs(secs) {
                let t = connect(TcpStream::connect(addr).unwrap(), &ccfg).unwrap();
                let _ = t.writer().close_notify();
                done += 1;
            }
            let el = start.elapsed().as_secs_f64();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = TcpStream::connect(addr);
            let _ = srv.join();
            println!("hs {} : {} handshakes in {:.1}s = {:.0}/s (client+server both on this machine, so each side gets about half the CPU time)", a[2], done, el, done as f64 / el);
        }
        Some("aead") => {
            // raw AES-GCM seal on 16 KiB records, no TLS, no sockets
            let g = ferrotls::crypto::aes::Gcm::new(&[9u8; 16]);
            let mut buf = vec![0x42u8; 16 * 1024];
            let start = Instant::now();
            let mut n = 0u64;
            while start.elapsed() < Duration::from_secs(3) {
                for i in 0..64u32 {
                    let mut nonce = [0u8; 12];
                    nonce[8..].copy_from_slice(&i.to_be_bytes());
                    std::hint::black_box(g.seal(&nonce, b"hdr", &mut buf));
                }
                n += 64;
            }
            println!("aes-128-gcm seal only: {:.0} MiB/s", (n * 16) as f64 / 1024.0 / start.elapsed().as_secs_f64());
        }
        Some("chacha") => {
            // ChaCha20 keystream XOR and Poly1305 separately, 16 KiB at a time
            let key = [3u8; 32];
            let nonce = [4u8; 12];
            let mut buf = vec![0x42u8; 16 * 1024];
            let start = Instant::now();
            let mut n = 0u64;
            while start.elapsed() < Duration::from_secs(2) {
                for _ in 0..64 { ferrotls::tls::chacha20::xor(&key, 1, &nonce, &mut buf).unwrap(); }
                n += 64;
            }
            println!("chacha20 xor : {:.0} MiB/s", (n * 16) as f64 / 1024.0 / start.elapsed().as_secs_f64());
            let start = Instant::now();
            let mut n = 0u64;
            while start.elapsed() < Duration::from_secs(2) {
                for _ in 0..64 { std::hint::black_box(ferrotls::tls::poly1305::poly1305(&key, &buf)); }
                n += 64;
            }
            println!("poly1305     : {:.0} MiB/s", (n * 16) as f64 / 1024.0 / start.elapsed().as_secs_f64());
        }
        Some("ec") => {
            // constant-time curve operations, per call (single thread)
            for name in ["nistp256", "nistp384", "nistp521"] {
                let c = ferrotls::crypto::ecdsa_ct::CtCurve::by_name(name).unwrap();
                let d = c.generate_scalar().unwrap();
                let q = c.public_key(&d).unwrap();
                let n = 30;
                let t = Instant::now();
                for _ in 0..n { std::hint::black_box(c.public_key(&d).unwrap()); }
                let pk = t.elapsed().as_secs_f64() * 1e3 / n as f64;
                let t = Instant::now();
                for _ in 0..n { std::hint::black_box(c.ecdh(&d, &q).unwrap()); }
                let dh = t.elapsed().as_secs_f64() * 1e3 / n as f64;
                let h = vec![7u8; c.size];
                let t = Instant::now();
                for _ in 0..n { std::hint::black_box(c.sign(&d, &h).unwrap()); }
                let sg = t.elapsed().as_secs_f64() * 1e3 / n as f64;
                println!("{name}: public_key {pk:.2} ms, ecdh {dh:.2} ms, sign {sg:.2} ms");
            }
        }
        Some("ecv") => {
            // ECDSA verification (public data, nist.rs), per call
            for name in ["nistp256", "nistp384", "nistp521"] {
                let c = ferrotls::crypto::nist::Curve::by_name(name).unwrap();
                let (d, q) = c.generate();
                let h = vec![7u8; c.size.min(64)];
                let (r, s) = c.ecdsa_sign(&d, &h).unwrap();
                assert!(c.ecdsa_verify(&q, &h, &r, &s));
                let n = 30;
                let t = Instant::now();
                for _ in 0..n { assert!(std::hint::black_box(c.ecdsa_verify(&q, &h, &r, &s))); }
                println!("{name}: verify {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
            }
        }
        Some("rsa") => {
            // RSA-2048: PSS sign (private exponent) and verify (e = 65537); a[2] = file with n, e, d as hex lines
            use ferrotls::crypto::rsa;
            let txt = std::fs::read_to_string(&a[2]).unwrap();
            let v: Vec<Vec<u8>> = txt.lines().map(|l| ferrotls::tls::util::unhex(l).unwrap()).collect();
            let (n, e, d) = (&v[0], &v[1], &v[2]);
            let salt = [5u8; 32];
            let crt = (v.len() >= 8).then(|| rsa::Crt { p: v[3].clone(), q: v[4].clone(), dp: v[5].clone(), dq: v[6].clone(), qinv: v[7].clone() });
            println!("crt: {}", crt.is_some());
            let sig = rsa::sign_pss_crt(n, e, d, crt.as_ref(), rsa::Hash::Sha256, b"message", &salt).unwrap();
            assert!(rsa::verify_pss(n, e, rsa::Hash::Sha256, b"message", &sig, 32));
            let k = 20;
            let t = Instant::now();
            for _ in 0..k { std::hint::black_box(rsa::sign_pss_crt(n, e, d, crt.as_ref(), rsa::Hash::Sha256, b"message", &salt).unwrap()); }
            println!("rsa-2048 pss sign   : {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / k as f64);
            let t = Instant::now();
            for _ in 0..200 { assert!(std::hint::black_box(rsa::verify_pss(n, e, rsa::Hash::Sha256, b"message", &sig, 32))); }
            println!("rsa-2048 pss verify : {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / 200.0);
        }
        Some("serve") => {
            let cfg = server_cfg(None, None, &std::fs::read_to_string(&a[3]).unwrap(), &std::fs::read_to_string(&a[4]).unwrap());
            let l = TcpListener::bind(&a[2]).unwrap();
            eprintln!("listening");
            for s in l.incoming() { if let Ok(s) = s { if let Ok(mut t) = accept(s, &cfg) { let mut b = [0u8; 1]; let _ = t.read(&mut b); } } }
        }
        _ => eprintln!("usage: bench bulk|hs|serve ..."),
    }
}
