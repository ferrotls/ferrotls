//! The QUIC TLS hook driven by hand, with no QUIC transport at all.
//!   quic_tls_hook selftest                              in-memory client and server, prints the agreed secrets
//!   quic_tls_hook server ADDR CERT.pem KEY.pem ALPN     one handshake over TCP (framing below)
//!   quic_tls_hook client ADDR CA.pem SERVERNAME ALPN
//! The TCP framing exists only so that `scripts/interop_go_quic.sh` can run this against Go's crypto/tls QUICConn:
//! `[level u8][len u32 BE][data]`, level 0/1/2 = Initial/Handshake/1-RTT, 255 ends a flight. A real QUIC stack puts the same
//! bytes into CRYPTO frames instead.
use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::quic::handshake::{ClientParams, ServerParams};
use ferrotls::quic::{Direction, Event, Level, QuicTls};
use ferrotls::tls::util::hex;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

fn lv(l: Level) -> (u8, &'static str) {
    match l {
        Level::Initial => (0, "initial"),
        Level::ZeroRtt => (9, "early"),
        Level::Handshake => (1, "handshake"),
        Level::OneRtt => (2, "onertt"),
    }
}

/// Prints events in the format the Go peer uses, and returns whether the handshake completed.
fn report(t: &mut QuicTls, server: bool) -> bool {
    let mut done = false;
    while let Some(ev) = t.poll_event() {
        match ev {
            Event::Secret { level, direction, suite, secret } => {
                // c2s = client write / server read
                let c2s = (direction == Direction::Write) != server;
                println!("SECRET {} {} {:04x} {}", lv(level).1, if c2s { "c2s" } else { "s2c" }, suite.code(), hex(secret.as_slice()));
            }
            Event::HandshakeComplete => done = true,
            Event::EarlyDataRejected => println!("EARLY-REJECTED"),
        }
    }
    done
}

fn send(s: &mut TcpStream, level: u8, data: &[u8]) {
    let mut h = [0u8; 5];
    h[0] = level;
    h[1..].copy_from_slice(&(data.len() as u32).to_be_bytes());
    s.write_all(&h).unwrap();
    s.write_all(data).unwrap();
}

fn flush(t: &mut QuicTls, s: &mut TcpStream) {
    for (l, d) in t.take_handshake_data() {
        send(s, lv(l).0, &d);
    }
    send(s, 255, &[]);
}

fn read_flight(t: &mut QuicTls, s: &mut TcpStream) -> Result<(), String> {
    loop {
        let mut h = [0u8; 5];
        s.read_exact(&mut h).map_err(|e| e.to_string())?;
        if h[0] == 255 {
            return Ok(());
        }
        let mut d = vec![0u8; u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize];
        s.read_exact(&mut d).map_err(|e| e.to_string())?;
        let l = match h[0] {
            0 => Level::Initial,
            1 => Level::Handshake,
            _ => Level::OneRtt,
        };
        t.read_handshake(l, &d).map_err(|e| e.to_string())?;
    }
}

fn die(t: &QuicTls, what: &str, e: String) -> ! {
    println!("ERR {what}: {e} alert={:?}", t.alert());
    std::process::exit(1)
}

fn run(mut t: QuicTls, mut s: TcpStream, server: bool) {
    let mut done = false;
    if !server {
        t.advance().unwrap_or_else(|e| die(&t, "advance", e.to_string()));
        report(&mut t, false);
        flush(&mut t, &mut s);
    }
    while !done {
        if let Err(e) = read_flight(&mut t, &mut s) {
            die(&t, "read", e);
        }
        if let Err(e) = t.advance() {
            // tell the peer nothing more is coming; the alert is for the QUIC CONNECTION_CLOSE frame
            die(&t, "advance", e.to_string());
        }
        done = report(&mut t, server);
        flush(&mut t, &mut s);
    }
    if !server {
        // the server's NewSessionTicket, a 1-RTT CRYPTO frame
        s.set_read_timeout(Some(std::time::Duration::from_secs(3))).ok();
        let _ = read_flight(&mut t, &mut s);
    }
    println!("PEERTP {}", t.peer_transport_parameters().map(|b| hex(&b)).unwrap_or_default());
    println!("ECH {}", t.ech_accepted().unwrap_or(false));
    if server {
        println!("SNI {}", t.server_name().unwrap_or(""));
    }
    println!("RESUMED {}", t.resumed());
    println!("ALPN {}", String::from_utf8_lossy(t.alpn_protocol().unwrap_or_default()));
    println!("DONE");
}

fn selftest() {
    let (ca, ca_key) = ferrotls::tls::conn::generate_local_ca("example CA", &["localhost"]).unwrap();
    let (cert, key) = ferrotls::tls::conn::issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&ca).unwrap());
    let cc = ClientConfig::new(&roots).unwrap().with_alpn(&[b"h3"]).unwrap();
    let sc = ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap().with_alpn(&[b"h3"]).unwrap();
    let mut c = QuicTls::client(ClientParams { config: Arc::new(cc), server_name: PeerName::try_from("localhost".to_string()).unwrap(), early_data: false }, vec![1, 0]).unwrap();
    let mut s = QuicTls::server(ServerParams { config: Arc::new(sc) }, vec![2, 0]).unwrap();
    for _ in 0..8 {
        c.advance().unwrap();
        println!("-- client");
        let cd = report(&mut c, false);
        for (l, d) in c.take_handshake_data() {
            println!("   client sends {} bytes at {l:?}", d.len());
            s.read_handshake(l, &d).unwrap();
        }
        s.advance().unwrap();
        println!("-- server");
        let sd = report(&mut s, true);
        for (l, d) in s.take_handshake_data() {
            println!("   server sends {} bytes at {l:?}", d.len());
            c.read_handshake(l, &d).unwrap();
        }
        if cd && sd {
            break;
        }
    }
    println!("complete: client={} server={}", c.is_complete(), s.is_complete());
}

fn conns() -> usize {
    std::env::var("FERRO_CONNS").ok().and_then(|v| v.parse().ok()).unwrap_or(1)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("selftest") => selftest(),
        Some("server") => {
            let l = TcpListener::bind(&a[2]).unwrap();
            println!("LISTENING");
            let cert = std::fs::read_to_string(&a[3]).unwrap();
            let key = std::fs::read_to_string(&a[4]).unwrap();
            let sc = ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap().with_alpn(&[a[5].as_bytes()]).unwrap().with_session_tickets(None).unwrap();
            let sc = match (std::env::var("FERRO_ECH_CONFIG"), std::env::var("FERRO_ECH_KEY")) {
                (Ok(c), Ok(k)) => sc.with_ech(&[(std::fs::read(c).unwrap(), std::fs::read(k).unwrap(), true)]).unwrap(),
                _ => sc,
            };
            // FERRO_EARLY=1: accept 0-RTT (RFC 9001 section 4.6); FERRO_CONNS=<n>: serve n connections with one configuration
            let sc = if std::env::var("FERRO_EARLY").is_ok() { sc.with_early_data(1).unwrap() } else { sc };
            let sc = Arc::new(sc);
            for i in 1..=conns() {
                let (sock, _) = l.accept().unwrap();
                if conns() > 1 {
                    println!("CONN {i}");
                }
                run(QuicTls::server(ServerParams { config: sc.clone() }, vec![4, 1, 0xcc]).unwrap(), sock, true);
            }
        }
        Some("client") => {
            let ca = std::fs::read_to_string(&a[3]).unwrap();
            let mut roots = TrustRoots::empty();
            roots.add_parsable_certificates(pem_load::certs(&ca).unwrap());
            let cc = ClientConfig::new(&roots).unwrap().with_alpn(&[a[5].as_bytes()]).unwrap();
            let cc = match std::env::var("FERRO_ECH_LIST") {
                Ok(l) => cc.with_ech(&std::fs::read(l).unwrap()).unwrap(),
                _ => cc,
            };
            let cc = Arc::new(cc);
            for i in 1..=conns() {
                let sock = TcpStream::connect(&a[2]).unwrap();
                if conns() > 1 {
                    println!("CONN {i}");
                }
                let name = PeerName::try_from(a[4].clone()).unwrap();
                let early = std::env::var("FERRO_EARLY").is_ok();
                run(QuicTls::client(ClientParams { config: cc.clone(), server_name: name, early_data: early }, vec![1, 2, 0xaa, 0xbb]).unwrap(), sock, false);
            }
        }
        _ => eprintln!("usage: quic_tls_hook selftest | server ADDR CERT KEY ALPN | client ADDR CA NAME ALPN"),
    }
}
