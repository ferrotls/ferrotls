//! Interop client that offers DTLS 1.3 and DTLS 1.2 in one ClientHello (`AutoClient::new_dual`).
//!   dtls_dual_client HOST:PORT ROOT.pem SERVER_NAME      (FERRO_CID=n asks for a connection ID of n bytes)
//! Prints `VERSION: DTLS 1.x` and `HANDSHAKE OK`, sends one line and prints the reply on stdout.
use ferrotls::api::{pem_load, ClientConfig, PeerName, TrustRoots};
use ferrotls::dtls::{AutoClient, DtlsOptions};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn fail(what: &str, e: impl std::fmt::Debug) -> ! {
    eprintln!("{what}: {e:?}");
    std::process::exit(1)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 {
        fail("usage", "HOST:PORT ROOT.pem SERVER_NAME");
    }
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&std::fs::read_to_string(&a[2]).unwrap()).unwrap());
    let cfg = std::sync::Arc::new(ClientConfig::new(&roots).unwrap());
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(&a[1]).unwrap();
    let name = PeerName::try_from(a[3].as_str()).map(|n| n.to_owned()).unwrap_or_else(|e| fail("NAME", e));
    let opts = DtlsOptions { connection_id: std::env::var("FERRO_CID").ok().and_then(|v| v.parse().ok()), ..Default::default() };
    let mut c = AutoClient::new_dual(cfg, name, Instant::now(), opts).unwrap_or_else(|e| fail("NEW", e));
    let mut sent = false;
    let mut buf = vec![0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        while let Some(d) = c.poll_transmit() {
            sock.send(&d).unwrap();
        }
        if !c.is_handshaking() && !sent {
            eprintln!("HANDSHAKE OK");
            eprintln!("VERSION: {}", c.protocol().unwrap_or("?"));
            eprintln!("CID: ours={:?} peer={:?}", c.connection_id().map(ferrotls::tls::util::hex), c.peer_connection_id().map(ferrotls::tls::util::hex));
            c.write(b"ping from ferrotls dual").unwrap_or_else(|e| fail("WRITE", e));
            sent = true;
            continue;
        }
        if let Some(r) = c.read() {
            println!("{}", String::from_utf8_lossy(&r).trim_end());
            c.close();
            while let Some(d) = c.poll_transmit() {
                sock.send(&d).unwrap();
            }
            return;
        }
        if Instant::now() > deadline {
            fail("TIMEOUT", "no reply");
        }
        let wait = c.poll_timeout().map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_millis(200));
        sock.set_read_timeout(Some(wait.clamp(Duration::from_millis(1), Duration::from_millis(200)))).unwrap();
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Err(e) = c.handle_datagram(&buf[..n], Instant::now()) {
                    fail("HANDSHAKE FAILED", e);
                }
            }
            Err(_) => {
                if let Err(e) = c.handle_timeout(Instant::now()) {
                    fail("HANDSHAKE FAILED", e);
                }
            }
        }
    }
}
