//! A DTLS server for both versions (`AutoListener`) for interop checks: `dtls_auto_server <port> <cert chain pem> <key pem>`.
//! Prints `VERSION: ...` and the first message it receives on stdout, echoes it, and leaves when the peer closes.

use ferrotls::api::{pem_load, ServerConfig};
use ferrotls::dtls::{AutoAccept, AutoListener, AutoServer};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 {
        eprintln!("usage: dtls_auto_server <port> <cert chain pem> <key pem>");
        std::process::exit(2);
    }
    let cfg = ServerConfig::new(pem_load::certs(&std::fs::read_to_string(&a[2]).unwrap()).unwrap(), pem_load::private_key(&std::fs::read_to_string(&a[3]).unwrap()).unwrap().unwrap()).unwrap();
    let sock = UdpSocket::bind(format!("127.0.0.1:{}", a[1])).unwrap();
    eprintln!("listening");
    let l = AutoListener::new(&cfg, Instant::now()).unwrap();
    let mut buf = vec![0u8; 65536];
    let mut session: Option<(std::net::SocketAddr, AutoServer)> = None;
    let (mut announced, mut replied) = (false, false);
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some((peer, s)) = session.as_mut() {
            while let Some(d) = s.poll_transmit() {
                sock.send_to(&d, *peer).unwrap();
            }
            if !s.is_handshaking() && !announced {
                announced = true;
                eprintln!("HANDSHAKE OK");
                eprintln!("VERSION: {}", s.protocol().unwrap_or("?"));
            }
            if let Some(r) = s.read() {
                println!("{}", String::from_utf8_lossy(&r).trim_end());
                s.write(&r).unwrap();
                replied = true;
                continue;
            }
            if replied && s.peer_closed() {
                eprintln!("PEER CLOSED");
                return;
            }
        }
        let wait = session.as_ref().and_then(|(_, s)| s.poll_timeout()).map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_millis(200));
        sock.set_read_timeout(Some(wait.clamp(Duration::from_millis(1), Duration::from_millis(200)))).unwrap();
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => match session.as_mut() {
                Some((p, s)) if *p == from => {
                    if let Err(e) = s.handle_datagram(&buf[..n], Instant::now()) {
                        eprintln!("HANDSHAKE FAILED: {e:?}");
                        std::process::exit(1);
                    }
                }
                Some(_) => {}
                None => match l.accept(from.to_string().as_bytes(), &buf[..n], Instant::now()) {
                    AutoAccept::Reply(r) => {
                        sock.send_to(&r, from).unwrap();
                    }
                    AutoAccept::Session(s) => session = Some((from, *s)),
                    AutoAccept::Ignore => {}
                },
            },
            Err(_) => {
                if let Some((_, s)) = session.as_mut() {
                    if let Err(e) = s.handle_timeout(Instant::now()) {
                        eprintln!("HANDSHAKE FAILED: {e:?}");
                        std::process::exit(1);
                    }
                }
            }
        }
    }
    eprintln!("TIMEOUT");
    std::process::exit(1);
}
