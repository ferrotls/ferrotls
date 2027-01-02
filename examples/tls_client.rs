//! Minimal TLS client: `tls_client <host> [port] [ca.pem]`
//!
//! Connects, verifies the server certificate chain and host name, sends a plain HTTP/1.1 request and prints the
//! response head. Trust comes from the system bundle (Linux files) or, when given, from `ca.pem`.
//! There is deliberately no switch to skip verification.

use ferrotls::api::{pem_load, ClientConfig, ClientSession, PeerName, SecureStream, TrustRoots};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: tls_client <host> [port] [ca.pem]");
        std::process::exit(2);
    }
    let host = args[1].clone();
    let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(443);
    let roots = match args.get(3) {
        Some(path) => {
            let pem = std::fs::read_to_string(path).expect("read ca.pem");
            let mut r = TrustRoots::empty();
            let (ok, bad) = r.add_parsable_certificates(pem_load::certs(&pem).expect("parse ca.pem"));
            eprintln!("trust roots from {path}: {ok} usable, {bad} unusable");
            r
        }
        None => TrustRoots::from_system().expect("system trust store (Linux bundle files only)"),
    };
    let cfg = Arc::new(ClientConfig::new(&roots).expect("client config").with_alpn(&[b"http/1.1"]).expect("alpn"));
    let name = PeerName::try_from(host.clone()).expect("valid host name");
    let sock = TcpStream::connect((host.as_str(), port)).expect("tcp connect");
    let conn = ClientSession::new(cfg, name).expect("session");
    let mut tls = SecureStream::new(conn, sock);
    write!(tls, "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").expect("write");
    tls.flush().expect("flush");
    // read until the end of the response head (or EOF), so a server that keeps the connection open does not hang us
    let mut body = Vec::new();
    let mut buf = [0u8; 4096];
    while !body.windows(4).any(|w| w == b"\r\n\r\n") {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(e) => {
                eprintln!("read ended with: {e}");
                break;
            }
        }
    }
    eprintln!("protocol: {:?}, alpn: {:?}", tls.conn.protocol(), tls.conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()));
    let text = String::from_utf8_lossy(&body);
    println!("{}", text.lines().take(12).collect::<Vec<_>>().join("\n"));
}
