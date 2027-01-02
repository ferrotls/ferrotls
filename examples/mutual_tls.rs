//! Mutual TLS, self-contained: `cargo run --release --example mutual_tls`
//!
//! Makes a local CA, issues a server and a client certificate, runs a server that *requires* a client certificate,
//! then connects twice: once with a certificate (served) and once without (refused). Exits non-zero if either
//! outcome differs from what is expected.

use ferrotls::api::{identity, pem_load, BorrowedStream, ClientAuth, ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, TrustRoots};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

fn roots(ca_pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(ca_pem).unwrap());
    r
}

fn main() {
    let (ca, ca_key) = identity::local_ca("mutual-tls demo CA", &["localhost", "127.0.0.1"]).unwrap();
    let (s_cert, s_key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    let (c_cert, c_key) = identity::issue(&ca, &ca_key, &["127.0.0.1"]).unwrap();

    let server_cfg = Arc::new(
        ServerConfig::new(pem_load::certs(&s_cert).unwrap(), pem_load::private_key(&s_key).unwrap().unwrap())
            .unwrap()
            .with_client_auth(&roots(&ca), ClientAuth::Required)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = ServerSession::new(server_cfg.clone()).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 256];
            match tls.read(&mut buf) {
                Ok(n) if n > 0 => {
                    let _ = tls.write_all(&buf[..n]).and_then(|_| tls.flush());
                    println!("server: served a client that presented a verified certificate");
                }
                other => println!("server: refused/ended connection ({:?})", other.map_err(|e| e.to_string())),
            }
            conn.close();
            let _ = conn.pump(&mut sock);
        }
    });

    let name = || PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let mut ok = true;

    // 1. with a client certificate
    let with_id = ClientConfig::new(&roots(&ca))
        .unwrap()
        .with_identity(pem_load::certs(&c_cert).unwrap(), pem_load::private_key(&c_key).unwrap().unwrap())
        .unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(with_id), name()).unwrap();
    let mut tls = BorrowedStream::new(&mut conn, &mut sock);
    tls.write_all(b"hello with certificate").unwrap();
    let mut got = [0u8; 22];
    match tls.read_exact(&mut got) {
        Ok(()) => println!("client (with certificate): echo received"),
        Err(e) => {
            println!("client (with certificate): UNEXPECTED failure: {e}");
            ok = false;
        }
    }
    conn.close();
    let _ = conn.pump(&mut sock);

    // 2. without a client certificate: must fail
    let without = ClientConfig::new(&roots(&ca)).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(without), name()).unwrap();
    let mut tls = BorrowedStream::new(&mut conn, &mut sock);
    let _ = tls.write_all(b"hello without certificate");
    let mut got = [0u8; 8];
    match tls.read(&mut got) {
        Ok(n) if n > 0 => {
            println!("client (no certificate): UNEXPECTEDLY served");
            ok = false;
        }
        r => println!("client (no certificate): refused as expected ({:?})", r.map_err(|e| e.to_string())),
    }
    drop(sock);
    srv.join().unwrap();
    std::process::exit(if ok { 0 } else { 1 });
}
