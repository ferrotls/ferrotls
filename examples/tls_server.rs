//! Minimal TLS echo server: `tls_server <addr:port> <dir>`
//!
//! `<dir>` holds `cert.pem` and `key.pem`. If they are missing, a local certificate authority and a server
//! certificate for localhost/127.0.0.1/::1 are generated into `<dir>` (`ca.pem` is what a client should trust;
//! `ca-key.pem` must stay private). Development use only; for real names use a certificate from a public CA.
//! Each connection is served on its own thread: whatever the client sends is echoed back.

use ferrotls::api::{identity, pem_load, BorrowedStream, ServerConfig, ServerSession};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: tls_server <addr:port> <dir>");
        std::process::exit(2);
    }
    let dir = Path::new(&args[2]);
    std::fs::create_dir_all(dir).expect("create dir");
    let (cert_p, key_p) = (dir.join("cert.pem"), dir.join("key.pem"));
    if !cert_p.exists() || !key_p.exists() {
        let (ca, ca_key) = identity::local_ca("FerroTLS dev CA", &["localhost", "127.0.0.1", "::1"]).expect("local ca");
        let (cert, key) = identity::issue(&ca, &ca_key, &["localhost", "127.0.0.1", "::1"]).expect("issue");
        std::fs::write(dir.join("ca.pem"), ca).unwrap();
        std::fs::write(dir.join("ca-key.pem"), ca_key).unwrap();
        std::fs::write(&cert_p, cert).unwrap();
        std::fs::write(&key_p, key).unwrap();
        eprintln!("generated a development CA and certificate in {}", dir.display());
    }
    let cert = std::fs::read_to_string(&cert_p).unwrap();
    let key = std::fs::read_to_string(&key_p).unwrap();
    let cfg = Arc::new(
        ServerConfig::new(pem_load::certs(&cert).expect("cert"), pem_load::private_key(&key).expect("key").expect("no key in key.pem"))
            .expect("server config")
            .with_alpn(&[b"http/1.1"])
            .expect("alpn"),
    );
    let listener = TcpListener::bind(&args[1]).expect("bind");
    eprintln!("listening on {}", listener.local_addr().unwrap());
    for sock in listener.incoming() {
        let Ok(mut sock) = sock else { continue };
        let cfg = cfg.clone();
        std::thread::spawn(move || {
            let Ok(mut conn) = ServerSession::new(cfg) else { return };
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 4096];
            loop {
                match tls.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tls.write_all(&buf[..n]).and_then(|_| tls.flush()).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        eprintln!("connection ended: {e}");
                        break;
                    }
                }
            }
            conn.close();
            let _ = conn.pump(&mut sock);
        });
    }
}
