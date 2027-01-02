//! STARTTLS client: `starttls_client <smtp|imap|pop3|ldap> <host> <port> <ca.pem>`
//!
//! Negotiates the upgrade, completes a verified TLS handshake (no way to skip verification), sends one line over TLS and
//! prints what comes back. The server name used for verification is `<host>`.

use ferrotls::api::{pem_load, ClientConfig, PeerName, TrustRoots};
use ferrotls::starttls::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        eprintln!("usage: starttls_client <smtp|imap|pop3|ldap> <host> <port> <ca.pem>");
        std::process::exit(2);
    }
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&std::fs::read_to_string(&a[4]).expect("ca.pem")).expect("parse ca.pem"));
    let cfg = Arc::new(ClientConfig::new(&roots).expect("config"));
    let sock = TcpStream::connect((a[2].as_str(), a[3].parse::<u16>().expect("port"))).expect("connect");
    let mut p = Plain::new(sock);
    let r = match a[1].as_str() {
        "smtp" => smtp_negotiate(&mut p, "client.example"),
        "imap" => imap_negotiate(&mut p),
        "pop3" => pop3_negotiate(&mut p),
        "ldap" => ldap_negotiate(&mut p),
        other => panic!("unknown protocol {other}"),
    };
    if let Err(e) = r {
        eprintln!("STARTTLS not available: {e}");
        std::process::exit(1);
    }
    let mut tls = match upgrade_client(p, cfg, PeerName::try_from(a[2].clone()).expect("host name")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("upgrade failed: {e}");
            std::process::exit(1);
        }
    };
    // Anything learned in plaintext (capabilities, banner) is discarded here; a real client asks again over TLS.
    tls.write_all(b"hello over starttls\n").unwrap();
    tls.flush().unwrap();
    let mut buf = [0u8; 256];
    let n = tls.read(&mut buf).unwrap();
    println!("{} {}", tls.conn.protocol().unwrap_or("?"), String::from_utf8_lossy(&buf[..n]).trim_end());
}
