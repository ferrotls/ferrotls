//! TLS 1.3 over TCP with an external PSK, for interop scripts: `tls13_psk_interop client <host:port>` / `tls13_psk_interop server <addr:port>`.
//! Env: FERRO_PSK="identity:hexsecret:sha256|sha384" (required), FERRO_PSK_ONLY=1 (no certificate / no trust roots at all).

use ferrotls::api::{BorrowedStream, ClientConfig, ClientSession, PeerName, PskHash, PskKeyExchange, ServerConfig, ServerSession, Tls13Suite};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    println!("HANDSHAKE FAILED: {what}: {e}");
    std::process::exit(1)
}

fn psk() -> (Vec<u8>, Vec<u8>, PskHash) {
    let v = std::env::var("FERRO_PSK").unwrap_or_else(|_| fail("FERRO_PSK", "missing"));
    let p: Vec<&str> = v.split(':').collect();
    if p.len() != 3 {
        fail("FERRO_PSK", "identity:hexsecret:sha256|sha384");
    }
    let secret: Vec<u8> = (0..p[1].len() / 2).map(|i| u8::from_str_radix(&p[1][2 * i..2 * i + 2], 16).unwrap_or_else(|e| fail("hex", e))).collect();
    (p[0].as_bytes().to_vec(), secret, if p[2] == "sha384" { PskHash::Sha384 } else { PskHash::Sha256 })
}

fn mode() -> PskKeyExchange {
    match std::env::var("FERRO_PSK_KE").as_deref() {
        Ok("only") => PskKeyExchange::KeOnly,
        Ok("both") => PskKeyExchange::DheOrKe,
        _ => PskKeyExchange::Dhe,
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (id, secret, hash) = psk();
    let suites: &[Tls13Suite] = if hash == PskHash::Sha384 { &[Tls13Suite::Aes256GcmSha384] } else { &[Tls13Suite::Aes128GcmSha256] };
    match a.get(1).map(String::as_str) {
        Some("client") => {
            let mut c = ClientConfig::psk_only();
            if std::env::var("FERRO_PSK_DECOY").is_ok() {
                // a PSK the server does not know, offered ahead of the real one
                c = c.with_external_psk_ke(b"decoy-identity", &[7u8; 32], hash, mode()).unwrap_or_else(|e| fail("decoy", e));
            }
            let cfg = Arc::new(c.with_external_psk_ke(&id, &secret, hash, mode()).unwrap_or_else(|e| fail("psk", e)).with_tls13_suites(suites).unwrap());
            let mut sock = TcpStream::connect(&a[2]).unwrap_or_else(|e| fail("connect", e));
            let mut conn = ClientSession::new(cfg, PeerName::try_from("ferro.test").unwrap().to_owned()).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.write_all(std::env::var("FERRO_PSK_MSG").unwrap_or_else(|_| "hello wolfssl".into()).replace("\\r", "\r").replace("\\n", "\n").as_bytes()).and_then(|_| tls.flush()).unwrap_or_else(|e| fail("write", e));
            let mut buf = [0u8; 256];
            let n = tls.read(&mut buf).unwrap_or_else(|e| fail("read", e));
            println!("HANDSHAKE OK");
            println!("PSK: {:?} resumed: {:?} KE: {:?}", conn.used_external_psk(), conn.resumed(), conn.psk_ke());
            println!("REPLY: {}", String::from_utf8_lossy(&buf[..n]));
        }
        Some("server") => {
            let cfg = Arc::new(ServerConfig::psk_only().with_external_psk_ke(&id, &secret, hash, mode()).unwrap_or_else(|e| fail("psk", e)).with_tls13_suites(suites).unwrap());
            let l = TcpListener::bind(&a[2]).unwrap_or_else(|e| fail("bind", e));
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(cfg).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 256];
            let n = tls.read(&mut buf).unwrap_or_else(|e| fail("read", e));
            tls.write_all(b"hello ferro").and_then(|_| tls.flush()).unwrap_or_else(|e| fail("write", e));
            println!("HANDSHAKE OK");
            println!("KE: {:?}", conn.psk_ke());
            println!("PSK: {:?}", conn.psk_identity().map(|i| String::from_utf8_lossy(i).into_owned()));
            println!("GOT: {}", String::from_utf8_lossy(&buf[..n]));
        }
        _ => fail("usage", "client|server <addr>"),
    }
}
