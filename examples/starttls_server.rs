//! STARTTLS echo server for one connection: `starttls_server <smtp|imap|pop3|ldap> <port> <cert.pem> <key.pem>`
//!
//! Speaks just enough of the plaintext protocol to offer and accept the upgrade (not a mail or directory server),
//! then echoes what the client sends over TLS. Used by scripts/interop_starttls.sh with OpenSSL `s_client -starttls`.

use ferrotls::api::{pem_load, ServerConfig};
use ferrotls::starttls::{upgrade_server, Plain, LDAP_STARTTLS_REQUEST};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        eprintln!("usage: starttls_server <smtp|imap|pop3|ldap> <port> <cert.pem> <key.pem>");
        std::process::exit(2);
    }
    let cert = std::fs::read_to_string(&a[3]).expect("cert");
    let key = std::fs::read_to_string(&a[4]).expect("key");
    let cfg = Arc::new(ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().expect("private key")).unwrap());
    let l = TcpListener::bind(("127.0.0.1", a[2].parse::<u16>().expect("port"))).expect("bind");
    eprintln!("listening");
    let (s, _) = l.accept().expect("accept");
    let mut p = Plain::new(s);
    match a[1].as_str() {
        "smtp" => {
            p.write_all(b"220 localhost ESMTP ferrotls-example\r\n").unwrap();
            let _ehlo = p.read_line().unwrap();
            p.write_all(b"250-localhost\r\n250-8BITMIME\r\n250 STARTTLS\r\n").unwrap();
            let c = p.read_line().unwrap();
            assert!(c.eq_ignore_ascii_case(b"STARTTLS"), "got {:?}", String::from_utf8_lossy(&c));
            p.write_all(b"220 2.0.0 Ready to start TLS\r\n").unwrap();
        }
        "imap" => {
            p.write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n").unwrap();
            loop {
                let l = String::from_utf8_lossy(&p.read_line().unwrap()).into_owned();
                let mut it = l.splitn(2, ' ');
                let (tag, cmd) = (it.next().unwrap_or("*"), it.next().unwrap_or("").to_ascii_uppercase());
                match cmd.as_str() {
                    "CAPABILITY" => p.write_all(format!("* CAPABILITY IMAP4rev1 STARTTLS\r\n{tag} OK CAPABILITY done\r\n").as_bytes()).unwrap(),
                    "STARTTLS" => {
                        p.write_all(format!("{tag} OK Begin TLS negotiation now\r\n").as_bytes()).unwrap();
                        break;
                    }
                    _ => p.write_all(format!("{tag} BAD unsupported\r\n").as_bytes()).unwrap(),
                }
            }
        }
        "pop3" => {
            p.write_all(b"+OK POP3 ready\r\n").unwrap();
            loop {
                let c = p.read_line().unwrap();
                if c.eq_ignore_ascii_case(b"STLS") {
                    p.write_all(b"+OK Begin TLS negotiation\r\n").unwrap();
                    break;
                } else if c.eq_ignore_ascii_case(b"CAPA") {
                    p.write_all(b"+OK\r\nSTLS\r\n.\r\n").unwrap();
                } else {
                    p.write_all(b"-ERR\r\n").unwrap();
                }
            }
        }
        "ldap" => {
            let m = p.read_ber_message().unwrap();
            // OpenSSL uses its own message id; accept any id but require the StartTLS OID
            assert!(m.windows(22).any(|w| w == &LDAP_STARTTLS_REQUEST[9..]), "not a StartTLS request");
            let id = m[4]; // short-form INTEGER message id
            p.write_all(&[0x30, 0x0c, 0x02, 0x01, id, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]).unwrap();
        }
        other => panic!("unknown protocol {other}"),
    }
    let mut tls = upgrade_server(p, cfg).expect("TLS upgrade");
    eprintln!("upgraded: {:?}", tls.conn.protocol());
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                tls.write_all(&buf[..n]).unwrap();
                tls.flush().unwrap();
            }
            Err(e) => {
                eprintln!("read ended: {e}");
                break;
            }
        }
    }
}
