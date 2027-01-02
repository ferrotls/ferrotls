//! STARTTLS upgrade (src/starttls.rs): SMTP, IMAP, POP3 and LDAP dialogues against in-process servers over TCP, refusal
//! paths, the plaintext-injection guard on both sides, and certificate verification after the upgrade.
//! The same negotiators are also run against OpenSSL in scripts/interop_starttls.sh.

use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::starttls::*;
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

struct Pki {
    ca: String,
    cert: String,
    key: String,
}

fn pki() -> Pki {
    let (ca, ca_key) = generate_local_ca("starttls test CA", &["localhost", "127.0.0.1"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost", "127.0.0.1"]).unwrap();
    Pki { ca, cert, key }
}

fn server_cfg(p: &Pki) -> Arc<ServerConfig> {
    Arc::new(ServerConfig::new(pem_load::certs(&p.cert).unwrap(), pem_load::private_key(&p.key).unwrap().unwrap()).unwrap())
}

fn client_cfg(p: &Pki) -> Arc<ClientConfig> {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca).unwrap());
    Arc::new(ClientConfig::new(&r).unwrap())
}

#[derive(Clone, Copy, PartialEq)]
enum Proto {
    Smtp,
    Imap,
    Pop3,
    Ldap,
}

/// What the fake server does at the upgrade point.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Normal,
    /// SMTP: does not advertise STARTTLS. IMAP: no STARTTLS capability. POP3: -ERR. LDAP: result code 2.
    Refuse,
    /// Appends plaintext right after the "go ahead" reply, in the same write.
    InjectAfterReply,
}

/// Accepts one connection, runs the plaintext dialogue, upgrades, then echoes one chunk over TLS.
fn serve(proto: Proto, mode: Mode, cfg: Arc<ServerConfig>) -> (SocketAddr, JoinHandle<Result<(), String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || -> Result<(), String> {
        let (s, _) = l.accept().map_err(|e| e.to_string())?;
        let mut p = Plain::new(s);
        let e = |x: std::io::Error| x.to_string();
        let go: Vec<u8> = match proto {
            Proto::Smtp => {
                p.write_all(b"220 test ESMTP\r\n").map_err(e)?;
                let l = p.read_line().map_err(e)?;
                assert!(l.starts_with(b"EHLO "));
                if mode == Mode::Refuse {
                    p.write_all(b"250-test\r\n250 8BITMIME\r\n").map_err(e)?;
                    return Ok(());
                }
                p.write_all(b"250-test\r\n250-8BITMIME\r\n250 STARTTLS\r\n").map_err(e)?;
                assert_eq!(p.read_line().map_err(e)?, b"STARTTLS");
                b"220 Ready to start TLS\r\n".to_vec()
            }
            Proto::Imap => {
                p.write_all(b"* OK IMAP ready\r\n").map_err(e)?;
                assert_eq!(p.read_line().map_err(e)?, b"a001 CAPABILITY");
                if mode == Mode::Refuse {
                    p.write_all(b"* CAPABILITY IMAP4rev1\r\na001 OK done\r\n").map_err(e)?;
                    return Ok(());
                }
                p.write_all(b"* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK done\r\n").map_err(e)?;
                assert_eq!(p.read_line().map_err(e)?, b"a002 STARTTLS");
                b"a002 OK Begin TLS negotiation now\r\n".to_vec()
            }
            Proto::Pop3 => {
                p.write_all(b"+OK POP3 ready\r\n").map_err(e)?;
                assert_eq!(p.read_line().map_err(e)?, b"STLS");
                if mode == Mode::Refuse {
                    p.write_all(b"-ERR no TLS\r\n").map_err(e)?;
                    return Ok(());
                }
                b"+OK Begin TLS negotiation\r\n".to_vec()
            }
            Proto::Ldap => {
                let m = p.read_ber_message().map_err(e)?;
                assert_eq!(m, LDAP_STARTTLS_REQUEST);
                // LDAPMessage{ id 1, ExtendedResponse{ resultCode, matchedDN "", diagnosticMessage "" } }
                let code = if mode == Mode::Refuse { 2u8 } else { 0 };
                vec![0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00]
            }
        };
        let mut out = go;
        if mode == Mode::InjectAfterReply {
            out.extend_from_slice(b"EVIL PLAINTEXT\r\n");
        }
        p.write_all(&out).map_err(e)?;
        let mut tls = upgrade_server(p, cfg).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).map_err(e)?;
        tls.write_all(&buf[..n]).map_err(e)?;
        tls.flush().map_err(e)?;
        Ok(())
    });
    (addr, h)
}

fn client_negotiate(proto: Proto, p: &mut Plain<TcpStream>) -> Result<(), StarttlsError> {
    match proto {
        Proto::Smtp => smtp_negotiate(p, "client.test"),
        Proto::Imap => imap_negotiate(p),
        Proto::Pop3 => pop3_negotiate(p),
        Proto::Ldap => ldap_negotiate(p),
    }
}

fn run_ok(proto: Proto) {
    let k = pki();
    let (addr, srv) = serve(proto, Mode::Normal, server_cfg(&k));
    let mut p = Plain::new(TcpStream::connect(addr).unwrap());
    client_negotiate(proto, &mut p).expect("negotiate");
    let mut tls = upgrade_client(p, client_cfg(&k), PeerName::try_from("localhost".to_string()).unwrap()).expect("upgrade");
    assert_eq!(tls.conn.protocol(), Some("TLS 1.3"));
    tls.write_all(b"hello over starttls").unwrap();
    tls.flush().unwrap();
    let mut buf = [0u8; 64];
    let n = tls.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello over starttls");
    srv.join().unwrap().expect("server side");
}

#[test]
fn smtp_upgrade() {
    run_ok(Proto::Smtp);
}
#[test]
fn imap_upgrade() {
    run_ok(Proto::Imap);
}
#[test]
fn pop3_upgrade() {
    run_ok(Proto::Pop3);
}
#[test]
fn ldap_upgrade() {
    run_ok(Proto::Ldap);
}

fn run_refused(proto: Proto) {
    let k = pki();
    let (addr, srv) = serve(proto, Mode::Refuse, server_cfg(&k));
    let mut p = Plain::new(TcpStream::connect(addr).unwrap());
    match client_negotiate(proto, &mut p) {
        Err(StarttlsError::Refused(_)) => {}
        other => panic!("expected Refused, got {other:?}"),
    }
    drop(p);
    let _ = srv.join();
}

#[test]
fn refusal_is_an_error_never_a_plaintext_fallback() {
    for p in [Proto::Smtp, Proto::Imap, Proto::Pop3, Proto::Ldap] {
        run_refused(p);
    }
}

#[test]
fn plaintext_injected_after_the_server_reply_is_refused() {
    for proto in [Proto::Smtp, Proto::Imap, Proto::Pop3, Proto::Ldap] {
        let k = pki();
        let (addr, srv) = serve(proto, Mode::InjectAfterReply, server_cfg(&k));
        let mut p = Plain::new(TcpStream::connect(addr).unwrap());
        // the server's reply and the injected bytes leave in one write, so they arrive together
        client_negotiate(proto, &mut p).expect("negotiate");
        // the reply and the injected bytes left in one write; the negotiator's read took both, so the guard buffer holds the rest
        assert!(p.pending() > 0, "{} pending", p.pending());
        match upgrade_client(p, client_cfg(&k), PeerName::try_from("localhost".to_string()).unwrap()) {
            Err(StarttlsError::PlaintextPending(n)) => assert!(n > 0),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("upgrade must refuse while plaintext is pending"),
        }
        let _ = srv.join();
    }
}

#[test]
fn guard_refuses_pending_bytes_directly() {
    // deterministic check of the guard itself: bytes that arrived after the line we consumed
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(b"+OK go\r\nINJECTED\r\n").unwrap();
        thread::sleep(std::time::Duration::from_millis(200));
    });
    let mut p = Plain::new(TcpStream::connect(addr).unwrap());
    assert_eq!(p.read_line().unwrap(), b"+OK go");
    assert!(p.pending() > 0);
    match p.into_inner() {
        Err(StarttlsError::PlaintextPending(n)) => assert_eq!(n, b"INJECTED\r\n".len()),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("into_inner must refuse"),
    }
    t.join().unwrap();
}

#[test]
fn server_side_pipelined_commands_before_the_handshake_are_refused() {
    let k = pki();
    let cfg = server_cfg(&k);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut p = Plain::new(s);
        assert_eq!(p.read_line().unwrap(), b"STLS");
        p.write_all(b"+OK\r\n").unwrap();
        upgrade_server(p, cfg).map(|_| ())
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(b"STLS\r\nUSER evil\r\n").unwrap(); // second command pipelined in plaintext
    let mut buf = [0u8; 16];
    let _ = c.read(&mut buf);
    match t.join().unwrap() {
        Err(StarttlsError::PlaintextPending(n)) => assert_eq!(n, b"USER evil\r\n".len()),
        Err(e) => panic!("unexpected: {e}"),
        Ok(()) => panic!("must refuse"),
    }
}

#[test]
fn certificate_is_verified_after_the_upgrade() {
    let k = pki();
    let (addr, srv) = serve(Proto::Pop3, Mode::Normal, server_cfg(&k));
    let mut p = Plain::new(TcpStream::connect(addr).unwrap());
    pop3_negotiate(&mut p).unwrap();
    // wrong name: the certificate is for localhost / 127.0.0.1
    match upgrade_client(p, client_cfg(&k), PeerName::try_from("mail.example.org".to_string()).unwrap()) {
        Err(StarttlsError::Tls(_)) => {}
        Err(e) => panic!("expected a TLS certificate error, got {e}"),
        Ok(_) => panic!("a wrong name must not be accepted"),
    }
    let _ = srv.join();
}

#[test]
fn over_long_plaintext_line_is_cut_off() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let junk = vec![b'A'; 64 * 1024];
        let _ = s.write_all(&junk);
    });
    let mut p = Plain::new(TcpStream::connect(addr).unwrap());
    assert!(p.read_line().is_err());
    let _ = t.join();
}

/// In-memory stream: reads from a fixed byte string, discards writes.
struct Mem {
    rx: Vec<u8>,
    pos: usize,
}
impl Read for Mem {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.rx.len() - self.pos);
        b[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
impl Write for Mem {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn negotiators_survive_hostile_replies_without_panicking_or_accepting() {
    // xorshift, fixed seed: random and mutated server replies must end in an error (never a panic, never a bogus success)
    let mut x = 0x2545F4914F6CDD1Du64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let seeds: [&[u8]; 4] = [
        b"220 ok\r\n250-a\r\n250 STARTTLS\r\n220 go\r\n",
        b"* OK hi\r\n* CAPABILITY STARTTLS\r\na001 OK\r\na002 OK go\r\n",
        b"+OK hi\r\n+OK go\r\n",
        &[0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
    ];
    let mut accepted_mutants = 0;
    for round in 0..20_000 {
        let mut data = seeds[round % 4].to_vec();
        match next() % 4 {
            0 => (0..(next() % 4 + 1)).for_each(|_| { let i = next() as usize % data.len(); data[i] ^= 1 << (next() % 8); }),
            1 => data.truncate(next() as usize % data.len()),
            2 => data = (0..(next() % 300)).map(|_| next() as u8).collect(),
            _ => data.extend((0..(next() % 20)).map(|_| next() as u8)),
        }
        let mut p = Plain::new(Mem { rx: data.clone(), pos: 0 });
        let r = match round % 4 {
            0 => smtp_negotiate(&mut p, "x"),
            1 => imap_negotiate(&mut p),
            2 => pop3_negotiate(&mut p),
            _ => ldap_negotiate(&mut p),
        };
        if r.is_ok() {
            accepted_mutants += 1;
            // success is only allowed if the reply really was a valid success for that protocol
            let s = String::from_utf8_lossy(&data).to_ascii_uppercase();
            match round % 4 {
                0 => assert!(s.contains("220") && s.contains("STARTTLS")),
                1 => assert!(s.contains("A002 OK") && s.contains("STARTTLS")),
                2 => assert!(s.contains("+OK")),
                _ => assert!(data.windows(3).any(|w| w == [0x0a, 0x01, 0x00])),
            }
        }
    }
    eprintln!("{accepted_mutants} of 20000 mutated replies were still valid successes");
}
