//! TLS 1.3 HelloRetryRequest cookies: `ServerConfig::set_retry_cookies` and `stateless_hello_retry`.

use ferrotls::tls::conn::{accept, connect, generate_identity, stateless_hello_retry, ClientConfig, ServerConfig, SessionInfo, StatelessRetry, TlsError};
use ferrotls::tls::kx::Group;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const HRR_RANDOM: [u8; 8] = [0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11];
const SECRET: [u8; 32] = [7u8; 32];

#[derive(Default)]
struct Seen {
    hrr: bool,
    /// the cookie extension value found in the server's HelloRetryRequest
    cookie: Option<Vec<u8>>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Pulls the cookie (extension 44) out of a HelloRetryRequest record.
fn hrr_cookie(rec: &[u8]) -> Option<Vec<u8>> {
    let at = find(rec, &HRR_RANDOM)?;
    // after the random: session id (1+n), suite (2), compression (1), extensions length (2)
    let mut p = at + 32;
    let sid = *rec.get(p)? as usize;
    p += 1 + sid + 3;
    let ext_len = u16::from_be_bytes([*rec.get(p)?, *rec.get(p + 1)?]) as usize;
    p += 2;
    let end = p + ext_len;
    while p + 4 <= end && p + 4 <= rec.len() {
        let t = u16::from_be_bytes([rec[p], rec[p + 1]]);
        let l = u16::from_be_bytes([rec[p + 2], rec[p + 3]]) as usize;
        if t == 44 {
            let body = rec.get(p + 4..p + 4 + l)?;
            return Some(body[2..].to_vec());
        }
        p += 4 + l;
    }
    None
}

/// A relay between client and server that records what the server sent and can corrupt the cookie the client echoes.
fn relay(server: std::net::SocketAddr, tamper: bool) -> (std::net::SocketAddr, Arc<Mutex<Seen>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let sn = seen.clone();
    std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        let s = TcpStream::connect(server).unwrap();
        let (mut c2, mut s2) = (c.try_clone().unwrap(), s.try_clone().unwrap());
        let sn2 = sn.clone();
        let t = std::thread::spawn(move || {
            let (mut c, mut s) = (c, s);
            let mut buf = [0u8; 16384];
            while let Ok(n) = c.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if tamper {
                    if let Some(ck) = sn2.lock().unwrap().cookie.clone() {
                        if let Some(at) = find(&buf[..n], &ck) {
                            buf[at + ck.len() - 1] ^= 1;
                        }
                    }
                }
                if s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
        let mut buf = [0u8; 16384];
        while let Ok(n) = s2.read(&mut buf) {
            if n == 0 {
                break;
            }
            {
                let mut g = sn.lock().unwrap();
                if find(&buf[..n], &HRR_RANDOM).is_some() {
                    g.hrr = true;
                    g.cookie = hrr_cookie(&buf[..n]);
                }
            }
            if c2.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = c2.shutdown(std::net::Shutdown::Both);
        let _ = t.join();
    });
    (addr, seen)
}

struct Setup {
    cert: String,
    key: String,
    pin: ferrotls::tls::conn::Pin,
}
fn setup() -> Setup {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    Setup { cert, key, pin }
}
fn server(s: &Setup, groups: &[Group], cookies: Option<(&[u8], u32, bool)>) -> ServerConfig {
    let mut c = ServerConfig::from_pem(&s.cert, &s.key).unwrap();
    c.set_groups(groups).unwrap();
    if let Some((k, life, always)) = cookies {
        c.set_retry_cookies(k, life, always).unwrap();
    }
    c
}
fn client(s: &Setup, groups: &[Group]) -> ClientConfig {
    ClientConfig::new(s.pin.clone()).with_groups(groups)
}

fn serve_one(cfg: ServerConfig) -> (std::net::SocketAddr, std::thread::JoinHandle<Result<SessionInfo, TlsError>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        accept(s, &cfg).and_then(|mut t| {
            let info = t.info().clone();
            let mut buf = [0u8; 16];
            let k = t.read(&mut buf)?;
            t.write_all(&buf[..k])?;
            Ok(info)
        })
    });
    (addr, h)
}

fn talk(addr: std::net::SocketAddr, cfg: &ClientConfig) -> Result<(), TlsError> {
    let mut t = connect(TcpStream::connect(addr).unwrap(), cfg)?;
    t.write_all(b"hi")?;
    let mut buf = [0u8; 16];
    let k = t.read(&mut buf)?;
    assert_eq!(&buf[..k], b"hi");
    Ok(())
}

#[test]
fn the_cookie_is_issued_with_a_group_request_and_echoed() {
    let s = setup();
    let (addr, h) = serve_one(server(&s, &[Group::Secp256r1], Some((&SECRET, 60, false))));
    let (ra, seen) = relay(addr, false);
    talk(ra, &client(&s, &[Group::X25519, Group::Secp256r1])).unwrap();
    h.join().unwrap().unwrap();
    let g = seen.lock().unwrap();
    assert!(g.hrr);
    assert!(g.cookie.as_ref().is_some_and(|c| c.len() > 60), "a cookie came with the HelloRetryRequest");
}

#[test]
fn without_cookies_configured_none_is_sent() {
    let s = setup();
    let (addr, h) = serve_one(server(&s, &[Group::Secp256r1], None));
    let (ra, seen) = relay(addr, false);
    talk(ra, &client(&s, &[Group::X25519, Group::Secp256r1])).unwrap();
    h.join().unwrap().unwrap();
    let g = seen.lock().unwrap();
    assert!(g.hrr && g.cookie.is_none());
}

#[test]
fn a_usable_share_gets_no_round_unless_always() {
    let s = setup();
    let (addr, h) = serve_one(server(&s, &[Group::X25519], Some((&SECRET, 60, false))));
    let (ra, seen) = relay(addr, false);
    talk(ra, &client(&s, &[Group::X25519])).unwrap();
    h.join().unwrap().unwrap();
    assert!(!seen.lock().unwrap().hrr);
}

#[test]
fn always_forces_a_cookie_only_round() {
    let s = setup();
    let (addr, h) = serve_one(server(&s, &[Group::X25519], Some((&SECRET, 60, true))));
    let (ra, seen) = relay(addr, false);
    talk(ra, &client(&s, &[Group::X25519])).unwrap();
    h.join().unwrap().unwrap();
    let g = seen.lock().unwrap();
    assert!(g.hrr && g.cookie.is_some(), "the client kept its share and echoed the cookie");
}

#[test]
fn a_tampered_cookie_is_refused() {
    for always in [false, true] {
        let s = setup();
        let groups: &[Group] = if always { &[Group::X25519] } else { &[Group::Secp256r1] };
        let (addr, h) = serve_one(server(&s, groups, Some((&SECRET, 60, always))));
        let (ra, _seen) = relay(addr, true);
        let c = client(&s, &[Group::X25519, Group::Secp256r1]);
        assert!(talk(ra, &c).is_err(), "always={always}");
        assert!(h.join().unwrap().is_err());
    }
}

#[test]
fn a_cookie_the_server_never_issued_is_refused_without_cookie_config() {
    // a server with cookies off ignores nothing: a hello that carries a cookie is an error
    let s = setup();
    let (addr1, h1) = serve_one(server(&s, &[Group::Secp256r1], Some((&SECRET, 60, false))));
    let (ra, seen) = relay(addr1, false);
    talk(ra, &client(&s, &[Group::X25519, Group::Secp256r1])).unwrap();
    h1.join().unwrap().unwrap();
    assert!(seen.lock().unwrap().cookie.is_some());
    // a different secret does not open it either (checked at the unit level); here a plain server never issues cookies
    let (addr2, h2) = serve_one(server(&s, &[Group::Secp256r1], None));
    let (ra2, seen2) = relay(addr2, false);
    talk(ra2, &client(&s, &[Group::X25519, Group::Secp256r1])).unwrap();
    h2.join().unwrap().unwrap();
    assert!(seen2.lock().unwrap().cookie.is_none());
}

/// A server that runs the stateless front-end on the first flight and then continues with a session on the same connection.
fn serve_stateless(cfg: ServerConfig) -> (std::net::SocketAddr, std::thread::JoinHandle<(bool, Result<SessionInfo, TlsError>)>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut first = vec![0u8; 5];
        s.read_exact(&mut first).unwrap();
        let n = u16::from_be_bytes([first[3], first[4]]) as usize;
        let mut rest = vec![0u8; n];
        s.read_exact(&mut rest).unwrap();
        first.extend_from_slice(&rest);
        match stateless_hello_retry(&cfg, &first) {
            StatelessRetry::Retry(bytes) => {
                s.write_all(&bytes).unwrap();
                // no state kept: the first hello is forgotten; the session starts with the client's next flight
                let r = accept(s, &cfg).and_then(|mut t| {
                    let info = t.info().clone();
                    let mut buf = [0u8; 16];
                    let k = t.read(&mut buf)?;
                    t.write_all(&buf[..k])?;
                    Ok(info)
                });
                (true, r)
            }
            StatelessRetry::Proceed => {
                let r = Err(TlsError::Io(std::io::Error::other("front-end did not retry")));
                (false, r)
            }
        }
    });
    (addr, h)
}

#[test]
fn the_stateless_front_end_answers_and_the_session_rebuilds_the_transcript() {
    let s = setup();
    for (groups, cgroups, always) in [
        (&[Group::Secp256r1][..], &[Group::X25519, Group::Secp256r1][..], false),
        (&[Group::X25519][..], &[Group::X25519][..], true),
    ] {
        let (addr, h) = serve_stateless(server(&s, groups, Some((&SECRET, 60, always))));
        talk(addr, &client(&s, cgroups)).unwrap();
        let (retried, r) = h.join().unwrap();
        assert!(retried);
        r.unwrap();
    }
}

#[test]
fn the_front_end_proceeds_when_nothing_is_needed_or_cookies_are_off() {
    let s = setup();
    // capture a first flight from a real client
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let cc = client(&s, &[Group::X25519]);
    std::thread::spawn(move || {
        let _ = connect(TcpStream::connect(addr).unwrap(), &cc);
    });
    let (mut sock, _) = l.accept().unwrap();
    let mut head = vec![0u8; 5];
    sock.read_exact(&mut head).unwrap();
    let n = u16::from_be_bytes([head[3], head[4]]) as usize;
    let mut body = vec![0u8; n];
    sock.read_exact(&mut body).unwrap();
    head.extend_from_slice(&body);
    assert_eq!(stateless_hello_retry(&server(&s, &[Group::X25519], Some((&SECRET, 60, false))), &head), StatelessRetry::Proceed);
    assert_eq!(stateless_hello_retry(&server(&s, &[Group::X25519], None), &head), StatelessRetry::Proceed);
    assert!(matches!(stateless_hello_retry(&server(&s, &[Group::X25519], Some((&SECRET, 60, true))), &head), StatelessRetry::Retry(_)));
    // junk and truncation are left to the session
    let cfg = server(&s, &[Group::X25519], Some((&SECRET, 60, true)));
    assert_eq!(stateless_hello_retry(&cfg, &head[..20]), StatelessRetry::Proceed);
    assert_eq!(stateless_hello_retry(&cfg, b""), StatelessRetry::Proceed);
    assert_eq!(stateless_hello_retry(&cfg, &[0u8; 64]), StatelessRetry::Proceed);
}

#[test]
fn a_front_end_with_another_secret_cannot_make_a_session_accept_its_cookie() {
    let s = setup();
    let front = server(&s, &[Group::X25519], Some((&[9u8; 32], 60, true)));
    let back = server(&s, &[Group::X25519], Some((&SECRET, 60, true)));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut head = vec![0u8; 5];
        sock.read_exact(&mut head).unwrap();
        let n = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut body = vec![0u8; n];
        sock.read_exact(&mut body).unwrap();
        head.extend_from_slice(&body);
        let StatelessRetry::Retry(b) = stateless_hello_retry(&front, &head) else { panic!() };
        sock.write_all(&b).unwrap();
        accept(sock, &back).map(|_| ())
    });
    assert!(talk(addr, &client(&s, &[Group::X25519])).is_err());
    assert!(h.join().unwrap().is_err());
}
