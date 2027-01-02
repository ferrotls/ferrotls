//! `Session::feed` (sans-IO input from a byte slice): a full handshake and bulk data through two in-memory sessions, with the wire
//! cut into arbitrary pieces, give the same bytes as the `recv_from` path; truncation without close_notify is an error.

use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, LeafParams};
use ferrotls::api::{pem_load, ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, Session, TrustRoots};
use std::io::{Read, Write};
use std::ops::DerefMut;
use std::sync::Arc;

fn pair() -> (ClientSession, ServerSession) {
    let ca = CertificateAuthority::create(CaParams::new("feed test CA", 30)).unwrap();
    let leaf = ca.issue_leaf(&LeafParams::for_names(&["localhost"], 3).unwrap()).unwrap();
    let key = String::from_utf8(leaf.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap();
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&ca.cert_pem()).unwrap());
    let sc = Arc::new(ServerConfig::new(pem_load::certs(&leaf.cert_pem()).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap());
    let cc = Arc::new(ClientConfig::new(&roots).unwrap());
    (ClientSession::new(cc, PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap(), ServerSession::new(sc).unwrap())
}

fn drain<S: DerefMut<Target = Session>>(s: &mut S) -> Vec<u8> {
    s.advance().unwrap();
    let mut wire = Vec::new();
    while s.has_output() {
        s.send_to(&mut wire).unwrap();
    }
    wire
}

fn deliver<S: DerefMut<Target = Session>>(to: &mut S, wire: &[u8], piece: usize) {
    for p in wire.chunks(piece) {
        to.feed(p);
        to.advance().unwrap();
    }
}

fn read_all<S: DerefMut<Target = Session>>(s: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.reader().read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
    out
}

fn run(piece: usize) {
    let (mut c, mut s) = pair();
    for _ in 0..20 {
        let w = drain(&mut c);
        deliver(&mut s, &w, piece);
        let w = drain(&mut s);
        deliver(&mut c, &w, piece);
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking(), "handshake did not finish with pieces of {piece} bytes");
    let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7 + 3) as u8).collect();
    c.writer().write_all(&data).unwrap();
    let w = drain(&mut c);
    deliver(&mut s, &w, piece);
    assert_eq!(read_all(&mut s), data, "pieces of {piece} bytes");
}

#[test]
fn feed_handles_any_piece_size() {
    for piece in [1, 2, 5, 6, 7, 100, 1000, 16_384, 16_389, 1 << 20] {
        run(piece);
    }
}

#[test]
fn feed_eof_without_close_notify_is_an_error() {
    let (mut c, mut s) = pair();
    for _ in 0..20 {
        let w = drain(&mut c);
        deliver(&mut s, &w, 4096);
        let w = drain(&mut s);
        deliver(&mut c, &w, 4096);
    }
    c.writer().write_all(b"hello").unwrap();
    let w = drain(&mut c);
    deliver(&mut s, &w, 4096);
    assert_eq!(read_all(&mut s), b"hello");
    s.feed_eof();
    let _ = s.advance();
    let mut buf = [0u8; 8];
    let r = s.reader().read(&mut buf);
    assert!(r.is_err(), "a stream that ends without close_notify must not look like a clean end: {r:?}");
}
