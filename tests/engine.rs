//! The sans-IO engine driven entirely in memory: no sockets, no threads, arbitrary chunking of the byte streams.

use ferrotls::tls::aead::Alg;
use ferrotls::tls::conn::{generate_identity, ClientConfig, ServerConfig, TlsError};
use ferrotls::tls::engine::Engine;
use ferrotls::tls::kx::Group;
use ferrotls::tls::ticket::TicketStore;
use std::sync::Arc;

/// Moves bytes between the two engines, `chunk` bytes at a time, until neither has anything to say.
fn pump(c: &mut Engine<'_>, s: &mut Engine<'_>, chunk: usize) -> (Result<(), TlsError>, Result<(), TlsError>) {
    let (mut cr, mut sr) = (Ok(()), Ok(()));
    for _ in 0..10_000 {
        if cr.is_ok() {
            cr = c.process();
        }
        if sr.is_ok() {
            sr = s.process();
        }
        let (co, so) = (c.take_output(), s.take_output());
        if co.is_empty() && so.is_empty() {
            break;
        }
        for piece in co.chunks(chunk) {
            s.feed(piece);
            if sr.is_ok() {
                sr = s.process();
            }
        }
        for piece in so.chunks(chunk) {
            c.feed(piece);
            if cr.is_ok() {
                cr = c.process();
            }
        }
    }
    (cr, sr)
}

fn read_all(e: &mut Engine<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 100];
    loop {
        let n = e.read(&mut buf);
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn pair() -> (ServerConfig, ClientConfig) {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    (ServerConfig::from_pem(&cert, &key).unwrap(), ClientConfig::new(pin))
}

#[test]
fn handshake_and_data_with_every_chunking() {
    for chunk in [1, 2, 7, 64, 1500, usize::MAX] {
        let (scfg, ccfg) = pair();
        let (mut c, mut s) = (Engine::client(&ccfg).unwrap(), Engine::server(&scfg).unwrap());
        let (cr, sr) = pump(&mut c, &mut s, chunk);
        cr.unwrap();
        sr.unwrap();
        assert!(!c.is_handshaking() && !s.is_handshaking(), "chunk {chunk}");
        assert!(c.info().unwrap().cipher_suite().is_some());
        c.write(b"hello server").unwrap();
        s.write(&vec![7u8; 40_000]).unwrap(); // several records
        let (cr, sr) = pump(&mut c, &mut s, chunk);
        cr.unwrap();
        sr.unwrap();
        assert_eq!(read_all(&mut s), b"hello server");
        assert_eq!(read_all(&mut c), vec![7u8; 40_000]);
    }
}

#[test]
fn every_suite_group_and_retry_key_update_and_close() {
    for suite in [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm] {
        for (cg, sg) in [
            (vec![Group::X25519], vec![Group::X25519]),
            (vec![Group::Secp256r1], vec![Group::Secp256r1]),
            (vec![Group::X25519, Group::Secp384r1], vec![Group::Secp384r1]),
        ] {
            let (mut scfg, ccfg) = pair();
            scfg.set_suites(&[suite]).unwrap();
            scfg.set_groups(&sg).unwrap();
            let ccfg = ccfg.with_suites(&[suite]).with_groups(&cg);
            let (mut c, mut s) = (Engine::client(&ccfg).unwrap(), Engine::server(&scfg).unwrap());
            let (cr, sr) = pump(&mut c, &mut s, 31);
            cr.unwrap();
            sr.unwrap();
            assert_eq!(c.info().unwrap().cipher_suite(), Some(suite));
            // KeyUpdate in both directions (the request makes the peer rotate too), then data under the new keys
            c.key_update(true).unwrap();
            c.write(b"after rotation").unwrap();
            let (cr, sr) = pump(&mut c, &mut s, 5);
            cr.unwrap();
            sr.unwrap();
            assert_eq!(read_all(&mut s), b"after rotation");
            s.write(b"and back").unwrap();
            let (cr, sr) = pump(&mut c, &mut s, 5);
            cr.unwrap();
            sr.unwrap();
            assert_eq!(read_all(&mut c), b"and back");
            c.close_notify().unwrap();
            assert!(c.write(b"x").is_err(), "nothing after close_notify");
            let (_, sr) = pump(&mut c, &mut s, 1000);
            sr.unwrap();
            assert!(s.peer_closed());
        }
    }
}

#[test]
fn resumption_through_engines() {
    let (mut scfg, ccfg) = pair();
    scfg.enable_session_tickets().unwrap();
    let store = Arc::new(TicketStore::new());
    let ccfg = ccfg.with_resumption(store.clone());
    for round in 0..3 {
        let (mut c, mut s) = (Engine::client(&ccfg).unwrap(), Engine::server(&scfg).unwrap());
        let (cr, sr) = pump(&mut c, &mut s, 100);
        cr.unwrap();
        sr.unwrap();
        // the tickets arrive with the first server flight after the handshake: a round trip of data collects them
        s.write(b"x").unwrap();
        let (cr, _) = pump(&mut c, &mut s, 100);
        cr.unwrap();
        assert_eq!(c.info().unwrap().resumed(), round > 0, "round {round}");
        assert_eq!(s.info().unwrap().resumed(), round > 0);
    }
    assert!(!store.is_empty());
}

#[test]
fn truncation_without_close_notify_is_an_error() {
    let (scfg, ccfg) = pair();
    let (mut c, mut s) = (Engine::client(&ccfg).unwrap(), Engine::server(&scfg).unwrap());
    pump(&mut c, &mut s, 100).0.unwrap();
    s.feed_eof();
    let e = s.process().unwrap_err();
    assert!(matches!(e, TlsError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof), "{e}");
    assert!(s.is_failed());
    assert!(s.write(b"x").is_err());
}

#[test]
fn eof_during_the_handshake_is_an_error() {
    let (scfg, _c) = pair();
    let mut s = Engine::server(&scfg).unwrap();
    s.feed(&[22, 3, 1, 0, 200, 1, 2, 3]);
    s.process().unwrap();
    assert!(s.is_handshaking());
    s.feed_eof();
    assert!(s.process().is_err());
}

#[test]
fn a_damaged_record_ends_the_connection_with_an_alert_and_nothing_after_it() {
    let (scfg, ccfg) = pair();
    let (mut c, mut s) = (Engine::client(&ccfg).unwrap(), Engine::server(&scfg).unwrap());
    pump(&mut c, &mut s, 100).0.unwrap();
    c.write(b"secret").unwrap();
    let mut rec = c.take_output();
    let last = rec.len() - 1;
    rec[last] ^= 1;
    s.feed(&rec);
    let e = s.process().unwrap_err();
    assert!(matches!(e, TlsError::Protocol(ref p) if p.alert == 20), "{e}"); // bad_record_mac
    let alert = s.take_output();
    assert_eq!(alert[0], 23, "the alert travels as a protected record");
    assert!(s.process().is_err(), "a failed engine stays failed");
    assert!(read_all(&mut s).is_empty(), "damaged data is never delivered");
}

#[test]
fn garbage_gets_an_alert_and_a_failed_engine() {
    let (scfg, _c) = pair();
    let mut s = Engine::server(&scfg).unwrap();
    s.feed(&[0x99, 3, 3, 0, 1, 0]);
    assert!(s.process().is_err());
    assert_eq!(s.take_output(), vec![21, 3, 3, 0, 2, 2, 10]); // fatal unexpected_message
}

#[test]
fn writing_before_the_handshake_ends_is_refused() {
    let (_s, ccfg) = pair();
    let mut c = Engine::client(&ccfg).unwrap();
    assert!(c.write(b"early").is_err());
    c.process().unwrap();
    assert!(!c.take_output().is_empty(), "the ClientHello");
    assert!(c.write(b"early").is_err());
    assert!(c.info().is_none());
}

#[test]
fn bytes_wanted_never_overshoots_a_record() {
    let (scfg, ccfg) = pair();
    let (mut c, mut s) = (Engine::client(&ccfg).unwrap(), Engine::server(&scfg).unwrap());
    // feed exactly what the server asks for each time, taking the client's output as the source
    c.process().unwrap();
    let mut src = c.take_output();
    while !src.is_empty() {
        let n = s.bytes_wanted().min(src.len());
        s.feed(&src[..n]);
        src.drain(..n);
        s.process().unwrap();
    }
    assert!(s.is_handshaking());
    assert!(s.bytes_wanted() >= 1);
}
