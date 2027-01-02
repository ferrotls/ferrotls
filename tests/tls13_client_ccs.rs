//! A TLS 1.3 client accepts exactly one compatibility-mode ChangeCipherSpec from the server in the first flight (RFC 8446 appendix D.4), not two.
//! The server's real first flight is taken from an in-memory server engine and a second CCS record is inserted after the first one.

use ferrotls::tls::conn::{generate_identity, ClientConfig, ServerConfig, TlsError};
use ferrotls::tls::engine::Engine;

const CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];

/// Splits a byte stream into whole records.
fn records(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = vec![];
    while b.len() >= 5 {
        let n = 5 + u16::from_be_bytes([b[3], b[4]]) as usize;
        v.push(b[..n].to_vec());
        b = &b[n..];
    }
    assert!(b.is_empty());
    v
}

/// Runs the first round: client hello to the server, the server's flight (as records) back.
fn first_flight() -> (Engine<'static>, Vec<Vec<u8>>) {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let scfg: &'static ServerConfig = Box::leak(Box::new(ServerConfig::from_pem(&cert, &key).unwrap()));
    let ccfg: &'static ClientConfig = Box::leak(Box::new(ClientConfig::new(pin)));
    let mut c = Engine::client(ccfg).unwrap();
    let mut s = Engine::server(scfg).unwrap();
    let _ = c.process();
    s.feed(&c.take_output());
    s.process().unwrap();
    let flight = records(&s.take_output());
    (c, flight)
}

#[test]
fn control_one_ccs_is_accepted() {
    let (mut c, flight) = first_flight();
    assert_eq!(flight.iter().filter(|r| r[0] == 20).count(), 1, "the server sends one compatibility CCS");
    for r in &flight {
        c.feed(r);
    }
    assert!(c.process().is_ok(), "{:?}", c.process());
}

#[test]
fn a_second_ccs_after_the_first_is_refused() {
    let (mut c, flight) = first_flight();
    let at = flight.iter().position(|r| r[0] == 20).expect("the CCS");
    let mut seen = Ok(());
    for (i, r) in flight.iter().enumerate() {
        c.feed(r);
        if i == at {
            c.feed(&CCS);
        }
    }
    if let Err(e) = c.process() {
        seen = Err(e);
    }
    match seen {
        Err(TlsError::Protocol(p)) => assert_eq!(p.alert, 10, "unexpected_message"),
        other => panic!("a second ChangeCipherSpec must end the handshake with unexpected_message, got {other:?}"),
    }
    assert!(c.is_failed());
}

#[test]
fn a_ccs_with_another_body_is_refused() {
    let (mut c, flight) = first_flight();
    let at = flight.iter().position(|r| r[0] == 20).unwrap();
    for (i, r) in flight.iter().enumerate() {
        if i == at {
            c.feed(&[20, 3, 3, 0, 1, 2]);
        } else {
            c.feed(r);
        }
    }
    assert!(c.process().is_err());
}
