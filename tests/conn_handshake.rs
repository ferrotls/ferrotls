use ferrotls::tls::conn::{accept, connect, generate_identity, ClientConfig, ServerConfig};
use ferrotls::tls::handshake as hs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

#[test]
fn compression_list_must_be_exactly_zero() {
    let m = hs::client_hello(&[7u8; 32], &[], &[9u8; 32], None);
    let mut body = m[4..].to_vec();
    // body: version(2) random(32) sid_len(1)=0 suites_len(2) suites(4) comp_len(1) comp(1)
    assert_eq!(body[41], 1);
    assert_eq!(body[42], 0);
    body[41] = 2;
    body.insert(43, 1); // compression methods now [0, 1]
    let r = hs::parse_client_hello(&body);
    println!(
        "parse_client_hello with compression [0,1] => {:?}",
        r.as_ref().map(|_| "ACCEPTED")
    );
    assert!(
        r.is_err(),
        "RFC 8446 4.1.2: server MUST abort with illegal_parameter"
    );
}

#[test]
fn loopback_handshake_echo_keyupdate_close() {
    let (cert_pem, key_pem, pin) = generate_identity("ferro.test").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut t = accept(s, &scfg).unwrap();
        let mut buf = [0u8; 64];
        let n = t.read(&mut buf).unwrap();
        t.write_all(&buf[..n]).unwrap();
        let n = t.read(&mut buf).unwrap(); // after client key_update(true)
        t.write_all(&buf[..n]).unwrap();
        assert_eq!(t.read(&mut buf).unwrap(), 0); // close_notify => EOF
    });
    let c = TcpStream::connect(addr).unwrap();
    let mut t = connect(
        c,
        &ClientConfig {
            pin,
            server_name: Some("ferro.test".into()),
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        },
    )
    .unwrap();
    t.write_all(b"hello ferro").unwrap();
    let mut buf = [0u8; 64];
    let n = t.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello ferro");
    t.writer().key_update(true).unwrap();
    t.write_all(b"after keyupdate").unwrap();
    let n = t.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"after keyupdate");
    t.writer().close_notify().unwrap();
    srv.join().unwrap();
}

#[test]
fn wrong_pin_is_rejected() {
    let (cert_pem, key_pem, _pin) = generate_identity("a").unwrap();
    let (_, _, other_pin) = generate_identity("b").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let _ = accept(s, &scfg);
    });
    let c = TcpStream::connect(addr).unwrap();
    let r = connect(
        c,
        &ClientConfig {
            pin: other_pin,
            server_name: None,
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        },
    );
    assert!(matches!(r, Err(ferrotls::tls::conn::TlsError::PinMismatch)));
    srv.join().unwrap();
}

#[test]
fn oversized_plaintext_record_gets_an_alert_back() {
    let (cert_pem, key_pem, _p) = generate_identity("a").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        accept(s, &scfg).err().map(|e| e.to_string())
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(&[0x16, 0x03, 0x01, 0xFF, 0xFF]).unwrap(); // handshake record claiming 65535 bytes
    let server_result = srv.join().unwrap();
    let mut got = Vec::new();
    c.set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    let _ = c.read_to_end(&mut got);
    println!("server error: {:?}", server_result);
    println!("bytes the server sent back: {:02x?}", got);
    assert!(
        !got.is_empty(),
        "RFC 8446 6.2: record_overflow alert expected"
    );
}

// ---- handshake deadline -------------------------------------------------------------------

use ferrotls::tls::conn::{accept_with_timeout, TlsError};
use std::time::{Duration, Instant};

fn server_cfg() -> ServerConfig {
    let (c, k, _) = generate_identity("t").unwrap();
    ServerConfig::from_pem(&c, &k).unwrap()
}

#[test]
fn silent_peer_is_cut_off_at_the_deadline() {
    let cfg = server_cfg();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let _silent = TcpStream::connect(addr).unwrap(); // connects, never sends a byte
    let (s, _) = l.accept().unwrap();
    let t0 = Instant::now();
    let r = accept_with_timeout(s, &cfg, Some(Duration::from_millis(300)));
    let el = t0.elapsed();
    assert!(
        matches!(&r, Err(TlsError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut),
        "{:?}",
        r.err()
    );
    assert!(
        el >= Duration::from_millis(250) && el < Duration::from_secs(2),
        "{el:?}"
    );
}

#[test]
fn slow_drip_peer_cannot_stretch_the_handshake() {
    // One byte every 80 ms never trips a per-read timeout of 300 ms, but must trip the TOTAL deadline.
    let cfg = server_cfg();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let dripper = std::thread::spawn(move || {
        let mut c = TcpStream::connect(addr).unwrap();
        for b in [0x16u8, 0x03, 0x01, 0x01, 0x00]
            .iter()
            .chain([0u8; 300].iter())
        {
            if c.write_all(&[*b]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
    });
    let (s, _) = l.accept().unwrap();
    let t0 = Instant::now();
    let r = accept_with_timeout(s, &cfg, Some(Duration::from_millis(600)));
    let el = t0.elapsed();
    assert!(
        matches!(&r, Err(TlsError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut),
        "{:?}",
        r.err()
    );
    assert!(
        el < Duration::from_millis(1500),
        "deadline not enforced: {el:?}"
    );
    drop(r);
    let _ = dripper.join();
}

#[test]
fn caller_socket_timeouts_are_restored_after_the_handshake() {
    let (cert_pem, key_pem, pin) = generate_identity("x").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let probe = s.try_clone().unwrap();
        let _t = accept(s, &scfg).unwrap();
        (
            probe.read_timeout().unwrap(),
            probe.write_timeout().unwrap(),
        )
    });
    let c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(7))).unwrap();
    let probe = c.try_clone().unwrap();
    let _t = connect(
        c,
        &ClientConfig {
            pin,
            server_name: None,
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        },
    )
    .unwrap();
    assert_eq!(probe.read_timeout().unwrap(), Some(Duration::from_secs(7)));
    assert_eq!(probe.write_timeout().unwrap(), None);
    assert_eq!(srv.join().unwrap(), (None, None));
}

// ---- KeyUpdate flood limit ----------------------------------------------------------------

#[test]
fn consecutive_key_updates_are_capped_and_application_data_resets_the_cap() {
    let (cert_pem, key_pem, pin) = generate_identity("ku").unwrap();
    let scfg = ServerConfig::from_pem(&cert_pem, &key_pem).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut t = accept(s, &scfg).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 8];
        loop {
            match t.read(&mut buf) {
                Ok(n) if n > 0 => got.push(buf[0]),
                Ok(_) => return (got, None),
                Err(e) => return (got, Some(e.to_string())),
            }
        }
    });
    let c = TcpStream::connect(addr).unwrap();
    let mut t = connect(
        c,
        &ClientConfig {
            pin,
            server_name: None,
            alpn: vec![],
            identity: None,
            extra_identities: Vec::new(),
            identity_resolver: None,
            prefs: Default::default(),
            resumption: None,
        },
    )
    .unwrap();
    let w = t.writer();
    for round in [b'a', b'b'] {
        for _ in 0..32 {
            w.key_update(false).unwrap(); // exactly the allowed number in a row
        }
        t.write_all(&[round]).unwrap(); // application data resets the budget
    }
    for _ in 0..33 {
        let _ = w.key_update(false); // one more than allowed
    }
    let _ = t.write_all(b"c");
    drop(w);
    drop(t); // so a missing rejection shows up as a clean failure instead of a hang
    let (got, err) = srv.join().unwrap();
    assert_eq!(got, b"ab", "data before the flood must arrive");
    let err = err.expect("the 33rd consecutive KeyUpdate must be rejected");
    assert!(err.contains("too many consecutive post-handshake"), "{err}");
}
