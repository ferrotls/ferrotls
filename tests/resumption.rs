//! PSK resumption with session tickets (RFC 8446 sections 2.2, 4.2.11, 4.6.1) between FerroTLS endpoints.

use ferrotls::tls::aead::Alg;
use ferrotls::tls::cert::TrustStore;
use ferrotls::tls::conn::{
    accept, connect, generate_identity, ClientCertPolicy, ClientConfig, ServerConfig, SessionInfo, TlsError,
};
use ferrotls::tls::kx::Group;
use ferrotls::tls::ticket::TicketStore;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;

type Outcome = Result<SessionInfo, TlsError>;

struct Running {
    addr: std::net::SocketAddr,
    h: JoinHandle<Vec<Outcome>>,
}

/// Serves `n` connections one after another: echo one message, rotate keys, send a second message, wait for close.
fn serve(cfg: ServerConfig, n: usize) -> Running {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        (0..n)
            .map(|_| {
                let (s, _) = l.accept().unwrap();
                accept(s, &cfg).and_then(|mut t| {
                    let info = t.info().clone();
                    let mut buf = [0u8; 64];
                    let k = t.read(&mut buf)?;
                    t.write_all(&buf[..k])?;
                    t.writer().key_update(true)?;
                    t.write_all(b"after update")?;
                    let _ = t.read(&mut buf); // until the client is done
                    Ok(info)
                })
            })
            .collect()
    });
    Running { addr, h }
}

/// One client connection: send a message, read the echo and the post-KeyUpdate message (which also takes in any
/// NewSessionTickets that arrived first), then close.
fn talk(addr: std::net::SocketAddr, cfg: &ClientConfig) -> Outcome {
    let mut t = connect(TcpStream::connect(addr).unwrap(), cfg)?;
    let info = t.info().clone();
    t.write_all(b"ping")?;
    let mut buf = [0u8; 64];
    let k = t.read(&mut buf)?;
    assert_eq!(&buf[..k], b"ping");
    let k = t.read(&mut buf)?;
    assert_eq!(&buf[..k], b"after update");
    let _ = t.writer().close_notify();
    Ok(info)
}

fn setup() -> (ServerConfig, ClientConfig, Arc<TicketStore>) {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let mut s = ServerConfig::from_pem(&cert, &key).unwrap();
    s.enable_session_tickets().unwrap();
    let store = Arc::new(TicketStore::new());
    let c = ClientConfig::new(pin).with_resumption(store.clone());
    (s, c, store)
}

#[test]
fn second_connection_resumes_and_tickets_are_single_use() {
    let (scfg, ccfg, store) = setup();
    let srv = serve(scfg, 3);
    let first = talk(srv.addr, &ccfg).unwrap();
    assert!(!first.resumed());
    assert_eq!(store.len(), 2, "two tickets per handshake");
    let second = talk(srv.addr, &ccfg).unwrap();
    assert!(second.resumed());
    assert_eq!(second.peer_certificates().len(), 1, "the chain verified in the first handshake");
    assert_eq!(second.peer_certificates(), first.peer_certificates());
    assert_eq!(store.len(), 3, "one ticket used, two new ones");
    let third = talk(srv.addr, &ccfg).unwrap();
    assert!(third.resumed());
    let results = srv.h.join().unwrap();
    let flags: Vec<bool> = results.into_iter().map(|r| r.unwrap().resumed()).collect();
    assert_eq!(flags, [false, true, true], "the server agrees");
}

#[test]
fn resumption_for_every_suite_and_group_including_retry() {
    for suite in [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes256Gcm] {
        for (client_groups, server_groups, retry) in [
            (vec![Group::X25519], vec![Group::X25519], false),
            (vec![Group::Secp256r1], vec![Group::Secp256r1], false),
            (vec![Group::Secp384r1], vec![Group::Secp384r1], false),
            (vec![Group::X25519, Group::Secp384r1], vec![Group::Secp384r1], true),
        ] {
            let (mut scfg, ccfg, _store) = setup();
            scfg.set_suites(&[suite]).unwrap();
            scfg.set_groups(&server_groups).unwrap();
            let ccfg = ccfg.with_suites(&[suite]).with_groups(&client_groups);
            let srv = serve(scfg, 2);
            let a = talk(srv.addr, &ccfg).unwrap();
            let b = talk(srv.addr, &ccfg).unwrap();
            let label = format!("{suite:?} {client_groups:?}");
            assert!(!a.resumed() && b.resumed(), "{label}");
            assert_eq!(b.cipher_suite(), Some(suite), "{label}");
            assert_eq!(b.used_hello_retry_request(), retry, "{label}: the second connection retries too");
            for r in srv.h.join().unwrap() {
                r.unwrap();
            }
        }
    }
}

#[test]
fn server_without_tickets_never_resumes_and_the_client_collects_nothing() {
    let (mut scfg, ccfg, store) = setup();
    scfg.disable_session_tickets();
    let srv = serve(scfg, 2);
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    assert!(store.is_empty());
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    srv.h.join().unwrap();
}

#[test]
fn client_without_a_store_ignores_tickets() {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let mut scfg2 = ServerConfig::from_pem(&cert, &key).unwrap();
    scfg2.enable_session_tickets().unwrap();
    let ccfg = ClientConfig::new(pin);
    let srv = serve(scfg2, 2);
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    srv.h.join().unwrap();
}

#[test]
fn a_ticket_from_another_servers_key_is_ignored_and_the_handshake_runs_in_full() {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let mk = |secret: u8| {
        let mut s = ServerConfig::from_pem(&cert, &key).unwrap();
        s.set_session_ticket_keys(&[secret; 32], None);
        s
    };
    let store = Arc::new(TicketStore::new());
    let ccfg = ClientConfig::new(pin).with_resumption(store.clone());
    // same port for both so the client files the tickets under the same name
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (a, b) = (mk(1), mk(2));
    let h = std::thread::spawn(move || {
        let mut out = Vec::new();
        for cfg in [&a, &b] {
            let (s, _) = l.accept().unwrap();
            out.push(accept(s, cfg).and_then(|mut t| {
                let i = t.info().clone();
                let mut buf = [0u8; 16];
                let k = t.read(&mut buf)?;
                t.write_all(&buf[..k])?;
                t.writer().key_update(true)?;
                t.write_all(b"after update")?;
                let _ = t.read(&mut buf);
                Ok(i)
            }));
        }
        out
    });
    assert!(!talk(addr, &ccfg).unwrap().resumed());
    assert!(!talk(addr, &ccfg).unwrap().resumed(), "server B cannot open server A's ticket");
    for r in h.join().unwrap() {
        assert!(!r.unwrap().resumed());
    }
}

#[test]
fn shared_ticket_keys_let_a_second_server_resume() {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    let mk = || {
        let mut s = ServerConfig::from_pem(&cert, &key).unwrap();
        s.set_session_ticket_keys(&[5; 32], None);
        s
    };
    let store = Arc::new(TicketStore::new());
    let ccfg = ClientConfig::new(pin).with_resumption(store);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (a, b) = (mk(), mk());
    let h = std::thread::spawn(move || {
        let mut out = Vec::new();
        for cfg in [&a, &b] {
            let (s, _) = l.accept().unwrap();
            out.push(accept(s, cfg).and_then(|mut t| {
                let i = t.info().clone();
                let mut buf = [0u8; 16];
                let k = t.read(&mut buf)?;
                t.write_all(&buf[..k])?;
                t.writer().key_update(true)?;
                t.write_all(b"after update")?;
                let _ = t.read(&mut buf);
                Ok(i)
            }));
        }
        out
    });
    assert!(!talk(addr, &ccfg).unwrap().resumed());
    assert!(talk(addr, &ccfg).unwrap().resumed());
    h.join().unwrap();
}

#[test]
fn servers_that_ask_for_client_certificates_issue_and_accept_no_tickets() {
    let (mut scfg, ccfg, store) = setup();
    scfg.set_client_cert_policy(Some(ClientCertPolicy::new(Arc::new(TrustStore::new()), false)));
    let srv = serve(scfg, 2);
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    assert!(store.is_empty(), "no tickets with client authentication");
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    srv.h.join().unwrap();
}

#[test]
fn ticket_lifetime_is_validated() {
    let (mut scfg, _c, _s) = setup();
    assert!(scfg.set_session_ticket_lifetime(0).is_err());
    assert!(scfg.set_session_ticket_lifetime(604_801).is_err());
    assert!(scfg.set_session_ticket_lifetime(60).is_ok());
    scfg.disable_session_tickets();
    assert!(scfg.set_session_ticket_lifetime(60).is_err());
}

// ---------------------------------------------------------------------------------------------
// a tampering proxy: damages the PSK binder of the second connection's ClientHello
// ---------------------------------------------------------------------------------------------

#[test]
fn a_wrong_binder_ends_the_handshake_with_decrypt_error() {
    let (scfg, ccfg, store) = setup();
    let srv = serve(scfg, 2);
    assert!(!talk(srv.addr, &ccfg).unwrap().resumed());
    assert_eq!(store.len(), 2);

    // proxy: forward client -> server, flipping the last byte of the first handshake record (the last binder byte)
    let pl = TcpListener::bind("127.0.0.1:0").unwrap();
    let paddr = pl.local_addr().unwrap();
    let server_addr = srv.addr;
    let proxy = std::thread::spawn(move || {
        let (mut c, _) = pl.accept().unwrap();
        let mut s = TcpStream::connect(server_addr).unwrap();
        let mut hdr = [0u8; 5];
        c.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 22, "the ClientHello record");
        let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; n];
        c.read_exact(&mut body).unwrap();
        *body.last_mut().unwrap() ^= 1;
        s.write_all(&hdr).unwrap();
        s.write_all(&body).unwrap();
        // pass the server's answer (an alert) back to the client
        let mut s2 = s.try_clone().unwrap();
        let mut c2 = c.try_clone().unwrap();
        let t = std::thread::spawn(move || {
            let _ = std::io::copy(&mut s2, &mut c2);
        });
        let _ = std::io::copy(&mut c, &mut s);
        let _ = t.join();
    });
    let r = talk(paddr, &ccfg);
    let e = r.err().expect("the handshake must fail");
    assert!(
        matches!(&e, TlsError::Alert(a) if *a == 51) || e.to_string().contains("51") || e.to_string().to_lowercase().contains("decrypt"),
        "client sees decrypt_error: {e}"
    );
    let results = srv.h.join().unwrap();
    let _ = proxy.join();
    assert!(results[0].is_ok());
    let err = results[1].as_ref().err().expect("server must fail");
    assert!(err.to_string().contains("binder"), "{err}");
}
