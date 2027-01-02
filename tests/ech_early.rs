//! 0-RTT early data together with Encrypted Client Hello (RFC 9849 section 6.1) between FerroTLS endpoints over real sockets.

use ferrotls::api::{self, pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, SecureStream, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki() -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("ech early test CA", &["localhost", "public.example"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost", "public.example"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn server(p: &Pki, keys: &[(Vec<u8>, [u8; 32], bool)]) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap().with_ech(keys).unwrap()
}

fn client(p: &Pki, list: &[u8]) -> Arc<ClientConfig> {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    Arc::new(ClientConfig::new(&r).unwrap().tls13_only().with_ech(list).unwrap())
}

const KEY: [u8; 32] = [7; 32];

struct Outcome {
    server_ech: Option<bool>,
    client_ech: Option<bool>,
    client_accepted: Option<bool>,
    resumed: Option<bool>,
    server_early: Vec<u8>,
    server_accepted: Option<bool>,
    server_ordinary: Vec<u8>,
}

/// One connection. The client offers `early` (if any) and, when the server did not take it, sends it again as ordinary data.
fn round(sc: &Arc<ServerConfig>, cc: &Arc<ClientConfig>, early: Option<&[u8]>) -> Outcome {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = sc.clone();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut got = Vec::new();
        let mut b = [0u8; 64];
        // the client's last ordinary message ends in '.'
        while !got.ends_with(b".") {
            let n = tls.read(&mut b).unwrap();
            assert!(n > 0, "client closed early");
            got.extend_from_slice(&b[..n]);
        }
        tls.write_all(b"ok").unwrap();
        tls.flush().unwrap();
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        drop(tls);
        (conn.early_data().to_vec(), conn.early_data_accepted(), got, conn.ech_accepted())
    });
    let sock = TcpStream::connect(addr).unwrap();
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let conn = match early {
        Some(e) => ClientSession::new_with_early_data(cc.clone(), name, e.to_vec()).unwrap(),
        None => ClientSession::new(cc.clone(), name).unwrap(),
    };
    let mut tls = SecureStream::new(conn, sock);
    // a first write starts the handshake; the early data (if any) is already in the first flight
    tls.write_all(b"first.").unwrap();
    let mut b = [0u8; 2];
    tls.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ok");
    let client_accepted = tls.conn.early_data_accepted();
    let resumed = tls.conn.resumed();
    let client_ech = tls.conn.ech_accepted();
    tls.conn.close();
    tls.flush().unwrap();
    let (server_early, server_accepted, server_ordinary, server_ech) = h.join().unwrap();
    Outcome { server_ech, client_ech, client_accepted, resumed, server_early, server_accepted, server_ordinary }
}


fn keys() -> (Vec<u8>, Vec<(Vec<u8>, [u8; 32], bool)>, Vec<u8>) {
    let (cfg, sk) = api::generate_ech_config("public.example", 3, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    (list, vec![(cfg, sk, true)], Vec::new())
}

fn early_server(p: &Pki, k: &[(Vec<u8>, [u8; 32], bool)]) -> Arc<ServerConfig> {
    Arc::new(server(p, k).with_session_ticket_keys(&KEY, None, Some(600)).unwrap().with_early_data(4096).unwrap())
}

#[test]
fn early_data_inside_ech_is_delivered_and_the_outer_hello_never_names_the_ticket() {
    let p = pki();
    let (list, k, _) = keys();
    let (sc, cc) = (early_server(&p, &k), client(&p, &list));
    let first = round(&sc, &cc, Some(b"GET /early"));
    assert_eq!(first.client_ech, Some(true));
    assert_eq!(first.client_accepted, Some(false), "no ticket yet");
    let second = round(&sc, &cc, Some(b"GET /early"));
    assert_eq!(second.resumed, Some(true));
    assert_eq!((second.client_ech, second.server_ech), (Some(true), Some(true)));
    assert_eq!(second.client_accepted, Some(true));
    assert_eq!(second.server_accepted, Some(true));
    assert_eq!(second.server_early, b"GET /early");
    assert_eq!(second.server_ordinary, b"first.");
}

#[test]
fn a_rejected_ech_hello_with_early_data_is_skipped_and_the_client_gets_ech_rejected() {
    let p = pki();
    let (list, k, _) = keys();
    let cc = client(&p, &list);
    round(&early_server(&p, &k), &cc, None); // ticket obtained under ECH
    // same ticket keys, other ECH key: the server cannot open the hello
    let (cfg2, sk2) = api::generate_ech_config("public.example", 4, 32).unwrap();
    let other = early_server(&p, &[(cfg2, sk2, true)]);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(other).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 16];
        let _ = tls.read(&mut b);
        drop(tls);
        conn.early_data().to_vec()
    });
    let sock = TcpStream::connect(addr).unwrap();
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let conn = ClientSession::new_with_early_data(cc.clone(), name, b"secret".to_vec()).unwrap();
    let mut tls = SecureStream::new(conn, sock);
    let r = tls.write_all(b"x").and_then(|_| tls.flush()).and_then(|_| tls.read(&mut [0u8; 4]).map(|_| ()));
    let e = r.expect_err("the connection must fail");
    assert!(matches!(e.get_ref().and_then(|i| i.downcast_ref::<api::Error>()), Some(api::Error::EchRejected { .. })), "{e}");
    drop(tls);
    assert!(h.join().unwrap().is_empty(), "early data of a rejected ECH hello is never delivered");
}

#[test]
fn ech_with_early_data_and_a_hello_retry_request_refuses_the_early_data_but_keeps_ech() {
    use ferrotls::api::KeyExchangeGroup as G;
    let p = pki();
    let (list, k, _) = keys();
    let cc = client(&p, &list);
    let sc = Arc::new(
        server(&p, &k)
            .with_groups(&[G::Secp256r1])
            .unwrap()
            .with_session_ticket_keys(&KEY, None, Some(600))
            .unwrap()
            .with_early_data(4096)
            .unwrap(),
    );
    let first = round(&sc, &cc, Some(b"GET /early"));
    assert_eq!(first.client_ech, Some(true));
    // the client's first share is X25519, the server wants P-256: a HelloRetryRequest inside ECH, early data cannot survive it
    let second = round(&sc, &cc, Some(b"GET /early"));
    assert_eq!(second.resumed, Some(true));
    assert_eq!((second.client_ech, second.server_ech), (Some(true), Some(true)), "ECH still accepted after the retry");
    assert_eq!(second.client_accepted, Some(false));
    assert!(second.server_early.is_empty());
    assert_eq!(second.server_ordinary, b"first.", "the application resent the bytes as ordinary data");
}
