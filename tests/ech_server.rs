//! Server-side Encrypted Client Hello (RFC 9849) between FerroTLS endpoints over real sockets. Interop with an independent
//! client is in scripts/interop_go_ech_server.sh.

use ferrotls::api::{self, pem_load, BorrowedStream, ClientConfig, ClientSession, Error, KeyExchangeGroup, PeerName, SecureStream, ServerConfig, ServerSession, TrustRoots};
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
    let (ca_pem, ca_key) = generate_local_ca("ech test CA", &["localhost", "public.example"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost", "public.example"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn server<K: AsRef<[u8]>>(p: &Pki, keys: &[(Vec<u8>, K, bool)], groups: Option<&[KeyExchangeGroup]>) -> Arc<ServerConfig> {
    let mut s = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    if !keys.is_empty() {
        s = s.with_ech(keys).unwrap();
    }
    if let Some(g) = groups {
        s = s.with_groups(g).unwrap();
    }
    Arc::new(s)
}

fn client(p: &Pki, list: Option<&[u8]>, groups: Option<&[KeyExchangeGroup]>) -> Arc<ClientConfig> {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    let mut c = ClientConfig::new(&r).unwrap().tls13_only();
    if let Some(l) = list {
        c = c.with_ech(l).unwrap();
    }
    if let Some(g) = groups {
        c = c.with_groups(g).unwrap();
    }
    Arc::new(c)
}

/// (client result, server: ech accepted, server_name, hello retry)
fn round(sc: &Arc<ServerConfig>, cc: &Arc<ClientConfig>) -> (Result<(Option<bool>, bool), Error>, Option<bool>, Option<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = sc.clone();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 16];
        let ok = match tls.read(&mut b) {
            Ok(n) if n > 0 => {
                let _ = tls.write_all(b"ok");
                let _ = tls.flush();
                true
            }
            _ => false,
        };
        drop(tls);
        (ok.then(|| conn.ech_accepted()).flatten(), ok.then(|| conn.server_name().map(str::to_string)).flatten())
    });
    let sock = TcpStream::connect(addr).unwrap();
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let conn = ClientSession::new(cc.clone(), name).unwrap();
    let mut tls = SecureStream::new(conn, sock);
    let res = (|| -> Result<(Option<bool>, bool), Error> {
        tls.write_all(b"hi").map_err(into_err)?;
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).map_err(into_err)?;
        assert_eq!(&b, b"ok");
        Ok((tls.conn.ech_accepted(), tls.conn.key_exchange_group() == Some(KeyExchangeGroup::Secp256r1)))
    })();
    drop(tls);
    let (a, n) = h.join().unwrap();
    (res, a, n)
}

fn into_err(e: std::io::Error) -> Error {
    match e.get_ref().and_then(|i| i.downcast_ref::<Error>()) {
        Some(Error::EchRejected { retry_configs, public_name }) => Error::EchRejected { retry_configs: retry_configs.clone(), public_name: public_name.clone() },
        _ => Error::General(e.to_string()),
    }
}

#[test]
fn accepted_hello_is_answered_from_the_inner_hello() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config("public.example", 5, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    let (res, sa, name) = round(&server(&p, &[(cfg, sk, true)], None), &client(&p, Some(&list), None));
    assert_eq!(res.unwrap(), (Some(true), false));
    assert_eq!(sa, Some(true));
    assert_eq!(name.as_deref(), Some("localhost"), "the server sees the real name, not the public one");
}

#[test]
fn accepted_hello_survives_a_hello_retry_request() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config("public.example", 9, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    let sc = server(&p, &[(cfg, sk, true)], Some(&[KeyExchangeGroup::Secp256r1]));
    let cc = client(&p, Some(&list), Some(&[KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1]));
    let (res, sa, _) = round(&sc, &cc);
    assert_eq!(res.unwrap(), (Some(true), true));
    assert_eq!(sa, Some(true));
}

#[test]
fn a_stale_config_gets_retry_configs_and_the_retry_is_accepted() {
    let p = pki();
    let (old, _) = api::generate_ech_config("public.example", 1, 32).unwrap();
    let (cur, sk) = api::generate_ech_config("public.example", 2, 32).unwrap();
    let sc = server(&p, &[(cur.clone(), sk, true)], None);
    let (res, sa, _) = round(&sc, &client(&p, Some(&api::ech_config_list(&[&old])), None));
    let Err(Error::EchRejected { retry_configs: Some(rc), public_name }) = res else { panic!("expected EchRejected with retry_configs") };
    assert_eq!(public_name, "public.example");
    assert_eq!(rc, api::ech_config_list(&[&cur]));
    assert_ne!(sa, Some(true));
    let (res, sa, _) = round(&sc, &client(&p, Some(&rc), None));
    assert_eq!(res.unwrap().0, Some(true));
    assert_eq!(sa, Some(true));
}

#[test]
fn same_config_id_but_other_key_is_rejected_not_accepted() {
    let p = pki();
    let (a, _) = api::generate_ech_config("public.example", 3, 32).unwrap();
    let (b, sk) = api::generate_ech_config("public.example", 3, 32).unwrap();
    let sc = server(&p, &[(b, sk, false)], None);
    let (res, _, _) = round(&sc, &client(&p, Some(&api::ech_config_list(&[&a])), None));
    assert!(matches!(res, Err(Error::EchRejected { retry_configs: None, .. })), "no key marked for retry: no retry_configs");
}

#[test]
fn a_server_without_ech_keys_is_unaffected_by_clients_using_ech() {
    let p = pki();
    let (cfg, _) = api::generate_ech_config("public.example", 4, 32).unwrap();
    let (res, _, _) = round(&server::<[u8; 32]>(&p, &[], None), &client(&p, Some(&api::ech_config_list(&[&cfg])), None));
    assert!(matches!(res, Err(Error::EchRejected { retry_configs: None, .. })));
}

#[test]
fn keys_must_match_their_configs() {
    let p = pki();
    let (cfg, _) = api::generate_ech_config("public.example", 6, 32).unwrap();
    let s = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    assert!(s.with_ech(&[(cfg, [1; 32], true)]).is_err());
}

#[test]
fn a_ticket_from_an_ech_connection_resumes_inside_ech_only() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config("public.example", 11, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    let mut s = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    s = s.with_ech(&[(cfg, sk, true)]).unwrap().with_session_tickets(None).unwrap();
    let sc = Arc::new(s);
    let with_ech = client(&p, Some(&list), None);
    let resumed = |sc: &Arc<ServerConfig>, cc: &Arc<ClientConfig>| -> (bool, Option<bool>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = sc.clone();
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 16];
            let n = tls.read(&mut b).unwrap();
            assert!(n > 0);
            tls.write_all(b"ok").unwrap();
            tls.flush().unwrap();
            drop(tls);
            (conn.resumed(), conn.ech_accepted())
        });
        let sock = TcpStream::connect(addr).unwrap();
        let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
        let mut tls = SecureStream::new(ClientSession::new(cc.clone(), name).unwrap(), sock);
        tls.write_all(b"hi").unwrap();
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).unwrap();
        let (cr, ce) = (tls.conn.resumed().unwrap(), tls.conn.ech_accepted());
        drop(tls);
        let (sr, se) = h.join().unwrap();
        assert_eq!(Some(cr), sr, "both sides agree");
        assert_eq!(ce, se);
        (cr, ce)
    };
    assert_eq!(resumed(&sc, &with_ech).0, false, "first connection is a full handshake");
    let (r, e) = resumed(&sc, &with_ech);
    assert!(r && e == Some(true), "second connection resumes and still uses ECH");
    // a client without ECH never uses the ECH connection's ticket (and has none of its own yet)
    let plain = client(&p, None, None);
    assert_eq!(resumed(&sc, &plain).0, false);
}

#[test]
fn a_p256_config_is_accepted_with_and_without_a_hello_retry_request() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config_with("public.example", 21, 32, api::EchKem::P256).unwrap();
    assert_eq!(sk.len(), 32);
    let list = api::ech_config_list(&[&cfg]);
    let (res, sa, name) = round(&server(&p, &[(cfg.clone(), sk.clone(), true)], None), &client(&p, Some(&list), None));
    assert_eq!(res.unwrap(), (Some(true), false));
    assert_eq!((sa, name.as_deref()), (Some(true), Some("localhost")));
    let sc = server(&p, &[(cfg, sk, true)], Some(&[KeyExchangeGroup::Secp256r1]));
    let cc = client(&p, Some(&list), Some(&[KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1]));
    assert_eq!(round(&sc, &cc).0.unwrap(), (Some(true), true));
}

#[test]
fn a_list_with_both_kems_uses_the_first_usable_config_and_retry_configs_can_switch_kem() {
    let p = pki();
    let (x, xsk) = api::generate_ech_config_with("public.example", 30, 32, api::EchKem::X25519).unwrap();
    let (n, nsk) = api::generate_ech_config_with("public.example", 31, 32, api::EchKem::P256).unwrap();
    // a server that only holds the P-256 key and has moved on from X25519: the client's X25519 config is stale
    let sc = server(&p, &[(n.clone(), nsk.clone(), true)], None);
    let (res, _, _) = round(&sc, &client(&p, Some(&api::ech_config_list(&[&x])), None));
    let Err(Error::EchRejected { retry_configs: Some(rc), .. }) = res else { panic!("expected EchRejected with retry_configs") };
    assert_eq!(rc, api::ech_config_list(&[&n]));
    assert_eq!(round(&sc, &client(&p, Some(&rc), None)).0.unwrap().0, Some(true));
    // a server with both keys serves a client that lists both (the first one is used)
    let both = server(&p, &[(x.clone(), xsk, false), (n.clone(), nsk, true)], None);
    assert_eq!(round(&both, &client(&p, Some(&api::ech_config_list(&[&n, &x])), None)).0.unwrap().0, Some(true));
    assert_eq!(round(&both, &client(&p, Some(&api::ech_config_list(&[&x])), None)).0.unwrap().0, Some(true));
}

#[test]
fn a_config_whose_p256_key_is_not_a_point_is_skipped_by_the_client() {
    let p = pki();
    let (mut cfg, _) = api::generate_ech_config_with("public.example", 40, 32, api::EchKem::P256).unwrap();
    // corrupt the last byte of the public key (config: version 2, length 2, id 1, kem 2, key length 2, then the key)
    let at = 2 + 2 + 1 + 2 + 2 + 64;
    cfg[at] ^= 1;
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    assert!(ClientConfig::new(&r).unwrap().with_ech(&api::ech_config_list(&[&cfg])).is_err(), "no usable config: refused up front, never sent in the clear");
}

#[test]
fn a_p384_config_is_accepted_with_and_without_a_hello_retry_request() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config_with("public.example", 51, 32, api::EchKem::P384).unwrap();
    assert_eq!(sk.len(), 48);
    let list = api::ech_config_list(&[&cfg]);
    let (res, sa, name) = round(&server(&p, &[(cfg.clone(), sk.clone(), true)], None), &client(&p, Some(&list), None));
    assert_eq!(res.unwrap(), (Some(true), false));
    assert_eq!((sa, name.as_deref()), (Some(true), Some("localhost")));
    let sc = server(&p, &[(cfg, sk, true)], Some(&[KeyExchangeGroup::Secp256r1]));
    let cc = client(&p, Some(&list), Some(&[KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1]));
    assert_eq!(round(&sc, &cc).0.unwrap(), (Some(true), true));
}

#[test]
fn all_three_kems_side_by_side_and_wrong_or_invalid_p384_material_is_refused() {
    let p = pki();
    let (x, xsk) = api::generate_ech_config_with("public.example", 60, 32, api::EchKem::X25519).unwrap();
    let (n, nsk) = api::generate_ech_config_with("public.example", 61, 32, api::EchKem::P256).unwrap();
    let (m, msk) = api::generate_ech_config_with("public.example", 62, 32, api::EchKem::P384).unwrap();
    let sc = server(&p, &[(x.clone(), xsk.clone(), false), (n.clone(), nsk.clone(), false), (m.clone(), msk.clone(), true)], None);
    for c in [&x, &n, &m] {
        assert_eq!(round(&sc, &client(&p, Some(&api::ech_config_list(&[c])), None)).0.unwrap().0, Some(true));
    }
    // a server that only has the P-384 key sends it as retry config to clients holding the other two
    let only = server(&p, &[(m.clone(), msk.clone(), true)], None);
    let Err(Error::EchRejected { retry_configs: Some(rc), .. }) = round(&only, &client(&p, Some(&api::ech_config_list(&[&n])), None)).0 else { panic!("expected retry_configs") };
    assert_eq!(rc, api::ech_config_list(&[&m]));
    assert_eq!(round(&only, &client(&p, Some(&rc), None)).0.unwrap().0, Some(true));
    // a key of the wrong length or one that belongs to another config is refused when the server is configured
    let base = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    assert!(base.with_ech(&[(m.clone(), nsk.clone(), true)]).is_err());
    let base = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    assert!(base.with_ech(&[(m.clone(), msk[..47].to_vec(), true)]).is_err());
    // a P-384 public key that is not on the curve voids the config on the client side
    let mut bad = m.clone();
    let at = 2 + 2 + 1 + 2 + 2 + 96;
    bad[at] ^= 1;
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    assert!(ClientConfig::new(&r).unwrap().with_ech(&api::ech_config_list(&[&bad])).is_err());
}

#[test]
fn p521_and_the_other_hkdf_hashes_work_end_to_end_with_and_without_a_hello_retry_request() {
    let p = pki();
    for (id, kem, kdf, key_len) in [
        (70u8, api::EchKem::P521, api::EchKdf::HkdfSha256, 66),
        (71, api::EchKem::P521, api::EchKdf::HkdfSha512, 66),
        (72, api::EchKem::X25519, api::EchKdf::HkdfSha384, 32),
        (73, api::EchKem::P384, api::EchKdf::HkdfSha512, 48),
        (74, api::EchKem::P256, api::EchKdf::HkdfSha384, 32),
        (75, api::EchKem::X448, api::EchKdf::HkdfSha256, 56),
        (76, api::EchKem::X448, api::EchKdf::HkdfSha512, 56),
    ] {
        let (cfg, sk) = api::generate_ech_config_suite("public.example", id, 32, kem, kdf).unwrap();
        assert_eq!(sk.len(), key_len);
        let list = api::ech_config_list(&[&cfg]);
        let (res, sa, name) = round(&server(&p, &[(cfg.clone(), sk.clone(), true)], None), &client(&p, Some(&list), None));
        assert_eq!(res.unwrap(), (Some(true), false), "{kem:?} {kdf:?}");
        assert_eq!((sa, name.as_deref()), (Some(true), Some("localhost")));
        let sc = server(&p, &[(cfg, sk, true)], Some(&[KeyExchangeGroup::Secp256r1]));
        let cc = client(&p, Some(&list), Some(&[KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1]));
        assert_eq!(round(&sc, &cc).0.unwrap(), (Some(true), true), "{kem:?} {kdf:?} with HelloRetryRequest");
    }
}

#[test]
fn a_server_key_must_be_a_valid_private_key_for_its_kem() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config_with("public.example", 80, 32, api::EchKem::P521).unwrap();
    let base = || ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    assert!(base().with_ech(&[(cfg.clone(), sk.clone(), true)]).is_ok());
    assert!(base().with_ech(&[(cfg.clone(), sk[..65].to_vec(), true)]).is_err());
    let mut other = sk.clone();
    other[65] ^= 1;
    assert!(base().with_ech(&[(cfg, other, true)]).is_err());
}

/// The obfuscated ticket age comes from the clock; one ECH hello is built twice (inner and encoded inner) and both must carry the same
/// age, or the binder fails at the server. Many resumptions in a row make a clock tick between the two builds likely if they were not fixed.
#[test]
fn ech_resumption_binder_is_stable_across_clock_ticks() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config("public.example", 12, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    let mut s = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap();
    s = s.with_ech(&[(cfg, sk, true)]).unwrap().with_session_tickets(None).unwrap();
    let sc = Arc::new(s);
    let cc = client(&p, Some(&list), None);
    let mut resumed_count = 0;
    for _ in 0..400 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sc = sc.clone();
        let h = thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(sc).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 16];
            let n = tls.read(&mut b).expect("the server must accept the hello (binder included)");
            assert!(n > 0);
            tls.write_all(b"ok").unwrap();
            tls.flush().unwrap();
            drop(tls);
            conn.resumed()
        });
        let sock = TcpStream::connect(addr).unwrap();
        let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
        let mut tls = SecureStream::new(ClientSession::new(cc.clone(), name).unwrap(), sock);
        tls.write_all(b"hi").unwrap();
        let mut b = [0u8; 2];
        tls.read_exact(&mut b).unwrap();
        // keep the connection a moment so the NewSessionTicket is read and stored for the next round
        let mut extra = [0u8; 1];
        let _ = tls.conn.resumed();
        drop(tls);
        if h.join().unwrap() == Some(true) {
            resumed_count += 1;
        }
        let _ = &mut extra;
    }
    assert!(resumed_count > 100, "tickets were actually used ({resumed_count} resumptions)");
}

#[test]
fn ech_and_certificate_compression_work_together() {
    let p = pki();
    let (cfg, sk) = api::generate_ech_config("public.example", 5, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    let sc = Arc::new(Arc::try_unwrap(server(&p, &[(cfg, sk, true)], None)).ok().unwrap().with_certificate_compression());
    let cc = Arc::new(Arc::try_unwrap(client(&p, Some(&list), None)).ok().unwrap().offer_certificate_compression());
    let (res, sa, name) = round(&sc, &cc);
    assert_eq!(res.unwrap(), (Some(true), false), "ECH accepted by the client");
    assert_eq!(sa, Some(true), "ECH accepted by the server");
    assert_eq!(name.as_deref(), Some("localhost"));
    // and across a HelloRetryRequest (the second ClientHello must repeat the extension)
    let (cfg, sk) = api::generate_ech_config("public.example", 6, 32).unwrap();
    let list = api::ech_config_list(&[&cfg]);
    let g = [KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1];
    let sc = Arc::new(Arc::try_unwrap(server(&p, &[(cfg, sk, true)], Some(&[KeyExchangeGroup::Secp256r1]))).ok().unwrap().with_certificate_compression());
    let cc = Arc::new(Arc::try_unwrap(client(&p, Some(&list), Some(&g))).ok().unwrap().offer_certificate_compression());
    let (res, sa, _) = round(&sc, &cc);
    assert_eq!(res.unwrap(), (Some(true), true), "ECH accepted, P-256 chosen after a retry");
    assert_eq!(sa, Some(true));
}
