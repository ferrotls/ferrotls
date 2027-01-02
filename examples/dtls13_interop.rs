//! DTLS 1.3 interop helper (same as dtls_interop.rs, for DTLS 1.3) used by `scripts/interop_dtls.sh`, over real UDP sockets.
//!   client <host:port> <ca.pem> <server_name>   connect, send one datagram, print the reply, close
//!   server <port> <cert.pem> <key.pem>          answer one peer: echo one datagram, then wait for its close_notify
//! Environment: FERRO_KEYUPDATE (client: update keys before the first data; server: update keys after the first data), FERRO_CLIENT_CERT / FERRO_CLIENT_KEY (client certificate), FERRO_CLIENT_CA (server: ask for client certificates;
//!   FERRO_CLIENT_REQUIRED=1 makes them mandatory), FERRO_MTU, FERRO_EXPORT=<label> (print 32 bytes of exported keying material),
//!   FERRO_COOKIE=0 (server: skip the HelloVerifyRequest exchange), FERRO_SRTP=aes128cm80,aes128cm32,gcm128,gcm256 (use_srtp, most preferred first;
//!   FERRO_PIN="sha-256 AA:BB:.." (client: trust exactly that server certificate, no chain), FERRO_PEER_PIN (server: require and pin the client certificate);
//!   prints SRTP and SRTP_KEYS = client key | server key | client salt | server salt).
use ferrotls::api::{pem_load, ClientAuth, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::dtls::{Accept13, Dtls13Client, DtlsOptions, Dtls13Server, Listener13, SrtpKeys, SrtpProfile};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn fail(what: &str, e: impl std::fmt::Debug) -> ! {
    eprintln!("{what}: {e:?}");
    std::process::exit(2)
}

/// FERRO_PSK="identity:hexsecret:sha256|sha384" (client and server): an external pre-shared key; sha384 also puts TLS_AES_256_GCM_SHA384 first.
fn psk_mode() -> ferrotls::api::PskKeyExchange {
    match std::env::var("FERRO_PSK_KE").as_deref() {
        Ok("only") => ferrotls::api::PskKeyExchange::KeOnly,
        Ok("both") => ferrotls::api::PskKeyExchange::DheOrKe,
        _ => ferrotls::api::PskKeyExchange::Dhe,
    }
}

fn psk_env() -> Option<(Vec<u8>, Vec<u8>, ferrotls::api::PskHash)> {
    let v = std::env::var("FERRO_PSK").ok()?;
    let p: Vec<&str> = v.split(':').collect();
    if p.len() != 3 {
        fail("FERRO_PSK", "identity:hexsecret:sha256|sha384");
    }
    let secret: Vec<u8> = (0..p[1].len() / 2).map(|i| u8::from_str_radix(&p[1][2 * i..2 * i + 2], 16).unwrap_or_else(|e| fail("FERRO_PSK hex", e))).collect();
    let hash = if p[2] == "sha384" { ferrotls::api::PskHash::Sha384 } else { ferrotls::api::PskHash::Sha256 };
    Some((p[0].as_bytes().to_vec(), secret, hash))
}

fn roots(path: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&std::fs::read_to_string(path).unwrap()).unwrap());
    r
}

fn srtp_opts() -> DtlsOptions {
    let profiles = std::env::var("FERRO_SRTP")
        .map(|v| {
            v.split(',')
                .map(|p| match p {
                    "aes128cm80" => SrtpProfile::Aes128CmSha1_80,
                    "aes128cm32" => SrtpProfile::Aes128CmSha1_32,
                    "gcm128" => SrtpProfile::AeadAes128Gcm,
                    "gcm256" => SrtpProfile::AeadAes256Gcm,
                    other => fail("FERRO_SRTP", other),
                })
                .collect()
        })
        .unwrap_or_default();
    DtlsOptions {
        srtp_required: !std::env::var("FERRO_SRTP").unwrap_or_default().is_empty(),
        srtp: profiles,
        peer_fingerprint: std::env::var("FERRO_PEER_PIN").ok().map(|p| ferrotls::dtls::Fingerprint::parse_sdp(&p).unwrap_or_else(|e| fail("FERRO_PEER_PIN", e))),
        connection_id: std::env::var("FERRO_CID").ok().and_then(|v| v.parse().ok()),
        record_padding_random: std::env::var("FERRO_PADRAND").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
        record_padding: std::env::var("FERRO_PAD").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
        allow_no_ems: std::env::var("FERRO_ALLOW_NO_EMS").is_ok(),
    }
}

fn print_srtp(profile: Option<SrtpProfile>, keys: Option<SrtpKeys>) {
    if let (Some(p), Some(k)) = (profile, keys) {
        eprintln!("SRTP: {p:?}");
        let mut all = k.client_write_key.clone();
        all.extend_from_slice(&k.server_write_key);
        all.extend_from_slice(&k.client_write_salt);
        all.extend_from_slice(&k.server_write_salt);
        eprintln!("SRTP_KEYS: {}", ferrotls::tls::util::hex(&all));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("client") => client(&a),
        Some("server") => server(&a),
        _ => fail("usage", "client|server"),
    }
}

fn client(a: &[String]) {
    let pin = std::env::var("FERRO_PIN").ok().map(|p| ferrotls::dtls::Fingerprint::parse_sdp(&p).unwrap_or_else(|e| fail("FERRO_PIN", e)));
    let psk_only = std::env::var("FERRO_PSK_ONLY").is_ok(); // no trust roots at all
    let mut cfg = if psk_only { ClientConfig::psk_only() } else if pin.is_some() { ClientConfig::for_pinned_peers() } else { ClientConfig::new(&roots(&a[3])).unwrap() };
    if let Ok(c) = std::env::var("FERRO_CLIENT_CERT") {
        let k = std::env::var("FERRO_CLIENT_KEY").expect("FERRO_CLIENT_KEY");
        cfg = cfg
            .with_identity(
                pem_load::certs(&std::fs::read_to_string(c).unwrap()).unwrap(),
                pem_load::private_key(&std::fs::read_to_string(k).unwrap()).unwrap().unwrap(),
            )
            .unwrap();
    }
    if std::env::var("FERRO_PSK_DECOY").is_ok() {
        // a PSK the server does not know, offered ahead of the real one (several PSKs in one hello)
        cfg = cfg.with_external_psk_ke(b"decoy-identity", &[7u8; 32], ferrotls::api::PskHash::Sha256, psk_mode()).unwrap_or_else(|e| fail("PSK decoy", e));
    }
    if let Some((id, secret, hash)) = psk_env() {
        cfg = cfg.with_external_psk_ke(&id, &secret, hash, psk_mode()).unwrap_or_else(|e| fail("PSK", e));
        if hash == ferrotls::api::PskHash::Sha384 {
            cfg = cfg.with_tls13_suites(&[ferrotls::api::Tls13Suite::Aes256GcmSha384]).unwrap();
        }
    }
    // FERRO_ROUNDS=n: n connections in a row with one configuration (so tickets are kept and offered), each printing RESUMED
    let cfg = std::sync::Arc::new(cfg);
    for _ in 0..std::env::var("FERRO_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(1) {
        client_once(a, cfg.clone(), pin.clone());
    }
}

fn client_once(a: &[String], cfg: std::sync::Arc<ClientConfig>, pin: Option<ferrotls::dtls::Fingerprint>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(&a[2]).unwrap();
    let name = PeerName::try_from(a[4].as_str()).map(|n| n.to_owned()).unwrap_or_else(|e| fail("NAME", e));
    let mut c = Dtls13Client::new_with(cfg, name, Instant::now(), DtlsOptions { peer_fingerprint: pin, ..srtp_opts() }).unwrap_or_else(|e| fail("NEW", e));
    if let Some(m) = std::env::var("FERRO_MTU").ok().and_then(|m| m.parse().ok()) {
        c.set_mtu(m);
    }
    let mut sent = false;
    let mut ku_done = false;
    let mut cid_done = false;
    let mut buf = vec![0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(std::env::var("FERRO_DEADLINE").ok().and_then(|v| v.parse().ok()).unwrap_or(15));
    loop {
        while let Some(d) = c.poll_transmit() {
            sock.send(&d).unwrap();
        }
        // FERRO_KEYUPDATE: update our keys (and ask the server to update its) before the first data, once the handshake flight is acknowledged
        let ku = std::env::var("FERRO_KEYUPDATE").is_ok();
        if ku && !ku_done && !c.is_handshaking() && c.key_update(true).is_ok() {
            ku_done = true;
            continue;
        }
        // FERRO_CID_UPDATE: issue a new connection ID for the server to switch to at once (NewConnectionId, cid_immediate) before the first data
        let upd = std::env::var("FERRO_CID_UPDATE").is_ok();
        if upd && !cid_done && !c.is_handshaking() && c.provide_connection_ids(1, true).is_ok() {
            cid_done = true;
            eprintln!("NEWCID: {}", c.connection_ids().get(1).map_or(String::new(), |x| hex(x)));
            continue;
        }
        if !c.is_handshaking() && !sent && (!ku || c.send_epoch().unwrap_or(0) > 3) && (!upd || cid_done) {
            eprintln!("HANDSHAKE OK");
            eprintln!("VERSION: {}", c.protocol().unwrap_or("?"));
            eprintln!("RESUMED: {}", c.resumed());
            eprintln!("PSK: {} KE: {}", c.used_external_psk(), c.psk_ke());
            eprintln!("CID: ours={:?} peer={:?}", c.connection_id().map(hex), c.peer_connection_id().map(hex));
            eprintln!("SUITE: {:04x}", c.cipher_suite().unwrap_or(0));
            eprintln!("GROUP: {:04x}", c.key_exchange_group().unwrap_or(0));
            if let Some(p) = c.alpn() {
                eprintln!("ALPN: {}", String::from_utf8_lossy(p));
            }
            print_srtp(c.srtp_profile(), c.srtp_keys());
            if let Ok(l) = std::env::var("FERRO_EXPORT") {
                let mut out = [0u8; 32];
                match c.export_keying_material(l.as_bytes(), None, &mut out) {
                    Ok(()) => eprintln!("EXPORT: {}", ferrotls::tls::util::hex(&out)),
                    Err(e) => eprintln!("EXPORT FAILED: {e:?}"),
                }
            }
            eprintln!("SEND EPOCH: {}", c.send_epoch().unwrap_or(0));
            c.write(b"ping from ferrotls dtls").unwrap_or_else(|e| fail("WRITE", e));
            sent = true;
            continue;
        }
        if let Some(r) = c.read() {
            println!("{}", String::from_utf8_lossy(&r).trim_end());
            c.close();
            while let Some(d) = c.poll_transmit() {
                sock.send(&d).unwrap();
            }
            return;
        }
        if Instant::now() > deadline {
            fail("TIMEOUT", "no reply");
        }
        let wait = c.poll_timeout().map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_millis(200));
        sock.set_read_timeout(Some(wait.clamp(Duration::from_millis(1), Duration::from_millis(200)))).unwrap();
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Some(id) = ferrotls::dtls::connection_id_of(&buf[..n], c.connection_id().map_or(0, |x| x.len())) {
                    eprintln!("RXCID: {}", hex(id));
                }
                if let Err(e) = c.handle_datagram(&buf[..n], Instant::now()) {
                    fail("HANDSHAKE FAILED", e);
                }
            }
            Err(_) => {
                if let Err(e) = c.handle_timeout(Instant::now()) {
                    fail("HANDSHAKE FAILED", e);
                }
            }
        }
    }
}

fn server(a: &[String]) {
    // FERRO_PSK_ONLY=1: no certificate at all (the certificate arguments are then ignored)
    let mut cfg = if std::env::var("FERRO_PSK_ONLY").is_ok() {
        ServerConfig::psk_only()
    } else {
        ServerConfig::new(
            pem_load::certs(&std::fs::read_to_string(&a[3]).unwrap()).unwrap(),
            pem_load::private_key(&std::fs::read_to_string(&a[4]).unwrap()).unwrap().unwrap(),
        )
        .unwrap()
    };
    if let Ok(ca) = std::env::var("FERRO_CLIENT_CA") {
        let mode = if std::env::var("FERRO_CLIENT_REQUIRED").is_ok() { ClientAuth::Required } else { ClientAuth::Optional };
        cfg = cfg.with_client_auth(&roots(&ca), mode).unwrap();
    }
    if let Some((id, secret, hash)) = psk_env() {
        cfg = cfg.with_external_psk_ke(&id, &secret, hash, psk_mode()).unwrap_or_else(|e| fail("PSK", e));
        if hash == ferrotls::api::PskHash::Sha384 {
            cfg = cfg.with_tls13_suites(&[ferrotls::api::Tls13Suite::Aes256GcmSha384]).unwrap();
        }
    }
    // FERRO_TICKETS=1: issue and accept session tickets; FERRO_SESSIONS=n: serve n peers one after the other
    if std::env::var("FERRO_TICKETS").is_ok() {
        cfg = cfg.with_session_tickets(None).unwrap();
    }
    let sock = UdpSocket::bind(format!("127.0.0.1:{}", a[2])).unwrap();
    eprintln!("listening");
    let mut sessions_left: usize = std::env::var("FERRO_SESSIONS").ok().and_then(|n| n.parse().ok()).unwrap_or(1);
    let mut listener = Listener13::new(&cfg, Instant::now()).unwrap();
    listener.set_options(srtp_opts());
    let mut buf = vec![0u8; 65536];
    let mut session: Option<(Vec<u8>, Dtls13Server)> = None;
    let mut sent_reply = false;
    let mut announced = false;
    let deadline = Instant::now() + Duration::from_secs(std::env::var("FERRO_DEADLINE").ok().and_then(|v| v.parse().ok()).unwrap_or(20));
    loop {
        if Instant::now() > deadline {
            fail("TIMEOUT", "server");
        }
        if let Some((peer, s)) = session.as_mut() {
            while let Some(d) = s.poll_transmit() {
                sock.send_to(&d, std::str::from_utf8(peer).unwrap()).unwrap();
            }
            if !s.is_handshaking() && !announced {
                announced = true;
                eprintln!("HANDSHAKE OK");
                eprintln!("VERSION: {}", s.protocol().unwrap_or("?"));
                eprintln!("RESUMED: {}", s.resumed());
                eprintln!("PSK: {:?} KE: {}", s.psk_identity().map(|i| String::from_utf8_lossy(i).into_owned()), s.psk_ke());
                eprintln!("CID: ours={:?} peer={:?}", s.connection_id().map(hex), s.peer_connection_id().map(hex));
                eprintln!("GROUP: {:04x}", s.key_exchange_group().unwrap_or(0));
                eprintln!("PEER CERTS: {}", s.peer_certificates().len());
                print_srtp(s.srtp_profile(), s.srtp_keys());
            }
            if let Some(r) = s.read() {
                println!("{}", String::from_utf8_lossy(&r).trim_end());
                if std::env::var("FERRO_KEYUPDATE").is_ok() {
                    s.key_update(true).unwrap_or_else(|e| fail("KEYUPDATE", e));
                }
                s.write(&r).unwrap();
                sent_reply = true;
                continue;
            }
            if sent_reply && s.peer_closed() {
                eprintln!("PEER CLOSED");
                sessions_left -= 1;
                if sessions_left == 0 {
                    return;
                }
                session = None;
                announced = false;
                sent_reply = false;
                continue;
            }
        }
        let wait = session.as_ref().and_then(|(_, s)| s.poll_timeout()).map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_millis(200));
        sock.set_read_timeout(Some(wait.clamp(Duration::from_millis(1), Duration::from_millis(200)))).unwrap();
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let peer = from.to_string().into_bytes();
                match session.as_mut() {
                    Some((p, s)) if *p == peer => {
                        if let Err(e) = s.handle_datagram(&buf[..n], Instant::now()) {
                            fail("HANDSHAKE FAILED", e);
                        }
                    }
                    Some(_) => {}
                    None => {
                        if std::env::var("FERRO_COOKIE").as_deref() == Ok("0") {
                            let mut s = Dtls13Server::new_without_cookie_exchange(&cfg, Instant::now());
                            s.set_options(srtp_opts());
                            if let Err(e) = s.handle_datagram(&buf[..n], Instant::now()) {
                                fail("HANDSHAKE FAILED", e);
                            }
                            session = Some((peer, s));
                            continue;
                        }
                        match listener.accept(&peer, &buf[..n], Instant::now()) {
                            Accept13::Reply(r) => {
                                eprintln!("HRR sent");
                                sock.send_to(&r, from).unwrap();
                            }
                            Accept13::Session(s) => session = Some((peer, *s)),
                            Accept13::Ignore => eprintln!("ignored a datagram of {n} bytes"),
                        }
                    }
                }
            }
            Err(_) => {
                if let Some((_, s)) = session.as_mut() {
                    if let Err(e) = s.handle_timeout(Instant::now()) {
                        fail("HANDSHAKE FAILED", e);
                    }
                }
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
