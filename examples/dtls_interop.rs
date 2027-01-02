//! DTLS 1.2 interop helper used by `scripts/interop_dtls.sh`, over real UDP sockets.
//!   client <host:port> <ca.pem> <server_name>   connect, send one datagram, print the reply, close
//!   server <port> <cert.pem> <key.pem>          answer one peer: echo one datagram, then wait for its close_notify
//! Environment: FERRO_CLIENT_CERT / FERRO_CLIENT_KEY (client certificate), FERRO_CLIENT_CA (server: ask for client certificates;
//!   FERRO_CLIENT_REQUIRED=1 makes them mandatory), FERRO_MTU, FERRO_EXPORT=<label> (print 32 bytes of exported keying material),
//!   FERRO_COOKIE=0 (server: skip the HelloVerifyRequest exchange), FERRO_SRTP=aes128cm80,aes128cm32,gcm128,gcm256 (use_srtp, most preferred first;
//!   FERRO_PIN="sha-256 AA:BB:.." (client: trust exactly that server certificate, no chain), FERRO_PEER_PIN (server: require and pin the client certificate);
//!   prints SRTP and SRTP_KEYS = client key | server key | client salt | server salt).
use ferrotls::api::{pem_load, ClientAuth, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::dtls::{Accept, DtlsClient, DtlsOptions, DtlsServer, Listener, SrtpKeys, SrtpProfile};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn fail(what: &str, e: impl std::fmt::Debug) -> ! {
    eprintln!("{what}: {e:?}");
    std::process::exit(2)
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
    let mut cfg = if pin.is_some() { ClientConfig::for_pinned_peers() } else { ClientConfig::new(&roots(&a[3])).unwrap() };
    if let Ok(c) = std::env::var("FERRO_CLIENT_CERT") {
        let k = std::env::var("FERRO_CLIENT_KEY").expect("FERRO_CLIENT_KEY");
        cfg = cfg
            .with_identity(
                pem_load::certs(&std::fs::read_to_string(c).unwrap()).unwrap(),
                pem_load::private_key(&std::fs::read_to_string(k).unwrap()).unwrap().unwrap(),
            )
            .unwrap();
    }
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(&a[2]).unwrap();
    let name = PeerName::try_from(a[4].as_str()).map(|n| n.to_owned()).unwrap_or_else(|e| fail("NAME", e));
    let mut c = DtlsClient::new_with(std::sync::Arc::new(cfg), name, Instant::now(), DtlsOptions { peer_fingerprint: pin, ..srtp_opts() }).unwrap_or_else(|e| fail("NEW", e));
    if let Some(m) = std::env::var("FERRO_MTU").ok().and_then(|m| m.parse().ok()) {
        c.set_mtu(m);
    }
    let mut sent = false;
    let mut buf = vec![0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(std::env::var("FERRO_DEADLINE").ok().and_then(|v| v.parse().ok()).unwrap_or(15));
    loop {
        while let Some(d) = c.poll_transmit() {
            sock.send(&d).unwrap();
        }
        if !c.is_handshaking() && !sent {
            eprintln!("HANDSHAKE OK");
            eprintln!("VERSION: {}", c.protocol().unwrap_or("?"));
            eprintln!("CID: ours={:?} peer={:?}", c.connection_id().map(hex), c.peer_connection_id().map(hex));
            eprintln!("SUITE: {:04x}", c.cipher_suite().unwrap_or(0));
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
    let mut cfg = ServerConfig::new(
        pem_load::certs(&std::fs::read_to_string(&a[3]).unwrap()).unwrap(),
        pem_load::private_key(&std::fs::read_to_string(&a[4]).unwrap()).unwrap().unwrap(),
    )
    .unwrap();
    if let Ok(ca) = std::env::var("FERRO_CLIENT_CA") {
        let mode = if std::env::var("FERRO_CLIENT_REQUIRED").is_ok() { ClientAuth::Required } else { ClientAuth::Optional };
        cfg = cfg.with_client_auth(&roots(&ca), mode).unwrap();
    }
    let sock = UdpSocket::bind(format!("127.0.0.1:{}", a[2])).unwrap();
    eprintln!("listening");
    let mut listener = Listener::new(&cfg, Instant::now()).unwrap();
    listener.set_options(srtp_opts());
    let mut buf = vec![0u8; 65536];
    let mut session: Option<(Vec<u8>, DtlsServer)> = None;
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
                eprintln!("CID: ours={:?} peer={:?}", s.connection_id().map(hex), s.peer_connection_id().map(hex));
                eprintln!("PEER CERTS: {}", s.peer_certificates().len());
                print_srtp(s.srtp_profile(), s.srtp_keys());
            }
            if let Some(r) = s.read() {
                println!("{}", String::from_utf8_lossy(&r).trim_end());
                s.write(&r).unwrap();
                sent_reply = true;
                continue;
            }
            if sent_reply && s.peer_closed() {
                eprintln!("PEER CLOSED");
                return;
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
                            let mut s = DtlsServer::new_without_cookie_exchange(&cfg, Instant::now());
                            s.set_options(srtp_opts());
                            if let Err(e) = s.handle_datagram(&buf[..n], Instant::now()) {
                                fail("HANDSHAKE FAILED", e);
                            }
                            session = Some((peer, s));
                            continue;
                        }
                        match listener.accept(&peer, &buf[..n], Instant::now()) {
                            Accept::Reply(r) => {
                                sock.send_to(&r, from).unwrap();
                            }
                            Accept::Session(s) => session = Some((peer, *s)),
                            Accept::Ignore => {}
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
