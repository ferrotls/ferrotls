//! Interop helper used by `scripts/interop_openssl.sh`:
//!   gen <dir>                                  write cert.pem/key.pem (Ed25519) and print the pin
//!   server <addr> <cert.pem> <key.pem>         echo server (pinned-key identity)
//!   client <addr> <pin> [server_name] [drain]  pinned-key client
//!   client-verify <addr> <ca-bundle.pem> <server_name> [drain]
//!                                              client that verifies the certificate chain
//! Environment: FERRO_ALPN=h2,http/1.1 (offered / spoken), FERRO_REJECT_SNI=1 (server),
//!   FERRO_CLIENT_CA=<bundle.pem> [FERRO_CLIENT_REQUIRED=1] (server asks for client certificates),
//!   FERRO_CLIENT_CERT=<chain.pem> FERRO_CLIENT_KEY=<key.pem> (client presents a certificate),
//!   FERRO_TICKETS=1 (server issues/accepts session tickets; FERRO_CACHE=<n>[:single] makes them cache-backed), FERRO_ACCEPTS=<n> (server handles n connections in turn),
//!   FERRO_RESUME=1 (client connects twice with a ticket store and reports RESUMED: true/false for each),
//!   FERRO_HTTP=1 (server: answer each HTTP/1.1 request head with a small fixed 200 response, keep-alive; for curl),
//!   FERRO_REQUEST=<text> (client: send this, \\r\\n = CRLF, instead of the ping line),
//!   FERRO_NO_ECHO=1 (server: read application data and discard it instead of echoing it back),
//!   FERRO_KEEP_GOING=1 (server: a failed handshake or write is reported and the next connection is taken; used by scripts/tlsfuzzer.sh),
//!   FERRO_COOKIES=retry|always (server: TLS 1.3 HelloRetryRequest cookies),
//!   FERRO_SUITES=chacha,aes128,aes256 and FERRO_GROUPS=x25519,p256,p384 (also ffdhe2048..ffdhe8192, TLS 1.3 only) (preference lists, both roles; first = most preferred).
use ferrotls::tls::cert::TrustStore;
use ferrotls::tls::conn::{
    accept, connect, connect_verified, generate_identity, ClientCertPolicy, ClientConfig,
    ClientIdentity, Pin, Prefs, ServerConfig, TlsStream, VerifyConfig,
};
use ferrotls::tls::aead::Alg;
use ferrotls::tls::kx::Group;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use ferrotls::tls::ticket::TicketStore;

/// One request/response exchange; with `drain`, keep reading until the peer ends the stream.
fn talk(mut t: TlsStream<TcpStream>, drain: bool) {
    eprintln!("HANDSHAKE OK");
    if let Some(p) = t.alpn_protocol() {
        eprintln!("ALPN: {}", String::from_utf8_lossy(p));
    }
    if let Ok(label) = std::env::var("FERRO_EXPORT") {
        // FERRO_EXPORT=<label> [FERRO_EXPORT_CTX=<context>]: print 32 bytes of exported keying material (scripts/interop_export.sh)
        let ctx = std::env::var("FERRO_EXPORT_CTX").ok();
        let mut out = [0u8; 32];
        match t.info().export_keying_material(label.as_bytes(), ctx.as_deref().map(str::as_bytes), &mut out) {
            Ok(()) => eprintln!("EXPORT: {}", ferrotls::tls::util::hex(&out)),
            Err(e) => eprintln!("EXPORT FAILED: {e}"),
        }
    }
    if let Ok(r) = std::env::var("FERRO_REQUEST") {
        // FERRO_REQUEST=<text>: send this instead of the ping, with \r\n written as the two characters \r\n (an HTTP head for servers that wait for one)
        t.write_all(r.replace("\\r\\n", "\r\n").as_bytes()).unwrap();
    } else if drain {
        t.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    } else {
        t.write_all(b"ping from ferrotls\n").unwrap();
    }
    let mut buf = [0u8; 16384];
    // TLS 1.3 reports a rejected client certificate on the first read after the handshake
    let n = match t.read(&mut buf) {
        Ok(n) => n,
        Err(e) => fail("READ FAILED", e),
    };
    println!("{}", String::from_utf8_lossy(&buf[..n]).trim_end());
    if drain {
        loop {
            match t.read(&mut buf) {
                Ok(0) => {
                    eprintln!("STREAM ENDED: clean close_notify from peer");
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("STREAM ENDED WITH ERROR: {e}");
                    break;
                }
            }
        }
    }
    let _ = t.writer().close_notify();
}

/// `FERRO_ALPN=h2,http/1.1` (most preferred first): protocols offered by a client or spoken by the server.
fn prefs_from_env() -> Prefs {
    // SSLKEYLOGFILE is honoured here only because this is a test tool
    let key_log = ferrotls::tls::keylog::KeyLogFile::from_env().map(|f| ferrotls::tls::keylog::KeyLogHandle(f));
    let mut p = Prefs::default();
    p.tls13 = std::env::var("FERRO_TLS12_ONLY").is_err();
    p.tls12 = std::env::var("FERRO_NO_TLS12").is_err();
    p.cert_compression = std::env::var("FERRO_CERT_COMP").is_ok();
    p.allow_no_ems = std::env::var("FERRO_ALLOW_NO_EMS").is_ok();
    if let Ok(s) = std::env::var("FERRO_SUITES") {
        p.suites = s
            .split(',')
            .map(|x| match x {
                "chacha" => Alg::ChaCha20Poly1305,
                "aes128" => Alg::Aes128Gcm,
                "aes256" => Alg::Aes256Gcm,
                "ccm" => Alg::Aes128Ccm,
                "ccm8" => Alg::Aes128Ccm8,
                "ccm256" => Alg::Aes256Ccm,
                "ccm256_8" => Alg::Aes256Ccm8,
                other => panic!("unknown suite {other}"),
            })
            .collect();
    }
    if let Ok(s) = std::env::var("FERRO_GROUPS") {
        p.groups = s
            .split(',')
            .map(|x| match x {
                "x25519" => Group::X25519,
                "mlkem" => Group::X25519MlKem768,
                "p256" => Group::Secp256r1,
                "p384" => Group::Secp384r1,
                "ffdhe2048" => Group::Ffdhe2048,
                "ffdhe3072" => Group::Ffdhe3072,
                "ffdhe4096" => Group::Ffdhe4096,
                "ffdhe6144" => Group::Ffdhe6144,
                "ffdhe8192" => Group::Ffdhe8192,
                other => panic!("unknown group {other}"),
            })
            .collect();
    }
    p.key_log = key_log;
    p
}

fn alpn_from_env() -> Vec<Vec<u8>> {
    std::env::var("FERRO_ALPN")
        .map(|v| {
            v.split(',')
                .filter(|p| !p.is_empty())
                .map(|p| p.as_bytes().to_vec())
                .collect()
        })
        .unwrap_or_default()
}

/// `FERRO_CLIENT_CERT` / `FERRO_CLIENT_KEY`: the client certificate chain and its key.
fn identity_from_env() -> Option<Arc<ClientIdentity>> {
    let cert = std::env::var("FERRO_CLIENT_CERT").ok()?;
    let key = std::env::var("FERRO_CLIENT_KEY").expect("FERRO_CLIENT_KEY");
    let id = ClientIdentity::from_pem(
        &std::fs::read_to_string(cert).unwrap(),
        &std::fs::read_to_string(key).unwrap(),
    );
    Some(Arc::new(id.unwrap_or_else(|e| fail("CLIENT IDENTITY", e))))
}

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("{what}: {e}");
    std::process::exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("gen") => {
            let (c, k, pin) = generate_identity("ferrotls.test").unwrap();
            std::fs::write(format!("{}/cert.pem", a[2]), c).unwrap();
            std::fs::write(format!("{}/key.pem", a[2]), k).unwrap();
            println!("{pin}");
        }
        Some("gen-ecdsa") => {
            // gen-ecdsa <dir> <name>...: browser-compatible self-signed ECDSA P-256 identity
            let names: Vec<&str> = a[3..].iter().map(String::as_str).collect();
            let (c, k) = ferrotls::tls::conn::generate_identity_ecdsa(&names).unwrap();
            std::fs::write(format!("{}/cert.pem", a[2]), c).unwrap();
            std::fs::write(format!("{}/key.pem", a[2]), k).unwrap();
        }
        Some("ech-gen") => {
            // ech-gen <dir> <public_name> [config_id]: dir/config.bin (one ECHConfig), key.bin (X25519 private key), list.bin (an ECHConfigList
            // holding it); the base64 of list.bin is printed (what a browser or `tstclnt -N` takes). Used with FERRO_ECH_KEY=<dir>/config.bin:<dir>/key.bin
            let dir = std::path::Path::new(&a[2]);
            let id: u8 = a.get(4).and_then(|v| v.parse().ok()).unwrap_or(7);
            let (config, key) = ferrotls::tls::ech::generate_config(&a[3], id, 64).expect("generate ECH config");
            let mut list = (config.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&config);
            std::fs::write(dir.join("config.bin"), &config).unwrap();
            std::fs::write(dir.join("key.bin"), key).unwrap();
            std::fs::write(dir.join("list.bin"), &list).unwrap();
            println!("{}", ferrotls::tls::pem::base64_encode(&list));
        }
        Some("gen-ca") => {
            // gen-ca <dir> <common-name> <permitted-name>...: local CA (ca.pem, ca-key.pem) limited to those names
            let names: Vec<&str> = a[4..].iter().map(String::as_str).collect();
            let (c, k) = ferrotls::tls::conn::generate_local_ca(&a[3], &names).unwrap();
            std::fs::write(format!("{}/ca.pem", a[2]), c).unwrap();
            std::fs::write(format!("{}/ca-key.pem", a[2]), k).unwrap();
        }
        Some("issue") => {
            // issue <dir> <name>...: server identity (cert.pem, key.pem) signed by <dir>/ca.pem + ca-key.pem
            let names: Vec<&str> = a[3..].iter().map(String::as_str).collect();
            let ca = std::fs::read_to_string(format!("{}/ca.pem", a[2])).unwrap();
            let cak = std::fs::read_to_string(format!("{}/ca-key.pem", a[2])).unwrap();
            let (c, k) = ferrotls::tls::conn::issue_identity(&ca, &cak, &names).unwrap();
            std::fs::write(format!("{}/cert.pem", a[2]), c).unwrap();
            std::fs::write(format!("{}/key.pem", a[2]), k).unwrap();
        }
        Some("server") => {
            let mut cfg = ServerConfig::from_pem(
                &std::fs::read_to_string(&a[3]).unwrap(),
                &std::fs::read_to_string(&a[4]).unwrap(),
            )
            .unwrap();
            if std::env::var("FERRO_ALLOW_NO_EMS").is_ok() {
                cfg.set_allow_no_ems(true);
            }
            // further identities, chosen by SNI: <chain.pem> <key.pem> pairs
            for pair in a[5..].chunks(2) {
                cfg.add_identity_pem(
                    &std::fs::read_to_string(&pair[0]).unwrap(),
                    &std::fs::read_to_string(&pair[1]).unwrap(),
                )
                .unwrap();
            }
            let prefs = prefs_from_env();
            cfg.set_cert_compression(prefs.cert_compression);
            cfg.set_suites(&prefs.suites).unwrap();
            cfg.set_tls12(prefs.tls12);
            cfg.set_groups(&prefs.groups).unwrap();
            cfg.set_key_log(prefs.key_log.map(|k| k.0));
            cfg.set_reject_unknown_sni(std::env::var("FERRO_REJECT_SNI").is_ok());
            if let Ok(v) = std::env::var("FERRO_COOKIES") {
                // FERRO_COOKIES=always|retry: HelloRetryRequest cookies (always = a cookie-only round for every client)
                cfg.set_retry_cookies(b"interop cookie secret 0123456789", 60, v == "always").expect("cookies");
            }
            if let Ok(ca) = std::env::var("FERRO_CLIENT_CA") {
                let roots = TrustStore::from_pem_bundle(&std::fs::read_to_string(ca).unwrap());
                let required = std::env::var("FERRO_CLIENT_REQUIRED").is_ok();
                let mut policy = ClientCertPolicy::new(Arc::new(roots), required);
                // FERRO_POST_AUTH: do not ask in the handshake; ask after the first data (TLS 1.3 post-handshake authentication)
                policy.post_handshake = std::env::var("FERRO_POST_AUTH").is_ok();
                cfg.set_client_cert_policy(Some(policy));
            }
            let protos = alpn_from_env();
            let refs: Vec<&[u8]> = protos.iter().map(|p| p.as_slice()).collect();
            cfg.set_alpn(&refs).unwrap();
            if std::env::var("FERRO_TICKETS").is_ok() {
                // FERRO_CACHE=<n>[:single]: cache-backed tickets (state stays in this process) instead of sealed ones
                match std::env::var("FERRO_CACHE") {
                    Ok(v) => {
                        let (n, single) = match v.split_once(':') {
                            Some((n, _)) => (n, true),
                            None => (v.as_str(), false),
                        };
                        cfg.enable_session_cache(n.parse().unwrap(), single).unwrap();
                    }
                    Err(_) => cfg.enable_session_tickets().unwrap(),
                }
                if let Ok(n) = std::env::var("FERRO_EARLY") {
                    cfg.enable_early_data(n.parse().unwrap()).unwrap();
                }
            }
            // FERRO_ECH_KEY=<config.bin>:<key.bin>[:retry]: answer Encrypted Client Hello with this key
            if let Ok(v) = std::env::var("FERRO_ECH_KEY") {
                let mut it = v.split(':');
                let (c, k) = (it.next().unwrap(), it.next().unwrap());
                let retry = it.next() == Some("retry");
                let key: [u8; 32] = std::fs::read(k).unwrap().try_into().unwrap();
                cfg.enable_ech(ferrotls::tls::ech::ServerKeys::new(&[(std::fs::read(c).unwrap(), key, retry)]).unwrap());
            }
            let accepts: usize = std::env::var("FERRO_ACCEPTS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
            let l = TcpListener::bind(&a[2]).unwrap();
            eprintln!("listening on {}", a[2]);
            for _ in 0..accepts {
                let (s, _) = l.accept().unwrap();
                let mut t = match accept(s, &cfg) {
                    Ok(t) => t,
                    Err(e) if std::env::var("FERRO_KEEP_GOING").is_ok() => {
                        // conformance fuzzers (scripts/tlsfuzzer.sh) send broken handshakes on purpose: report and take the next connection
                        eprintln!("ACCEPT FAILED: {e}");
                        continue;
                    }
                    Err(e) => fail("ACCEPT FAILED", e),
                };
                eprintln!("HANDSHAKE OK");
                eprintln!("RESUMED: {}", t.info().resumed());
                eprintln!("SERVER ECH: {}", t.info().ech_accepted());
                eprintln!("EARLY: {} {:?}", t.info().early_data_accepted(), String::from_utf8_lossy(t.info().early_data()));
                eprintln!("VERSION: {}", if t.info().is_tls12() { "TLS 1.2" } else { "TLS 1.3" });
                eprintln!("CERT_COMPRESSED: {}", t.info().certificate_compressed());
                eprintln!("CLIENT_CERT_COMPRESSED: {}", t.info().client_certificate_compressed());
                if let Some(n) = t.server_name() {
                    eprintln!("SNI: {n}");
                }
                eprintln!("CLIENT CERTS: {}", t.peer_certificates().len());
                if let Ok(label) = std::env::var("FERRO_EXPORT") {
                    let ctx = std::env::var("FERRO_EXPORT_CTX").ok();
                    let mut out = [0u8; 32];
                    match t.info().export_keying_material(label.as_bytes(), ctx.as_deref().map(str::as_bytes), &mut out) {
                        Ok(()) => eprintln!("EXPORT: {}", ferrotls::tls::util::hex(&out)),
                        Err(e) => eprintln!("EXPORT FAILED: {e}"),
                    }
                }
                if let Some(p) = t.alpn_protocol() {
                    eprintln!("ALPN: {}", String::from_utf8_lossy(p));
                }
                let mut buf = [0u8; 16384]; // a whole record: conformance fuzzers expect the echo of a max-size record in one piece
                let http = std::env::var("FERRO_HTTP").is_ok();
                let mut pending: Vec<u8> = Vec::new();
                let mut errored = false; // after a read error the library already sent its fatal alert: nothing may follow it
                let (mut asked, mut last_state) = (false, ferrotls::api::PostAuthState::None);
                loop {
                    match t.read(&mut buf) {
                        Ok(0) => {
                            let st = t.writer().post_auth_state();
                            if st != last_state {
                                eprintln!("POST AUTH STATE: {st:?} CERTS: {}", t.writer().post_auth_certificates().len());
                            }
                            eprintln!("peer sent close_notify");
                            break;
                        }
                        Ok(n) => {
                            if http {
                                // minimal HTTP/1.1 server for real clients (curl, scripts/interop_curl.sh): one fixed answer per request head
                                pending.extend_from_slice(&buf[..n]);
                                let mut close_after = false; // "Connection: close" in the request head: answer, then close_notify (NSS tstclnt -A needs this to end a connection)
                                while let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let head = String::from_utf8_lossy(&pending[..pos]).to_string();
                                    close_after |= head.to_ascii_lowercase().contains("connection: close");
                                    pending.drain(..pos + 4);
                                    let first = head.lines().next().unwrap_or("");
                                    let body = format!("hello from ferrotls: {first}\n");
                                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                                    if t.write_all(resp.as_bytes()).is_err() {
                                        errored = true;
                                        break;
                                    }
                                }
                                if close_after && !errored {
                                    let _ = t.writer().close_notify();
                                    break;
                                }
                                continue;
                            }
                            if std::env::var("FERRO_NO_ECHO").is_ok() {
                                continue; // read and discard (conformance fuzzers that send data and expect no reply)
                            }
                            if let Err(e) = t.write_all(&buf[..n]) {
                                if std::env::var("FERRO_KEEP_GOING").is_ok() {
                                    eprintln!("WRITE ERROR: {e}");
                                    break;
                                }
                                panic!("write_all: {e}");
                            }
                            if std::env::var("FERRO_POST_AUTH").is_ok() && !asked {
                                asked = true;
                                match t.writer().request_client_auth() {
                                    Ok(()) => eprintln!("POST AUTH REQUESTED"),
                                    Err(e) => eprintln!("POST AUTH REQUEST FAILED: {e}"),
                                }
                            }
                            let st = t.writer().post_auth_state();
                            if st != ferrotls::api::PostAuthState::None && st != last_state {
                                last_state = st;
                                eprintln!("POST AUTH STATE: {st:?} CERTS: {}", t.writer().post_auth_certificates().len());
                            }
                        }
                        Err(e) => {
                            eprintln!("READ ERROR: {e}");
                            if std::env::var("FERRO_ACCEPTS").is_err() {
                                std::process::exit(3);
                            }
                            errored = true;
                            break;
                        }
                    }
                }
                if !errored {
                    let _ = t.writer().close_notify();
                }
            }
        }
        Some("engine-client") | Some("engine-server") => {
            // the sans-IO engine driven by hand over a TcpStream: one request, one reply, close_notify
            use ferrotls::tls::engine::Engine;
            let is_client = a[1] == "engine-client";
            let (cfg_c, cfg_s);
            let mut e = if is_client {
                cfg_c = ClientConfig::new(Pin::parse(&a[3]).expect("bad pin")).with_suites(&prefs_from_env().suites).with_groups(&prefs_from_env().groups);
                Engine::client(&cfg_c).unwrap()
            } else {
                let mut c = ServerConfig::from_pem(&std::fs::read_to_string(&a[3]).unwrap(), &std::fs::read_to_string(&a[4]).unwrap()).unwrap();
                let p = prefs_from_env();
                c.set_suites(&p.suites).unwrap();
                c.set_groups(&p.groups).unwrap();
                cfg_s = c;
                Engine::server(&cfg_s).unwrap()
            };
            let mut sock = if is_client {
                TcpStream::connect(&a[2]).unwrap()
            } else {
                let l = TcpListener::bind(&a[2]).unwrap();
                eprintln!("listening on {}", a[2]);
                l.accept().unwrap().0
            };
            let mut sent = false;
            let mut buf = [0u8; 4096];
            loop {
                if let Err(err) = e.process() {
                    let _ = sock.write_all(&e.take_output());
                    fail("ENGINE FAILED", err);
                }
                let out = e.take_output();
                if !out.is_empty() {
                    sock.write_all(&out).unwrap();
                }
                if !e.is_handshaking() {
                    if is_client && !sent {
                        eprintln!("HANDSHAKE OK");
                        e.write(b"ping from ferrotls\n").unwrap();
                        sent = true;
                        continue;
                    }
                    let n = e.read(&mut buf);
                    if n > 0 {
                        if is_client {
                            println!("{}", String::from_utf8_lossy(&buf[..n]).trim_end());
                            e.close_notify().unwrap();
                            sock.write_all(&e.take_output()).unwrap();
                            return;
                        }
                        eprintln!("HANDSHAKE OK");
                        let msg = buf[..n].to_vec();
                        e.write(&msg).unwrap();
                        continue;
                    }
                    if e.peer_closed() {
                        eprintln!("peer sent close_notify");
                        let _ = e.close_notify();
                        let _ = sock.write_all(&e.take_output());
                        return;
                    }
                }
                let want = e.bytes_wanted().min(buf.len());
                match sock.read(&mut buf[..want]) {
                    Ok(0) => e.feed_eof(),
                    Ok(n) => e.feed(&buf[..n]),
                    Err(err) => fail("READ", err),
                }
            }
        }
        Some("client") => {
            let pin = Pin::parse(&a[3]).expect("bad pin");
            let store = Arc::new(TicketStore::new());
            let rounds = if std::env::var("FERRO_RESUME").is_ok() { 2 } else { 1 };
            for _ in 0..rounds {
            let s = TcpStream::connect(&a[2]).unwrap();
            let cfg = ClientConfig {
                pin: pin.clone(),
                server_name: a.get(4).cloned(),
                alpn: alpn_from_env(),
                identity: identity_from_env(),
                extra_identities: Vec::new(),
                identity_resolver: None,
                prefs: prefs_from_env(),
                resumption: (rounds == 2).then(|| store.clone()),
            };
            match connect(s, &cfg) {
                Ok(t) => {
                    eprintln!("RESUMED: {}", t.info().resumed());
                    talk(t, a.get(5).map(String::as_str) == Some("drain"))
                }
                Err(e) => fail("CONNECT FAILED", e),
            }
            }
        }
        Some("client-verify") => {
            let pem = std::fs::read_to_string(&a[3]).unwrap();
            let roots = Arc::new(TrustStore::from_pem_bundle(&pem));
            // FERRO_RESUME=1: connect twice sharing a ticket store; each round prints VERSION and RESUMED
            let store = Arc::new(TicketStore::new());
            let rounds = if std::env::var("FERRO_RESUME").is_ok() { 2 } else { 1 };
            for _ in 0..rounds {
                let s = TcpStream::connect(&a[2]).unwrap();
                if std::env::var("FERRO_NO_TALK").is_ok() {
                    s.set_read_timeout(Some(std::time::Duration::from_millis(700))).unwrap();
                }
                let mut cfg = VerifyConfig::new(roots.clone(), a[4].clone());
                cfg.alpn = alpn_from_env();
                cfg.identity = identity_from_env();
                cfg.prefs = prefs_from_env();
                cfg.resumption = (rounds == 2).then(|| store.clone());
                // FERRO_ECH=<file>: an ECHConfigList; the real name (a[4]) is then sent encrypted
                if let Ok(f) = std::env::var("FERRO_ECH") {
                    cfg.ech = Some(ferrotls::tls::ech::choose(&std::fs::read(f).unwrap()).expect("ECH config"));
                }
                cfg.ech_grease = std::env::var("FERRO_ECH_GREASE").is_ok();
                cfg.early_data = std::env::var("FERRO_EARLY_DATA").ok().map(String::into_bytes);
                match connect_verified(s, &cfg) {
                    Ok(t) => {
                        eprintln!("VERSION: {}", if t.info().is_tls12() { "TLS 1.2" } else { "TLS 1.3" });
                eprintln!("CERT_COMPRESSED: {}", t.info().certificate_compressed());
                eprintln!("CLIENT_CERT_COMPRESSED: {}", t.info().client_certificate_compressed());
                        eprintln!("ECH: {}", t.info().ech_accepted());
                        eprintln!("EARLY ACCEPTED: {}", t.info().early_data_accepted());
                        if rounds == 2 {
                            eprintln!("RESUMED: {}", t.info().resumed());
                        }
                        if std::env::var("FERRO_NO_TALK").is_ok() {
                            let mut t = t;
                            let _ = t.read(&mut [0u8; 1]); // lets NewSessionTickets be processed (read times out)
                            let _ = t.writer().close_notify();
                            continue;
                        }
                        talk(t, a.get(5).map(String::as_str) == Some("drain"))
                    }
                    Err(ferrotls::tls::conn::TlsError::EchRejected { retry_configs, public_name }) => {
                        eprintln!("ECH REJECTED: public_name={public_name} retry_configs={}", retry_configs.is_some());
                        if let (Some(c), Ok(f)) = (retry_configs, std::env::var("FERRO_ECH_RETRY_OUT")) {
                            std::fs::write(f, c).unwrap();
                        }
                        std::process::exit(3)
                    }
                    Err(e) => fail("CONNECT FAILED", e),
                }
            }
        }
        _ => eprintln!("usage: gen <dir> | server <addr> <cert> <key> | client <addr> <pin> [name] | client-verify <addr> <ca.pem> <name>"),
    }
}
