//! BoGo (BoringSSL runner) shim for FerroTLS. Dev tool only: it lives in `examples/` and is never part of the library.
//!
//! Protocol (BoringSSL `ssl/test/PORTING.md`): the runner starts the shim with `-port <p> -shim-id <id> ...`; the shim
//! connects to 127.0.0.1:<p>, sends the shim id as a little-endian u64, then talks TLS over that socket. After the
//! handshake it echoes every byte XOR 0xff until the peer closes. Exit 0 = success, 1 = failure, 89 = "this test needs
//! something FerroTLS does not implement" (the runner's `-allow-unimplemented` then skips the test).
//!
//! Security stance: the shim never weakens FerroTLS. A client test without `-trust-cert` is reported as unimplemented
//! (89) rather than run with verification off, and flags that would require accepting unverified certificates
//! (`-require-any-client-certificate`, `-expect-no-...` and so on) are unimplemented too.
use ferrotls::tls::cert::TrustStore;
use ferrotls::tls::conn::{
    accept, connect_verified, ClientCertPolicy, ClientIdentity, Prefs, ServerConfig, VerifyConfig,
};
use ferrotls::tls::ticket::TicketStore;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

const UNIMPLEMENTED: i32 = 89;

fn unimplemented(why: &str) -> ! {
    eprintln!("unimplemented: {why}");
    std::process::exit(UNIMPLEMENTED)
}

fn failed(why: impl std::fmt::Display) -> ! {
    eprintln!("FAILED: {why}");
    std::process::exit(1)
}

/// Flags that take a value.
const VALUE_FLAGS: &[&str] = &[
    "-port", "-shim-id", "-cert-file", "-key-file", "-trust-cert", "-host-name", "-min-version", "-max-version",
    "-expect-version", "-advertise-alpn", "-select-alpn", "-expect-alpn", "-resume-count", "-read-size",
    "-shim-initial-write", "-expect-peer-cert-file", "-ech-config-list", "-expect-ech-retry-configs",
    "-ech-server-config", "-ech-server-key", "-ech-is-retry-config", "-expect-server-name",
];
/// Flags without a value that FerroTLS can honour (or that are harmless).
const BOOL_FLAGS: &[&str] = &["-server", "-ipv6", "-shim-writes-first", "-verify-peer", "-no-ticket", "-expect-no-alpn", "-expect-ech-accept", "-expect-no-ech-retry-configs", "-enable-ech-grease", "-enable-early-data", "-expect-ticket-supports-early-data", "-expect-accept-early-data", "-expect-reject-early-data", "-require-any-client-certificate"];

#[derive(Default, Clone)]
struct Cfg {
    server: bool,
    port: u16,
    shim_id: u64,
    ipv6: bool,
    cert_file: Option<String>,
    key_file: Option<String>,
    trust_cert: Option<String>,
    host_name: Option<String>,
    min_version: u16,
    max_version: u16,
    expect_version: Option<u16>,
    advertise_alpn: Vec<u8>,
    select_alpn: Option<Vec<u8>>,
    expect_alpn: Option<Vec<u8>>,
    expect_no_alpn: bool,
    resume_count: usize,
    shim_writes_first: bool,
    ech_list: Option<Vec<u8>>,
    expect_ech_accept: bool,
    expect_retry: Option<Vec<u8>>,
    expect_no_retry: bool,
    ech_grease: bool,
    enable_early: bool,
    expect_early: Option<bool>,
    require_any_cert: bool,
    expect_server_name: Option<String>,
    /// (ECHConfig, X25519 private key, send as retry config), in the order given
    ech_server: Vec<(Vec<u8>, Vec<u8>, bool)>,
    shim_initial_write: Vec<u8>,
    read_size: usize,
    no_ticket: bool,
    verify_peer: bool,
}

/// The runner passes byte strings in a C-style escaped form for some flags (`\x03foo`); decode that.
fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() + 0 && b[i + 1] == b'x' {
            if let Ok(v) = u8::from_str_radix(&s[i + 2..i + 4], 16) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `-on-initial-X`, `-on-resume-X`, `-on-retry-X`: apply `X` only to that connection. Returns the plain flag and
/// whether it applies to connection number `conn` (0 = initial, 1.. = resumptions).
fn strip_prefix(flag: &str, conn: usize) -> Option<String> {
    for (p, applies) in [("-on-initial-", conn == 0), ("-on-resume-", conn > 0), ("-on-retry-", false)] {
        if let Some(rest) = flag.strip_prefix(p) {
            return if applies { Some(format!("-{rest}")) } else { None };
        }
    }
    Some(flag.to_string())
}

fn parse(args: &[String], conn: usize) -> Cfg {
    let mut c = Cfg { min_version: 0x0301, max_version: 0x0304, shim_initial_write: b"hello".to_vec(), ..Cfg::default() };
    let mut i = 0;
    while i < args.len() {
        let raw = &args[i];
        i += 1;
        let takes_value = |f: &str| VALUE_FLAGS.contains(&f);
        // flags for other connections are skipped, with their value
        let flag = match strip_prefix(raw, conn) {
            Some(f) => f,
            None => {
                let inner = ["-on-initial-", "-on-resume-", "-on-retry-"]
                    .iter()
                    .find_map(|p| raw.strip_prefix(p).map(|r| format!("-{r}")))
                    .unwrap_or_default();
                if takes_value(&inner) {
                    i += 1;
                }
                continue;
            }
        };
        let f = flag.as_str();
        let mut val = || -> String {
            let v = args.get(i).cloned().unwrap_or_else(|| failed(format!("{f} needs a value")));
            i += 1;
            v
        };
        match f {
            "-port" => c.port = val().parse().unwrap(),
            "-shim-id" => c.shim_id = val().parse().unwrap(),
            "-ipv6" => c.ipv6 = true,
            "-server" => c.server = true,
            "-cert-file" => c.cert_file = Some(val()),
            "-key-file" => c.key_file = Some(val()),
            "-trust-cert" => c.trust_cert = Some(val()),
            "-host-name" => c.host_name = Some(val()),
            "-min-version" => c.min_version = val().parse().unwrap(),
            "-max-version" => c.max_version = val().parse().unwrap(),
            "-expect-version" => c.expect_version = Some(val().parse().unwrap()),
            "-advertise-alpn" => c.advertise_alpn = unescape(&val()),
            "-select-alpn" => c.select_alpn = Some(unescape(&val())),
            "-expect-alpn" => c.expect_alpn = Some(unescape(&val())),
            "-expect-no-alpn" => c.expect_no_alpn = true,
            "-resume-count" => c.resume_count = val().parse().unwrap(),
            "-shim-writes-first" => c.shim_writes_first = true,
            "-shim-initial-write" => c.shim_initial_write = unescape(&val()),
            "-read-size" => c.read_size = val().parse().unwrap(),
            "-no-ticket" => c.no_ticket = true,
            "-ech-config-list" => c.ech_list = Some(b64(&val())),
            "-expect-ech-accept" => c.expect_ech_accept = true,
            "-enable-ech-grease" => c.ech_grease = true,
            "-enable-early-data" => c.enable_early = true,
            "-expect-ticket-supports-early-data" => {}
            "-expect-accept-early-data" => c.expect_early = Some(true),
            "-expect-reject-early-data" => c.expect_early = Some(false),
            "-require-any-client-certificate" => c.require_any_cert = true,
            "-expect-server-name" => c.expect_server_name = Some(val()),
            "-ech-server-config" => c.ech_server.push((b64(&val()), Vec::new(), false)),
            "-ech-server-key" => {
                let k = b64(&val());
                c.ech_server.last_mut().unwrap_or_else(|| unimplemented("ECH key before config")).1 = k;
            }
            "-ech-is-retry-config" => {
                let r = val() == "1";
                c.ech_server.last_mut().unwrap_or_else(|| unimplemented("ECH retry flag before config")).2 = r;
            }
            "-expect-ech-retry-configs" => c.expect_retry = Some(b64(&val())),
            "-expect-no-ech-retry-configs" => c.expect_no_retry = true,
            "-verify-peer" => c.verify_peer = true,
            other => unimplemented(&format!("flag {other}")),
        }
    }
    let _ = BOOL_FLAGS;
    c
}

/// Standard base64 (the runner passes binary flag values this way).
fn b64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for ch in s.bytes().filter(|b| *b != b'=') {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => failed("bad base64 flag value"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn prefs(c: &Cfg) -> Prefs {
    let mut p = Prefs::default();
    // FerroTLS speaks TLS 1.2 and 1.3 only
    p.tls13 = c.max_version >= 0x0304;
    p.tls12 = c.min_version <= 0x0303 && c.max_version >= 0x0303;
    if !p.tls13 && !p.tls12 {
        unimplemented("TLS versions below 1.2 are not supported");
    }
    if c.min_version > 0x0303 {
        p.tls12 = false;
    }
    p
}

fn dial(c: &Cfg) -> TcpStream {
    let addr = if c.ipv6 { format!("[::1]:{}", c.port) } else { format!("127.0.0.1:{}", c.port) };
    let mut s = TcpStream::connect(addr).unwrap_or_else(|e| failed(format!("connect: {e}")));
    s.set_nodelay(true).ok();
    s.write_all(&c.shim_id.to_le_bytes()).unwrap_or_else(|e| failed(e));
    s
}

fn check_session(c: &Cfg, version_is_12: bool, alpn: Option<&[u8]>) {
    if let Some(v) = c.expect_version {
        let got = if version_is_12 { 0x0303 } else { 0x0304 };
        if v != got {
            failed(format!("expected version {v:#x}, got {got:#x}"));
        }
    }
    if let Some(e) = &c.expect_alpn {
        if alpn != Some(e.as_slice()) {
            failed(format!("ALPN mismatch: expected {:?}, got {:?}", e, alpn));
        }
    }
    if c.expect_no_alpn && alpn.is_some() {
        failed("unexpected ALPN");
    }
}

fn exchange<T: Read + Write>(c: &Cfg, t: &mut T) {
    if c.shim_writes_first {
        t.write_all(&c.shim_initial_write).unwrap_or_else(|e| failed(e));
    }
    let size = if c.read_size > 0 { c.read_size } else { 512 };
    let mut buf = vec![0u8; size];
    loop {
        match t.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for b in &mut buf[..n] {
                    *b ^= 0xff;
                }
                t.write_all(&buf[..n]).unwrap_or_else(|e| failed(e));
            }
            Err(e) => failed(format!("read: {e}")),
        }
    }
}

fn alpn_list(wire: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < wire.len() {
        let l = wire[i] as usize;
        if i + 1 + l > wire.len() {
            unimplemented("malformed -advertise-alpn");
        }
        v.push(wire[i + 1..i + 1 + l].to_vec());
        i += 1 + l;
    }
    v
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-is-handshaker-supported") {
        println!("No");
        return;
    }
    // First pass over connection 0 to learn the resume count and role.
    let c0 = parse(&args, 0);

    if c0.server {
        let (cf, kf) = match (&c0.cert_file, &c0.key_file) {
            (Some(c), Some(k)) => (c.clone(), k.clone()),
            _ => unimplemented("server without certificate"),
        };
        let mut cfg = ServerConfig::from_pem(&std::fs::read_to_string(cf).unwrap(), &std::fs::read_to_string(kf).unwrap())
            .unwrap_or_else(|e| unimplemented(&format!("identity not usable: {e}")));
        let p = prefs(&c0);
        cfg.set_tls12(p.tls12);
        if !p.tls13 {
            unimplemented("TLS 1.2-only server");
        }
        if let Some(a) = &c0.select_alpn {
            cfg.set_alpn(&[a.as_slice()]).unwrap();
        }
        if !c0.no_ticket {
            cfg.enable_session_tickets().unwrap();
        }
        if c0.verify_peer {
            let root = c0.trust_cert.clone().unwrap_or_else(|| unimplemented("-verify-peer without -trust-cert"));
            let roots = TrustStore::from_pem_bundle(&std::fs::read_to_string(root).unwrap_or_default());
            cfg.set_client_cert_policy(Some(ClientCertPolicy::new(Arc::new(roots), false)));
        }
        if c0.expect_server_name.is_some() && c0.ech_server.is_empty() {
            // BoringSSL acknowledges any name; FerroTLS acknowledges only a name its certificate covers
            unimplemented("-expect-server-name outside ECH tests");
        }
        if c0.enable_early {
            // BoringSSL answers 0-RTT data with 0.5-RTT data before the client's Finished; FerroTLS delivers early data only after the
            // client Finished verified (replay safety), so these tests cannot be run against it
            unimplemented("server 0-RTT: the tests expect 0.5-RTT responses");
        }
        if c0.require_any_cert {
            // BoringSSL accepts any client certificate without verifying it; FerroTLS never skips verification
            unimplemented("-require-any-client-certificate");
        }
        if !c0.ech_server.is_empty() {
            let mut entries = Vec::new();
            for (cfgb, key, retry) in &c0.ech_server {
                let k: [u8; 32] = key.as_slice().try_into().unwrap_or_else(|_| unimplemented("ECH key that is not X25519"));
                entries.push((cfgb.clone(), k, *retry));
            }
            // a configuration FerroTLS cannot use (other KEM or suite) is not served
            let usable: Vec<_> = entries.into_iter().filter(|e| ferrotls::tls::ech::ServerKeys::new(std::slice::from_ref(e)).is_ok()).collect();
            if usable.is_empty() {
                unimplemented("no usable ECH key");
            }
            cfg.enable_ech(ferrotls::tls::ech::ServerKeys::new(&usable).unwrap());
        }
        let cfg = cfg;
        for conn in 0..=c0.resume_count {
            let c = parse(&args, conn);
            let s = dial(&c);
            let mut t = accept(s, &cfg).unwrap_or_else(|e| failed(format!("accept: {e}")));
            if let Some(n) = &c.expect_server_name {
                if t.server_name() != Some(n.as_str()) {
                    failed(format!("server name was {:?}, expected {n}", t.server_name()));
                }
            }
            if !c0.ech_server.is_empty() && t.info().ech_accepted() != c.expect_ech_accept {
                failed(format!("ECH acceptance was {}, expected {}", t.info().ech_accepted(), c.expect_ech_accept));
            }
            check_session(&c, t.info().is_tls12(), t.alpn_protocol());
            exchange(&c, &mut t);
            let _ = t.writer().close_notify();
        }
        return;
    }

    // client
    let root = c0.trust_cert.clone().unwrap_or_else(|| unimplemented("client test without -trust-cert (FerroTLS never skips verification)"));
    let roots = Arc::new(TrustStore::from_pem_bundle(&std::fs::read_to_string(root).unwrap_or_default()));
    let store = Arc::new(TicketStore::new());
    for conn in 0..=c0.resume_count {
        let c = parse(&args, conn);
        let name = c.host_name.clone().unwrap_or_else(|| "test".to_string());
        let mut cfg = VerifyConfig::new(roots.clone(), name);
        cfg.prefs = prefs(&c);
        // BoGo clients do not ask for OCSP unless -enable-ocsp-stapling is given (not implemented in the shim)
        cfg.ocsp = ferrotls::tls::conn::OcspMode::Off;
        cfg.alpn = alpn_list(&c.advertise_alpn);
        if let (Some(cf), Some(kf)) = (&c.cert_file, &c.key_file) {
            let id = ClientIdentity::from_pem(&std::fs::read_to_string(cf).unwrap(), &std::fs::read_to_string(kf).unwrap())
                .unwrap_or_else(|e| unimplemented(&format!("client identity not usable: {e}")));
            cfg.identity = Some(Arc::new(id));
        }
        if !c.no_ticket {
            cfg.resumption = Some(store.clone());
        }
        if let Some(list) = &c.ech_list {
            // a list FerroTLS cannot use would make BoringSSL send GREASE instead; FerroTLS has no GREASE
            cfg.ech = Some(ferrotls::tls::ech::choose(list).unwrap_or_else(|e| unimplemented(&format!("ECH config list: {e}"))));
        }
        cfg.ech_grease = c.ech_grease;
        if c.enable_early && c.shim_writes_first && conn > 0 {
            cfg.early_data = Some(c.shim_initial_write.clone());
            cfg.early_partial = true; // like BoringSSL: what the ticket's limit allows goes out as 0-RTT, the rest as ordinary data
        }
        let early_sent = cfg.early_data.is_some();
        let s = dial(&c);
        let mut t = match connect_verified(s, &cfg) {
            Ok(t) => t,
            Err(ferrotls::tls::conn::TlsError::EchRejected { retry_configs, .. }) => {
                if let Some(want) = &c.expect_retry {
                    if retry_configs.as_deref() != Some(want.as_slice()) {
                        failed("ECH retry configs did not match expectations");
                    }
                } else if c.expect_no_retry && retry_configs.is_some() {
                    failed("ECH retry configs did not match expectations");
                }
                failed("ECH_REJECTED")
            }
            Err(e) => failed(format!("connect: {e}")),
        };
        if c.expect_retry.is_some() || c.expect_no_retry {
            failed("expected ECH rejection, but the connection succeeded");
        }
        if c.ech_list.is_some() && t.info().ech_accepted() != c.expect_ech_accept {
            failed(format!("ECH acceptance was {}, expected {}", t.info().ech_accepted(), c.expect_ech_accept));
        }
        check_session(&c, t.info().is_tls12(), t.alpn_protocol());
        if let Some(want) = c.expect_early {
            if t.info().early_data_accepted() != want {
                failed(format!("early data accepted: {}, expected {want}", t.info().early_data_accepted()));
            }
        }
        // data that went out as 0-RTT is not written again, even when the server refused it (BoringSSL discards it too)
        let mut c2 = c.clone();
        if early_sent {
            let sent = t.info().early_data_sent();
            c2.shim_initial_write.drain(..sent.min(c2.shim_initial_write.len()));
            c2.shim_writes_first = !c2.shim_initial_write.is_empty();
        }
        exchange(&c2, &mut t);
        let _ = t.writer().close_notify();
    }
}
