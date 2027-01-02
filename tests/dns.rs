//! DNS HTTPS-record client (src/dns.rs) against a local fake resolver (UDP + TCP) and hand-built messages.
use ferrotls::dns::*;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

fn name(n: &str) -> Vec<u8> {
    let mut o = vec![];
    for l in n.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        o.push(l.len() as u8);
        o.extend(l.as_bytes());
    }
    o.push(0);
    o
}
fn param(k: u16, v: &[u8]) -> Vec<u8> {
    let mut o = k.to_be_bytes().to_vec();
    o.extend((v.len() as u16).to_be_bytes());
    o.extend(v);
    o
}
fn https_rdata(prio: u16, target: &str, params: &[Vec<u8>]) -> Vec<u8> {
    let mut o = prio.to_be_bytes().to_vec();
    o.extend(name(target));
    for p in params {
        o.extend(p);
    }
    o
}
/// A response to `query` with the given answers (owner, type, rdata); owner is written as a pointer to the question name when equal.
fn response(query: &[u8], flags: u16, answers: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
    let mut m = query[..2].to_vec();
    m.extend(flags.to_be_bytes());
    m.extend([0, 1]);
    m.extend((answers.len() as u16).to_be_bytes());
    m.extend([0, 0, 0, 0]);
    m.extend(&query[12..]); // question
    let qn = String::from_utf8_lossy(&query[13..13 + query[12] as usize]).to_string();
    for (owner, ty, rd) in answers {
        if owner.starts_with(&qn) && query[12] as usize == owner.find('.').unwrap_or(owner.len()) && name(owner) == query[12..12 + name(owner).len()] {
            m.extend([0xC0, 0x0C]);
        } else {
            m.extend(name(owner));
        }
        m.extend(ty.to_be_bytes());
        m.extend([0, 1, 0, 0, 0, 60]);
        m.extend((rd.len() as u16).to_be_bytes());
        m.extend(rd);
    }
    m
}
fn qname_of(q: &[u8]) -> String {
    let mut p = 12;
    let mut parts = vec![];
    while q[p] != 0 {
        let l = q[p] as usize;
        parts.push(String::from_utf8_lossy(&q[p + 1..p + 1 + l]).to_string());
        p += 1 + l;
    }
    parts.join(".")
}

type Handler = Arc<dyn Fn(&[u8], bool) -> Vec<Vec<u8>> + Send + Sync>;
fn fake_server(h: Handler) -> SocketAddr {
    loop {
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = u.local_addr().unwrap();
        let Ok(t) = TcpListener::bind(addr) else { continue };
        let h1 = h.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = u.recv_from(&mut buf) {
                for r in h1(&buf[..n], false) {
                    let _ = u.send_to(&r, from);
                }
            }
        });
        let h2 = h.clone();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for s in t.incoming() {
                let mut s = s.unwrap();
                let mut lb = [0u8; 2];
                s.read_exact(&mut lb).unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                s.read_exact(&mut q).unwrap();
                for r in h2(&q, true) {
                    s.write_all(&(r.len() as u16).to_be_bytes()).unwrap();
                    s.write_all(&r).unwrap();
                }
            }
        });
        return addr;
    }
}
fn resolver(a: SocketAddr) -> Resolver {
    let mut r = Resolver::new(a);
    r.timeout = Duration::from_secs(2);
    r
}

#[test]
fn query_wire_format() {
    let q = build_query(0x1234, "Example.com.", TYPE_HTTPS).unwrap();
    assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
    assert_eq!(&q[12..], &[7, b'E', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 65, 0, 1]);
    assert!(build_query(1, &format!("{}.com", "a".repeat(64)), 65).is_err());
    assert!(build_query(1, "a..com", 65).is_err());
    assert_eq!(https_qname("www.example.com.", 443), "www.example.com");
    assert_eq!(https_qname("www.example.com", 8443), "_8443._https.www.example.com");
}

#[test]
fn parses_all_params() {
    let q = build_query(7, "example.com", TYPE_HTTPS).unwrap();
    let rd = https_rdata(1, "", &[
        param(1, b"\x02h2\x02h3"),
        param(2, b""),
        param(3, &8443u16.to_be_bytes()),
        param(4, &[192, 0, 2, 1, 192, 0, 2, 2]),
        param(5, b"ECHCONFIGLIST"),
        param(6, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ]);
    let r = response(&q, 0x8180, &[("example.com", 65, rd)]);
    let a = parse_response(&r, 7, "example.com").unwrap();
    assert_eq!(a.records.len(), 1);
    let x = &a.records[0];
    assert_eq!((x.priority, x.target.as_str(), x.port, x.no_default_alpn), (1, "", Some(8443), true));
    assert_eq!(x.alpn, ["h2", "h3"]);
    assert_eq!(x.ipv4_hints, [[192, 0, 2, 1], [192, 0, 2, 2]]);
    assert_eq!(x.ipv6_hints.len(), 1);
    assert_eq!(x.ech.as_deref(), Some(&b"ECHCONFIGLIST"[..]));
}

#[test]
fn rejects_bad_messages() {
    let q = build_query(7, "example.com", TYPE_HTTPS).unwrap();
    let ok = response(&q, 0x8180, &[("example.com", 65, https_rdata(1, ".", &[]))]);
    assert!(parse_response(&ok, 7, "example.com").is_ok());
    assert!(parse_response(&ok, 8, "example.com").is_err()); // id
    assert!(parse_response(&ok, 7, "other.com").is_err()); // question
    let mut notresp = ok.clone();
    notresp[2] = 0x01;
    assert!(parse_response(&notresp, 7, "example.com").is_err());
    let nx = response(&q, 0x8183, &[]);
    assert_eq!(parse_response(&nx, 7, "example.com"), Err(DnsError::Rcode(3)));
    // truncated at every length: must error or succeed, never panic
    for n in 0..ok.len() {
        let _ = parse_response(&ok[..n], 7, "example.com");
    }
    // params out of order / duplicate
    let bad = https_rdata(1, ".", &[param(3, &[1, 187]), param(1, b"\x02h2")]);
    assert!(parse_response(&response(&q, 0x8180, &[("example.com", 65, bad)]), 7, "example.com").is_err());
    let dup = https_rdata(1, ".", &[param(3, &[1, 187]), param(3, &[1, 187])]);
    assert!(parse_response(&response(&q, 0x8180, &[("example.com", 65, dup)]), 7, "example.com").is_err());
    // wrong port length
    let bp = https_rdata(1, ".", &[param(3, &[1])]);
    assert!(parse_response(&response(&q, 0x8180, &[("example.com", 65, bp)]), 7, "example.com").is_err());
}

#[test]
fn mandatory_rules() {
    let q = build_query(7, "example.com", TYPE_HTTPS).unwrap();
    // mandatory lists key 3 (port) but it is absent: record ignored
    let rd = https_rdata(1, ".", &[param(0, &[0, 3]), param(1, b"\x02h2")]);
    let a = parse_response(&response(&q, 0x8180, &[("example.com", 65, rd)]), 7, "example.com").unwrap();
    assert!(a.records.is_empty());
    // mandatory lists an unknown key: ignored
    let rd = https_rdata(1, ".", &[param(0, &[0x12, 0x34]), param(0x1234, b"x")]);
    let a = parse_response(&response(&q, 0x8180, &[("example.com", 65, rd)]), 7, "example.com").unwrap();
    assert!(a.records.is_empty());
    // satisfied mandatory: kept
    let rd = https_rdata(1, ".", &[param(0, &[0, 1]), param(1, b"\x02h2")]);
    let a = parse_response(&response(&q, 0x8180, &[("example.com", 65, rd)]), 7, "example.com").unwrap();
    assert_eq!(a.records.len(), 1);
    // AliasMode with params: ignored
    let rd = https_rdata(0, "x.example.net", &[param(1, b"\x02h2")]);
    let a = parse_response(&response(&q, 0x8180, &[("example.com", 65, rd)]), 7, "example.com").unwrap();
    assert!(a.records.is_empty());
    // unknown non-mandatory key is skipped
    let rd = https_rdata(1, ".", &[param(1, b"\x02h2"), param(0x4000, b"zz")]);
    let a = parse_response(&response(&q, 0x8180, &[("example.com", 65, rd)]), 7, "example.com").unwrap();
    assert_eq!(a.records.len(), 1);
}

#[test]
fn compression_pointer_loops_are_rejected() {
    let q = build_query(7, "example.com", TYPE_HTTPS).unwrap();
    let mut m = response(&q, 0x8180, &[("example.com", 65, https_rdata(1, ".", &[]))]);
    // Replace the answer owner pointer with one that points to itself.
    let at = 12 + q[12..].len();
    assert_eq!(&m[at..at + 2], &[0xC0, 0x0C]);
    m[at] = 0xC0;
    m[at + 1] = at as u8;
    assert!(parse_response(&m, 7, "example.com").is_err());
    // forward pointer
    m[at + 1] = (at + 5) as u8;
    assert!(parse_response(&m, 7, "example.com").is_err());
}

#[test]
fn cname_chain_is_followed_and_loops_fail() {
    let q = build_query(7, "www.example.com", TYPE_HTTPS).unwrap();
    let rd = https_rdata(1, ".", &[param(5, b"E")]);
    let m = response(&q, 0x8180, &[
        ("www.example.com", 5, name("edge.example.net")),
        ("edge.example.net", 65, rd.clone()),
        ("unrelated.example.org", 65, https_rdata(1, ".", &[param(5, b"WRONG")])),
    ]);
    let a = parse_response(&m, 7, "www.example.com").unwrap();
    assert_eq!(a.records.len(), 1);
    assert_eq!(a.records[0].ech.as_deref(), Some(&b"E"[..]));
    let m = response(&q, 0x8180, &[("www.example.com", 5, name("a.example")), ("a.example", 5, name("www.example.com"))]);
    assert_eq!(parse_response(&m, 7, "www.example.com"), Err(DnsError::AliasLoop));
}

#[test]
fn lookup_over_udp_sorted_by_priority() {
    let addr = fake_server(Arc::new(|q, _| {
        vec![response(q, 0x8180, &[
            ("example.com", 65, https_rdata(5, ".", &[param(5, b"LOW")])),
            ("example.com", 65, https_rdata(2, ".", &[param(5, b"BEST")])),
        ])]
    }));
    let r = resolver(addr);
    let recs = r.lookup_https("example.com", 443).unwrap();
    assert_eq!(recs.iter().map(|r| r.priority).collect::<Vec<_>>(), [2, 5]);
    assert_eq!(r.lookup_ech("example.com", 443).unwrap().as_deref(), Some(&b"BEST"[..]));
}

#[test]
fn non_443_port_uses_prefixed_name() {
    let addr = fake_server(Arc::new(|q, _| {
        assert_eq!(qname_of(q), "_8443._https.example.com");
        vec![response(q, 0x8180, &[("_8443._https.example.com", 65, https_rdata(1, ".", &[param(5, b"P")]))])]
    }));
    assert_eq!(resolver(addr).lookup_ech("example.com", 8443).unwrap().as_deref(), Some(&b"P"[..]));
}

#[test]
fn alias_mode_is_followed() {
    let addr = fake_server(Arc::new(|q, _| match qname_of(q).as_str() {
        "example.com" => vec![response(q, 0x8180, &[("example.com", 65, https_rdata(0, "svc.example.net", &[]))])],
        "svc.example.net" => vec![response(q, 0x8180, &[("svc.example.net", 65, https_rdata(1, ".", &[param(5, b"VIA-ALIAS")]))])],
        _ => vec![response(q, 0x8183, &[])],
    }));
    assert_eq!(resolver(addr).lookup_ech("example.com", 443).unwrap().as_deref(), Some(&b"VIA-ALIAS"[..]));
}

#[test]
fn alias_loop_and_dot_alias() {
    let addr = fake_server(Arc::new(|q, _| match qname_of(q).as_str() {
        "a.example" => vec![response(q, 0x8180, &[("a.example", 65, https_rdata(0, "b.example", &[]))])],
        "b.example" => vec![response(q, 0x8180, &[("b.example", 65, https_rdata(0, "a.example", &[]))])],
        _ => vec![response(q, 0x8180, &[("off.example", 65, https_rdata(0, ".", &[]))])],
    }));
    let r = resolver(addr);
    assert_eq!(r.lookup_https("a.example", 443), Err(DnsError::AliasLoop));
    assert_eq!(r.lookup_https("off.example", 443).unwrap(), vec![]); // "." alias: not available
}

#[test]
fn truncated_udp_falls_back_to_tcp() {
    let addr = fake_server(Arc::new(|q, tcp| {
        if tcp {
            vec![response(q, 0x8180, &[("example.com", 65, https_rdata(1, ".", &[param(5, b"OVER-TCP")]))])]
        } else {
            vec![response(q, 0x8380, &[])] // TC bit
        }
    }));
    assert_eq!(resolver(addr).lookup_ech("example.com", 443).unwrap().as_deref(), Some(&b"OVER-TCP"[..]));
}

#[test]
fn spoofed_id_datagram_is_ignored() {
    let addr = fake_server(Arc::new(|q, _| {
        let mut bad = response(q, 0x8180, &[("example.com", 65, https_rdata(1, ".", &[param(5, b"SPOOF")]))]);
        bad[0] ^= 0xFF;
        let good = response(q, 0x8180, &[("example.com", 65, https_rdata(1, ".", &[param(5, b"GOOD")]))]);
        vec![bad, good]
    }));
    assert_eq!(resolver(addr).lookup_ech("example.com", 443).unwrap().as_deref(), Some(&b"GOOD"[..]));
}

#[test]
fn nxdomain_and_timeout() {
    let addr = fake_server(Arc::new(|q, _| vec![response(q, 0x8183, &[])]));
    assert_eq!(resolver(addr).lookup_https("nope.example", 443), Err(DnsError::Rcode(3)));
    let silent = fake_server(Arc::new(|_, _| vec![]));
    let mut r = Resolver::new(silent);
    r.timeout = Duration::from_millis(200);
    assert!(matches!(r.lookup_https("example.com", 443), Err(DnsError::Io(_))));
}

#[test]
fn no_ech_param_gives_none() {
    let addr = fake_server(Arc::new(|q, _| vec![response(q, 0x8180, &[("example.com", 65, https_rdata(1, ".", &[param(1, b"\x02h2")]))])]));
    assert_eq!(resolver(addr).lookup_ech("example.com", 443).unwrap(), None);
}

#[test]
fn published_config_works_with_with_ech() {
    let (cfg, _key) = ferrotls::api::generate_ech_config("public.example", 7, 32).unwrap();
    let list = ferrotls::api::ech_config_list(&[&cfg]);
    let l2 = list.clone();
    let addr = fake_server(Arc::new(move |q, _| vec![response(q, 0x8180, &[("secret.example", 65, https_rdata(1, ".", &[param(1, b"\x02h2"), param(5, &l2)]))])]));
    let got = resolver(addr).lookup_ech("secret.example", 443).unwrap().unwrap();
    assert_eq!(got, list);
    let (ca_pem, _k) = ferrotls::tls::conn::generate_local_ca("dns test CA", &["public.example"]).unwrap();
    let mut roots = ferrotls::api::TrustRoots::empty();
    roots.add_parsable_certificates(ferrotls::api::pem_load::certs(&ca_pem).unwrap());
    assert!(ferrotls::api::ClientConfig::new(&roots).unwrap().tls13_only().with_ech(&got).is_ok());
}
