//! Minimal DNS client for HTTPS/SVCB records (RFC 9460, type 65), to fetch the ECHConfigList of a server
//! (`ClientConfig::with_ech`). Plain UDP (TCP when the answer is truncated) to a resolver you name.
//!
//! Limits: no DNSSEC, no DoH/DoT. DNS data is unauthenticated; ECH stays safe regardless, because a wrong config only
//! makes the handshake fail (the server's certificate is still checked against the public name). Use a resolver you trust
//! for privacy. No system resolver discovery: pass the resolver address.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

/// DNS record type number of HTTPS records (65, RFC 9460).
pub const TYPE_HTTPS: u16 = 65;
const TYPE_CNAME: u16 = 5;
const MAX_ALIAS_DEPTH: usize = 8;
const MAX_NAME_JUMPS: usize = 32;

/// Why a DNS lookup failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// A socket operation failed (bind, send, receive, timeout, TCP connect); holds the operating-system error text.
    Io(String),
    /// The query name could not be encoded or the response was not valid DNS; holds a short reason.
    Malformed(&'static str),
    /// Non-zero RCODE (3 = NXDOMAIN).
    Rcode(u8),
    /// Alias chain longer than the limit, or a loop.
    AliasLoop,
}
impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::Io(e) => write!(f, "dns i/o: {e}"),
            DnsError::Malformed(m) => write!(f, "dns malformed: {m}"),
            DnsError::Rcode(c) => write!(f, "dns rcode {c}"),
            DnsError::AliasLoop => write!(f, "dns alias loop or chain too long"),
        }
    }
}
impl std::error::Error for DnsError {}

/// One HTTPS/SVCB record. `priority == 0` is AliasMode (`target` is the alias); otherwise ServiceMode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpsRecord {
    /// SvcPriority: 0 means AliasMode, any other value is ServiceMode where lower numbers are preferred.
    pub priority: u16,
    /// Target name; empty means "the owner name itself" (".").
    pub target: String,
    /// ALPN protocol names the service supports (SvcParam `alpn`), e.g. `h2`; empty if the parameter is absent.
    pub alpn: Vec<String>,
    /// True if the record carries the `no-default-alpn` parameter (the default HTTP protocols are not implied).
    pub no_default_alpn: bool,
    /// Alternative TCP/UDP port for the service (SvcParam `port`), or `None` if not given.
    pub port: Option<u16>,
    /// IPv4 addresses (4 bytes each) from the `ipv4hint` parameter; empty if absent.
    pub ipv4_hints: Vec<[u8; 4]>,
    /// IPv6 addresses (16 bytes each) from the `ipv6hint` parameter; empty if absent.
    pub ipv6_hints: Vec<[u8; 16]>,
    /// The ECHConfigList, ready for `ClientConfig::with_ech`.
    pub ech: Option<Vec<u8>>,
}

/// Query name for an HTTPS record: the host itself for port 443, else `_port._https.host` (RFC 9460 section 9.1).
pub fn https_qname(host: &str, port: u16) -> String {
    let h = host.trim_end_matches('.');
    if port == 443 { h.to_string() } else { format!("_{port}._https.{h}") }
}

fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), DnsError> {
    let n = name.trim_end_matches('.');
    if n.len() > 253 {
        return Err(DnsError::Malformed("name too long"));
    }
    if !n.is_empty() {
        for label in n.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsError::Malformed("bad label"));
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    Ok(())
}

/// A recursive-desired query for `name`, type `qtype`, class IN.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    encode_name(&mut q, name)?;
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    Ok(q)
}

/// Reads a (possibly compressed) name at `pos`; returns lower-cased name and the position after it in the original stream.
fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize), DnsError> {
    let mut out = String::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).ok_or(DnsError::Malformed("name truncated"))? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let b2 = *msg.get(pos + 1).ok_or(DnsError::Malformed("pointer truncated"))? as usize;
            let target = ((len & 0x3F) << 8) | b2;
            if end.is_none() {
                end = Some(pos + 2);
            }
            jumps += 1;
            // Pointers must go strictly backwards: rules out loops and forward references.
            if jumps > MAX_NAME_JUMPS || target >= pos {
                return Err(DnsError::Malformed("bad compression pointer"));
            }
            pos = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(DnsError::Malformed("bad label type"));
        }
        let label = msg.get(pos + 1..pos + 1 + len).ok_or(DnsError::Malformed("label truncated"))?;
        if !out.is_empty() {
            out.push('.');
        }
        for &b in label {
            out.push(b.to_ascii_lowercase() as char);
        }
        if out.len() > 253 {
            return Err(DnsError::Malformed("name too long"));
        }
        pos += 1 + len;
    }
    Ok((out, end.unwrap_or(pos)))
}

fn be16(b: &[u8], p: usize) -> Result<u16, DnsError> {
    Ok(u16::from_be_bytes([*b.get(p).ok_or(DnsError::Malformed("short"))?, *b.get(p + 1).ok_or(DnsError::Malformed("short"))?]))
}

/// Parses SVCB/HTTPS RDATA (priority, target, SvcParams). `Ok(None)` = the record must be ignored (bad mandatory list).
fn parse_rdata(msg: &[u8], start: usize, end: usize) -> Result<Option<HttpsRecord>, DnsError> {
    let priority = be16(msg, start)?;
    let (target, mut p) = read_name(msg, start + 2)?;
    let mut rec = HttpsRecord { priority, target, ..Default::default() };
    let mut last_key: i32 = -1;
    let mut present: Vec<u16> = Vec::new();
    let mut mandatory: Vec<u16> = Vec::new();
    while p < end {
        let key = be16(msg, p)?;
        let len = be16(msg, p + 2)? as usize;
        let v = msg.get(p + 4..p + 4 + len).filter(|_| p + 4 + len <= end).ok_or(DnsError::Malformed("svcparam truncated"))?;
        // Keys must be strictly ascending (also rules out duplicates).
        if key as i32 <= last_key {
            return Err(DnsError::Malformed("svcparam order"));
        }
        last_key = key as i32;
        present.push(key);
        match key {
            0 => {
                if v.len() % 2 != 0 || v.is_empty() {
                    return Err(DnsError::Malformed("mandatory"));
                }
                mandatory = v.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            }
            1 => {
                let mut i = 0;
                while i < v.len() {
                    let l = v[i] as usize;
                    let id = v.get(i + 1..i + 1 + l).ok_or(DnsError::Malformed("alpn"))?;
                    if l == 0 {
                        return Err(DnsError::Malformed("empty alpn id"));
                    }
                    rec.alpn.push(String::from_utf8_lossy(id).into_owned());
                    i += 1 + l;
                }
            }
            2 => {
                if !v.is_empty() {
                    return Err(DnsError::Malformed("no-default-alpn value"));
                }
                rec.no_default_alpn = true;
            }
            3 => {
                if v.len() != 2 {
                    return Err(DnsError::Malformed("port"));
                }
                rec.port = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            4 => {
                if v.is_empty() || v.len() % 4 != 0 {
                    return Err(DnsError::Malformed("ipv4hint"));
                }
                rec.ipv4_hints = v.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
            }
            5 => {
                if v.is_empty() {
                    return Err(DnsError::Malformed("ech"));
                }
                rec.ech = Some(v.to_vec());
            }
            6 => {
                if v.is_empty() || v.len() % 16 != 0 {
                    return Err(DnsError::Malformed("ipv6hint"));
                }
                rec.ipv6_hints = v.chunks(16).map(|c| c.try_into().unwrap()).collect();
            }
            _ => {}
        }
        p += 4 + len;
    }
    if p != end {
        return Err(DnsError::Malformed("rdata length"));
    }
    // RFC 9460 section 8: every listed key must be present and understood, `mandatory` itself may not be listed.
    for m in &mandatory {
        if *m == 0 || *m > 6 || !present.contains(m) {
            return Ok(None);
        }
    }
    // AliasMode carries no SvcParams.
    if priority == 0 && !present.is_empty() {
        return Ok(None);
    }
    Ok(Some(rec))
}

/// What one response contains for the question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// True if the server set the TC (truncated) bit; then `records` is empty and the query should be repeated over TCP.
    pub truncated: bool,
    /// HTTPS records owned by the final name of the CNAME chain, in message order.
    pub records: Vec<HttpsRecord>,
}

/// Parses `msg` as the response to `build_query(id, qname, TYPE_HTTPS)`. CNAMEs in the answer are followed.
pub fn parse_response(msg: &[u8], id: u16, qname: &str) -> Result<Answer, DnsError> {
    if msg.len() < 12 {
        return Err(DnsError::Malformed("short header"));
    }
    if be16(msg, 0)? != id {
        return Err(DnsError::Malformed("id mismatch"));
    }
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return Err(DnsError::Malformed("not a response"));
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = (flags & 0xF) as u8;
    if rcode != 0 {
        return Err(DnsError::Rcode(rcode));
    }
    let qd = be16(msg, 4)? as usize;
    let an = be16(msg, 6)? as usize;
    if qd != 1 {
        return Err(DnsError::Malformed("question count"));
    }
    let mut p = 12;
    let (qn, np) = read_name(msg, p)?;
    p = np;
    if be16(msg, p)? != TYPE_HTTPS || be16(msg, p + 2)? != 1 || qn != qname.trim_end_matches('.').to_ascii_lowercase() {
        return Err(DnsError::Malformed("question mismatch"));
    }
    p += 4;
    if truncated {
        return Ok(Answer { truncated: true, records: vec![] });
    }
    // Collect all answer RRs first, then follow the CNAME chain from the query name.
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut https: Vec<(String, HttpsRecord)> = Vec::new();
    for _ in 0..an {
        let (owner, np) = read_name(msg, p)?;
        p = np;
        let ty = be16(msg, p)?;
        let class = be16(msg, p + 2)?;
        let rdlen = be16(msg, p + 8)? as usize;
        let rs = p + 10;
        let re = rs + rdlen;
        if re > msg.len() {
            return Err(DnsError::Malformed("rdata truncated"));
        }
        if class == 1 {
            if ty == TYPE_CNAME {
                let (t, _) = read_name(msg, rs)?;
                cnames.push((owner, t));
            } else if ty == TYPE_HTTPS {
                if let Some(r) = parse_rdata(msg, rs, re)? {
                    https.push((owner, r));
                }
            }
        }
        p = re;
    }
    let mut cur = qname.trim_end_matches('.').to_ascii_lowercase();
    for _ in 0..=MAX_ALIAS_DEPTH {
        match cnames.iter().find(|(o, _)| *o == cur) {
            Some((_, t)) => cur = t.clone(),
            None => break,
        }
    }
    if cnames.iter().any(|(o, _)| *o == cur) {
        return Err(DnsError::AliasLoop);
    }
    Ok(Answer { truncated: false, records: https.into_iter().filter(|(o, _)| *o == cur).map(|(_, r)| r).collect() })
}

/// Resolver settings.
#[derive(Debug, Clone)]
pub struct Resolver {
    /// Address and port of the DNS server to ask (usually port 53).
    pub server: SocketAddr,
    /// Read/connect timeout applied to each UDP receive and each TCP step; [`Resolver::new`] sets 3 seconds.
    pub timeout: Duration,
}
impl Resolver {
    /// Creates a resolver that asks `server` with a 3 second timeout. No query is sent until you call a lookup method.
    pub fn new(server: SocketAddr) -> Self {
        Resolver { server, timeout: Duration::from_secs(3) }
    }

    fn exchange(&self, name: &str) -> Result<Answer, DnsError> {
        let id = u16::from_be_bytes(crate::tls::random::array_public::<2>().map_err(|e| DnsError::Io(e.to_string()))?);
        let q = build_query(id, name, TYPE_HTTPS)?;
        let io = |e: std::io::Error| DnsError::Io(e.to_string());
        let bind: SocketAddr = if self.server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
        let sock = UdpSocket::bind(bind).map_err(io)?;
        sock.set_read_timeout(Some(self.timeout)).map_err(io)?;
        sock.connect(self.server).map_err(io)?;
        sock.send(&q).map_err(io)?;
        let mut buf = vec![0u8; 4096];
        // Ignore datagrams with a wrong id (spoof resistance is only the 16-bit id plus the connected source; see module docs).
        let ans = loop {
            let n = sock.recv(&mut buf).map_err(io)?;
            match parse_response(&buf[..n], id, name) {
                Err(DnsError::Malformed("id mismatch")) => continue,
                other => break other?,
            }
        };
        if !ans.truncated {
            return Ok(ans);
        }
        let mut t = TcpStream::connect_timeout(&self.server, self.timeout).map_err(io)?;
        t.set_read_timeout(Some(self.timeout)).map_err(io)?;
        t.set_write_timeout(Some(self.timeout)).map_err(io)?;
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&q);
        t.write_all(&framed).map_err(io)?;
        let mut lb = [0u8; 2];
        t.read_exact(&mut lb).map_err(io)?;
        let mut resp = vec![0u8; u16::from_be_bytes(lb) as usize];
        t.read_exact(&mut resp).map_err(io)?;
        let a = parse_response(&resp, id, name)?;
        if a.truncated {
            return Err(DnsError::Malformed("truncated over tcp"));
        }
        Ok(a)
    }

    /// HTTPS records for `host`:`port`, AliasMode followed (at most 8 hops), sorted by priority (ServiceMode only).
    pub fn lookup_https(&self, host: &str, port: u16) -> Result<Vec<HttpsRecord>, DnsError> {
        let mut name = https_qname(host, port);
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..=MAX_ALIAS_DEPTH {
            let lname = name.to_ascii_lowercase();
            if seen.contains(&lname) {
                return Err(DnsError::AliasLoop);
            }
            seen.push(lname);
            let ans = self.exchange(&name)?;
            if let Some(alias) = ans.records.iter().find(|r| r.priority == 0) {
                if alias.target.is_empty() {
                    return Ok(vec![]); // "." alias: service not available
                }
                name = alias.target.clone();
                continue;
            }
            let mut recs = ans.records;
            recs.sort_by_key(|r| r.priority);
            return Ok(recs);
        }
        Err(DnsError::AliasLoop)
    }

    /// The ECHConfigList of the best (lowest priority) record that has one, for `ClientConfig::with_ech`.
    pub fn lookup_ech(&self, host: &str, port: u16) -> Result<Option<Vec<u8>>, DnsError> {
        Ok(self.lookup_https(host, port)?.into_iter().find_map(|r| r.ech))
    }
}
