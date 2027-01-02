//! STARTTLS: upgrading an existing plaintext connection to TLS after application-level negotiation.
//!
//! FerroTLS provides the *upgrade*; the application protocol stays the application's job (framing, state machine,
//! when to upgrade). Two things live here:
//!
//! 1. A plaintext dialogue helper, [`Plain`], that reads and writes the protocol's own lines before the upgrade and
//!    **refuses to hand the stream over while it still holds unread bytes**. That is the guard against STARTTLS
//!    response/command injection: bytes a peer (or an attacker on the path) sent in plaintext *before* the handshake
//!    must never be treated as if they arrived inside TLS. [`upgrade_client`] and [`upgrade_server`] take a `Plain`, so
//!    the guard cannot be forgotten.
//! 2. Small client-side negotiators for the four protocols named in the specification: SMTP, IMAP, POP3 (`STLS`) and
//!    LDAP (StartTLS extended operation). They send the upgrade command and insist on the exact success reply; they are
//!    deliberately minimal (not a protocol implementation) and never fall back to plaintext: if the server does not
//!    offer or does not accept the upgrade the result is an error.
//!
//! After an upgrade the application must discard everything it learned in plaintext (capability lists, banners) and
//! ask again over TLS (SMTP: send EHLO again; IMAP: CAPABILITY again), because that data was never authenticated.
//!
//! Status: Implemented; Test-verified in-process (tests/starttls.rs) and against OpenSSL `s_client -starttls`
//! (scripts/interop_starttls.sh). Not security-reviewed. Applications should still refuse to continue when the upgrade
//! fails: there is intentionally no "continue in plaintext" helper.

use crate::api::{ClientConfig, ClientSession, Error, PeerName, SecureStream, ServerConfig, ServerSession};
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::Arc;

/// Longest line or BER message the helpers will buffer before giving up (a hostile peer cannot make us grow without bound).
pub const MAX_PLAIN_LINE: usize = 8192;
const MAX_LDAP_MESSAGE: usize = 4096;

/// Why a STARTTLS upgrade did not happen.
#[derive(Debug)]
#[non_exhaustive]
pub enum StarttlsError {
    /// Reading or writing the underlying connection failed (including the peer closing it mid-dialogue).
    Io(io::Error),
    /// The server does not offer the upgrade (capability missing) or answered the upgrade command with a refusal.
    Refused(String),
    /// A reply that is not valid for the protocol at this point.
    UnexpectedReply(String),
    /// Unread plaintext was still buffered at upgrade time (the number of bytes). Treated as an injection attempt.
    PlaintextPending(usize),
    /// The TLS handshake after the upgrade failed.
    Tls(Error),
}

impl fmt::Display for StarttlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StarttlsError::Io(e) => write!(f, "I/O error during STARTTLS: {e}"),
            StarttlsError::Refused(s) => write!(f, "STARTTLS refused: {s}"),
            StarttlsError::UnexpectedReply(s) => write!(f, "unexpected reply during STARTTLS: {s}"),
            StarttlsError::PlaintextPending(n) => write!(f, "{n} byte(s) of unread plaintext at the STARTTLS boundary (possible injection); connection abandoned"),
            StarttlsError::Tls(e) => write!(f, "TLS handshake after STARTTLS failed: {e}"),
        }
    }
}

impl std::error::Error for StarttlsError {}

impl From<io::Error> for StarttlsError {
    fn from(e: io::Error) -> Self {
        StarttlsError::Io(e)
    }
}

/// A plaintext dialogue over a byte stream, with its own read buffer so that leftovers can be detected.
pub struct Plain<T: Read + Write> {
    io: T,
    buf: Vec<u8>,
}

impl<T: Read + Write> Plain<T> {
    /// Wraps `io` (any readable and writable byte stream, such as a TCP socket) with an empty read buffer.
    pub fn new(io: T) -> Self {
        Plain { io, buf: Vec::new() }
    }

    /// Bytes read from the peer but not yet consumed.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// Borrows the wrapped stream (read-only access, for example to query the socket address).
    pub fn get_ref(&self) -> &T {
        &self.io
    }

    /// Borrows the wrapped stream mutably. Reading from it directly bypasses this helper's buffer, so the
    /// leftover check no longer sees those bytes; prefer [`Plain::read_line`].
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.io
    }

    /// Writes all of `data` to the peer and flushes the stream, so the bytes are actually sent before you wait for a reply.
    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.io.write_all(data)?;
        self.io.flush()
    }

    fn fill(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 1024];
        let n = self.io.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed during the plaintext dialogue"));
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    /// Reads one line (terminated by LF; a preceding CR is removed). Fails when the line exceeds [`MAX_PLAIN_LINE`].
    pub fn read_line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=i).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            if self.buf.len() > MAX_PLAIN_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "plaintext line too long"));
            }
            self.fill()?;
        }
    }

    fn read_exact_buffered(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < n {
            self.fill()?;
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Reads one BER-encoded message (tag, length, body) and returns all of its bytes. For LDAP.
    pub fn read_ber_message(&mut self) -> io::Result<Vec<u8>> {
        let head = self.read_exact_buffered(2)?;
        let mut msg = head.clone();
        let len = if head[1] < 0x80 {
            head[1] as usize
        } else {
            let k = (head[1] & 0x7f) as usize;
            if k == 0 || k > 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported BER length"));
            }
            let l = self.read_exact_buffered(k)?;
            msg.extend_from_slice(&l);
            l.iter().fold(0usize, |a, &b| (a << 8) | b as usize)
        };
        if len > MAX_LDAP_MESSAGE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "BER message too long"));
        }
        msg.extend(self.read_exact_buffered(len)?);
        Ok(msg)
    }

    /// Gives the stream back for the TLS upgrade, or fails with [`StarttlsError::PlaintextPending`] if unread bytes remain.
    pub fn into_inner(self) -> Result<T, StarttlsError> {
        if !self.buf.is_empty() {
            return Err(StarttlsError::PlaintextPending(self.buf.len()));
        }
        Ok(self.io)
    }
}

/// Client side: upgrades `plain` to TLS and completes the handshake (verifying the server as configured).
/// Call this only after the server accepted the upgrade command (the negotiators below do exactly that).
pub fn upgrade_client<T: Read + Write>(
    plain: Plain<T>,
    config: Arc<ClientConfig>,
    name: PeerName<'static>,
) -> Result<SecureStream<ClientSession, T>, StarttlsError> {
    let mut sock = plain.into_inner()?;
    let mut conn = ClientSession::new(config, name).map_err(StarttlsError::Tls)?;
    while conn.is_handshaking() {
        conn.pump(&mut sock).map_err(tls_io)?;
    }
    Ok(SecureStream::new(conn, sock))
}

/// Server side: upgrades `plain` to TLS (after the application sent its "go ahead" reply) and completes the handshake.
/// Fails with `PlaintextPending` if the client sent anything after the upgrade command before the handshake.
pub fn upgrade_server<T: Read + Write>(plain: Plain<T>, config: Arc<ServerConfig>) -> Result<SecureStream<ServerSession, T>, StarttlsError> {
    let mut sock = plain.into_inner()?;
    let mut conn = ServerSession::new(config).map_err(StarttlsError::Tls)?;
    while conn.is_handshaking() {
        conn.pump(&mut sock).map_err(tls_io)?;
    }
    Ok(SecureStream::new(conn, sock))
}

fn tls_io(e: io::Error) -> StarttlsError {
    match e.get_ref().and_then(|i| i.downcast_ref::<Error>()) {
        Some(te) => StarttlsError::Tls(te.clone()),
        None => StarttlsError::Io(e),
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.len().min(200)]).into_owned()
}

/// Reads an SMTP reply (possibly multi-line: `250-...` continues, `250 ...` ends). Returns (code, lines).
fn smtp_reply<T: Read + Write>(p: &mut Plain<T>) -> Result<(u16, Vec<String>), StarttlsError> {
    let mut lines = Vec::new();
    loop {
        let l = p.read_line()?;
        if l.len() < 4 || !l[..3].iter().all(u8::is_ascii_digit) || (l[3] != b' ' && l[3] != b'-') {
            return Err(StarttlsError::UnexpectedReply(text(&l)));
        }
        let code = std::str::from_utf8(&l[..3]).unwrap().parse::<u16>().unwrap();
        let last = l[3] == b' ';
        lines.push(String::from_utf8_lossy(&l[4..]).into_owned());
        if last {
            return Ok((code, lines));
        }
        if lines.len() > 64 {
            return Err(StarttlsError::UnexpectedReply("reply too long".into()));
        }
    }
}

/// SMTP (RFC 3207): reads the 220 greeting, sends `EHLO <domain>`, requires `STARTTLS` among the capabilities, sends
/// `STARTTLS` and requires `220`. Afterwards call [`upgrade_client`] and send EHLO again over TLS.
pub fn smtp_negotiate<T: Read + Write>(p: &mut Plain<T>, ehlo_domain: &str) -> Result<(), StarttlsError> {
    let (code, _) = smtp_reply(p)?;
    if code != 220 {
        return Err(StarttlsError::Refused(format!("SMTP greeting code {code}")));
    }
    p.write_all(format!("EHLO {ehlo_domain}\r\n").as_bytes())?;
    let (code, lines) = smtp_reply(p)?;
    if code != 250 {
        return Err(StarttlsError::Refused(format!("EHLO answered {code}")));
    }
    if !lines.iter().skip(1).any(|l| l.trim().eq_ignore_ascii_case("STARTTLS")) {
        return Err(StarttlsError::Refused("the server does not advertise STARTTLS".into()));
    }
    p.write_all(b"STARTTLS\r\n")?;
    let (code, _) = smtp_reply(p)?;
    if code != 220 {
        return Err(StarttlsError::Refused(format!("STARTTLS answered {code}")));
    }
    Ok(())
}

/// IMAP (RFC 9051 / 3501): requires an `* OK` greeting (a `PREAUTH` greeting is refused), checks `CAPABILITY` for
/// `STARTTLS`, sends `STARTTLS` and requires a tagged `OK`.
pub fn imap_negotiate<T: Read + Write>(p: &mut Plain<T>) -> Result<(), StarttlsError> {
    let g = p.read_line()?;
    if !g.starts_with(b"* OK") {
        return Err(StarttlsError::Refused(format!("IMAP greeting: {}", text(&g))));
    }
    p.write_all(b"a001 CAPABILITY\r\n")?;
    let mut has = false;
    loop {
        let l = p.read_line()?;
        if l.starts_with(b"a001 ") {
            if !l.starts_with(b"a001 OK") {
                return Err(StarttlsError::Refused(format!("CAPABILITY: {}", text(&l))));
            }
            break;
        }
        if l.starts_with(b"* CAPABILITY") {
            has |= String::from_utf8_lossy(&l).split_whitespace().skip(2).any(|c| c.eq_ignore_ascii_case("STARTTLS"));
        }
    }
    if !has {
        return Err(StarttlsError::Refused("the server does not advertise STARTTLS".into()));
    }
    p.write_all(b"a002 STARTTLS\r\n")?;
    loop {
        let l = p.read_line()?;
        if l.starts_with(b"a002 ") {
            if l.starts_with(b"a002 OK") {
                return Ok(());
            }
            return Err(StarttlsError::Refused(text(&l)));
        }
        // untagged lines before the tagged reply are ignored
    }
}

/// POP3 (RFC 2595): requires a `+OK` greeting, sends `STLS`, requires `+OK`.
pub fn pop3_negotiate<T: Read + Write>(p: &mut Plain<T>) -> Result<(), StarttlsError> {
    let g = p.read_line()?;
    if !g.starts_with(b"+OK") {
        return Err(StarttlsError::Refused(format!("POP3 greeting: {}", text(&g))));
    }
    p.write_all(b"STLS\r\n")?;
    let r = p.read_line()?;
    if r.starts_with(b"+OK") {
        Ok(())
    } else {
        Err(StarttlsError::Refused(text(&r)))
    }
}

/// The LDAP StartTLS extended request (RFC 4511 4.14, OID 1.3.6.1.4.1.1466.20037) with message id 1, BER encoded.
pub const LDAP_STARTTLS_REQUEST: [u8; 31] = [
    0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, b'1', b'.', b'3', b'.', b'6', b'.', b'1', b'.', b'4', b'.', b'1', b'.', b'1', b'4', b'6', b'6', b'.', b'2',
    b'0', b'0', b'3', b'7',
];

/// LDAP: sends the StartTLS extended request and requires an ExtendedResponse with resultCode success (0).
pub fn ldap_negotiate<T: Read + Write>(p: &mut Plain<T>) -> Result<(), StarttlsError> {
    p.write_all(&LDAP_STARTTLS_REQUEST)?;
    let m = p.read_ber_message()?;
    // LDAPMessage ::= SEQUENCE { messageID INTEGER, protocolOp [APPLICATION 24] ExtendedResponse { resultCode ENUMERATED, ... } }
    let bad = || StarttlsError::UnexpectedReply(format!("LDAP reply {:02x?}", &m[..m.len().min(24)]));
    if m.first() != Some(&0x30) {
        return Err(bad());
    }
    let mut i = if m[1] < 0x80 { 2 } else { 2 + (m[1] & 0x7f) as usize };
    // messageID
    if m.get(i) != Some(&0x02) {
        return Err(bad());
    }
    i += 2 + *m.get(i + 1).ok_or_else(bad)? as usize;
    // protocolOp tag [APPLICATION 24] = 0x78, then its length, then ENUMERATED resultCode
    if m.get(i) != Some(&0x78) {
        return Err(StarttlsError::Refused(format!("LDAP answered with operation tag {:#04x}, not an extended response", m.get(i).copied().unwrap_or(0))));
    }
    i += 1;
    let l = *m.get(i).ok_or_else(bad)?;
    i += if l & 0x80 == 0 { 1 } else { 1 + (l & 0x7f) as usize };
    if m.get(i) != Some(&0x0a) || m.get(i + 1) != Some(&1) {
        return Err(bad());
    }
    match m.get(i + 2) {
        Some(0) => Ok(()),
        Some(c) => Err(StarttlsError::Refused(format!("LDAP StartTLS result code {c}"))),
        None => Err(bad()),
    }
}
