//! DTLS handshake framing (RFC 6347 section 4.2.2): the 12-byte handshake header (message_seq, fragment_offset, fragment_length),
//! fragmentation of outgoing messages to the path MTU and reassembly of incoming fragments, in order and with bounded memory.
//!
//! Messages are kept in "DTLS form": type(1) length(3) message_seq(2) fragment_offset(3)=0 fragment_length(3)=length, then the body.
//! That is also the form that goes into the Finished hash (RFC 6347 section 4.2.6).

use std::collections::BTreeMap;

pub const HS_HEADER: usize = 12;
/// Largest handshake message accepted (a long certificate chain fits comfortably).
pub const MAX_MESSAGE: usize = 100_000;
/// How many message_seq values ahead of the next expected one are buffered.
pub const MAX_AHEAD: u16 = 8;

pub fn encode_message(ty: u8, msg_seq: u16, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HS_HEADER + body.len());
    header(&mut m, ty, body.len(), msg_seq, 0, body.len());
    m.extend_from_slice(body);
    m
}

fn header(o: &mut Vec<u8>, ty: u8, len: usize, msg_seq: u16, off: usize, frag_len: usize) {
    o.push(ty);
    o.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    o.extend_from_slice(&msg_seq.to_be_bytes());
    o.extend_from_slice(&(off as u32).to_be_bytes()[1..]);
    o.extend_from_slice(&(frag_len as u32).to_be_bytes()[1..]);
}

/// The body of a message in DTLS form.
pub fn body(msg: &[u8]) -> &[u8] {
    &msg[HS_HEADER..]
}

/// The message in TLS form (4-byte header), for parsers shared with TLS.
pub fn tls_form(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(msg.len() - 8);
    m.extend_from_slice(&msg[..4]);
    m.extend_from_slice(&msg[HS_HEADER..]);
    m
}

/// Cuts a message in DTLS form into fragments whose bodies are at most `max_body` bytes; each result is a header plus a body slice,
/// ready to go into one record. An empty body gives one fragment.
pub fn fragments(msg: &[u8], max_body: usize) -> Vec<Vec<u8>> {
    let ty = msg[0];
    let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
    let seq = u16::from_be_bytes([msg[4], msg[5]]);
    let b = body(msg);
    let max_body = max_body.max(1);
    let mut out = Vec::new();
    let mut off = 0;
    loop {
        let n = (len - off).min(max_body);
        let mut f = Vec::with_capacity(HS_HEADER + n);
        header(&mut f, ty, len, seq, off, n);
        f.extend_from_slice(&b[off..off + n]);
        out.push(f);
        off += n;
        if off >= len {
            return out;
        }
    }
}

/// One fragment parsed out of a handshake record.
#[derive(Debug, Clone, Copy)]
pub struct Fragment<'a> {
    pub ty: u8,
    pub len: usize,
    pub msg_seq: u16,
    pub off: usize,
    pub data: &'a [u8],
}

/// Fragments in one record (several may be packed together). Parsing stops at the first malformed one.
pub fn parse_fragments(mut p: &[u8]) -> Vec<Fragment<'_>> {
    let mut out = Vec::new();
    while p.len() >= HS_HEADER {
        let len = u32::from_be_bytes([0, p[1], p[2], p[3]]) as usize;
        let off = u32::from_be_bytes([0, p[6], p[7], p[8]]) as usize;
        let fl = u32::from_be_bytes([0, p[9], p[10], p[11]]) as usize;
        if p.len() < HS_HEADER + fl || off.checked_add(fl).map_or(true, |e| e > len) {
            break;
        }
        out.push(Fragment { ty: p[0], len, msg_seq: u16::from_be_bytes([p[4], p[5]]), off, data: &p[HS_HEADER..HS_HEADER + fl] });
        p = &p[HS_HEADER + fl..];
    }
    out
}

struct Partial {
    ty: u8,
    len: usize,
    data: Vec<u8>,
    /// Received byte ranges, sorted, merged, non-overlapping.
    have: Vec<(usize, usize)>,
}

impl Partial {
    fn add(&mut self, off: usize, d: &[u8]) {
        if d.is_empty() {
            return;
        }
        self.data[off..off + d.len()].copy_from_slice(d);
        let (mut s, mut e) = (off, off + d.len());
        let mut merged = Vec::with_capacity(self.have.len() + 1);
        let mut placed = false;
        for &(a, b) in &self.have {
            if b < s {
                merged.push((a, b));
            } else if a > e {
                if !placed {
                    merged.push((s, e));
                    placed = true;
                }
                merged.push((a, b));
            } else {
                s = s.min(a);
                e = e.max(b);
            }
        }
        if !placed {
            merged.push((s, e));
        }
        self.have = merged;
    }
    fn complete(&self) -> bool {
        if self.len == 0 {
            return true;
        }
        self.have.len() == 1 && self.have[0] == (0, self.len)
    }
}

/// What `Reassembler::feed` did with a fragment.
#[derive(Debug, PartialEq, Eq)]
pub enum Fed {
    /// Kept (or merged into a partly received message).
    Stored,
    /// The message was already consumed: the peer is retransmitting a flight, so ours may have been lost.
    Old,
    /// Out of range or inconsistent: dropped.
    Dropped,
}

/// Collects fragments and hands out complete messages in message_seq order.
pub struct Reassembler {
    next: u16,
    pending: BTreeMap<u16, Partial>,
    held: usize,
}

impl Reassembler {
    pub fn new(next: u16) -> Self {
        Reassembler { next, pending: BTreeMap::new(), held: 0 }
    }
    pub fn next_seq(&self) -> u16 {
        self.next
    }
    pub fn set_next(&mut self, n: u16) {
        self.next = n;
        self.pending.retain(|&k, _| k >= n);
        self.held = self.pending.values().map(|p| p.len).sum();
    }
    pub fn feed(&mut self, f: &Fragment<'_>) -> Fed {
        let ahead = f.msg_seq.wrapping_sub(self.next);
        if ahead >= 0x8000 {
            return Fed::Old;
        }
        if ahead >= MAX_AHEAD || f.len > MAX_MESSAGE {
            return Fed::Dropped;
        }
        if let Some(p) = self.pending.get_mut(&f.msg_seq) {
            if p.ty != f.ty || p.len != f.len {
                return Fed::Dropped;
            }
            p.add(f.off, f.data);
            return Fed::Stored;
        }
        // total buffered bytes stay below two maximum messages
        if self.held + f.len > 2 * MAX_MESSAGE {
            return Fed::Dropped;
        }
        let mut p = Partial { ty: f.ty, len: f.len, data: vec![0; f.len], have: Vec::new() };
        p.add(f.off, f.data);
        self.held += f.len;
        self.pending.insert(f.msg_seq, p);
        Fed::Stored
    }
    /// Type of the next message if it is complete.
    pub fn peek_type(&self) -> Option<u8> {
        self.pending.get(&self.next).filter(|p| p.complete()).map(|p| p.ty)
    }
    /// The next complete message in DTLS form, and advances.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        if !self.pending.get(&self.next)?.complete() {
            return None;
        }
        let p = self.pending.remove(&self.next)?;
        self.held -= p.len;
        let m = encode_message(p.ty, self.next, &p.data);
        self.next = self.next.wrapping_add(1);
        Some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_and_reassemble_in_any_order_with_duplicates() {
        let body: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let msg = encode_message(11, 0, &body);
        let frags = fragments(&msg, 97);
        assert!(frags.len() > 10);
        let mut order: Vec<usize> = (0..frags.len()).collect();
        order.reverse();
        order.rotate_left(3);
        let mut r = Reassembler::new(0);
        for (n, i) in order.iter().enumerate() {
            let f = parse_fragments(&frags[*i]);
            assert_eq!(f.len(), 1);
            assert_eq!(r.feed(&f[0]), Fed::Stored);
            assert_eq!(r.feed(&f[0]), Fed::Stored, "duplicate fragment is harmless");
            if n + 1 < order.len() {
                assert_eq!(r.peek_type(), None, "not complete before the last fragment");
            }
        }
        assert_eq!(r.peek_type(), Some(11));
        assert_eq!(r.take().unwrap(), msg);
        assert_eq!(r.next_seq(), 1);
        assert_eq!(r.feed(&parse_fragments(&frags[0])[0]), Fed::Old, "a repeat of a consumed message is reported as old");
    }

    #[test]
    fn messages_are_delivered_in_sequence_only() {
        let a = encode_message(1, 0, b"first");
        let b = encode_message(2, 1, b"second");
        let mut r = Reassembler::new(0);
        r.feed(&parse_fragments(&b)[0]);
        assert!(r.take().is_none(), "message 1 must wait for message 0");
        r.feed(&parse_fragments(&a)[0]);
        assert_eq!(r.take().unwrap(), a);
        assert_eq!(r.take().unwrap(), b);
    }

    #[test]
    fn bounds_and_inconsistency() {
        let mut r = Reassembler::new(0);
        // too far ahead
        let far = encode_message(1, MAX_AHEAD, b"x");
        assert_eq!(r.feed(&parse_fragments(&far)[0]), Fed::Dropped);
        // too large
        let mut big = encode_message(1, 0, b"x");
        big[1..4].copy_from_slice(&((MAX_MESSAGE as u32 + 1).to_be_bytes()[1..]));
        let f = Fragment { ty: 1, len: MAX_MESSAGE + 1, msg_seq: 0, off: 0, data: &big[HS_HEADER..] };
        assert_eq!(r.feed(&f), Fed::Dropped);
        // a second fragment that disagrees about the length is dropped
        let m = encode_message(1, 0, &[0u8; 100]);
        let fr = fragments(&m, 50);
        r.feed(&parse_fragments(&fr[0])[0]);
        let liar = Fragment { ty: 1, len: 101, msg_seq: 0, off: 50, data: &[0u8; 50] };
        assert_eq!(r.feed(&liar), Fed::Dropped);
        // fragment running past the message end is rejected by the parser
        let mut bad = fr[1].clone();
        bad[11] = 200;
        assert!(parse_fragments(&bad).is_empty());
    }

    #[test]
    fn empty_body_message_round_trips() {
        let m = encode_message(14, 3, b"");
        let f = fragments(&m, 100);
        assert_eq!(f.len(), 1);
        let mut r = Reassembler::new(3);
        r.feed(&parse_fragments(&f[0])[0]);
        assert_eq!(r.take().unwrap(), m);
        assert_eq!(tls_form(&m), vec![14, 0, 0, 0]);
    }
}
