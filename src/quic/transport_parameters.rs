//! The quic_transport_parameters extension body (RFC 9000 section 18). FerroTLS carries these bytes opaquely, as RFC 9001 section
//! 8.2 asks: the QUIC stack builds and interprets them. This module only gives a bounded, syntactic check of the encoding
//! (a sequence of `varint id, varint length, value`, no duplicate ids) that a stack may use before handing the bytes over.

/// Upper bound on the bytes we accept from a peer (the extension is carried inside one handshake message).
pub const MAX_LEN: usize = 16 * 1024;

fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let n = 1usize << (first >> 6);
    if b.len() < n {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for x in &b[1..n] {
        v = (v << 8) | u64::from(*x);
    }
    Some((v, n))
}

/// Walks the parameters: `Some(ids)` when the encoding is well formed and no id repeats, else `None`.
pub fn well_formed(mut b: &[u8]) -> Option<Vec<u64>> {
    if b.len() > MAX_LEN {
        return None;
    }
    let mut ids = Vec::new();
    while !b.is_empty() {
        let (id, n) = varint(b)?;
        b = &b[n..];
        let (len, n) = varint(b)?;
        b = &b[n..];
        let len = usize::try_from(len).ok()?;
        if b.len() < len || ids.contains(&id) {
            return None;
        }
        b = &b[len..];
        ids.push(id);
    }
    Some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn syntax() {
        assert_eq!(well_formed(&[]), Some(vec![]));
        assert_eq!(well_formed(&[0x01, 0x02, 0xaa, 0xbb, 0x04, 0x00]), Some(vec![1, 4]));
        assert_eq!(well_formed(&[0x01, 0x00, 0x01, 0x00]), None); // duplicate
        assert_eq!(well_formed(&[0x01, 0x05, 0xaa]), None); // truncated value
        assert_eq!(well_formed(&[0x40]), None); // truncated varint
    }
}
