//! DTLS 1.2 record layer (RFC 6347 section 4.1): 13-byte header with epoch and a 48-bit sequence number, AEAD protection with the
//! epoch and sequence number in the nonce and the additional data, and the sliding replay window of section 4.1.2.6.

use crate::tls::aead::{Aead, AeadError, Alg};
use crate::tls::tls12::Keys12;
use crate::tls::util::zeroize;

/// DTLS 1.2 (0xFEFD). The first ClientHello of some peers is labelled DTLS 1.0 (0xFEFF), which receivers accept in epoch 0.
pub const VERSION: [u8; 2] = [0xfe, 0xfd];
pub const HEADER_LEN: usize = 13;
pub const MAX_SEQ: u64 = (1 << 48) - 1;
/// Largest plaintext of one record (RFC 5246 section 6.2.1).
pub const MAX_PLAINTEXT: usize = 1 << 14;
const EXPLICIT: usize = 8;

pub const CT_CCS: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPLICATION: u8 = 23;
/// RFC 9146: outer content type of a protected record that carries a connection ID.
pub const CT_CID: u8 = 25;

#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    TooLarge,
    SequenceExhausted,
}

/// One record cut out of a datagram.
#[derive(Debug, Clone, Copy)]
pub struct RecordIn<'a> {
    pub ty: u8,
    pub version: [u8; 2],
    pub epoch: u16,
    pub seq: u64,
    /// the connection ID of a `CT_CID` record (empty otherwise)
    pub cid: &'a [u8],
    pub body: &'a [u8],
}

/// Cuts a datagram into records. A record whose length runs past the end of the datagram ends the parse: the rest is dropped
/// (RFC 6347 section 4.1.1). A record that is not of the DTLS 1.x family (major version 0xFE) is skipped, which also drops the rest
/// because its length cannot be trusted. `cid_len` is the length of the connection IDs (RFC 9146) we asked the peer to use: a `tls12_cid`
/// record carries one, and without one negotiated such a record ends the parse.
pub fn split_datagram(d: &[u8], cid_len: usize) -> Vec<RecordIn<'_>> {
    let mut out = Vec::new();
    let mut rest = d;
    while rest.len() >= HEADER_LEN {
        let c = if rest[0] == CT_CID { cid_len } else { 0 };
        if rest[0] == CT_CID && cid_len == 0 {
            break;
        }
        if rest.len() < HEADER_LEN + c {
            break;
        }
        let len = u16::from_be_bytes([rest[11 + c], rest[12 + c]]) as usize;
        if rest.len() < HEADER_LEN + c + len {
            break;
        }
        if rest[1] != 0xfe {
            break;
        }
        let mut s = [0u8; 8];
        s[2..].copy_from_slice(&rest[5..11]);
        let h = HEADER_LEN + c;
        out.push(RecordIn { ty: rest[0], version: [rest[1], rest[2]], epoch: u16::from_be_bytes([rest[3], rest[4]]), seq: u64::from_be_bytes(s), cid: &rest[11..11 + c], body: &rest[h..h + len] });
        rest = &rest[h + len..];
    }
    out
}

/// Header followed by `body`.
pub fn encode_record(ty: u8, epoch: u16, seq: u64, body: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(HEADER_LEN + body.len());
    r.push(ty);
    r.extend_from_slice(&VERSION);
    r.extend_from_slice(&epoch.to_be_bytes());
    r.extend_from_slice(&seq.to_be_bytes()[2..]);
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

/// A `tls12_cid` record (RFC 9146 section 4): header with the connection ID between the sequence number and the length.
pub fn encode_record_cid(epoch: u16, seq: u64, cid: &[u8], body: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(HEADER_LEN + cid.len() + body.len());
    r.push(CT_CID);
    r.extend_from_slice(&VERSION);
    r.extend_from_slice(&epoch.to_be_bytes());
    r.extend_from_slice(&seq.to_be_bytes()[2..]);
    r.extend_from_slice(cid);
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

/// RFC 9146 section 5.3: seq_num_placeholder || tls12_cid || cid_length || tls12_cid || version || epoch || sequence_number || cid || length_of_inner_plaintext.
fn aad_cid(epoch: u16, seq: u64, cid: &[u8], inner_len: usize) -> Vec<u8> {
    let mut a = vec![0xffu8; 8];
    a.push(CT_CID);
    a.push(cid.len() as u8);
    a.push(CT_CID);
    a.extend_from_slice(&VERSION);
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(&seq.to_be_bytes()[2..]);
    a.extend_from_slice(cid);
    a.extend_from_slice(&(inner_len as u16).to_be_bytes());
    a
}

/// epoch || sequence_number, the 64-bit value that stands in for the TLS sequence number (RFC 6347 section 4.1.2.1).
fn full_seq(epoch: u16, seq: u64) -> [u8; 8] {
    let mut s = [0u8; 8];
    s[..2].copy_from_slice(&epoch.to_be_bytes());
    s[2..].copy_from_slice(&seq.to_be_bytes()[2..]);
    s
}

fn aad(epoch: u16, seq: u64, ty: u8, plain_len: usize) -> [u8; 13] {
    let mut a = [0u8; 13];
    a[..8].copy_from_slice(&full_seq(epoch, seq));
    a[8] = ty;
    a[9..11].copy_from_slice(&VERSION);
    a[11..].copy_from_slice(&(plain_len as u16).to_be_bytes());
    a
}

fn gcm_like(alg: Alg) -> bool {
    alg != Alg::ChaCha20Poly1305
}

fn nonce(gcm: bool, iv: &[u8; 12], explicit: &[u8; 8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    if gcm {
        n[..4].copy_from_slice(&iv[..4]);
        n[4..].copy_from_slice(explicit);
    } else {
        // RFC 7905: the IV XORed with the 64-bit record number (epoch || sequence number), left-padded with zeros
        n = *iv;
        for (i, b) in explicit.iter().enumerate() {
            n[4 + i] ^= b;
        }
    }
    n
}

/// Sending side of one protected epoch.
pub struct Sealer {
    aead: Aead,
    iv: [u8; 12],
    epoch: u16,
    seq: u64,
    gcm: bool,
    /// the connection ID the peer asked us to use (RFC 9146); empty: records keep the RFC 6347 format
    cid: Vec<u8>,
}

impl Drop for Sealer {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl Sealer {
    pub fn new(k: &Keys12, epoch: u16) -> Self {
        Sealer { aead: Aead::new(k.alg, &k.key), iv: k.iv, epoch, seq: 0, gcm: gcm_like(k.alg), cid: Vec::new() }
    }
    /// Whether records of this sealer have room for padding (`tls12_cid` records only).
    pub fn can_pad(&self) -> bool {
        !self.cid.is_empty()
    }
    /// How many padding bytes round `len` bytes of content up to a multiple of `block`, as far as `room` bytes of the datagram allow (0 without a connection ID).
    pub fn padding_for(&self, len: usize, block: usize, room: usize) -> usize {
        if self.cid.is_empty() || block <= 1 {
            return 0;
        }
        let inner = len + 1;
        ((inner + block - 1) / block * block - inner).min(room)
    }
    /// Bytes a sealed record adds to its plaintext, header included.
    pub fn overhead(&self) -> usize {
        HEADER_LEN + self.aead.tag_len() + if self.gcm { EXPLICIT } else { 0 } + if self.cid.is_empty() { 0 } else { self.cid.len() + 1 }
    }
    pub(crate) fn set_cid(&mut self, cid: &[u8]) {
        self.cid = cid.to_vec();
    }
    pub fn epoch(&self) -> u16 {
        self.epoch
    }
    pub fn seal(&mut self, ty: u8, data: &[u8]) -> Result<Vec<u8>, RecordError> {
        self.seal_padded(ty, data, 0)
    }
    /// Like `seal`, with `pad` zero bytes after the real content type inside the encryption (only `tls12_cid` records can carry them; otherwise ignored).
    pub fn seal_padded(&mut self, ty: u8, data: &[u8], pad: usize) -> Result<Vec<u8>, RecordError> {
        if data.len() > MAX_PLAINTEXT {
            return Err(RecordError::TooLarge);
        }
        if self.seq > MAX_SEQ {
            return Err(RecordError::SequenceExhausted);
        }
        let explicit = full_seq(self.epoch, self.seq);
        if !self.cid.is_empty() {
            // RFC 9146: the real content type goes inside the encryption, the outer type is tls12_cid
            if data.len() + 1 > MAX_PLAINTEXT {
                return Err(RecordError::TooLarge);
            }
            let mut inner = data.to_vec();
            inner.push(ty);
            let pad = pad.min(MAX_PLAINTEXT - data.len() - 1);
            inner.resize(inner.len() + pad, 0);
            let ct = self.aead.seal(&nonce(self.gcm, &self.iv, &explicit), &aad_cid(self.epoch, self.seq, &self.cid, inner.len()), &inner).map_err(|_| RecordError::TooLarge)?;
            let mut body = Vec::with_capacity(ct.len() + EXPLICIT);
            if self.gcm {
                body.extend_from_slice(&explicit);
            }
            body.extend_from_slice(&ct);
            let rec = encode_record_cid(self.epoch, self.seq, &self.cid, &body);
            self.seq += 1;
            return Ok(rec);
        }
        let ct = self.aead.seal(&nonce(self.gcm, &self.iv, &explicit), &aad(self.epoch, self.seq, ty, data.len()), data).map_err(|_| RecordError::TooLarge)?;
        let mut body = Vec::with_capacity(ct.len() + EXPLICIT);
        if self.gcm {
            body.extend_from_slice(&explicit);
        }
        body.extend_from_slice(&ct);
        let rec = encode_record(ty, self.epoch, self.seq, &body);
        self.seq += 1;
        Ok(rec)
    }
}

/// RFC 6347 section 4.1.2.6 anti-replay window, 64 records wide.
#[derive(Default)]
pub struct ReplayWindow {
    top: u64,
    bits: u64,
    any: bool,
}

impl ReplayWindow {
    /// Whether a record with this sequence number may still be accepted (not seen, not too old).
    pub fn check(&self, seq: u64) -> bool {
        if !self.any || seq > self.top {
            return true;
        }
        let d = self.top - seq;
        d < 64 && (self.bits >> d) & 1 == 0
    }
    /// Marks a sequence number as seen. Only call this for records that authenticated.
    pub fn update(&mut self, seq: u64) {
        if !self.any {
            self.any = true;
            self.top = seq;
            self.bits = 1;
        } else if seq > self.top {
            let shift = seq - self.top;
            self.bits = if shift >= 64 { 0 } else { self.bits << shift };
            self.bits |= 1;
            self.top = seq;
        } else if self.top - seq < 64 {
            self.bits |= 1 << (self.top - seq);
        }
    }
}

/// Receiving side of one protected epoch.
pub struct Opener {
    aead: Aead,
    iv: [u8; 12],
    epoch: u16,
    gcm: bool,
    pub window: ReplayWindow,
}

impl Drop for Opener {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl Opener {
    pub fn new(k: &Keys12, epoch: u16) -> Self {
        Opener { aead: Aead::new(k.alg, &k.key), iv: k.iv, epoch, gcm: gcm_like(k.alg), window: ReplayWindow::default() }
    }
    pub fn epoch(&self) -> u16 {
        self.epoch
    }
    /// Decrypts one record; `None` for anything that must be dropped silently (replay, too short, authentication failure). The replay
    /// window moves only after the record authenticated.
    /// Returns the real content type and the content (for a `tls12_cid` record the type comes from inside the encryption).
    pub fn open(&mut self, r: &RecordIn<'_>) -> Option<(u8, Vec<u8>)> {
        if r.epoch != self.epoch || r.version != VERSION || !self.window.check(r.seq) {
            return None;
        }
        let tag = self.aead.tag_len();
        let overhead = tag + if self.gcm { EXPLICIT } else { 0 };
        if r.body.len() < overhead {
            return None;
        }
        let (explicit, ct): ([u8; 8], &[u8]) = if self.gcm {
            let mut e = [0u8; 8];
            e.copy_from_slice(&r.body[..EXPLICIT]);
            (e, &r.body[EXPLICIT..])
        } else {
            (full_seq(r.epoch, r.seq), r.body)
        };
        let plain_len = ct.len() - tag;
        if plain_len > MAX_PLAINTEXT {
            return None;
        }
        if r.ty == CT_CID {
            let inner = self.aead.open(&nonce(self.gcm, &self.iv, &explicit), &aad_cid(r.epoch, r.seq, r.cid, plain_len), ct).ok()?;
            let end = inner.iter().rposition(|&b| b != 0)?; // the real type is the last non-zero byte; zeros after it are padding
            self.window.update(r.seq);
            return Some((inner[end], inner[..end].to_vec()));
        }
        let pt = self.aead.open(&nonce(self.gcm, &self.iv, &explicit), &aad(r.epoch, r.seq, r.ty, plain_len), ct).map_err(|e| match e {
            AeadError::TooShort | AeadError::Auth | AeadError::TooLong => (),
        }).ok()?;
        self.window.update(r.seq);
        Some((r.ty, pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::tls12::Keys12;

    fn keys(alg: Alg) -> Keys12 {
        let mut k = Keys12 { alg, key: [0; 32], iv: [0; 12] };
        for (i, b) in k.key.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        for (i, b) in k.iv.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        k
    }

    #[test]
    fn seal_open_round_trip_all_suites_and_replay_is_dropped() {
        for alg in [Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::ChaCha20Poly1305, Alg::Aes128Ccm, Alg::Aes128Ccm8, Alg::Aes256Ccm, Alg::Aes256Ccm8] {
            let k = keys(alg);
            let mut s = Sealer::new(&k, 1);
            let mut o = Opener::new(&k, 1);
            let recs: Vec<Vec<u8>> = (0..3).map(|i| s.seal(CT_APPLICATION, format!("message {i}").as_bytes()).unwrap()).collect();
            for (i, r) in recs.iter().enumerate() {
                assert_eq!(r.len(), HEADER_LEN + format!("message {i}").len() + s.overhead() - HEADER_LEN, "{alg:?}");
                let parsed = split_datagram(r, 0);
                assert_eq!(parsed.len(), 1);
                assert_eq!(o.open(&parsed[0]).unwrap().1, format!("message {i}").as_bytes());
                assert!(o.open(&parsed[0]).is_none(), "replay must be dropped");
            }
        }
    }

    #[test]
    fn reordering_inside_the_window_is_accepted_and_tampering_is_dropped() {
        let k = keys(Alg::Aes128Gcm);
        let mut s = Sealer::new(&k, 1);
        let mut o = Opener::new(&k, 1);
        let recs: Vec<Vec<u8>> = (0..5).map(|i| s.seal(CT_APPLICATION, &[i]).unwrap()).collect();
        for i in [4usize, 2, 3, 0, 1] {
            assert_eq!(o.open(&split_datagram(&recs[i], 0)[0]), Some((CT_APPLICATION, vec![i as u8])));
        }
        // flipped ciphertext bit, flipped sequence number, wrong epoch, wrong type: all dropped and none consumes the sequence number
        let r = s.seal(CT_APPLICATION, b"x").unwrap();
        let mut bad = r.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(o.open(&split_datagram(&bad, 0)[0]).is_none());
        let mut bad = r.clone();
        bad[10] ^= 1;
        assert!(o.open(&split_datagram(&bad, 0)[0]).is_none());
        let mut bad = r.clone();
        bad[4] = 2;
        assert!(o.open(&split_datagram(&bad, 0)[0]).is_none());
        let mut bad = r.clone();
        bad[0] = CT_HANDSHAKE;
        assert!(o.open(&split_datagram(&bad, 0)[0]).is_none());
        assert_eq!(o.open(&split_datagram(&r, 0)[0]), Some((CT_APPLICATION, b"x".to_vec())));
    }

    #[test]
    fn window_rejects_old_records_and_slides() {
        let mut w = ReplayWindow::default();
        assert!(w.check(0));
        w.update(100);
        assert!(w.check(101) && w.check(37) && !w.check(36) && w.check(40) && !w.check(100));
        w.update(40);
        assert!(!w.check(40));
        w.update(1000);
        assert!(!w.check(100), "fell out of the window");
        assert!(w.check(999) && w.check(1001));
    }

    #[test]
    fn datagram_with_several_records_and_truncated_tail() {
        let a = encode_record(CT_HANDSHAKE, 0, 1, b"abc");
        let b = encode_record(CT_CCS, 0, 2, b"\x01");
        let mut d = a.clone();
        d.extend_from_slice(&b);
        d.extend_from_slice(&b[..b.len() - 1]); // truncated third record
        let r = split_datagram(&d, 0);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].ty, r[0].seq, r[0].body), (CT_HANDSHAKE, 1, &b"abc"[..]));
        assert_eq!((r[1].ty, r[1].seq), (CT_CCS, 2));
        assert!(split_datagram(&[22, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0).is_empty(), "a TLS record is not a DTLS record");
    }
}
