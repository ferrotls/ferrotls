//! DTLS 1.3 record layer (RFC 9147 section 4): epoch 0 records keep the DTLS 1.2 plaintext header; protected records use the
//! compact unified header, an inner plaintext with the real content type, and record number encryption.

use super::ks13::Keys13;
use super::record::{encode_record, ReplayWindow, MAX_SEQ};
use crate::tls::aead::{Aead, Alg};
use crate::tls::util::zeroize;
use ferrocrypto::primitives::aes::Aes;

pub const CT_ACK: u8 = 26;
const MAX_PLAINTEXT: usize = 1 << 14;

/// Record number encryption cipher (RFC 9147 section 4.2.3).
enum SnCipher {
    Aes(Aes),
    ChaCha([u8; 32]),
}

impl SnCipher {
    fn new(alg: Alg, sn: &[u8; 32]) -> SnCipher {
        match alg {
            Alg::ChaCha20Poly1305 => SnCipher::ChaCha(*sn),
            _ => SnCipher::Aes(Aes::new(&sn[..alg.key_len()])),
        }
    }
    fn mask(&self, sample: &[u8]) -> [u8; 2] {
        match self {
            SnCipher::Aes(a) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&sample[..16]);
                let m = a.encrypt_block(&b);
                [m[0], m[1]]
            }
            SnCipher::ChaCha(k) => {
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sample[4..16]);
                let m = crate::tls::chacha20::block(k, counter, &nonce);
                [m[0], m[1]]
            }
        }
    }
}

impl Drop for SnCipher {
    fn drop(&mut self) {
        if let SnCipher::ChaCha(k) = self {
            zeroize(k);
        }
    }
}

/// The AEAD nonce: the static IV XOR the 64-bit record number (epoch || 48-bit sequence number), left-padded with zeros.
fn nonce(iv: &[u8; 12], epoch: u16, seq: u64) -> [u8; 12] {
    let mut n = *iv;
    // RFC 9147 section 4: the AEAD sequence number is the 48-bit record number zero-padded to 64 bits; the epoch is NOT part of it (it only selects the keys).
    let _ = epoch;
    let s = seq.to_be_bytes();
    for i in 0..6 {
        n[6 + i] ^= s[2 + i];
    }
    n
}

pub struct Sealer13 {
    aead: Aead,
    iv: [u8; 12],
    sn: SnCipher,
    epoch: u16,
    seq: u64,
    /// last record number this key may protect
    limit: u64,
    tag: usize,
    /// connection_id (RFC 9146) the peer asked us to put in every record; empty = none
    cid: Vec<u8>,
}

impl Drop for Sealer13 {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl Sealer13 {
    pub(crate) fn new(k: &Keys13, epoch: u16) -> Sealer13 {
        let aead = Aead::new(k.alg, &k.key);
        let tag = aead.tag_len();
        // RFC 9147 section 4.5.3: AES-GCM must not protect more than 2^24.5 records under one key (2^24 is used; AES-CCM 2^23). There is no KeyUpdate yet, so
        // reaching it ends the connection (an error, never a silent overrun). ChaCha20-Poly1305 has no such limit short of the record number.
        let limit = match k.alg {
            Alg::ChaCha20Poly1305 => MAX_SEQ,
            Alg::Aes128Ccm | Alg::Aes128Ccm8 => (1u64 << 23) - 1,
            _ => (1u64 << 24) - 1,
        };
        Sealer13 { aead, iv: k.iv, sn: SnCipher::new(k.alg, &k.sn), epoch, seq: 0, limit, tag, cid: Vec::new() }
    }
    pub fn epoch(&self) -> u16 {
        self.epoch
    }
    pub(crate) fn set_cid(&mut self, cid: &[u8]) {
        self.cid = cid.to_vec();
    }
    /// Header (5 bytes plus the connection ID), inner content type and AEAD tag: what a sealed record adds to its plaintext.
    pub fn overhead(&self) -> usize {
        5 + self.cid.len() + 1 + self.tag
    }
    /// Close enough to the record limit that a KeyUpdate should start now (1024 records of margin).
    pub fn near_limit(&self) -> bool {
        self.seq.saturating_add(1024) > self.limit
    }
    #[cfg(test)]
    pub(crate) fn set_seq_for_tests(&mut self, seq: u64) {
        self.seq = seq;
    }
    /// The key has protected as many records as it may.
    pub fn exhausted(&self) -> bool {
        self.seq > self.limit
    }
    /// Seals one record; returns it and its record number (epoch is `self.epoch()`).
    pub fn seal(&mut self, ty: u8, data: &[u8]) -> Result<(Vec<u8>, u64), &'static str> {
        self.seal_fmt(ty, data, true, true, 0)
    }
    /// Like `seal`, with `pad` zero bytes after the inner content type (RFC 9147 section 4.2.3).
    pub fn seal_padded(&mut self, ty: u8, data: &[u8], pad: usize) -> Result<(Vec<u8>, u64), &'static str> {
        self.seal_fmt(ty, data, true, true, pad)
    }
    /// How many padding bytes round `len` bytes of content up to a multiple of `block`, as far as `room` bytes of the datagram allow.
    pub fn padding_for(&self, len: usize, block: usize, room: usize) -> usize {
        if block <= 1 {
            return 0;
        }
        let inner = len + 1;
        ((inner + block - 1) / block * block - inner).min(room)
    }
    fn seal_fmt(&mut self, ty: u8, data: &[u8], long_seq: bool, with_len: bool, pad: usize) -> Result<(Vec<u8>, u64), &'static str> {
        if data.len() > MAX_PLAINTEXT {
            return Err("record too large");
        }
        if self.seq > self.limit {
            return Err("record numbers exhausted");
        }
        let mut inner = data.to_vec();
        inner.push(ty);
        inner.resize(inner.len() + pad.min(MAX_PLAINTEXT - data.len()), 0);
        while inner.len() + self.tag < 16 {
            inner.push(0); // the ciphertext must hold the 16-byte sample for record number encryption
        }
        let mut hdr = vec![0x20 | (self.epoch & 3) as u8];
        if !self.cid.is_empty() {
            hdr[0] |= 0x10;
            hdr.extend_from_slice(&self.cid);
        }
        let sq = 1 + self.cid.len(); // where the sequence number starts
        if long_seq {
            hdr[0] |= 0x08;
            hdr.extend_from_slice(&(self.seq as u16).to_be_bytes());
        } else {
            hdr.push(self.seq as u8);
        }
        if with_len {
            hdr[0] |= 0x04;
            hdr.extend_from_slice(&((inner.len() + self.tag) as u16).to_be_bytes());
        }
        let ct = self.aead.seal(&nonce(&self.iv, self.epoch, self.seq), &hdr, &inner).map_err(|_| "sealing failed")?;
        let mask = self.sn.mask(&ct[..16]);
        hdr[sq] ^= mask[0];
        if long_seq {
            hdr[sq + 1] ^= mask[1];
        }
        hdr.extend_from_slice(&ct);
        let n = self.seq;
        self.seq += 1;
        Ok((hdr, n))
    }
    #[cfg(test)]
    pub(crate) fn seal_for_tests(&mut self, ty: u8, data: &[u8], long_seq: bool, with_len: bool) -> Vec<u8> {
        self.seal_fmt(ty, data, long_seq, with_len, 0).unwrap().0
    }
}

/// A plaintext (epoch 0) record: type, record number, body.
pub struct Plain<'a> {
    pub ty: u8,
    pub version: [u8; 2],
    pub seq: u64,
    pub epoch: u16,
    pub body: &'a [u8],
}

/// A record whose protection has not been removed yet.
pub struct Cipher<'a> {
    /// Header bytes as received (the record number is still encrypted).
    hdr: &'a [u8],
    seq_len: usize,
    epoch_bits: u8,
    /// the connection ID the record carried (empty when the C bit was clear)
    cid: &'a [u8],
    body: &'a [u8],
}

impl Cipher<'_> {
    pub fn cid(&self) -> &[u8] {
        self.cid
    }
    /// The two epoch bits of the header.
    pub fn epoch_bits(&self) -> u8 {
        self.epoch_bits
    }
    /// The record as it came off the wire (for holding it until its keys exist).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.hdr.to_vec();
        v.extend_from_slice(self.body);
        v
    }
}

pub enum Rec<'a> {
    Plain(Plain<'a>),
    Cipher(Cipher<'a>),
}

/// Splits off the next record of a datagram. `cid_len` is the length of the connection IDs we asked the peer to use (0: none negotiated, a record with
/// the C bit set is then malformed to us). `None` when what is left is malformed.
pub fn next(buf: &[u8], cid_len: usize) -> Option<(Rec<'_>, &[u8])> {
    let b0 = *buf.first()?;
    if b0 & 0xe0 == 0x20 {
        let has_cid = b0 & 0x10 != 0;
        if has_cid && cid_len == 0 {
            return None; // connection_id was not negotiated
        }
        let c = if has_cid { cid_len } else { 0 };
        let seq_len = if b0 & 0x08 != 0 { 2 } else { 1 };
        let has_len = b0 & 0x04 != 0;
        let hdr_len = 1 + c + seq_len + if has_len { 2 } else { 0 };
        if buf.len() < hdr_len {
            return None;
        }
        let len = if has_len { u16::from_be_bytes([buf[1 + c + seq_len], buf[2 + c + seq_len]]) as usize } else { buf.len() - hdr_len };
        if buf.len() < hdr_len + len {
            return None;
        }
        let (rec, rest) = buf.split_at(hdr_len + len);
        return Some((Rec::Cipher(Cipher { hdr: &rec[..hdr_len], seq_len, epoch_bits: b0 & 3, cid: &rec[1..1 + c], body: &rec[hdr_len..] }), rest));
    }
    if (20..=26).contains(&b0) {
        if buf.len() < 13 {
            return None;
        }
        let len = u16::from_be_bytes([buf[11], buf[12]]) as usize;
        if buf.len() < 13 + len {
            return None;
        }
        let mut s = [0u8; 8];
        s[2..].copy_from_slice(&buf[5..11]);
        let (rec, rest) = buf.split_at(13 + len);
        return Some((Rec::Plain(Plain { ty: b0, version: [rec[1], rec[2]], epoch: u16::from_be_bytes([rec[3], rec[4]]), seq: u64::from_be_bytes(s), body: &rec[13..] }), rest));
    }
    None
}

/// The connection ID (RFC 9146) of a datagram whose first record is a protected record (DTLS 1.3 unified header, or a DTLS 1.2 `tls12_cid` record) of a session that uses IDs of `cid_len` bytes: what a server
/// routes by (the address may have changed). `None` for anything else.
pub fn connection_id_of(datagram: &[u8], cid_len: usize) -> Option<&[u8]> {
    let b0 = *datagram.first()?;
    if cid_len == 0 {
        return None;
    }
    // DTLS 1.2 (RFC 9146 section 4): a tls12_cid record, header of 11 bytes, then the ID
    if b0 == 25 {
        return (datagram.len() >= 13 + cid_len && datagram[1] == 0xfe).then(|| &datagram[11..11 + cid_len]);
    }
    if b0 & 0xe0 != 0x20 || b0 & 0x10 == 0 || datagram.len() < 1 + cid_len + 2 {
        return None;
    }
    Some(&datagram[1..1 + cid_len])
}

/// An epoch-0 record.
pub fn plain_record(ty: u8, seq: u64, body: &[u8]) -> Vec<u8> {
    encode_record(ty, 0, seq, body)
}

/// What a successfully opened record carries.
pub struct Opened {
    pub ty: u8,
    pub data: Vec<u8>,
    pub epoch: u16,
    pub seq: u64,
}

pub struct Opener13 {
    aead: Aead,
    iv: [u8; 12],
    sn: SnCipher,
    epoch: u16,
    window: ReplayWindow,
    top: Option<u64>,
}

impl Drop for Opener13 {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl Opener13 {
    pub(crate) fn new(k: &Keys13, epoch: u16) -> Opener13 {
        Opener13 { aead: Aead::new(k.alg, &k.key), iv: k.iv, sn: SnCipher::new(k.alg, &k.sn), epoch, window: ReplayWindow::default(), top: None }
    }
    pub fn epoch(&self) -> u16 {
        self.epoch
    }
    /// Whether this opener is the one for a record that carries these two epoch bits.
    pub fn matches(&self, c: &Cipher<'_>) -> bool {
        (self.epoch & 3) as u8 == c.epoch_bits
    }
    #[cfg(test)]
    pub(crate) fn set_top_for_tests(&mut self, top: u64) {
        self.top = Some(top);
    }
    /// Removes the protection. Anything that does not verify, repeats a record number or is malformed gives `None`.
    pub fn open(&mut self, c: &Cipher<'_>) -> Option<Opened> {
        if c.body.len() < 16 {
            return None;
        }
        let mask = self.sn.mask(&c.body[..16]);
        let mut hdr = c.hdr.to_vec();
        let sq = 1 + c.cid.len();
        hdr[sq] ^= mask[0];
        let bits = 8 * c.seq_len as u32;
        let mut trunc = hdr[sq] as u64;
        if c.seq_len == 2 {
            hdr[sq + 1] ^= mask[1];
            trunc = (trunc << 8) | hdr[sq + 1] as u64;
        }
        let seq = expand_seq(self.top, trunc, bits);
        if !self.window.check(seq) {
            return None;
        }
        let inner = self.aead.open(&nonce(&self.iv, self.epoch, seq), &hdr, c.body).ok()?;
        let end = inner.iter().rposition(|&b| b != 0)?; // content type is the last non-zero byte; zeros after it are padding
        self.window.update(seq);
        self.top = Some(self.top.map_or(seq, |t| t.max(seq)));
        Some(Opened { ty: inner[end], data: inner[..end].to_vec(), epoch: self.epoch, seq })
    }
}

/// The 48-bit sequence number closest to the next expected one that ends in the received low bits (RFC 9147 section 4.2.2).
fn expand_seq(top: Option<u64>, trunc: u64, bits: u32) -> u64 {
    let expected = top.map_or(0, |t| t + 1);
    let modulus = 1u64 << bits;
    let base = (expected & !(modulus - 1)) | trunc;
    let mut best = base;
    let dist = |a: u64| a.abs_diff(expected);
    if base >= modulus && dist(base - modulus) < dist(best) {
        best = base - modulus;
    }
    if base + modulus <= MAX_SEQ && dist(base + modulus) < dist(best) {
        best = base + modulus;
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::hashalg::HashAlg;
    use crate::tls::hashalg::Secret;
    use super::super::ks13::Ks;

    fn keys(alg: Alg) -> (Keys13, Keys13) {
        let ks = Ks::dtls(alg.hash());
        let s = Secret::from_slice(&vec![3u8; alg.hash().len()]);
        (ks.traffic_keys(&s, alg), ks.traffic_keys(&s, alg))
    }

    fn open_one(o: &mut Opener13, rec: &[u8]) -> Option<Opened> {
        match next(rec, 0)?.0 {
            Rec::Cipher(c) => o.open(&c),
            Rec::Plain(_) => None,
        }
    }

    #[test]
    fn a_key_stops_at_its_record_limit_instead_of_overrunning_it() {
        for (alg, last) in [(Alg::Aes128Gcm, (1u64 << 24) - 1), (Alg::Aes128Ccm, (1u64 << 23) - 1)] {
            let (a, _) = keys(alg);
            let mut s = Sealer13::new(&a, 3);
            s.seq = last;
            assert!(!s.exhausted() && s.seal(23, b"x").is_ok(), "{alg:?}: the last permitted record");
            assert!(s.exhausted() && s.seal(23, b"x").is_err(), "{alg:?}: one more is refused");
        }
    }

    #[test]
    fn round_trip_every_suite_with_every_header_shape() {
        for alg in [Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::ChaCha20Poly1305, Alg::Aes128Ccm, Alg::Aes128Ccm8] {
            let (a, b) = keys(alg);
            let (mut s, mut o) = (Sealer13::new(&a, 3), Opener13::new(&b, 3));
            for (i, (long, len)) in [(true, true), (false, true), (true, false), (false, false)].into_iter().enumerate() {
                let msg = vec![0x42u8; i * 7];
                let rec = s.seal_for_tests(23, &msg, long, len);
                let got = open_one(&mut o, &rec).unwrap_or_else(|| panic!("{alg:?} {long} {len}"));
                assert_eq!((got.ty, got.data.as_slice(), got.epoch, got.seq), (23, msg.as_slice(), 3, i as u64));
                assert!(open_one(&mut o, &rec).is_none(), "replay");
            }
            // tiny payloads are padded up to the sample size
            let rec = s.seal_for_tests(21, &[], true, true);
            assert!(rec.len() >= 5 + 16);
            assert_eq!(open_one(&mut o, &rec).unwrap().data, Vec::<u8>::new());
        }
    }

    #[test]
    fn tampering_with_any_byte_fails_and_the_sequence_number_is_hidden() {
        let (a, b) = keys(Alg::Aes128Gcm);
        let (mut s, mut o) = (Sealer13::new(&a, 2), Opener13::new(&b, 2));
        let (rec0, _) = s.seal(22, b"hello").unwrap();
        let (rec1, _) = s.seal(22, b"hello").unwrap();
        assert_ne!(&rec0[1..3], &[0, 0], "record number encryption hides the sequence number");
        for i in 0..rec1.len() {
            let mut bad = rec1.clone();
            bad[i] ^= 0x01;
            // a flipped length byte makes the record unparsable or the AEAD fail; either way nothing is accepted
            if let Some((Rec::Cipher(c), _)) = next(&bad, 0) {
                if bad.len() == rec1.len() {
                    assert!(o.open(&c).is_none(), "byte {i}");
                }
            }
        }
        assert_eq!(open_one(&mut o, &rec1).unwrap().data, b"hello");
        assert_eq!(open_one(&mut o, &rec0).unwrap().seq, 0, "reordering inside the window is fine");
    }

    #[test]
    fn sequence_numbers_are_reconstructed_across_the_16_bit_wrap() {
        let (a, b) = keys(Alg::ChaCha20Poly1305);
        let (mut s, mut o) = (Sealer13::new(&a, 3), Opener13::new(&b, 3));
        s.seq = 0xfffe;
        for expect in [0xfffeu64, 0xffff, 0x10000, 0x10001] {
            let rec = s.seal_for_tests(23, b"x", true, true);
            assert_eq!(open_one(&mut o, &rec).unwrap().seq, expect);
        }
        assert_eq!(expand_seq(Some(1000), 990, 8), 990);
        assert_eq!(expand_seq(Some(250), 3, 8), 259);
        assert_eq!(expand_seq(None, 5, 16), 5);
    }

    #[test]
    fn wrong_epoch_keys_and_foreign_keys_do_not_open() {
        let (a, _) = keys(Alg::Aes128Gcm);
        let other = Ks::dtls(HashAlg::Sha256).traffic_keys(&Secret::from_slice(&[4u8; 32]), Alg::Aes128Gcm);
        let (mut s, mut o) = (Sealer13::new(&a, 3), Opener13::new(&other, 3));
        let (rec, _) = s.seal(23, b"data").unwrap();
        assert!(open_one(&mut o, &rec).is_none());
        let Some((Rec::Cipher(c), _)) = next(&rec, 0) else { panic!() };
        assert!(Opener13::new(&a, 2).matches(&c) == false && Opener13::new(&a, 7).matches(&c));
    }

    #[test]
    fn plaintext_and_garbage_are_classified() {
        let p = plain_record(22, 5, b"abc");
        let Some((Rec::Plain(r), rest)) = next(&p, 0) else { panic!() };
        assert_eq!((r.ty, r.seq, r.epoch, r.body, rest.len()), (22, 5, 0, &b"abc"[..], 0));
        assert!(next(&[0xff, 0, 0], 0).is_none() && next(&[], 0).is_none());
        assert!(next(&[0x30, 0, 0, 0, 5, 1], 0).is_none(), "length beyond the datagram");
        assert!(next(&[0x34, 0, 0, 0, 0], 0).is_none(), "a connection id nobody negotiated is malformed");
    }
}
