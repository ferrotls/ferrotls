//! TLS 1.3 record layer (RFC 8446 section 5) for TLS_CHACHA20_POLY1305_SHA256.
//!
//! Protected record = header(5) || AEAD(content || content_type || zero padding), where
//! header = { opaque_type = 23, legacy_version = 0x0303, length } is also the AAD, and the
//! per-record nonce is the static IV XOR the 64-bit sequence number (big-endian, left-padded).
//! Any failure to open a record is fatal for the connection; sequence numbers never wrap.

use super::aead::{Aead, AeadError, NONCE_LEN};
use super::keysched::TrafficKeys;
use super::util::zeroize;
use std::io::{self, Read};

pub const HEADER_LEN: usize = 5;
pub const MAX_PLAINTEXT: usize = 1 << 14;
/// Largest legal encrypted record body (RFC 8446 section 5.2): content + type byte + padding + 16-byte tag.
/// With a full 2^14-byte fragment that leaves room for at most 239 bytes of padding.
pub const MAX_CIPHERTEXT: usize = (1 << 14) + 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

impl ContentType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            20 => Some(ContentType::ChangeCipherSpec),
            21 => Some(ContentType::Alert),
            22 => Some(ContentType::Handshake),
            23 => Some(ContentType::ApplicationData),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum RecordError {
    Io(io::Error),
    /// Clean end of stream exactly at a record boundary.
    Eof,
    /// Unknown content type, or a version whose major byte is not 3.
    BadHeader,
    /// Length field above the allowed maximum (record_overflow).
    Overflow,
    /// AEAD failure: wrong key/nonce/AAD or tampered data (bad_record_mac).
    BadMac,
    /// Decrypted record had no non-zero byte, so no content type (unexpected_message).
    NoContentType,
    /// The 64-bit sequence number space is exhausted; the keys must be updated or the connection closed.
    SequenceExhausted,
    /// Fragment larger than 2^14.
    TooLarge,
}

impl From<io::Error> for RecordError {
    fn from(e: io::Error) -> Self {
        RecordError::Io(e)
    }
}

fn nonce(iv: &[u8; NONCE_LEN], seq: u64) -> [u8; NONCE_LEN] {
    let mut n = *iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

fn header(len: usize) -> [u8; HEADER_LEN] {
    let l = (len as u16).to_be_bytes();
    [ContentType::ApplicationData as u8, 3, 3, l[0], l[1]]
}

/// Sending direction.
pub struct RecordSealer {
    aead: Aead,
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl Drop for RecordSealer {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl RecordSealer {
    pub fn new(keys: &TrafficKeys) -> Self {
        RecordSealer {
            aead: Aead::new(keys.alg, &keys.key),
            iv: keys.iv,
            seq: 0,
        }
    }
    pub fn sequence(&self) -> u64 {
        self.seq
    }
    /// Test hook: positions the sequence counter.
    pub fn set_sequence(&mut self, seq: u64) {
        self.seq = seq;
    }

    /// Protects one fragment (at most 2^14 bytes) and returns the complete record.
    /// No padding is added.
    pub fn seal(&mut self, ty: ContentType, data: &[u8]) -> Result<Vec<u8>, RecordError> {
        let mut rec = Vec::with_capacity(HEADER_LEN + data.len() + 1 + self.aead.tag_len());
        self.seal_into(ty, data, &mut rec)?;
        Ok(rec)
    }

    /// Like `seal`, but appends the record to `out`: header, content and content type are written once and encrypted where they
    /// stand. On error `out` is left as it was.
    pub fn seal_into(&mut self, ty: ContentType, data: &[u8], out: &mut Vec<u8>) -> Result<(), RecordError> {
        if data.len() > MAX_PLAINTEXT {
            return Err(RecordError::TooLarge);
        }
        if self.seq == u64::MAX {
            return Err(RecordError::SequenceExhausted);
        }
        let start = out.len();
        let hdr = header(data.len() + 1 + self.aead.tag_len());
        out.reserve(HEADER_LEN + data.len() + 1 + self.aead.tag_len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        out.push(ty as u8);
        if self.aead.seal_in_place(&nonce(&self.iv, self.seq), &hdr, out, start + HEADER_LEN).is_err() {
            zeroize(&mut out[start..]);
            out.truncate(start);
            return Err(RecordError::TooLarge);
        }
        self.seq += 1;
        Ok(())
    }
}

/// Receiving direction.
pub struct RecordOpener {
    aead: Aead,
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl Drop for RecordOpener {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl RecordOpener {
    pub fn new(keys: &TrafficKeys) -> Self {
        RecordOpener {
            aead: Aead::new(keys.alg, &keys.key),
            iv: keys.iv,
            seq: 0,
        }
    }
    pub fn sequence(&self) -> u64 {
        self.seq
    }
    pub fn set_sequence(&mut self, seq: u64) {
        self.seq = seq;
    }

    /// `hdr` is the 5 header bytes exactly as received (they are the AAD); `body` the encrypted record.
    /// The sequence number advances only when the record authenticates.
    pub fn open(
        &mut self,
        hdr: &[u8; HEADER_LEN],
        body: &[u8],
    ) -> Result<(ContentType, Vec<u8>), RecordError> {
        self.open_owned(hdr, body.to_vec())
    }

    /// Like `open`, but decrypts the record body where it stands (no copy). The body is consumed.
    pub fn open_owned(
        &mut self,
        hdr: &[u8; HEADER_LEN],
        body: Vec<u8>,
    ) -> Result<(ContentType, Vec<u8>), RecordError> {
        if hdr[0] != ContentType::ApplicationData as u8 || hdr[1] != 3 || hdr[2] != 3 {
            return Err(RecordError::BadHeader);
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len != body.len() || len > MAX_CIPHERTEXT {
            return Err(RecordError::Overflow);
        }
        if self.seq == u64::MAX {
            return Err(RecordError::SequenceExhausted);
        }
        let mut inner = body;
        self.aead
            .open_in_place(&nonce(&self.iv, self.seq), hdr, &mut inner, 0)
            .map_err(|e| match e {
                AeadError::TooShort | AeadError::Auth | AeadError::TooLong => RecordError::BadMac,
            })?;
        self.seq += 1;
        // RFC 8446 section 5.4: content + content type + padding may not exceed 2^14 + 1 bytes
        if inner.len() > MAX_PLAINTEXT + 1 {
            return Err(RecordError::Overflow);
        }
        // strip zero padding; the last non-zero byte is the real content type
        let Some(pos) = inner.iter().rposition(|&b| b != 0) else {
            return Err(RecordError::NoContentType);
        };
        let ty = ContentType::from_u8(inner[pos]).ok_or(RecordError::BadHeader)?;
        inner.truncate(pos);
        if inner.len() > MAX_PLAINTEXT {
            return Err(RecordError::Overflow);
        }
        Ok((ty, inner))
    }
}

/// Reads one record from a stream. `max_len` bounds the length field before any allocation
/// (MAX_PLAINTEXT before keys exist, MAX_CIPHERTEXT after). Returns the raw header and body.
pub fn read_record<R: Read>(
    r: &mut R,
    max_len: usize,
) -> Result<([u8; HEADER_LEN], Vec<u8>), RecordError> {
    let mut hdr = [0u8; HEADER_LEN];
    let mut got = 0;
    while got < HEADER_LEN {
        match r.read(&mut hdr[got..]) {
            Ok(0) => {
                return Err(if got == 0 {
                    RecordError::Eof
                } else {
                    RecordError::Io(io::ErrorKind::UnexpectedEof.into())
                })
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(RecordError::Io(e)),
        }
    }
    if ContentType::from_u8(hdr[0]).is_none() || hdr[1] != 3 {
        return Err(RecordError::BadHeader);
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > max_len {
        return Err(RecordError::Overflow);
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok((hdr, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::aead::{self, TAG_LEN};
    use std::io::Cursor;

    fn keys(seed: u8) -> TrafficKeys {
        TrafficKeys {
            alg: crate::tls::aead::Alg::ChaCha20Poly1305,
            key: [seed; 32],
            iv: [seed.wrapping_add(1); 12],
        }
    }

    fn pair() -> (RecordSealer, RecordOpener) {
        (RecordSealer::new(&keys(7)), RecordOpener::new(&keys(7)))
    }

    fn split(rec: &[u8]) -> ([u8; 5], &[u8]) {
        (rec[..5].try_into().unwrap(), &rec[5..])
    }

    #[test]
    fn roundtrip_all_types_and_sizes() {
        let (mut s, mut o) = pair();
        for ty in [
            ContentType::Handshake,
            ContentType::ApplicationData,
            ContentType::Alert,
            ContentType::ChangeCipherSpec,
        ] {
            for len in [0usize, 1, 15, 16, 17, 255, 1000, MAX_PLAINTEXT] {
                let data: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                let rec = s.seal(ty, &data).unwrap();
                assert_eq!(rec[0], 23, "outer type always hides the real type");
                assert_eq!(&rec[1..3], &[3, 3]);
                let (h, b) = split(&rec);
                assert_eq!(o.open(&h, b).unwrap(), (ty, data));
            }
        }
        assert_eq!(s.sequence(), o.sequence());
    }

    #[test]
    fn nonce_is_iv_xor_big_endian_sequence() {
        let iv = [0xaa; 12];
        assert_eq!(nonce(&iv, 0), iv);
        let n = nonce(&iv, 1);
        assert_eq!(&n[..11], &iv[..11]);
        assert_eq!(n[11], 0xab);
        let n = nonce(&iv, 0x0102_0304_0506_0708);
        assert_eq!(&n[..4], &[0xaa; 4]);
        assert_eq!(&n[4..], &[0xab, 0xa8, 0xa9, 0xae, 0xaf, 0xac, 0xad, 0xa2]);
    }

    #[test]
    fn sequence_mismatch_replay_and_reorder_fail() {
        let (mut s, mut o) = pair();
        let r0 = s.seal(ContentType::ApplicationData, b"zero").unwrap();
        let r1 = s.seal(ContentType::ApplicationData, b"one").unwrap();
        let (h1, b1) = split(&r1);
        assert!(
            matches!(o.open(&h1, b1), Err(RecordError::BadMac)),
            "record 1 delivered first"
        );
        let (h0, b0) = split(&r0);
        assert!(o.open(&h0, b0).is_ok());
        assert!(
            matches!(o.open(&h0, b0), Err(RecordError::BadMac)),
            "replay"
        );
        assert!(o.open(&h1, b1).is_ok());
    }

    #[test]
    fn every_bit_flip_in_header_or_body_is_rejected() {
        let (mut s, _) = pair();
        let rec = s
            .seal(ContentType::Handshake, b"finished-ish payload")
            .unwrap();
        for i in 0..rec.len() {
            for bit in 0..8 {
                let mut bad = rec.clone();
                bad[i] ^= 1 << bit;
                let mut o = RecordOpener::new(&keys(7));
                let (h, b) = split(&bad);
                assert!(
                    o.open(&h, b).is_err(),
                    "flip of byte {i} bit {bit} was accepted"
                );
            }
        }
    }

    #[test]
    fn size_limits() {
        let (mut s, _) = pair();
        assert!(matches!(
            s.seal(ContentType::ApplicationData, &vec![0u8; MAX_PLAINTEXT + 1]),
            Err(RecordError::TooLarge)
        ));
        let mut o = RecordOpener::new(&keys(7));
        let hdr = [23, 3, 3, 0xff, 0xff];
        assert!(matches!(
            o.open(&hdr, &vec![0u8; 0xffff]),
            Err(RecordError::Overflow)
        ));
        assert!(matches!(
            read_record(&mut Cursor::new(hdr.to_vec()), MAX_CIPHERTEXT),
            Err(RecordError::Overflow)
        ));
    }

    #[test]
    fn padding_is_stripped_and_all_zero_inner_is_rejected() {
        let k = keys(9);
        let mk = |inner: &[u8]| {
            let mut h = [23u8, 3, 3, 0, 0];
            let l = (inner.len() + TAG_LEN) as u16;
            h[3..5].copy_from_slice(&l.to_be_bytes());
            let ct = aead::seal(&k.key, &nonce(&k.iv, 0), &h, inner).unwrap();
            (h, ct)
        };
        // content "hi", type handshake, then 5 bytes of zero padding
        let (h, ct) = mk(&[b'h', b'i', 22, 0, 0, 0, 0, 0]);
        assert_eq!(
            RecordOpener::new(&k).open(&h, &ct).unwrap(),
            (ContentType::Handshake, b"hi".to_vec())
        );
        // empty content, only the type byte
        let (h, ct) = mk(&[23]);
        assert_eq!(
            RecordOpener::new(&k).open(&h, &ct).unwrap(),
            (ContentType::ApplicationData, vec![])
        );
        // nothing but zeros: no content type
        let (h, ct) = mk(&[0, 0, 0]);
        assert!(matches!(
            RecordOpener::new(&k).open(&h, &ct),
            Err(RecordError::NoContentType)
        ));
        // unknown content type byte
        let (h, ct) = mk(&[b'x', 99]);
        assert!(matches!(
            RecordOpener::new(&k).open(&h, &ct),
            Err(RecordError::BadHeader)
        ));
    }

    #[test]
    fn inner_plaintext_boundary_is_exactly_2_14_plus_1_and_ciphertext_2_14_plus_256() {
        let k = keys(11);
        let mk = |inner_len: usize| {
            let mut inner = vec![0u8; inner_len];
            inner[0] = 22; // type byte first, the rest is zero padding, so content is empty
            let mut h = [23u8, 3, 3, 0, 0];
            h[3..5].copy_from_slice(&((inner_len + TAG_LEN) as u16).to_be_bytes());
            (h, aead::seal(&k.key, &nonce(&k.iv, 0), &h, &inner).unwrap())
        };
        // RFC 8446 section 5.4: content + type + padding at most 2^14 + 1 bytes, however much room the ciphertext has
        let max_inner = MAX_PLAINTEXT + 1;
        let (h, ct) = mk(max_inner);
        assert_eq!(
            RecordOpener::new(&k).open(&h, &ct).unwrap(),
            (ContentType::Handshake, vec![])
        );
        let (h, ct) = mk(max_inner + 1);
        assert!(matches!(
            RecordOpener::new(&k).open(&h, &ct),
            Err(RecordError::Overflow)
        ));
        // and the ciphertext limit itself
        let (h, ct) = mk(MAX_CIPHERTEXT - TAG_LEN + 1);
        assert!(matches!(RecordOpener::new(&k).open(&h, &ct), Err(RecordError::Overflow)));
    }

    #[test]
    fn header_validation() {
        let (mut s, _) = pair();
        let rec = s.seal(ContentType::Alert, b"..").unwrap();
        let (_, b) = split(&rec);
        for bad in [[22u8, 3, 3], [23, 3, 1], [23, 2, 3], [23, 4, 3]] {
            let mut h: [u8; 5] = rec[..5].try_into().unwrap();
            h[..3].copy_from_slice(&bad);
            assert!(
                matches!(
                    RecordOpener::new(&keys(7)).open(&h, b),
                    Err(RecordError::BadHeader)
                ),
                "{bad:?}"
            );
        }
        // length field must agree with the body actually supplied
        let h: [u8; 5] = rec[..5].try_into().unwrap();
        assert!(matches!(
            RecordOpener::new(&keys(7)).open(&h, &b[1..]),
            Err(RecordError::Overflow)
        ));
    }

    #[test]
    fn sequence_exhaustion_is_an_error_not_a_wrap() {
        let (mut s, mut o) = pair();
        s.set_sequence(u64::MAX - 1);
        o.set_sequence(u64::MAX - 1);
        let r = s.seal(ContentType::ApplicationData, b"last").unwrap();
        let (h, b) = split(&r);
        assert!(o.open(&h, b).is_ok());
        assert!(matches!(
            s.seal(ContentType::ApplicationData, b"x"),
            Err(RecordError::SequenceExhausted)
        ));
        assert!(matches!(o.open(&h, b), Err(RecordError::SequenceExhausted)));
    }

    #[test]
    fn read_record_stream_behaviour() {
        let (mut s, _) = pair();
        let r1 = s.seal(ContentType::Handshake, b"a").unwrap();
        let r2 = s.seal(ContentType::ApplicationData, b"bb").unwrap();
        let mut stream = Cursor::new([r1.clone(), r2.clone()].concat());
        let (h, b) = read_record(&mut stream, MAX_CIPHERTEXT).unwrap();
        assert_eq!([h.to_vec(), b].concat(), r1);
        let (h, b) = read_record(&mut stream, MAX_CIPHERTEXT).unwrap();
        assert_eq!([h.to_vec(), b].concat(), r2);
        assert!(matches!(
            read_record(&mut stream, MAX_CIPHERTEXT),
            Err(RecordError::Eof)
        ));
        // truncated header / body
        assert!(matches!(
            read_record(&mut Cursor::new(r1[..3].to_vec()), MAX_CIPHERTEXT),
            Err(RecordError::Io(_))
        ));
        assert!(matches!(
            read_record(
                &mut Cursor::new(r1[..r1.len() - 1].to_vec()),
                MAX_CIPHERTEXT
            ),
            Err(RecordError::Io(_))
        ));
        // unknown content type, bad major version
        assert!(matches!(
            read_record(&mut Cursor::new(vec![99, 3, 3, 0, 0]), 100),
            Err(RecordError::BadHeader)
        ));
        assert!(matches!(
            read_record(&mut Cursor::new(vec![23, 2, 3, 0, 0]), 100),
            Err(RecordError::BadHeader)
        ));
    }
}

#[cfg(test)]
mod suite_tests {
    use super::*;
    use crate::tls::aead::Alg;

    fn keys(alg: Alg, seed: u8) -> TrafficKeys {
        let mut key = [0u8; 32];
        key[..alg.key_len()].fill(seed);
        TrafficKeys {
            alg,
            key,
            iv: [seed.wrapping_add(1); 12],
        }
    }

    #[test]
    fn records_roundtrip_under_both_suites_and_never_cross() {
        for alg in [Alg::ChaCha20Poly1305, Alg::Aes128Gcm, Alg::Aes128Ccm, Alg::Aes128Ccm8] {
            let mut s = RecordSealer::new(&keys(alg, 7));
            let mut o = RecordOpener::new(&keys(alg, 7));
            for i in 0..5u8 {
                let msg = vec![i; 100 * i as usize];
                let rec = s.seal(ContentType::ApplicationData, &msg).unwrap();
                let hdr: [u8; 5] = rec[..5].try_into().unwrap();
                let (ty, got) = o.open(&hdr, &rec[5..]).unwrap();
                assert_eq!((ty, got), (ContentType::ApplicationData, msg), "{alg:?}");
            }
        }
        let mut s = RecordSealer::new(&keys(Alg::Aes128Gcm, 7));
        let mut o = RecordOpener::new(&keys(Alg::ChaCha20Poly1305, 7));
        let rec = s.seal(ContentType::Handshake, b"x").unwrap();
        let hdr: [u8; 5] = rec[..5].try_into().unwrap();
        assert!(matches!(o.open(&hdr, &rec[5..]), Err(RecordError::BadMac)));
    }
}
