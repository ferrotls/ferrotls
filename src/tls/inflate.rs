//! zlib (RFC 1950) / DEFLATE (RFC 1951) decompression with hard limits, for RFC 8879 certificate compression.
//!
//! Decompression of attacker-supplied data is a classic denial-of-service surface, so this decoder:
//! * never produces more than `max_out` bytes (the caller passes the uncompressed length the peer announced, already
//!   capped), and stops with an error at the first byte over the limit;
//! * rejects a preset dictionary (FDICT), a bad header or checksum, reserved block type 3, over-subscribed or
//!   incomplete Huffman codes (except the single-code distance tree that RFC 1951 allows), distances that reach
//!   before the start of the output, truncated input and trailing bytes after the Adler-32;
//! * allocates at most `max_out` plus the small fixed tables, and runs in time linear in input plus output.
//! No `unsafe`, no recursion.

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum InflateError {
    Header,
    Dictionary,
    BlockType,
    Truncated,
    StoredLength,
    BadCode,
    BadDistance,
    TooLong,
    Checksum,
    Trailing,
}

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    buf: u64,
    n: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, k: u32) -> Result<(), InflateError> {
        while self.n < k {
            let b = *self.d.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.buf |= (b as u64) << self.n;
            self.n += 8;
        }
        Ok(())
    }
    fn get(&mut self, k: u32) -> Result<u32, InflateError> {
        if k == 0 {
            return Ok(0);
        }
        self.need(k)?;
        let v = (self.buf & ((1u64 << k) - 1)) as u32;
        self.buf >>= k;
        self.n -= k;
        Ok(v)
    }
}

/// Canonical Huffman decoding table (counts per length plus symbols sorted by code), as in zlib's `puff.c`.
struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huff {
    /// `lens[i]` is the code length of symbol i (0 = unused). `allow_incomplete`: one-code trees (distance only).
    fn new(lens: &[u8], allow_incomplete: bool) -> Result<Huff, InflateError> {
        let mut count = [0u16; 16];
        for &l in lens {
            count[l as usize] += 1;
        }
        let used = lens.len() - count[0] as usize;
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return Err(InflateError::BadCode); // over-subscribed
            }
        }
        if left > 0 && !(allow_incomplete && (used <= 1)) && used != 0 {
            return Err(InflateError::BadCode); // incomplete
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; used.max(1)];
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                symbol[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huff { count, symbol })
    }

    fn decode(&self, b: &mut Bits) -> Result<u16, InflateError> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.get(1)? as i32;
            let cnt = self.count[len] as i32;
            if code - cnt < first {
                return Ok(self.symbol[(index + (code - first)) as usize]);
            }
            index += cnt;
            first += cnt;
            first <<= 1;
            code <<= 1;
        }
        Err(InflateError::BadCode)
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

pub(super) fn adler32(d: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in d.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

fn codes(b: &mut Bits, out: &mut Vec<u8>, max_out: usize, lit: &Huff, dist: &Huff) -> Result<(), InflateError> {
    loop {
        let sym = lit.decode(b)? as usize;
        if sym < 256 {
            if out.len() >= max_out {
                return Err(InflateError::TooLong);
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let s = sym - 257;
            if s >= 29 {
                return Err(InflateError::BadCode);
            }
            let len = LBASE[s] as usize + b.get(LEXT[s] as u32)? as usize;
            let ds = dist.decode(b)? as usize;
            if ds >= 30 {
                return Err(InflateError::BadCode);
            }
            let d = DBASE[ds] as usize + b.get(DEXT[ds] as u32)? as usize;
            if d > out.len() {
                return Err(InflateError::BadDistance);
            }
            if len > max_out - out.len() {
                return Err(InflateError::TooLong);
            }
            let start = out.len() - d;
            for i in 0..len {
                let c = out[start + i];
                out.push(c);
            }
        }
    }
}

fn fixed_tables() -> Result<(Huff, Huff), InflateError> {
    let mut l = [0u8; 288];
    for (i, v) in l.iter_mut().enumerate() {
        *v = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Ok((Huff::new(&l, false)?, Huff::new(&[5u8; 32], false)?))
}

fn dynamic_tables(b: &mut Bits) -> Result<(Huff, Huff), InflateError> {
    let nlen = b.get(5)? as usize + 257;
    let ndist = b.get(5)? as usize + 1;
    let ncode = b.get(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(InflateError::BadCode);
    }
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut cl = [0u8; 19];
    for &o in ORDER.iter().take(ncode) {
        cl[o] = b.get(3)? as u8;
    }
    let clh = Huff::new(&cl, false)?;
    let mut lens = [0u8; 316];
    let mut i = 0;
    while i < nlen + ndist {
        let sym = clh.decode(b)?;
        if sym < 16 {
            lens[i] = sym as u8;
            i += 1;
        } else {
            let (prev, rep) = match sym {
                16 => {
                    if i == 0 {
                        return Err(InflateError::BadCode);
                    }
                    (lens[i - 1], 3 + b.get(2)? as usize)
                }
                17 => (0, 3 + b.get(3)? as usize),
                _ => (0, 11 + b.get(7)? as usize),
            };
            if i + rep > nlen + ndist {
                return Err(InflateError::BadCode);
            }
            for _ in 0..rep {
                lens[i] = prev;
                i += 1;
            }
        }
    }
    if lens[256] == 0 {
        return Err(InflateError::BadCode); // no end-of-block code
    }
    Ok((Huff::new(&lens[..nlen], false)?, Huff::new(&lens[nlen..nlen + ndist], true)?))
}

/// Decompress a complete zlib stream. The result is at most `max_out` bytes; anything else is an error.
pub fn inflate_zlib(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() < 6 {
        return Err(InflateError::Truncated);
    }
    let (cmf, flg) = (input[0], input[1]);
    if cmf & 0x0f != 8 || cmf >> 4 > 7 || ((cmf as u16) << 8 | flg as u16) % 31 != 0 {
        return Err(InflateError::Header);
    }
    if flg & 0x20 != 0 {
        return Err(InflateError::Dictionary);
    }
    let mut b = Bits { d: &input[2..], pos: 0, buf: 0, n: 0 };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = b.get(1)?;
        match b.get(2)? {
            0 => {
                b.buf = 0; // drop the rest of the current byte (bytes are never read ahead past what is needed)
                b.n = 0;
                let len = b.get(16)?;
                let nlen = b.get(16)?;
                if len != (!nlen & 0xffff) {
                    return Err(InflateError::StoredLength);
                }
                let len = len as usize;
                let end = b.pos.checked_add(len).ok_or(InflateError::Truncated)?;
                if end > b.d.len() {
                    return Err(InflateError::Truncated);
                }
                if len > max_out - out.len() {
                    return Err(InflateError::TooLong);
                }
                out.extend_from_slice(&b.d[b.pos..end]);
                b.pos = end;
            }
            1 => {
                let (l, d) = fixed_tables()?;
                codes(&mut b, &mut out, max_out, &l, &d)?;
            }
            2 => {
                let (l, d) = dynamic_tables(&mut b)?;
                codes(&mut b, &mut out, max_out, &l, &d)?;
            }
            _ => return Err(InflateError::BlockType),
        }
        if last == 1 {
            break;
        }
    }
    // the bit reader reads whole bytes only when it needs them, so the Adler-32 starts at `pos` after dropping partial bits
    let rest = &b.d[b.pos..];
    if rest.len() < 4 {
        return Err(InflateError::Truncated);
    }
    if rest.len() > 4 {
        return Err(InflateError::Trailing);
    }
    let want = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    if want != adler32(&out) {
        return Err(InflateError::Checksum);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &[u8] = &[0x78,0xda,0x03,0x00,0x00,0x00,0x00,0x01];
    const FIXED: &[u8] = &[0x78,0x01,0x2b,0xc9,0x48,0x55,0x28,0x2c,0xcd,0x4c,0xce,0x56,0x48,0x2a,0xca,0x2f,0xcf,0x53,0x48,0xcb,0xaf,0x50,0xc8,0x2a,0xcd,0x2d,0x28,0x56,0xc8,0x2f,0x4b,0x2d,0x52,0x28,0x01,0x4a,0xe7,0x24,0x56,0x55,0x2a,0xa4,0xe4,0xa7,0x5b,0x83,0x79,0xe8,0x8a,0x13,0xd3,0x13,0x33,0xf3,0x00,0x93,0x82,0x19,0xa8];
    const DYN: &[u8] = &[0x78,0xda,0x4b,0xcc,0x48,0xc9,0x4e,0x4f,0xce,0x4a,0x4b,0xca,0x4c,0x4d,0x1c,0x65,0x8e,0x32,0xa9,0xc5,0x04,0x00,0xae,0xa8,0xef,0x0f];
    const STORED: &[u8] = &[0x78,0x01,0x01,0x07,0x00,0xf8,0xff,0x73,0x74,0x6f,0x72,0x65,0x64,0x21,0x0b,0xef,0x02,0xb3];
    const ZEROS: &[u8] = &[0x78,0xda,0xed,0xc1,0x31,0x01,0x00,0x00,0x00,0xc2,0xa0,0xf5,0x4f,0x6d,0x0d,0x0f,0xa0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x57,0x03,0x86,0xaf,0x00,0x01]; // 100000 zero bytes in 120 compressed bytes
    const TXT: &[u8] = b"the quick brown fox jumps over the lazy dog; the quick brown fox again";

    #[test]
    fn known_streams_from_cpython_zlib() {
        assert_eq!(inflate_zlib(EMPTY, 0).unwrap(), b"");
        assert_eq!(inflate_zlib(FIXED, 1000).unwrap(), TXT);
        let d: Vec<u8> = (0..600).map(|i| ((i * 7) % 11 + 97) as u8).collect();
        assert_eq!(inflate_zlib(DYN, 600).unwrap(), d);
        assert_eq!(inflate_zlib(STORED, 7).unwrap(), b"stored!");
        assert_eq!(inflate_zlib(ZEROS, 100000).unwrap(), vec![0u8; 100000]);
    }

    #[test]
    fn the_output_limit_is_exact_and_stops_a_bomb() {
        assert_eq!(inflate_zlib(ZEROS, 99999), Err(InflateError::TooLong));
        assert_eq!(inflate_zlib(ZEROS, 1000), Err(InflateError::TooLong));
        assert_eq!(inflate_zlib(ZEROS, 0), Err(InflateError::TooLong));
        assert_eq!(inflate_zlib(STORED, 6), Err(InflateError::TooLong));
        assert_eq!(inflate_zlib(FIXED, TXT.len() - 1), Err(InflateError::TooLong));
        assert!(inflate_zlib(FIXED, TXT.len()).is_ok());
    }

    #[test]
    fn damaged_and_unsupported_streams_are_refused() {
        // header
        let mut s = FIXED.to_vec();
        s[0] = 0x79; // CM 9
        assert_eq!(inflate_zlib(&s, 1000), Err(InflateError::Header));
        let mut s = FIXED.to_vec();
        s[1] ^= 1; // FCHECK
        assert_eq!(inflate_zlib(&s, 1000), Err(InflateError::Header));
        // preset dictionary: header 78 BB (FDICT set, valid FCHECK) is refused
        let mut s = vec![0x78, 0xbb, 0, 0, 0, 0];
        s.extend_from_slice(&FIXED[2..]);
        assert_eq!(inflate_zlib(&s, 1000), Err(InflateError::Dictionary));
        // checksum, trailing, truncation
        let mut s = FIXED.to_vec();
        *s.last_mut().unwrap() ^= 1;
        assert_eq!(inflate_zlib(&s, 1000), Err(InflateError::Checksum));
        let mut s = FIXED.to_vec();
        s.push(0);
        assert_eq!(inflate_zlib(&s, 1000), Err(InflateError::Trailing));
        for n in 0..FIXED.len() {
            assert!(inflate_zlib(&FIXED[..n], 1000).is_err(), "prefix {n}");
        }
        // reserved block type 3 (BFINAL=1, BTYPE=11)
        assert_eq!(inflate_zlib(&[0x78, 0x9c, 0x07, 0, 0, 0, 1], 10), Err(InflateError::BlockType));
        // stored block with a wrong complement
        assert_eq!(inflate_zlib(&[0x78, 0x9c, 0x01, 1, 0, 0, 0, 65, 0, 0, 0, 0], 10), Err(InflateError::StoredLength));
        // a distance that points before the start of the output: fixed block, literal-less match
        // BFINAL=1 BTYPE=01, symbol 257 (len 3) = 0000001, distance code 0 = 00000
        let bits: [u8; 4] = [0b0000_0011, 0b0000_0010, 0, 0];
        let mut s = vec![0x78, 0x9c];
        s.extend_from_slice(&bits);
        s.extend_from_slice(&[0, 0, 0, 1]);
        assert_eq!(inflate_zlib(&s, 10), Err(InflateError::BadDistance));
    }

    #[test]
    fn every_single_bit_flip_is_either_refused_or_never_exceeds_the_limit() {
        for src in [FIXED, DYN, STORED] {
            for i in 0..src.len() * 8 {
                let mut s = src.to_vec();
                s[i / 8] ^= 1 << (i % 8);
                if let Ok(v) = inflate_zlib(&s, 700) {
                    assert!(v.len() <= 700);
                }
            }
        }
    }

    #[test]
    fn adler32_known_value() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(adler32(b""), 1);
    }
}
