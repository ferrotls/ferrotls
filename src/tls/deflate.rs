//! A small zlib/DEFLATE compressor (RFC 1950/1951) for RFC 8879 certificate compression: greedy LZ77 over a 32 KiB window
//! with a hash of three bytes, one block, fixed or dynamic Huffman (whichever is smaller). It is not zlib: the output is typically 10 to 20 percent larger
//! than `zlib -9`, which is fine for a certificate chain. Deterministic, no `unsafe`, time linear in the input
//! (bounded chain length).

use super::inflate::adler32;

struct W {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl W {
    fn bits(&mut self, v: u32, k: u32) {
        self.acc |= (v as u64) << self.n;
        self.n += k;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }
    /// Huffman codes are sent most significant bit first.
    fn code(&mut self, code: u32, len: u32) {
        let mut r = 0;
        for i in 0..len {
            r |= ((code >> i) & 1) << (len - 1 - i);
        }
        self.bits(r, len);
    }
    fn lit(&mut self, s: u32) {
        match s {
            0..=143 => self.code(0x30 + s, 8),
            144..=255 => self.code(0x190 + (s - 144), 9),
            256..=279 => self.code(s - 256, 7),
            _ => self.code(0xc0 + (s - 280), 8),
        }
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

const WINDOW: usize = 32768;
const HASH_BITS: u32 = 15;
const MAX_CHAIN: usize = 64;

fn hash3(d: &[u8], i: usize) -> usize {
    let v = (d[i] as u32) << 16 | (d[i + 1] as u32) << 8 | d[i + 2] as u32;
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

/// One LZ77 token: a literal byte, or a match (length 3..=258, distance 1..=32768).
#[derive(Clone, Copy)]
enum Tok {
    Lit(u8),
    Match(u16, u16),
}

fn tokenize(data: &[u8]) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];
    let mut i = 0;
    while i < data.len() {
        let (mut best_len, mut best_dist) = (0usize, 0usize);
        if i + 3 <= data.len() {
            let h = hash3(data, i);
            let mut cand = head[h];
            let mut chain = 0;
            while cand != usize::MAX && i - cand <= WINDOW && chain < MAX_CHAIN {
                let maxl = (data.len() - i).min(258);
                let mut l = 0;
                while l < maxl && data[cand + l] == data[i + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = i - cand;
                    if l == maxl {
                        break;
                    }
                }
                cand = prev[cand];
                chain += 1;
            }
        }
        let step = if best_len >= 3 {
            toks.push(Tok::Match(best_len as u16, best_dist as u16));
            best_len
        } else {
            toks.push(Tok::Lit(data[i]));
            1
        };
        for j in i..i + step {
            if j + 3 <= data.len() {
                let h = hash3(data, j);
                prev[j] = head[h];
                head[h] = j;
            }
        }
        i += step;
    }
    toks
}

fn len_sym(len: usize) -> usize {
    LBASE.iter().rposition(|b| (*b as usize) <= len).unwrap_or(0)
}

fn dist_sym(dist: usize) -> usize {
    DBASE.iter().rposition(|b| (*b as usize) <= dist).unwrap_or(0)
}

/// Huffman code lengths for `freq`, none longer than `limit`. Symbols with frequency 0 get length 0. The frequencies
/// are halved (never to 0) and the tree rebuilt until the limit holds. Deterministic.
fn code_lengths(freq: &[u32], limit: u8) -> Vec<u8> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    let mut f = freq.to_vec();
    loop {
        let used: Vec<usize> = (0..f.len()).filter(|&i| f[i] > 0).collect();
        let mut lens = vec![0u8; f.len()];
        if used.len() == 1 {
            lens[used[0]] = 1;
            return lens;
        }
        // nodes: (parent index or usize::MAX); leaves are 0..used.len()
        let mut parent: Vec<usize> = vec![usize::MAX; used.len()];
        let mut heap: BinaryHeap<Reverse<(u64, usize)>> = used.iter().enumerate().map(|(k, &i)| Reverse((f[i] as u64, k))).collect();
        while heap.len() > 1 {
            let Reverse((w1, a)) = heap.pop().unwrap();
            let Reverse((w2, b)) = heap.pop().unwrap();
            let n = parent.len();
            parent.push(usize::MAX);
            parent[a] = n;
            parent[b] = n;
            heap.push(Reverse((w1 + w2, n)));
        }
        let mut ok = true;
        for (k, &i) in used.iter().enumerate() {
            let (mut d, mut x) = (0u32, k);
            while parent[x] != usize::MAX {
                x = parent[x];
                d += 1;
            }
            if d > limit as u32 {
                ok = false;
            }
            lens[i] = d.min(255) as u8;
        }
        if ok {
            return lens;
        }
        for v in f.iter_mut() {
            if *v > 0 {
                *v = (*v + 1) / 2;
            }
        }
    }
}

/// Canonical codes (RFC 1951 3.2.2) for the given lengths.
fn canonical(lens: &[u8]) -> Vec<u32> {
    let mut count = [0u32; 16];
    for &l in lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0;
    for b in 1..16 {
        code = (code + count[b - 1]) << 1;
        next[b] = code;
    }
    lens.iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[l as usize];
                next[l as usize] += 1;
                c
            }
        })
        .collect()
}

const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// Run-length coding of the code lengths (symbols 16, 17, 18 as in RFC 1951 3.2.7): (symbol, extra bits value).
fn rle_lengths(l: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < l.len() {
        let v = l[i];
        let mut run = 1;
        while i + run < l.len() && l[i + run] == v {
            run += 1;
        }
        let mut left = run;
        if v == 0 {
            while left >= 11 {
                let n = left.min(138);
                out.push((18, (n - 11) as u8));
                left -= n;
            }
            if left >= 3 {
                out.push((17, (left - 3) as u8));
                left = 0;
            }
        } else if left >= 4 {
            out.push((v, 0));
            left -= 1;
            while left >= 3 {
                let n = left.min(6);
                out.push((16, (n - 3) as u8));
                left -= n;
            }
        }
        for _ in 0..left {
            out.push((v, 0));
        }
        i += run;
    }
    out
}

/// Deflate body (one final block) in either fixed or dynamic Huffman form.
fn block(toks: &[Tok], dynamic: bool) -> Vec<u8> {
    let mut w = W { out: Vec::new(), acc: 0, n: 0 };
    w.bits(1, 1); // BFINAL
    if !dynamic {
        w.bits(1, 2);
        for t in toks {
            match *t {
                Tok::Lit(b) => w.lit(b as u32),
                Tok::Match(l, d) => {
                    let ls = len_sym(l as usize);
                    w.lit(257 + ls as u32);
                    w.bits((l - LBASE[ls]) as u32, LEXT[ls] as u32);
                    let ds = dist_sym(d as usize);
                    w.code(ds as u32, 5);
                    w.bits((d - DBASE[ds]) as u32, DEXT[ds] as u32);
                }
            }
        }
        w.lit(256);
    } else {
        w.bits(2, 2);
        let mut lf = vec![0u32; 286];
        let mut df = vec![0u32; 30];
        lf[256] = 1;
        for t in toks {
            match *t {
                Tok::Lit(b) => lf[b as usize] += 1,
                Tok::Match(l, d) => {
                    lf[257 + len_sym(l as usize)] += 1;
                    df[dist_sym(d as usize)] += 1;
                }
            }
        }
        // at least two codes in each alphabet, so that no decoder meets an incomplete one-code tree
        for f in [&mut lf, &mut df] {
            let mut k = 0;
            while f.iter().filter(|&&x| x > 0).count() < 2 {
                if f[k] == 0 {
                    f[k] = 1;
                }
                k += 1;
            }
        }
        let ll = code_lengths(&lf, 15);
        let dl = code_lengths(&df, 15);
        let lc = canonical(&ll);
        let dc = canonical(&dl);
        let hlit = (ll.iter().rposition(|&x| x > 0).unwrap_or(0) + 1).max(257);
        let hdist = (dl.iter().rposition(|&x| x > 0).unwrap_or(0) + 1).max(1);
        let mut all = ll[..hlit].to_vec();
        all.extend_from_slice(&dl[..hdist]);
        let rle = rle_lengths(&all);
        let mut cf = vec![0u32; 19];
        for &(s, _) in &rle {
            cf[s as usize] += 1;
        }
        let cl = code_lengths(&cf, 7);
        let cc = canonical(&cl);
        let hclen = (CL_ORDER.iter().rposition(|&s| cl[s] > 0).unwrap_or(0) + 1).max(4);
        w.bits((hlit - 257) as u32, 5);
        w.bits((hdist - 1) as u32, 5);
        w.bits((hclen - 4) as u32, 4);
        for &s in &CL_ORDER[..hclen] {
            w.bits(cl[s] as u32, 3);
        }
        for &(s, x) in &rle {
            w.code(cc[s as usize], cl[s as usize] as u32);
            match s {
                16 => w.bits(x as u32, 2),
                17 => w.bits(x as u32, 3),
                18 => w.bits(x as u32, 7),
                _ => {}
            }
        }
        for t in toks {
            match *t {
                Tok::Lit(b) => w.code(lc[b as usize], ll[b as usize] as u32),
                Tok::Match(l, d) => {
                    let ls = len_sym(l as usize);
                    w.code(lc[257 + ls], ll[257 + ls] as u32);
                    w.bits((l - LBASE[ls]) as u32, LEXT[ls] as u32);
                    let ds = dist_sym(d as usize);
                    w.code(dc[ds], dl[ds] as u32);
                    w.bits((d - DBASE[ds]) as u32, DEXT[ds] as u32);
                }
            }
        }
        w.code(lc[256], ll[256] as u32);
    }
    if w.n > 0 {
        w.out.push(w.acc as u8);
    }
    w.out
}

/// zlib stream (header, one Huffman block, Adler-32) of `data`: the smaller of a fixed-Huffman and a dynamic-Huffman
/// encoding of the same LZ77 tokens.
pub fn compress_zlib(data: &[u8]) -> Vec<u8> {
    let toks = tokenize(data);
    let fixed = block(&toks, false);
    let dynamic = block(&toks, true);
    let mut out = vec![0x78, 0x9c];
    out.extend_from_slice(if dynamic.len() < fixed.len() { &dynamic } else { &fixed });
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::inflate::inflate_zlib;

    fn rt(d: &[u8]) -> usize {
        let c = compress_zlib(d);
        assert_eq!(inflate_zlib(&c, d.len()).unwrap(), d, "len {}", d.len());
        c.len()
    }

    #[test]
    fn round_trips() {
        rt(b"");
        rt(b"a");
        rt(b"abc");
        rt(&[0u8; 100000]);
        let text: Vec<u8> = (0..20000u32).map(|i| b"the quick brown fox "[(i * 7 % 20) as usize]).collect();
        assert!(rt(&text) < text.len() / 5);
        let mut x = 12345u64;
        let rnd: Vec<u8> = (0..40000)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect();
        assert!(rt(&rnd) < rnd.len() + rnd.len() / 6, "random data grows by at most about 12 percent");
        // a long-distance repeat at exactly the window size and just beyond it
        let mut d = rnd[..2000].to_vec();
        d.extend_from_slice(&rnd[2000..2000 + WINDOW - 2000]);
        d.extend_from_slice(&rnd[..2000]);
        rt(&d);
        d.extend_from_slice(&rnd[..5000]);
        rt(&d);
    }

    #[test]
    fn many_sizes_round_trip() {
        let mut x = 99u64;
        for n in 0..600 {
            let d: Vec<u8> = (0..n)
                .map(|_| {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    b"abcab"[(x >> 60) as usize % 5]
                })
                .collect();
            rt(&d);
        }
    }

    /// Both block forms must decode, whichever one `compress_zlib` would pick.
    #[test]
    fn both_block_forms_round_trip() {
        use crate::tls::inflate::adler32;
        let mut x = 7u64;
        let mut cases: Vec<Vec<u8>> = vec![vec![], vec![0], vec![1, 2, 3], vec![9; 5], vec![0u8; 70000]];
        for n in [10usize, 100, 1000, 5000, 30000] {
            for alpha in [2u64, 5, 40, 256] {
                cases.push(
                    (0..n)
                        .map(|_| {
                            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                            ((x >> 33) % alpha) as u8
                        })
                        .collect(),
                );
            }
        }
        // skewed: mostly one byte, a few others; and every byte value once (all 256 literals plus end of block)
        cases.push((0..20000u32).map(|i| if i % 97 == 0 { (i % 251) as u8 } else { b'a' }).collect());
        cases.push((0..=255u8).collect());
        for d in &cases {
            let toks = tokenize(d);
            for dynamic in [false, true] {
                let mut z = vec![0x78, 0x9c];
                z.extend_from_slice(&block(&toks, dynamic));
                z.extend_from_slice(&adler32(d).to_be_bytes());
                assert_eq!(inflate_zlib(&z, d.len()).unwrap(), *d, "dynamic={} len={}", dynamic, d.len());
            }
        }
    }

    #[test]
    fn dynamic_wins_on_skewed_data() {
        let d: Vec<u8> = (0..30000u32).map(|i| if i % 13 == 0 { (i * 31 % 251) as u8 } else { b'e' }).collect();
        let toks = tokenize(&d);
        assert!(block(&toks, true).len() < block(&toks, false).len());
        assert!(compress_zlib(&d).len() <= block(&toks, false).len() + 6);
    }
}
