//! TLS 1.2 (RFC 5246) building blocks, restricted to the secure subset FerroTLS accepts: ECDHE key exchange with an
//! AEAD cipher suite, the Extended Master Secret (RFC 7627) and no renegotiation. Static-RSA key exchange, CBC/MAC
//! suites, RC4, 3DES, compression and TLS 1.0/1.1/SSL are not implemented and cannot be negotiated.
//!
//! This file holds the PRF, the key block, Finished verify_data and the TLS 1.2 AEAD record layer. The handshake
//! messages and flows are built on top of it in `conn`.

use super::aead::{Aead, AeadError, Alg};
use super::hashalg::{Hmac, HashAlg, Secret};
use super::record::{ContentType, RecordError, HEADER_LEN, MAX_PLAINTEXT};
use super::util::zeroize;

/// Largest legal TLS 1.2 record body (RFC 5246 section 6.2.3): 2^14 plus at most 2048 bytes of expansion.
pub const MAX_CIPHERTEXT12: usize = (1 << 14) + 2048;
const GCM_EXPLICIT: usize = 8;

/// How the server proves its identity in ServerKeyExchange: the certificate key type fixes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Ecdsa,
    Rsa,
}

/// A TLS 1.2 cipher suite of the accepted subset (ECDHE + AEAD only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite12 {
    pub code: u16,
    pub alg: Alg,
    pub auth: Auth,
}

pub const SUITES12: [Suite12; 10] = [
    Suite12 { code: 0xcca9, alg: Alg::ChaCha20Poly1305, auth: Auth::Ecdsa },
    Suite12 { code: 0xc02c, alg: Alg::Aes256Gcm, auth: Auth::Ecdsa },
    Suite12 { code: 0xc02b, alg: Alg::Aes128Gcm, auth: Auth::Ecdsa },
    Suite12 { code: 0xcca8, alg: Alg::ChaCha20Poly1305, auth: Auth::Rsa },
    Suite12 { code: 0xc030, alg: Alg::Aes256Gcm, auth: Auth::Rsa },
    Suite12 { code: 0xc02f, alg: Alg::Aes128Gcm, auth: Auth::Rsa },
    // RFC 7251, ECDSA only, opt-in: only offered/accepted when the CCM algorithm is in the configured suite list
    Suite12 { code: 0xc0ac, alg: Alg::Aes128Ccm, auth: Auth::Ecdsa },
    Suite12 { code: 0xc0ae, alg: Alg::Aes128Ccm8, auth: Auth::Ecdsa },
    Suite12 { code: 0xc0ad, alg: Alg::Aes256Ccm, auth: Auth::Ecdsa },
    Suite12 { code: 0xc0af, alg: Alg::Aes256Ccm8, auth: Auth::Ecdsa },
];

pub fn suite12(code: u16) -> Option<Suite12> {
    SUITES12.iter().copied().find(|s| s.code == code)
}

impl Suite12 {
    /// The PRF hash is the suite's hash: SHA-384 for the `*_SHA384` suites, SHA-256 otherwise.
    pub fn hash(self) -> HashAlg {
        self.alg.hash()
    }
    fn fixed_iv_len(self) -> usize {
        match self.alg {
            Alg::ChaCha20Poly1305 => 12,
            _ => 4,
        }
    }
}

/// TLS 1.2 PRF (RFC 5246 section 5): P_hash(secret, label || seed), `out` filled completely.
pub fn prf(hash: HashAlg, secret: &[u8], label: &str, seed: &[u8], out: &mut [u8]) {
    let mut ls = Vec::with_capacity(label.len() + seed.len());
    ls.extend_from_slice(label.as_bytes());
    ls.extend_from_slice(seed);
    let mut a = {
        let mut m = Hmac::new(hash, secret);
        m.update(&ls);
        m.finalize()
    };
    let mut off = 0;
    while off < out.len() {
        let mut m = Hmac::new(hash, secret);
        m.update(a.as_slice());
        m.update(&ls);
        let block = m.finalize();
        let n = block.len().min(out.len() - off);
        out[off..off + n].copy_from_slice(&block.as_slice()[..n]);
        off += n;
        let mut m = Hmac::new(hash, secret);
        m.update(a.as_slice());
        a = m.finalize();
    }
    zeroize(&mut ls);
}

/// Extended master secret (RFC 7627): PRF(pms, "extended master secret", session_hash)[0..48], where `session_hash`
/// is the transcript hash up to and including ClientKeyExchange.
pub fn extended_master_secret(hash: HashAlg, pms: &[u8], session_hash: &[u8]) -> Secret {
    let mut ms = Secret::zeros(48);
    prf(hash, pms, "extended master secret", session_hash, ms.as_mut_slice());
    ms
}

/// The legacy master secret (RFC 5246 section 8.1): PRF(pms, "master secret", client_random + server_random)[0..48].
/// Only for the opt-in connections with a peer that has no extended_master_secret; it is what RFC 7627 was written to replace.
pub fn legacy_master_secret(hash: HashAlg, pms: &[u8], client_random: &[u8; 32], server_random: &[u8; 32]) -> Secret {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(client_random);
    seed[32..].copy_from_slice(server_random);
    let mut ms = Secret::zeros(48);
    prf(hash, pms, "master secret", &seed, ms.as_mut_slice());
    ms
}

/// Finished verify_data (RFC 5246 section 7.4.9): PRF(master, label, Hash(handshake))[0..12].
pub fn verify_data(hash: HashAlg, master: &[u8], client: bool, transcript_hash: &[u8]) -> [u8; 12] {
    let label = if client { "client finished" } else { "server finished" };
    let mut out = [0u8; 12];
    prf(hash, master, label, transcript_hash, &mut out);
    super::ctmark::public(&out); // the Finished message goes on the wire
    out
}

/// Traffic keys of one direction.
pub struct Keys12 {
    pub alg: Alg,
    pub key: [u8; 32],
    /// 4-byte implicit salt for GCM, the full 12-byte IV for ChaCha20-Poly1305.
    pub iv: [u8; 12],
}

impl Drop for Keys12 {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.iv);
    }
}

/// Expands the master secret into (client_write, server_write) keys (RFC 5246 section 6.3). No MAC keys (AEAD).
pub fn key_block(suite: Suite12, master: &[u8], client_random: &[u8; 32], server_random: &[u8; 32]) -> (Keys12, Keys12) {
    let kl = suite.alg.key_len();
    let il = suite.fixed_iv_len();
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(server_random); // note the order: server_random first
    seed[32..].copy_from_slice(client_random);
    let mut block = vec![0u8; 2 * kl + 2 * il];
    prf(suite.hash(), master, "key expansion", &seed, &mut block);
    let mk = |k: &[u8], i: &[u8]| {
        let mut keys = Keys12 { alg: suite.alg, key: [0; 32], iv: [0; 12] };
        keys.key[..k.len()].copy_from_slice(k);
        keys.iv[..i.len()].copy_from_slice(i);
        keys
    };
    let c = mk(&block[..kl], &block[2 * kl..2 * kl + il]);
    let s = mk(&block[kl..2 * kl], &block[2 * kl + il..]);
    zeroize(&mut block);
    (c, s)
}

fn gcm_like(alg: Alg) -> bool {
    alg != Alg::ChaCha20Poly1305
}

fn aad(seq: u64, ty: u8, plain_len: usize) -> [u8; 13] {
    let mut a = [0u8; 13];
    a[..8].copy_from_slice(&seq.to_be_bytes());
    a[8] = ty;
    a[9] = 3;
    a[10] = 3;
    a[11..].copy_from_slice(&(plain_len as u16).to_be_bytes());
    a
}

fn chacha_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

/// Sending direction of a protected TLS 1.2 connection. The GCM explicit nonce is the sequence number, so a nonce
/// can never repeat under one key.
pub struct Sealer12 {
    aead: Aead,
    iv: [u8; 12],
    seq: u64,
    gcm: bool,
}

impl Drop for Sealer12 {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl Sealer12 {
    pub fn new(k: &Keys12) -> Self {
        Sealer12 { aead: Aead::new(k.alg, &k.key), iv: k.iv, seq: 0, gcm: gcm_like(k.alg) }
    }
    pub fn sequence(&self) -> u64 {
        self.seq
    }
    pub fn seal(&mut self, ty: ContentType, data: &[u8]) -> Result<Vec<u8>, RecordError> {
        if data.len() > MAX_PLAINTEXT {
            return Err(RecordError::TooLarge);
        }
        if self.seq == u64::MAX {
            return Err(RecordError::SequenceExhausted);
        }
        let a = aad(self.seq, ty as u8, data.len());
        let nonce = if self.gcm {
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.iv[..4]);
            n[4..].copy_from_slice(&self.seq.to_be_bytes());
            n
        } else {
            chacha_nonce(&self.iv, self.seq)
        };
        let ct = self.aead.seal(&nonce, &a, data).map_err(|_| RecordError::TooLarge)?;
        let body_len = ct.len() + if self.gcm { GCM_EXPLICIT } else { 0 };
        let mut rec = Vec::with_capacity(HEADER_LEN + body_len);
        rec.extend_from_slice(&[ty as u8, 3, 3]);
        rec.extend_from_slice(&(body_len as u16).to_be_bytes());
        if self.gcm {
            rec.extend_from_slice(&self.seq.to_be_bytes());
        }
        rec.extend_from_slice(&ct);
        self.seq += 1;
        Ok(rec)
    }
}

/// Receiving direction. The sequence number advances only when a record authenticates.
pub struct Opener12 {
    aead: Aead,
    iv: [u8; 12],
    seq: u64,
    gcm: bool,
}

impl Drop for Opener12 {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl Opener12 {
    pub fn new(k: &Keys12) -> Self {
        Opener12 { aead: Aead::new(k.alg, &k.key), iv: k.iv, seq: 0, gcm: gcm_like(k.alg) }
    }
    pub fn sequence(&self) -> u64 {
        self.seq
    }
    /// `hdr` are the 5 header bytes as received; `body` the record body.
    pub fn open(&mut self, hdr: &[u8; HEADER_LEN], body: &[u8]) -> Result<(ContentType, Vec<u8>), RecordError> {
        let ty = ContentType::from_u8(hdr[0]).ok_or(RecordError::BadHeader)?;
        if hdr[1] != 3 || hdr[2] != 3 {
            return Err(RecordError::BadHeader);
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len != body.len() || len > MAX_CIPHERTEXT12 {
            return Err(RecordError::Overflow);
        }
        if self.seq == u64::MAX {
            return Err(RecordError::SequenceExhausted);
        }
        let tag = self.aead.tag_len();
        let overhead = tag + if self.gcm { GCM_EXPLICIT } else { 0 };
        if body.len() < overhead {
            return Err(RecordError::BadMac);
        }
        let (nonce, ct): ([u8; 12], &[u8]) = if self.gcm {
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.iv[..4]);
            n[4..].copy_from_slice(&body[..GCM_EXPLICIT]);
            (n, &body[GCM_EXPLICIT..])
        } else {
            (chacha_nonce(&self.iv, self.seq), body)
        };
        let plain_len = ct.len() - tag;
        if plain_len > MAX_PLAINTEXT {
            return Err(RecordError::Overflow);
        }
        let a = aad(self.seq, ty as u8, plain_len);
        let pt = self.aead.open(&nonce, &a, ct).map_err(|e| match e {
            AeadError::TooShort | AeadError::Auth | AeadError::TooLong => RecordError::BadMac,
        })?;
        self.seq += 1;
        Ok((ty, pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::util::{hex, unhex};

    #[test]
    fn legacy_master_secret_matches_an_independent_prf() {
        // expected value computed with a separate HMAC-SHA256 implementation of the RFC 5246 PRF (Python hmac/hashlib)
        let ms = legacy_master_secret(HashAlg::Sha256, &(0..32).collect::<Vec<u8>>(), &[1; 32], &[2; 32]);
        assert_eq!(hex(ms.as_slice()), "736bbd660032dbca6b2461a1488a84331d57e10b6edb8176b521be9dc3a065fe33d158efe3fd1b46881629e650130686");
        // and it differs from the extended one for the same inputs
        let ems = extended_master_secret(HashAlg::Sha256, &(0..32).collect::<Vec<u8>>(), &[0; 32]);
        assert_ne!(ms.as_slice(), ems.as_slice());
    }

    #[test]
    fn prf_sha256_public_vector() {
        let secret = unhex("9bbe436ba940f017b17652849a71db35").unwrap();
        let seed = unhex("a0ba9f936cda311827a6f796ffd5198c").unwrap();
        let mut out = [0u8; 100];
        prf(HashAlg::Sha256, &secret, "test label", &seed, &mut out);
        assert_eq!(hex(&out), "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66");
    }

    #[test]
    fn prf_sha384_reference() {
        // reference computed independently with Python hmac/hashlib
        let secret: Vec<u8> = (0..48).collect();
        let seed: Vec<u8> = (0..64).collect();
        let mut out = [0u8; 104];
        prf(HashAlg::Sha384, &secret, "key expansion", &seed, &mut out);
        assert_eq!(hex(&out), "724152abe2fd4f3af374fb9420892f7f596f6d7ca573a31a50fb435dfd0c431ed62e5d92aa135958dbf9035cf97c343bcdf6f744378ff8bd58030551645fe8cabcfa300b6c3ba5e6cbe2718d56ee796eb18a5cd89c1f9873e2fc2eacf024b93dc650ed911ab6e913");
    }

    #[test]
    fn gcm_record_reference() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate().take(16) {
            *b = i as u8;
        }
        let mut iv = [0u8; 12];
        iv[..4].copy_from_slice(&[0xa0, 0xa1, 0xa2, 0xa3]);
        let k = Keys12 { alg: Alg::Aes128Gcm, key, iv };
        let mut s = Sealer12::new(&k);
        for _ in 0..5 {
            s.seal(ContentType::Handshake, b"x").unwrap();
        }
        let rec = s.seal(ContentType::ApplicationData, b"hello tls12 record").unwrap();
        assert_eq!(&rec[..5], &[23, 3, 3, 0, 42]);
        assert_eq!(hex(&rec[5..]), "0000000000000005b97bffd249ff318af967dce4402bffa5a9c98351bede018878ea3845b2eddadf585e");
    }

    #[test]
    fn chacha_record_reference() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut iv = [0u8; 12];
        for (i, b) in iv.iter_mut().enumerate() {
            *b = 0x40 + i as u8;
        }
        let k = Keys12 { alg: Alg::ChaCha20Poly1305, key, iv };
        let mut s = Sealer12::new(&k);
        for _ in 0..5 {
            s.seal(ContentType::Handshake, b"x").unwrap();
        }
        let rec = s.seal(ContentType::ApplicationData, b"hello tls12 record").unwrap();
        assert_eq!(hex(&rec[5..]), "2d41a6c87806d6c304b69141e962c0ca360524bed73508ff4876cfd19b00fcf40ac7");
    }

    fn pair(alg: Alg) -> (Sealer12, Opener12) {
        let k = Keys12 { alg, key: [7; 32], iv: [9; 12] };
        (Sealer12::new(&k), Opener12::new(&k))
    }

    #[test]
    fn round_trip_and_tamper_all_suites() {
        for alg in [Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::ChaCha20Poly1305] {
            let (mut s, mut o) = pair(alg);
            for n in [0usize, 1, 100, MAX_PLAINTEXT] {
                let data = vec![0x5a; n];
                let rec = s.seal(ContentType::ApplicationData, &data).unwrap();
                let hdr: [u8; 5] = rec[..5].try_into().unwrap();
                let (ty, pt) = o.open(&hdr, &rec[5..]).unwrap();
                assert_eq!((ty, pt), (ContentType::ApplicationData, data));
            }
            let rec = s.seal(ContentType::ApplicationData, b"abc").unwrap();
            let hdr: [u8; 5] = rec[..5].try_into().unwrap();
            // any flipped bit fails and does not advance the sequence
            let before = o.sequence();
            for i in 5..rec.len() {
                let mut bad = rec.clone();
                bad[i] ^= 1;
                assert!(o.open(&hdr, &bad[5..]).is_err());
            }
            // the content type is authenticated
            let mut h2 = hdr;
            h2[0] = 21;
            assert!(o.open(&h2, &rec[5..]).is_err());
            assert_eq!(o.sequence(), before);
            assert!(o.open(&hdr, &rec[5..]).is_ok());
            // replay (same record again) fails: sequence moved on
            assert!(o.open(&hdr, &rec[5..]).is_err());
        }
    }

    #[test]
    fn rejects_short_and_oversize_bodies() {
        let (_, mut o) = pair(Alg::Aes128Gcm);
        let h = |l: usize| [23, 3, 3, (l >> 8) as u8, l as u8];
        assert!(o.open(&h(10), &[0; 10]).is_err());
        assert!(o.open(&h(23), &[0; 23]).is_err());
        let big = vec![0; MAX_CIPHERTEXT12 + 1];
        assert!(matches!(o.open(&h(big.len()), &big), Err(RecordError::Overflow)));
        // wrong version
        assert!(matches!(o.open(&[23, 3, 1, 0, 30], &[0; 30]), Err(RecordError::BadHeader)));
    }

    #[test]
    fn key_block_split_and_order() {
        let suite = suite12(0xc02f).unwrap();
        let master = [3u8; 48];
        let (c, s) = key_block(suite, &master, &[1; 32], &[2; 32]);
        assert_ne!(c.key[..16], s.key[..16]);
        let mut seed = [2u8; 64];
        seed[32..].fill(1);
        let mut blk = [0u8; 40];
        prf(HashAlg::Sha256, &master, "key expansion", &seed, &mut blk);
        assert_eq!(c.key[..16], blk[..16]);
        assert_eq!(s.key[..16], blk[16..32]);
        assert_eq!(c.iv[..4], blk[32..36]);
        assert_eq!(s.iv[..4], blk[36..40]);
    }

    #[test]
    fn only_secure_suites_exist() {
        for s in SUITES12 {
            assert!(matches!(s.code, 0xc02b | 0xc02c | 0xc02f | 0xc030 | 0xcca8 | 0xcca9 | 0xc0ac | 0xc0ae | 0xc0ad | 0xc0af));
        }
        // static RSA, CBC, RC4, 3DES, NULL, export suites are unknown
        for code in [0x002f, 0x0035, 0x003c, 0x009c, 0xc013, 0xc014, 0x000a, 0x0005, 0x0000, 0xc009] {
            assert!(suite12(code).is_none(), "{code:#x}");
        }
    }
}

/// Codes of the TLS 1.2 suites matching the AEADs in `algs`, in that preference order (ECDSA before RSA per AEAD).
pub fn offered_codes(algs: &[Alg]) -> Vec<u16> {
    let mut v = Vec::new();
    for a in algs {
        for s in SUITES12 {
            if s.alg == *a {
                v.push(s.code);
            }
        }
    }
    v
}
