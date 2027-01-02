//! TLS 1.3 key schedule (RFC 8446 section 7) for the SHA-256 and SHA-384 cipher suites.
//!
//! Every function takes the suite's `HashAlg`. Only the (EC)DHE path with an optional external PSK input is
//! modelled. `Transcript::restart_for_hello_retry` builds the synthetic `message_hash` transcript (RFC 8446
//! section 4.4.1) that HelloRetryRequest needs.

use super::aead::Alg;
use super::hashalg::{hkdf_expand, hkdf_extract, hmac, HashAlg, Hasher};
pub use super::hashalg::Secret;
use super::util::zeroize;

pub const KEY_LEN: usize = 32; // largest AEAD key (ChaCha20-Poly1305, AES-256-GCM)
pub const IV_LEN: usize = 12;

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    LabelTooLong,
    ContextTooLong,
    OutputTooLong,
    EmptyLabel,
}

/// HKDF-Expand-Label (RFC 8446 section 7.1): the info string is
/// `uint16 length || opaque label<7..255> = "tls13 " + Label || opaque context<0..255>`.
pub fn hkdf_expand_label(
    alg: HashAlg,
    secret: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<(), KeyError> {
    if label.is_empty() {
        return Err(KeyError::EmptyLabel);
    }
    let full = 6 + label.len();
    if full > 255 {
        return Err(KeyError::LabelTooLong);
    }
    if context.len() > 255 {
        return Err(KeyError::ContextTooLong);
    }
    if out.len() > u16::MAX as usize {
        return Err(KeyError::OutputTooLong);
    }
    let mut info = Vec::with_capacity(4 + full + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(alg, secret, &info, out).map_err(|_| KeyError::OutputTooLong)
}

/// Running hash of the handshake messages (`Transcript-Hash`).
///
/// The hash is not known until the server has picked a cipher suite, but the ClientHello is hashed before that, so
/// both candidate hashes run in parallel until `select` keeps one of them.
#[derive(Clone)]
pub struct Transcript {
    h256: Option<Hasher>,
    h384: Option<Hasher>,
    alg: Option<HashAlg>,
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    pub fn new() -> Self {
        Transcript { h256: Some(HashAlg::Sha256.hasher()), h384: Some(HashAlg::Sha384.hasher()), alg: None }
    }
    /// Feed one complete handshake message including its 4-byte header.
    pub fn update(&mut self, msg: &[u8]) {
        if let Some(h) = &mut self.h256 {
            h.update(msg);
        }
        if let Some(h) = &mut self.h384 {
            h.update(msg);
        }
    }
    /// Fix the hash to the negotiated suite's. Selecting again with a different hash is a programming error.
    pub fn select(&mut self, alg: HashAlg) {
        assert!(self.alg.is_none() || self.alg == Some(alg), "transcript hash already selected");
        match alg {
            HashAlg::Sha256 => self.h384 = None,
            HashAlg::Sha384 => self.h256 = None,
            HashAlg::Sha512 => panic!("SHA-512 is not a TLS transcript hash"),
        }
        self.alg = Some(alg);
    }
    /// Hash of everything so far; the transcript can keep growing afterwards. Requires `select` first.
    pub fn hash(&self) -> Secret {
        match (self.alg, &self.h256, &self.h384) {
            (Some(HashAlg::Sha256), Some(h), _) | (Some(HashAlg::Sha384), _, Some(h)) => h.clone().finalize(),
            _ => panic!("transcript hash read before the cipher suite was selected"),
        }
    }
    /// Hash of everything so far followed by `extra`, without adding `extra` (the PSK binder covers a ClientHello
    /// truncated before its binder list, RFC 8446 section 4.2.11.2). Works before `select`, for the hash `alg`.
    pub fn hash_with(&self, alg: HashAlg, extra: &[u8]) -> Secret {
        let h = match alg {
            HashAlg::Sha256 => &self.h256,
            HashAlg::Sha384 => &self.h384,
            HashAlg::Sha512 => panic!("SHA-512 is not a TLS transcript hash"),
        };
        let mut h = h.clone().expect("transcript already narrowed to a different hash");
        h.update(extra);
        h.finalize()
    }
    /// HelloRetryRequest (RFC 8446 section 4.4.1): the first ClientHello is replaced by a synthetic
    /// `message_hash` message holding its hash, computed with the (now known) suite hash. The HelloRetryRequest and
    /// the second ClientHello are then added with `update` as usual.
    pub fn restart_for_hello_retry(&mut self, alg: HashAlg) {
        self.select(alg);
        let ch1 = self.hash();
        self.restart_from_hash(alg, ch1.as_slice());
    }

    /// As `restart_for_hello_retry`, for a server that kept only the hash of the first ClientHello (a stateless cookie carries it).
    pub fn restart_from_hash(&mut self, alg: HashAlg, ch1: &[u8]) {
        self.select(alg);
        let mut synthetic = vec![254u8, 0, 0, ch1.len() as u8];
        synthetic.extend_from_slice(ch1);
        let mut h = alg.hasher();
        h.update(&synthetic);
        match alg {
            HashAlg::Sha256 => self.h256 = Some(h),
            HashAlg::Sha384 => self.h384 = Some(h),
            HashAlg::Sha512 => unreachable!("checked by select"),
        }
    }
}

pub fn empty_hash(alg: HashAlg) -> Secret {
    alg.digest(b"")
}

/// Derive-Secret(Secret, Label, Messages) = HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), Hash.length).
pub fn derive_secret(alg: HashAlg, secret: &Secret, label: &str, transcript_hash: &Secret) -> Secret {
    let mut out = Secret::zeros(alg.len());
    hkdf_expand_label(alg, secret.as_slice(), label, transcript_hash.as_slice(), out.as_mut_slice())
        .expect("fixed, in-range arguments");
    out
}

/// client_early_traffic_secret = Derive-Secret(early_secret, "c e traffic", ClientHello) (RFC 8446 section 7.1).
pub fn client_early_traffic(alg: HashAlg, early: &Secret, th_client_hello: &Secret) -> Secret {
    derive_secret(alg, early, "c e traffic", th_client_hello)
}

pub fn early_secret(alg: HashAlg, psk: Option<&Secret>) -> Secret {
    let zeros = vec![0u8; alg.len()];
    hkdf_extract(alg, &zeros, psk.map(|p| p.as_slice()).unwrap_or(&zeros))
}

pub fn handshake_secret(alg: HashAlg, early: &Secret, ecdhe_shared: &[u8]) -> Secret {
    let salt = derive_secret(alg, early, "derived", &empty_hash(alg));
    hkdf_extract(alg, salt.as_slice(), ecdhe_shared)
}

pub fn master_secret(alg: HashAlg, handshake: &Secret) -> Secret {
    let salt = derive_secret(alg, handshake, "derived", &empty_hash(alg));
    hkdf_extract(alg, salt.as_slice(), &vec![0u8; alg.len()])
}

/// binder_key = Derive-Secret(early_secret, "res binder", ""): the PSK binder is a Finished-style MAC under it.
pub fn binder_key(alg: HashAlg, early: &Secret) -> Secret {
    derive_secret(alg, early, "res binder", &empty_hash(alg))
}

/// The binder key of an external PSK (RFC 8446 section 4.2.11.2): the label is "ext binder", not "res binder".
pub fn binder_key_external(alg: HashAlg, early: &Secret) -> Secret {
    derive_secret(alg, early, "ext binder", &empty_hash(alg))
}

/// resumption_master_secret = Derive-Secret(master, "res master", transcript through the client Finished).
pub fn resumption_master(alg: HashAlg, master: &Secret, th_through_client_finished: &Secret) -> Secret {
    derive_secret(alg, master, "res master", th_through_client_finished)
}

/// The PSK of one ticket: HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length).
pub fn resumption_psk(alg: HashAlg, resumption_master: &Secret, ticket_nonce: &[u8]) -> Secret {
    let mut out = Secret::zeros(alg.len());
    hkdf_expand_label(alg, resumption_master.as_slice(), "resumption", ticket_nonce, out.as_mut_slice())
        .expect("fixed, in-range arguments");
    out
}

/// Record-protection key and static IV derived from a traffic secret (RFC 8446 section 7.3).
pub struct TrafficKeys {
    pub alg: Alg,
    /// Only the first `alg.key_len()` bytes are used.
    pub key: [u8; KEY_LEN],
    pub iv: [u8; IV_LEN],
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.iv);
    }
}

pub fn traffic_keys(secret: &Secret, alg: Alg) -> TrafficKeys {
    let h = alg.hash();
    let mut k = TrafficKeys { alg, key: [0; KEY_LEN], iv: [0; IV_LEN] };
    hkdf_expand_label(h, secret.as_slice(), "key", b"", &mut k.key[..alg.key_len()]).expect("fixed arguments");
    hkdf_expand_label(h, secret.as_slice(), "iv", b"", &mut k.iv).expect("fixed arguments");
    k
}

/// `verify_data` of a Finished message (RFC 8446 section 4.4.4).
pub fn finished_verify_data(alg: HashAlg, base_key: &Secret, transcript_hash: &Secret) -> Secret {
    let mut fk = Secret::zeros(alg.len());
    hkdf_expand_label(alg, base_key.as_slice(), "finished", b"", fk.as_mut_slice()).expect("fixed arguments");
    let v = hmac(alg, fk.as_slice(), transcript_hash.as_slice());
    super::ctmark::public(v.as_slice()); // sent in Finished (or compared with the peer's)
    v
}

/// application_traffic_secret_N+1 (RFC 8446 section 7.2).
pub fn next_application_secret(alg: HashAlg, secret: &Secret) -> Secret {
    let mut out = Secret::zeros(alg.len());
    hkdf_expand_label(alg, secret.as_slice(), "traffic upd", b"", out.as_mut_slice()).expect("fixed arguments");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::util::hex;

    const S256: HashAlg = HashAlg::Sha256;
    const S384: HashAlg = HashAlg::Sha384;

    fn counting(n: usize) -> Secret {
        Secret::from_slice(&(0..n).map(|i| i as u8).collect::<Vec<_>>())
    }

    // RFC 8448 (the TLS 1.3 example traces) section 3: no PSK, so the early secret is
    // HKDF-Extract(0^32, 0^32), then Derive-Secret(., "derived", "").
    #[test]
    fn rfc8448_early_and_derived() {
        let e = early_secret(S256, None);
        assert_eq!(hex(e.as_slice()), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
        assert_eq!(
            hex(derive_secret(S256, &e, "derived", &empty_hash(S256)).as_slice()),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
    }

    // Reference values for the SHA-384 schedule come from an independent Python implementation (hmac + hashlib); the
    // early secret also matches the value published for TLS_AES_256_GCM_SHA384 key schedules.
    #[test]
    fn sha384_schedule_reference() {
        let e = early_secret(S384, None);
        assert_eq!(
            hex(e.as_slice()),
            "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5"
        );
        assert_eq!(
            hex(derive_secret(S384, &e, "derived", &empty_hash(S384)).as_slice()),
            "1591dac5cbbf0330a4a84de9c753330e92d01f0a88214b4464972fd668049e93e52f2b16fad922fdc0584478428f282b"
        );
        let hs = handshake_secret(S384, &e, counting(48).as_slice());
        assert_eq!(
            hex(hs.as_slice()),
            "deb1becd84738bdcbf73bdd28bd2209d2fe51b84986a4fbb63d7e3902c00a7d867db2d8e1af869b952dcab5d7f482cab"
        );
        let k = traffic_keys(&hs, Alg::Aes256Gcm);
        assert_eq!(hex(&k.key), "1d70e0298f8f5bac89c4ec93f65bcb222060e8f1614eebbe0cfc01368cc85703");
        assert_eq!(hex(&k.iv), "44eab6c0416cc5fa1316b510");
        assert_eq!(
            hex(finished_verify_data(S384, &hs, &S384.digest(b"t")).as_slice()),
            "81a7df3b9c99229c1d549d3fcefa5ce17f4c043248ebdaedc629c24b78fb8b076318fd0ec33bc0786e1352967e960ab5"
        );
    }

    // Expected value from OpenSSL's TLS13-KDF (EXPAND_ONLY) and from a Python reference.
    #[test]
    fn expand_label_matches_openssl() {
        let mut iv = [0u8; 12];
        hkdf_expand_label(S256, counting(32).as_slice(), "iv", b"", &mut iv).unwrap();
        assert_eq!(hex(&iv), "2f41c846a431a163814bcd71");
    }

    #[test]
    fn expand_label_limits() {
        let s = counting(32);
        let s = s.as_slice();
        let mut o = [0u8; 8];
        assert_eq!(hkdf_expand_label(S256, s, "", b"", &mut o), Err(KeyError::EmptyLabel));
        assert_eq!(hkdf_expand_label(S256, s, &"x".repeat(250), b"", &mut o), Err(KeyError::LabelTooLong));
        assert!(hkdf_expand_label(S256, s, &"x".repeat(249), b"", &mut o).is_ok());
        assert_eq!(hkdf_expand_label(S256, s, "k", &[0u8; 256], &mut o), Err(KeyError::ContextTooLong));
        assert!(hkdf_expand_label(S256, s, "k", &[0u8; 255], &mut o).is_ok());
        assert_eq!(hkdf_expand_label(S256, s, "k", b"", &mut vec![0u8; 255 * 32 + 1]), Err(KeyError::OutputTooLong));
        assert_eq!(hkdf_expand_label(S256, &[1u8; 31], "k", b"", &mut o), Err(KeyError::OutputTooLong)); // PRK too short
        assert_eq!(hkdf_expand_label(S384, &[1u8; 32], "k", b"", &mut o), Err(KeyError::OutputTooLong)); // PRK shorter than SHA-384
    }

    #[test]
    fn transcript_is_a_snapshotting_hash() {
        for alg in [S256, S384] {
            let mut t = Transcript::new();
            t.update(b"client hello");
            t.select(alg);
            let h1 = t.hash();
            t.update(b"server hello");
            assert_eq!(h1, alg.digest(b"client hello"));
            assert_eq!(t.hash(), alg.digest(b"client helloserver hello"));
            let mut e = Transcript::new();
            e.select(alg);
            assert_eq!(e.hash(), empty_hash(alg));
        }
    }

    #[test]
    #[should_panic]
    fn transcript_hash_needs_a_selected_suite() {
        Transcript::new().hash();
    }

    #[test]
    fn hello_retry_transcript_is_the_synthetic_message_hash() {
        // RFC 8446 section 4.4.1: Transcript-Hash(CH1, HRR, CH2) = Hash(message_hash || 00 00 Hash.length || Hash(CH1) || HRR || CH2)
        for alg in [S256, S384] {
            let mut t = Transcript::new();
            t.update(b"CH1");
            t.restart_for_hello_retry(alg);
            t.update(b"HRR");
            t.update(b"CH2");
            let mut want = vec![254u8, 0, 0, alg.len() as u8];
            want.extend_from_slice(alg.digest(b"CH1").as_slice());
            want.extend_from_slice(b"HRRCH2");
            assert_eq!(t.hash(), alg.digest(&want));
        }
    }

    #[test]
    fn schedule_stages_are_distinct_and_deterministic() {
        for alg in [S256, S384] {
            let e = early_secret(alg, None);
            let dh = counting(32);
            let hs = handshake_secret(alg, &e, dh.as_slice());
            assert_eq!(hs, handshake_secret(alg, &e, dh.as_slice()));
            let m = master_secret(alg, &hs);
            assert!(hs != m && hs != e && m != e);
            // a different DH secret or PSK changes everything downstream
            let mut other = dh.clone();
            other.as_mut_slice()[0] ^= 1;
            assert!(handshake_secret(alg, &e, other.as_slice()) != hs);
            assert!(early_secret(alg, Some(&counting(alg.len()))) != e);
        }
    }

    #[test]
    fn traffic_keys_and_update_chain() {
        let s = counting(32);
        let k = traffic_keys(&s, Alg::ChaCha20Poly1305);
        assert!(k.key != [0u8; 32] && k.iv != [0u8; 12]);
        let n1 = next_application_secret(S256, &s);
        let n2 = next_application_secret(S256, &n1);
        assert!(n1 != s && n2 != n1 && n2 != s);
        assert!(traffic_keys(&n1, Alg::ChaCha20Poly1305).key != k.key);
    }

    #[test]
    fn finished_depends_on_key_and_transcript() {
        for alg in [S256, S384] {
            let (k, h) = (counting(alg.len()), alg.digest(b"t"));
            let v = finished_verify_data(alg, &k, &h);
            assert_eq!(v.len(), alg.len());
            assert_eq!(v, finished_verify_data(alg, &k, &h));
            assert!(v != finished_verify_data(alg, &k, &alg.digest(b"u")));
            let mut k2 = k.clone();
            k2.as_mut_slice()[alg.len() - 1] ^= 1;
            assert!(v != finished_verify_data(alg, &k2, &h));
        }
    }

    #[test]
    fn traffic_key_lengths_follow_the_suite() {
        let s = Secret::from_slice(&[5u8; 48]);
        let a128 = traffic_keys(&s, Alg::Aes128Gcm);
        let a256 = traffic_keys(&s, Alg::Aes256Gcm);
        let c = traffic_keys(&s, Alg::ChaCha20Poly1305);
        assert_eq!(a128.key[16..], [0u8; 16], "only 16 key bytes are derived for AES-128");
        assert!(a256.key[16..] != [0u8; 16], "32 key bytes are derived for AES-256");
        assert!(a128.key[..16] != c.key[..16], "HKDF-Expand-Label binds the output length");
        assert_eq!(a128.iv, c.iv);
    }
}

#[cfg(test)]
mod psk_vector_tests {
    use super::*;
    use crate::tls::util::hex;

    // Reference values computed independently with Python hashlib/hmac (RFC 8446 sections 7.1, 4.2.11.2, 4.6.1).
    #[test]
    fn binder_and_resumption_psk_known_answers() {
        for (alg, early_prefix, binder, rpsk) in [
            (
                HashAlg::Sha256,
                "b8f58bb59550f5bd",
                "f5e7ed0dc23668a8ca2971167d2595f024a392bbb5dd8adf6ffe3f15621fcc10",
                "4ed7a8b972fef498eaf0014b428f39adea4baecb027d67c8bff4b00df78f3b42",
            ),
            (
                HashAlg::Sha384,
                "81bdcc3a4cd95dec",
                "c1f5e8ef45926f3e08c5251b4d7f1e625c1b99ee85d071a0ffc3c50345b11742d043461eb2fda947e5eedaa4e751a926",
                "420beeb8e12b5475d865ea9b308df5a659c1fa43a7168e8bd980575042138bd876279033454804b63beabf48b22325ee",
            ),
        ] {
            let psk = Secret::from_slice(&vec![0x42; alg.len()]);
            let early = early_secret(alg, Some(&psk));
            assert!(hex(early.as_slice()).starts_with(early_prefix));
            let bk = binder_key(alg, &early);
            // a transcript that holds "abc" already, and one that gets it as the not-yet-added truncated ClientHello
            let mut t = Transcript::new();
            let via_extra = t.hash_with(alg, b"abc");
            t.update(b"abc");
            t.select(alg);
            assert_eq!(via_extra.as_slice(), t.hash().as_slice());
            assert_eq!(hex(finished_verify_data(alg, &bk, &via_extra).as_slice()), binder);
            let rm = Secret::from_slice(&vec![0x11; alg.len()]);
            assert_eq!(hex(resumption_psk(alg, &rm, &[1, 2]).as_slice()), rpsk);
        }
    }
}
