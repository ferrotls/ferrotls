//! QUIC key derivation from TLS traffic secrets (RFC 9001 section 5): packet keys, IVs, header-protection keys, key-update
//! secrets and the version-1 Initial secrets. The QUIC stack applies the AEAD and header protection itself; this module only
//! derives the bytes.

use super::events::{Suite, TrafficSecret};
use crate::tls::hashalg::{hkdf_extract, HashAlg, Secret};
use crate::tls::keysched::hkdf_expand_label;
use crate::tls::util::zeroize;

/// The QUIC version 1 Initial salt (RFC 9001 section 5.2).
pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

/// The QUIC versions whose key derivation this module knows (RFC 9001 for version 1, RFC 9369 for version 2). They differ in the
/// Initial salt and in the HKDF labels (`quic ...` against `quicv2 ...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// QUIC version 1 (RFC 9001): the `quic ...` labels and [`INITIAL_SALT_V1`].
    V1,
    /// QUIC version 2 (RFC 9369): the `quicv2 ...` labels and [`INITIAL_SALT_V2`].
    V2,
}

/// The QUIC version 2 Initial salt (RFC 9369 section 3.3.1).
pub const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

impl Version {
    fn salt(self) -> &'static [u8; 20] {
        match self {
            Version::V1 => &INITIAL_SALT_V1,
            Version::V2 => &INITIAL_SALT_V2,
        }
    }
    fn labels(self) -> [&'static str; 4] {
        match self {
            Version::V1 => ["quic key", "quic iv", "quic hp", "quic ku"],
            Version::V2 => ["quicv2 key", "quicv2 iv", "quicv2 hp", "quicv2 ku"],
        }
    }
}

/// Packet protection material for one direction of one level. Wiped on drop.
pub struct PacketKeys {
    /// The AEAD key (16 or 32 bytes, see [`Suite::key_len`]).
    pub key: Vec<u8>,
    /// The AEAD IV (12 bytes).
    pub iv: [u8; 12],
    /// Header protection key.
    pub hp: Vec<u8>,
}

impl Drop for PacketKeys {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.iv);
        zeroize(&mut self.hp);
    }
}

impl PacketKeys {
    /// `quic key`, `quic iv` and `quic hp` from a traffic secret (RFC 9001 section 5.1).
    pub fn derive(suite: Suite, secret: &TrafficSecret) -> PacketKeys {
        Self::derive_for(Version::V1, suite, secret)
    }

    /// As `derive`, for a QUIC version (version 2 uses the `quicv2 ...` labels, RFC 9369 section 3.3.2).
    pub fn derive_for(version: Version, suite: Suite, secret: &TrafficSecret) -> PacketKeys {
        Self::derive_raw(version, suite, secret.as_slice())
    }

    pub(crate) fn derive_raw(version: Version, suite: Suite, secret: &[u8]) -> PacketKeys {
        let [lk, li, lh, _] = version.labels();
        let h = suite.hash();
        let mut key = vec![0u8; suite.key_len()];
        let mut iv = [0u8; 12];
        let mut hp = vec![0u8; suite.hp_len()];
        // the lengths are fixed and small, so these cannot fail
        hkdf_expand_label(h, secret, lk, &[], &mut key).expect("fixed length");
        hkdf_expand_label(h, secret, li, &[], &mut iv).expect("fixed length");
        hkdf_expand_label(h, secret, lh, &[], &mut hp).expect("fixed length");
        PacketKeys { key, iv, hp }
    }
}

/// The next generation of a 1-RTT secret for a QUIC key update (`quic ku`, RFC 9001 section 6). The header-protection key is not
/// updated: keep the one derived from the first secret of the level.
pub fn next_secret(suite: Suite, secret: &TrafficSecret) -> TrafficSecret {
    next_secret_for(Version::V1, suite, secret)
}

/// As `next_secret`, for a QUIC version (`quicv2 ku` for version 2).
pub fn next_secret_for(version: Version, suite: Suite, secret: &TrafficSecret) -> TrafficSecret {
    let h = suite.hash();
    let mut out = Secret::zeros(h.len());
    hkdf_expand_label(h, secret.as_slice(), version.labels()[3], &[], out.as_mut_slice()).expect("fixed length");
    TrafficSecret { bytes: out }
}

/// The Initial secrets for a connection (RFC 9001 section 5.2): `(client, server)` from the client's first Destination
/// Connection ID. Initial packets always use AES-128-GCM, so derive their keys with `Suite::Aes128GcmSha256`. Initial
/// protection is obfuscation, not secrecy: anyone who sees the DCID can derive these keys.
pub fn initial_secrets(dcid: &[u8]) -> (TrafficSecret, TrafficSecret) {
    initial_secrets_for(Version::V1, dcid)
}

/// As `initial_secrets`, for a QUIC version (the salt differs, RFC 9369 section 3.3.1).
pub fn initial_secrets_for(version: Version, dcid: &[u8]) -> (TrafficSecret, TrafficSecret) {
    let h = HashAlg::Sha256;
    let initial = hkdf_extract(h, version.salt(), dcid);
    let mut c = Secret::zeros(32);
    let mut s = Secret::zeros(32);
    hkdf_expand_label(h, initial.as_slice(), "client in", &[], c.as_mut_slice()).expect("fixed length");
    hkdf_expand_label(h, initial.as_slice(), "server in", &[], s.as_mut_slice()).expect("fixed length");
    (TrafficSecret { bytes: c }, TrafficSecret { bytes: s })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // RFC 9001 appendix A.1
    #[test]
    fn rfc9001_a1_initial_keys() {
        let dcid = unhex("8394c8f03e515708");
        let (c, s) = initial_secrets(&dcid);
        assert_eq!(c.as_slice(), unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
        assert_eq!(s.as_slice(), unhex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"));
        let ck = PacketKeys::derive(Suite::Aes128GcmSha256, &c);
        assert_eq!(ck.key, unhex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(ck.iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(ck.hp, unhex("9f50449e04a0e810283a1e9933adedd2"));
        let sk = PacketKeys::derive(Suite::Aes128GcmSha256, &s);
        assert_eq!(sk.key, unhex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(sk.iv.to_vec(), unhex("0ac1493ca1905853b0bba03e"));
        assert_eq!(sk.hp, unhex("c206b8d9b9f0f37644430b490eeaa314"));
    }

    // RFC 9369 appendix A.1 (the values were also recomputed with an independent Python HMAC/HKDF implementation)
    #[test]
    fn rfc9369_a1_v2_initial_keys() {
        let dcid = unhex("8394c8f03e515708");
        let (c, s) = initial_secrets_for(Version::V2, &dcid);
        assert_eq!(c.as_slice(), unhex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"));
        assert_eq!(s.as_slice(), unhex("0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1"));
        let ck = PacketKeys::derive_for(Version::V2, Suite::Aes128GcmSha256, &c);
        assert_eq!(ck.key, unhex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(ck.iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
        assert_eq!(ck.hp, unhex("45b95e15235d6f45a6b19cbcb0294ba9"));
        let sk = PacketKeys::derive_for(Version::V2, Suite::Aes128GcmSha256, &s);
        assert_eq!(sk.key, unhex("82db637861d55e1d011f19ea71d5d2a7"));
        assert_eq!(sk.iv.to_vec(), unhex("dd13c276499c0249d3310652"));
        assert_eq!(sk.hp, unhex("edf6d05c83121201b436e16877593c3a"));
        // v1 and v2 never agree on anything
        let (c1, _) = initial_secrets(&dcid);
        assert_ne!(c1.as_slice(), c.as_slice());
        assert_ne!(next_secret_for(Version::V1, Suite::Aes128GcmSha256, &c).as_slice(), next_secret_for(Version::V2, Suite::Aes128GcmSha256, &c).as_slice());
    }

    // RFC 9001 appendix A.5 (ChaCha20-Poly1305 short header): secret and derived key, IV, hp
    #[test]
    fn rfc9001_a5_chacha_keys_and_key_update() {
        let secret = TrafficSecret::from_slice(&unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")).unwrap();
        let k = PacketKeys::derive(Suite::ChaCha20Poly1305Sha256, &secret);
        assert_eq!(k.key, unhex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"));
        assert_eq!(k.iv.to_vec(), unhex("e0459b3474bdd0e44a41c144"));
        assert_eq!(k.hp, unhex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"));
        let n = next_secret(Suite::ChaCha20Poly1305Sha256, &secret);
        assert_eq!(n.as_slice().len(), 32);
        assert_ne!(n.as_slice(), secret.as_slice());
    }
}
