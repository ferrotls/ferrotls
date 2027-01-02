//! Pins of HPKE (RFC 9180 base mode) output for KEM x KDF combinations that an independent implementation agreed with.
//! `scripts/hpke_oracle_p256.py <kem> <kdf>` (Python, on `cryptography`'s curves, HMAC and AEADs) reproduced all 12 messages of each
//! of these combinations (and of P-256); the first AES-128-GCM ciphertext of each is pinned here so a regression shows up in `cargo test`.
use ferrotls::tls::aead::Alg;
use ferrotls::tls::hpke::{self, Kdf, Kem};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const PINS: &[(Kem, Kdf, &str)] = &[
    (Kem::P384, Kdf::Sha256, "4a04d6f9e2507eee0d8c6870b219fee68751fdd7aad17d4aec23824eb7d1089e62bbbdf7"),
    (Kem::P384, Kdf::Sha384, "48ec7cc05f6c6df109f61acc97e993a0dffdcafed69bc8318a607ea93b56fd1d92ac2c19"),
    (Kem::P384, Kdf::Sha512, "207669475bd679c88ae2b7e9a5b2370f0beb3b681efb1f79cadd8ec5017ecba2788e634f"),
    (Kem::P521, Kdf::Sha256, "5e16298e2f6781479e680f75003932b1807909f2c86b046d32467869b471487b240d4de3"),
    (Kem::P521, Kdf::Sha384, "fcd3803c5b08fd91a12c37be9e0727a0204a198f648432c6e603dbbcaaf9d92f10cabc01"),
    (Kem::P521, Kdf::Sha512, "7d2773e939041e7fa108143a02ba463e21b54b633296eb6b0b9b0aa53dbc503448f5d5f7"),
    (Kem::X448, Kdf::Sha256, "2bec2e012d7b47e0ef9c297efa94c3bd160dce32a1560cfd0cfa630a3f64cef99868f29d"),
    (Kem::X448, Kdf::Sha384, "2454b7a8bf1a73eac196772bc8d65f6b0897eaec42b0e542eb43a44aa44902b509d7f4a9"),
    (Kem::X448, Kdf::Sha512, "5a3e5882ea4c24cb5dc71ce701998f2b8564be090104c9c8650654f8a6005db8ea0c2603"),
];

#[test]
fn p384_p521_and_x448_under_every_hpke_kdf_match_the_independent_oracle() {
    for (kem, kdf, want) in PINS {
        let (_, pk_r) = hpke::derive_key_pair_kem(*kem, b"oracle recipient ikm");
        let (sk_e, _) = hpke::derive_key_pair_kem(*kem, b"oracle ephemeral ikm");
        let (_, mut s) = hpke::setup_base_s_suite_with(*kem, *kdf, &sk_e, &pk_r, b"oracle info", Alg::Aes128Gcm).unwrap();
        let ct = s.seal(&[0, 9], &[1; 20]).unwrap();
        assert_eq!(hex(&ct), *want, "{:04x} {:04x}", kem.id(), kdf.id());
    }
}
