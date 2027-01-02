# What FerroTLS needs from `ferrocrypto::primitives`

FerroTLS 0.1.0 uses `ferrocrypto::primitives` (a `#[doc(hidden)] pub mod primitives;` in FerroCrypto's `lib.rs`). It needs **28 modules directly** plus one internal module (`secret_rng`, used by `nist` and `ecdsa_ct`): **29 files named in `primitives/mod.rs`**, plus `mod.rs` itself = 30 files. The reference copy is `vendor/ferrocrypto/src/primitives/` (see `vendor/VENDOR.md` for the four changes that must come along: the `primitives` module itself, the `black_box` mask in `field25519.rs`, `Alg::Aes256Ccm`/`Aes256Ccm8` in `aead.rs` + `hpke.rs`, and the `ctcheck` feature).

The simplest correct way to satisfy FerroTLS is to copy that whole directory. The tables below say what FerroTLS actually calls, so you can check a re-implemented module against them. They were derived by a text search over `src/`, `tests/` and `examples/` for `module::Item` (and `module::{A, B}`) and matched against the `pub` items of the vendored file; a use through a `use` alias or a method call on a returned type is not listed as its own item, so treat the lists as a floor, not a complete contract. The compiler is the final check: `cargo build` with your FerroCrypto in place.

No module depends on any crate other than `std` (FerroCrypto `[dependencies]` is empty). Modules depend on each other as follows: `util` and `ctmark` are used by most; `hashalg` by `hmac`/`hkdf`/`hpke`; `bignum` by `rsa`/`nist`; `nist_params` by `nist`; `field25519` by `ed25519`/`x25519`; `sha2` by `sha256`/`sha512`; `secret_rng` by `nist`/`ecdsa_ct`.

## Summary

| Module | pub items FerroTLS uses (count) | Use |
|---|---|---|
| `aead` | 7 | AEAD (AES-GCM, AES-CCM, ChaCha20-Poly1305) for TLS/DTLS/QUIC records and HPKE; `Alg` incl. `Aes256Ccm`, `Aes256Ccm8` |
| `aes` | 3 | AES block cipher / header protection |
| `bignum` | 4 | big integers for RSA and P-curves |
| `chacha20` | 2 | ChaCha20 (QUIC header protection, AEAD) |
| `consts` | 0 | shared constants |
| `ct` | 1 | constant-time compare/select helpers |
| `ctmark` | 2 | Valgrind secret markers (no-ops without `ctcheck`) |
| `ecdsa_ct` | 1 | constant-time ECDSA |
| `ed25519` | 5 | Ed25519 signatures |
| `field25519` | 0 | GF(2^255-19) arithmetic (Ed25519, X25519) |
| `hashalg` | 7 | hash algorithm selector |
| `hkdf` | 2 | HKDF |
| `hmac` | 1 | HMAC |
| `hpke` | 20 | RFC 9180 HPKE (ECH) |
| `mlkem` | 9 | ML-KEM (X25519MLKEM768 etc.) |
| `nist` | 1 | P-256/P-384/P-521 ECDH and ECDSA |
| `nist_params` | 0 | curve parameters |
| `poly1305` | 1 | Poly1305 |
| `random` | 3 | system randomness |
| `rsa` | 7 | RSA PKCS#1 v1.5 / PSS / OAEP verify and sign |
| `sha1` | 1 | SHA-1 (legacy signatures, TLS 1.2 PRF fallbacks) |
| `sha2` | 2 | SHA-2 core |
| `sha256` | 1 | SHA-256 |
| `sha3` | 0 | SHA-3/SHAKE (ML-KEM) |
| `sha512` | 0 | SHA-384/512 |
| `util` | 4 | hex, byte helpers |
| `x25519` | 3 | X25519 |
| `x448` | 3 | X448 |
| `secret_rng` | 0 | internal: deterministic RNG for `nist`/`ecdsa_ct` |

## Per module

### `aead`

Items FerroTLS names: `Aead`, `AeadError`, `Alg`, `NONCE_LEN`, `TAG_LEN`, `open`, `seal`

```rust
pub struct Aead
pub enum AeadError
pub enum Alg
pub const NONCE_LEN: usize
pub const TAG_LEN: usize
pub fn open(
pub fn seal(
```

### `aes`

Items FerroTLS names: `Aes`, `Ccm`, `Gcm`

```rust
pub struct Aes
pub struct Ccm
pub struct Gcm
```

### `bignum`

Items FerroTLS names: `Mont`, `ct_is_zero`, `ct_lt`, `from_be`

```rust
pub struct Mont
pub fn ct_is_zero(a: &[u64]) -> bool
pub fn ct_lt(a: &[u64], b: &[u64]) -> bool
pub fn from_be(bytes: &[u8]) -> Vec<u64>
```

### `chacha20`

Items FerroTLS names: `block`, `xor`

```rust
pub fn block(key: &[u8
pub fn xor(
```

### `consts`

Items FerroTLS names: (none by `module::Item`; used through re-exports or methods)

### `ct`

Items FerroTLS names: `eq`

```rust
pub fn eq(a: &[u8], b: &[u8]) -> bool
```

### `ctmark`

Items FerroTLS names: `public`, `secret`

```rust
pub fn public(_b: &[u8])
pub fn secret(_b: &[u8])
```

### `ecdsa_ct`

Items FerroTLS names: `CtCurve`

```rust
pub struct CtCurve
```

### `ed25519`

Items FerroTLS names: `public_key`, `sc_mul_add`, `sc_reduce512`, `sign`, `verify`

```rust
pub fn public_key(seed: &[u8
pub fn sc_mul_add(a: &[u8
pub fn sc_reduce512(x: &[u8
pub fn sign(seed: &[u8
pub fn verify(public: &[u8
```

### `field25519`

Items FerroTLS names: (none by `module::Item`; used through re-exports or methods)

### `hashalg`

Items FerroTLS names: `HashAlg`, `Hasher`, `Hmac`, `Secret`, `hkdf_expand`, `hkdf_extract`, `hmac`

```rust
pub enum HashAlg
pub enum Hasher
pub struct Hmac
pub struct Secret
pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), HkdfError>
pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Secret
pub fn hmac(alg: HashAlg, key: &[u8], data: &[u8]) -> Secret
```

### `hkdf`

Items FerroTLS names: `expand`, `extract`

```rust
pub fn expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), HkdfError>
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8
```

### `hmac`

Items FerroTLS names: `hmac_sha256`

```rust
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8
```

### `hpke`

Items FerroTLS names: `AEAD_AES_128_GCM`, `AEAD_AES_256_GCM`, `AEAD_CHACHA20_POLY1305`, `Context`, `KDF_HKDF_SHA256`, `Kdf`, `Kem`, `NENC`, `aead_code`, `aead_from_code`, `derive_key_pair`, `derive_key_pair_kem`, `generate_key_pair`, `public_key`, `setup_base_r_suite`, `setup_base_s_kem`, `setup_base_s_suite`, `setup_base_s_suite_with`, `setup_base_s_with`, `valid_public_key`

```rust
pub const AEAD_AES_128_GCM: u16
pub const AEAD_AES_256_GCM: u16
pub const AEAD_CHACHA20_POLY1305: u16
pub struct Context
pub const KDF_HKDF_SHA256: u16
pub enum Kdf
pub enum Kem
pub const NENC: usize
pub fn aead_code(a: Alg) -> u16
pub fn aead_from_code(c: u16) -> Option<Alg>
pub fn derive_key_pair(ikm: &[u8]) -> ([u8
pub fn derive_key_pair_kem(kem: Kem, ikm: &[u8]) -> (Vec<u8>, Vec<u8>)
pub fn generate_key_pair(kem: Kem) -> Result<(Vec<u8>, Vec<u8>), HpkeError>
pub fn public_key(kem: Kem, sk: &[u8]) -> Option<Vec<u8>>
pub fn setup_base_r_suite(kem: Kem, kdf: Kdf, enc: &[u8], sk_r: &[u8], info: &[u8], aead: Alg) -> Result<Context, HpkeError>
pub fn setup_base_s_kem(kem: Kem, pk_r: &[u8], info: &[u8], aead: Alg) -> Result<(Vec<u8>, Context), HpkeError>
pub fn setup_base_s_suite(kem: Kem, kdf: Kdf, pk_r: &[u8], info: &[u8], aead: Alg) -> Result<(Vec<u8>, Context), HpkeError>
pub fn setup_base_s_suite_with(kem: Kem, kdf: Kdf, sk_e: &[u8], pk_r: &[u8], info: &[u8], aead: Alg) -> Result<(Vec<u8>, Context), HpkeError>
pub fn setup_base_s_with(sk_e: &[u8
pub fn valid_public_key(kem: Kem, pk: &[u8]) -> bool
```

### `mlkem`

Items FerroTLS names: `CT_LEN`, `DK_LEN`, `DecapsKey`, `EK_LEN`, `ek_is_valid`, `encaps`, `encaps_with`, `keygen`, `keygen_from_seed`

```rust
pub const CT_LEN: usize
pub const DK_LEN: usize
pub struct DecapsKey
pub const EK_LEN: usize
pub fn ek_is_valid(ek: &[u8]) -> bool
pub fn encaps(ek: &[u8]) -> std::io::Result<Option<([u8
pub fn encaps_with(ek: &[u8], m: &[u8
pub fn keygen() -> std::io::Result<(DecapsKey, [u8
pub fn keygen_from_seed(seed: &[u8
```

### `nist`

Items FerroTLS names: `Curve`

```rust
pub struct Curve
```

### `nist_params`

Items FerroTLS names: (none by `module::Item`; used through re-exports or methods)

### `poly1305`

Items FerroTLS names: `poly1305`

```rust
pub fn poly1305(key: &[u8
```

### `random`

Items FerroTLS names: `array`, `array_public`, `fill`

```rust
pub fn array<const N: usize>() -> io::Result<[u8
pub fn array_public<const N: usize>() -> io::Result<[u8
pub fn fill(buf: &mut [u8]) -> io::Result<()>
```

### `rsa`

Items FerroTLS names: `Crt`, `Hash`, `sign_pkcs1_crt`, `sign_pss`, `sign_pss_crt`, `verify`, `verify_pss`

```rust
pub struct Crt
pub enum Hash
pub fn sign_pkcs1_crt(n: &[u8], e: &[u8], d: &[u8], crt: Option<&Crt>, hash: Hash, msg: &[u8]) -> Option<Vec<u8>>
pub fn sign_pss(n: &[u8], e: &[u8], d: &[u8], hash: Hash, msg: &[u8], salt: &[u8]) -> Option<Vec<u8>>
pub fn sign_pss_crt(n: &[u8], e: &[u8], d: &[u8], crt: Option<&Crt>, hash: Hash, msg: &[u8], salt: &[u8]) -> Option<Vec<u8>>
pub fn verify(n: &[u8], e: &[u8], hash: Hash, msg: &[u8], sig: &[u8]) -> bool
pub fn verify_pss(n: &[u8], e: &[u8], hash: Hash, msg: &[u8], sig: &[u8], salt_len: usize) -> bool
```

### `sha1`

Items FerroTLS names: `sha1`

```rust
pub fn sha1(data: &[u8]) -> [u8
```

### `sha2`

Items FerroTLS names: `sha256`, `sha384`

```rust
pub fn sha256(data: &[u8]) -> [u8
pub fn sha384(data: &[u8]) -> [u8
```

### `sha256`

Items FerroTLS names: `Sha256`

```rust
pub struct Sha256
```

### `sha3`

Items FerroTLS names: (none by `module::Item`; used through re-exports or methods)

### `sha512`

Items FerroTLS names: (none by `module::Item`; used through re-exports or methods)

### `util`

Items FerroTLS names: `ct_eq`, `hex`, `unhex`, `zeroize`

```rust
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool
pub fn hex(bytes: &[u8]) -> String
pub fn unhex(s: &str) -> Option<Vec<u8>>
pub fn zeroize<T: Copy + Default>(buf: &mut [T])
```

### `x25519`

Items FerroTLS names: `shared_secret`, `x25519`, `x25519_base`

```rust
pub fn shared_secret(k: &[u8
pub fn x25519(k: &[u8
pub fn x25519_base(k: &[u8
```

### `x448`

Items FerroTLS names: `shared_secret`, `x448`, `x448_base`

```rust
pub fn shared_secret(k: &[u8
pub fn x448(k: &[u8
pub fn x448_base(k: &[u8
```

### `secret_rng`

Not named by FerroTLS; required by `nist` and `ecdsa_ct`.

Items FerroTLS names: (none by `module::Item`; used through re-exports or methods)

## Appendix: every `pub` item of the vendored modules (the full contract of the reference copy)

Names only, from a text scan of `vendor/ferrocrypto/src/primitives/*.rs` (top-level `pub` items, methods of those types are not listed). If you re-implement a module instead of copying it, this is the surface to match; the counts in the first table are the subset FerroTLS names directly. Several modules (`sha512`, `sha3`, `field25519`, `nist`) show few or zero direct names because FerroTLS reaches them through other modules or re-exports (`src/tls/mod.rs` line 8 re-exports 25 of them under `ferrotls::tls::`).

* `aead` (8): `const KEY_LEN`, `const NONCE_LEN`, `const TAG_LEN`, `enum AeadError`, `enum Alg`, `struct Aead`, `fn seal`, `fn open`
* `aes` (5): `struct Aes`, `struct Ctr`, `struct Gcm`, `const GCM_TAG_LEN`, `struct Ccm`
* `bignum` (12): `fn from_be`, `fn to_be`, `fn cmp`, `fn ct_is_zero`, `fn ct_lt`, `fn is_zero`, `fn is_one`, `fn bit_len`, `fn sub`, `fn minus_one`, `struct Limbs`, `struct Mont`
* `chacha20` (6): `const KEY_LEN`, `const NONCE_LEN`, `const BLOCK_LEN`, `enum ChaChaError`, `fn block`, `fn xor`
* `consts` (4): `const K256`, `const H256`, `const K512`, `const H512`
* `ct` (2): `fn eq`, `fn zeroize`
* `ctmark` (2): `fn secret`, `fn public`
* `ecdsa_ct` (1): `struct CtCurve`
* `ed25519` (8): `const SEED_LEN`, `const PUBLIC_LEN`, `const SIGNATURE_LEN`, `fn sc_reduce512`, `fn sc_mul_add`, `fn public_key`, `fn sign`, `fn verify`
* `field25519` (1): `struct Fe`
* `hashalg` (9): `enum HashAlg`, `const MAX_HASH_LEN`, `enum Hasher`, `struct Secret`, `struct Hmac`, `fn hmac`, `enum HkdfError`, `fn hkdf_extract`, `fn hkdf_expand`
* `hkdf` (3): `enum HkdfError`, `fn extract`, `fn expand`
* `hmac` (2): `struct HmacSha256`, `fn hmac_sha256`
* `hpke` (32): `const KEM_X25519_HKDF_SHA256`, `const KEM_P256_HKDF_SHA256`, `const KEM_P384_HKDF_SHA384`, `const KDF_HKDF_SHA256`, `const KDF_HKDF_SHA384`, `const KDF_HKDF_SHA512`, `const KEM_P521_HKDF_SHA512`, `const KEM_X448_HKDF_SHA512`, `const AEAD_AES_128_GCM`, `const AEAD_AES_256_GCM`, `const AEAD_CHACHA20_POLY1305`, `const NENC`, `enum Kem`, `enum Kdf`, `fn public_key`, `fn valid_public_key`, `fn generate_key_pair`, `enum HpkeError`, `fn aead_code`, `fn aead_from_code`, `fn derive_key_pair`, `fn derive_key_pair_kem`, `struct Context`, `fn setup_base_s_with`, `fn setup_base_s`, `fn setup_base_r`, `fn setup_base_s_kem_with`, `fn setup_base_s_suite_with`, `fn setup_base_s_kem`, `fn setup_base_s_suite`, `fn setup_base_r_kem`, `fn setup_base_r_suite`
* `mlkem` (10): `const EK_LEN`, `const DK_LEN`, `const CT_LEN`, `const SS_LEN`, `struct DecapsKey`, `fn keygen_from_seed`, `fn keygen`, `fn ek_is_valid`, `fn encaps_with`, `fn encaps`
* `nist` (1): `struct Curve`
* `nist_params` (15): `const P256_P`, `const P256_B`, `const P256_GX`, `const P256_GY`, `const P256_N`, `const P384_P`, `const P384_B`, `const P384_GX`, `const P384_GY`, `const P384_N`, `const P521_P`, `const P521_B`, `const P521_GX`, `const P521_GY`, `const P521_N`
* `poly1305` (4): `const KEY_LEN`, `const TAG_LEN`, `struct Poly1305`, `fn poly1305`
* `random` (6): `fn fill`, `fn fill`, `fn fill`, `fn fill`, `fn array_public`, `fn array`
* `rsa` (9): `enum Hash`, `const MIN_BITS`, `fn verify`, `fn verify_pss`, `fn sign_pss`, `struct Crt`, `fn sign_pss_crt`, `fn sign_pkcs1_crt`, `fn sign`
* `secret_rng` (1): `fn random_bytes`
* `sha1` (2): `fn sha1`, `fn hmac_sha1`
* `sha2` (7): `struct Sha256`, `fn sha256`, `struct Sha512`, `fn sha512`, `fn hex`, `struct Sha384`, `fn sha384`
* `sha256` (3): `const BLOCK_LEN`, `const OUT_LEN`, `struct Sha256`
* `sha3` (4): `struct Sponge`, `fn sha3_256`, `fn sha3_512`, `fn shake256`
* `sha512` (3): `const BLOCK_LEN`, `const OUT_LEN`, `struct Sha512`
* `util` (4): `fn zeroize`, `fn ct_eq`, `fn hex`, `fn unhex`
* `x25519` (5): `const KEY_LEN`, `const BASEPOINT`, `fn x25519`, `fn x25519_base`, `fn shared_secret`
* `x448` (5): `const KEY_LEN`, `const BASEPOINT`, `fn x448`, `fn x448_base`, `fn shared_secret`
