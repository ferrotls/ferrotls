# FerroCrypto in FerroTLS

**Step 190 (2026-12-17): `vendor/ferrocrypto` replaced by the FerroCrypto 0.1.0-alpha.1 release tree (see `vendor/VENDOR.md`); `Cargo.toml` now asks for `"0.1.0-alpha.1"`. The paragraphs below describe earlier copies.**

**Step 187 (2026-12-15): `vendor/ferrocrypto` rebuilt from the archive `FerroCrypto-0.82.0-library.gz`, unmodified** (it now contains `primitives`, `ctcheck` and the Ed25519 `black_box` fix itself; details and checksum in `vendor/VENDOR.md`). Reason: the working container was replaced and `vendor/` was never part of the delivered tarballs. Build, 727 tests and the 23 Valgrind constant-time targets pass with it; the other evidence (BoGo, interop, tlsfuzzer) was gathered with the older 0.52.0-based copy and was not repeated for this one.

**Step 91 (2026-11-29): vendored again, through `.cargo/config.toml`.** The latest archive (label 0.52.0, Cargo.toml 0.1.0, `publish = false`, sha256 `24a603bc...c5b8`) is in `vendor/ferrocrypto` with the same three
changes as before (`primitives` module, `ctcheck` feature, `lib.rs` line; exact list and checksums in `vendor/VENDOR.md`). `Cargo.toml` names a crates.io dependency (`ferrocrypto = "0.1.0"`); `.cargo/config.toml` holds
`[patch.crates-io] ferrocrypto = { path = "vendor/ferrocrypto" }`, so the Cargo.toml line is the final one and only the config file and `vendor/` go away when FerroCrypto is published. Both are excluded from `cargo package`.
**Found while doing this: Ed25519 `select`/`cswap` were not protected against a compiler transformation (secret-dependent address); fixed with `black_box` (change 4 in `vendor/VENDOR.md`, which you must carry into the published crate).** It builds and tests offline without any flag. Cargo.lock records a path source until the switch.

**Step 82 (2026-11-28): the latest FerroCrypto (archive label 0.37.0, Cargo.toml 0.1.0, sha256 `e553ad7c...db287`) has no `primitives` module and no `ctcheck` feature, so FerroTLS does not build against it unchanged.** Merge recipe (done and checked in step 82; the result is `ferrocrypto-0.1.0-with-primitives.tar.gz`): copy `src/primitives/` (30 files) from the copy FerroTLS's evidence was gathered on, add `#[doc(hidden)] pub mod primitives;` to `src/lib.rs` and `ctcheck = []` to `[features]`, and set `ferrocrypto = "0.1.0"` here. Result: 385 crate tests, 535 FerroTLS tests, 16/16 Valgrind handshakes clean, OpenSSL and wolfSSL interop pass; BoGo not re-run; whether crates.io 0.0.1 equals the tested copy is still unchecked (no network).

**Current (step 60):** FerroTLS depends on the author's FerroCrypto from crates.io (`ferrocrypto = "0.0.1"` in Cargo.toml; change that one line if the
published version differs). The in-tree copy (`vendor/ferrocrypto`) was removed. The crates.io publication is declared by its author to be for
Ferro-family dependency testing, **not** a general public release, not production-ready and not security-verified; FerroTLS inherits that status.
Everything FerroTLS's evidence (Valgrind, BoGo, interop) was gathered on is the `ferrocrypto::primitives` module, so the published crate must contain it
(owner confirmed it was published from the step-57 copy). A different published code base invalidates that evidence until the scripts are re-run.
Offline or reproducible builds: run `cargo vendor` once online, commit/keep the output, and point `.cargo/config.toml` at it (`[source.crates-io] replace-with = "vendored-sources"`).
Commit Cargo.lock so the exact crate (and its checksum) is pinned.

Everything below is the history of the former in-tree copy (steps 53-57); paths such as `src/primitives/` refer to the FerroCrypto crate.

## History: vendored copy (steps 53-57)

In-tree copy of the author's own FerroCrypto, used by FerroTLS as a **path dependency** (not crates.io; no third-party crates).

* Source archive: `FerroCrypto-0.10.0-library.zip` (sha256 `a30d8582697f71c6ef992c7284d3779091b827c625259cfe68991dfa5aacd608`). Its `Cargo.toml` says version `0.0.1`; the "0.10.0" is only in the archive name.
* Tree checksum of the unmodified import (sha256 over per-file sha256, sorted): `ad2c8fb10472629cad2dbd7a28f67fc229e4a8597a3092f51f9030ca7f39aa5e`.
* Changes made when vendoring (2026-11-20, FerroTLS step 53), everything else is byte-identical to the archive:
  1. `Cargo.toml`: new feature `ctcheck = []` (Valgrind markers, test tooling only).
  2. `src/lib.rs`: `#[doc(hidden)] pub mod primitives;`.
  3. New `src/primitives/` (28 files): the hardened primitives moved out of FerroTLS (constant-time ECDSA/ECDH, bit-sliced AES + AES-NI,
     AES-GCM/CCM, ChaCha20-Poly1305, Ed25519, X25519, X448, ML-KEM-768, SHA-1/2/3, HMAC, HKDF, HPKE, OS random, Valgrind markers, RSA, bignum).
     Only changes to the moved files: module paths, and `pub(crate)`/`pub(super)` became `pub` so the protocol crate can call them.
     Their unit tests moved with them (105 tests; they run with `cargo test` in this crate).
* FerroCrypto's own `crate::crypto` and public API (`hash`, `aead`, `signature`, ...) are untouched and are NOT what FerroTLS uses.
  The two implementations coexist; `primitives` is the one FerroTLS's evidence (Valgrind, BoGo, interop) was gathered on.
* To update from upstream: merge the `primitives` directory and the two small edits above into the new FerroCrypto release; do not overwrite them.

## Step 54: duplicates inside FerroCrypto removed (2026-11-20)
FerroCrypto's own `crate::crypto` modules that duplicated `primitives` were replaced by thin adapters over `primitives` (same function signatures, so the public
API and its tests are unchanged): `ct`, `sha2` (plus additions to `primitives::sha2`: `Sha256: Clone`, `wipe`, `new_384`/`finalize_384`), `x25519`, `ed25519`
(`field.rs` deleted), `poly1305`, `chacha20` (block/xor via primitives; the OpenSSH AEAD stays), `keccak` (SHAKE wrapper), `mlkem` (Vec-based wrapper), `aes`
(`primitives::aes` gained wiping `Drop` impls for `Ctr` and `Ghash`, and the wipe test moved there).
**Kept as they were (still duplicates, deliberate):** `hmac`/`hmac_state` (HMAC-384/512 streaming states, wipe
tests), and the legacy/SSH-only code. Security effect: FerroCrypto's public Ed25519, X25519, AES-GCM, ChaCha20-Poly1305, SHA-2/3 and ML-KEM now run on the
code FerroTLS's Valgrind/BoGo/interop evidence covers; its ECDSA/ECDH/RSA do not.
Test counts for the vendored crate: 250 before, 229 after (the deleted duplicates took their own unit tests with them; the shared vectors in `tests/` and `crypto/mod.rs`
differential tests still run, now against `primitives`). OpenSSL cross-check `tools/interop.py`: all OK.

## Step 55: FerroCrypto's ECDSA/ECDH moved to the constant-time engine (2026-11-20)
`crypto::nist` was rewritten as an adapter: key generation, public key from private key, ECDH and ECDSA signing run on `primitives::ecdsa_ct::CtCurve` (new
`CtCurve::sign_with_nonce`, one attempt with a caller-given nonce; `sign` was refactored onto the shared `sign_with`), point validation and verification on
`primitives::nist`. The nonces are still RFC 6979 deterministic (the candidate derivation code is unchanged). FerroCrypto's old stand-alone engine (about 780 lines, its own
`mul_ct`, Jacobian code and Montgomery use) was deleted; `crypto::rsa`, `rsa_keygen`, `rsa_pss`, `bignum` and `hmac*` remain.
Evidence: vendored crate 225 tests pass (release and debug, RFC 6979 vectors and OpenSSL vectors included), `tools/interop.py` all OK, new Valgrind coverage of
`sign_with_nonce` (p256/p384/p521 targets of `scripts/ctcheck.sh`, d and k secret) CLEAN, whole-handshake 16 CLEAN. Not covered by Valgrind: the HMAC-based RFC 6979 candidate
derivation (it handles the private key in `crypto::hmac`). Suppressions for the r/s-zero retry tests were extended to `sign_with` and `sign_with_nonce`.

## Step 56: FerroCrypto's RSA and bignum moved onto `primitives` (2026-11-20)
* `crypto::bignum` is now `pub use primitives::bignum::*` (same function names; `rsa_keygen` runs on it unchanged).
* `crypto::rsa` and `crypto::rsa_pss` are adapters: PKCS#1 v1.5 and PSS sign/verify run on `primitives::rsa` (`sign_pss_crt`, `verify_pss`, and the new
  `sign_pkcs1_crt`; the CRT tail of `sign_pss_crt` was factored into `private_op_verified`, shared by both). FerroCrypto's (iqmp, p, q) triple is converted to the
  engine's `Crt` (dp, dq derived). The key-import helpers (`crt_exponents`, `crt_params_valid`) stay in `crypto::rsa`. Old stand-alone engine (blinded `sign_em`, `modinv`, EMSA-PSS encode/verify) deleted.
* **Behaviour change to know about: multiplicative base blinding is gone.** The former engine blinded every private-key operation with a fresh random factor; the primitives
  never did (they use full-width constant-pattern exponentiation, CRT and verify-before-release, and are Valgrind-checked: `rsa-crt` target, now also running PKCS#1 v1.5).
  Signatures are byte-identical to before (PKCS#1 is deterministic; PSS vectors with fixed salt match). Doc comments that said "blinded" were corrected.
* Evidence: vendored crate 220 tests (release and debug; 48 independent PSS vectors + 48 OpenSSL-made, PKCS#1 byte-identical to OpenSSL, key import/export), `tools/interop.py` 20 OK,
  `scripts/ctcheck.sh` 18 CLEAN, whole-handshake 16 CLEAN, FerroTLS 395 tests, OpenSSL interop 103, Go/TLS 1.2/CCM/C ABI scripts PASS, BoGo 554 / 80 / 5,102, RSA-2048 PSS sign 2.09 ms / verify 0.15 ms (unchanged).
* Remaining duplicates: `hmac`/`hmac_state` (HMAC-384/512 streaming states with wipe tests), legacy/SSH-only code, FerroCrypto's own PEM/DER/key-format code (not duplicated in FerroTLS).

## Step 57: HMAC one-shots (2026-11-20)
`crypto::hmac::hmac_sha256/384/512` now use the keyed-state implementation (`hmac_state`, states wiped on drop) instead of their own allocating re-implementation; only the legacy MD5 one-shot keeps the generic code.
`hmac_state` itself was kept on purpose and NOT replaced by `primitives::hashalg::Hmac`: it precomputes the ipad/opad hash states (PBKDF2 does 100k+ MACs with one key), is clonable per message, and wipes both states on drop, which `hashalg::Hmac` does not (it wipes only the outer pad). Evidence: vendored crate 220 tests (release and debug; RFC 4231, 132 CPython HMAC vectors, PBKDF2, HKDF, RFC 6979), `tools/interop.py` 20 OK, FerroTLS 395 tests.
Consolidation is finished as far as it makes sense: what remains alongside `primitives` is FerroCrypto-only code (key formats, PEM/DER, KDFs, password hashing, legacy/SSH algorithms, keygen).

The list of modules and items FerroTLS needs from `ferrocrypto::primitives` (28 direct + `secret_rng`) is in docs/FERROCRYPTO-NEEDED.md.
