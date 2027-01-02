# Timing measurements

`tests/timing.rs` (dudect-style: fixed-vs-random secret classes, interleaved at random, Welch t-test at 7 outlier-crop
thresholds, |t| > 4.5 repeating on fresh samples = leak). Run:

    cargo test --release --test timing -- --ignored --nocapture --test-threads=1
    FERRO_TIMING_SCALE=10 ...   # 10x samples: slower, more sensitive

A positive control (an early-exit comparison, deliberately leaky) must be detected (|t| in the thousands); this proves the
harness can see a leak on the machine it runs on.

## Measured (Intel Xeon 2.3 GHz VM, rustc release, x86-64; one run each, quiet machine)
AES-128/256 soft block and key schedule, AES-GCM seal, ChaCha20-Poly1305 seal (key and data classes), `ct::eq`, X25519,
Ed25519 (sign, public key, scalar reduction, mul-add), P-256 and P-384 (public key, ECDSA sign, ECDH), RSA-2048 modexp
(exponent and base classes): no |t| above 4.5 at the sample counts printed by the test.

## Leaks the measurements found, and fixed
1. **Ed25519 `reduce512`/`cond_sub_l`** (|t| about 1250 for a fixed vs random input): the source used a mask to select, but LLVM
   compiled the mask from `overflowing_sub` flags into conditional jumps on the borrow. The reduced value includes the
   signing nonce. Fixed: wide-arithmetic borrow + `black_box` on the mask. After: |t| about 1.5.
2. **`bignum` (used by P-256, P-384, RSA)** (P-256 ECDH |t| about 8 at 16,000 samples; public key about 5.7): same pattern in
   `cond_sub`, `add_mod`, `msub`, `ct_lt`. Fixed the same way (`adc`/`sbb` + `black_box`). After: |t| about 1 to 2.

## Valgrind check (ctgrind method): `scripts/ctcheck.sh`
Secrets are marked as uninitialised memory; memcheck reports every conditional jump or memory address that depends on them
(`examples/ctcheck.rs`). It checks the compiled code of THIS build, covers every executed path, and does not need many
samples, so it found what the statistical test could not:

3. **Table selection in P-256/P-384 `select` and RSA `modexp`**: LLVM compiled the mask `(i == secret_nibble)` into a real
   `cmp; jne` on the secret nibble (visible in the assembly). The statistical test did NOT see it (the effect is a few
   mispredicted branches inside a long operation). Fixed with `black_box` on the mask. After: 0 errors.
4. **`pad` in ECDSA/ECDH**: it scanned for leading zero bytes of the ECDSA nonce and of the ECDH shared secret, so time
   depended on them (the leak class behind "Minerva"-style nonce attacks, here at probability 1/256 per byte). Fixed: a value
   no longer than the field size is padded by length only.

Result now: AES-128/256 (bit-sliced), AES-GCM, ChaCha20-Poly1305, Poly1305, HMAC/HKDF, `ct::eq`, X25519, Ed25519,
P-256, P-384, RSA modexp: 0 errors. A deliberately leaky control is detected on every run (the script fails if it is not).
Suppressions (`scripts/ctcheck.supp`) are only for branches whose outcome is public by design: AEAD tag verdict, "scalar is
zero", "s is zero, retry" (probability 2^-256), "point at infinity". Each matches only the named function's own frame.

### Whole handshakes: `scripts/ctcheck_handshake.sh`
Built with `--features ctcheck` (off by default, no dependencies; it only adds Valgrind markers). Keys and certificates are made
first by a normal build, then in-memory client/server handshakes run with every random value and every private key marked
secret, and the things the protocol publishes (ciphertext and tags, signatures, public keys, Finished values, authenticated
plaintext) marked public. Covered: ECDSA P-256 server with AES-128-GCM/X25519, AES-256-GCM/P-384, ChaCha20-Poly1305/P-256;
Ed25519 pinned; RSA-PSS server; PSK resumption with tickets; application data, KeyUpdate, close_notify. Result: 0 errors.
Findings fixed on the way:
5. **RSA `strip(d)`**: signing looked for the leading zero bytes of the private exponent, so time depended on them. The
   exponent is now widened by length only (`exponent_width`).
6. **Base64 of private keys** used a table lookup indexed by the key bytes (encode) and a table search (decode), in
   `PEM` export and import. Both are now branch-free arithmetic, tested against the table for every input.
Suppressions added, each a public decision: X25519 "all-zero result" rejection (RFC 7748 6.1) and the zero-retry of key
generation (probability 2^-256).
Needs a `ctcheck` build and Valgrind; the feature must never be enabled in a production build.

Not covered by the Valgrind run: the hardware AES-NI path (Valgrind runs the software path), cache-line effects of a table whose index is public, anything the
harness does not mark as secret, and any code path the example does not execute.

## What this does NOT show
* A pass is "no leak found with N samples on this machine and compiler", not a proof. Small leaks need many more samples;
  RSA ran at 300 to 3,000 samples (slow operation), so its sensitivity is low.
* `black_box` is not a language-level guarantee. A different compiler version, target or optimisation level can reintroduce
  branches; rerun this test after any toolchain change. Reading the assembly of the secret paths is the stronger check
  and has been done only for `reduce512`.
* Not measured by the statistical test: RSA signing end to end (random salt; the key class needs many keys), ticket sealing, HKDF/HMAC with secret
  keys, ECDSA nonce generation, the Poly1305 one-time key path as a separate unit, cache-timing attacks (no cache model),
  other CPUs, other operating systems, hardware AES-NI paths (constant time by the hardware instruction).
* Remote timing noise (network) is not modelled.

## AES-CCM (steps 28, 30; checked in step 33)
CCM uses the same AES block backend as GCM (AES-NI when present, the bit-sliced software S-box otherwise), CBC-MAC and counter mode, so there is no new secret-indexed table. Checked:
* `scripts/ctcheck.sh` targets `aes-ccm` and `aes-ccm8` (secret key and plaintext; seal, open with the right tag, open with a forged tag): CLEAN. The script now builds the harness with `--features ctcheck`, because the tag-verdict bit is declassified with a marker inside `Ccm::open` (it is public: the peer sees the alert); without the marker Valgrind flagged exactly that one branch, nothing else. The deliberate-leak control is still detected.
* `scripts/ctcheck_handshake.sh` cases `ecdsa-ccm-p256`, `ecdsa-ccm8-x25519`, `tls12-ecdsa-ccm`, `tls12-ecdsa-ccm8` (whole handshakes plus traffic, CCM enabled on both ends): CLEAN; all earlier cases still CLEAN.
* `tests/timing.rs::ccm_cbc_mac_and_ctr_vs_data_and_key` (dudect-style, 15,000 samples per class, one run): |t| between 0.8 and 2.4 for data class, key class and "forged tag differs in first byte vs last byte" on both tag lengths, against the 4.5 threshold.
Limits: Valgrind sees branches and addresses, not instruction timing; the statistical run is one run on one machine with AES-NI, so the software AES path under CCM was covered by Valgrind only; no cache-timing model; not an audit.

## P-521 (step 34)
`scripts/ctcheck.sh` target `p521` (public key, ECDSA signing, ECDH with a secret scalar): CLEAN. The new private-scalar range check in `CtCurve` initially made all three curves report one branch; its verdict bit is now declassified (valid keys always pass) and all three are CLEAN. No statistical timing run was made for P-521.

## X448 (step 35)
`scripts/ctcheck.sh` target `x448` (public key and DH with a secret scalar): CLEAN after declassifying the single "shared secret is all zero" verdict bit. Valgrind only; no statistical timing run, and the implementation is a straightforward ladder on the generic Montgomery code, not a tuned one.

## Statistical runs for P-256, P-384, P-521 and X448 (step 36)
Command: `FERRO_TIMING_SCALE=12 cargo test --release --test timing -- --ignored --nocapture --test-threads=1 nist_curves` and `FERRO_TIMING_SCALE=40 ... x448`. One run each, one machine (x86_64 Linux container), max |t| over the outlier-cropping thresholds, threshold 4.5:
| operation (secret class: sparse/low-weight scalar vs random) | samples per class set | max abs t |
|---|---|---|
| P-256 public key / ECDSA sign / ECDH | 4800 | 2.3 / 0.8 / 1.5 |
| P-384 public key / ECDSA sign / ECDH | 1800 | 0.5 / 1.5 / 1.0 |
| P-521 public key / ECDSA sign / ECDH | 1200 | 1.1 / 1.1 / 1.1 |
| X448 low weight vs random / all ones vs random | 6000 | 1.5 / 1.1 |
The positive control (early-exit comparison) shows max |t| of 800 to 1400 in the same build, so the harness does see leaks. Lower sample counts for the larger curves make those runs less sensitive; the machine is shared and noisy; no cache-timing model; other CPUs untested.
