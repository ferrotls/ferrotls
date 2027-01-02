# Secret-path review (author's own, 2026-11-05)

Scope: which code touches secret values (private keys, nonces, shared secrets, traffic secrets, ticket keys) and whether
its control flow or memory addresses depend on them. This is a **self-review by reading the code**, not an
independent review and not a timing measurement. "Constant-time" below means "no secret-dependent branches or table
indices found by reading"; the compiler and CPU can still introduce variable time.

| Component | Secret inputs | Finding | State |
|---|---|---|---|
| AES (AES-NI path) | key, data | hardware instructions; key schedule now uses the computed S-box | no secret-dependent flow |
| AES (software path) | key, data | **changed**: the S-box table lookup (cache-timing leak) is replaced by a bit-sliced GF(2^8) inversion plus the affine map; checked equal to the table for all 256 inputs. Roughly 40x slower than a table. | no secret-dependent flow found |
| GHASH | hash key H | bitwise multiply with masks | no secret-dependent flow found |
| ChaCha20, Poly1305 | key, data | add-rotate-xor, no tables; Poly1305 limb arithmetic without branches | no secret-dependent flow found |
| SHA-256/384/512, HMAC, HKDF | key material | fixed-flow compression functions | no secret-dependent flow found |
| X25519 | scalar | Montgomery ladder with constant-time swaps; low-order result check via `ct_eq` | no secret-dependent flow found |
| Ed25519 | seed, nonce scalar | fixed-window scalar multiplication with `select`; `ge_l` branches only on the public `S` of signatures | no secret-dependent flow found |
| P-256/P-384 ECDSA sign, ECDH, key generation (`CtCurve`) | private scalar, nonce | 4-bit windowed multiplication with table selection by masks over fixed loops; Montgomery arithmetic with masks. **Changed**: leading-zero stripping of the scalar (a scan whose length depended on the secret) is gone; zero tests of secret values use `ct_is_zero`; the private key range check at load time uses `ct_lt`. Inversion uses Fermat with a public exponent. | no secret-dependent flow found |
| P-256/P-384 verification (`nist::Curve`) | none (public data) | variable-time arithmetic is acceptable here. Its private-key functions (`generate`, `ecdsa_sign`, `ecdh`) are not used outside tests. | not used with secrets |
| RSA-PSS / PKCS#1 signing | private exponent d | constant-pattern Montgomery exponentiation with masked table selection. **Changed**: PKCS#1 v1.5 `sign` now uses d at full modulus width as `sign_pss` already did. No CRT, **no blinding** (a fault or a power/EM attack is out of scope). The signature is verified before return (fault check) in PSS. | no secret-dependent flow found; no blinding |
| Session ticket sealing | ticket key | ChaCha20-Poly1305 with tag comparison by `ct_eq`; key name comparison is on public data | fine |
| PSK binder, Finished | MAC keys | compared with `ct_eq` | fine |
| Record layer | traffic keys | AEAD tag comparison by `ct_eq`; sequence numbers are public | fine |

Known gaps (not fixed, stated plainly):
* No measurement of any primitive's timing (no dudect-style test, no hardware counters).
* The compiler may turn masked code into branches; assembly was not inspected.
* RSA has no blinding and no CRT. Prefer ECDSA or Ed25519 for server keys.
* Heap copies: `Vec<u8>` intermediates inside the elliptic-curve and RSA code are not all zeroized on drop.
* Software AES is slow; on machines without AES-NI, ChaCha20-Poly1305 is the better choice (it is also the default).
