# FFDHE (RFC 7919) in TLS 1.3 — Step 179

FerroTLS can negotiate the finite-field groups ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144 and ffdhe8192 (codepoints 0x0100..0x0104)
in TLS 1.3 and in DTLS 1.3. They are **opt-in**: `KeyExchangeGroup::DEFAULT` is unchanged, and an FFDHE group is only offered or
accepted when it is listed in `with_groups`. Not available: TLS 1.2 / DTLS 1.2 DHE cipher suites, ffdhe1024, custom DH groups
(RFC 7919 section 5 shows why a peer-chosen group is a bad idea), ServerKeyExchange-style parameters.

```rust
let cfg = ClientConfig::new(&roots)?.with_groups(&[KeyExchangeGroup::X25519, KeyExchangeGroup::Ffdhe3072])?;
```

## What the code does (src/tls/ffdhe.rs, src/tls/kx.rs)
* Primes: the RFC 7919 appendix A safe primes, generator 2, embedded as hex.
* Secret exponent: 29/32/39/44/48 bytes (about twice the security strength, RFC 7919 appendix A.1) from the system RNG, never zero.
* Public value and shared secret are always exactly as long as p, left-padded with zero bytes (RFC 8446 section 7.4.1). This is what
  tlsfuzzer's `test-tls13-dhe-shared-secret-padding.py` checks.
* Peer value: must be exactly p bytes long and satisfy 1 < y < p-1, otherwise `illegal_parameter` (RFC 8446 section 4.2.8.1).
* Exponentiation is `ferrocrypto::primitives::bignum::Mont::modexp` (constant time in the exponent: fixed 4-bit windows, masked table
  select). Valgrind check (Step 180): `scripts/ctcheck.sh ffdhe2048` and `ffdhe3072` report CLEAN with the exponent marked secret, and the
  harness's deliberately leaky control is still detected. All five groups (2048 to 8192) are CLEAN since Step 181. Statistical timing (`tests/timing.rs::ffdhe_agree_exponent_class`, ignored by default; 2048 and 3072 only; exponent "1 vs random" and "all ones vs random"): max |t| 1.1 to 2.3 at 4500/2400 samples per class and again 1.1 to 1.9 at 15000/8000 (threshold 4.5; one machine, shared, no cache model).
* The shared secret no longer has to fit `hashalg::Secret` (64 bytes), so `Ephemeral::agree/accept` return `kx::Shared` (heap, zeroed on
  drop, constant-time `==`). This is an internal type; `KeyExchangeGroup` (public) got five new variants, so an exhaustive `match` on it
  in user code stops compiling.

## How the primes were checked
Three independent checks (a script, not shipped; numbers reproduced in Step 179):
1. wolfSSL's `dh_ffdheNNNN_p` tables and OpenSSL's named-group parameters (`openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdheNNNN`,
   read with `openssl asn1parse`) are byte-identical for all five sizes.
2. Each has the RFC structure p = 2^n - 2^(n-64) + (floor(2^(n-130) * e) + X) * 2^64 - 1 with the RFC's X (560316, 2625351, 5736041,
   15705020, 10965728), computed from e with big-integer arithmetic.
3. p and (p-1)/2 pass 20 Miller-Rabin rounds (probabilistic, not a proof).
The tlsfuzzer repository's `ffdhe*.pem` files are random DH parameters, not RFC 7919 primes, and were not used.

## Evidence
| What | Result |
|---|---|
| unit tests (ffdhe.rs, kx.rs) | prime shape, agreement, invalid shares (0, 1, p-1, p, wrong length) refused |
| tests/api.rs `groups` | FerroTLS<->FerroTLS 2048/3072/4096; never in default; default client vs FFDHE-only server fails; TLS 1.2 refuses; HelloRetryRequest switches to FFDHE |
| tests/dtls13.rs | DTLS 1.3 FerroTLS<->FerroTLS with 2048 and 3072 (no real DTLS peer) |
| `scripts/interop_ffdhe.sh` (33 checks with `BOTAN`, `MBED`, `WOLFSSL_EX`+`WOLFSSL_ROOT` set) | OpenSSL 3.0.13 both directions for all five groups, fail-closed check, wolfSSL client and server with ffdhe2048 (wolfSSL's example programs only offer 2048 with `-y`), Botan 3.15 tls_client/tls_server and Mbed TLS ssl_client2/ssl_server2 both directions for all five groups |
| `scripts/interop_nss.sh` | NSS: FerroTLS client -> selfserv with FF2048/3072/4096, tstclnt -> FerroTLS server with all five; 52 checks in total |
| tlsfuzzer | `test-tls13-ffdhe-groups` 62/62, `test-tls13-ffdhe-sanity` 7/7, `test-tls13-dhe-shared-secret-padding -n 0`: 1800 pass, 2 fail (secp521r1 and x448, not implemented), `serverhello-random`: only secp521r1 probes fail |

## Limits
* Not run: LibreSSL (no FFDHE in TLS 1.3), Go, GnuTLS, rustls against FFDHE. wolfSSL only with 2048. Botan and Mbed TLS are DTLS-less here, so DTLS 1.3 FFDHE has only the FerroTLS<->FerroTLS test.
* Cost, `cargo run --release --example ffdhe_time` (2 cores shared, 3 runs, one key pair or one agree each; rough): ffdhe2048 about 0.8-1.3 ms, 3072 about 1.9-3 ms, 4096 about 4-5 ms, 6144 about 10-12 ms, 8192 about 20-21 ms per operation. A handshake does one generate and one agree per side. Compare X25519 at microseconds.
* Statistical timing only for 2048 and 3072 (4096+ are Valgrind-only).
* The 6144/8192 groups are in the code and in the OpenSSL, NSS, Botan and Mbed TLS interop; the tlsfuzzer scripts only use 2048 and 3072.
