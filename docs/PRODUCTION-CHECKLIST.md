# Before FerroTLS is used where a failure matters

Written 2026-11-29 (Step 92); item notes refreshed 2026-12-30. FerroTLS is not security-reviewed and is not claimed to be production-ready. This is the list of what has to happen first, in an order that makes sense, with who can do it,
the command or evidence that closes it, and what it would NOT prove. Details of every open item: docs/OPEN-ITEMS.md.

| # | Item | Who / needs | Closed when | Does not prove |
|---|------|-------------|-------------|----------------|
| 1 | **Publish FerroCrypto** with `primitives`, `ctcheck` and the `black_box` fix (`vendor/VENDOR.md`, changes 1-4), then follow "Publishing FerroCrypto, then switching over" there | the FerroCrypto owner; crates.io | FerroTLS builds with only `ferrocrypto = "<version>"` in Cargo.toml (no `.cargo/config.toml`, no `vendor/`); `Cargo.lock` committed | that FerroCrypto itself is correct |
| 2 | **Re-run the constant-time check on the published crate** | anyone with Valgrind | `scripts/ctcheck.sh` and `scripts/ctcheck_handshake.sh`: all CLEAN and the leaky control detected (Step 91: 18/18 and 16 on the vendored copy. 2026-12-30: `scripts/ctcheck.sh` 23 CLEAN; FerroCrypto's `tools/ctcheck.sh` 55 CLEAN + 3DES-CBC known-leaky; `ctcheck_handshake.sh` not re-run since Step 91) | timing on real hardware (docs/TIMING.md is statistical, partial) |
| 3 | **Run CI** (see `docs/CI.md`; `.github/workflows/ci.yml`: Linux, Windows, macOS; FreeBSD and MSRV 1.85 per STATUS.md) | a GitHub repository with Actions | green runs; fix or gate what fails; only then update `docs/SUPPORT_MATRIX.md` from the real results | behaviour on exotic targets, big-endian, 32-bit |
| 4 | **Full BoGo run** | a machine with the Go version BoringSSL needs and a BoringSSL checkout: `BORINGSSL=/path scripts/bogo.sh out.log` | compare with the last recorded full run in docs/BOGO.md (PASSED 554, UNIMPLEMENTED 5102, FAILED 80, before the DTLS steps); every FAILED explained in docs/BOGO.md | RFC 8446 compliance (the suite is a bar to clear, not a certificate); BoGo DTLS cases are not wired |
| 5 | **Interop beyond wolfSSL/OpenSSL**: BoringSSL, Go crypto/tls, rustls (TLS and QUIC), picotls/quiche for QUIC, Mbed TLS or another second DTLS 1.2/1.3 peer | someone with those builds; the scripts in `scripts/interop_*.sh` are the model | one script per peer, all PASS; DTLS 1.3 0-RTT stays self-tested until a peer supports it | every extension combination |
| 6 | **Independent security review** of `primitives` (constant-time ECDSA/ECDH, AES, ChaCha20-Poly1305, Ed25519, X25519/X448, ML-KEM, RSA) and of the protocol state machines (TLS 1.2/1.3 handshake, DTLS retransmission/fragmentation, cookie and pending-hello pool, tickets, replay guard, early data) | an outside reviewer; give them docs/SECRET_PATH_REVIEW.md, docs/security.md, docs/TIMING.md | a written report; findings fixed with regression tests | that no bug remains |
| 7 | **Long fuzzing** of every target (`scripts/fuzz.sh <seconds> [target]`, targets in `examples/fuzz.rs`): days per target, with a persistent corpus, ASan/UBSan builds, and the DTLS targets (`dtls13_datagram`, `dtls_auto`) | CPU time (or OSS-Fuzz style infrastructure) | no crash in the agreed budget; corpus kept in the repository or a bucket | absence of logic bugs |
| 8 | **Run the Node.js binding** (and re-run Python, Ruby, PHP, Go, Java on release builds): `npm install koffi`, then `bindings/node/test` | a machine with network | its tests pass; the DTLS/0-RTT/padding calls are exercised | the 8 languages with no DTLS binding |

## One command for items 2, 4, 5 (partly), 7 (short) and 8
`scripts/verify_all.sh` runs everything the local machine can and writes `verify-report.txt`; see docs/RUN-ME.md. Items 1, 3 and 6 need a repository, a publisher and an outside reviewer.

## Decide, not build
* Which deployment is meant. If it is TLS 1.3 clients/servers only, items 1-6 matter most; DTLS and the DTLS bindings can wait. If it is IoT/WebRTC DTLS, items 5 and 7 for the DTLS targets come first.
* Whether post-handshake client authentication (TLS 1.3 over TCP and DTLS 1.3), external PSKs / `psk_ke`, and AES-256-CCM in TLS 1.2 are needed. They exist but are young (see docs/OPEN-ITEMS.md, section C, and the limits in CHANGELOG.md).
* Whether the pending-hello pool (64 places, one-second residency, Step 90) is enough against spoofed first fragments for the expected traffic, or whether the first hello must always go through the cookie round (give up 0-RTT for hellos in pieces).

## What to tell users meanwhile
"Independently implemented, not security-reviewed, tested against itself, wolfSSL, OpenSSL, Go and aioquic; CI and BoGo not run on the current tree." Nothing stronger is supported by the evidence.

## Where each item stands (2026-12-30)
1. Not done (the owner publishes). 2. Done on the vendored copy only (see row 2). 3. Workflows written, never run on a hosted runner (`docs/CI.md`). 4. Not re-run on the current tree. 5. Only OpenSSL, curl and the author's own tests were run again this week. 6. Not done. 7. Short runs only. 8. Python, Go, Java, Node, PHP, Ruby, C and C++ were re-run on 2026-12-29/30 and passed; C#, Dart, Fortran, Julia, Kotlin, Lua, Swift and Zig have never been run.
