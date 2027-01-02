# Support matrix (state of evidence, 2026-11-17; platform rows unchanged since 2026-11-04)

| Platform | Build | Randomness | System roots | Tests |
|---|---|---|---|---|
| Linux x86-64 | Build-verified | /dev/urandom, Test-verified | `from_system` reads standard bundle paths | Test-verified, OpenSSL interop-verified |
| Linux other CPUs | not built | same; software AES fallback is not constant-time | same | not run |
| Windows | not built | BCryptGenRandom, Implemented, never built | `from_system` reads the ROOT store via crypt32 (Implemented, FFI type-checked on Linux, never run; docs in src/tls/sysroots.rs) | not run |
| macOS / iOS | not built | getentropy, Implemented, never built | `from_system` reads Apple anchors via Security.framework (Implemented, FFI type-checked on Linux, never run; admin/user keychain roots NOT read) | not run |
| FreeBSD / OpenBSD / NetBSD | not built | getentropy, Implemented, never built | standard bundle paths, untested | not run |
| Others | not built | `Unsupported` error | error | not run |

Protocol: TLS 1.3 (primary) and TLS 1.2 (compatibility subset, docs/TLS12.md). TLS 1.0/1.1/SSL: not implemented. See docs/STATUS.md for the full list of what is and is not implemented.

Key exchange groups (TLS 1.3): X25519MLKEM768 (0x11EC, post-quantum hybrid, default first choice), X25519, secp256r1, secp384r1. The hybrid is TLS 1.3 only. Verified against OpenSSL 4 (ML-KEM itself, `scripts/mlkem_oracle.py`) and Go 1.27 crypto/tls (full handshakes both directions, `scripts/interop_go_mlkem.sh`). Opt-in (Step 179, docs/FFDHE.md): ffdhe2048..ffdhe8192 in TLS 1.3 and DTLS 1.3, not in the default list. Not offered: ML-KEM-only groups, secp256r1/ML-KEM and secp384r1/ML-KEM hybrids, secp521r1, FFDHE in TLS 1.2, custom DH groups.

Certificate compression (RFC 8879): zlib only, server and client certificate (not in post-handshake authentication), TLS 1.3 (TCP and QUIC), opt-in (docs/CERT-COMPRESSION.md). Not implemented: brotli, zstd, DTLS 1.3.

BoGo (latest full run): 554 of ~8,100 cases pass, 80 fail (known, triaged), 5,102 are unimplemented features; see docs/BOGO.md.

Optional suites (opt-in, never default): TLS 1.3 AES-128-CCM (0x1304) and AES-128-CCM-8 (0x1305); TLS 1.2 ECDHE-ECDSA-AES128-CCM (0xC0AC) and -CCM-8 (0xC0AE). ECH/HPKE KEMs: X25519, P-256, P-384, P-521, X448; KDFs HKDF-SHA256/384/512; AEADs AES-128/256-GCM, ChaCha20-Poly1305.
