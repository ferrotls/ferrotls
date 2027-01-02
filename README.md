# FerroTLS

A TLS library in Rust with **no third-party dependencies**: its only dependency is the author's own FerroCrypto, taken from crates.io (`docs/FERROCRYPTO.md`, `docs/architecture.md`). That crate is published for Ferro-family dependency testing and is experimental and not security-verified, so the same caveat applies to FerroTLS. Library-first: a sans-IO engine
(`ferrotls::tls::engine`) with a high-level API (`ferrotls::api`, blocking streams and sans-IO calls) and a
poll-based async adapter (`ferrotls::aio`, runtime-agnostic).

> **Nothing in FerroTLS is Security-reviewed, Security-audited or Production-ready.** No independent audit exists.
> Everything below is *evidence* gathered by the author (tests, interop runs, tooling), not a guarantee.
> Report any flaw you find. See `SECURITY.md`.

## API reference

Build with `scripts/rustdoc.sh` (see docs/RUSTDOC.md): custom theme, front page for developers who do not know Rust.

## Publication purpose and availability

**Publication type: Internal ecosystem testing and dependency verification.**

This package is published on crates.io primarily to support the development, integration, and dependency-verification activities of the Ferro Library ecosystem and its associated Ferro Family projects. Its current publication is intended for Ferro ecosystem testing, not as a general public production release.

The publication supports: dependency-relationship checks between Ferro Family libraries; Cargo dependency-resolution and package-integration tests; version-compatibility checks; cross-library interoperability evaluation; identification of integration issues and dependency conflicts; and experimental development workflows across Ferro projects.

External developers may access, inspect, and test this package under the Apache License 2.0 and the experimental conditions documented here. Public availability on crates.io does not mean general availability, production readiness, final security verification, or stable API status.

- **Publication purpose:** Ferro Family dependency testing
- **General public release:** Not yet declared
- **Production readiness:** Not verified


Design rules: no insecure fallback (if a feature cannot be negotiated safely the handshake fails); certificate
verification is never silently disabled; optional or risky features are opt-in.

## Evidence labels

Planned / Implemented / Build-verified / Test-verified / Interoperability-verified / Security-reviewed /
Security-audited / Production-ready. They are not interchangeable. Only the first five are used for FerroTLS today.

## Supported features

| Area | What | Evidence |
|---|---|---|
| Protocol | TLS 1.3 (primary), TLS 1.2 (small AEAD-only subset, EMS mandatory by default (opt-in `allow_no_extended_master_secret()` for peers without it), no renegotiation). No TLS 1.0/1.1/SSL. DTLS 1.2 (RFC 6347) and DTLS 1.3 (RFC 9147), sans-IO, in `ferrotls::dtls`, `docs/DTLS.md`; DTLS-SRTP key export and fingerprint pinning; DTLS 1.3 KeyUpdate included, one listener serves both versions; DTLS 1.3 resumption with tickets and 0-RTT early data (0-RTT tested against itself only; no DTLS 1.2 resumption); DTLS is in the C ABI, C++ and Python bindings only). QUIC TLS hook (RFC 9001; no QUIC transport) in `ferrotls::quic`, see `docs/quic-integration.md` | Interop with OpenSSL 3.0.13 (TLS 1.3, TLS 1.2, DTLS 1.2, DTLS-SRTP), wolfSSL 5.9.4 (DTLS 1.3), Go crypto/tls |
| TLS 1.3 suites | ChaCha20-Poly1305, AES-128-GCM, AES-256-GCM (default); AES-128-CCM and CCM-8 (opt-in) | OpenSSL interop; CCM known answers from Python `cryptography` |
| TLS 1.2 suites | ECDHE with ECDSA/RSA + AES-GCM or ChaCha20-Poly1305; ECDHE-ECDSA AES-128-CCM and CCM-8 (opt-in) | OpenSSL interop (both roles) |
| Key exchange | X25519MLKEM768 (hybrid, default first, TLS 1.3), X25519, secp256r1, secp384r1; HelloRetryRequest; opt-in FFDHE ffdhe2048..8192 (TLS/DTLS 1.3, docs/FFDHE.md) | ML-KEM: 80 NIST ACVP vectors, OpenSSL 4 and Go oracle; handshakes against Go |
| Signatures / certs | Ed25519, ECDSA P-256/P-384, RSA-PSS signing (TLS 1.3, TLS 1.2) and PKCS#1 v1.5 signing for TLS 1.2 only (SHA-256/384), PKCS#1 verification; chain, hostname, name constraints, validity; CRL and OCSP stapling; pinned-key mode | Test-verified; OpenSSL-generated PKI |
| Sessions | Tickets (stateless, rotating keys), PSK resumption TLS 1.3 and 1.2, mutual TLS, SNI, ALPN, KeyUpdate, exporters, NSS key log (opt-in) | OpenSSL and Go interop |
| 0-RTT | Client and server, opt-in, replay guard; server hands data over only after the client Finished; opt-in partial early data on the client | OpenSSL interop, BoGo early-data tests |
| ECH (RFC 9849) | Client and server, outer-extension compression, retry_configs, GREASE, resumption, 0-RTT. HPKE KEMs X25519, P-256, P-384, P-521, X448; KDFs HKDF-SHA256/384/512; AEADs AES-GCM and ChaCha20-Poly1305 | Go 1.25 ECH interop (X25519, SHA-256 only); HPKE checked against RFC 9180 vectors, Go 1.27 `crypto/hpke` and a Python oracle; BoGo ECH tests |
| Delegated credentials (RFC 9345) | Server side signing and client verification, TLS 1.3 over TCP and QUIC, opt-in on both sides, delegated key Ed25519 or ECDSA (docs/DELEGATED-CREDENTIALS.md) | Self-tested only: 22 integration tests (Rust and C ABI), 4 unit tests; no foreign peer |
| Certificate compression (RFC 8879) | zlib only, server certificate only, TLS 1.3 over TCP and QUIC, opt-in on both sides (docs/CERT-COMPRESSION.md) | NSS selfserv/tstclnt both directions; CPython zlib cross-check of the decoder and the compressor; fuzz target |
| Platform trust | Linux bundle files; Windows and macOS root-store code | Linux Test-verified; Windows/macOS never run |
| Constant time | Own big-number, curve, AES (bit-sliced fallback), ML-KEM code | Valgrind ctgrind checks and dudect-style statistics (docs/TIMING.md); not a proof |
| Robustness | Hostile-peer tests, mutation fuzzing of every parser, coverage-guided fuzzer, ECH/HPKE input fuzzing | Test-verified; short campaigns only |
| QUIC TLS hook | Handshake bytes per level, secret events, ALPN, transport parameters, tickets, QUIC v1 and v2 keys, ECH, opt-in 0-RTT | In-memory tests, RFC 9001/9369 vectors, Go `QUICConn` interop, aioquic over real UDP packets (v1, v2) |
| C ABI and bindings | Sans-IO C ABI (`include/ferrotls.h`, 134 functions, ABI v1), header-only C++ wrapper, Go, Python, Ruby, PHP, Java (JDK 21) and Node.js bindings tested. Python, Go, Node.js, C++, Java, Ruby and PHP also have a high-level socket / stream / HTTPS layer (Steps 214-215). Kotlin, Swift, C#, Zig, Julia, Dart, Lua, Fortran are **written but untested** (no toolchains/packages here; CI workflow provided). All 16 spec languages are in the tree | C and C++ tests under Valgrind, Go test, Rust-side `tests/ffi.rs`; see `docs/bindings.md` |
| BoGo (BoringSSL runner) | 555 pass, 79 fail (known, triaged), 5,102 unimplemented features | docs/BOGO.md |

## Not implemented

Checked against the code and tests on 2026-12-23 (an older version of this list named features that have since been built:
external PSKs and `psk_ke`, TLS 1.3 retry cookies, AES-256-CCM in TLS 1.2, the DNS HTTPS-record lookup `ferrotls::dns`, DTLS resumption
and DTLS 1.3 0-RTT; their status and limits are in `docs/OPEN-ITEMS.md`). What is still missing:

* **Declined on purpose (security):** TLS 1.0/1.1, static-RSA key exchange and CBC suites, server-side 0.5-RTT delivery of early data
  (early data is delivered only after the client Finished, so replayed flights deliver nothing), resumption together with client
  certificates (a server with a client-certificate policy issues and accepts no tickets).
* **Not built:** certificate compression beyond zlib (no brotli, no zstd) and for client certificates;
  HPKE ExportOnly AEAD and SHAKE/TurboSHAKE KDFs; DNSSEC validation and DoH/DoT for the HTTPS-record lookup (UDP/TCP only); a QUIC transport
  (only the TLS hook exists, tested in memory, no QUIC peer); a shipped multi-server ticket/replay store (you write a `TicketReplayStore`
  over your own database); DTLS in 8 of the 13 language bindings was written but not all were run (see `docs/OPEN-ITEMS.md` C).
* **Written but never run here:** Windows/macOS root-store code, CI workflows, tokio/futures wrappers against the real crates.
  Only Linux x86-64 has been built and tested.

Licensed under Apache-2.0 (`LICENSE`, `NOTICE`).

## Numbers (measured 2026-11-20, Linux x86-64)

`cargo test --release`: 770 passed, 0 failed (Step 215 run; earlier counts in this file were older) (the ignored ones are the slow timing checks, run with
`--ignored`), no warnings. Interop scripts live in `scripts/` (`interop_openssl.sh`, `interop_tls12.sh`,
`interop_ccm.sh`, `interop_ccm12.sh`, `interop_early.sh`, `interop_go_ech*.sh`, `hpke_oracle_go.sh`, ...); they need
the corresponding external tool (OpenSSL, Go) and were passing at the time of the last change to the area they cover.

## Where to read more

* `docs/api.md` – the high-level API and what it does not promise
* `docs/SNI-SERVER.md` – a server that picks its certificate from the ClientHello (SNI callback, `ServerSession::accept`, certificates from FerroCrypto's `x509_build`)
* `docs/architecture.md` – layers, design decisions, future adapter targets (none implemented)
* `docs/quic-integration.md` – the QUIC TLS hook
* `docs/DTLS.md` – DTLS 1.2 and 1.3: scope, limits, evidence
* `docs/api.md` – includes session cache, client certificate selection and STARTTLS (`ferrotls::starttls`)
* `docs/bindings.md` – the C ABI and per-language status
* `docs/certificates.md` – validation, revocation, trust roots, local CA
* `docs/interoperability.md` – what was run against what, and what was not
* `docs/security.md` – threat model, evidence and limits (no audit)
* `CONTRIBUTING.md`, `SECURITY.md`, `fuzz/README.md`; examples: `tls_client`, `tls_server`, `mutual_tls`, `quic_tls_hook`
* `docs/STATUS.md` – full status, step-by-step history (steps 1-52), known weaknesses
* `docs/SUPPORT_MATRIX.md` – platforms and optional suites
* `docs/BENCH.md` (rough benchmarks), `docs/TLS12.md`, `docs/TIMING.md`, `docs/SECRET_PATH_REVIEW.md`, `docs/BOGO.md`

## License
Apache License 2.0: see `LICENSE` and `NOTICE`. Experimental software: not security-reviewed, not production-ready (docs/STATUS.md).
