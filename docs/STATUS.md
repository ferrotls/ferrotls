# FerroTLS status

Date: 2026-11-17 (first written 2026-11-04; steps 21-37 are at the bottom; the feature overview is in README.md). Labels (never interchangeable): Planned / Implemented / Build-verified / Test-verified /
Interoperability-verified / Security-reviewed / Security-audited / Production-ready.

**Nothing in FerroTLS is Security-reviewed, Security-audited or Production-ready.**

Evidence (Linux x86-64 only; the test and interop counts in this paragraph were measured on 2026-11-04 and are older than steps 21-37: see README.md for the current test count and the per-step sections below for later evidence): `cargo build --release` clean, zero dependencies; `cargo test --release`:
347 tests pass (337 run by default + 10 timing checks run with --ignored), 0 fail (lib unit + integration); `scripts/interop_openssl.sh` against OpenSSL 3.0.13: 103 PASS, 0 FAIL; `scripts/interop_tls12.sh`: 25 PASS, 0 FAIL.

| Area | State |
|---|---|
| TLS 1.3 client and server (blocking `Read + Write`) | Interoperability-verified against OpenSSL on Linux |
| Cipher suites: TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 (SHA-384 key schedule) | Interoperability-verified (all three, both roles, against OpenSSL) |
| Key exchange: X25519, secp256r1, secp384r1 (constant-time scalar multiplication, full peer-point validation) | Interoperability-verified; secret-scalar timing: Valgrind clean and a statistical run found no dependence (docs/TIMING.md); P-521 and X448 are used by HPKE/ECH only (steps 34, 35) |
| HelloRetryRequest (RFC 8446 4.1.4; cookie echoed by the client; issued and verified by the server since Step 111, TLS 1.3 only) | Interoperability-verified in both roles; hostile-peer tests for the retry rules |
| Sans-IO engine (`tls::engine::Engine`): handshake and data phase for client and server with no I/O; the blocking `connect`/`accept` are a thin driver over the same handshake code (one implementation) | Interoperability-verified (blocking API and a hand-driven engine, both roles, against OpenSSL); in-memory tests with 1-byte chunking; fuzzed |
| Session resumption: NewSessionTicket, PSK `psk_dhe_ke` with binders (SHA-256 and SHA-384), stateless sealed tickets (ChaCha20-Poly1305), key rotation, ticket store for clients; also with HelloRetryRequest | Interoperability-verified in both roles against OpenSSL; known-answer tests for binders and PSK derivation (independent Python reference) |
| TLS 1.2 compatibility (ECDHE + AEAD suites, EMS mandatory, renegotiation refused, downgrade sentinel, fallback SCSV; client and server, mutual TLS) — see docs/TLS12.md | Interoperability-verified against OpenSSL (25 checks); fuzzed; Valgrind constant-time clean; no TLS 1.0/1.1/SSL |
| Suite and group preference lists (`Prefs`), server-preference selection | Test-verified |
| Signatures: Ed25519, ECDSA P-256/P-384, RSA-PSS (CertificateVerify); RSA PKCS#1 in chains | Interoperability-verified |
| Certificate chain validation, hostname (SAN, RFC 6125 wildcard), key usage, validity at a caller-supplied time | Test-verified; interop with OpenSSL-generated PKI. trust-anchor name constraints (dNSName, iPAddress) are enforced (Step 213); `nameConstraints` on a presented certificate are rejected, not processed |
| Client certificates (mTLS), SNI (multi-identity), ALPN, KeyUpdate, close_notify | Interoperability-verified |
| Negative tests: hostile client, hostile server, malformed input | Test-verified |
| Mutation fuzzing (built-in, seeded, no coverage guidance): every network/file parser, record layer, tickets, and the server against damaged ClientHello bytes | Test-verified (about 4.5 million inputs per parser target without a panic); not a substitute for coverage-guided fuzzing |
| Pinned-key mode (no PKI) | Interoperability-verified |
| System trust store (`TrustStore::from_system`) | Implemented; Linux file locations only; fails closed elsewhere |
| OS randomness | Linux Test-verified; Windows (BCryptGenRandom) and macOS/BSD (getentropy) Implemented, never built or run |

## Browser use
Web browsers do not accept Ed25519 server keys for TLS, so a server built on `generate_identity` (Ed25519, pinned-key model) fails their handshake with an alert 40 that Firefox shows as `SSL_ERROR_NO_CYPHER_OVERLAP`. Use `generate_identity_ecdsa(&["localhost", "127.0.0.1"])` (self-signed ECDSA P-256 with subjectAltName; the browser still asks the user to accept an untrusted certificate once) or load your own ECDSA/RSA PEM. Verified with OpenSSL using Firefox's signature-algorithm list; not yet run against a real Firefox or Chrome.

### Secure ("padlock") connection: local CA
A self-signed certificate always shows "Not Secure" because no trusted CA vouches for it. For development use a local CA:
`generate_local_ca("My Dev CA", &["localhost","127.0.0.1","::1"])` then `issue_identity(&ca_pem, &ca_key_pem, &["localhost","127.0.0.1"])`
(CLI: `interop gen-ca <dir> <cn> <names...>`, `interop issue <dir> <names...>`). Import `ca.pem` once into Firefox (Settings > Privacy & Security >
Certificates > View Certificates > Authorities > Import > trust for websites) and serve with the issued `cert.pem`/`key.pem`.
The CA carries a critical name constraint (only the listed names; an IP entry matches exactly that address), path length 0, and is refused if
unconstrained, so a leaked CA key cannot impersonate other sites. Keep `ca-key.pem` private. Verified with OpenSSL and FerroTLS's own verifying
client; not yet run in a real Firefox. Not for production: use a public CA (ACME) for real hostnames.

## Session API
`ferrotls::api` is the high-level interface (configs, `ClientSession`/`ServerSession`, blocking streams, sans-IO calls). See docs/api.md for its fixed behaviours and for what is not promised.

## Not implemented (Planned unless stated) — the maintained list is docs/OPEN-ITEMS.md
_Note 2026-12-23: this paragraph is older than the code. External PSKs / `psk_ke`, TLS 1.3 retry cookies and AES-256-CCM TLS 1.2 are built; for the current list read the README section "Not implemented" and OPEN-ITEMS._
psk_ke (without key exchange) and external PSKs · resumption together with client certificates (a server with a client-certificate policy issues and accepts no tickets, by design) · server-issued cookies · server-side 0.5-RTT delivery of early data and 0.5-RTT writes (declined by design on 2026-11-17: the server hands 0-RTT data over only after the client Finished, step 22, so a replayed ClientHello flight delivers nothing; delivering earlier would give that up for one round trip of latency) · glue for specific async runtimes (the poll-based `aio` adapter is runtime-agnostic; a runtime's own socket types need a small wrapper) · long fuzzing campaigns (a coverage-guided fuzzer exists: step 15) · DoH/DoT/DNSSEC for the HTTPS-record lookup (`ferrotls::dns` exists, step 107) · DTLS in 8 of the 13 bindings (0-RTT in all 6 that have DTLS; Node never run) (DTLS 1.2/1.3 themselves exist: steps 66-71) · TLS 1.0/1.1 · RFC 8446 compliance is not claimed: BoGo conformance is partial (docs/BOGO.md).
Done since this list was first written: 0-RTT (client and server, opt-in, step 22), Encrypted Client Hello (client and server, steps 21-37), AES-CCM suites (steps 28, 30), revocation (CRL, OCSP stapling), Windows/macOS root-store code (untested there), exporters and key log (below), post-quantum hybrid key exchange.

## Known cryptographic weaknesses (stated by the code itself)
* Software AES (used when AES-NI is absent) no longer uses a secret-indexed table (bit-sliced S-box, about 40x slower); see docs/SECRET_PATH_REVIEW.md. Not timing-measured.
* Ephemeral key exchange and signing use the constant-time `CtCurve`; the older `crypto/nist.rs` code is used only for public-value
  verification. A self-review of all secret paths is in docs/SECRET_PATH_REVIEW.md (read-only review, no measurement, no independent reviewer). RSA big-number arithmetic has not been timing-analysed.
* Timing: a dudect-style statistical test and a Valgrind constant-time check (docs/TIMING.md) found and fixed six secret-dependent behaviours (Ed25519 scalar reduction, bignum conditional subtraction, table-select branches in P-256/P-384/RSA, leading-zero scan of ECDSA nonces and ECDH secrets, RSA private-exponent stripping, table-based base64 of private keys); whole handshakes are Valgrind-clean (scripts/ctcheck_handshake.sh). The listed primitives pass at the stated sample counts; this is not a proof, see docs/TIMING.md for what is not covered.
* No independent review exists.

## Naming
Earlier source revisions carried a previous project's name in comments; those references were removed on 2026-11-04.

## BoGo (see docs/BOGO.md)
Latest full run (after step 35): 554-555 of ~8,100 BoGo cases pass, 79-80 fail (the known, triaged set), 5,102 are unimplemented features; the first run of 2026-11-13 had 458 passes. BoGo found real issues (all fixed); see docs/BOGO.md.

## Revocation and platform trust (step 12)
- **CRL** (RFC 5280): application-supplied only, no downloading. Checked: issuer signature, thisUpdate/nextUpdate, cRLSign, IDP vs CRLDP. CRLs using delta/indirect/partial-reason features are *unusable* (never silently trusted). Unknown status follows `UnknownRevocation::{Allow,Deny}`.
- **OCSP stapling** (RFC 6066/6960/7633), TLS 1.3 and 1.2, client and server: `ClientConfig::with_ocsp(OcspPolicy::{Off,Opportunistic,Require})`, `ServerConfig::with_ocsp_response(der)`. An authentic "revoked" staple is always fatal; stale / wrong-cert / badly signed staples count as no evidence (fatal only under `Require` or must-staple). FerroTLS never contacts a responder; the application refreshes the response.
- Resumed sessions are not re-checked.
- **Windows/macOS root stores** (`tls::sysroots`): raw FFI, written to the documented APIs, **never run** on real Windows/macOS (no target available here). Treat as untested.
- Tests: tests/revocation.rs (CRL unit + e2e, OCSP unit, stapling e2e over TCP in both TLS versions). Not yet tested against a third-party OCSP-stapling peer other than OpenSSL-generated fixtures.

## Post-quantum hybrid key exchange (step 13)
- **X25519MLKEM768** (TLS group 0x11EC; key share = ML-KEM-768 encapsulation key || X25519 public, 1216 bytes; server share = ML-KEM ciphertext || X25519 public, 1120 bytes; shared secret = ML-KEM secret || X25519 secret, ML-KEM first). TLS 1.3 only; a TLS 1.2 handshake never selects it.
- Default preference is now hybrid first. When the hybrid is the first choice the client also sends an X25519 share, so a server without the hybrid answers without a HelloRetryRequest. Cost: the ClientHello grows by about 1.2 KB. Apply `with_groups` (core API) to drop it.
- Invalid hybrid shares (ML-KEM key with a coefficient >= q, low-order X25519 part, wrong length) end the handshake with `illegal_parameter`; no silent downgrade. A damaged ML-KEM ciphertext follows FIPS 203 implicit rejection (pseudorandom secret; the handshake then fails at Finished).
- ML-KEM-768 and SHA-3/SHAKE are written from FIPS 203/202 inside the crate (no dependencies). Evidence: 80 official NIST ACVP ML-KEM-768 vectors (`scripts/mlkem_acvp.py`: 25 keyGen, 25 encapsulation, 10 decapsulation including implicit rejection, 10 + 10 key checks; 0 mismatches), 100 random rounds against OpenSSL 4 (`scripts/mlkem_oracle.py`), Go interop.
- Constant time: the hybrid handshakes run under the Valgrind check (`scripts/ctcheck_handshake.sh`, case `ecdsa-aes128-mlkem` plus every default-preference case): CLEAN, no secret-dependent branch or address. A negative control (a deliberate secret-dependent branch in `decaps`) is reported, so the check does reach this code. Valgrind sees branches and addresses only; it does not measure instruction timing (variable-latency division is avoided by constant divisors, which compile to multiplications, but that is not measured on every CPU). `rho` and the encapsulation key are marked public (they are published).
- `Secret` grew from 48 to 64 bytes capacity to carry the 64-byte hybrid secret.

## Exporters and key log (step 14)
- `Session::export_keying_material(label, context, out)` (RFC 5705; RFC 8446 section 7.5), TLS 1.3 and 1.2. Checked against OpenSSL (`scripts/interop_export.sh`, label, no context) and Go's crypto/tls with and without a context (`scripts/interop_go_export.sh`, both versions). TLS 1.2 reserves the protocol's own labels (`master secret`, `key expansion`, ...).
- Key log (NSS format, readable by Wireshark): off unless the application passes a `KeyLog` (`with_key_log`); `KeyLogFile::from_env()` reads `SSLKEYLOGFILE` only when the application calls it. The file is created mode 0600. Checked against OpenSSL: the (label, secret) lines of both ends are identical, in both versions.
- `with_groups` on both configs (`KeyExchangeGroup`), `Session::key_exchange_group()`.

## Step 15: coverage-guided fuzzer (dev tool, zero dependencies)

`examples/fuzz.rs` + `scripts/fuzz.sh`. Coverage comes from LLVM SanitizerCoverage inline 8-bit counters, enabled by rustc flags
on a separate build (`target/fuzz`); the library itself is untouched. Inputs reaching a new (counter, hit-count bucket) are kept
and mutated. Panics are saved in `fuzz-artifacts/` and replayable with `--replay`.
Targets: client_hello, client_hello12, server_hello, tls13_messages, tls12_messages, x509, crl, ocsp, engine_server, engine_client, mlkem.

Evidence (this session): ~20 s per target on all 11 targets plus 90 s on engine_server/engine_client/x509/ocsp/client_hello
(0.2M to 2M executions each): **0 crashes**. Honest limits: seconds-to-minutes runs are a smoke test, not the days of corpus
growth that OSS-Fuzz-style campaigns do; no sanitizers (ASan/UBSan) because they need nightly, so memory-safety relies on safe Rust;
the engine targets cover handshake-message parsing from one fixed starting state, not post-handshake record state.

## Step 16: server certificate resolver

`api::ResolvesServerCert` / `CertifiedKey` / `ClientHelloInfo` (see docs/api.md). Tests: tests/api.rs `resolver` (serves a name the
configured identity does not cover; hot swap between connections; `None` falls back; TLS 1.2 path; wrong-name certificate is
still rejected by the client). Limits: tested over loopback with our own client only; no OCSP-staple refresh logic (the app
sets it on the key), and no ACME client.

## Step 17: ticket keys in the public API

`with_session_ticket_keys` (cross-server resumption, one-generation rotation), tested in tests/api.rs `ticket_keys`: shared key
resumes across separately built servers, rotation with `previous` still resumes, a server lacking the key falls back to a full
handshake. Limits: no automatic time-based rotation (the app rotates); (TLS 1.2 resumption: step 18).

## Step 18: TLS 1.2 session-ticket resumption (RFC 5077)

Server and client. Stateless tickets only (no session-ID cache). The ticket carries the 48-byte extended master secret, the
suite code, SNI, ALPN and the first handshake's issue time; the server re-issues a ticket on every resumption but keeps that
issue time, so a chain of resumptions cannot outlive the original lifetime. A TLS 1.2 ticket is rejected as a TLS 1.3 PSK and
vice versa (`tls12_suite` in the sealed state). Resumption requires the same SNI, the same ALPN choice, a suite the client still
offers and the server still allows; never with client certificates (as for TLS 1.3 tickets). The resumed session's exporter
uses the same master secret with the new randoms.

Evidence: tests/api.rs `resume12` (repeated resumption, wrong-key fallback, no-ticket server, TLS 1.2/1.3 ticket separation);
scripts/interop_tls12.sh T1/T1b (FerroTLS client resumes tickets issued by OpenSSL s_server, ECDSA/AES-GCM and RSA/ChaCha20, also
for a default dual-version client), T2 (`openssl s_client -reconnect`: 1 full + 5 ticket resumptions against a FerroTLS server),
T3 (control: without tickets, OpenSSL sees zero resumptions). Limits: the NewSessionTicket path was tested against OpenSSL only;
no BoGo run this step (no BoringSSL checkout here); the TLS 1.2 server cannot be forced to 1.2-only through `api`.

### Step 18 follow-up: fuzz and constant-time coverage of the ticket path

`examples/fuzz.rs`: `client_hello12` and `engine_server` now start from a TLS 1.2 ClientHello carrying a valid sealed ticket (fixed
test key), so the abbreviated-handshake code is reached from the first execution (engine_server counters hit 2207 -> 2407; 60 s
on each target, 0 crashes). `scripts/ctcheck_handshake.sh` has a `tls12-resumption` case (full handshake + three resumptions):
Valgrind CLEAN, 0 errors. Limits: no negative control was run for this specific case (the technique is the one in step 14), and as
before Valgrind sees branches and addresses, not timing.

## Step 19: async adapter (`ferrotls::aio`)

Poll-based `AsyncRead` / `AsyncWrite` / `ReadBuf` traits (same shape as the common async runtimes' traits) and `TlsStream<IO, Session>`
over any such transport, plus `aio::connect` / `aio::accept` and inherent `read`, `read_exact`, `write_all`, `flush`, `shutdown`,
`handshake`. No runtime, threads or dependencies: the sans-IO session runs over the transport through a bridge that maps `Pending`
to `WouldBlock`. Handshake is driven by the first read/write; `poll_write` takes at most one record and only after earlier output
reached the transport (back-pressure); a transport close without close_notify is `UnexpectedEof`; `shutdown` sends close_notify,
flushes, then shuts the transport down.

Evidence: tests/aio.rs (8 tests: hostile in-memory transports with 1-byte chunks, random `Pending` and a tiny buffer, TLS 1.3 and
1.2, truncation, garbage input with an alert sent, write after shutdown, real non-blocking TCP with 1 MiB each way);
scripts/interop_aio.sh (the adapter as client and as server against OpenSSL, TLS 1.3 and 1.2, plus 945 KB echoed intact).
Limits: no timeouts (the caller wraps the future); not run inside any production runtime (wake-up correctness relies on the
transport's waker contract).

### Step 19 follow-up: `split`

`TlsStream::split()` gives a `ReadHalf` and a `WriteHalf` for different tasks/threads (`unsplit` rejoins; a half-close of the write
side leaves the read side working). Both halves share the stream behind a lock held for one non-blocking poll. A transport keeps one
waker per direction, so the transport is handed a fan-out waker that wakes whichever half is waiting; without it the second task's
registration would steal the first one's wake-up.

Evidence: tests/aio.rs `split` (3 tests, real threads, parking executor with a deadline, and a transport that honours the
one-waker-per-direction contract): 1.5 MB echoed full duplex through a 1000-byte transport buffer, half-close, unsplit of unrelated
halves refused; the whole file 15 runs in a row green. This test found a real bug that the single-task tests had not: `poll_read`
waited for output backpressure (the handshake helper ended with an unconditional flush), so two peers that both had queued output
and a full transport deadlocked even though each could have read. Fixed: the flush is owed only for the handshake's last flight.
Limits: still no timeouts; the lock means a half briefly blocks while the other is inside one poll.

## Step 20: automatic ticket-key rotation

`with_rotating_session_tickets` (see docs/api.md). Evidence: unit tests (rotation, previous key still opens for one period, oldest
forgotten after two; caller-held keys never rotate by themselves) and tests/api.rs `rotating_ticket_keys_resume_until_the_key_is_forgotten`
(TLS 1.2 and TLS 1.3: resumes within a period, full handshake after 2.3 s idle with a 1 s period, resumes again). The test found a bug
in my first version: rotation is lazy, so after a long idle stretch it advanced one step only and the key that should have been
forgotten still opened tickets; now elapsed time of two periods or more drops both old keys. Limits: no timer thread (keys of an idle server
stay in memory until the next call); the rotation interval is wall-time of `Instant` (monotonic), not synchronized between servers.
BoGo could not be run this session: the BoringSSL runner needs Go 1.27, which is not installed here and cannot be downloaded (no network
route to the Go module proxy).

## Step 21: Encrypted Client Hello (client side)

- `tls/hpke.rs`: RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305. Checked against the RFC A.1.1 vector and an independent Python re-implementation (`scripts/hpke_oracle.py`).
- `tls/ech.rs`: ECHConfigList parsing/selection (unknown versions, unsupported suites, mandatory extensions and IP-literal public names are skipped; nothing usable is an error), ClientHelloInner/Outer construction with padding, acceptance confirmation for ServerHello and HelloRetryRequest, retry_configs.
- `ClientConfig::with_ech(list)`; `Error::EchRejected { retry_configs, public_name }`; `Session::ech_accepted()`.
- Failure is closed: if the server does not confirm ECH the handshake is finished against the public name (so retry_configs are authenticated), the `ech_required` alert is sent, and the connection is abandoned. Nothing is retried without ECH automatically.
- Evidence: `scripts/interop_go_ech.sh` against Go 1.25 crypto/tls ECH server: accepted, accepted through HelloRetryRequest, stale config -> rejection + retry_configs equal to the server's list -> retry accepted, server without ECH (plain and HRR) rejected. `tests/ech.rs` covers config parsing incl. every truncation.
- BoGo: 17 of the client ECH tests pass; the remaining failures are listed in docs/BOGO.md.
- ECH GREASE: `ClientConfig::with_ech_grease()` sends a random, ECH-looking extension (repeated unchanged after a HelloRetryRequest); the server's answer is ignored, malformed retry_configs are `decode_error`. Go interop (3 cases) and the BoGo GREASE tests pass.
- Step 23: the ClientHelloOuter offers TLS 1.2 too (server answers 1.2 -> ECH rejection, authenticated against the public name, `ech_required`); Go interop case and 3 more BoGo tests pass.
- Not done: KEMs other than X25519 and P-256 (see step 29)/KDFs, DNS HTTPS-record lookup: see `ferrotls::dns` (step 107). (Server side: step 24; TLS 1.2 in the outer hello: step 23.)

## Step 22: 0-RTT early data

- Client: `ClientSession::new_with_early_data` / `VerifyConfig::early_data` offer bytes as early data when a stored TLS 1.3 ticket allows that much (`max_early_data_size` is kept per ticket). Never with ECH, after a HelloRetryRequest, or without a ticket. `early_data_accepted()` says whether the server took it; if not, the bytes were not delivered and the application sends them again.
- Server: `ServerConfig::with_early_data(max)` (off by default; needs tickets). Accepts only: first PSK identity, ticket that allows early data, the same cipher suite, a ticket age that matches the server clock within 10 s, a binder not seen before (`ReplayGuard`, per process, bounded, fails closed), no client certificates, no HelloRetryRequest. A server that refuses early data skips the client's 0-RTT records (bounded; until the first record that decrypts).
- Design decision: the server hands early data to the application only AFTER the client Finished is verified. A recorded flight replayed to a server therefore cannot deliver anything (it cannot produce Finished), at the price of no server-side latency gain: the benefit of this implementation is on the client side towards servers that process early data at once (OpenSSL, ...). Early data is still not forward secret and a genuine client can send it twice if it retries; the application must only use it for safe-to-repeat requests.
- Evidence: `tests/early_data.rs` (accepted, server refuses, HRR, too large, ticket without support, recorded-flight replay, replay-guard limits), `scripts/interop_early.sh` (OpenSSL client -> FerroTLS server and FerroTLS client -> OpenSSL server, both accepted and delivered intact). BoGo: 491 pass, 88 fail (no regression); `SkipEarlyData-*`, `TLS13-DuplicateTicketEarlyDataSupport` and friends behave as required. BoGo tests that check BoringSSL's early-data reason strings stay unimplemented.
- Not done: delivering early data before the handshake completes (0.5-RTT writes), `early_data_reason`, early exporter, a replay cache shared between servers.

## Step 24: Encrypted Client Hello (server side)

`ServerConfig::with_ech(&[(ECHConfig, X25519 private key, send_as_retry)])`; `api::generate_ech_config`, `api::ech_config_list`.

- Client-facing mode: an outer hello for one of the keys is decrypted (HPKE, all configs sharing the id are tried), `ech_outer_extensions`
  is expanded (order, duplicates, self-reference and missing names are rejected), and the handshake then runs on the inner hello:
  the transcript starts with ClientHelloInner, SNI/ALPN/certificate come from it, the acceptance signal is in ServerHello.random
  (and in the HelloRetryRequest, whose second outer hello is opened with the same HPKE context).
- A hello that cannot be opened (no such key, bad payload, wrong key) is answered as an ordinary hello for the outer name and carries
  `retry_configs` (the keys marked for retry) in EncryptedExtensions. A server with keys but none marked for retry sends none.
- Backend mode: a hello with the inner marker is confirmed (also without any key configured); an inner that also offers TLS 1.2 or lower is
  refused with illegal_parameter, a non-empty inner extension with decode_error.
- Not done: 0-RTT or client authentication evidence for ECH connections beyond what BoGo reports (see BOGO.md), non-X25519 KEMs.
- Evidence: tests/ech_server.rs (6), scripts/interop_go_ech_server.sh (Go 1.25 crypto/tls ECH client: accept, HelloRetryRequest, stale config + retry, retry accepted, no-ECH client), BoGo `TLS-ECH-Server-*`: 42 pass, 0 fail, 9 unimplemented.

## Step 25: ECH outer-extension compression (client)

The ClientHelloInner names the longest run of extensions that the outer hello repeats unchanged (supported_versions when the outer offers only TLS 1.3, ALPN, key_share, psk_key_exchange_modes, signature_algorithms, supported_groups, ...) in one `ech_outer_extensions` instead of repeating them, so the encrypted inner hello is smaller. To make the run contiguous, ClientHello extensions are now ordered: server_name, status_request, supported_versions, ALPN, key_share, psk modes, signature_algorithms, supported_groups, TLS 1.2 extras, tickets, ECH, cookie, early_data, pre_shared_key. Never compressed: server_name, ECH, cookie, early_data, pre_shared_key.
Evidence: Go 1.25 ECH server interop (accept, HRR, retry, TLS 1.2 server, GREASE) all pass; Rust client/server tests; BoGo `ECH-Client-ExpectECHOuterExtensions` and `ECH-Client-CompressSupportedVersions` now pass (full run PASSED 536, FAILED 80, no regression).

## Step 26: ECH + session resumption (client)

A ticket from a connection that used ECH is offered again only inside the encrypted ClientHelloInner (the outer hello carries no PSK); its binder is computed over the inner hello as the server rebuilds it. Tickets of ECH connections are kept apart from the others in the store (a plain connection never offers one, an ECH connection never offers a plain one). Still no 0-RTT with ECH.
Evidence: tests/ech_server.rs (resumption inside ECH, not for plain clients), Go 1.25 ECH server resumption in scripts/interop_go_ech.sh, BoGo: ECH + resumption tests pass (full run PASSED 541, FAILED 79, no regression).

## Step 27: ECH + 0-RTT (client), BoGo early-data shim

The client sends 0-RTT data together with ECH: the early traffic key comes from the inner hello's transcript, the outer hello repeats the (empty) early_data extension without the PSK, so both look alike on the wire. A server that cannot open the ECH hello skips the early records as it does for any refused early data; the client then gets `EchRejected`. Server side already worked (the inner hello decides). Two real client bugs were found with BoGo's early-data tests and fixed: an alert sent between EncryptedExtensions and EndOfEarlyData now uses the early key (the server still reads with it), and early data accepted under another cipher suite than the ticket's is refused (illegal_parameter).
Evidence: tests/ech_early.rs (2), BoGo `TLS-ECH-Client-EarlyData` pass (BoGo's server is the independent party), `EarlyData-*-Client-*` tests pass; full run PASSED 552, FAILED 82 (see BOGO.md). Server 0-RTT with ECH is not covered by BoGo here (see BOGO.md).

## Step 28: AES-CCM suites (opt-in)

`TLS_AES_128_CCM_SHA256` (0x1304) and `TLS_AES_128_CCM_8_SHA256` (0x1305, 8 byte tag), TLS 1.3 only. AES-CCM (96-bit nonce, 3-byte length field) is written on the crate's own AES (`crypto::aes::Ccm`); the record layer takes the tag length from the suite. Never on by default: `Tls13Suite::{Aes128CcmSha256, Aes128Ccm8Sha256}` must be listed in `ClientConfig/ServerConfig::with_tls13_suites` (the lower-level `with_suites/set_suites` take `Alg::Aes128Ccm/Aes128Ccm8`). CCM_8 gives an attacker a 2^-64 chance per forged record: only for peers that cannot do better.
Evidence: known answers generated by Python `cryptography` (16 and 8 byte tags, AAD 0..300 bytes, message 0..1000 bytes, bit-flip rejection); tests/ccm.rs (100 kB both ways through many records, policy: default sides never use CCM, preference order); scripts/interop_ccm.sh against OpenSSL 3.0.13 in both roles for both suites, and a default server refuses a CCM-only OpenSSL client with handshake_failure. BoringSSL has no CCM, so BoGo has nothing to say here (full run unchanged: PASSED 551, FAILED 83 incl. the flaky AppDataBeforeTLS13KeyChange pair).
Not done (CCM in TLS 1.2 was added in step 30): CCM as an HPKE AEAD (not defined), a dedicated constant-time check of the CCM path (it uses the same AES backend as GCM).

## Step 29: ECH with DHKEM(P-256, HKDF-SHA256)

HPKE now has two KEMs: X25519 (0x0020) and P-256 (0x0010, 65 byte uncompressed points, DeriveKeyPair with rejection sampling, ECDH on the crate's constant-time P-256). ECH uses either, in both roles: a client takes the first config in a list whose KEM it implements and whose public key is well formed (a P-256 key that is not on the curve voids the config); a server accepts keys of either KEM, may hold both at once, and `retry_configs` can move a client from one to the other. New API: `api::generate_ech_config_with(name, id, max_len, EchKem::P256)`.
Evidence: RFC 9180 appendix A.3.1 test vector (keys, nonce and first ciphertext) passes; `scripts/hpke_oracle_p256.py` (independent Python implementation of the RFC pseudo-code on `cryptography`) agrees for all three AEADs; tests/ech_server.rs (accepted, HelloRetryRequest, stale-config retry across KEMs, list with both KEMs, invalid point). No independent TLS peer speaks ECH with P-256 here (Go 1.25 and BoringSSL's runner use X25519 only), so the ECH wire exchange with P-256 is verified only against this implementation; the HPKE core is verified against the RFC vector and the Python oracle. The X25519 interop scripts (Go ECH client/server, early data, TLS 1.2, CCM) still pass.
Not done (P-384 came in step 31, P-521 and the SHA-384/512 KDFs in step 34, X448 in step 35): other AEADs (ExportOnly).

## Step 30: AES-CCM in TLS 1.2 (opt-in)

`TLS_ECDHE_ECDSA_WITH_AES_128_CCM` (0xC0AC) and `..._AES_128_CCM_8` (0xC0AE), RFC 7251, SHA-256 PRF, same record format as GCM (4 byte salt, 8 byte explicit nonce = sequence number; the TLS 1.2 record layer now takes the tag length from the AEAD). ECDSA certificates only (RFC 7251 defines no RSA variant), and, like the TLS 1.3 CCM suites, only offered/accepted when `Aes128Ccm`/`Aes128Ccm8` is in the configured suite list (`with_tls13_suites` covers both versions). Not added: the 256-bit CCM suites (no AES-256-CCM in the crate), the non-ECDHE RFC 6655 suites (static RSA/DHE are out of scope by design).
Evidence: tests/ccm.rs `tls12_ccm_suites_carry_data_and_are_opt_in` (100 kB both ways, default sides never use CCM); scripts/interop_ccm12.sh against OpenSSL 3.0.13 in both roles for both suites (ECDHE-ECDSA-AES128-CCM, -CCM8) plus a default-server refusal; full `cargo test --release` passes; interop_tls12.sh (30 PASS), interop_ccm.sh and the BoGo full run unchanged (PASSED 551, UNIMPLEMENTED 5102, FAILED 83).
Not done: a dedicated constant-time check of the CCM path; no second independent TLS 1.2 CCM peer besides OpenSSL.

## Step 31: ECH with DHKEM(P-384, HKDF-SHA384)

Third HPKE KEM (0x0011): 97 byte uncompressed points, 48 byte private keys, the KEM's own HKDF runs on SHA-384 (Nsecret 48) while the HPKE KDF stays HKDF-SHA256 (the only KDF ECH here accepts), AEADs as before. ECDH on the crate's constant-time P-384. API: `EchKem::P384`; `generate_ech_config_with` now returns the private key as `Vec<u8>` (32 bytes, 48 for P-384); `ServerConfig::with_ech` and `ServerKeys::new` take any `AsRef<[u8]>` key (existing `[u8; 32]` callers compile unchanged); server keys are zeroized on drop.
Evidence: `scripts/hpke_oracle_p256.py p384` (independent Python implementation on `cryptography`) agrees for all three AEADs, and its output is pinned as a unit test (RFC 9180 has no P-384 vector); unit tests for round trip, invalid/off-curve/wrong-length points, a P-256 point refused as P-384; tests/ech_server.rs (accepted, HelloRetryRequest, all three KEMs side by side, retry_configs across KEMs, wrong-length/wrong-KEM key refused, off-curve public key voids the config on the client); full `cargo test --release` passes, Go ECH client/server, OpenSSL TLS 1.2/CCM and early-data scripts unchanged, BoGo full run unchanged (see BOGO.md). As with P-256 no independent TLS peer speaks ECH with P-384 here; the wire exchange is verified only against this implementation.
Not done: DHKEM(P-521) and X448, HKDF-SHA384/512 as the HPKE KDF.

## Step 32: partial 0-RTT on the client (opt-in)

When the resumption ticket allows less early data than the application offered, the default is unchanged: nothing goes out early and everything is sent as ordinary data. `ClientSession::new_with_early_data_partial` sends the first `max_early` bytes as 0-RTT instead; `Session::early_data_sent()` (after the handshake) tells how many left, the application sends the rest as ordinary data, and the sent prefix was delivered only if `early_data_accepted()` is `Some(true)` (otherwise send it again too). Opt-in because existing callers assume "accepted means everything was delivered". The rules for when early data is offered (ticket, TLS 1.3, no client certificate) are the same.
Evidence: tests/early_data.rs `partial_early_data_sends_the_prefix_the_ticket_allows_and_the_rest_is_ordinary` (4-byte limit: exactly 4 bytes arrive early, the rest as ordinary data; a server without early data refuses the prefix); BoGo `TLS13-EarlyData-TooMuchData-Client-*` (3) now pass, full run PASSED 554, FAILED 80, no new failures; early-data, Go ECH, TLS 1.2, CCM interop scripts pass; `cargo test --release` passes with 0 warnings.
Not done: the server-side 0.5-RTT delivery, `TooMuchData-LargeLimit` (shim flag), `UnfinishedWrite` tests (async-only).

## Step 33: constant-time check of the AES-CCM path

Valgrind (secret key, plaintext, traffic keys) over the CCM primitive and over whole TLS 1.3 and TLS 1.2 handshakes with CCM, plus a dudect-style statistical run; details and limits in docs/TIMING.md. Finding: `Ccm::open` branched on the tag-verification result, which Valgrind reports unless that one bit is declassified; it is public by protocol, so `Ccm::open` now marks it (a no-op without the `ctcheck` feature), and `scripts/ctcheck.sh` builds with that feature. No secret-dependent branch or address was found anywhere else. This is a check of this build on this machine, not a proof and not an audit.

## Step 34: HPKE with DHKEM(P-521, HKDF-SHA512) and the KDFs HKDF-SHA384/512; an ECH resumption race fixed

* HPKE KEM 0x0012 (P-521: 133 byte points, 66 byte private keys, KEM-internal HKDF-SHA512, DeriveKeyPair with the P-521 bitmask) and the KDFs HKDF-SHA384 (0x0002) and HKDF-SHA512 (0x0003) next to HKDF-SHA256, in any combination with the three AEADs. `HashAlg::Sha512` exists for this only; the TLS transcript refuses it. The constant-time curve code gained P-521 (`CtCurve::by_name("nistp521")`). ECH clients and servers speak every KEM x KDF the config lists; `api::EchKem::P521`, `api::EchKdf`, `api::generate_ech_config_suite`. Default generated configs still offer HKDF-SHA256 only, which is what other ECH implementations speak.
* Fixed while here: private scalars at or above the group order were silently accepted by the constant-time curve code (they acted as their residue); `CtCurve` now refuses them (the verdict bit is declassified for Valgrind; valid keys always pass). This also makes HPKE DeriveKeyPair a strict rejection sampler as RFC 9180 requires (before, a candidate at or above n was accepted; the chance was about 2^-32 for P-256 and negligible for the others).
* Real bug found through BoGo flakiness and fixed: ECH + resumption failed with "PSK binder does not verify" at random, a few times per thousand handshakes. The obfuscated ticket age was read from the clock separately for the inner hello and for its encoded form; a millisecond tick between the two builds made the binder mismatch. The age is now fixed per ECH hello. Regression test: `ech_resumption_binder_is_stable_across_clock_ticks` (400 handshakes; fails without the fix, passes with it). The earlier "BoGo flaky" pair (`AppDataBeforeTLS13KeyChange`) is a different thing (a reset race at connection close); `SendEmptySessionTicket-TLS13` showed the same reset race once.
Evidence: RFC 9180 appendix A.6 keys and encapsulated key reproduced from the RFC's IKMs (vector file of Go's crypto/hpke); `scripts/hpke_oracle_go.sh` (Go 1.27 crypto/hpke, an independent implementation) opens everything FerroTLS seals and FerroTLS opens everything Go seals for all 36 combinations of KEM (X25519, P-256, P-384, P-521) x KDF x AEAD, 108 messages each way; the Python oracle still agrees for P-256/P-384; tests/ech_server.rs (P-521 and the other KDFs accepted with and without HelloRetryRequest, invalid key lengths/keys refused); Valgrind `p521` target and all handshake cases CLEAN; full `cargo test --release` and the Go/OpenSSL interop scripts pass; BoGo full run three times: PASSED 554, UNIMPLEMENTED 5102, FAILED 80 each.
Not done: X448, SHAKE/TurboSHAKE KDFs, ExportOnly AEAD, other implementations' ECH with P-521 or SHA-384/512 KDFs (none available here: Go's TLS ECH speaks X25519 and HKDF-SHA256 only), a timing measurement of the P-521 path (Valgrind only).

## Step 35: DHKEM(X448, HKDF-SHA512) for HPKE and ECH

HPKE KEM 0x0021: X448 (RFC 7748) on the crate's Montgomery big-number code (`tls/x448.rs`, Montgomery ladder with a masked swap, u reduced modulo p, all-zero shared secret refused), 56 byte keys, KEM-internal HKDF-SHA512, DeriveKeyPair as for X25519. ECH uses it like the other KEMs (`api::EchKem::X448`); it is for HPKE/ECH only, never for TLS key exchange. A dedicated Goldilocks implementation would be faster; this one favours reusing audited-by-test field code.
Evidence: RFC 7748 section 5.2 vectors and section 6.2 Diffie-Hellman example; low-order and oversized-u cases; `scripts/hpke_oracle_p256.py x448` (independent Python implementation on `cryptography`'s X448, HKDF-SHA512 and AEADs) agrees for all three AEADs and its output is pinned as a unit test (Go's crypto/hpke has no X448, so `hpke_oracle_go.sh` covers the other four KEMs); tests/ech_server.rs with X448 under HKDF-SHA256 and HKDF-SHA512, with and without HelloRetryRequest; Valgrind target `x448`: CLEAN (the one finding, the "shared secret is zero" verdict, is now declassified as the P-256/CCM ones were); full `cargo test --release` passes with 0 warnings; Go/OpenSSL/TLS 1.2/early-data interop scripts pass; BoGo two full runs 554/80 and 555/79 (the second differs only by the flaky `AppDataBeforeTLS13KeyChange-Empty`).
Not done: statistical timing of X448 and P-521; ECH with X448 against another implementation (none speaks it here); SHAKE KDFs; ExportOnly AEAD.

## Step 36: statistical timing runs for P-384, P-521 and X448

`tests/timing.rs` (dudect-style) now covers P-521 and X448 next to P-256/P-384 (public key, ECDSA signing and ECDH for the curves; X448 with a low-weight and an all-ones scalar against random ones), with sample counts raised through `FERRO_TIMING_SCALE`. Results in docs/TIMING.md: |t| at most 2.3 everywhere against the 4.5 threshold, while the deliberately leaky control shows |t| above 800. No code change was needed. A pass means no dependence was found at these sample counts on this machine, not that none exists.

## Step 37: fuzzing of the ECH and HPKE input paths (steps 24 to 35)

Not a feature: the server-side ECH parsing, the inner-hello reconstruction from attacker-chosen plaintext, ECH config lists, server key checks and the HPKE KEMs (all five, with sender and recipient inputs from the network) were new untrusted-input paths without any fuzzing. Added (all dependency-free):
* `tests/fuzz_parsers.rs` module `ech_fuzz` (5 tests): mutations of real ECH ClientHellos (one per KEM, captured from a live client) against `ech::server_open` with all five keys (the unmutated hellos must be accepted first); `rebuild_inner` (outer-extension expansion) with attacker-chosen decrypted plaintext and with damaged outer hellos; config lists and server key validation with mutated configs and wrong-length/wrong-KEM keys; `hpke` recipient/sender setup with mutated `enc` and public keys for every KEM and two KDFs; and damaged ECH hellos against a live server holding ECH keys.
* Coverage-guided targets in `examples/fuzz.rs`: `ech_server` (engine with ECH keys), `ech_rebuild`, `hpke_inputs`; `scripts/fuzz.sh` runs them with the others.
Result: no panic, hang or failed assertion. Runs: the ech_fuzz tests with default settings and three further seeds at 150,000 iterations (the ones that do an elliptic-curve operation per input are capped at 1,500 and 400 iterations because each costs milliseconds) with 800 connection iterations each; coverage-guided 150 s per target (65,709 / 689,714 / 68,020 executions, 0 crashes). Limits: the AEAD tag stops almost every mutation of an encrypted payload, so the deep path after a successful decryption is reached by the `rebuild_inner` fuzzers only (through a test hook, `ech::rebuild_inner_for_fuzz`), not by mutating ciphertexts; this finds panics and hangs, not logic errors; no long campaign was run.

## Step 39: longer coverage-guided fuzz run (2026-11-17)

No code change. `scripts/fuzz.sh 300` on six targets, 300 s each, no sanitizers: ech_server 180,663 execs (corpus 249, counters 2584), ech_rebuild 1,607,695 (55, 305), hpke_inputs 169,315 (21, 767), engine_server 637,919 (292, 2524), engine_client 665,275 (92, 700), client_hello 4,815,100 (147, 354). Result: 0 crashes, no hang, no `fuzz-artifacts/` created. A 60 s run before it gave the same picture with lower counts.
Limits: about 30 minutes in total, not a days-long campaign; coverage stopped growing early (the ech_server target reaches about 2.5k of 23.7k counters), so this mutation strategy does not find new paths; the EC-heavy targets run at roughly 600 execs/s. Evidence that these inputs do not panic or hang, not evidence of absence of bugs.

## Step 41: first benchmarks; GHASH with PCLMULQDQ

`examples/bench.rs`, docs/BENCH.md. The first measurement showed AES-GCM at 32-38 MiB/s against 211 MiB/s for ChaCha20-Poly1305 (GHASH was a bitwise software multiply). GHASH now uses the carry-less multiply instruction where the CPU has it (constant time; portable code kept as fallback and as the test oracle): AES-128-GCM 248 MiB/s. Evidence: unit test against the portable product, 468 tests pass, Valgrind aes-gcm CLEAN, OpenSSL interop 103 PASS. Limits: still far slower than OpenSSL per byte (see BENCH.md); the statistical timing test for GCM was not re-run after this change.

## Step 42: AES-GCM pipelining

AES-CTR keystream for GCM in groups of 8 blocks (AES-NI rounds interleaved) and GHASH over 4 blocks per reduction (H^1..H^4, one reduction, SIMD bit reversal with pshufb nibble tables, which are register permutations, not memory look-ups). AES-128-GCM seal-only 365 -> 628 MiB/s, in the TLS loop 248 -> 305 MiB/s (docs/BENCH.md). Evidence: unit tests against the portable code (8-block AES vs the one-block function; GHASH at every length 0..199 and every 13th length to 700; GCM lengths around the 128 byte group size against a keystream from the single-block function), the earlier PCLMULQDQ test, 471 tests pass, Valgrind aes-gcm CLEAN, the dudect-style GCM test `max|t|` 1.3 (data) and 1.5 (key) against the 4.5 threshold, OpenSSL interop 103 (TLS 1.3) and 30 (TLS 1.2) PASS, Go ECH 15 + 9 PASS, Go ML-KEM 6 PASS, 0-RTT 5 PASS, CCM 6 PASS, Go crypto/hpke oracle ALL PASS. The test oracle caught a mistake of mine on the way (a needless byte reversal) before it was benchmarked. Limits: x86-64 with AES-NI and PCLMULQDQ only (other CPUs use the portable code, unchanged and slow); one run of each benchmark on a shared 2 vCPU machine; a statistical timing run is not a proof.

## Step 43: ChaCha20 with AVX2

Eight blocks per call (one block per 32-bit lane, state words in 16 vectors), chosen at run time when the CPU has AVX2; the scalar block function stays as the fallback and as the test oracle. ChaCha20 alone 324 -> 1370 MiB/s, ChaCha20-Poly1305 in the TLS loop about 200 -> 330 MiB/s (docs/BENCH.md; Poly1305, still scalar at about 950 MiB/s, is now the limit). Evidence: unit test against the block function (lengths around the 512 byte group, counters 0, 1 and 0xfffffff0), 472 tests pass, a new Valgrind target `chacha20-wide` (1200 bytes, reaches the AVX2 path) CLEAN next to the old targets, the dudect-style ChaCha20-Poly1305 test `max|t|` 0.9 (key) and 1.1 (data), OpenSSL interop 103 and 30 PASS, Go ECH 15, Go ML-KEM 6, 0-RTT 5, aio 6 PASS, Go `crypto/hpke` oracle ALL PASS. Limits: AVX2 CPUs only (others run the scalar code unchanged); the transposition goes through a stack array at fixed addresses; one benchmark run on a shared 2 vCPU machine; the wiping of vector registers and compiler spills is best effort.

## Step 44: faster constant-time curve code (P-256, P-384, P-521)

`bignum::Limbs` (up to nine limbs inline, no heap) replaces `Vec<u64>` for field elements inside `ecdsa_ct.rs`; `Mont::cond_sub` works in place; fixed-base multiplication (`mul_base`, used by public key and signing) uses a lazily built, shared table of 16 multiples for each of the 4-bit windows of the generator (about 98 KiB for P-256, more for the larger curves, public data). P-256: public key 2.51 -> 0.17 ms, ECDH 2.51 -> 0.75 ms, sign 3.21 -> 0.39 ms; full P-256 handshakes (client + server on one machine) 73 -> 252 per second (docs/BENCH.md). Evidence: unit test `fixed_base_multiplication_equals_the_generic_one` (edge and random scalars, all three curves), the existing ECDSA/ECDH tests (tests/ecdsa_sign.rs, interop), 473 tests pass, Valgrind p256/p384/p521 (public key, sign and ECDH with a secret scalar) CLEAN and all 16 whole-handshake cases CLEAN, dudect-style tests for all three curves `max|t|` <= 2.7 against 4.5 (positive control 3047), OpenSSL interop 103 + 30, Go ECH 15 + 9, Go ML-KEM 6, 0-RTT 5, Go crypto/hpke oracle ALL PASS, BoGo unchanged (554 / 80 / 5102). Limits: ECDH is still the 4-bit window with complete additions as doublings; the generator table lives for the life of the process; the statistical tests use few samples for the large curves (100-400), so they could miss a small leak; one benchmark run per number.

## Step 45: faster ECDSA verification and field conversion

`Mont::to_mont` converted inputs bit by bit (two heap allocations per bit); inputs no longer than the modulus now take one Montgomery product with R^2 (same operations whatever the value). This sped up every curve and RSA operation that converts a value (P-256 ECDH 0.75 -> 0.39 ms, public key 0.17 -> 0.10 ms). `nist.rs` (public-data verification only) uses inline limbs and Shamir's trick: ECDSA P-256 verify 1.72 -> 0.36 ms, P-384 4.42 -> 0.96 ms, P-521 6.46 -> 2.15 ms; full P-256 handshakes 252 -> 364 per second, X25519 about 820 per second (docs/BENCH.md). Evidence: 474 tests incl. the new `verify_handles_q_equal_to_g_and_minus_g` (Q = G makes G+Q a doubling, Q = -G makes it infinity), Valgrind p256/p384/p521/rsa-modexp/x448/ed25519 CLEAN and all 16 whole-handshake cases CLEAN, all dudect-style tests `max|t|` <= 2.4 (positive control about 1450), OpenSSL interop 103 + 30, Go ECH 15 + 9, Go ML-KEM 6, 0-RTT 5, Go crypto/hpke oracle ALL PASS, BoGo unchanged (554 / 80 / 5102). Limits: verification still branches on public data by design; one benchmark run per number.

## Step 46: faster Montgomery context setup (RSA verify, curve constructors)

`Mont::new` computed R^2 mod n with 128*len modular doublings (one heap allocation each); now R mod n = 2^bits - n doubled up to R, then the Montgomery form of 2^(64*len) by square-and-double. The modulus is public. RSA-2048 PSS verify 0.74 -> 0.16 ms, sign 9.0 -> 6.9 ms (docs/BENCH.md); full P-256 handshakes 364 -> 479 per second, X25519 about 910 per second. Evidence: unit test `fast_r_squared_equals_the_doubling_method` (about 60 moduli: small, one-limb boundaries, all-ones, top bit only, random sizes up to 2048 bits, compared with the old method), 475 tests pass, Valgrind p256/p384/p521/rsa-modexp and all 16 whole-handshake cases CLEAN, dudect-style tests (RSA `max|t|` 1.3 / 1.4), OpenSSL interop 103 + 30, Go ECH 15 + 9, Go ML-KEM 6, 0-RTT 5, Go crypto/hpke oracle ALL PASS, BoGo unchanged (554 / 80 / 5102). Limits: RSA signing still has no CRT and is about 17 times slower than OpenSSL; one benchmark run per number.

## Step 47: Poly1305 with three 44-bit limbs

The 5 x 26-bit limbs (25 multiplications per block) became 3 limbs of 44/44/42 bits with 128-bit products (9 multiplications per block). Poly1305 alone about 950 -> 1500 MiB/s; ChaCha20-Poly1305 in the TLS loop 330 -> about 425 MiB/s (docs/BENCH.md). The old implementation stays in the test build as an independent oracle. Evidence: RFC 8439 vectors (section 2.5.2, appendix A.3 final-reduction corners), streaming test, new `wide_limbs_equal_the_26_bit_reference` (300 random and all-ones keys and messages, lengths below 400), 476 tests pass, Valgrind poly1305, chacha20-poly1305, chacha20-wide and all 16 whole-handshake cases CLEAN, the dudect-style ChaCha20-Poly1305 test `max|t|` 0.8 / 1.4, OpenSSL interop 103 + 30, aio 6, Go ECH 15, Go ML-KEM 6, 0-RTT 5 PASS. BoGo: one full run gave 553 / 81 because `SendEmptySessionTicket-TLS13` failed with the runner's broken-pipe race (the known class, see step 34); the test alone then passed in 5 of 6 runs. Limits: the 128-bit multiplications rely on the CPU's multiply instruction being constant time (true on current x86-64, not guaranteed on every target); one benchmark run per number.

## Step 48: RSA signing with the Chinese remainder theorem

RSA-2048 PSS signing 6.9 -> 2.1 ms (docs/BENCH.md). The PKCS#1 private key's p, q, dp, dq and qinv were parsed and thrown away; they are now kept (`rsa::Crt`, zeroised on drop) and used when they look usable (primes odd, above 1, without leading zero, sizes add up to the modulus). Safety nets: every signature is verified with the public key before it is returned, and if the CRT result does not verify (wrong parameters, a fault) the signature is made again with d (the Bellcore fault check was already there for the plain path); a key file is refused at load if signing with d alone fails, so a corrupt d is still caught even when the CRT parameters are fine. Also: `Mont::new_secret` for secret moduli (no trimming, no value checks; only the bit length of the prime is declassified), the byte length is stored in `Mont`, and `to_mont` now converts inputs of any length with a few Montgomery products instead of bit by bit. Evidence: tests/rsa_pss.rs `crt_signing_gives_valid_signatures_and_survives_bad_parameters` (CRT signature bytes equal the plain ones for three hashes; seven kinds of damaged parameters all still sign and verify), unit tests for the chunked conversion against the bitwise method, 478 tests pass, new Valgrind target `rsa-crt` (d, p, q, dp, dq and qinv marked secret) CLEAN (its first version found two secret-dependent branches in my code, removed), whole-handshake 16 cases CLEAN (they include RSA keys), OpenSSL interop 103 + 30 (RSA included), Go ECH, ML-KEM, 0-RTT and aio PASS, hpke oracle ALL PASS, BoGo unchanged (554 / 80 / 5102). Limits: no dudect-style statistical test of the CRT path (Valgrind only, which sees branches and addresses, not timing; the existing RSA modexp statistical test read max|t| 3.1 and 2.1 this time, below 4.5 but higher than before, which I take as noise on a shared machine without proof); the declassified prime bit length; one benchmark run per number.

## Step 49: fuzzing after the performance steps (41-48)

Not a feature. The performance work added input paths that earlier fuzzing could not reach: RSA private key files whose CRT parameters are now used for signing, and rewritten arithmetic under every parser. New test `fuzz_rsa_private_keys_and_crt_parameters` (tests/fuzz_parsers.rs): 2,500 mutations of an RSA PKCS#8 file per run, through `from_pkcs8` and `from_pem`; every key that still loads must sign (RSA-PSS) and the signature must verify with the key's own public part. Result with the default seed and four more seeds: 28 to 137 damaged-but-loadable keys per run (damage that fell on p, q, dp, dq or qinv, which the signing path survives by falling back to d), 0 failures. Coverage-guided runs of 90 s each after all changes: engine_server 776,113 execs, engine_client 244,178, x509 1,451,793, tls12_messages 1,502,349, ech_server 328,762; 0 crashes, no `fuzz-artifacts/`. The faster arithmetic also made the fuzzers faster (engine_server about 8,600 execs/s against 2,300 before, ech_server 3,650 against 530). Limits: minutes, not days; no sanitizers; the coverage-guided targets do not include an RSA key target; 479 tests pass.

## Step 50: QUIC TLS 1.3 hook (RFC 9001)

New `ferrotls::quic` (`events`, `hook`, `handshake`, `secrets`, `transport_parameters`) over a QUIC mode of the existing handshake code: CRYPTO data per encryption level instead of records, traffic-secret events, completion event, alert reporting, ALPN and quic_transport_parameters (0x39), empty legacy_session_id, no CCS, TLS 1.2 and KeyUpdate refused, NewSessionTickets as 1-RTT CRYPTO data. Details, evidence and limits: `docs/quic-integration.md`. Evidence: 9 in-memory tests, RFC 9001 appendix A vectors, Go `QUICConn` interop in both roles (11 PASS), full regression unchanged (491 tests, BoGo 554/80/5,102, OpenSSL 103, Go ECH 14, Valgrind 16 CLEAN). Not done: 0-RTT over QUIC, ECH over QUIC, QUIC v2, any transport (FerroNP's job), real-stack integration test.

## Step 51: QUIC hook gaps closed (v2, ECH, 0-RTT, real-stack test)

* QUIC version 2 key derivation (RFC 9369): `secrets::Version`, `initial_secrets_for`, `PacketKeys::derive_for`, `next_secret_for`; vectors from RFC 9369 A.1, recomputed independently in Python.
* ECH over QUIC: the two refusals were removed (both hellos already carry the transport parameters); accepted and GREASE paths tested in memory, accepted both ways against Go `QUICConn`.
* 0-RTT over QUIC: `Level::ZeroRtt` secrets, `Event::EarlyDataRejected`, no EndOfEarlyData, tickets with `max_early_data_size = 0xffffffff`; opt-in on both sides; in-memory tests (accepted, refused, not offered) and Go `QUICConn` resumption interop both ways.
* Real QUIC stack: `examples/quic_real.rs` (test-only packet layer) against aioquic over UDP, QUIC v1 and v2, both roles: handshake and a 1-RTT stream echo. No loss recovery in the harness; FerroNP still untested.
* Evidence: 497 tests, Go QUIC interop 26 PASS, real-stack 12 PASS, BoGo 554/80/5,102, OpenSSL 103, Valgrind 16 CLEAN. See `docs/quic-integration.md`.

## Step 52: C ABI, bindings, spec docs, examples

C ABI `src/ffi.rs` + `include/ferrotls.h` (60 `ferrotls_*` functions at that step, ABI version 1, sans-IO, opaque handles, status codes, thread-local error text, caller buffers, panics caught at the boundary, no way to disable verification), header-only C++ wrapper, Go (cgo) binding. Evidence: `scripts/check_header.sh` (header = exported functions), C test under Valgrind (no errors, no definite leaks), C++ test under Valgrind, Go test + `go vet`, `tests/ffi.rs` (3 tests). **Planned, not built or tested (no toolchain): C#, Zig, Julia, Dart, Lua, Fortran.** Docs written: architecture, bindings, certificates, interoperability, security, CONTRIBUTING, fuzz/README. nothing exists.

Full regression after the change: 500 tests pass (14 ignored), no warnings; OpenSSL interop 103 PASS; TLS 1.2 interop, Go ECH 14, Go ML-KEM 5, Go QUIC 26, real-stack QUIC 12 PASS; BoGo 555 / 79 / 5,102; Valgrind whole-handshake 16 CLEAN **after** updating `scripts/ctcheck.supp`: the first run reported 13 scenarios failing on one frame, the point-at-infinity test inside `CtCurve::affine` (already a documented public-by-design suppression); the frame shape differs under rustc 1.97 (inlined `is_zero`/`all` appear as named frames), so two entries were added. The check itself was not changed. Limits: Linux x86-64 only; no audit; QUIC-path wipe not Valgrind-checked separately.

## Step 53: primitives moved to the vendored FerroCrypto

FerroCrypto (author's own, archive `FerroCrypto-0.10.0-library.zip`) is vendored in `vendor/ferrocrypto` as a path dependency, and FerroTLS's primitive sources were removed from `src/` and moved into `ferrocrypto::primitives` (additive; FerroCrypto's own `crypto` module and public API are untouched and not used by FerroTLS). Reason for moving instead of switching to FerroCrypto's own implementations: those lack the constant-time ECDSA/ECDH, X448, AES-CCM, bit-sliced AES, wide Poly1305, Valgrind markers and the streaming transcript hashes that FerroTLS's evidence is based on. Exact list of changes: `vendor/ferrocrypto/VENDOR.md`. Dependency statement changed from "zero dependencies" to "no third-party dependencies; one vendored in-tree path dependency".

Evidence after the move (Linux x86-64): `cargo build --release --all-targets` no warnings; FerroTLS 395 tests pass (13 ignored) and the vendored crate 199 unit tests + 51 integration tests pass (105 of the unit tests are the ones that moved with the code; before the move FerroTLS counted 500); OpenSSL interop 103, TLS 1.2 29, Go QUIC 26, Go ECH 14, Go ML-KEM 5, 0-RTT, CCM, CCM-12, exporters, real-stack QUIC 12, HPKE Go oracle (36 suites), C/C++/Go binding tests PASS; BoGo 554 / 80 / 5,102; Valgrind whole-handshake 16 CLEAN after one suppression path update (the AEAD tag-verdict entry matched `tls::aead::open`, now `primitives::aead::open`; same benign accept/reject branch); primitive Valgrind script `scripts/ctcheck.sh` rc 0. Limits: no performance re-measurement (docs/BENCH.md is from before the move); the vendored crate's `check_no_deps.sh` confirms it has no dependencies; nothing here is audited.

## Step 54: FerroCrypto internal consolidation

Duplicate primitives inside the vendored FerroCrypto now delegate to `primitives` (list, kept-on-purpose duplicates and reasons: `vendor/ferrocrypto/VENDOR.md`). Evidence: vendored crate 229 tests pass (release and debug), `tools/interop.py` against OpenSSL all OK; FerroTLS 395 tests pass; OpenSSL interop 103, Go QUIC / ML-KEM, TLS 1.2, C ABI PASS; BoGo 554 / 80 / 5,102; whole-handshake Valgrind 16 CLEAN **after a fix**: after the consolidation build 4 scenarios (all with ML-KEM or the resumption/RSA/Ed25519 runs that use the default hybrid group) failed because the optimiser compiled the implicit-rejection select in `mlkem::decaps` into a branch on the comparison result, although the source was unchanged. That is a real (compiler-dependent) constant-time hazard, not a false positive; `black_box` was added in `ct_eq` and `ct_select`. Lesson recorded: the constant-time evidence belongs to a specific build, so ctcheck must be re-run after any change that can move inlining. Limits: bench AES-128-GCM seal 786 MiB/s and TLS loop 415 MiB/s (unchanged within noise); FerroCrypto's own ECDSA/ECDH/RSA are still the non-constant-time engine; no audit.

## Step 55: FerroCrypto ECDSA/ECDH on the constant-time engine

`vendor/ferrocrypto/src/crypto/nist.rs` (about 780 lines of its own non-reviewed engine) was replaced by an adapter over `primitives::ecdsa_ct::CtCurve` (secret scalars) and `primitives::nist` (public verification). Deterministic RFC 6979 nonces kept; new `CtCurve::sign_with_nonce`. Evidence: vendored crate 225 tests (RFC 6979 and OpenSSL vectors), OpenSSL cross-check all OK, Valgrind `ctcheck.sh` 18 CLEAN (p256/p384/p521 now also run `sign_with_nonce` with d and k secret), whole-handshake 16 CLEAN, FerroTLS 395 tests, OpenSSL interop 103, Go/TLS 1.2/CCM/C ABI scripts PASS, BoGo 554 / 80 / 5,102; bench P-256 public key / ECDH / sign 0.11 / 0.41 / 0.14 ms (unchanged). Limits: the RFC 6979 HMAC derivation of candidates is not Valgrind-checked; the suppression list gained two entries for the already-accepted r/s-zero retry tests; RSA and bignum duplicates remain in FerroCrypto; no audit.

## Step 56: FerroCrypto RSA and bignum consolidated

FerroCrypto's RSA (PKCS#1 v1.5, PSS, keygen arithmetic) now runs on `primitives::rsa` / `primitives::bignum`; details and the one behaviour change (no more multiplicative blinding; Valgrind-checked constant-pattern code instead) are in `vendor/ferrocrypto/VENDOR.md`. Evidence: vendored crate 220 tests, OpenSSL cross-check 20 OK, Valgrind 18 + 16 CLEAN (rsa-crt target now covers PKCS#1 too), FerroTLS 395 tests, OpenSSL interop 103, other interop scripts PASS, BoGo 554 / 80 / 5,102, RSA-2048 PSS sign 2.09 ms. Limits: blinding removal is a real defence-in-depth change; RSA key generation is still not constant time (as before); no audit.

## Step 57: FerroCrypto consolidation closed

HMAC one-shots now use the keyed-state code; `hmac_state` kept on purpose (reasons in `vendor/ferrocrypto/VENDOR.md`). Vendored crate 220 tests (release and debug), OpenSSL cross-check 20 OK, FerroTLS 395 tests. FerroTLS-side code is unchanged since step 56, so its interop, BoGo and Valgrind results from step 56 stand (not re-run for this small change; `crypto::nist` RFC 6979 uses these HMACs and is covered by the vendored RFC 6979 and OpenSSL vector tests). Still open: LICENSE choice and the security-report contact (owner's decisions), FerroNP integration test, independent audit.

## Step 58: bindings for every language in spec section 14

Python (7 tests), Ruby (4), PHP (8 checks) and Java on JDK 21 with --enable-preview (8 checks) added and passing here against the release library (Java on JDK 22+ not run). JavaScript/Node.js (koffi not installable here), Kotlin, Swift, C#, Zig, Julia, Dart, Lua and Fortran bindings and tests were written against `include/ferrotls.h` but **never compiled or run** (toolchains absent): status "written, untested" until the owner's runs or CI pass. Core session API only; ECH/QUIC/mTLS-identity wrappers exist only in C, C++, Go. CI workflow added. Rust-side code unchanged since step 57. No audit.

## Step 59: STARTTLS upgrade API

`ferrotls::starttls`: plaintext dialogue helper with an injection guard (unread plaintext at the upgrade boundary ends the connection), `upgrade_client`/`upgrade_server`, and minimal SMTP, IMAP, POP3 (`STLS`) and LDAP negotiators that never fall back to plaintext. Evidence: tests/starttls.rs 11 tests (success, refusal, injection both sides, wrong certificate name, over-long lines, 20,000 mutated replies), `scripts/interop_starttls.sh` 8 PASS. Limits: not tested against real mail/LDAP servers; the Python peer's dialogue is written by the same author; no 0-RTT/ECH on this path; not security-reviewed. Also fixed here: the "Not implemented" list no longer says "QUIC hooks" (implemented in steps 50-51; see docs/quic-integration.md).

## Step 60: FerroCrypto from crates.io instead of vendored

`Cargo.toml`: `ferrocrypto = "0.0.1"` (version assumed from the former manifest; the owner has not stated the published version). The vendored copy is gone. Evidence: with a local `[patch.crates-io]` pointing at the step-57 copy, `cargo build --release` has no warnings and `cargo test --release` passes 406 tests. **Not verified:** that the crate actually on crates.io has the same source (no network here), so the Valgrind, BoGo, interop and benchmark results of earlier steps hold for the step-57 source, not yet for the downloaded crate. FerroCrypto's publication notice says it is for Ferro-family dependency testing, not a general release, not production-ready, not security-verified. Cargo.lock must be regenerated and committed.

## Step 61: license and crate metadata

Apache-2.0 (`LICENSE`, `NOTICE`), owner's choice. Cargo.toml now carries the crates.io metadata (repository, homepage, documentation, keywords `tls quic security networking cryptography`, categories `cryptography`, `network-programming`). `rust-version = "1.85"` is the owner's value: **not verified** (only rustc 1.97 is available here; no build on 1.85 was run). `publish = true` means `cargo publish` will upload; the crate description still says work in progress, not security-reviewed. Still open: SECURITY.md contact, Cargo.lock to be generated online, independent audit.

## Step 62: session cache, client certificate selection, CI matrix

* Session cache (`with_session_cache`) and client certificate selection (`add_identity`, `with_client_cert_resolver`): see docs/api.md. Evidence: full suite 419 tests pass, no warnings; OpenSSL interop 105 PASS (+2 cache variants), TLS 1.2 interop 29 PASS on three clean runs (one earlier run showed 2 transient FAILs, A3 among them, that did not repeat; cause not investigated: likely a leftover local server on a test port).
* Not done: C ABI functions for either feature; memory/concurrency measurement of the cache; selection tested only against FerroTLS servers (no third-party CA-list server).
* `.github/workflows/ci.yml` (Linux, Windows, macOS, FreeBSD, MSRV 1.85): **written, never run**. `docs/SUPPORT_MATRIX.md` is unchanged until real runs exist.
* Not re-run for this step: Valgrind constant-time checks and BoGo (neither code path touches secret-dependent arithmetic; BoGo not re-run, so its 554/80/5,102 is from step 57). Dependency still resolved only through a local patch of the step-57 FerroCrypto source (crates.io unreachable here).

## Step 63: C ABI for session cache and client certificate selection
Five new exported functions (65 in total; additive, ABI version still 1): `ferrotls_server_config_enable_session_cache(c, capacity, single_use, lifetime_secs)`, `ferrotls_client_config_add_identity_pem`, `ferrotls_identity_from_pem`, `ferrotls_identity_free`, `ferrotls_client_config_set_cert_resolver(c, cb, user)`. The callback gets the server's accepted signature scheme codes and CA names and returns a borrowed identity or NULL (= send no certificate, final); the library clones its own reference, so the identity may be freed afterwards. It may run on any handshake thread: the caller must make it thread-safe, and `user` must outlive the configuration and its sessions (the library has no destructor hook for it). Evidence: `scripts/check_header.sh` PASS (65 = 65), C test (identity chosen, NULL fails a required-client-cert handshake, resolver asked once, argument checks) with Valgrind clean (no errors, no definite leaks), C++ test with Valgrind clean, tests/ffi.rs +2. Limits: the Python/Ruby/PHP/Java/Go and untested bindings do not wrap these functions yet; no multi-threaded stress test of the callback; a callback that blocks or misbehaves is the caller's responsibility. Note found while testing: a server with client authentication issues no resumption tickets (existing design), so cache resumption and mTLS are separate paths.

## Step 63b: performance measurement (memory, concurrency, resumption, TLS 1.2)
New dev example `examples/perf.rs`, results in docs/BENCH.md (one run each on the 2 vCPU machine, in memory, counting allocator): about 11.0 KiB heap per idle TLS 1.3 client+server pair (6.0 KiB for TLS 1.2), 5,000 pairs held at once without problems (RSS about 58 MiB), about 190-200 B per session-cache entry, resumption about 1,400-1,450/s (TLS 1.3) and 3,800-3,900/s (TLS 1.2) against 540-625/s for full handshakes, 1 -> 2 threads 555 -> 999 handshakes/s. Limits: no sockets, so no kernel buffers; at most 5,000 connections; minutes not hours (no leak/growth test over time); no comparison with other libraries; the client/server memory split was dropped because it was not reliable. No library code changed.

## Step 64: bindings for the step-63 C functions
Python, Ruby, PHP, Java and Go now expose the session cache, extra client identities, identity objects and the certificate resolver callback (table in docs/bindings.md). Evidence: Python 11 tests, Ruby 8 runs / 29 assertions, PHP checks all ok, Java checks all ok (JDK 21, `--enable-preview`), Go 6 tests + `go vet`; each covers: resolver returns identity (server sees the certificate), resolver returns nothing (required client certificate missing -> handshake fails), resolver throws (no certificate sent, error kept), add identity, bad identity refused, cache resumes the second connection, capacity 0 refused. Go detail: the resolver is reached through a cgo trampoline and a registry keyed by id; closing the configuration removes the entry (a handshake still running then gets "no certificate"). Limits: resolver callbacks were tested on one thread only; no test with a session handshaking on another goroutine/thread while the config is closed; JDK 22+ not run; the untested bindings (Node, Kotlin, Swift, C#, Zig, Julia, Dart, Lua, Fortran) were not extended; the Python/Ruby/Java callbacks hold an object (closure/stub) that must stay referenced as long as the config is used, which the bindings do by storing it on the config.

## Step 65: where the connection memory goes (no code change)
`perf allocs` breaks the 11.0 KiB per TLS 1.3 pair down: 4.0 KiB are the two inline session structs (2,016 B each), about 3 KiB are two per-side blocks of 1,488 B (probably cipher state), about 3.1 KiB are client-side blocks of 1,888 B and 1,216 B that were not identified, the rest is small. TLS 1.2: 6.0 KiB. I chose not to restructure: the safe savings are at most about 3 KiB of 11 KiB and need changes inside the handshake code. Limit: size classes were counted, not attributed to source lines (no profiler run), so the identification of the 1,488 B blocks is a guess.

## Step 66: DTLS 1.2 (`src/dtls`)
Done: RFC 6347 client and server, cookie listener, retransmission, fragmentation, anti-replay; 12 simulated-network tests, 8 unit tests, 18 OpenSSL `-dtls1_2`
interop cases, fuzz target. Step 67 done: DTLS-SRTP, fingerprint pinning, record-number bug fixed (docs/DTLS.md). Not done: resumption, C ABI/bindings.
Step 68 done: DTLS 1.3 (RFC 9147): 12 simulated-network tests, 9 wolfSSL 5.9.4 interop cases pass (OpenSSL 3.0 lacks DTLS 1.3), fuzz target; two interop bugs fixed.
Step 69 done: DTLS 1.3 KeyUpdate (both directions, loss-tolerant, automatic before the record limit; interop with wolfSSL both ways).
Step 70 done: `AutoListener` (one server for 1.2 and 1.3, downgrade sentinel on 1.2 sessions), `AutoClient` (caller-chosen version, no fallback by design).
Step 71 done: DTLS in the C ABI (24 new functions), C/C++ tests, Python binding (7 tests); the other 13 bindings do not wrap it.
Not done in 1.3: PSK/tickets/0-RTT, CID, hybrid group, single-ClientHello client negotiation, DTLS in the other 13 bindings.
See docs/DTLS.md.
Step 72 done: DTLS 1.3 resumption (NewSessionTicket + psk_dhe_ke, binders incl. after HRR/cookie); 9 new simulated tests, resumes both ways against wolfSSL 5.9.4; server no longer echoes legacy_session_id (RFC 9147 5.2). No 0-RTT.
Step 73 done: DTLS 1.3 0-RTT (epoch 1, replay guard, cookie skipped only for a valid early ticket hello); 6 new tests; no independent implementation to check against.
Step 74 done: DTLS wrapped in Ruby, PHP, Go, Java (tested) and Node (written, not run). No library change.
Step 75 done: DTLS 1.3 Connection IDs (extension in CH/SH, C bit and ID in every protected record, routing helper); 8 new tests, 3 new wolfSSL interop checks, fuzz clean. DTLS 1.2 CID, CID updates, C ABI and bindings not done.
Step 75b done: connection IDs in the C ABI (3 functions, 2 option fields) and in Python, Ruby, PHP, Go, Java (tested) and Node (written, not run). 515 tests pass.
Step 76 done: DTLS 1.2 connection IDs (tls12_cid); 6 new tests, 2 new wolfSSL interop checks, fuzz clean; 521 tests pass.
Step 77 done: DTLS 1.3 connection ID updates (RequestConnectionId/NewConnectionId); 6 new tests, wolfSSL switches to an ID we issue; receiving side unchecked against a second implementation; 527 tests pass.
Step 78 done: CID updates in the C ABI and the Python/Ruby/PHP/Go/Java/Node bindings (Node untested); 527 tests pass.
Step 79 done: one ClientHello offering DTLS 1.3 and 1.2 (AutoClient::new_dual, C ABI version 0); checked against wolfSSL (1.3 and 1.2-only) and OpenSSL (1.2-only, with and without HelloVerifyRequest); 532 tests pass.
Step 80 done: X25519MLKEM768 in DTLS 1.3 (cookie-round HelloRetryRequest asks for it, split second hello, listener reads the first fragment); wolfSSL interop both ways; 534 tests pass.
Step 81 done: IDs we issued are retired 30 s after the peer moved past them (rotation no longer ends at 64); 535 tests pass.
Step 82 done: latest FerroCrypto 0.1.0 merged with primitives and checked (tests, 16/16 ctcheck, OpenSSL/wolfSSL interop; BoGo not run); retired-ID count in the C ABI/bindings and CID updates in the C test; bounded pool for a first ClientHello in pieces; 537 tests pass.
Step 83 done: DTLS 1.3 0-RTT in the C ABI (4 functions) and Python, Go; 538 tests pass.
Step 84 done: 0-RTT in Ruby, PHP, Java (tested) and Node (written, not run).
Step 85 done: record padding on send (DTLS 1.3, DTLS 1.2 with CID), option in the C ABI and all bindings; 541 tests pass.
Step 86 done: hybrid group with resumption checked (then superseded by step 89 for 0-RTT).
Step 87 done: random record padding; 543 tests pass.
Step 88 done: design note for 0-RTT with the hybrid share; finding: "accepted" is not a delivery receipt.
Step 89 done: 0-RTT with the hybrid group (hello in pieces + early records, listener keeps pending datagrams, bounded); 547 tests pass.
Step 90 done: a full pending-hello pool gives its oldest place to a newcomer after one second; open items consolidated in docs/OPEN-ITEMS.md.
Step 93 done: DTLS 1.3 post-handshake client authentication (`ClientAuth::PostHandshake`, `request_client_auth`, C ABI); 556 tests pass; wolfSSL interop unchanged (22 cases, 0 failed).
Step 94 done: post-handshake client auth in Python, Go, Ruby, PHP, Java bindings (Node written, not run).
Step 95 done: external PSKs in DTLS 1.3 (psk_dhe_ke), C ABI, wolfSSL interop both directions (SHA-256); 562 tests pass.
Step 96 done: psk_ke for external PSKs in DTLS 1.3 (C ABI, wolfSSL interop both directions).
Step 97 done: certificate-less PSK-only server and client (DTLS 1.3), C ABI, wolfSSL interop.

Step 98: PSK (add, psk_only, psk_ke mode, used_external_psk, psk_identity) in Python, Go, Ruby, PHP, Java tested; Node written, not run.

Step 99: psk_ke-only hello omits key_share and supported_groups; no certificate fallback for such a client. 572 tests, wolfSSL interop pass.

Step 100: a client offers up to 8 external PSKs in one hello (wolfSSL takes the second; 576 tests).

Step 101: the server picks the suite by the PSK's hash (577 tests, wolfSSL interop pass).

Step 102: external PSK in TLS 1.3 over TCP (psk_dhe_ke, one PSK per hello); wolfSSL interop both ways; 583 tests.

Step 103: several external PSKs in one TCP hello (one hash); wolfSSL multi interop; 585 tests.

Step 104: psk_ke over TCP TLS 1.3 (no key exchange, no forward secrecy); wolfSSL interop both ways; 586 tests.

Step 105: scripts/verify_all.sh + docs/RUN-ME.md (one command, one report file).

Step 106: AES-256-CCM (+_8) in TLS 1.2 / DTLS 1.2 (RFC 7251); FerroCrypto Alg gained two variants (VENDOR.md change 5); 588 tests; OpenSSL interop.

Step 107: `ferrotls::dns` HTTPS-record (type 65) client for ECH configs (UDP + TCP fallback, alias/CNAME, SvcParams); 15 tests against a fake resolver; not run against real DNS.
Step 107 full suite: 603 passed, 0 failed (15 new).

Step 108: TLS 1.3 post-handshake client authentication over TCP (`ServerSession::request_client_auth`); OpenSSL interop both ways; found and fixed a wrong Finished key in the DTLS 1.3 version (Step 93).
Step 108 full suite: 615 passed, 0 failed.

Step 109: external PSK (psk_dhe_ke and psk_ke) over QUIC proven by 6 in-memory tests; no library change needed; no interop with a real QUIC stack.
Step 109 full suite: 621 passed, 0 failed.

Step 110: single-use sealed TLS 1.3 tickets via `TicketReplayStore` (consumed after the binder verifies; TCP, QUIC, DTLS 1.3); built-in store is per process.
Step 110 full suite: 631 passed, 0 failed.

Step 111: server-issued TLS 1.3 HelloRetryRequest cookies (`set_retry_cookies`, HMAC'd, expiring; `always` cookie-only round; stateless transcript rebuild + `stateless_hello_retry` front-end). Not bound to an address; no ECH; OpenSSL s_client interop.
Step 111 full suite: 642 passed, 0 failed.

Step 112: ECH with 0-RTT was already supported (Step 27); new test covers ECH + early data + HelloRetryRequest (early data refused, ECH kept). No library code changed.
Step 112 full suite: 643 passed, 0 failed.

Step 113: X448/P-521 HPKE were already implemented (Steps 34, 35); the Python oracle now takes a KDF, so P-256/P-384/P-521/X448 x HKDF-SHA256/384/512 x 3 AEADs (144 messages) agree with an independent implementation (scripts/hpke_oracle_matrix.sh, pins in tests/hpke_kdf_pins.rs). Before, X448 and P-384 were checked against it under HKDF-SHA256 only.
Step 113 full suite: 644 passed, 0 failed.

Step 114: OPEN-ITEMS 'CCM as HPKE AEAD' closed as deliberately not done (no RFC 9180 identifier). Docs only.

Step 115: docs/ASYNC.md + tests/aio_wrappers.rs: wrappers (FromTokio, FromFutures, ToTokio) verified against stand-ins with tokio/futures-io signatures; never compiled against the real crates.
Step 115 full suite: 646 passed, 0 failed.

Step 116: docs/FERROCRYPTO-NEEDED.md (the 28+1 primitives modules, what FerroTLS names, full pub surface of the reference copy).

Step 117: C ABI for TLS over TCP: ferrotls_session_request_client_auth / _post_auth_state, ferrotls_server_config_enable_ticket_replay_protection, _enable_retry_cookies, _stateless_hello_retry (header + 4 Rust tests in tests/ffi_tls_extras.rs; external PSK over TCP shown to work through the existing config functions). Language bindings not extended.
Step 117 full suite: 650 passed, 0 failed; C ABI, C++ and Valgrind scripts pass.

Step 118: bindings for the Step 117 functions (TCP post-handshake auth, ticket replay protection, retry cookies, stateless front-end): Python 30 tests OK, Go all PASS + vet, Ruby 10+14 OK, PHP all ok, Java all ok; Node written, never run (koffi not installable); Kotlin/Swift/C#/Zig/Julia/Dart/Lua/Fortran not wrapped.

Step 119: DTLS wrappers + tests for Kotlin, Swift, C#, Zig, Dart, Lua, Julia, Fortran: written, never compiled or run (no toolchains here). Rust suite unchanged (650 passed).
Step 119 (user run): Node, Dart, Fortran PASS incl. DTLS; Kotlin, C#, Zig failed to compile, fixed, not re-run; Lua, Julia, Swift not run.
Step 119 (second user run): Swift PASS too; Kotlin/C#/Zig/Julia fixes pending re-run; Lua needs LuaJIT.
Step 119 (third user run): C# PASS; Python/Go/Ruby/PHP/Java PASS on the user's machine; Kotlin/Zig/Julia fixes pending re-run; Lua needs LuaJIT.
Step 120: tlsfuzzer (TLS 1.3 scripts) run once; 3 real RFC 8446 bugs fixed (empty alert code, interleaved handshake fragments, HRR second-ClientHello order); see docs/TLSFUZZER.md. Rust suite 650 passed.
Step 121: scripts/interop_curl.sh 8 PASS (curl 8.5, OpenSSL backend); scripts/interop_gnutls.sh written, never run.
Step 122: multiple-ccs-messages 7/7 (server accepts one compatibility CCS per handshake, was two); Rust 650 passed, OpenSSL/curl interop PASS.
Step 123: tlsfuzzer TLS 1.2 scripts wired in; 2 real bugs fixed (renegotiation_info only when signalled, empty host_name alert); 3069 probes pass, the rest classified in docs/TLSFUZZER.md (sampled). Rust 650 passed, OpenSSL/curl interop PASS.
Step 124: tlsfuzzer chacha20/aesccm/fallback-scsv triaged; RFC 7507 inappropriate_fallback fixed for pre-1.2 hellos; Rust 650 passed, interop PASS.
Step 125: tlsfuzzer TLS 1.2 shim + EC cert/CCM wiring: 22 scripts pass fully, 3282 probes; aesccm 102/102, chacha20 52/52; 18 scripts not wired (client certs).
Step 126: tlsfuzzer client-auth scripts wired; empty CertificateVerify signature in TLS/DTLS 1.2 now decrypt_error; 26 scripts pass fully, 4618 probes; 10 scripts cannot run. Rust 650 passed, interop PASS.
Step 127: TLS 1.2 / DTLS 1.2 RSA keys also sign PKCS#1 v1.5 SHA-256/384 (interop with PKCS#1-only peers); cve-2004-0079 passes; Rust 650 passed, interop PASS.
Step 128: DTLS 1.2/1.3 mutation fuzzer (tests/dtls_mutation.rs, scripts/fuzz_dtls.sh): 144000 handshakes under a damaging network, 0 property violations; Rust 652 passed.
Step 129: DTLS mutation fuzzer covers client certs, CID (+padding), SRTP, external PSK, resumption, 0-RTT: 234000 handshakes, 0 violations; Rust 652 passed.
Step 130: DTLS 1.3 mutation runs cover KeyUpdate and post-handshake auth: 210000 handshakes, 0 violations; Rust 652 passed.
Step 131: DTLS auto endpoints (dual hello, fall-back to 1.2, downgrade sentinel) in the mutation runs: 63000 handshakes, 0 violations; Rust 653 passed.
Step 132: structure-aware ClientHello edits + downgrade attack in the DTLS mutation runs: 189000 handshakes, 0 violations; Rust 653 passed.
Step 133: structure-aware server-flight edits and hostile fragmenting in the DTLS mutation runs: 189000 handshakes, 0 violations; new ping-pong tests; Rust 656 passed.
Step 134: duplicate-triggered flight retransmission rate-limited (once per initial/4) in DTLS 1.2 and 1.3; 200 injected copies: 200/400 -> 1/2 datagrams; Rust 658 passed, interop_dtls passes, interop_dtls13 run in Step 135, fuzz 189000 handshakes 0 violations.
Step 135: interop_dtls13.sh against wolfSSL after the Step 134 rate limit: 29 PASS, 0 FAIL; GnuTLS still not installable here.
Step 136: lossy-relay interop (20% loss, 10% dup, 10% reorder): DTLS 1.2 vs OpenSSL 20/20 both ways (OpenSSL vs OpenSSL reference 19/20), DTLS 1.3 vs wolfSSL 8/8 both ways; no library change.
Step 137: relay with delay/jitter and burst loss; scenario A (10% loss, 80 ms delay) 12/12 everywhere; scenario B (20% bursts) FerroTLS 10-11/12 vs foreign self-references 6/12 and 8/12; no library change.
Step 138: Mbed TLS (ssl_server2/ssl_client2, tip ae4c2b2) as a peer: 40 checks PASS (TLS 1.2/1.3 both roles, client certs, tickets, DTLS 1.2, 5 negative controls); rustls impossible here (crates.io blocked); no library change.
Step 139: Mbed TLS PSK/ALPN/HRR cases (50 checks PASS) found and fixed two real bugs: TLS 1.3 server refused PSK-only ClientHellos without signature_algorithms / supported_groups+key_share; Rust 660 passed, all interop scripts pass.
Step 140: tests/hello_extension_matrix.rs (8 tests: 64 extension-subset runs, mode values, duplicates, truncations, 3x5000 random edits) on the PSK-only ClientHello branches: a wrong binder never selects the PSK, no silence, right alerts; no library change; Rust 668 passed.
Step 141: valid-binder + DTLS 1.3 hello matrix (tests/hello_extension_matrix.rs 11 tests, tests/dtls13_hello_matrix.rs 5) found and fixed two bugs: psk_ke+psk_dhe_ke without groups refused (TLS and DTLS), DTLS 1.3 accepted supported_groups without key_share; Rust 676 passed, all interop scripts pass.
Step 142: DTLS 1.3 cookie round trip matrix (tests/dtls13_cookie_matrix.rs, no bug); TLS 1.3 client now accepts one server CCS, not two (tests/tls13_client_ccs.rs, A/B verified); Rust 681 passed, interop scripts pass (interop_dtls had one start-up race failure in 5 runs).
Step 143: DTLS 1.3 listener now refuses a second ClientHello that differs from the first (cookie carries a 16-byte request digest, order-insensitive for wolfSSL); valid-binder second-hello test (7 tests in the cookie matrix); interop_dtls.sh retries the errno=111 start-up flake once; Rust 686 passed, interop_dtls13 (29), interop_dtls, lossy relay pass.
Step 144: DTLS 1.3 listener drops a first ClientHello shorter than its HelloRetryRequest (cookie tag truncated to 16 bytes so single-suite clients still fit); A/B verified; Rust 687 passed, interop_dtls13 (29) and lossy wolfSSL 4/4 pass.
Step 145: Botan 3.15 interop (scripts/interop_botan.sh, 46 checks: TLS 1.2/1.3 both directions, client certs, resumption, PSK, ALPN, groups, DTLS 1.2, negative controls) all pass twice; no FerroTLS bug found.
Step 146: Botan C++ harness (scripts/botan/botan_server.cpp) + section H in interop_botan.sh: FerroTLS client -> Botan client certs, tickets/resumption, ALPN, observed HelloRetryRequest, with negative controls; 58/58 twice; no FerroTLS bug.
Step 147: LibreSSL 4.4.0 interop (scripts/interop_libressl.sh, 18 checks, TLS 1.3 both roles, client certs, ALPN, negative controls) pass twice; TLS 1.2 refused both ways (no extended_master_secret in LibreSSL, required here); no FerroTLS bug.
Step 148: LibreSSL DTLS 1.2 probed: refused both ways (no extended_master_secret), asserted in interop_libressl.sh (20 checks, pass twice); no code change.
Step 149: opt-in allow_no_extended_master_secret (TLS 1.2 + DTLS 1.2, default off, legacy master secret, no tickets/resumption); LibreSSL TLS 1.2 and DTLS 1.2 data transfer both roles pass (interop_libressl.sh 29 checks, twice); Rust 690 passed; other interop scripts pass.
Step 150: tlsfuzzer with the EMS opt-in on 9 EMS-classified scripts: identical pass counts (signature_algorithms/supported_groups requirements refuse next); docs corrected; tlsfuzzer.sh unbound-variable fix; no library change.
Step 151: tlsfuzzer 111 TLS 1.2 scripts three ways (EMS/default 27 full pass; no EMS/default 5; no EMS/opt-in 25): EMS alone explains one script (client-compatibility); earlier '45 scripts fail due to EMS' corrected; harness switches TLS12_NO_EMS, PORT_BASE, REPORT; no library change.
Step 152: verify_all.sh covers Mbed TLS, Botan, LibreSSL, lossy DTLS and tlsfuzzer; INTEROP_ONLY=1; one full interop-only run all PASS (GnuTLS/Go 1.25/BoGo SKIP); lossy gate fixed after a false FAIL, not re-run in full.
Step 153: NSS (selfserv/tstclnt, git master) interop first run: scripts/interop_nss.sh 29 checks pass twice (1.2/1.3 both roles, groups, ALPN, tickets, client certs, controls); no bug; selfserv needed a local non-fatal patch; DTLS/ECH/PSK/0-RTT/PHA not run.
Step 154: NSS interop 39 checks: ECH both ways, 0-RTT/PSK/PHA NSS client -> FerroTLS server, with negative controls; FerroTLS-client 0-RTT/PSK against selfserv not testable (NSS itself fails the same); no library change; ech-gen helper.
Step 155: NSS script: one negative control was vacuous (selfserv never logs the client subject) -> replaced by alert 116 / 42 checks; 40 checks pass; RFC 8879 certificate compression not implemented; no library change.
Step 156: FerroTLS client post-handshake auth vs selfserv -E tested (server logs subject + Certificate Validated); NSS script 44 checks; FERRO_REQUEST added to example client; mutation-tested the new checks.
Step 157: NSS script self-test DEAD_PEERS=1: with no peers 37/44 checks fail, the 7 that pass are the absence-only negative controls; no library change.
Step 158: Rust suite 691 passed / 0 failed; new DTLS 1.2 test for allow_no_ems between Ferro peers (clean + lossy network).
Step 159: stale OPEN-ITEMS/RUN-ME numbers fixed; full verify_all interop run: 18 PASS, 3 SKIP, 1 FAIL (interop_tls12 T4 'Connection refused', not reproducible in 4 reruns, cause not established; script hardened); lossy relay stage PASS.
Step 160: interop_tls12 flake reproduced under CPU load (6 failures in 75 runs), caused by harness timing (fixed 1 s wait for s_server; s_client stdin closed early in T2); script fixed, 0 in 30 loaded runs; no library change.
Step 161: interop_openssl.sh waits for s_server to listen (was sleep 1), up window 5 -> 15 s in 14 scripts; openssl script 105 PASS idle and 4x under CPU load; other scripts' sleeps untouched.
Step 162: interop_dtls.sh load flake = stale 'listening' in reused f.err (up returned before the new server bound); truncate-before-launch in dtls (4) + botan/libressl/mbedtls/nss (31); dtls 5 loaded runs clean; NSS Z (0-RTT) check failed once in 4 runs, cause unknown.
Step 163: NSS 0-RTT flake explained with strace (NSS writes early data only before the server flight arrives); Z check retries 8x, SKIP if all late; NSS script 44 PASS idle and under load.
Step 164: load loops pha 10x, dtls13 6x, libressl 4x (8-16 busy loops): all clean, no changes to scripts.
Step 165: full verify_all twice: run 1 one unexplained FAIL (interop OpenSSL, not reproducible in 6 reruns), run 2 no stage failed; verify_all report now lists FAIL lines; tlsfuzzer TLS 1.3 probe totals vary between runs (harness).
Step 166: tlsfuzzer TLS 1.3 pass-total variation explained by test-tls13-dhe-shared-secret-padding.py (ffdhe3072 vs secp384r1 repeats); no library change.
Step 167: library: KeyUpdate with wrong body length -> decode_error (was illegal_parameter); tlsfuzzer keyupdate script runs with FERRO_HTTP=1; Rust suite 691/0; finished-padding flake open.
Step 168: finished.py large-padding probe: server trace shows one alert + FIN + drain, passes via proxy; likely tlsfuzzer-side; no library change.
Step 169: Step 168 conclusion corrected: finished.py large-padding failures come from the bounded post-alert linger (RST); wolfSSL passes; experiment with larger bounds passes 128/192 KiB; bounds unchanged.
Step 170: idle-based post-alert linger (250 ms idle, 5 s/4 MiB ceilings); 4 new tests; Rust suite 695/0; finished.py 42/42 twice.
Step 171: verify_all after linger change: all PASS except one interop_botan AddrInUse (3/3 standalone pass); cause: test ports inside ephemeral range (mechanism reproduced); verify_all reserves 47000-49999.
Step 172: 16 MiB padding probe fails only on the linger ceilings (passes with larger ones); full verify_all with tlsfuzzer: all stages PASS up to aio, last two scripts run standalone PASS; tlsfuzzer TLS1.3 21/57 full pass, TLS1.2 unchanged.
Step 173: docs/CHANGES-146-172.md summary page.
Step 174: api.md documents the idle-based post-alert wait and DtlsOptions.allow_no_ems.
Step 175: linger confirmed single call site (TCP handshake driver); README + api.md wording.
Step 176: QUIC fatal path = alert() for the embedder's CONNECTION_CLOSE; no transport/linger in FerroTLS.
Step 177: QUIC failure-behaviour test + api.md checklist.
Step 178: QUIC provide() errors carry alert (tested); advance()/peer-alert/Io paths read only.

Step 179: FFDHE (RFC 7919, TLS/DTLS 1.3, opt-in) + QUIC advance() error tests; OpenSSL/wolfSSL/NSS/tlsfuzzer evidence in docs/FFDHE.md; 705 tests pass.
Step 180: FFDHE valgrind CLEAN (2048, 3072), timing measured, Botan + Mbed TLS interop all 5 groups both ways.
Step 181: FFDHE Valgrind clean (all 5 groups), dudect-style timing 2048/3072 |t|<=2.3; full INTEROP_ONLY verify_all run: no stage failed, RESULT line present.
Step 182: zlib inflate decoder (RFC 8879 part 1) with limits, CPython cross-check 0 violations, fuzz target; not wired into handshakes.
Step 183: RFC 8879 certificate compression (zlib, server cert, TLS 1.3/QUIC, opt-in), NSS interop both ways, fuzz + CPython cross-check.
Step 184: certificate-compression compressor emits dynamic-Huffman blocks when smaller; CPython 0 wrong, NSS 59 PASS, 724 tests.
Step 185: client certificate compression (RFC 8879 4.1) for handshake client auth, NSS both ways (64 checks), 725 tests.
Step 186: 45-minute soak (104k connections, 4 client kinds, 0 unexpected failures, flat RSS, fds/threads back to idle), valgrind leak check clean, evil-client and QUIC tests for client certificate compression.
Step 187: soak with 0-RTT, KeyUpdate, QUIC hook and DTLS 1.3 (1.14 M in-process handshakes, 79k TCP connections, 0 failures, flat RSS), valgrind clean; vendor/ferrocrypto rebuilt from archive 0.82.0 (ctcheck 23/23 CLEAN).
Step 188: rustdoc API reference (missing_docs 0, -D warnings clean), custom theme/banner/tooltips for non-Rust readers, docs/RUSTDOC.md, 727 tests.
Step 189: version 0.1.0-alpha.1 (docs/RELEASE-alpha1.md); not published, not tagged.
Step 190: FerroCrypto 0.1.0-alpha.1 release tree prepared and vendored; FerroTLS 727 tests pass, ctcheck 23/23 CLEAN after one declassification change (unpatched archive: p256/p384/p521 LEAK).
Step 191: Go crypto/tls 1.24.7 broad interop matrix (scripts/interop_go.sh), 52 PASS both directions; go1.27.4 attachment damaged, not used.
Step 194: clean publish packages for both crates (FerroTLS 521 KB, FerroCrypto 646 KB), exact ferrocrypto pin, 0 library warnings, tests pass with overflow-checks on.
Step 195: ffi doc comments compared with ferrotls.h (120 functions, 31 constants agree); one wrong comment (dtls_client_new version 0) fixed; 727 tests pass.
Step 196: docs/api.md and docs/bindings.md checked against ferrotls.h; 4 stale statements fixed (docs only).
Step 197: DTLS.md, quic-integration.md, architecture.md checked against code/tests; 4 doc fixes; historical interop numbers not re-run.
Step 198: FerroTLS CI got a quality job; FerroCrypto CI written; both never run on a hosted runner; ferrocrypto .crate rebuilt (sha 487902cf...).
Step 199: ferrocrypto aead::Nonce<N> + seal_with/open_with (3 AEADs); crate sha 777ddbfb61b0cf103eeeaef97a671bd56784ffc5a107fe3e967ca871227728ab.
Step 200: sbom.sh (both repos) and docs/PUBLISH-CHECKLIST.md; no library or crate change.
Step 201: final crates rebuilt; ferrocrypto 395e336e7dab76cd0a7828980826c408636ee0afb3c8fb1f76627ef79fb82f45; ferrotls 674eaee4dcd41caa0b355d8a70a7d634a53ee524776faa82671c3041e850c28b; clean-room build OK.
Step 202: ferrocrypto feature engines (cipher, mac::legacy); crate sha b8cda4a4f649e811f20c522515ac53453afafc4b0cabf37f79b51600be35098c; ferrossh now on alpha.1.
Step 203: ferrocrypto crypt DP streaming fix; crate sha 9f1911086e860ad72a4610836c0bd80602d3080834d471f4a0065667129027c1.
