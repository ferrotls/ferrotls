# Security

**FerroTLS is not Security-reviewed, not audited, and not Production-ready.** Everything below is the author's own evidence. Reporting: SECURITY.md.

## Threat model (what the design aims to withstand)
A network attacker who can read, modify, drop and inject bytes on a connection, and who can run a hostile client or server against a FerroTLS
endpoint. Goals: confidentiality and integrity of application data after a verified handshake; peer authentication per the configured trust;
no downgrade of version/suite/group; no crash, hang or unbounded memory use on malformed input.

Out of scope or unaddressed: an attacker with local code execution or memory access (swap, core dumps, debuggers); physical and power/EM
side channels; microarchitectural attacks not covered by the Valgrind and statistical checks below; supply-chain attacks on the build toolchain;
compromised trust roots; denial of service by resource exhaustion beyond the implemented limits (record, message and handshake-size caps).

## Design rules
Fail closed; no switch disables certificate verification (also not in the C ABI); no weak randomness fallback (OS RNG only, failure is an
error); errors and logs never contain secrets; risky features (0-RTT, key log, partial early data, CCM-8) are opt-in; TLS 1.2 limited to AEAD
ECDHE with mandatory EMS and no renegotiation; no TLS 1.0/1.1/SSL, no static-RSA/CBC suites.

## Constant-time evidence (and its limits)
The code these checks cover moved into the FerroCrypto crate (`primitives`) in step 53 and the whole set was re-run there (16 CLEAN). FerroCrypto's own older
`crate::crypto` implementations (not used by FerroTLS) were not part of any of these checks.

* Valgrind ctgrind runs mark keys/randomness as secret and check that no branch or address depends on them: whole handshakes (16 scenarios) CLEAN
  (`scripts/ctcheck_handshake.sh`), primitives via `scripts/ctcheck.sh`. The QUIC path's wipe is not checked separately.
* Dudect-style statistics (docs/TIMING.md) found no secret dependence at the stated sample sizes; six real issues were found and fixed this way.
* A read-only review of secret paths: docs/SECRET_PATH_REVIEW.md. No independent reviewer.
* Limits: Valgrind sees one build, one CPU path (AES-NI vs software differ), one compiler; the compiler may introduce branches in a future version.
  RSA big-number arithmetic has not been timing-analysed. This is evidence, not proof.

## Robustness evidence
Hostile-client and hostile-server tests, malformed-input tests, seeded mutation fuzzing of all parsers (millions of inputs per target), a
coverage-guided fuzzer, ECH/HPKE input fuzzing (fuzz/README.md). Only short campaigns; no continuous fuzzing; no sanitizers beyond Rust's checks.

## Memory safety
Mostly safe Rust. `unsafe` appears in the C ABI boundary (`src/ffi.rs`), in `src/tls/sysroots.rs`, and in a few low-level files of FerroCrypto
(`src/primitives/{aes,ct,chacha20,sha3,ctmark,random,util}.rs`; FerroCrypto's own older `crypto/` code has more): CPU intrinsics, volatile wipes, OS calls, secret-marking hooks); these
have not been separately reviewed. The C ABI catches panics, validates null/size arguments, and requires one thread per object; a caller that violates
pointer-validity rules gets undefined behaviour as with any C API.

## Known gaps
No independent audit; no formal verification; Linux x86-64 only; QUIC hook lacks a real-stack interop beyond aioquic; resumption ticket
sealed TLS 1.3 tickets are single-use only if you configure a `TicketReplayStore` (Step 110; the TLS 1.2 tickets are reusable by design); without it single-use is not enforced (0-RTT replay is only limited by a replay guard and delivery-after-Finished; applications must treat early data as replayable, see STATUS.md); Windows/macOS code never run.

Step 111: server-issued TLS 1.3 HelloRetryRequest cookies are HMAC'd and expiring but not bound to a client address (a captured cookie can be replayed from elsewhere within its lifetime); use them to prove the client answers, not to prove its address. Not used with ECH. Enable with `with_hello_retry_cookies`.
