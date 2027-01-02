# Architecture

FerroTLS is library-first and has **no third-party dependencies**. Its only dependency is the author's own FerroCrypto, a crates.io dependency
(see `docs/FERROCRYPTO.md`). Primitives (hashes, AEADs, curves, ML-KEM, RSA, HPKE, RNG)
live in FerroCrypto's `primitives` module; FerroTLS re-exports them under its old paths (`src/crypto/mod.rs`, `src/tls/mod.rs`). X.509/ASN.1 and
all protocol code stay in FerroTLS.

## Layers (bottom to top)
| Layer | Where | Role |
|---|---|---|
| Primitives | FerroCrypto `src/primitives/` (re-exported as `crate::crypto::*` and `crate::tls::{sha256,...}`) | Constant-time big numbers and curves (`primitives/ct.rs`, `ecdsa_ct.rs`), bit-sliced software AES, AES-NI when present |
| Records and key schedule | `record.rs`, `keysched.rs`, `hkdf.rs`, `aead.rs` | TLS record protection, HKDF, traffic secrets |
| Certificates | `cert.rs`, `cert/`, `pem.rs`, `sysroots.rs` | Parse, chain/hostname/name-constraint/revocation checks, trust stores (docs/certificates.md) |
| Handshake | `handshake.rs`, `conn.rs` (TLS 1.3), `hs12.rs`/`conn12.rs`/`tls12.rs` (TLS 1.2), `ech.rs`, `ticket.rs` | Messages and the client/server state machines |
| Engine | `engine.rs`, `quicio.rs` | **Sans-IO core**: bytes in, bytes out, events; no sockets, no clock except the one the caller passes or the system time at verification |
| Public Rust API | `src/api.rs`, `src/aio.rs` | Configs, sessions, blocking streams (`Read + Write`), a poll-based runtime-agnostic async adapter |
| QUIC TLS hook | `src/quic/` | Handshake bytes per encryption level, secret events, transport-parameter carriage (docs/quic-integration.md) |
| C ABI | `src/ffi.rs`, `include/` | Opaque-handle sans-IO interface; basis for all non-Rust bindings (docs/bindings.md) |

## Design decisions
* **One handshake implementation.** The handshake is a single async state machine driven by `Waker::noop` polling; the blocking API,
  the engine, the QUIC hook and the C ABI are thin drivers over it. A fix lands everywhere.
* **Sans-IO.** The library never opens a socket. Revocation lists, OCSP responses and ECH configs are supplied by the application;
  FerroTLS downloads nothing.
* **Fail closed.** No option turns off verification; features that cannot be negotiated safely abort the handshake.
* **QUIC is a hook, not a transport.** `ferrotls::quic` is separate from the TLS API; ordinary TLS users do not touch QUIC types.
  Packet protection, loss recovery and the transport belong to the QUIC stack (FerroNP is the intended one; no integration test exists yet).
* **Secrets.** Secret-bearing types wipe on drop; secret-dependent branches and table lookups were hunted with Valgrind and
  statistics (docs/TIMING.md, docs/SECRET_PATH_REVIEW.md). Not a proof.

