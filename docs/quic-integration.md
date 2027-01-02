# QUIC TLS 1.3 hook (RFC 9001)

FerroTLS contains **no QUIC transport**: no packets, loss recovery, congestion control or streams. It provides the TLS 1.3
handshake of a QUIC connection as a reusable hook, so a QUIC stack (FerroNP or any other) can use it. Ordinary TLS users do
not depend on any of this: the module is `ferrotls::quic`, and the TLS code paths only branch on "QUIC mode" inside the
handshake.

Evidence labels: **Implemented, Test-verified** (`tests/quic.rs`, RFC 9001 / 9369 vectors), **Interoperability-verified** against
two independent implementations: Go `crypto/tls` `QUICConn` (`scripts/interop_go_quic.sh`) and aioquic, a real QUIC stack
exchanging real UDP packets (`scripts/interop_real_quic.sh`). Not Security-reviewed or audited. No test with FerroNP exists.

## What the hook does

| RFC 9001 | Behaviour |
|---|---|
| 4.1 | Handshake bytes in and out as CRYPTO data **per encryption level** (Initial, Handshake, 1-RTT). No TLS record layer |
| 4.1.3 | Traffic secrets are reported as events in the order they become available; data at an already finished level is a fatal `unexpected_message`; a handshake message may not span a key change |
| 4.2 | TLS 1.3 only. A hello that does not offer it gets `protocol_version`; TLS 1.2 is never negotiated over QUIC |
| 4.8 | The alert that ended the handshake is available as `QuicTls::alert()`; the QUIC error is `0x0100 + alert` |
| 5.1 | `quic::secrets::PacketKeys::derive` gives key, IV and header-protection key (`quic key`, `quic iv`, `quic hp`) for AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305. A handshake that would select another suite (CCM) fails |
| 5.2 | `quic::secrets::initial_secrets(dcid)` (v1 salt) |
| 6 | `quic::secrets::next_secret` (`quic ku`); a TLS KeyUpdate message is `unexpected_message` |
| 8.1 | ALPN is mandatory: a client without ALPN cannot start, a server without a common protocol sends `no_application_protocol` (120) |
| 8.2 | `quic_transport_parameters` (0x39) is carried opaquely both ways; a missing one is `missing_extension` (109) |
| 4.6, 8.3 | **0-RTT**: opt-in on both sides (`ClientParams::early_data`, `ServerConfig::with_early_data`). The 0-RTT secret is an `Event::Secret` at `Level::ZeroRtt` (client write, server read); no EndOfEarlyData; tickets carry `max_early_data_size = 0xffffffff`; a refusal is `Event::EarlyDataRejected` |
| 9369 | **QUIC v2** key derivation (`Version::V2`: salt and `quicv2 ...` labels) |
| ECH | **Encrypted Client Hello** works unchanged (both hellos carry the transport parameters; empty session ids) |
| 8.4 | Empty `legacy_session_id` (a non-empty one from a client is `illegal_parameter`); no ChangeCipherSpec sent or accepted |
| 4.6 | NewSessionTickets leave the server as 1-RTT CRYPTO data and are stored by the client; resumption works (PSK, no early data) |

Certificate verification, SNI, mutual TLS, hybrid X25519MLKEM768, HelloRetryRequest and exporters are the same code as for
ordinary TLS.

## API

```text
let mut tls = QuicTls::client(ClientParams { config, server_name, early_data: false }, my_transport_parameters)?;  // or QuicTls::server(ServerParams { config }, tp)
loop {
    tls.advance()?;
    while let Some(ev) = tls.poll_event() {      // Event::Secret { level, direction, suite, secret } | Event::HandshakeComplete
        ...                                      // install packet keys: PacketKeys::derive(suite, &secret)
    }
    for (level, bytes) in tls.take_handshake_data() { ... }   // CRYPTO frames to send, per level
    if tls.is_complete() { break; }
    tls.read_handshake(level, bytes_from_crypto_frames)?;      // in order, no gaps (reassembly is the stack's job)
}
// afterwards: alpn_protocol(), peer_transport_parameters(), peer_certificates(), export_keying_material(), alert()
```

`examples/quic_tls_hook.rs` runs this (`selftest` in memory; `server`/`client` over a TCP framing used only by the interop
script). Configurations are the ordinary `api::ClientConfig` / `api::ServerConfig`; a client built without `with_alpn` is
refused.

## Evidence

* `tests/quic.rs`: 25 in-memory tests (counted Step 197; the list below was written for the first 14: equal handshake and 1-RTT secrets both ways, ALPN and transport parameters, levels,
  empty session id, HelloRetryRequest, resumption, missing ALPN / transport parameters, finished-level data, KeyUpdate refused,
  ECH accepted and GREASE, 0-RTT accepted / refused / not offered, ordinary TLS unchanged).
* `src/quic/secrets.rs` unit tests: RFC 9001 appendix A.1 and A.5, RFC 9369 appendix A.1 (the v2 values were also recomputed
  with an independent Python HMAC/HKDF).
* `scripts/interop_go_quic.sh` (Go `QUICConn`, both roles, TCP framing of CRYPTO data): identical secrets at every level,
  ALPN, transport parameters, ALPN mismatch (alert 120), **ECH accepted both ways** (Go ECH config, inner name seen by the
  server), **0-RTT both ways** (second connection resumes; early secrets equal; no rejection). 26 PASS (2026-11-19).
* `scripts/interop_real_quic.sh` (aioquic, real UDP, real packets): `examples/quic_real.rs`, a minimal test-only packet layer,
  protects and unprotects packets with keys from the hook (AES-GCM or ChaCha20 as negotiated, header protection, CRYPTO
  reassembly across datagrams, ACKs, STREAM, HANDSHAKE_DONE). QUIC **v1 and v2**, Ferro client against aioquic server (Ferro
  verifies the server certificate) and aioquic client against Ferro server: handshake completes and a 1-RTT stream is echoed.
  12 PASS (2026-11-19). It needs an aioquic checkout from GitHub; aioquic's client runs without certificate checks (it is the peer).
* No change to ordinary TLS: `cargo test --release` 497 passed when this was written (727 now across the whole crate); BoGo 554 / 80 / 5,102 as before; OpenSSL interop 103 PASS; Go
  ECH, ECH-server, ML-KEM, 0-RTT and aio scripts all PASS; Valgrind handshake checks 16 CLEAN.

## Limits (honest)

* The real-stack test covers handshake and 1-RTT data in v1 and v2 only. ECH and 0-RTT were checked against Go `QUICConn`
  (a TLS-level peer), not inside real packets: aioquic has neither ECH nor a pluggable TLS 0-RTT path we could drive.
* The packet layer in `examples/quic_real.rs` has no loss recovery, flow control, congestion control, Retry or key update. It
  proves the hook works inside real packets; it is not a transport and is not part of the library.
* 0-RTT: the stack is responsible for remembering the peer's transport parameters with each ticket and for only sending 0-RTT
  packets compatible with them (RFC 9001 section 4.6.3). The hook carries no application data in tickets (no `Extra`), so a server
  stack that wants to bind a ticket to its settings must do so itself. Replay protection is the ordinary single-process guard.
* ECH over QUIC: Go interop used the X25519 / SHA-256 configuration only, like the ordinary ECH interop.
* Only Go `QUICConn` and aioquic were used as independent peers. No test with FerroNP.
* Retry integrity tags and the Retry packet are the QUIC stack's job (v2 uses different Retry constants: not provided here).
* Secrets in `Event::Secret` are wiped when the event is dropped; the copy inside the handshake is wiped as ordinary TLS
  secrets are, but this has not been checked with Valgrind for the QUIC path (the 16 handshake checks run the TLS path).
* No independent audit.
