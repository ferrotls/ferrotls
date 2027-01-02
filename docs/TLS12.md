# TLS 1.2 in FerroTLS (compatibility protocol)

TLS 1.3 is the primary protocol and always wins when both sides speak it. TLS 1.2 exists so that FerroTLS can talk to
peers that have no TLS 1.3. TLS 1.0, TLS 1.1 and SSL are not implemented and are refused (`protocol_version`).
Status of this file: **Implemented, Test-verified, Interoperability-verified against OpenSSL 3.0.13 (25 checks,
`scripts/interop_tls12.sh`), constant-time-checked with Valgrind (whole handshakes). Not Security-reviewed or audited.**

## What is accepted (a deliberately small subset)
* Key exchange: ECDHE only (X25519, secp256r1, secp384r1). No static RSA, no finite-field DH.
* Cipher suites, AEAD only: `ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_GCM_SHA{256,384}`, `ECDHE_{ECDSA,RSA}_WITH_CHACHA20_POLY1305_SHA256`
  (0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9). Opt-in only (`with_tls13_suites` also lists them): ECDHE-ECDSA AES-128-CCM (0xc0ac) and AES-128-CCM-8 (0xc0ae), RFC 7251, ECDSA certificates only. No CBC, no HMAC record protection, no RC4, 3DES, NULL, export suites.
* Extended Master Secret (RFC 7627) is **mandatory** on both sides by default: a peer without it is refused (`handshake_failure`). Opt-in since Step 149: `ClientConfig::allow_no_extended_master_secret()`, `ServerConfig::allow_no_extended_master_secret()` (and `DtlsOptions::allow_no_ems` for DTLS 1.2) accept a peer without it, using the legacy RFC 5246 master secret. Such a connection never resumes and no ticket is issued or kept; use only for a known peer (LibreSSL is one), because the legacy secret is what RFC 7627 replaced (triple-handshake attack).
  This closes the triple-handshake attack class.
* Secure renegotiation signalling (RFC 5746): empty `renegotiation_info` is sent and required; **renegotiation itself is
  refused** (any handshake record after the handshake is a fatal `unexpected_message`), so the renegotiation attacks do
  not apply.
* Downgrade protection: a server that speaks TLS 1.3 and negotiates 1.2 sets the RFC 8446 section 4.1.3 sentinel
  (`DOWNGRD\x01`) in its random; a client that offered TLS 1.3 aborts (`illegal_parameter`) on either sentinel.
  TLS_FALLBACK_SCSV (RFC 7507) is honoured: a client that falls back from a higher version gets `inappropriate_fallback`.
* Certificates are verified (chain, name, validity, name constraints) BEFORE the ServerKeyExchange signature is trusted;
  the certificate key type must fit the cipher suite; the signature scheme must be one the client offered.
  Signatures: ECDSA, Ed25519, RSA-PSS and, for ServerKeyExchange/CertificateVerify, RSA PKCS#1 v1.5 with SHA-256/384
  (never SHA-1). Mutual TLS works in both roles.
* TLS 1.2 resumption is by stateless session tickets only (RFC 5077): no server-side session-ID cache. Never together with client certificates. A resumed session keeps the original ticket expiry (a new ticket is issued on each resumption but carries the first handshake's issue time).
* No compression. No KeyUpdate (it does not exist in 1.2; `rotate_keys` returns an error).
* Pinned-key mode (`ClientConfig` with a `Pin`) stays TLS 1.3 only.

## Switches
* `api::ClientConfig::tls13_only()`, `api::ServerConfig::tls13_only()`: refuse TLS 1.2.
* `Prefs::tls12` / `Prefs::tls13` in `tls::conn` (lower level). A TLS 1.2-only client (`tls13 = false`, `api` `tls12_only`)
  is for tests and for servers known to be stuck on 1.2. There is no automatic fallback after a failed TLS 1.3 attempt.

## Evidence
* Known-answer tests: TLS 1.2 PRF (public SHA-256 vector, independent Python reference for SHA-384), key block order,
  AES-GCM and ChaCha20-Poly1305 record vectors from an independent implementation.
* Negative tests: no EMS, downgrade sentinel, fallback SCSV, TLS 1.1 client, CBC-only client, renegotiation, wrong name,
  untrusted CA, required client certificate missing, tampering with every record byte, replay.
* Fuzzing of every TLS 1.2 parser and the record opener (mutation fuzzer, no panics).
* OpenSSL 3.0.13 interop: every suite in both roles, ECDSA P-256/P-384 and RSA certificates, mutual TLS in both directions,
  renegotiation attempt, 300 KB each way.
* Valgrind constant-time checks of whole TLS 1.2 handshakes (ECDSA with each AEAD, RSA): clean under the documented
  suppressions (see docs/TIMING.md).

## Limits (stated plainly)
* A server whose RSA key is used with a client that offers only RSA PKCS#1 (no PSS) is refused (`handshake_failure`):
  FerroTLS signs RSA with PSS only.
* TLS 1.2 peers without Extended Master Secret (very old stacks) are refused by default; the opt-in above allows them. Not implemented: resuming a session that had no extended master secret (RFC 7627 section 5.3) - such sessions are simply never resumed.
* No independent audit exists; real browsers (Firefox/Chrome) were not available to this build environment, so browser
  behaviour over TLS 1.2 is untested.

## Independent self-review (step 10)
Two fresh-context reviewers (separate model instances that had not seen the implementation work) read the TLS 1.2 code and
the record-layer refactor. They found no exploitable flaw in the handshake logic. They did report these issues, all fixed
with regression tests:
* The server chose its identity before the cipher suite, so a client that offered only RSA suites could be refused although
  an RSA identity was configured (availability). Now identity and suite are chosen together.
* A KeyUpdate request crossing our close_notify turned a clean close into a session error, and the blocking path could
  send a record after close_notify. Both fixed.
* TLS 1.2 warning alerts were fatal; a level-2 close_notify read as a clean close. Now: warnings other than close_notify
  are tolerated within a budget of 8, a level-2 alert is never a clean close.
* Empty application-data records refilled the post-handshake budget (key-update flood). Fixed.
* `rotate_keys` on TLS 1.2 was reported as peer misbehaviour; it is a configuration error now.
* AES round keys and the GHASH key were not wiped on drop; consumed plaintext stayed in the buffer until it was fully read.
  Both are wiped now.
Additionally a live-handshake fuzzer damages one network chunk per run (4000 runs): 3968 handshakes failed, the 32 that did
not were no-op mutations whose sessions carried data correctly. This is a review by the same tool family, not a human audit.
