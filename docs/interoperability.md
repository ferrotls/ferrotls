# Interoperability

What was actually run, against what. All runs: Linux x86-64, the author's environment. "PASS" means the script's checks passed at the time of the
last change to that area; re-run them before trusting a claim. Nothing is a conformance certification.

| Counterpart | What | Script | Result |
|---|---|---|---|
| OpenSSL 3.0.13 | TLS 1.3 both roles, all default suites, X25519/P-256/P-384, HRR, tickets/resumption, mTLS, SNI/ALPN, KeyUpdate, 0-RTT, exporters, pinned key | `scripts/interop_openssl.sh`, `interop_early.sh`, `interop_export.sh` | 103 checks PASS |
| OpenSSL | TLS 1.2 (ECDHE AEAD, EMS, resumption, mTLS) | `scripts/interop_tls12.sh` | 25 PASS |
| OpenSSL | CCM suites (TLS 1.3 and 1.2) | `interop_ccm.sh`, `interop_ccm12.sh` | PASS |
| Go 1.24.7 `crypto/tls` | broad matrix, both directions: TLS 1.2 (AES-128/256-GCM, ChaCha20; ECDSA P-256/P-384, RSA, Ed25519 certificates), TLS 1.3 (3 suites, same certificates, groups X25519/P-256/P-384/X25519MLKEM768), ALPN, mutual TLS 1.2/1.3, ticket resumption 1.2/1.3, refusals (unknown CA, missing client certificate, no common version) | `scripts/interop_go.sh`, `go_matrix/` | 52 PASS (Step 191) |
| Go 1.25 `crypto/tls` | TLS handshakes incl. X25519MLKEM768 | `scripts/interop_go_mlkem.sh`, `go_interop/` | PASS |
| Go 1.25 | ECH, both roles (X25519 / HKDF-SHA256 / AEAD only) | `interop_go_ech.sh`, `interop_go_ech_server.sh` | PASS |
| Go 1.25 `QUICConn` | QUIC TLS hook: v1, handshake, 0-RTT, ECH, tickets (driven by a test harness of ours, not a QUIC stack) | `scripts/interop_go_quic.sh` | 26 PASS |
| aioquic (Python) | QUIC TLS hook over real UDP packets, v1 and v2, 1-RTT data | `scripts/interop_real_quic.sh` (needs `AIOQUIC=<checkout>`) | 12 PASS |
| Go `crypto/hpke`, Python oracle | HPKE KEMs/KDFs/AEADs for ECH | `hpke_oracle_go.sh`, `hpke_oracle*.py` | PASS |
| OpenSSL 4 / Go / NIST ACVP | ML-KEM-768 known answers (80 ACVP vectors) | `mlkem_*` | PASS |
| curl 8.5 (OpenSSL 3.0.13 backend) | FerroTLS server over HTTPS: TLS 1.3, TLS 1.2, keep-alive, wrong host name and unknown CA refused, ALPN http/1.1, mutual TLS (client certificate needs `clientAuth` and `CA:FALSE`) | `scripts/interop_curl.sh` | 8 PASS (the TLS stack is OpenSSL's, so this adds an HTTP client, not a new TLS implementation) |
| tlsfuzzer | negative TLS 1.3 conversations | `scripts/tlsfuzzer.sh` (docs/TLSFUZZER.md) | 3 real bugs found and fixed; many failures are absent features |
| GnuTLS gnutls-cli / gnutls-serv | both directions | `scripts/interop_gnutls.sh` | **written, never run** (no gnutls here) |
| BoringSSL BoGo runner | TLS conformance cases | `scripts/bogo.sh` (docs/BOGO.md) | 554 pass, 80 fail (known, triaged), 5,102 unimplemented features |
| C, C++, Go callers | C ABI | `scripts/test_c_abi.sh`, `test_cpp.sh`, `test_go_binding.sh` | PASS |

## Not verified
* Go: KeyUpdate, 0-RTT (Go has no early data) and the negotiated group name (`ConnectionState.CurveID` needs Go 1.25) are not checked in `interop_go.sh`; DTLS is not covered (Go has none). Only Go 1.24.7 was run for the new matrix; the older Go scripts above were run with Go 1.25 in earlier steps.
* No real QUIC stack beyond aioquic; FerroNP integration does not exist yet. ECH and 0-RTT over QUIC were checked only against Go `QUICConn`.
* No real browser (Firefox/Chrome) run, curl was run only with its OpenSSL backend, no nginx, Apache, Envoy, Java, .NET, rustls, BoringSSL or other library peers beyond those above.
* Only Linux x86-64. Windows, macOS, ARM, big-endian untested.
* BoGo is partial (80 known failures, 5,102 cases for unimplemented features); full RFC 8446 compliance is not claimed.
* No proxy, container or orchestration integration exists or was tested; no compatibility claim.
