# Bindings and the C ABI

Status labels are those of docs/STATUS.md. Nothing here is Security-reviewed or audited.

## The C ABI (`include/ferrotls.h`, `src/ffi.rs`)
Build: `cargo build --release` produces `libferrotls.a` and `libferrotls.so` next to the Rust `rlib`. ABI version
`FERROTLS_ABI_VERSION` is 1; `ferrotls_abi_version()` reports the version of the loaded library. Within version 1 only additions
are made; a change of an existing function's meaning bumps the version.

The interface is **sans-IO**: the caller owns the sockets (or QUIC stack) and moves bytes in and out. It covers TLS client/server
sessions, certificate and key loading, trust roots, ALPN, mutual TLS, resumption tickets, ECH, exporters, and the QUIC TLS hook
(`ferrotls_quic_*`, see docs/quic-integration.md).

Rules (also at the top of the header):
* Opaque handles from `*_new`, released by `*_free`; `NULL` is accepted by every `*_free`.
* Status codes: 0 OK; 1 WANT_INPUT; 2 CLEAN_EOF; 3 NONE; negative values are errors (ARGUMENT, STATE, CONFIG, CERTIFICATE,
  PEER_MISBEHAVED, PEER_INCOMPATIBLE, ALERT_RECEIVED, IO, BUFFER_TOO_SMALL, ECH_REJECTED, PANIC, OTHER). The text of the last error of
  the calling thread is in `ferrotls_last_error_message()` (never contains secrets).
* Variable-size output goes to a caller buffer `(buf, cap, &needed)`; if too small nothing is consumed and `BUFFER_TOO_SMALL` is returned.
* A configuration is frozen by the first session made from it. Sessions keep their configuration alive, so free order does not matter.
* One object, one thread at a time. Different objects may be used concurrently.
* A Rust panic is caught at the boundary and returned as `ERR_PANIC`; do not use that object again.
* There is no function that disables certificate verification and none that selects an insecure protocol version.
* Secrets never cross the ABI except what the caller explicitly asks for (exporter output, key log if enabled, private keys the
  caller itself supplied). Freed session objects wipe their key material on drop; wipe behaviour is the same code as the Rust API.

## DTLS in the C ABI (Step 71)
Additive within ABI version 1: 24 new functions (22 `ferrotls_dtls_*`, `ferrotls_client_config_new_for_pinned_peers`, `ferrotls_srtp_keys_wipe`), status codes `REPLY` (4), `ERR_TIMEOUT` (-13), `ERR_TOO_LARGE` (-14).
Datagram API: `ferrotls_dtls_poll_transmit` gives one UDP payload, `ferrotls_dtls_handle_datagram` takes one. There is no clock inside; every call that can start or run a
timer takes `now_ms`, a monotonic millisecond counter the caller chooses, and `ferrotls_dtls_poll_timeout` returns the deadline in that unit. A client names its version (12 or 13: no
silent fallback; 0 offers both in one ClientHello); `ferrotls_dtls_listener_*` serves both and answers each peer's first hello statelessly (`REPLY`), creating a session only for a hello with a valid cookie.
Options: SRTP profile numbers, fingerprint pinning (with `ferrotls_client_config_new_for_pinned_peers`, a client config that trusts no roots), exporter, SRTP key export, DTLS 1.3 KeyUpdate.
A too small output buffer keeps the datagram pending (size reported), so nothing is lost. Resumption (DTLS 1.3) is available through `resumed`; Step 71 state; later steps added `ferrotls_dtls_client_new_early` (0-RTT), connection IDs and padding options. Still not supported: MTU/timing setters (defaults: MTU 1200, 1 s initial retransmission).
Evidence that ran here: tests/ffi_dtls.rs (5), the C program (`scripts/test_c_abi.sh`, static and shared library, Valgrind clean), the C++ header compile (`scripts/test_cpp.sh`), Python (below).
**DTLS (including DTLS 1.3 connection IDs, `ferrotls_dtls_connection_id`) is wrapped, with tests that ran here, in C, C++, Python, Ruby, PHP, Go and Java (JDK 21).** Node.js (koffi 2.x, Node 22) was RUN in Step 212 and passes, DTLS included. Kotlin, Swift, C#, Zig, Dart, Lua, Julia and Fortran have DTLS wrappers (Step 119: client session, listener with stateless cookie answer, timers, close_notify; no options, SRTP, connection IDs or pinning) with a DTLS 1.3 and 1.2 roundtrip test each, **written blind, then run by the user: Swift, C#, Dart and Fortran PASS (TLS + DTLS) alongside Node (and Python, Go, Ruby, PHP, Java on the user's machine too); Kotlin (one test-label bug), Zig (a free of a sub-slice) and Julia (`read!` clash with Base) were fixed in Step 119 (fixes not re-run); Lua has never been run (needs LuaJIT, not plain Lua)**. `scripts/test_blind_bindings.sh` runs whichever toolchains exist. Kotlin's sits over the Java wrapper.

## Language status
| Language | State | Evidence |
|---|---|---|
| C | Implemented, Test-verified | `tests/c/test_ffi.c` (`scripts/test_c_abi.sh`): handshake, data, mTLS, errors, buffer-size protocol, QUIC hook; header checked by `scripts/check_header.sh` against the exported symbols |
| C++ | Implemented, Test-verified | `include/ferrotls.hpp` (header-only RAII wrapper; errors are thrown as `ferrotls::Error` (a `std::runtime_error`)), `tests/cpp/test_ffi.cpp` (`scripts/test_cpp.sh`) |
| Go | Implemented, Test-verified | `bindings/go/ferrotls` (cgo), `scripts/test_go_binding.sh`: TLS over loopback TCP, plus 7 DTLS tests (`dtls.go`: both versions, KeyUpdate, SRTP, timer/timeout, errors, pinning, resumption) |
| Python | Implemented, Test-verified | `bindings/python/ferrotls` (ctypes, standard library only), `scripts/test_python_binding.sh`: 19 tests, 8 of them DTLS (both versions, KeyUpdate, SRTP keys, pinning, timer/timeout, errors, DTLS 1.3 resumption); the original 11:  (handshake/data/ALPN/exporter/close, wrong name refused, truncation, tickets/resumption, error text, frozen config) |
| Ruby | Implemented, Test-verified | `bindings/ruby` (Fiddle, standard library; Ruby 3.3.6 here), `scripts/test_ruby_binding.sh`: 4 minitest tests (handshake, data, ALPN, close, wrong name refused, error text) plus 7 DTLS tests (`test_dtls.rb`) |
| PHP | Implemented, Test-verified | `bindings/php` (ext-ffi; needs `-d ffi.enable=1`; PHP 8.3.6 here), `scripts/test_php_binding.sh`: 8 checks (same scenarios) plus the DTLS checks in `tests/dtls.php` |
| Java | Implemented, Test-verified on JDK 21 only | `bindings/java` (`java.lang.foreign`, no JNI), `scripts/test_java_binding.sh`: 15 TLS checks plus 26 DTLS checks on OpenJDK 21 with `--enable-preview`. JDK 22+ (final API) was **not** run |
| Rust | Native | the crate itself (`rlib`); the Rust test suite is the evidence |
| JavaScript / Node.js | **Tested** (Node 22, koffi 2.x, Linux x86-64; Step 212) | `bindings/node` (koffi package; Node has no built-in FFI), `scripts/test_node_binding.sh` |
| Kotlin | **Written, untested** | `bindings/kotlin`: idiomatic layer over the Java binding (same JDK constraints); no Kotlin compiler here |
| Swift | **Written, untested** | `bindings/swift` (SwiftPM system-library module); no Swift toolchain here |
| C# | **Written, untested** | `bindings/csharp` (P/Invoke, .NET 8), `scripts/test_csharp_binding.sh` |
| Zig | **Written, untested** | `bindings/zig` (`@cImport`, Zig 0.13+), `scripts/test_zig_binding.sh`; Zig's build API changes between releases |
| Julia | **Written, untested** | `bindings/julia/FerroTLS` (`ccall`; not in the spec list, added at the owner's request) |
| Dart | **Written, untested** | `bindings/dart` (`dart:ffi` + `package:ffi`, Dart 3.3+) |
| Lua | **Written, untested** | `bindings/lua` (LuaJIT ffi) |
| Fortran | **Written, untested** | `bindings/fortran` (`iso_c_binding`, 2008) |

All 16 languages named in the specification (section 14) now have a binding in the tree: tested for C, C++, Go, Python, Ruby, PHP and Java (JDK 21); tested also for JavaScript/Node.js (Step 212: Node 22, koffi, Linux x86-64); written but not yet run for Kotlin, Swift, C#, Zig, Dart, Lua, Fortran (plus Julia).

"Written, untested" means the source and its test exist and were reviewed against the header, but they have **not been compiled or
run** (no toolchain or package was available where they were written). They are promoted to Test-verified only after their own test passes;
`.github/workflows/bindings.yml` runs every binding test with its toolchain. The non-C bindings cover the core session API
(roots, client/server config, ALPN, session tickets, handshake, read/write, close_notify, ALPN/protocol queries, error text);
ECH, the QUIC hook, mTLS identity and the exporter are wrapped only in C, C++, Go and (partly) Python. Expect small compile fixes on first run.

## Not provided
Async/runtime glue in other languages, a thread-safe shared-session mode, static linking guidance for every platform, and any
Windows/macOS build or test (Linux x86-64 only so far). The ABI has no stability history yet; it is version 1 of a pre-release library.

## C ABI additions after the first bindings (step 63, wrapped in step 64)

`ferrotls_server_config_enable_session_cache`, `ferrotls_client_config_add_identity_pem`, `ferrotls_identity_from_pem`/`_free` and
`ferrotls_client_config_set_cert_resolver` are wrapped, with tests that ran here, in: C, C++, Python, Ruby, PHP, Java (JDK 21) and Go.

| Binding | API | Resolver exceptions / panics |
|---|---|---|
| Python | `Identity`, `ClientConfig.add_identity`, `.set_cert_resolver(fn)`, `ServerConfig.enable_session_cache`, `.set_client_auth` | swallowed, no certificate sent, kept in `resolver_error` |
| Ruby | `Identity`, `add_identity`, `set_cert_resolver { |sigs, auths| }`, `enable_session_cache`, `set_client_auth` | same, `resolver_error` |
| PHP | `Identity`, `addIdentity`, `setCertResolver`, `enableSessionCache`, `setClientAuth` | same, `$resolverError` |
| Java | `Identity`, `addIdentity`, `setCertResolver(CertResolver)`, `enableSessionCache`, `setClientAuth` | same, `resolverError` (an exception must never unwind into native code) |
| Go | `NewIdentity`, `AddIdentity`, `SetCertResolver`, `EnableSessionCache`, `SetClientAuth` | recovered, no certificate sent, `ResolverError()` |

In every binding an error inside the resolver means "send no certificate" (never a different certificate). The resolver may run on any thread that
drives a session of that configuration, so it must be thread-safe; no multi-threaded test of it exists. The Node, Kotlin, Swift, C#, Zig, Julia,
Dart, Lua and Fortran bindings (all still untested) do **not** wrap these functions; they can call the C functions directly.

## TLS over TCP additions of Steps 108-111 (C ABI in Step 117, wrapped in Step 118)

`ferrotls_session_request_client_auth` / `_post_auth_state`, `ferrotls_server_config_enable_ticket_replay_protection`, `_enable_retry_cookies` and
`_stateless_hello_retry` are wrapped, with tests that ran here (3 tests each, against the real library), in **Python, Ruby, PHP, Java (JDK 21) and
Go**:

| Binding | Session | Server config |
|---|---|---|
| Python | `request_client_auth()`, `post_auth_state` | `set_client_auth_post_handshake`, `enable_ticket_replay_protection`, `enable_retry_cookies(secret, lifetime, always=False)`, `stateless_hello_retry(bytes)` (bytes or None) |
| Ruby | `request_client_auth`, `post_auth_state` | `set_client_auth_post_handshake`, `enable_ticket_replay_protection`, `enable_retry_cookies(secret, life, always: false)`, `stateless_hello_retry` (String or nil) |
| PHP | `requestClientAuth()`, `postAuthState()` | `setClientAuthPostHandshake`, `enableTicketReplayProtection`, `enableRetryCookies`, `statelessHelloRetry` (string or null) |
| Java | `requestClientAuth()`, `postAuthState()` | `setClientAuthPostHandshake`, `enableTicketReplayProtection`, `enableRetryCookies`, `statelessHelloRetry` (byte[] or null) |
| Go | `RequestClientAuth()`, `PostAuthState()` | `SetClientAuthPostHandshake`, `EnableTicketReplayProtection`, `EnableRetryCookies`, `StatelessHelloRetry` ([]byte or nil) |

`set_client_auth_post_handshake` now also means TLS 1.3 over TCP (it was DTLS 1.3 only). External PSKs over TCP needed no new binding function:
the existing `set_external_psk` / `add_external_psk` already apply to TCP sessions. Written but **never run**: the Node binding has the same functions
(`koffi` cannot be installed offline; `node --check` passes, nothing more), and Kotlin, Swift, C#, Zig, Julia, Dart, Lua and Fortran do not wrap them
(they can call the C functions). A failed `enable_*` call leaves its configuration unusable, as every failed edit does. The replay store is the
built-in in-memory one only.

DTLS 1.3 connection ID updates (Step 78): `request_connection_ids`, `provide_connection_ids`, `spare_connection_ids`, `use_next_connection_id`, `connection_ids` in Python, Ruby, PHP, Go, Java and Node (Node untested); DTLS 1.2 sessions refuse the sending calls.

## Certificate authority, server certificate callback and delegated credentials (C ABI step 211, wrapped in Python, Go, Ruby, PHP, Java, C++)
C ABI (10 functions + 4 from the delegated-credentials step, header: 134 in total): `ferrotls_ca_create / _from_pem / _cert_pem / _key_pem / _issue_leaf / _free`
(a local P-256 authority with optional critical name constraints; leaves with DNS or IP names), `ferrotls_server_identity_from_pem / _free`,
`ferrotls_server_config_set_cert_resolver` (callback gets the SNI name, NULL when none, and the offered ALPN list; NULL return = no opinion),
`ferrotls_session_server_name`. `issue_leaf` and `ferrotls_delegated_credential_issue` sign a new object per call, and an ECDSA signature's DER length
varies by a byte or two, so after `BUFFER_TOO_SMALL` the reported sizes are upper bounds (16 bytes of slack); a test retries 300 times with exactly the reported size.
Tests: `tests/c/test_sni_ca.c` (also under Valgrind), `bindings/python/tests/test_ca_sni.py` (5), `bindings/go/ferrotls/sni_test.go` (3),
`bindings/ruby/test/test_ca_sni.rb` (5), `bindings/php/tests/ca_sni.php` (15 checks), `bindings/java/src/dev/ferrotls/CaSniTest.java` (14 checks, JDK 21 with `--enable-preview`; JDK 22+ not run), `tests/cpp/test_sni_ca.cpp` (also under Valgrind). Each covers: authority create/reload/errors, SNI picks the identity,
no-opinion fallback is refused by the client when the name does not match, a resolver exception/panic is contained, a client trusting another authority refuses, and the
delegated-credential entry points (argument/refusal paths: an ordinary certificate has no DelegationUsage, junk credential refused). A delegated credential that is
actually *served and verified* through a binding is **not** tested (only the Rust and C-level tests do that).

| Binding | API |
|---|---|
| Python | `CertificateAuthority(cn, days, permitted=[...])`, `.from_pem`, `.cert_pem()`, `.key_pem()`, `.issue_leaf(names, days)`; `ServerIdentity`; `ServerConfig.set_cert_resolver(fn(name, alpn))`, `.set_delegated_credential`; `Session.server_name`, `.delegated_credential`; `ClientConfig.offer_delegated_credentials`; `issue_delegated_credential` |
| Go | `NewCertificateAuthority`, `LoadCertificateAuthority`, `CertPEM`, `KeyPEM`, `IssueLeaf`; `NewServerIdentity`; `ServerConfig.SetCertResolver` (panic recovered, `ResolverError()`), `SetDelegatedCredential`; `Session.ServerName`, `DelegatedCredential`; `ClientConfig.OfferDelegatedCredentials`; `IssueDelegatedCredential` |
| Ruby | `CertificateAuthority.new(cn, days, permitted: [])`, `.from_pem`, `cert_pem`, `key_pem`, `issue_leaf`; `ServerIdentity`; `ServerConfig#set_cert_resolver { \|name, alpn\| }`, `#set_delegated_credential`; `Session#server_name`, `#delegated_credential?`; `ClientConfig#offer_delegated_credentials`; `FerroTLS.issue_delegated_credential` |
| Java | `CertificateAuthority(cn, days, permitted...)`, `fromPem`, `certPem`, `keyPem`, `issueLeaf(days, names...)`; `ServerIdentity`; `ServerConfig.setCertResolver(ServerCertResolver)` (exception swallowed, `serverResolverError()`), `setDelegatedCredential`; `Session.serverName`, `delegatedCredential`; `ClientConfig.offerDelegatedCredentials`; `FerroTls.issueDelegatedCredential` |
| C++ (`ferrotls.hpp`) | `CertificateAuthority`, `from_pem`, `cert_pem`, `key_pem`, `issue_leaf`; `ServerIdentity`; `ServerConfig::cert_resolver(std::function)` (exception contained, `resolver_error()`), `delegated_credential`; `Session::server_name`, `delegated_credential`; `ClientConfig::offer_delegated_credentials`; `ferrotls::issue_delegated_credential` |
| PHP | `CertificateAuthority`, `fromPem`, `certPem`, `keyPem`, `issueLeaf`; `ServerIdentity`; `ServerConfig::setCertResolver`, `setDelegatedCredential`; `Session::serverName`, `delegatedCredential`; `ClientConfig::offerDelegatedCredentials`; `FerroTLS\issueDelegatedCredential` |

Node.js: `CertificateAuthority` (`create`, `fromPem`, `certPem`, `keyPem`, `issueLeaf`), `ServerIdentity`, `ServerConfig#setCertResolver` (exception contained, `resolverError`), `setDelegatedCredential`, `Session#serverName`, `delegatedCredential`, `ClientConfig#offerDelegatedCredentials`, `issueDelegatedCredential`; run by `test/ca_sni.js` (refusal paths only for delegated credentials). A CA made with `permitted` is enforced by FerroTLS's own client verifier since Step 213 (and by OpenSSL).

**Not wrapped yet:** Kotlin (its layer sits on the Java binding, which now has these, but the Kotlin wrappers are not written), Swift, C#, Zig, Julia, Dart, Lua, Fortran: the C functions are there, the wrappers are not written, and none of those toolchains runs here.

## High-level APIs (Python, Go, Node.js: Step 214; C++, Java, Ruby, PHP: Step 215)

The sans-IO session API is the base; most application developers want sockets and streams. Three bindings now have a layer on top of it. All three run the handshake lazily on first read/write, and treat a connection that ends without `close_notify` as an error (truncation).

| Language | Module | What is in it | Tests |
|---|---|---|---|
| Python | `ferrotls.net` | `TLSSocket` (recv/send/sendall/makefile/settimeout, `version()`, `selected_alpn_protocol()`, `session_reused`, `server_name`), `ClientContext`, `ServerContext` (certificate chooser by SNI, tickets, client CA), `TLSListener`, asyncio `open_connection` / `start_server`, `HTTPSConnection`, `request` / `get`, `HTTPSServer` | `tests/test_net.py`, 15 tests; whole script 50 OK |
| Go | `ferrotls.NetConn` etc. (`net.go`) | `NetConn` implementing `net.Conn` (deadlines; one reader and one writer at a time), `Client`, `Server`, `Dial`, `DialTimeout`, `DialContext`, `Listen` / `NewListener`, `NewHTTPClient` (HTTP/1.1), `ListenAndServeHTTPS` | 7 tests in `net_test.go`, also with `-race`; `go vet` clean |
| C++17 | `include/ferrotls_net.hpp` | `net::Stream` (read/write_all/shutdown, timeouts), `net::connect`, `net::Listener`, `net::IoStream` (std::iostream), `net::https_request` / `https_get` (Content-Length, chunked and close-delimited bodies) | `tests/cpp/test_net.cpp`, 6 groups, valgrind clean |
| Java 21 | `dev.ferrotls.Net` | `TlsSocket` (InputStream/OutputStream, one reader plus one writer), `connect`, `TlsServerSocket`, `httpsRequest` / `httpsGet`, `HttpsServer` (thread per connection, keep-alive) | `NetTest.java`, 15 checks |
| Ruby | `lib/ferrotls_net.rb` | `TLSSocket` (IO-like: read, readpartial, gets, puts, close_write), `TLSServer`, `FerroTLS.https_request` / `https_get`, `HTTPSServer` | `test/test_net.rb`, 5 tests |
| PHP 8 | `src/Net.php` | `TlsStream`, `Net::connect`, `TlsServer`, `Net::httpsRequest` / `httpsGet`, `HttpsServer` (sequential; fork for concurrency) | `tests/net.php`, 15 checks (servers in forked children) |
| Node.js | `net.js` | `TLSSocket` (a `stream.Duplex`), `connect`, `connectAsync`, `createServer` (`secureConnection`, `tlsClientError`), `createHttpsServer`, `request` / `get` | `test/net.js`, 7 tests; script 62 ok |

Limits: Linux x86-64 only; each socket is one thread or event-loop task, no shared sessions; the Go HTTP client is HTTP/1.1 only (no HTTP/2). Client certificates through the Python layer are tested only with the interop PKI (`FERROTLS_TEST_PKI`).
