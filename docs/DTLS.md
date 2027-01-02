# DTLS 1.2 and 1.3 (`ferrotls::dtls`)

Status: DTLS 1.2 (Step 66), DTLS-SRTP with fingerprint pinning (Step 67) and DTLS 1.3 (Step 68, section at the end) are implemented and tested in-tree. Not audited.

## What it is
RFC 6347 DTLS 1.2 as a sans-IO state machine: no sockets, no threads, no clock. The caller feeds datagrams and the current `Instant`, and
asks for datagrams to send and for the next timer deadline.

```text
let mut c = DtlsClient::new(config, name, now)?;      // first flight is queued
loop { while let Some(d) = c.poll_transmit() { socket.send(&d) }
       c.handle_datagram(&received, now)?;  /  c.handle_timeout(now)?;   // at c.poll_timeout()
       c.write(b"..")?;  c.read(); c.close(); }
```

Server: `Listener::accept(peer_id, datagram, now)` answers the first ClientHello statelessly with a HelloVerifyRequest (HMAC cookie over the peer id
and the hello; two secrets, rotated every 60 s) and returns `Accept::Session(DtlsServer)` only for a hello carrying a valid cookie. The caller
keeps the map from peer address to `DtlsServer`. `DtlsServer::new_without_cookie_exchange` exists for networks where the address is already
validated; do not use it on the open internet (amplification).

It reuses the TLS 1.2 code: certificate verification (same `ClientConfig` / `ServerConfig`, trust roots, name checks, client auth, ALPN), key
schedule (extended master secret), RFC 5705 export (`export_keying_material`).

## Supported
* ECDHE with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (and CCM as in the TLS 1.2 suite list); ECDSA, RSA and Ed25519 certificates.
* Extended master secret is required. Client certificates (required/optional) both ways.
* Retransmission (1 s initial, doubling to 60 s, 7 retransmits by default, `set_timing`), handshake fragmentation and reassembly (`set_mtu`, default 1200),
  reordering, duplicates, 64-record anti-replay window (updated only after a record authenticates).
* Resource bounds: handshake message at most 100,000 bytes, at most 8 messages ahead, at most 16 early application records, 8 early epoch-1 records.

## DTLS-SRTP and WebRTC-style pinning (Step 67, `dtls::srtp`)
* `DtlsOptions { srtp, srtp_required, peer_fingerprint }`: `DtlsClient::new_with(config, name, now, opts)`, `Listener::set_options(opts)`, `DtlsServer::set_options(opts)`.
* `use_srtp` (RFC 5764): profiles AES128_CM_HMAC_SHA1_80/32 and AEAD_AES_128/256_GCM (RFC 7714). The server picks the first of *its* profiles that the client offered.
  Without a common profile the handshake continues without SRTP, unless `srtp_required` (then it fails with handshake_failure). No MKI. The null-cipher
  profiles are not offered. `srtp_profile()` and `srtp_keys()` (client key | server key | client salt | server salt, label `EXTRACTOR-dtls_srtp`) are available after the handshake.
  FerroTLS only negotiates and exports; it does not protect SRTP packets.
* `Fingerprint` (SDP `a=fingerprint`, SHA-256/384/512; SHA-1 is refused). With `peer_fingerprint` set, exactly that certificate is trusted: no chain, validity or
  name checks (that is what WebRTC does), but the key-exchange signature (client: CertificateVerify) is still verified with the pinned certificate's key.
  A pinning server requests a client certificate and requires one. Use `ClientConfig::for_pinned_peers()` (no trust roots at all, so it trusts no one
  unless a fingerprint is given) for the client config. Pinning is an explicit opt-in per endpoint; nothing falls back to it.

## Not supported (on purpose or not yet)
* No DTLS 1.0, no renegotiation, no DTLS 1.2 session resumption / tickets (DTLS 1.3 has it), no CBC or RSA key exchange suites, no compression.
* A first ClientHello in pieces is collected by the listener in a bounded pool (64 senders, 10 s, 16 kB each, Step 82) and answered statelessly once whole; one that fits a datagram never touches that state.
* Application data is one record per datagram; `write` returns `TooLarge` above the MTU. No path-MTU discovery.
* Unauthenticated epoch-0 alerts are honoured only by a client that has not yet received a ServerHello.
* DTLS is wrapped in the C ABI, C++, Python, Ruby, PHP, Go and Java (tested) and Node.js (written, not run) (Steps 71 and 74, docs/bindings.md); not in Kotlin, Swift, C#, Zig, Dart, Lua, Julia, Fortran. No SRTP null profiles, no MKI, no SHA-1 fingerprints, no ICE, no SDP handling, no SCTP.
* Version choice: `DtlsClient` speaks 1.2 only, `Dtls13Client` 1.3 only; see "One listener for both versions" below for `AutoListener` / `AutoClient`.

## Evidence
* tests/dtls12.rs (12): handshake with cookie, ALPN, export, close; loss of **every single datagram** in turn is repaired; MTU 300 fragmentation with
  reordering and duplication; replay/tamper dropped; wrong name, untrusted server, no common ALPN, client certificate matrix, suites, timeout, cookie binding.
* Unit tests in src/dtls/record.rs and frag.rs (8).
* `scripts/interop_dtls.sh` against OpenSSL 3.0.13 `-dtls1_2`, 18 cases, all pass: FerroTLS client to `s_server` (ECDSA P-256/P-384, RSA; AES-128/256-GCM, ChaCha20;
  MTU 300; client certificate), `s_client` to FerroTLS server (same suites; with and without HelloVerifyRequest; MTU 300; required client certificate).
  The exporter case only checks that the export runs; the exported bytes were not compared with OpenSSL.
* Step 67: tests/dtls_srtp.rs (9): profile choice by server preference, equal keys on both sides and equal to the generic exporter, RFC key/salt lengths for all four profiles,
  no-common-profile with and without `srtp_required`, mutual fingerprint pinning, wrong-fingerprint refusal on both sides, pinned-only config trusts nobody, fingerprint text.
  Interop (`scripts/interop_dtls.sh`, now 30 cases, all pass): `use_srtp` with 4 profiles client to `s_server` and 2 profiles `s_client` to FerroTLS server, **exported
  SRTP key bytes identical to OpenSSL's** (`-keymatexport EXTRACTOR-dtls_srtp`); self-signed fingerprint pinning both directions plus a wrong pin refused on both.
* `fuzz dtls_datagram` (examples/fuzz.rs): 57k executions, 0 crashes. Mutated bytes mostly fail the AEAD check, so the fuzzer mostly exercises the
  parsers and the unauthenticated paths, not the post-handshake code.

## A bug found on the way (fixed in Step 67)
The HelloVerifyRequest and the server's first flight both used epoch-0 record number 0, so a client's replay window dropped the ServerHello flight and every handshake
only completed after a 1 s retransmission. The Step 66 tests did not notice because their simulator advances virtual time by itself; `a_loss_free_handshake_needs_no_retransmission`
now checks it. The HelloVerifyRequest now carries the ClientHello's record number (RFC 6347 section 4.2.1) and the session continues after it.

## DTLS 1.3 (Step 68, RFC 9147)
Types: `Dtls13Client`, `Dtls13Server`, `Listener13` (same sans-IO shape as the 1.2 types; `Accept13`). Same `ClientConfig` / `ServerConfig`, `DtlsOptions`, ALPN,
client certificates, SRTP profile selection and key export (`srtp_keys`) and fingerprint pinning as in 1.2; `export_keying_material` uses the DTLS 1.3 labels.

What is implemented: the TLS 1.3 key schedule with the `dtls13` label prefix and the extra `sn` key; unified record header (all of the S/L bits), record-number
encryption (AES-ECB mask or the ChaCha20 mask), 16-bit/8-bit record number reconstruction, anti-replay per epoch; handshake fragmentation and reassembly; HelloRetryRequest
with a stateless HMAC cookie (`Listener13`) and a stateful group retry; ACK content type with per-record acknowledgment and retransmission of unacknowledged flight
fragments; suites TLS_AES_128_GCM, TLS_AES_256_GCM, TLS_CHACHA20_POLY1305; the server acknowledges the client Finished.
**KeyUpdate** (Step 69, RFC 9147 section 8.2): `key_update(request_peer)` on both roles, `send_epoch()` to observe it. The message goes out under the current keys and
the new sending keys are used only after it is acknowledged; the receiver switches its receiving keys to epoch+1 when it processes the message (the previous epoch stays
readable for reordered records, older ones are dropped), acknowledges, and answers with its own KeyUpdate when asked. One KeyUpdate at a time; `key_update` fails
with `Internal` while the handshake flight or an earlier KeyUpdate is still being delivered and with `NotConnected` before the handshake ends. A sender also starts one by itself
1024 records before its key reaches the record limit (2^24 for AES-GCM, 2^23 for CCM, RFC 9147 section 4.5.3; ChaCha20-Poly1305 has none short of 2^48); if it cannot (a flight
still pending) the next write tries again, and at the limit itself sealing fails with an error rather than overrunning it. Malformed KeyUpdates get decode_error / illegal_parameter.

**Resumption** (Step 72): with `ServerConfig::with_session_tickets*` the server sends two NewSessionTickets (post-handshake, epoch 3, acknowledged and retransmitted) after the client Finished; the client
(default `ClientConfig`, `without_resumption` turns it off) keeps them per server name and offers one in the next ClientHello (`psk_dhe_ke` only, so every resumed session still has a fresh ECDHE secret).
`resumed()` tells which kind of handshake ran. A ticket is used once on the client side. Sessions that use client certificates (or a pinned peer certificate on the server side) get no tickets and never resume,
so client authentication is never skipped. A DTLS ticket is kept apart from TLS tickets of the same server and from pinned connections. A ticket the server cannot use (other key, stale, other server name or
ALPN, other hash) just gives a full handshake; a ticket that opens but whose binder is wrong ends the handshake with decrypt_error. Replay of a ClientHello with a ticket is not a concern without 0-RTT (it only repeats a handshake the replayer cannot finish).

**0-RTT** (Step 73): with `with_early_data(max)` on the server and `Dtls13Client::new_with_early_data(.., data)` on the client, `data` rides in epoch 1 right behind the ClientHello when a
ticket allows it. The server reads it with `read_early()` (REPLAYABLE; act only on idempotent requests; not forward secret). The server refuses a ClientHello whose binder it saw before (process-local
guard) or whose ticket age does not match its clock; a hello with a valid ticket and early data skips the cookie exchange (its answer is the small resumption flight), everything else goes through the cookie.
`early_data_accepted() == Some(true)` means the server took the early-data keys, NOT that the early datagram arrived: early records are ordinary datagrams and are never retransmitted (Step 88 test). After a HelloRetryRequest, or when the server does not accept, `early_data_accepted()` is `Some(false)` and the application sends the data again with `write`. Early records are not retransmitted.
Random padding (Step 87): `record_padding_random = n` adds 0..=n random bytes per record on top of that.
Record padding (Step 85): `DtlsOptions.record_padding = block` pads every application record we send to a multiple of `block` bytes inside the encryption (DTLS 1.3, and DTLS 1.2 with a connection ID; capped by the MTU). The receiver already accepted padding. Fixed block, not random, so it hides length only to block granularity.
C ABI (Step 83): `ferrotls_dtls_client_new_early(cfg, name, options, early, len, now, &s)`, then `ferrotls_dtls_early_data_offered/accepted`; the server reads it with `ferrotls_dtls_read_early` (server config: `ferrotls_server_config_enable_session_tickets` + `enable_early_data`). Bindings: Python, Ruby, PHP, Go, Java (tested) and Node (written, never run).
Hybrid and 0-RTT (Step 89): a client with early data sends the hybrid share next to the X25519 one; the hello is two datagrams and the early records follow. The listener keeps the pieces (and early records that overtook the last piece) per sender, bounded, and starts a session without a cookie round only for a valid single-use ticket binder. A record that arrives before any piece of its hello is dropped. Against a server without the hybrid group the plain share is used. Before Step 89 a connection with 0-RTT data used X25519 only.
No independent peer supports DTLS 1.3 0-RTT here (wolfSSL 5.9.4 lacks it), so this part is tested against itself only.

Hybrid key exchange (Step 80): the post-quantum group X25519MLKEM768 (0x11ec) works in DTLS 1.3. The 1216-byte key share does not fit a datagram next to the rest of a ClientHello, so the client lists the group and sends a share of its first plain group; a server that prefers the hybrid asks for it in the HelloRetryRequest it has to send anyway (the cookie round, so no extra round trip), and the second ClientHello is split over datagrams. The listener recognises such a hello from its first fragment (cookie checked there; FerroTLS puts supported_versions and the cookie first), the session reassembles the rest. Checked against wolfSSL 5.9.4 built with ML-KEM both ways. A first ClientHello that is itself split over datagrams (a client that sends the hybrid share at once) is collected by the listener in a bounded pool (Step 82: 64 senders, 10 s, 16 kB each) and then answered statelessly; a server without cookie exchange takes it directly.

**Post-handshake client authentication** (Step 93, RFC 8446 section 4.6.2): a client with an identity sends the empty `post_handshake_auth` extension. A server configured with `ClientAuth::PostHandshake` asks nothing in the handshake; the application later calls `request_client_auth()` (C: `ferrotls_dtls_request_client_auth`, server config `optional = 2`). The CertificateRequest carries a fresh 8-byte context; the client answers Certificate (context echoed), CertificateVerify and Finished under the application keys, over the handshake transcript plus these messages, with the CURRENT client application traffic secret (client_application_traffic_secret_N, RFC 8446 section 4.4) as the Finished key (Step 108 corrected this: Step 93 had used the handshake secret, which only a second implementation could show). The server checks the chain against the policy, the signature and the Finished; `post_auth_state()` shows None / Requested / Authenticated / Declined, and `peer_certificates()` shows the proven chain. A client without a usable certificate answers with an empty Certificate (Declined, unless the policy is Required); a bad certificate or signature is fatal. One request at a time, none while a KeyUpdate is in flight; a second request on the same connection works. Limits: a client busy delivering its own flight ignores a request (the server then waits; there is no timeout); only DTLS 1.3 (TLS and DTLS 1.2 treat `PostHandshake` as `Optional` and ask in the handshake); self-tested only (no interop peer was available: wolfSSL needs a special build); the C ABI and the Python, Go, Ruby, PHP and Java bindings have it (Step 94; Node written, never run).

**External PSKs** (Step 95, RFC 8446 section 4.2.11): `with_external_psk(identity, secret, hash)` on both configs, psk_dhe_ke only by default (a key exchange still runs, so a leaked PSK does not open past sessions). No certificates are exchanged when the server takes the PSK; `used_external_psk()` (client) and `psk_identity()` (server) tell. Interoperates with wolfSSL (SHA-256, both directions). `psk_ke` (Step 96): `with_external_psk_ke(.., PskKeyExchange::{DheOrKe, KeOnly})`; no key exchange runs, so NO forward secrecy; the server takes it only from a client that offers nothing better than psk_ke. Limits: the PSK's hash must equal the hash of the suite the server picks, else the certificate handshake runs; a psk_ke-only hello (Step 99) names neither supported_groups nor key_share (RFC 8446 section 9.2: both or neither), so a server that does not take the PSK ends the handshake with `missing_extension` instead of falling back to certificates (a hello that offers psk_dhe_ke too keeps both; a dual DTLS 1.3/1.2 hello keeps its groups); TLS/QUIC are not done; the bindings were done in Step 98. Suite choice (Step 101): the server prefers a suite whose hash fits an external PSK the client offered and it knows. Several PSKs (Step 100): every `with_external_psk` call adds one (max 8, identity once); all are offered in the one hello and the server takes the first it knows. A certificate-less server (`ServerConfig::psk_only()`, Step 97) and client (`ClientConfig::psk_only()`) exist.

Not supported: a first ClientHello in pieces is only collected within the bounds above. These exist (so are not limits): connection IDs, a single-ClientHello client for both versions, the C ABI and the bindings (Steps 71 to 79; see docs/bindings.md for which).

Evidence (all reproducible from this tree):
* tests/dtls13.rs (33 simulated-network tests, resumption and 0-RTT among them: every single datagram loss repaired, fragmentation with reordering and duplication, tamper/replay, cookie binding, client
  certificates, all three suites, SRTP + pinning, timeouts; KeyUpdate in both directions and repeatedly, every single datagram loss during a KeyUpdate, old-epoch records after the switch, one at a time) and rec13/ks13/core13 unit tests (key schedule tied to the TLS one, every header shape, record-number hiding, key limit, automatic rekey before the limit, only two receive epochs kept, malformed KeyUpdate).
* `scripts/interop_dtls13.sh` against **wolfSSL 5.9.4** examples (built from source with DTLS 1.3, session tickets and PSK for the two resumption checks): 18 checks, all pass: FerroTLS client to wolfSSL server (HelloRetryRequest with
  cookie and chain verification, MTU 300, exporter run, pinned fingerprint, client certificate, KeyUpdate started by FerroTLS, KeyUpdate started by wolfSSL), wolfSSL client to FerroTLS server (stateless cookie, no cookie, MTU 300, required client certificate, KeyUpdate started by wolfSSL, KeyUpdate started by the FerroTLS server).
  Negotiated AES-256-GCM in one direction and ChaCha20-Poly1305 in the other. OpenSSL 3.0.13 has no DTLS 1.3, so wolfSSL is the only independent implementation checked;
  SRTP/exporter outputs were **not** compared with another implementation, and AES-128-GCM was not seen on the wire against wolfSSL.
* `fuzz dtls13_datagram`: 69k executions in 60 s, 0 crashes (same limitation as the 1.2 target: mostly the parsers and unauthenticated paths).

Bugs the interop found (both fixed; the in-tree tests did not catch them because both ends shared the mistake):
1. The AEAD nonce XORed the epoch into the IV. RFC 9147 section 4 uses the record sequence number only (epoch selects the keys).
2. A cookie-only HelloRetryRequest repeated the key_share group the client had already offered, which RFC 8446 section 4.2.8 forbids. It is now sent only when a new share is needed.
Two more compatibility fixes: EncryptedExtensions may carry `supported_groups`; the cookie extension is placed first in the second ClientHello (wolfSSL checks the cookie on the first fragment).

## One listener for both versions (Step 70, `dtls::auto`)
`AutoListener::accept(peer, datagram, now)` routes the first ClientHello of a peer by its `supported_versions`: a hello offering DTLS 1.3 (0xFEFC) goes to the 1.3 listener, any
other complete, unfragmented ClientHello to the 1.2 listener; anything else is ignored. It returns `AutoAccept::{Reply, Session(AutoServer), Ignore}`; `AutoServer` is an enum over
`DtlsServer` / `Dtls13Server` with the same methods (`version()` tells which). Sessions on the 1.2 side set the RFC 8446 section 4.1.3 downgrade sentinel (`DOWNGRD\x01`) in ServerHello.random,
since this server could have spoken 1.3; a 1.3-capable client that sees it must abort. The plain `Listener` (1.2 only) does not set it.

`AutoClient::new(version, ..)` runs the version **the caller names**. There is deliberately no "try 1.3, fall back to 1.2 after a failure": a failure can be forged by whoever is on the path, so such a
fallback is a downgrade lever. `AutoClient::new_dual(..)` (C ABI: version `0`) is the alternative: **one ClientHello offers both versions** (supported_versions lists 1.3 and 1.2; the 1.2 cipher suites and the
extensions a 1.2 server looks for ride along) and the server decides. It is a DTLS 1.3 client until the server answers; if the answer is a HelloVerifyRequest or a ServerHello without supported_versions, the same handshake continues as
DTLS 1.2 with the *same* ClientHello bytes (so a cookie or the transcript matches), keeping connection ID and SRTP options. A server that speaks 1.3 but answers in 1.2 shows the `DOWNGRD\x01` sentinel and is refused. Limits: no 0-RTT in a dual hello,
the 1.2 side asks for no OCSP staple, an answer that arrives after a HelloRetryRequest is not taken as 1.2, and `version()` says V13 until the server's first answer. A peer known to speak only 1.2 is still reached with `DtlsVersion::V12`.
`key_update` on a 1.2 session returns `Incompatible`.

Evidence: tests/dtls_auto.rs (4: both versions through one listener, key update 1.3-only, sentinel present on the combined server and absent on the 1.2-only one, routing and garbage);
interop (`scripts/interop_dtls13.sh`, section C): the same `dtls_auto_server` process served a **wolfSSL DTLS 1.3 client** and an **OpenSSL 3.0.13 `s_client -dtls1_2`**; `fuzz dtls13_datagram` now also feeds `AutoListener`
(31k executions, 0 crashes). Limits: the routing reads an unfragmented first ClientHello (same as both listeners); a 1.3-capable third-party client falling back to 1.2 after seeing the sentinel was **not** tested against another implementation.

## C ABI and Python (Step 71)
`ferrotls_dtls_*` in `include/ferrotls.h`: datagram in/out, caller-supplied millisecond clock, one listener for both versions, client version chosen by the caller, SRTP keys, pinning, KeyUpdate.
Details and evidence in docs/bindings.md. Python: `DtlsListener`, `DtlsSession`, `DtlsOptions`, `ClientConfig.for_pinned_peers()`.

## Connection IDs (DTLS 1.3, Step 75)

`DtlsOptions.connection_id = Some(n)` asks the peer to put an `n`-byte random ID (0 to 32) in every record it sends us; the client offers it in the ClientHello and a configured server answers in the ServerHello (the extension is "CH, SH" for TLS 1.3 in the IANA registry). `Some(0)` means "I will send your ID but need none back". When both sides agree, the header's C bit is set and the ID follows the first byte, inside the AEAD additional data, for all protected records. A record with a wrong or missing ID is dropped silently (0-RTT records are exempt: the client cannot know the ID yet). `connection_id()` is the ID we expect, `peer_connection_id()` the one we send; `dtls::connection_id_of(datagram, len)` reads it so a server can route a datagram to its session without looking at the source address. The library has no sockets: moving a session to a new address (only after an authenticated record) is the caller's decision.

DTLS 1.2 (Step 76) uses the same option and the same extension (ClientHello and ServerHello); once an ID is agreed for a direction, protected records in that direction are `tls12_cid` (type 25) records: header with the ID after the sequence number, real content type inside the encryption, and the AEAD data of RFC 9146 section 5.3 (`0xff`x8, 25, ID length, 25, version, epoch, sequence number, ID, inner length). Plaintext records (epoch 0, the ChangeCipherSpec) never change; a zero-length ID for a direction keeps the RFC 6347 format there. The suites here are all AEAD, so the MAC variants of RFC 9146 do not arise.

Updates (DTLS 1.3, Step 77): `request_connection_ids`, `provide_connection_ids`, `use_next_connection_id`, `connection_ids`; see the Step 77 entry of CHANGELOG.md for the rules. The receiving side was not checked against another implementation (wolfSSL only receives NewConnectionId).

Limits: padding on send is opt-in (`record_padding`, Step 85), old IDs of ours are retired 30 s after the peer moved to a later one (Step 81), updates are in the C ABI and the bindings since Step 78. The C ABI and the tested bindings (Python, Ruby, PHP, Go, Java) expose it (Step 75b); Node.js is written, not run. Checked against wolfSSL (built with `-DWOLFSSL_DTLS_CID=yes`) in both directions; there is no other independent implementation here.

## PSK in the bindings

Every binding has `psk_only` configs, `set_external_psk` (client) / `add_external_psk` (server) with mode `dhe`, `dhe_or_ke` or `ke_only` (no forward secrecy), and session accessors `used_external_psk`, `psk_ke`, `psk_identity`. The Node binding is untested.

## PSK over TCP

The same `with_external_psk` configs also serve TLS 1.3 over TCP (Step 102; see CHANGELOG): psk_dhe_ke, one PSK per hello, `used_external_psk()` / `psk_identity()` on the sessions, wolfSSL interop in `scripts/interop_tls13_psk.sh`.


### Lossy-network interop (Step 136)

`scripts/interop_dtls_lossy.sh` runs DTLS 1.2 handshakes against OpenSSL and DTLS 1.3 handshakes against wolfSSL through `scripts/udp_chaos.py`, a seeded UDP relay that drops, duplicates and reorders datagrams. At 20% / 10% / 10% per direction every DTLS 1.2 handshake completed in both directions (20/20, OpenSSL against itself 19/20) and DTLS 1.3 8/8 in both directions. Step 137 added delay, jitter and burst loss to the relay: with 80 ms delay and 10% loss every case was 12/12; with 20% bursty loss FerroTLS completed 10 to 11 of 12 against foreign peers while OpenSSL and wolfSSL completed 6 and 8 of 12 against themselves. See CHANGELOG Steps 136 and 137 for the limits.

## Second ClientHello (Step 143)

The stateless listener puts a 16-byte digest of the first ClientHello's request part (everything but key_share, pre_shared_key, early_data, cookie, padding; extensions sorted by type) into the MAC'd cookie; a second hello with a different digest ends with illegal_parameter (RFC 8446 section 4.1.2). Extension order is not compared because wolfSSL reorders two extensions between its hellos.

## Anti-amplification (Step 144)

The DTLS 1.3 listener never answers a first ClientHello with more bytes than it received; the cookie tag is 16 bytes (truncated HMAC-SHA-256) so that the HelloRetryRequest (about 150 bytes) fits under the smallest hello our own client sends.
