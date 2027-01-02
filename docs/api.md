# FerroTLS session API (`ferrotls::api`)

FerroTLS' own high-level interface. Nothing here imitates another library: names, configuration style and defaults are FerroTLS'.

## Pieces
| Item | Purpose |
|---|---|
| `TrustRoots` | CA certificates a client trusts (`empty`, `add`, `add_parsable_certificates`, `from_system`) |
| `ClientConfig::new(&roots)?` `.with_alpn` `.with_identity` `.without_resumption` | client policy; shared in an `Arc` |
| `tls13_only()` (client and server) | refuse TLS 1.2 |
| `ServerConfig::new(chain, key)?` `.with_identity` (more names/keys, chosen by SNI) `.with_alpn` `.with_client_auth(&roots, ClientAuth::{Required,Optional})` `.with_session_tickets(lifetime)` | server policy |
| `ClientSession::new(Arc<ClientConfig>, PeerName)?`, `ServerSession::new(Arc<ServerConfig>)?` | one connection; `Send` |
| `BorrowedStream::new(&mut session, &mut socket)`, `SecureStream::new(session, socket)` | blocking `Read + Write`; handshake on first use |
| `recv_from`, `advance`, `send_to`, `wants_input`, `has_output`, `pump`, `reader()`, `writer()`, `close`, `rotate_keys` | sans-IO control |
| `alpn_protocol`, `cipher_suite`, `protocol` ("TLS 1.3" or "TLS 1.2"), `resumed`, `peer_certificates`, `ServerSession::server_name` | what was negotiated |
| `pem_load::{certs, private_key}`, `CertDer`, `KeyDer` | loading material |

## Behaviour that is fixed on purpose
* TLS 1.3 is preferred and always used when both sides speak it. TLS 1.2 is a compatibility protocol with a small secure
  subset (ECDHE + AEAD, extended master secret required unless `allow_no_extended_master_secret()` is set, renegotiation refused; see docs/TLS12.md); `tls13_only()` on a
  client or server config turns it off. TLS 1.0/1.1/SSL do not exist. No insecure fallback, no downgrade after a failure.
* A client always verifies the server's chain and name against its roots. An empty root set is refused; there is no
  "skip verification" switch in this API.
* An error is final: the session returns the same error again and does no further work. A fatal alert, if one is due, is queued.
* After a fatal alert of its own, the blocking `connect`/`accept` driver sends the alert and FIN and then keeps reading and discarding what the peer still sends, so that closing the socket does not turn into an RST that destroys the alert. The wait is idle-based: it ends 250 ms after the last data, and at the latest after 5 s or 4 MiB (Step 170). A peer that keeps dripping data can therefore hold the call for up to 5 s after a failed handshake. Only the blocking TCP handshake driver does this (the one call site of `linger` is `HsIo::fatal` in src/tls/conn.rs): QUIC and DTLS are datagram based and have no such wait, and non-blocking users of the session type do their own socket handling.
* DTLS 1.2 without extended_master_secret is refused too; `DtlsOptions { allow_no_ems: true, .. }` (client and listener) is the opt-in, default `false`. Note that `DtlsOptions` gained this public field in Step 149: struct literals need `..Default::default()`.
* A stream that ends without close_notify is `UnexpectedEof`, never a clean end.
* Writes made before the handshake finishes are buffered and sent after it.
* `Debug` never prints key bytes. Key material is wiped on drop (see docs/SECRET_PATH_REVIEW.md for what that covers).

## What FerroTLS does NOT promise
Nobody can honestly guarantee that software is free of security flaws, and this project will not claim it. What exists is
evidence, listed in docs/STATUS.md: hundreds of tests (count in README.md), OpenSSL interop (103 TLS 1.3 + 25 TLS 1.2 checks), fuzz/robustness tests of every parser and of the
engine, a self-review of secret-dependent paths. What does not exist: an independent audit, formal
verification (timing measurements and revocation checking exist, see docs/TIMING.md and STATUS.md; 0-RTT is opt-in and replayable). Until an independent review is done, treat FerroTLS as
unreviewed software, and report any flaw you find.

## Key-exchange groups
`ClientConfig::with_groups(&[..])?` and `ServerConfig::with_groups(&[..])?` take `KeyExchangeGroup` values, most preferred first. Default: `X25519MlKem768` (post-quantum hybrid, TLS 1.3 only), `X25519`, `Secp256r1`, `Secp384r1`. Empty or duplicate lists are refused. A client that lists the hybrid first also sends an X25519/P-256 share so servers without the hybrid need no extra round trip. The server uses its most preferred group the client already sent a share for; only without one does it send a HelloRetryRequest. TLS 1.2 never uses the hybrid. The RFC 7919 groups `Ffdhe2048`..`Ffdhe8192` exist for TLS 1.3 and DTLS 1.3 but are never in the default list: list them yourself (docs/FFDHE.md; adding variants to `KeyExchangeGroup` breaks exhaustive matches on it). `Session::key_exchange_group()` tells what was negotiated. There is no way to configure "no groups" or an unknown group: the list is a closed enum, and no group means no handshake (fail closed, no downgrade).

## Choosing the certificate per connection

`ServerConfig::with_cert_resolver(Arc<dyn ResolvesServerCert>)`. The resolver gets a `ClientHelloInfo` (SNI, accepted
signature schemes, offered ALPN) and returns an `Arc<CertifiedKey>` (chain + key, checked on creation), or `None` for "use
the identities added to the config". Hand out a pre-built `Arc` (hot reload, renewal, per-tenant certificates); the call is on
the handshake path, so it must not block. A resolved key that cannot sign with any scheme the client accepts fails that
handshake; there is no silent fallback to another certificate. Works for TLS 1.3 and TLS 1.2. ACME itself is not built in.

## Session-ticket keys for several servers and rotation

`ServerConfig::with_session_ticket_keys(current, previous, lifetime)`: caller-held 32-byte secrets. Servers configured with the
same `current` accept each other's tickets; after a rotation pass the old `current` as `previous` so tickets issued before
the rotation still resume for one generation. A server without the issuing key just does a full handshake. The secrets are as
sensitive as a private key. A shared config is immutable, so rotation means building the new config and swapping it in.

## Async use (`ferrotls::aio`)

```rust
let mut tls = ferrotls::aio::connect(client_config, name, transport).await?;   // transport: AsyncRead + AsyncWrite + Unpin
tls.write_all(b"hello").await?;
let n = tls.read(&mut buf).await?;      // Ok(0): the peer sent close_notify
tls.shutdown().await?;                  // close_notify, flush, then the transport's own shutdown
```

`aio` defines its own `AsyncRead`, `AsyncWrite` and `ReadBuf` (poll-based, same shape as the usual runtime traits). To use a
runtime's socket, implement the two traits for a thin wrapper that forwards `poll_read`, `poll_write`, `poll_flush` and
`poll_shutdown`. `TlsStream` itself implements both traits, so it composes with code written against them. Server side:
`aio::accept(server_config, transport).await?`. Cancellation: dropping the future or stream is safe (no unsent close_notify is
a truncation the peer will see, as with any drop); there are no built-in timeouts.

Different tasks for reading and writing: `let (mut r, mut w) = tls.split();` (`ReadHalf::read`/`read_exact`, `WriteHalf::write_all`/`flush`/
`shutdown`; both halves also implement the poll traits; `r.unsplit(w)` gives the stream back). `w.shutdown()` sends close_notify
while `r` keeps reading until the peer's close_notify.

## Automatic ticket-key rotation

`ServerConfig::with_rotating_session_tickets(every, lifetime)`: the random ticket key replaces itself every `every` (1 s to 7 days),
the previous key keeps opening tickets for one more period, then it is forgotten. A ticket is usable for roughly one to two
periods after issue (never beyond its lifetime), and recorded tickets cannot be decrypted once their key is gone. Rotation happens
on use (no timer thread): after an idle stretch of two periods or more all old keys are dropped at the next call. One process only;
servers sharing tickets use `with_session_ticket_keys` and rotate by hand. Applies to TLS 1.3 and TLS 1.2 tickets alike.

## Encrypted Client Hello

```rust
let cfg = ClientConfig::new(&roots)?.with_ech(&ech_config_list)?;   // list from DNS HTTPS record or retry_configs
match connect(cfg, name) {
    Err(Error::EchRejected { retry_configs: Some(list), .. }) => { /* authenticated list: rebuild config and retry */ }
    ...
}
```
TLS 1.3 only; tickets from ECH connections resume only inside ECH (never offered in the outer hello); a server that does not accept ECH fails the connection (`ech_required`), it is never silently retried in the clear. `session.ech_accepted()` reports the outcome.

`ClientConfig::with_ech_grease()` sends a random ECH-looking extension when no real config is used, so ECH users do not stand out. It changes nothing else about the connection.

## 0-RTT early data

```rust
// server: tickets first, then early data (off by default)
let sc = ServerConfig::new(chain, key)?.with_session_tickets(None)?.with_early_data(16 * 1024)?;
// client: bytes in the first flight when a stored ticket allows it
let conn = ClientSession::new_with_early_data(cfg, name, b"GET /idempotent".to_vec())?;
// ... after the handshake:
if conn.early_data_accepted() == Some(false) { /* send the bytes again as ordinary data */ }
// server: conn.early_data() holds what arrived (replayable by an attacker: only act if repeating is harmless)
```

## ECH on the server

```rust
let (cfg, sk) = ferrotls::api::generate_ech_config("public.example", 1, 64)?; // keep `sk` secret
let server = ServerConfig::new(chain, key)?.with_ech(&[(cfg.clone(), sk, true)])?;
let list = ferrotls::api::ech_config_list(&[&cfg]); // publish this (e.g. DNS HTTPS record); clients pass it to with_ech
```

The certificate must cover the real names and, for clients whose ECH is rejected, `public.example`. `Session::ech_accepted()` tells whether the connection used ECH.

## Cipher suites

`ClientConfig::with_tls13_suites(&[Tls13Suite])` / `ServerConfig::with_tls13_suites(...)`: most preferred first; default `Tls13Suite::DEFAULT` (ChaCha20-Poly1305, AES-128-GCM, AES-256-GCM). `Aes128CcmSha256` and `Aes128Ccm8Sha256` are used only when listed; CCM_8 has an 8 byte tag (forgery probability 2^-64 per attempt).

## ECH key types

`api::generate_ech_config_with(public_name, id, max_name_len, EchKem::X25519 | P256 | P384 | P521 | X448)` returns (ECHConfig, private key as `Vec<u8>`, length depends on the KEM). `generate_ech_config_suite` also picks the HPKE KDF (`EchKdf`: HKDF-SHA256/384/512). Servers can hold keys of several KEMs; clients use the first config of their list with a KEM and KDF they implement.

`ClientSession::new_with_early_data_partial` sends only as much 0-RTT as the ticket allows and the rest as ordinary data (`new_with_early_data` sends nothing early in that case); `Session::early_data_sent()` tells how much went out early.

## Session cache (stateful resumption)
`ServerConfig::with_session_cache(capacity, single_use, lifetime_secs)`: the ticket is a random 128-bit identifier and the session state stays in
the server process (instead of being sealed into the ticket). At most `capacity` entries; when full the oldest is dropped, which only costs that client
a full handshake. Entries expire with the ticket lifetime and are wiped when removed. With `single_use`, a TLS 1.3 ticket works exactly once (replayed
or stolen tickets fail; TLS 1.2 tickets stay reusable by design). Limits: not shared between server processes, lost on restart (clients then do a full
handshake, never an error), same client-certificate rule as sealed tickets (no resumption when a client-certificate policy is set). C ABI: `ferrotls_server_config_enable_session_cache`.
Evidence: unit tests in src/tls/ticket.rs (round trip, no secret in the ticket, bounds, expiry, single use, queue bound), tests/session_cache.rs (TLS 1.3 and 1.2
over TCP, restarted server, capacity 1), OpenSSL resumption interop with cache-backed and single-use tickets (scripts/interop_openssl.sh, 2 added checks).
Not measured: memory per entry under load.

## Client certificate selection
`ClientConfig::add_identity` (several identities) and `with_client_cert_resolver(Arc<dyn ResolvesClientCert>)` (callback), TLS 1.3 and 1.2.
* Several identities: the first whose key can sign with a scheme the server accepts AND one of whose certificates is issued by (or is) a CA in the
  server's CertificateRequest list is presented; with no list, the first usable. If none fits, **no certificate is sent** (never one the server did not ask for).
  With exactly one identity configured (plain `with_identity`) it is always offered, as before.
* Resolver: called once per CertificateRequest with the accepted signature schemes and the CA names (DER); its answer is final (`None` = no certificate).
  Return quickly; it runs on the handshake path.
* ECH-rejected connections still never present a client certificate. Evidence: tests/client_cert_select.rs (5 tests: CA hint with both orders, no fit, single identity,
  resolver input and decision, no call without a request). C ABI: `ferrotls_client_config_set_cert_resolver`. Not tested against a third-party server that sends a CA list beyond these in-process servers.

## STARTTLS (`ferrotls::starttls`)
Upgrading an existing plaintext connection after the application protocol has negotiated it (SMTP, IMAP, POP3 `STLS`, LDAP StartTLS).
The application protocol stays yours; FerroTLS provides the upgrade and refuses the unsafe cases.

```rust
let mut p = Plain::new(tcp);                       // plaintext dialogue with its own buffer
smtp_negotiate(&mut p, "client.example")?;         // or imap_negotiate / pop3_negotiate / ldap_negotiate
let mut tls = upgrade_client(p, config, name)?;    // verified handshake; send EHLO / CAPABILITY again over TLS
```
Server side: read the client's command with `Plain::read_line`, send your "go ahead" reply, then `upgrade_server(plain, config)`.

Fixed behaviour:
* `upgrade_*` take a `Plain`, and `Plain::into_inner` fails with `PlaintextPending(n)` while any unread byte is buffered. A peer or on-path
  attacker that pipelines plaintext around the upgrade (the classic STARTTLS injection) therefore ends the connection instead of having
  those bytes read as if they were protected.
* The negotiators insist on the exact success reply and on the server advertising the upgrade (SMTP EHLO, IMAP CAPABILITY). Any other
  answer is `Refused`. There is no plaintext-fallback helper; the certificate is verified after the upgrade like any other connection.
* Lines are capped at 8,192 bytes and LDAP messages at 4,096 bytes; hostile replies are errors (20,000 mutated replies in tests/starttls.rs).
* No 0-RTT early data and no ECH on this path (plain `ClientSession::new`). Discard everything learned before the upgrade (capabilities,
  banner); it was not authenticated.
* The negotiators are minimal (greeting, capability check, upgrade command), not protocol clients. Anything beyond that (authentication,
  mail transfer, directory operations) is the application's or FerroProtocol's job.
* Evidence: tests/starttls.rs (11 tests, in-process), scripts/interop_starttls.sh (8 PASS: OpenSSL `s_client -starttls smtp|imap|pop3|ldap`
  against `upgrade_server`; the client negotiators against an independent Python/OpenSSL peer whose dialogue was written separately but
  by the same author). Not tested against real mail or LDAP servers. Other languages: feed the session after the plaintext dialogue
  (the C ABI is sans-IO), with the same rule that no unread plaintext may remain.

## Other languages
The C ABI (`include/ferrotls.h`) wraps this API for C, C++ and Go; see docs/bindings.md for the rules and which bindings exist.

## Certificate compression

`ClientConfig::offer_certificate_compression()` and `ServerConfig::with_certificate_compression()` (both off by default) enable RFC 8879 zlib compression of the server's certificate chain in TLS 1.3 and QUIC; `certificate_compressed()` tells whether it happened; with a server that asks for client certificates the client's certificate is compressed too (`client_certificate_compressed()`). `CertRequest` (tls::handshake) has a new field `cert_comp`. Details and limits: docs/CERT-COMPRESSION.md. `tls::handshake::ClientHelloParams` has a new field `cert_comp` (struct literals need it).

## QUIC: what to do after a failure (Step 177)

`QuicTls` sends and closes nothing itself. When `read_handshake`/`advance` return `Err`, or `is_failed()` is true: (1) take `alert()`; if it is `Some`, put `quic_error_code()` (0x0100 + alert) into a CONNECTION_CLOSE frame; (2) stop feeding the connection and drop the `QuicTls`. Data for a level that is not current yet is not an error: it waits (no alert, `is_failed()` false). `alert()` is `None` unless the handshake failed. Read from the code (src/tls/quicio.rs) and tested for the errors `read_handshake` raises itself: handshake data at the 0-RTT level (alert 10), more than 256 KiB of unprocessed data (alert 80) and handshake data at an old level after the handshake (alert 10) all set `alert()`. Errors from `advance()` are tested for two cases: an untrusted server certificate and a wrong server name both fail the client with alert 42 (bad_certificate). The peer-alert and I/O error variants of the post-handshake path queue no alert of ours in `provide`; this was read, not tested. Rule for embedders: any `Err` or `is_failed()` means close; use `alert()` for the code when it is `Some`, otherwise a generic transport error code of your own.
