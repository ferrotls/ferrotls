# What changed in Steps 146-172 (2026-12-10 .. 2026-12-13)

Summary for a reader who does not want to read 27 CHANGELOG entries. Every statement is in CHANGELOG.md with its evidence and limits; this page repeats no numbers that are not there. Rust suite at the end: 695 passed, 0 failed (Step 170). Not run in the whole period: GnuTLS, rustls, s2n, stunnel, BoGo, Go-library peers (Go 1.25 unavailable).

## Library changes (these can change behaviour)

| Step | Change | Who notices |
|---|---|---|
| 149 | Opt-in `allow_no_extended_master_secret()` (`ClientConfig`/`ServerConfig`; `DtlsOptions.allow_no_ems`, **a new public field: struct literals need `..Default::default()`**). Default stays OFF: TLS 1.2 / DTLS 1.2 without extended_master_secret is refused. With the opt-in only full handshakes use the legacy master secret; no tickets are issued or kept, never resumed. | Anyone who must talk to peers without EMS (LibreSSL, old stacks) |
| 167 | A KeyUpdate whose body is not exactly one byte now ends the connection with `decode_error` (was `illegal_parameter`); a one-byte value other than 0/1 stays `illegal_parameter`. | Alert code seen by a peer that sends a malformed KeyUpdate |
| 170 | The wait after a fatal alert (we send the alert and FIN, then read and discard what the peer still sends) is idle-based: 250 ms idle restarting on each read, ceilings 5 s and 4 MiB (before: 250 ms and 64 KiB in total). A peer that keeps sending a large message no longer gets an RST that can destroy the alert. **Cost:** a hostile peer that drips data can hold the connection thread up to 5 s after a fatal alert and make us read up to 4 MiB. The ceilings are my choice, not measured. | Servers under hostile load; peers sending large messages after an alert |

Everything else in this period changed scripts, the example programs and docs only.

## New peers and test scripts

- Botan (Step 146, C++ server harness `scripts/botan/`), LibreSSL (147, 148; no EMS, so TLS 1.2/DTLS 1.2 refusal is asserted both ways), NSS selfserv/tstclnt (153-156, 44 checks: TLS 1.2/1.3, groups, HRR, ALPN, tickets, client certificates, ECH both ways, 0-RTT NSS to FerroTLS, PSK, post-handshake authentication of the FerroTLS client).
- `scripts/verify_all.sh` runs every peer script that exists (152) and reports the failing lines of a failed stage (165). It reserves ports 47000-49999 from the ephemeral range when run as root (171).
- tlsfuzzer: measured how much of the TLS 1.2 failure list depends on EMS alone (150, 151); explained why the TLS 1.3 "pass" total changes between runs (one script samples its groups, 166); explained and handled the KeyUpdate and large-padding probes (167-170, 172).
- Example client: `FERRO_REQUEST=<text>` (156); `ech-gen` command and `FERRO_HTTP=1` server closing after `Connection: close` (153/154).

## Test-harness defects found and fixed (none was a library bug)

| Step | Defect | Evidence |
|---|---|---|
| 155 | An NSS negative control could not fail (the client never sent an HTTP request, so selfserv never logged the client certificate); replaced by alert checks. My first explanation was partly wrong (156). | Step 155, 156 |
| 157 | Self-test `DEAD_PEERS=1`: with no peers 37 of 44 NSS checks fail; the 7 that pass are the absence-only negative controls. | Step 157 |
| 160, 161 | Fixed 1 s waits for `openssl s_server` and a 5 s wait for our server lost the race under CPU load; s_client input closed too early in one resumption check. | 6 failures in 75 loaded runs before, 0 in 30 after (tls12 script) |
| 162 | `up` returned on the previous server's "listening" line left in a reused log file (DTLS, Botan, LibreSSL, Mbed TLS, NSS scripts). | about 2 retries per loaded DTLS run before, 0 in 5 runs after |
| 163 | NSS `tstclnt` writes 0-RTT data only if the server's flight has not arrived yet; the check now retries 8 times and SKIPs if every attempt was late. | strace of good and bad runs |
| 171 | Test ports lie inside the Linux ephemeral range: a client's local port can block a later server (one Botan "Address already in use"). Mechanism reproduced; link to that failure not proven. | Step 171 |

## Still open (see docs/OPEN-ITEMS.md)

- One unexplained OpenSSL-stage FAIL in a full verify_all run (Step 165), not reproduced in 6 reruns; possibly the port issue above, unproven.
- tlsfuzzer: the 16 MiB padding probe fails on the linger ceilings (accepted); TLS 1.2 failures that need features FerroTLS does not have are listed in docs/TLSFUZZER.md.
- Not implemented: certificate compression (RFC 8879), finite-field groups (ffdhe), non-EMS session resumption (RFC 7627 section 5.3 is intentionally not implemented).
- Before publishing FerroCrypto: remove `.cargo/config.toml` and `vendor/`, regenerate Cargo.lock.
