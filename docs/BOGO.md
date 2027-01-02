# BoGo conformance (BoringSSL's TLS test runner)

BoGo is the large, adversarial TLS test-suite of the BoringSSL project (about 8,100 test cases). FerroTLS drives it
through `examples/bogo_shim.rs` (a dev-only shim; no library dependency) and `scripts/bogo.sh`.

The shim never weakens FerroTLS: a client test without a trust anchor is reported "unimplemented" instead of running
with verification off, and any flag the shim does not understand makes the test "unimplemented" (exit 89).

**Latest numbers: PASSED 554, FAILED 80, UNIMPLEMENTED 5,102 (see the last sections of this file). The table below is the first run of 2026-11-13, kept as history.**

## Result (first run, 2026-11-13, BoringSSL main, Go 1.27.4)

| outcome | count | meaning |
|---|---|---|
| PASSED | 494 | FerroTLS behaved exactly as the test requires (including the refusal tests) |
| UNIMPLEMENTED | ~5,160 | feature FerroTLS does not have, by design or not yet (TLS 1.0/1.1, DTLS, QUIC, ECH, 0-RTT, CBC, static RSA, TLS 1.2 session-ID resumption, delegated credentials, ...) |
| FAILED | 85 | see below |

"Passed" is a statement about those 458 cases only; it is not a certificate of correctness. The 85 failures were all
triaged: none lets an attacker get something the specification forbids. They are (a) FerroTLS refuses correctly but
sends a different alert than BoringSSL, (b) BoringSSL-specific policy (for example "ack server_name only on full
handshakes", "always send a middlebox CCS", record padding capped at 2^14+1), (c) features not implemented, such as
skipping rejected 0-RTT data.

## Real bugs BoGo found (all fixed, all with tests)

1. **TLS 1.3 client never obtained session tickets from standards-following servers.** The ClientHello carried
   `psk_key_exchange_modes` only when a ticket was being offered. Servers issue tickets only to clients that announce
   the mode, so the first connection to such a server never produced a ticket and resumption could not start.
2. **TLS 1.2 client rejected servers that pack their first flight into one record.** A leftover-data check after the
   ServerHello was wrong: in TLS 1.2 the rest of the flight shares the ServerHello's epoch. Go's TLS stack (and others)
   send it that way.
3. **No middlebox-compatibility mode on the client** (RFC 8446 appendix D.4): the client now sends a random
   `legacy_session_id` and a ChangeCipherSpec before its second flight, like browsers.
4. **TLS 1.2: a server echoing the client's session id** (which announces a resumption the client never offered) was
   accepted; now an `illegal_parameter` error.
5. **Unsolicited extensions in TLS 1.3 Certificate entries** (OCSP, SCT, unknown) were ignored; now `unsupported_extension`.
6. **No limit on consecutive empty application-data records**; now at most 32 in a row.
7. Warning-level `unrecognized_name` during a handshake (RFC 6066) was fatal; user_canceled in TLS 1.3 is tolerated
   within a small budget (RFC 8446 section 6.1).
8. A TLS 1.3 server acknowledged `server_name` on resumed sessions; it no longer does.

## Running

    BORINGSSL=/path/to/boringssl scripts/bogo.sh bogo.log            # everything
    BORINGSSL=... scripts/bogo.sh bogo.log -test 'Basic*'            # a subset

`scripts/bogo_shim_config.json` lists the tests that are disabled with a reason (TLS 1.0/1.1, CBC, static RSA,
mandatory extended_master_secret, PSS-only RSA signing, no renegotiation, certificate chain cap of 10).

## ECH client tests (run of 2026-11-13)

The shim understands `-ech-config-list`, `-expect-ech-accept`, `-expect-ech-retry-configs` and `-expect-no-ech-retry-configs`.
With ECH GREASE (`-enable-ech-grease`) all `ECH-GREASE-*` client tests that apply pass too (22 ECH tests pass in total). Of the remaining client tests the ones that need early data, channel ID or ECH with resumption are unimplemented, and these fail for known reasons:

- 2 tests (`ExpectECHOuterExtensions`, `CompressSupportedVersions`) require ech_outer_extensions compression, which FerroTLS does not do
  (always allowed to skip).
- `UnsolicitedInnerServerNameAck`: needs a client without a server name; the shim always supplies one.

BoGo found two real bugs in the first ECH implementation, both fixed: a `public_name` containing an underscore was accepted (now a
strict LDH host-name check), and on rejection the client now completes the handshake (empty Certificate if requested, Finished) before
the `ech_required` alert, which travels under the application traffic key.
The 3 `TLS-ECH-Server-ECHInner*` failures were fixed by server-side ECH (below).

## Building the runner offline

The runner needs golang.org/x/crypto, x/term and x/sys. Without network access they were replaced (dev-only, in a scratch copy of go.mod
via `replace`) by the copies vendored inside the Go distribution plus small stand-ins for curve25519 (over crypto/ecdh), scrypt and term.

Since 2026-11-14 the ClientHelloOuter also offers TLS 1.2 (the inner hello stays TLS 1.3 only). A server that answers the outer hello with TLS 1.2 cannot confirm ECH, so it counts as a rejection: the TLS 1.2 handshake is completed against the public name (never with a client certificate) and then abandoned with `ech_required` (no retry_configs exist in TLS 1.2). The three `TLS-ECH-Client-*TLS12*` tests that needed this now pass.

## ECH server tests (run of 2026-11-14)

With server-side ECH (`-ech-server-config/-key/-is-retry-config`, `-expect-server-name` inside ECH tests only) the `TLS-ECH-Server*` group gives PASSED 42, FAILED 0, UNIMPLEMENTED 9
(message callbacks, async early callback, rewind/early-callback tests, ECH with early data, ECH with client authentication: shim limits, not tested).
Full run: PASSED 534, UNIMPLEMENTED 5118, FAILED 82 (the earlier 85 minus the three ECHInner tests). BoGo found two real issues on the way, both fixed:
configs sharing a config_id (only the first was tried) and a TLS 1.2-only hello carrying the inner marker (must be served as ordinary TLS 1.2).

## Outer-extension compression (run of 2026-11-14)

The client now compresses (STATUS.md step 25). Full run: PASSED 536, UNIMPLEMENTED 5118, FAILED 80. The two compression client tests pass; of the ECH tests only `UnsolicitedInnerServerNameAck` (shim always sends SNI) still fails on the client side.

## ECH with resumption (run of 2026-11-14)

The shim no longer skips ECH + resumption tests. Full run: PASSED 541, UNIMPLEMENTED 5114, FAILED 79 (the flaky `AppDataBeforeTLS13KeyChange` happened to pass this time).

## Early data in the shim (run of 2026-11-14)

The shim now supports client 0-RTT (`-enable-early-data`, `-on-resume-shim-writes-first`, `-expect-accept/-reject-early-data`). Full run: PASSED 552, UNIMPLEMENTED 5100, FAILED 82. Known remaining differences:
- `TLS13-EarlyData-TooMuchData-Client-*` (3): were failing because FerroTLS sent early data all or nothing; fixed in step 32 (opt-in partial early data), now PASSED.
- Server-side 0-RTT tests stay unimplemented: they expect the server to answer early data with 0.5-RTT data before the client's Finished. FerroTLS delivers early data only after the client Finished verified (replay safety), so there is nothing to send earlier. This includes `TLS-ECH-Server-EarlyData*`.
- `-require-any-client-certificate` stays unimplemented (the test accepts any certificate unverified; FerroTLS never skips verification). Includes `TLS-ECH-Server-ClientAuth`, `...Decline-ClientAuth`.

## After CCM suites and the P-256 HPKE KEM (steps 28, 29)
Re-run on a fresh BoringSSL checkout (HEAD 2026-11-13, Go 1.27.4): PASSED 551, UNIMPLEMENTED 5102, FAILED 83. The one-test difference to the run above is the flaky `AppDataBeforeTLS13KeyChange` pair; the FAILED names are the known set listed above, so CCM and P-256 caused no regression in this suite (BoGo has no CCM or P-256 HPKE tests that the shim exercises; those paths are covered by the Go/OpenSSL/Python oracles).

ECH callback tests (`MessageCallback`, `AsyncEarlyCallback`, `FailCallbackNeedRewind`, `RewindWithNoPublicName`) stay UNIMPLEMENTED on purpose: they exercise BoringSSL-specific callback APIs that FerroTLS has no equivalent of.

## After TLS 1.2 CCM and the P-384 HPKE KEM (steps 30, 31)
Full run unchanged: PASSED 551, UNIMPLEMENTED 5102, FAILED 83 (same known set; BoringSSL's runner has no CCM or P-384 ECH tests the shim could exercise).

## After partial early data (step 32)
Full run: PASSED 554, UNIMPLEMENTED 5102, FAILED 80 (the three `TooMuchData-Client` tests now pass; the rest of the known set is unchanged). `TooMuchData-LargeLimit-Client` stays unimplemented (the shim does not know `-on-resume-repeat-shim-initial-write`).

## After P-521, the SHA-384/512 HPKE KDFs and the ECH resumption fix (step 34)
Three full runs: PASSED 554, UNIMPLEMENTED 5102, FAILED 80 each (known set). An earlier run of this step showed `TLS-ECH-Client` failing once with "PSK binder does not verify": a real race in the client (the ticket age was read twice per ECH hello), found because of that failure and fixed; see STATUS.md step 34. `SendEmptySessionTicket-TLS13` failed once with a connection reset (the shim closes while the runner is still writing; same class as `AppDataBeforeTLS13KeyChange`) and passed in the other runs.

## After X448 (step 35)
Two full runs: PASSED 554 / FAILED 80 and PASSED 555 / FAILED 79 (the flaky `AppDataBeforeTLS13KeyChange-Empty` passed once); no other difference to the known set.
