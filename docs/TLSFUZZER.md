# tlsfuzzer against FerroTLS (Step 120)

[tlsfuzzer](https://github.com/tlsfuzzer/tlsfuzzer) is a Python suite of negative and edge-case conversations (malformed records, bad alerts,
truncation, odd extensions). `scripts/tlsfuzzer.sh [glob]` runs it against `examples/interop.rs server` (fresh server per script, RSA-2048
certificate made with openssl) and writes `tlsfuzzer-report.txt`. It clones tlsfuzzer, tlslite-ng and python-ecdsa from GitHub unless
`TLSFUZZER`, `TLSLITE`, `ECDSA_SRC` point at checkouts. Only the 57 `test-tls13-*.py` scripts were run; the TLS 1.2 scripts and DTLS were not.

## Result (tlsfuzzer 2026-12 checkout, TLS 1.3 scripts)

About 2,620 of about 3,350 checks pass (17 of 57 scripts pass completely); this is **not** a conformance score, because most failures are
features FerroTLS does not have (below). The run found **four real bugs, all fixed (three in Step 120, the fourth in Step 122)**:

| Finding | RFC 8446 | Script | Fix |
|---|---|---|---|
| An Alert record with zero-length content was answered with `decode_error` | 5.4: `unexpected_message` | empty-alert (8 checks) | `parse_alert` |
| Application data or an alert between two fragments of a post-handshake message (a split KeyUpdate) was accepted | 5.1: handshake messages must not be interleaved with other record types | keyupdate (3 checks) | `engine.rs on_record` |
| The second ClientHello after a HelloRetryRequest could reorder or change extensions | 4.1.2: same ClientHello except key_share, cookie, early_data, PSK, padding | shuffled-extentions (16 checks) | `client_hello_stable_ext_order` |
| The server silently dropped up to two dummy ChangeCipherSpec records after the first flight, so a client could send several (CVE-2020-25648 class) | 5 and D.4: one compatibility CCS per handshake, any other is an unexpected record | multiple-ccs-messages (3 checks, now 7/7) | `ccs_left` in the server handshake: one in total, counting the one allowed after a HelloRetryRequest |

The harness also had faults of its own (fixed): the example server stopped after the first failed handshake, sent `close_notify` after its
own fatal alert, and echoed in 4096-byte pieces (the `lengths` script went from 267 to 1002 of 1002 once it echoed whole records).

## What still fails, and why

| Cause | Scripts | Verdict |
|---|---|---|
| Groups and algorithms FerroTLS does not implement by default: ffdhe (opt-in since Step 179: ffdhe-groups, ffdhe-sanity and the shared-secret-padding script pass when the server is started with `FERRO_GROUPS=...,ffdhe...`, which `scripts/tlsfuzzer.sh` now does for them), brainpool, x448, secp521r1, ed448, certificate compression, RSA-PSS certificates | ffdhe-groups, ffdhe-sanity, serverhello-random (loops over ffdhe), ecdhe-brainpool-curves, ecdhe-curves, crfg-curves, obsolete-curves, unrecognised-groups, no-unknown-groups (sanity offers only x448-like shares), eddsa (ed448), ecdsa-support, certificate-compression, rsapss-signatures | by design, not bugs |
| TLS 1.2 requires extended_master_secret (RFC 7627) here by default; tlsfuzzer's TLS 1.2 fallback ClientHellos do not send it. Step 150: with `FERRO_ALLOW_NO_EMS=1` (the opt-in) the EMS refusal is gone but the same scripts still fail on the NEXT requirement: signature_algorithms and supported_groups are mandatory here, and hellos offering only SHA-1/MD5 signatures get "no signature scheme in common" (the numbers do not change) | version-negotiation (195), non-support (53), 0rtt-garbage (1), session-resumption (2 TLS 1.2 checks) | policy, stricter than the RFC requires |
| `legacy_version` other than 0x0303 in a TLS 1.3 ClientHello is accepted (RFC 8446 4.2.1: ignore it when supported_versions is present); tlsfuzzer wants `protocol_version` | legacy-version (8) | arguable; kept |
| PSK-only (`psk_ke`) resumption not offered | session-resumption (1), psk_ke, psk_dhe_ke (need external-PSK configuration, not wired) | policy |
| The example is an echo server; these conversations send data and expect silence, or expect an exact echo split | zero-length-data (3), connection-abort (10), zero-content-type (2), keyupdate-from-server (1), unencrypted-alert (we send a fatal alert before closing, the script wants a silent close; both are legal) | inconclusive, harness limit |
| Intermittent single failures that pass on rerun (echo of a split request arrives as two records) | finished, keyupdate, signature-algorithms | harness timing |
| Need a client certificate or key file passed with extra arguments (not wired) | certificate-request, certificate-verify, client-certificate-compression, ecdsa-in-certificate-verify and 3 siblings, post-handshake-auth, mlkem, minerva | not exercised |

Passing completely: conversation, multiple-ccs-messages, count-tickets, finished-plaintext, hrr, invalid-ciphers, keyshare-omitted, nociphers, pkcs-signature,
record-padding, rsa-signatures, ccs, empty-alert, keyupdate (62/62 in single runs), lengths (1002/1002), record-layer-limits,
symetric-ciphers (102/102 with CCM enabled: every flipped tag bit is rejected), large-number-of-extensions.

## TLS 1.2 scripts (Steps 123 to 125)

`TLS12_SHIM=1 scripts/tlsfuzzer.sh 'test-*.py'` runs the 111 scripts that are not TLS 1.3. Three things make them meaningful against FerroTLS:
* `-C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `-M` (extended_master_secret) and, where a script has a `-d` switch, `-d`, added from each script's own options.
* `scripts/tlsfuzzer_shim.py` (Step 125): a wrapper that adds extended_master_secret, supported_groups, ec_point_formats and signature_algorithms to every TLS 1.2 ClientHello that offers an ECDHE suite and lacks them. Without it, scripts that probe something else die at the first flight on FerroTLS's own rule (EMS required). It is switched off for scripts whose subject is those extensions or the ClientHello shape (signature-algorithms, sig-algs*, truncating-of-client-hello, client-compatibility, extended-master-secret-extension*).
* The client-certificate scripts run with `-k/-c` for a generated RSA or EC client certificate, and `TLS12_CBC2GCM=1` in the shim swaps ECDHE-CBC for ECDHE-GCM where the script is about client authentication, not the record cipher. `test-aesccm.py` runs against an ECDSA certificate with the RFC 7251 CCM suites enabled (`FERRO_SUITES=ccm,ccm8,ccm256,ccm256_8`), `FERRO_HTTP=1`, `-d -M`.

| Run | Scripts passing fully | Probes passing | Probes failing | Not runnable |
|---|---|---|---|---|
| Step 123 end | 20 | 3069 | 2243 | 18 |
| Step 125 (shim, EC cert, `-d`) | 22 | 3282 | 2036 | 18 |
| Step 126 (client-certificate scripts wired) | 26 | 4618 | 2047 | 10 |

Now passing in full: aesccm (102), chacha20 (52), fuzzed-ciphertext, lengths, ccs, zero-length-data, invalid-content-type, truncating-of-client-hello, interleaved-CKE-with-CCS, hello-request-by-client, cve-2016-6309, and the SSLv2 and version-number scripts. A passing script is not a conformance claim.

Why the rest fail (each class was read to the cause on at least two scripts of it, the others are assigned by their flow):

| Class | Scripts | Meaning |
|---|---|---|
| RSA key exchange, CBC or DHE only flow | alpn-negotiation, fuzzed-finished, truncating-of-finished, message-duplication, ecdhe-padded-shared-secret, large parts of extensions, bleichenbacher-workaround, export-ciphers-rejected | The script has no ServerKeyExchange step and no ECDHE option, so it can only talk to a server with static-RSA or DHE suites. FerroTLS has none. Substituting an ECDHE suite was tried: the script then aborts at the unexpected ServerKeyExchange, so it says nothing. |
| CBC-only mechanics | fuzzed-plaintext, fuzzed-MAC, fuzzed-padding, atypical-padding, lucky13, SSLv3-padding | The probes patch CBC padding or MAC; with AEAD they change nothing and the handshake succeeds. |
| Features FerroTLS does not have | dhe-*, ffdhe-*, heartbeat, renegotiation-* and legacy-renegotiation, SSLv2 hello, compressed points | By design (see docs/OPEN-ITEMS.md). |
| Script tests the absence of what the server requires | x25519 ("default to P-256 when no groups"), ecdhe-rsa-key-exchange ("w/o extension"), invalid-cipher-suites sanity, invalid-version sanity, clienthello-md5 | Refused with handshake_failure because EMS or signature_algorithms is missing; intended. |
| Size cap | large-hello (4 probes), record-layer-fragmentation (1), extensions "8192/16383 extensions" | A handshake message over 64 KiB (`MAX_HANDSHAKE_BODY`) is refused; OpenSSL takes about 130 KB. A deliberate limit, not changed. |
| Design choice | invalid-server-name-extension "multiple types in SNI" | An unknown server_name type is a decode_error here; OpenSSL ignores it. |
| Harness | aes-gcm-nonces aes-256 probe (sends an empty suite list) | Not a server matter. |
| Client authentication (Step 126) | certificate-verify 5/5, certificate-verify-malformed 267/267, certificate-malformed about 1001 to 1002 of 1002 (random mutations, count varies), rsa-pss-sigs 27/30, ecdsa-in-certificate-verify, rsa-sigs-on-certificate-verify and certificate-verify-malformed-sig partly | Run with a CA, RSA and EC client certificates and `FERRO_CLIENT_REQUIRED=1`. The failing probes make the client sign with SHA-1, SHA-512 or rsa_pss_pss and expect the server to accept it or to answer decrypt_error; FerroTLS answers illegal_parameter because the scheme was not in its CertificateRequest (SHA-1 never, SHA-512 PKCS#1 and rsa_pss_pss not offered). Policy. |
| ECDSA hashes (Step 126) | ecdsa-sig-flexibility 7/11 | The probes offering only sha1, sha224, sha384 or sha512 with ECDSA are refused: signing is bound to the curve (P-256 with SHA-256) as in TLS 1.3. TLS 1.2 itself allows other pairings. Policy. |
| Cannot run (10) | bleichenbacher-timing-marvin and -pregenerate, lucky13, fuzzed-MAC (CBC), cve-2016-7054 (CBC), record-size-limit, renegotiation-disabled-client-cert, dsa-* (no DSA), eddsa-in-certificate-verify (the script itself crashes: `SignatureScheme` has no `rsa`) | Timing runs, CBC, DSA, an upstream script bug, or arguments not worked out. |

Step 127: scripts whose ClientHello offers only PKCS#1 v1.5 RSA signatures used to be refused with "no signature scheme in common"; the server now signs those in TLS 1.2 (see CHANGELOG). The 'RSA key exchange, CBC or DHE only flow' row is unaffected. test-chacha20 varies between 51 and 52 of 52 from run to run on the 'Chacha20 in TLS1.1' probe, cause not found (a raw TLS 1.1 hello always gets protocol_version).

Real bugs these runs found and fixed (Step 126 added an empty CertificateVerify signature in TLS 1.2 and DTLS 1.2, now decrypt_error instead of decode_error, RFC 5246 section 7.4.8): ServerHello `renegotiation_info` without a client signal (RFC 5746 section 3.6), empty `host_name` answered with the wrong alert (RFC 6066 section 3), and TLS_FALLBACK_SCSV on a pre-1.2 hello answered protocol_version instead of inappropriate_fallback (RFC 7507 section 3).

Not done: the 10 scripts above; DTLS, PSK and client-certificate scripts; about 12 partly failing scripts (extended-master-secret-extension, sig-algs, sig-algs-renegotiation-resumption, message-skipping, invalid-server-name-extension-resumption, cve-2004-0079, cve-2016-2107, downgrade-protection, invalid-client-hello*, unsupported-curve-fallback) were read to a first cause (mostly the policy rows above) but not each probe.

## Limits

The client side still tolerates up to two dummy ChangeCipherSpec records from a server (no tlsfuzzer script covers it); the same one-per-handshake rule would apply there.


One run on one machine, by the author; not CI. The failing-by-design rows were classified from tlsfuzzer's expectations and FerroTLS's
documented feature set, not each proven by a source reading. The regression test for the three fixes is tlsfuzzer itself (the Rust suite
only gained an assertion for the empty-alert code); a pure-Rust test would need a raw record writer.

Two caveats for reading numbers: a leftover server from an earlier run on the same port can make a whole script fail (`pkill -f 'examples/interop server'` first; seen once here and removed from the figures); and test-large-hello, test-certificate-malformed and similar scripts pick random sizes or mutations, so their counts move by a few between runs.

## Step 150: the extended_master_secret opt-in against the EMS-classified scripts

`FERRO_ALLOW_NO_EMS=1 scripts/tlsfuzzer.sh <script>` (the example server reads the variable) was run for test-tls13-version-negotiation, -non-support, -0rtt-garbage, -session-resumption, test-extended-master-secret-extension, test-x25519, test-ecdhe-rsa-key-exchange, test-invalid-cipher-suites and test-clienthello-md5, with and without it. The pass counts are identical in every case (for example non-support 0/53, version-negotiation 8/202 against 7/202, extended-master-secret-extension 4/16). The server log of a manual run shows why: after the opt-in the first refusal is no longer EMS but "signature_algorithms missing" (13 of 16 in the extended-master-secret script, 3 of 3 in ecdhe-rsa-key-exchange, 27 of 27 invalid-cipher-suites), "supported_groups missing", or "no signature scheme in common" (22 of 24 in x25519: the script offers only legacy signature schemes), and the rest are TLS versions below 1.2. These are separate deliberate requirements (no defaulting of a missing signature_algorithms to SHA-1, no default curve); no further opt-in was added. No FerroTLS defect found. Not run: a shim variant that completes everything except EMS (would show how many of the 45 scripts depend on EMS alone).

## Step 151: how much of the TLS 1.2 failure list depends on extended_master_secret alone

Three full runs of the 111 non-TLS-1.3 scripts (`scripts/tlsfuzzer.sh 'test-*.py'`, new switches `TLS12_NO_EMS=1` = the shim leaves extended_master_secret out and a script's own `-M` is dropped, `PORT_BASE`, `REPORT`):

| Run | Scripts passing fully | Probes passing | Probes failing | Not runnable |
|---|---|---|---|---|
| A: shim with EMS, default server (the Step 126 setting) | 27 | 4619 | 2046 | 10 |
| B: no EMS anywhere, default server | 5 | 1256 | 5407 | 10 |
| C: no EMS anywhere, server with `FERRO_ALLOW_NO_EMS=1` | 25 | 4634 | 2029 | 10 |

B shows the default refusal is broad (almost every TLS 1.2 conversation dies without the extension). C against A shows that the opt-in gives back everything except noise: 15 more probes in total. The one real effect is `test-client-compatibility.py` (hellos modelled on real old clients): 9 of 52 pass with the default server and 23 with the opt-in in a manual run (26 and 32 in two harness runs against 10 and 14); the 26 EMS refusals disappear and what is left are TLS versions below 1.2 and legacy-only signature schemes. The other differences (chacha20, certificate-malformed, large-hello, ecdsa-in-certificate-verify, truncating-of-client-hello) go both ways on reruns and also occur in run A: one-probe flakes of the harness. test-chacha20's "1/n-1 record splitting" probe fails in about one run of four with the default server as well (it also failed once in the Step 126-era run file), so it is the known split-echo timing class, not a regression. The earlier statement that about 45 scripts fail because of EMS is therefore wrong: with EMS out of the way, one script changes materially.

Limits: single runs on one machine, three of them in parallel (CPU load can cause the flakes), the reruns were not repeated enough to put a rate on each flaky probe; the 10 not-runnable scripts are as before.

## Step 166: why the TLS 1.3 "pass" total changes between runs

`test-tls13-dhe-shared-secret-padding.py` reports PASS=2/FAIL=1 when it picks `ffdhe3072` (FerroTLS has no ffdhe groups, so the server answers handshake_failure, expected) and PASS=284..522/FAIL=0 when it picks `secp384r1` and repeats the handshake many times. That alone moves the total of passing probes by hundreds (verify_all printed 2208, 2392, 2668, 2961 in different runs); the fail total stays at 718-722. `test-tls13-finished.py` and `test-tls13-keyupdate.py` each lose one probe in some runs (flake, cause not examined). When comparing runs, compare the failure count and the number of scripts that pass fully.

## Step 167: KeyUpdate alert codes

`test-tls13-keyupdate.py` draws its probes at random, so single probes seemed to "flake". Fixed: a KeyUpdate with a body of the wrong length now gets decode_error (was illegal_parameter); the script runs against an HTTP-style server (`FERRO_HTTP=1`). Still unexplained: `test-tls13-finished.py` padding probes with 128 KiB or more of padding fail in some runs with a second alert at tlsfuzzer's ExpectClose node.

## Step 168: finished.py large padding

The padding probes with 128 KiB or more fail every time they are drawn (the script draws a random subset). Server trace: one alert (decode_error) record, `shutdown(SHUT_WR)`, the unread data is drained, then close. Through a forwarding proxy the same probe passes. (Step 169 correction: it is NOT tlsfuzzer. The server's post-alert linger is bounded to 250 ms / 64 KiB, the client keeps sending, the close becomes an RST and the alert is lost. With the bounds raised the 128 KiB and 192 KiB probes pass. Kept as a known, deliberate limitation.)

## Step 170: finished.py large padding now passes

The post-alert linger is idle-based (250 ms idle restarts on each read, 5 s and 4 MiB ceilings). `test-tls13-finished.py` 42/42 in two full runs; the 16 MiB padding probe is not verified (expected to fail on the 5 s ceiling).

## Step 172: 16 MiB padding

`test-tls13-finished.py` "pad_right 16777183" fails with the 5 s / 4 MiB linger ceilings (8 s run) and passes with 300 s / 64 MiB (25 s). Known, accepted limitation. TLS 1.3 after the linger change: 21 of 57 scripts pass fully.

