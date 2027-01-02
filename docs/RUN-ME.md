# Running the verification on your machine

The author's sandbox has no network, no CI, no BoringSSL and no second DTLS peer beyond wolfSSL. Those are the things in
docs/PRODUCTION-CHECKLIST.md that only you (or someone with the right machine) can close. This file is the shortest way to do it:
run ONE script, send back ONE report.

```sh
scripts/verify_all.sh
```

It builds, runs the tests, the header check, the constant-time checks (needs `valgrind`), fuzzing (30 s per target by default),
the interop scripts it can run, the language bindings it finds tools for, and BoGo if you point it at a checkout. Anything it
cannot run is printed as `SKIP` with the reason. It writes `verify-report.txt`. Send that file back (and `bogo-failed.txt` and
`fuzz-artifacts/` if they appear).

## Options (environment variables)

| Variable | Effect |
|---|---|
| `QUICK=1` | build, tests, header check only (about 6 minutes) |
| `FUZZ_SECS=600` | seconds of fuzzing per target (default 30). Real fuzzing is days, see checklist item 7 |
| `BORINGSSL=/path/to/boringssl` | also runs BoGo (needs Go; BoringSSL's own Go version requirement applies) |
| `WOLFSSL_EX=<wolfSSL build>/examples` `WOLFSSL_ROOT=<wolfSSL source>` | also runs the wolfSSL DTLS 1.3 and TLS 1.3 PSK interop (wolfSSL configured with `--enable-dtls --enable-dtls13 --enable-psk --enable-tls13 --enable-examples`) |
| `INTEROP_ONLY=1` | only the peer interop stages (no tests, constant-time, fuzzing, bindings): the quick regression check after a library change (about 35 minutes with every peer below, of which the lossy DTLS relay is about 9) |
| `MBED=<mbedtls build>/programs/ssl` | also runs the Mbed TLS interop (Step 145-era script, 50 checks) |
| `BOTAN=<botan build dir>` | also runs the Botan interop (CLI and the C++ harness, 58 checks). Needs `127.0.0.1 ferro.test wrong.test` in /etc/hosts for its host-name checks, otherwise those are SKIPPED and the report says so |
| `LIBRESSL=<libressl openssl binary>` | also runs the LibreSSL interop (29 checks; TLS 1.2 and DTLS 1.2 through the extended_master_secret opt-in) |
| `NSS_DIST=<nss>/dist/<OBJ dir>` | also runs the NSS interop (selfserv/tstclnt, 64 checks (DEAD_PEERS=1 runs the self-test: only absence-only negative controls may pass; Step 179 added 8 positive FFDHE checks, which all fail under it; the full self-test was cut off by a time limit and was not re-run to the end), about 6 minutes, needs ferro.test and public.ferro.test in /etc/hosts; see the script header for the build recipe and the one local patch to selfserv) |
| `TLSFUZZER=<checkout>` `TLSLITE=<checkout>` `ECDSA_SRC=<checkout>` | also runs tlsfuzzer (TLS 1.3 and the TLS 1.2 set). It is NOT a pass/fail gate: the report prints counts next to the recorded ones |
| `LOSSY_SEEDS=4` | seeds per case of the lossy DTLS relay stage (needs WOLFSSL_EX/WOLFSSL_ROOT, openssl, python3) |
| (separate script) `scripts/soak.sh [seconds]` | long mixed-load soak of one server (memory / descriptors / threads), not part of verify_all; docs/SOAK.md. Default 1800 s; `LIBRESSL` and `NSS_DIST` add those peers |
| (separate script) `scripts/soak_inproc.sh [seconds]` | in-process soak of the QUIC hook and DTLS 1.3 (no sockets), same criteria; default 600 s |
| `REPORT=file` | where the report goes (default `verify-report.txt`) |

## What a good result looks like (as measured on the author's side, Step 105)

| Stage | Expected |
|---|---|
| build | PASS |
| cargo test | `695 passed, 0 failed` (Step 170) (the number grows with every step; zero failures is the point) |
| header | `header declares the same 115 functions as src/ffi.rs` |
| clippy | `INFO`: style lints only (about 100 warnings: `map_or`, `drop` of non-Drop values, complex types). An `error` would be a FAIL. Not gated by CI |
| rustfmt | `INFO`: about 2000 places differ. The tree was never formatted with rustfmt. Not a defect |
| constant-time | the control must be detected, every primitive and the handshake CLEAN (18/18 and 16 on the vendored copy, Step 91) |
| fuzz | every target runs for its time without a crash. A crash is a real finding: send `fuzz-artifacts/` |
| interop | all PASS |
| BoGo | compare with the last recorded run (PASSED 554 / UNIMPLEMENTED 5102 / FAILED 80, before the DTLS steps and the PSK work). More PASSED and fewer FAILED is expected; a case that PASSED before and FAILS now is a regression. Never run on the current tree |
| bindings | PASS for each language whose tool is installed. Node needs `npm install koffi` in `bindings/node` and has NEVER been run |

## What a result does NOT mean

A green report is evidence that the tree builds and behaves on YOUR machine against the peers that were available. It is not
a security review, not proof of constant-time behaviour on your CPU (Valgrind finds secret-dependent branches and addresses,
not cache or microarchitectural effects), and not a substitute for checklist items 1 (publish FerroCrypto), 3 (CI on a repository),
5 (more peers) and 6 (an outside reviewer). A SKIP proves nothing.

## If something FAILS

Do not fix it by editing the test. Send the report: it contains the last 25 lines of every failing stage. The author needs
the failing stage, the host line (OS, rustc, go) and, for BoGo, `bogo-failed.txt`.

### Port reservation (Step 171)
The interop scripts use fixed ports 47000-49999, which are also in Linux's ephemeral range. To rule out rare "Address already in use" failures when running scripts one by one, as root run once: `echo 47000-49999 > /proc/sys/net/ipv4/ip_local_reserved_ports` (verify_all.sh does this itself unless `NO_PORT_RESERVE=1`).

