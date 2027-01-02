#!/usr/bin/env bash
# The test scripts use fixed ports 47000-49999, which lie inside Linux's ephemeral range (32768-60999): an outgoing connection of an earlier
# test can hold such a port as its local port, and the next server then dies with "Address already in use" (seen once as an interop_botan
# failure in Step 171, mechanism reproduced). Reserve the range for this run when we may (root); harmless otherwise.
if [ -w /proc/sys/net/ipv4/ip_local_reserved_ports ] && [ -z "${NO_PORT_RESERVE:-}" ]; then
  echo "47000-49999" > /proc/sys/net/ipv4/ip_local_reserved_ports 2>/dev/null || true
fi
# One command that runs everything this machine can run and writes ONE report file to send back (verify-report.txt).
# Stages that need a tool or a checkout that is not here are SKIPPED with the reason, never silently dropped.
#
#   scripts/verify_all.sh                      # what this machine can do, 30 s of fuzzing per target
#   FUZZ_SECS=600 scripts/verify_all.sh        # longer fuzzing
#   BORINGSSL=/path/to/boringssl  WOLFSSL_EX=<wolfSSL build>/examples WOLFSSL_ROOT=<wolfSSL src>  scripts/verify_all.sh
#   QUICK=1 scripts/verify_all.sh              # build, tests, header check only (a few minutes)
#   INTEROP_ONLY=1 scripts/verify_all.sh       # only the peer interop stages (no tests, constant-time, fuzzing, bindings): the regression check after a library change
#   MBED=<ssl programs dir> BOTAN=<botan build dir> LIBRESSL=<libressl openssl binary> NSS_DIST=<nss dist dir> TLSFUZZER=<tlsfuzzer checkout> (+TLSLITE, ECDSA_SRC): more peers
#
# Exit status: 0 when no stage FAILED (skips do not count), 1 otherwise. See docs/RUN-ME.md for what each result means.
set -u
cd "$(dirname "$0")/.." || exit 1
REPORT=${REPORT:-verify-report.txt}
LOGS=$(mktemp -d)
FUZZ_SECS=${FUZZ_SECS:-30}
fails=0
: > "$REPORT"
say() { echo "$*" | tee -a "$REPORT"; }
say "FerroTLS verification report"
say "date:    $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "host:    $(uname -srm)"
say "rustc:   $(rustc --version 2>&1)"
say "cargo:   $(cargo --version 2>&1)"
say "go:      $(go version 2>&1 | head -1)"
say "python:  $(python3 --version 2>&1)"
say "openssl: $(openssl version 2>&1 | head -1)"
say "valgrind:$(valgrind --version 2>&1 | head -1)"
say "tree:    $(find src -name '*.rs' | xargs cat | md5sum | cut -c1-12) (md5 of src/**/*.rs), $(grep -m1 '^version' Cargo.toml)"
say "ferrocrypto source: $( [ -d vendor ] && echo 'vendored (vendor/)' || echo 'from crates.io' )"
say "----------------------------------------------------------------"
# stage <name> <command...>: PASS/FAIL by exit status; last lines of a failure go into the report
stage() {
  local name=$1; shift
  local log="$LOGS/$(echo "$name" | tr -c 'A-Za-z0-9' _).log"
  local t0=$SECONDS
  if "$@" >"$log" 2>&1; then say "PASS  $name  ($((SECONDS - t0)) s)"
  else say "FAIL  $name  ($((SECONDS - t0)) s)"; fails=$((fails + 1)); { echo "  ---- every FAIL/BAD line of $name (first 20; the check that failed is often NOT in the last lines) ----"; grep -a -E "^(FAIL|BAD)|FAILED" "$log" | head -20 | cut -c1-400 | sed 's/^/  ! /'; echo "  ---- last 25 lines of $name ----"; tail -25 "$log" | sed 's/^/  | /'; } | tee -a "$REPORT"; fi
}
# run a script with the interpreter its first line names (some need bash)
run_script() { if head -1 "$1" | grep -q bash; then bash "$@"; else sh "$@"; fi; }
skip() { say "SKIP  $1  ($2)"; }
have() { command -v "$1" >/dev/null 2>&1; }

IO=${INTEROP_ONLY:-0}
if [ "$IO" = 1 ]; then say "INTEROP_ONLY=1: tests, constant-time, fuzzing and bindings are not run"; cargo build --release --examples >/dev/null 2>&1 || { say "FAIL  build examples"; exit 1; }; else
stage "build (release, all targets)" cargo build --release --all-targets
# the test suite: count the results ourselves so the report says how many ran
tests() { cargo test 2>&1 | tee "$LOGS/tests.full" | grep -E '^test result|panicked|FAILED'; ! grep -qE 'FAILED|panicked|^error' "$LOGS/tests.full"; }
stage "cargo test (default features)" tests
n=$(grep -E '^test result' "$LOGS/tests.full" | awk '{p+=$4; f+=$6} END{print p" passed, "f" failed"}'); say "      -> $n   (last full run on the author's side: 588 passed, 0 failed, Step 106)"
stage "header matches ffi.rs" bash scripts/check_header.sh
# clippy and rustfmt are ADVISORY: the tree was never rustfmt'ed and clippy reports style lints (no correctness class as of Step 105), CI does not gate on them
if cargo clippy --version >/dev/null 2>&1; then
  cargo clippy --all-targets >"$LOGS/clippy.log" 2>&1
  if grep -q '^error' "$LOGS/clippy.log"; then say "FAIL  clippy (errors)"; fails=$((fails + 1)); grep '^error' -A6 "$LOGS/clippy.log" | head -20 | tee -a "$REPORT"
  else say "INFO  clippy: $(grep -c '^warning' "$LOGS/clippy.log") warnings (advisory; Step 105 baseline: style lints only, see docs/RUN-ME.md)"; fi
  say "      by kind: $(grep '^warning' "$LOGS/clippy.log" | sort | uniq -c | sort -rn | head -4 | sed 's/^ *//' | tr '\n' ';')"
else skip "clippy" "not installed (rustup component add clippy)"; fi
if cargo fmt --version >/dev/null 2>&1; then say "INFO  rustfmt: $(cargo fmt -- --check 2>&1 | grep -c '^Diff in') places differ (advisory; the tree was never formatted with rustfmt)"; else skip "rustfmt" "not installed"; fi

fi

if [ "${QUICK:-0}" = 1 ] && [ "$IO" != 1 ]; then say "QUICK=1: stopping after the build and the tests"; else

# constant-time checks (Valgrind): the leaky control must be DETECTED and the rest CLEAN
if [ "$IO" = 1 ]; then :; elif have valgrind; then
  stage "constant-time: primitives (ctcheck.sh)" bash scripts/ctcheck.sh
  stage "constant-time: handshake (ctcheck_handshake.sh)" bash scripts/ctcheck_handshake.sh
else skip "constant-time checks" "valgrind not installed"; fi

# fuzzing: every target for FUZZ_SECS
if [ "$IO" != 1 ]; then
stage "fuzz: all targets, ${FUZZ_SECS} s each" bash scripts/fuzz.sh "$FUZZ_SECS"
say "      (a crash would be saved in fuzz-artifacts/: send that directory too)"
fi

# HPKE matrix against the Python oracle
if [ "$IO" = 1 ]; then :; elif have python3; then stage "hpke: KEM x KDF oracle matrix" run_script scripts/hpke_oracle_matrix.sh; else skip "hpke oracle matrix" "no python3"; fi

# interop
if have openssl; then stage "interop: OpenSSL" sh scripts/interop_openssl.sh; else skip "interop: OpenSSL" "no openssl CLI"; fi
if have curl; then stage "interop: curl" sh scripts/interop_curl.sh; else skip "interop: curl" "no curl"; fi
if have gnutls-cli; then stage "interop: GnuTLS" sh scripts/interop_gnutls.sh; else skip "interop: GnuTLS" "no gnutls-cli"; fi
if [ -n "${WOLFSSL_EX:-}" ] && [ -n "${WOLFSSL_ROOT:-}" ]; then
  stage "interop: wolfSSL DTLS 1.3" sh scripts/interop_dtls13.sh
  stage "interop: wolfSSL TLS 1.3 PSK over TCP" sh scripts/interop_tls13_psk.sh
else skip "interop: wolfSSL" "set WOLFSSL_EX=<build>/examples and WOLFSSL_ROOT=<source> (see scripts/interop_dtls13.sh)"; fi
if [ -n "${WOLFSSL_EX:-}" ] && [ -n "${WOLFSSL_ROOT:-}" ] && have openssl && have python3; then
  # lossy, duplicating, reordering UDP relay: prints "n/m" per case; a case below its seed count is reported by the script itself
  # a FerroTLS case must complete all seeds (the reference lines are the peers talking to themselves and may miss one)
  lossy() { sh scripts/interop_dtls_lossy.sh ${LOSSY_SEEDS:-4} 20 10 10 | tee "$LOGS/lossy.out"; ! grep -v 'reference:' "$LOGS/lossy.out" | grep 'handshakes completed' | awk '{ for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+\/[0-9]+$/) { split($i,a,"/"); if (a[1]!=a[2]) bad=1 } } END{exit !bad}'; }
  stage "interop: DTLS over a lossy relay (LOSSY_SEEDS seeds, default 4, 20% loss; takes about 9 minutes)" lossy
else skip "interop: DTLS lossy relay" "needs WOLFSSL_EX/WOLFSSL_ROOT, openssl and python3"; fi
if [ -n "${MBED:-}" ]; then stage "interop: Mbed TLS" sh scripts/interop_mbedtls.sh; else skip "interop: Mbed TLS" "set MBED=<mbedtls build>/programs/ssl (scripts/interop_mbedtls.sh)"; fi
if [ -n "${BOTAN:-}" ]; then
  grep -q 'ferro.test' /etc/hosts 2>/dev/null || say "      NOTE: /etc/hosts has no 'ferro.test wrong.test' mapping to 127.0.0.1: the host-name checks of interop_botan.sh are SKIPPED"
  stage "interop: Botan (CLI + C++ harness)" sh scripts/interop_botan.sh
else skip "interop: Botan" "set BOTAN=<botan build dir> (scripts/interop_botan.sh)"; fi
if [ -n "${NSS_DIST:-}" ]; then stage "interop: NSS" sh scripts/interop_nss.sh; else skip "interop: NSS" "set NSS_DIST=<nss dist/OBJ dir> (scripts/interop_nss.sh)"; fi
if [ -n "${LIBRESSL:-}" ]; then stage "interop: LibreSSL" sh scripts/interop_libressl.sh; else skip "interop: LibreSSL" "set LIBRESSL=<libressl openssl binary> (scripts/interop_libressl.sh)"; fi
if [ -n "${TLSFUZZER:-}" ] && have python3; then
  # tlsfuzzer is NOT a pass/fail gate: many scripts test features FerroTLS does not have (docs/TLSFUZZER.md); the numbers are compared with the recorded ones
  tf() { # label, baseline text, env..., glob
    lab=$1; base=$2; g=$3; shift 3
    env "$@" REPORT="$LOGS/tf-$lab.rep" PER_SCRIPT_TIMEOUT=200 bash scripts/tlsfuzzer.sh "$g" > "$LOGS/tf-$lab.out" 2>&1
    say "INFO  tlsfuzzer $lab: $(grep -c ' PASS ' "$LOGS/tf-$lab.out") of $(grep -c 'total=' "$LOGS/tf-$lab.out") scripts pass fully, probes pass=$(sed -n 's/.* pass=\([0-9]*\) .*/\1/p' "$LOGS/tf-$lab.out" | paste -sd+ | bc) fail=$(sed -n 's/.* fail=\([0-9]*\) .*/\1/p' "$LOGS/tf-$lab.out" | paste -sd+ | bc)   (recorded: $base)"
  }
  tf tls13 "Step 152 run: 18 of 57 scripts, 2208 probes pass / 719 fail; 8 scripts cannot start (client-certificate arguments, kyber-py). The Step 122 figure of about 2620 of 3350 came from a different set of runnable scripts" 'test-tls13-*.py' X=1
  tf tls12 "Step 151 run A: 27 of 111 scripts, 4619 probes pass / 2046 fail, 10 not runnable; a few probes flake" 'test-*.py' X=1 TLS12_SHIM=1
else skip "tlsfuzzer" "set TLSFUZZER=<checkout> (+ TLSLITE, ECDSA_SRC); scripts/tlsfuzzer.sh"; fi
if have go; then
  for s in interop_tls12 interop_early interop_export interop_ccm interop_ccm12 interop_ffdhe interop_tls13_pha interop_tls13_cookie interop_aio interop_dtls interop_starttls; do
    [ -f scripts/$s.sh ] && stage "interop: $s" run_script scripts/$s.sh
  done
  # the Go-library peers (ECH, ML-KEM, QUIC, key export) need Go 1.25 or newer (their go.mod asks for it; with an older Go and no network they cannot build)
  gov=$(go version | sed -n 's/.*go1\.\([0-9]*\).*/\1/p')
  if [ "${gov:-0}" -ge 25 ]; then
    for s in interop_go_export interop_go_mlkem interop_go_ech interop_go_ech_server interop_go_quic; do stage "interop: $s" run_script scripts/$s.sh; done
  else skip "interop: Go-library peers (export, mlkem, ech, quic)" "needs Go 1.25+, found $(go version | awk '{print $3}')"; fi
else skip "interop: Go-based scripts" "no go toolchain"; fi

# BoGo
if [ -n "${BORINGSSL:-}" ] && have go; then
  stage "BoGo (full run)" bash scripts/bogo.sh "$LOGS/bogo.log"
  for k in PASSED UNIMPLEMENTED FAILED; do say "      BoGo $k: $(grep -c "^$k" "$LOGS/bogo.log")"; done
  say "      (last recorded full run: PASSED 554 / UNIMPLEMENTED 5102 / FAILED 80, before the DTLS steps; docs/BOGO.md)"
  grep '^FAILED' "$LOGS/bogo.log" | sort > bogo-failed.txt; say "      the list of FAILED cases is in bogo-failed.txt (send it)"
else skip "BoGo" "set BORINGSSL=<checkout of boringssl> and have go installed"; fi

# bindings
if [ "$IO" != 1 ]; then
for l in python go ruby php java; do
  case $l in python) t=python3;; ruby) t=ruby;; *) t=$l;; esac
  if have "$t"; then stage "binding: $l" bash scripts/test_${l}_binding.sh; else skip "binding: $l" "no $t"; fi
done
if have node && [ -d bindings/node/node_modules/koffi ]; then stage "binding: node" bash -c 'cd bindings/node && node test/test.js'; else skip "binding: node" "needs node and 'npm install koffi' in bindings/node (this has NEVER been run)"; fi
fi
fi

say "----------------------------------------------------------------"
if [ $fails = 0 ]; then say "RESULT: no stage failed (skips are listed above; a skipped stage proves nothing)"; else say "RESULT: $fails stage(s) FAILED"; fi
say "Send back: $REPORT$( [ -f bogo-failed.txt ] && echo ', bogo-failed.txt' )$( [ -d fuzz-artifacts ] && echo ', fuzz-artifacts/' )"
[ $fails = 0 ]
