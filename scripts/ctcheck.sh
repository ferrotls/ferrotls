#!/usr/bin/env bash
# Valgrind constant-time check (see examples/ctcheck.rs). Usage: scripts/ctcheck.sh [target-substring]
# Exit status 0 when memcheck reports no error for secret-dependent branches or addresses.
set -u
cd "$(dirname "$0")/.."
command -v valgrind >/dev/null || { echo "valgrind is not installed"; exit 2; }
CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --release --features ctcheck --example ctcheck 2>&1 | tail -1
fail=0
if [ -z "${1:-}" ]; then
  # the harness must see a deliberate leak, or a CLEAN verdict means nothing
  if valgrind --error-exitcode=9 --track-origins=yes --suppressions=scripts/ctcheck.supp ./target/release/examples/ctcheck control-leaky >/dev/null 2>&1; then
    echo "BROKEN harness: the deliberately leaky control was not detected"; exit 3
  else echo "OK     control-leaky is detected (the harness can see a leak)"; fi
fi
for t in ${1:-aes128-soft aes256-soft aes-gcm aes-ccm aes-ccm8 chacha20-poly1305 chacha20-wide poly1305 hmac-hkdf ct-eq x25519 x448 ed25519 p256 p384 p521 rsa-modexp rsa-crt ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192}; do
  out=$(valgrind --error-exitcode=9 --track-origins=yes --leak-check=no --suppressions=scripts/ctcheck.supp ./target/release/examples/ctcheck "$t" 2>&1); rc=$?
  errs=$(echo "$out" | grep -o "ERROR SUMMARY: [0-9]* errors" | tail -1)
  if [ $rc -eq 0 ]; then echo "CLEAN  $t  ($errs)"; else echo "LEAK   $t  ($errs)"; echo "$out" | grep -A8 "Conditional jump\|Use of uninit" | head -30; fail=1; fi
done
exit $fail
