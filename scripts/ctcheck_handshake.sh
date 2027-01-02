#!/usr/bin/env bash
# Valgrind constant-time check of whole TLS handshakes (see examples/ctcheck_handshake.rs and docs/TIMING.md).
# Keys and certificates are made first by a normal build; the handshakes then run with random bytes and private keys
# marked secret. Exit status 0: no secret-dependent branch or address outside the documented suppressions.
set -u
cd "$(dirname "$0")/.."
command -v valgrind >/dev/null || { echo "valgrind is not installed"; exit 2; }
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
cargo build --release --example interop 2>&1 | tail -1
B=target/release/examples/interop
$B gen-ca "$D" "ct CA" localhost && $B issue "$D" localhost || exit 2
mkdir "$D/ed" && $B gen "$D/ed" > "$D/ed-pin.txt" && mv "$D/ed/cert.pem" "$D/ed-cert.pem" && mv "$D/ed/key.pem" "$D/ed-key.pem"
CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --release --features ctcheck --example ctcheck_handshake 2>&1 | tail -1
fail=0
for t in ${1:-ecdsa-aes128-x25519 ecdsa-aes128-mlkem ecdsa-aes256 ecdsa-chacha ecdsa-ccm-p256 ecdsa-ccm8-x25519 ed25519 rsa resumption tls12-ecdsa-aes128 tls12-ecdsa-aes256 tls12-ecdsa-chacha tls12-ecdsa-ccm tls12-ecdsa-ccm8 tls12-rsa tls12-resumption}; do
  out=$(CT_DIR="$D" valgrind --error-exitcode=9 --track-origins=yes --leak-check=no --suppressions=scripts/ctcheck.supp ./target/release/examples/ctcheck_handshake "$t" 2>&1); rc=$?
  errs=$(echo "$out" | grep -o "ERROR SUMMARY: [0-9]* errors" | tail -1)
  if [ $rc -eq 0 ]; then echo "CLEAN  $t  ($errs)"; else echo "LEAK   $t  ($errs)"; echo "$out" | grep -A10 "Conditional jump\|Use of uninit" | head -40; fail=1; fi
done
exit $fail
