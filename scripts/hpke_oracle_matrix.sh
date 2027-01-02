#!/bin/bash
# HPKE KEM x KDF matrix against the independent Python oracle (needs python3 with `cryptography`, cargo). P-256, P-384, P-521 and X448, each with
# HKDF-SHA256/384/512 and the three AEADs (12 messages per combination). Go's crypto/hpke covers the other direction for all but X448 (hpke_oracle_go.sh).
set -u
cargo build --offline --release --example hpke_oracle >/dev/null 2>&1 || { echo "build failed"; exit 1; }
fail=0
for m in p256 p384 p521 x448; do for k in sha256 sha384 sha512; do
  if python3 scripts/hpke_oracle_p256.py $m $k >/dev/null; then echo "PASS  $m $k"; else echo "FAIL  $m $k"; fail=1; fi
done; done
exit $fail
