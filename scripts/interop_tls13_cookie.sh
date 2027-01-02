#!/bin/bash
# TLS 1.3 HelloRetryRequest cookies (RFC 8446 section 4.2.2): OpenSSL s_client must echo the cookie a FerroTLS server issues (needs openssl, cargo).
#   A  server prefers P-256, client offers only an X25519 share + P-256 group  -> HelloRetryRequest with group + cookie
#   B  server cookies "always", usable X25519 share                             -> cookie-only HelloRetryRequest
# Run from the crate root.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); $B gen "$D" >/dev/null; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
run() { # name port env... -- s_client groups
  name=$1; port=$2; groups=$3; mode=$4
  : > "$D/$name.log"
  FERRO_COOKIES=$mode FERRO_GROUPS=$5 timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/$name.log" & sp=$!; up "$D/$name.log"
  out=$(printf 'hello\n' | timeout 8 openssl s_client -connect 127.0.0.1:$port -tls1_3 -groups "$groups" -CAfile "$D/cert.pem" -msg 2>&1)
  kill $sp 2>/dev/null; echo "$out" > "$D/$name.out"
}
run A 47321 X25519:P-256 retry p256
grep -q "Verification: OK\|Verify return code: 0" "$D/A.out" && [ "$(grep -c "ClientHello" "$D/A.out")" = 2 ] && ok "A  HelloRetryRequest with cookie echoed by OpenSSL" || { bad "A"; tail -30 "$D/A.out"; }
run B 47322 X25519 always x25519
grep -q "Verify return code: 0" "$D/B.out" && [ "$(grep -c "ClientHello" "$D/B.out")" = 2 ] && ok "B  cookie-only round answered by OpenSSL" || { bad "B"; tail -30 "$D/B.out"; }
exit $fail
