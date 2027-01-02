#!/bin/sh
# AES-CCM TLS 1.2 suites (RFC 7251: ECDHE-ECDSA-AES128-CCM 0xC0AC, AES256-CCM 0xC0AD, AES128-CCM8 0xC0AE, AES256-CCM8 0xC0AF) against OpenSSL, both directions.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
port=47700
$B gen-ca "$D" "interop CA" ferro.test >/dev/null 2>&1 && $B issue "$D" ferro.test >/dev/null 2>&1
one() { # label ferro_suite openssl_cipher
  l=$1; fs=$2; oc=$3
  port=$((port+1))
  timeout 12 openssl s_server -accept $port -tls1_2 -cipher "$oc" -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" \
    -key "$F/ec256-leaf.key.pem" -www </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
  out=$(FERRO_SUITES=$fs FERRO_TLS12_ONLY=1 timeout 6 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1)
  echo "$out" | grep -q 'VERSION: TLS 1.2' && echo "$out" | grep -q 'HTTP/1.0 200 ok' && ok "$l: FerroTLS client -> openssl server ($oc)" || { bad "$l client side"; echo "$out" | sed 's/^/      /'; }
  kill $sp 2>/dev/null
  port=$((port+1)); : > "$D/b.log"
  FERRO_SUITES=$fs FERRO_ACCEPTS=1 timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/b.log" & sp=$!; up "$D/b.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_2 -cipher "$oc" -servername ferro.test \
        -CAfile "$D/ca.pem" -verify_hostname ferro.test -verify_return_error -brief 2>&1)
  echo "$out" | grep -q 'Protocol version: TLSv1.2' && echo "$out" | grep -q "Ciphersuite: $oc" && echo "$out" | grep -q '^hello' \
    && ok "$l: openssl client -> FerroTLS server ($oc)" || { bad "$l server side"; echo "$out" | sed 's/^/      /'; }
  kill $sp 2>/dev/null
}
one CCM  ccm  ECDHE-ECDSA-AES128-CCM
one CCM8 ccm8 ECDHE-ECDSA-AES128-CCM8
one CCM256 ccm256 ECDHE-ECDSA-AES256-CCM
one CCM256_8 ccm256_8 ECDHE-ECDSA-AES256-CCM8
# a server not told to use CCM never selects it
port=$((port+1)); : > "$D/b.log"
FERRO_ACCEPTS=1 timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/b.log" & sp=$!; up "$D/b.log"
printf 'x\n' | timeout 5 openssl s_client -connect $(echo 127.0.0.1:$port) -tls1_2 -cipher ECDHE-ECDSA-AES128-CCM -quiet 2>&1 | grep -q "alert number 40" \
  && ok "default server refuses CCM-only TLS 1.2 clients (handshake_failure)" || bad "default refusal"
kill $sp 2>/dev/null
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
