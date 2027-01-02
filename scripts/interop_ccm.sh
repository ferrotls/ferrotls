#!/bin/sh
# AES-CCM suites (TLS_AES_128_CCM_SHA256, TLS_AES_128_CCM_8_SHA256) against OpenSSL, both directions. Run from the crate root.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); PIN=$($B gen "$D"); fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
port=47600
one() { # label ferro_suite openssl_suite
  l=$1; fs=$2; os=$3
  port=$((port+1)); : > "$D/s.log"
  FERRO_SUITES=$fs timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/s.log" & sp=$!; up "$D/s.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_3 -ciphersuites $os -groups X25519 \
        -sigalgs ed25519 -CAfile "$D/cert.pem" -verify_return_error -brief 2>&1)
  echo "$out" | grep -q "Ciphersuite: $os" && echo "$out" | grep -q '^hello' && ok "$l: openssl client -> FerroTLS server ($os)" || { bad "$l server side"; echo "$out" | sed 's/^/      /'; }
  kill $sp 2>/dev/null
  port=$((port+1))
  timeout 10 openssl s_server -accept $port -tls1_3 -ciphersuites $os -groups X25519 -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet </dev/null >/dev/null 2>&1 & sp=$!; sleep 1
  out=$(FERRO_SUITES=$fs timeout 5 $B client 127.0.0.1:$port "$PIN" ferrotls.test 2>/dev/null); kill $sp 2>/dev/null
  [ "$out" = "sltorref morf gnip" ] && ok "$l: FerroTLS client -> openssl server ($os)" || bad "$l client side ($out)"
}
one CCM  ccm  TLS_AES_128_CCM_SHA256
one CCM8 ccm8 TLS_AES_128_CCM_8_SHA256
# a server that was not told to use CCM never selects it
port=$((port+1)); : > "$D/s.log"
timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/s.log" & sp=$!; up "$D/s.log"
printf 'x\n' | timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_3 -ciphersuites TLS_AES_128_CCM_8_SHA256 -groups X25519 -sigalgs ed25519 -quiet 2>&1 | grep -q "SSL alert number 40" \
  && ok "default server refuses CCM-only clients (handshake_failure)" || bad "default refusal"
kill $sp 2>/dev/null
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
