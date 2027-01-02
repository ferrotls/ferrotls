#!/bin/sh
# The async adapter (ferrotls::aio) against OpenSSL, both directions, TLS 1.3 and TLS 1.2. Run from the crate root.
set -u
cargo build --offline --release --example aio_interop --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/aio_interop; I=target/release/examples/interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
port=47700
$I gen-ca "$D" "aio CA" ferro.test >/dev/null 2>&1 && $I issue "$D" ferro.test >/dev/null 2>&1
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }

# client: aio client -> openssl s_server (-www answers a GET with a status page)
c_case() { # label extra-s_server-args  client-env
  port=$((port+1))
  timeout 15 openssl s_server -accept $port $2 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" -www </dev/null >/dev/null 2>&1 & sp=$!
  sleep 1
  out=$(env $3 timeout 15 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); kill $sp 2>/dev/null
  echo "$out" | grep -q "VERSION: $4" && echo "$out" | grep -q 'HTTP/1.0 200 ok' && ok "$1" || bad "$1 ($out)"
}
c_case "async client -> openssl s_server, TLS 1.3" "" "X=1" "TLS 1.3"
c_case "async client (1.2 only) -> openssl s_server -tls1_2" "-tls1_2" "FERRO_TLS12_ONLY=1" "TLS 1.2"

# server: openssl s_client -> aio server (echo)
s_case() { # label s_client-args version
  port=$((port+1)); : > "$D/s.log"
  timeout 15 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/s.log" & sp=$!; up "$D/s.log"
  out=$( (printf 'hello async\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port $2 -servername ferro.test -CAfile "$D/ca.pem" -verify_hostname ferro.test -verify_return_error -quiet 2>&1)
  sleep 0.5
  echo "$out" | grep -q '^hello async' && grep -q "VERSION: $3" "$D/s.log" && ok "$1" || bad "$1 ($out | $(cat "$D/s.log"))"
  kill $sp 2>/dev/null
}
s_case "openssl s_client -> async server, TLS 1.3" "-tls1_3" "TLS 1.3"
s_case "openssl s_client -> async server, TLS 1.2" "-tls1_2" "TLS 1.2"

# bulk: 1 MiB through the async server (echo), openssl on the other end
port=$((port+1)); : > "$D/s.log"
head -c 700000 /dev/urandom | base64 -w 76 > "$D/big.txt"
timeout 25 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/s.log" & sp=$!; up "$D/s.log"
(cat "$D/big.txt"; sleep 3) | timeout 20 openssl s_client -connect 127.0.0.1:$port -servername ferro.test -CAfile "$D/ca.pem" -quiet 2>/dev/null > "$D/big.out"
cmp -s "$D/big.txt" "$D/big.out" && ok "$(wc -c < "$D/big.txt") bytes echoed intact through the async server" || bad "bulk (got $(wc -c < "$D/big.out"))"
kill $sp 2>/dev/null
rm -rf "$D"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
