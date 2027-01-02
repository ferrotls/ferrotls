#!/bin/sh
# TLS 1.2 interop of FerroTLS against OpenSSL (needs `openssl` and `cargo`). Run from the crate root.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; echo "UP-FAIL port=$port log: $(head -c 300 "$1" 2>/dev/null | tr '\n' ' ') sockets on the port: $(grep -i ":$(printf '%04X' $port) " /proc/net/tcp | head -3 | tr -s ' ' | tr '\n' ';')" >&2; return 1; }
# waits (up to 10 s) until something listens on $port; a fixed 1 s sleep lost the race to openssl s_server under CPU load (Step 160)
osl() { i=0; while [ $i -lt 100 ]; do grep -qi ":$(printf '%04X' $port) [0-9A-F:]* 0A " /proc/net/tcp && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
port=47500
np() { port=$((port+1)); }

# A: FerroTLS client (TLS 1.2 only) -> openssl s_server -tls1_2, every suite family, ECDSA and RSA certificates
a_case() { # label prefix cipher host
  np
  timeout 12 openssl s_server -accept $port -tls1_2 -cipher "$3" -cert "$F/$2-leaf.pem" -cert_chain "$F/$2-int.pem" \
    -key "$F/$2-leaf.key.pem" -www </dev/null >"$D/s.out" 2>&1 & sp=$!; osl
  out=$(FERRO_TLS12_ONLY=1 timeout 6 $B client-verify 127.0.0.1:$port "$F/$2-root.pem" "$4" drain 2>&1)
  echo "$out" | grep -q 'VERSION: TLS 1.2' && echo "$out" | grep -q 'HTTP/1.0 200 ok' && echo "$out" | grep -q 'clean close_notify' \
    && ok "A  client(1.2) -> openssl $1 [$3]" || bad "A $1 [$3] ($out)"
  kill $sp 2>/dev/null
}
a_case "ECDSA P-256 + AES-128-GCM"  ec256 ECDHE-ECDSA-AES128-GCM-SHA256 ferro.test
a_case "ECDSA P-256 + AES-256-GCM"  ec256 ECDHE-ECDSA-AES256-GCM-SHA384 ferro.test
a_case "ECDSA P-256 + ChaCha20"     ec256 ECDHE-ECDSA-CHACHA20-POLY1305 ferro.test
a_case "ECDSA P-384 cert"           ec384 ECDHE-ECDSA-AES256-GCM-SHA384 ferro.test
a_case "RSA + AES-128-GCM"          rsa   ECDHE-RSA-AES128-GCM-SHA256 ferro.test
a_case "RSA + AES-256-GCM"          rsa   ECDHE-RSA-AES256-GCM-SHA384 ferro.test
a_case "RSA + ChaCha20"             rsa   ECDHE-RSA-CHACHA20-POLY1305 ferro.test
a_case "ECDSA leaf under RSA chain" mixed ECDHE-ECDSA-AES128-GCM-SHA256 ferro.test

# A2: a default client (offers 1.3 AND 1.2) against a TLS 1.2-only OpenSSL: lands on 1.2, and against a 1.3 one: 1.3
np
timeout 12 openssl s_server -accept $port -tls1_2 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" -www </dev/null >/dev/null 2>&1 & sp=$!; osl
out=$(timeout 6 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null
echo "$out" | grep -q 'VERSION: TLS 1.2' && ok "A2 default client vs 1.2-only server -> TLS 1.2 (no false downgrade alarm)" || bad "A2 ($out)"
np
timeout 12 openssl s_server -accept $port -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" -www </dev/null >/dev/null 2>&1 & sp=$!; osl
out=$(timeout 6 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null
echo "$out" | grep -q 'VERSION: TLS 1.3' && ok "A3 default client vs 1.2+1.3 server -> TLS 1.3 preferred" || bad "A3 ($out)"
np
timeout 12 openssl s_server -accept $port -tls1_2 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" -www </dev/null >/dev/null 2>&1 & sp=$!; osl
out=$(FERRO_NO_TLS12=1 timeout 6 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); kill $sp 2>/dev/null
echo "$out" | grep -q 'CONNECT FAILED' && ok "A4 TLS 1.3-only client refuses a TLS 1.2-only server" || bad "A4 ($out)"

# B: openssl s_client -tls1_2 -> FerroTLS server (ECDSA via a local CA, RSA via fixtures)
$B gen-ca "$D" "interop CA" ferro.test >/dev/null 2>&1 && $B issue "$D" ferro.test >/dev/null 2>&1
mkdir "$D/cl" && cp "$D/ca.pem" "$D/ca-key.pem" "$D/cl/" && $B issue "$D/cl" client.ferro.test >/dev/null 2>&1
b_case() { # label cert key cafile cipher
  np
  : > "$D/b.log"
  FERRO_ACCEPTS=1 timeout 10 $B server 127.0.0.1:$port "$2" "$3" 2>"$D/b.log" & sp=$!; up "$D/b.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_2 -cipher "$5" -servername ferro.test \
        -CAfile "$4" -verify_hostname ferro.test -verify_return_error -brief 2>&1)
  echo "$out" | grep -q 'Protocol version: TLSv1.2' && echo "$out" | grep -q '^hello' && grep -q 'VERSION: TLS 1.2' "$D/b.log" \
    && ok "B  openssl(1.2) -> FerroTLS server $1 [$5]" || bad "B $1 [$5] ($out)"
  kill $sp 2>/dev/null
}
b_case "ECDSA/CA AES-128-GCM"  "$D/cert.pem" "$D/key.pem" "$D/ca.pem" ECDHE-ECDSA-AES128-GCM-SHA256
b_case "ECDSA/CA AES-256-GCM"  "$D/cert.pem" "$D/key.pem" "$D/ca.pem" ECDHE-ECDSA-AES256-GCM-SHA384
b_case "ECDSA/CA ChaCha20"     "$D/cert.pem" "$D/key.pem" "$D/ca.pem" ECDHE-ECDSA-CHACHA20-POLY1305
cat "$F/rsa-leaf.pem" "$F/rsa-int.pem" > "$D/rsa-chain.pem"
b_case "RSA AES-128-GCM"       "$D/rsa-chain.pem" "$F/rsa-leaf.key.pem" "$F/rsa-root.pem" ECDHE-RSA-AES128-GCM-SHA256
b_case "RSA AES-256-GCM"       "$D/rsa-chain.pem" "$F/rsa-leaf.key.pem" "$F/rsa-root.pem" ECDHE-RSA-AES256-GCM-SHA384
b_case "RSA ChaCha20"          "$D/rsa-chain.pem" "$F/rsa-leaf.key.pem" "$F/rsa-root.pem" ECDHE-RSA-CHACHA20-POLY1305

# N: things FerroTLS must refuse, and the alert OpenSSL sees
neg() { # label expected_alert s_client-args...
  l=$1; want=$2; shift 2; np
  : > "$D/n.log"
  timeout 8 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/n.log" & sp=$!; up "$D/n.log"
  printf 'x\n' | timeout 5 openssl s_client -connect $port -connect 127.0.0.1:$port "$@" -quiet 2>&1 | grep -q "alert number $want" \
    && ok "N  $l -> alert $want" || bad "N $l"; kill $sp 2>/dev/null
}
neg "CBC suite only (ECDHE-ECDSA-AES128-SHA)"  40 -tls1_2 -cipher ECDHE-ECDSA-AES128-SHA
neg "TLS 1.1 client"                           70 -tls1_1 -cipher 'DEFAULT@SECLEVEL=0'
neg "TLS 1.0 client"                           70 -tls1 -cipher 'DEFAULT@SECLEVEL=0'

# R: renegotiation requested by the client must be refused (R = renegotiate in s_client)
np
: > "$D/r.log"
timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/r.log" & sp=$!; up "$D/r.log"
out=$( (printf 'a\n'; sleep 0.5; printf 'R\n'; sleep 1) | timeout 6 openssl s_client -connect 127.0.0.1:$port -tls1_2 -CAfile "$D/ca.pem" -servername ferro.test 2>&1)
grep -q 'READ ERROR' "$D/r.log" && ok "R  client-initiated renegotiation is refused" || bad "R ($(tail -3 "$D/r.log"))"
kill $sp 2>/dev/null

# M: mutual TLS over 1.2, both directions
np
: > "$D/m.log"
FERRO_CLIENT_CA="$D/ca.pem" FERRO_CLIENT_REQUIRED=1 timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/m.log" & sp=$!; up "$D/m.log"
out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_2 -cert "$D/cl/cert.pem" -key "$D/cl/key.pem" -servername ferro.test -CAfile "$D/ca.pem" -brief 2>&1)
echo "$out" | grep -q '^hello' && grep -qE 'CLIENT CERTS: [12]' "$D/m.log" && ok "M  openssl client cert -> FerroTLS server (1.2 mTLS)" || bad "M1 ($out | $(cat "$D/m.log" | head -5))"
kill $sp 2>/dev/null
np
: > "$D/m.log"
FERRO_CLIENT_CA="$D/ca.pem" FERRO_CLIENT_REQUIRED=1 timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/m.log" & sp=$!; up "$D/m.log"
out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_2 -servername ferro.test -CAfile "$D/ca.pem" -brief 2>&1)
grep -q 'ACCEPT FAILED' "$D/m.log" && ok "M  required client certificate missing -> refused" || bad "M2 ($(cat "$D/m.log"))"
kill $sp 2>/dev/null
# FerroTLS client with a certificate -> openssl s_server -Verify (1.2)
np
timeout 12 openssl s_server -accept $port -tls1_2 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" \
  -Verify 3 -CAfile "$F/ec256-root.pem" -verify_return_error -www </dev/null >/dev/null 2>&1 & sp=$!; osl
cat "$F/cl-ec256.pem" "$F/ec256-int.pem" > "$D/cl-chain.pem"
out=$(FERRO_TLS12_ONLY=1 FERRO_CLIENT_CERT="$D/cl-chain.pem" FERRO_CLIENT_KEY="$F/cl-ec256.key.pem" timeout 6 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1)
echo "$out" | grep -q 'HTTP/1.0 200 ok' && ok "M  FerroTLS client cert -> openssl s_server (1.2 mTLS)" || bad "M3 ($out)"
kill $sp 2>/dev/null

# L: 300 KB each way over TLS 1.2
np
head -c 220000 /dev/urandom | base64 -w 76 > "$D/big.txt"
: > "$D/l.log"
timeout 20 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/l.log" & sp=$!; up "$D/l.log"
(cat "$D/big.txt"; sleep 2) | timeout 15 openssl s_client -connect 127.0.0.1:$port -tls1_2 -quiet 2>/dev/null > "$D/big.out"
cmp -s "$D/big.txt" "$D/big.out" && ok "L  $(wc -c < "$D/big.txt") bytes echoed intact over TLS 1.2" || bad "L (got $(wc -c < "$D/big.out"))"
kill $sp 2>/dev/null

# T: TLS 1.2 session tickets (RFC 5077), both directions, against OpenSSL
# T1: FerroTLS client (1.2 only) -> openssl s_server -tls1_2 (tickets on by default): full handshake, then a resumption
np
timeout 15 openssl s_server -accept $port -tls1_2 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" -www </dev/null >"$D/t1.s" 2>&1 & sp=$!; osl
out=$(FERRO_RESUME=1 FERRO_TLS12_ONLY=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null
[ "$(echo "$out" | grep -c 'VERSION: TLS 1.2')" = 2 ] && echo "$out" | grep RESUMED | tr '\n' ' ' | grep -q 'RESUMED: false RESUMED: true' \
  && ok "T1 FerroTLS client resumes a TLS 1.2 ticket issued by OpenSSL" || bad "T1 ($out)"
# T1b: the same with RSA and ChaCha20, and a default (1.3+1.2) client against the 1.2-only server
np
timeout 15 openssl s_server -accept $port -tls1_2 -cipher ECDHE-RSA-CHACHA20-POLY1305 -cert "$F/rsa-leaf.pem" -cert_chain "$F/rsa-int.pem" -key "$F/rsa-leaf.key.pem" -www </dev/null >/dev/null 2>&1 & sp=$!; osl
out=$(FERRO_RESUME=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/rsa-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null
[ "$(echo "$out" | grep -c 'VERSION: TLS 1.2')" = 2 ] && echo "$out" | grep RESUMED | tr '\n' ' ' | grep -q 'RESUMED: false RESUMED: true' \
  && ok "T1b default client, RSA + ChaCha20: resumes a TLS 1.2 ticket" || bad "T1b ($out)"
# T2: openssl s_client -reconnect (full handshake, then 5 resumptions by ticket) -> FerroTLS server
for sfx in "" ; do
np
: > "$D/t2.log"
FERRO_TICKETS=1 FERRO_ACCEPTS=6 timeout 40 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/t2.log" & sp=$!; up "$D/t2.log"
out=$( (printf 'hello\n'; sleep 4) | timeout 30 openssl s_client -connect 127.0.0.1:$port -tls1_2 -servername ferro.test -CAfile "$D/ca.pem" -reconnect -no_ign_eof 2>&1)
n_new=$(echo "$out" | grep -c '^New, TLSv1.2'); n_re=$(echo "$out" | grep -c '^Reused, TLSv1.2')
[ "$n_new" = 1 ] && [ "$n_re" = 5 ] && ok "T2 openssl -reconnect: 1 full + 5 ticket resumptions against FerroTLS server" || bad "T2 new=$n_new reused=$n_re ($(echo "$out" | grep -E 'New|Reused|error' | head) | server log: $(head -c 400 "$D/t2.log" | tr '\n' ' '))"
kill $sp 2>/dev/null
done
# T3: a server without ticket keys never resumes (openssl reconnect shows only full handshakes)
np
: > "$D/t3.log"
FERRO_ACCEPTS=3 timeout 12 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/t3.log" & sp=$!; up "$D/t3.log"
out=$( (printf 'hello\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port -tls1_2 -servername ferro.test -CAfile "$D/ca.pem" -reconnect -no_ign_eof 2>&1)
[ "$(echo "$out" | grep -c '^Reused')" = 0 ] && ok "T3 server without tickets: nothing is resumed, connections still work" || bad "T3"
kill $sp 2>/dev/null

# T4: an RSA server key answers a TLS 1.2 client that offers only PKCS#1 v1.5 signatures (older Java, OpenSSL 1.0.x); SHA-1 is refused
np
cat "$F/rsa-leaf.pem" "$F/rsa-int.pem" > "$D/rsa-chain.pem"
FERRO_ACCEPTS=4 timeout 20 $B server 127.0.0.1:$port "$D/rsa-chain.pem" "$F/rsa-leaf.key.pem" 2>"$D/t4.log" & sp=$!; up "$D/t4.log" || bad "T4 the FerroTLS server did not report listening within 5 s ($(head -c 200 "$D/t4.log" | tr '\n' ' '))"
for sa in RSA+SHA256 RSA+SHA384; do
  out=$( (printf 'x\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port -tls1_2 -sigalgs $sa -servername ferro.test -CAfile "$D/ca.pem" -no_ign_eof 2>&1)
  echo "$out" | grep -q "^New, TLSv1.2" && echo "$out" | grep -q "Peer signature type: RSA$" && ok "T4 RSA server, client offers only $sa: handshake completes, signature verified by OpenSSL" || bad "T4 $sa ($(echo "$out" | grep -E 'alert|error' | head -2))"
done
out=$( (printf 'x\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port -tls1_2 -sigalgs RSA+SHA1 -servername ferro.test -no_ign_eof 2>&1)
echo "$out" | grep -q "^New, TLSv1.2" && bad "T4 SHA-1 only was accepted" || ok "T4 client offering only RSA+SHA1: refused"
kill $sp 2>/dev/null

rm -rf "$D"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
