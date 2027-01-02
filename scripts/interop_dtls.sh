#!/bin/sh
# DTLS 1.2 interop of FerroTLS against OpenSSL (needs `openssl` and `cargo`). Run from the crate root.
set -u
cargo build --offline --release --example dtls_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/dtls_interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
port=48500
B_RETRY=1
np() { port=$((port+1)); }

# A: FerroTLS client -> openssl s_server -dtls1_2 (the server answers "pong from openssl" once it has read a line)
a_case() { # label prefix cipher [extra client env via A_ENV]
  np
  (sleep 3; echo "pong from openssl"; sleep 3) | timeout 15 openssl s_server -dtls1_2 -accept $port -cipher "$3" -cert "$F/$2-leaf.pem" \
    -cert_chain "$F/$2-int.pem" -key "$F/$2-leaf.key.pem" ${A_SRV:-} >"$D/s.out" 2>&1 & sp=$!
  sleep 1
  out=$(env ${A_ENV:-X=1} timeout 12 $B client 127.0.0.1:$port "$F/$2-root.pem" ferro.test 2>&1)
  echo "$out" | grep -q 'VERSION: DTLS 1.2' && echo "$out" | grep -q 'pong from openssl' && grep -q 'ping from ferrotls dtls' "$D/s.out" \
    && ok "A  client -> openssl $1 [$3]" || bad "A $1 [$3] ($out)"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
a_case "ECDSA P-256 + AES-128-GCM" ec256 ECDHE-ECDSA-AES128-GCM-SHA256
a_case "ECDSA P-256 + AES-256-GCM" ec256 ECDHE-ECDSA-AES256-GCM-SHA384
a_case "ECDSA P-256 + ChaCha20"    ec256 ECDHE-ECDSA-CHACHA20-POLY1305
a_case "ECDSA P-384 cert"          ec384 ECDHE-ECDSA-AES256-GCM-SHA384
a_case "RSA + AES-128-GCM"         rsa   ECDHE-RSA-AES128-GCM-SHA256
a_case "RSA + ChaCha20"            rsa   ECDHE-RSA-CHACHA20-POLY1305
A_ENV="FERRO_MTU=300" a_case "small MTU (handshake flights fragmented)" rsa ECDHE-RSA-AES128-GCM-SHA256
A_ENV="FERRO_EXPORT=EXPERIMENTAL-test" a_case "exporter run" ec256 ECDHE-ECDSA-AES128-GCM-SHA256

# A-mTLS: FerroTLS client presents a certificate to openssl s_server -Verify
np
(sleep 3; echo "pong from openssl"; sleep 3) | timeout 15 openssl s_server -dtls1_2 -accept $port -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" \
  -key "$F/ec256-leaf.key.pem" -Verify 3 -CAfile "$F/ec256-root.pem" >"$D/s.out" 2>&1 & sp=$!
sleep 1
out=$(FERRO_CLIENT_CERT="$F/cl-ec256.pem" FERRO_CLIENT_KEY="$F/cl-ec256.key.pem" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'pong from openssl' && ok "A-mTLS client certificate accepted by openssl" || bad "A-mTLS ($out)"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# B: openssl s_client -dtls1_2 -> FerroTLS server (echo)
b_case() { # label prefix cipher server-env client-extra
  b_try "$@" || { [ "${B_RETRY:-0}" = 1 ] && { echo "NOTE  B $1 [$3]: errno=111 on the first datagram (server not answering), retried once on a new port"; B_RETRY=0 b_try "$@"; }; }
  [ $? -eq 0 ] || fail=1
}
b_try() { # as b_case, one attempt; returns 1 (without reporting) only for the connection-refused signature on the first try
  np
  : > "$D/f.err"  # truncate BEFORE the launch: `up` must not see the previous server's "listening" (stale-log race, Step 162)
  env ${B_ENV:-X=1} timeout 20 $B server $port "$D/chain.pem" "$F/$2-leaf.key.pem" >"$D/f.out" 2>"$D/f.err" & sp=$!
  up "$D/f.err" listening
  out=$( (sleep 1; echo "hello from openssl"; sleep 2) | timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$port -CAfile "$F/$2-root.pem" \
        -verify_hostname ferro.test -servername ferro.test -cipher "$3" ${B_CLI:-} 2>&1)
  echo "$out" | grep -q 'hello from openssl' && grep -q 'hello from openssl' "$D/f.out" && echo "$out" | grep -q 'Verification: OK\|Verify return code: 0' \
    && { ok "B  openssl -> server $1 [$3]"; kill $sp 2>/dev/null; wait $sp 2>/dev/null; return 0; }
  alive=no; kill -0 $sp 2>/dev/null && alive=yes; udp=$(grep -i ":$(printf '%04X' $port) " /proc/net/udp | tr -s ' ' | cut -c1-90 | tr '\n' ';')
  echo "DIAG  B $1: server process alive=$alive, udp sockets on the port: ${udp:-none}" >&2
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  if [ "${B_RETRY:-0}" = 1 ] && echo "$out" | grep -q 'errno=111' && echo "$out" | grep -q 'read 0 bytes'; then return 1; fi
  bad "B $1 [$3] ($out | $(cat $D/f.err))"; return 0
}
for p in ec256 rsa; do
  cat "$F/$p-leaf.pem" "$F/$p-int.pem" > "$D/chain.pem"
  case $p in ec256) c1=ECDHE-ECDSA-AES128-GCM-SHA256; c2=ECDHE-ECDSA-CHACHA20-POLY1305; c3=ECDHE-ECDSA-AES256-GCM-SHA384;;
             rsa) c1=ECDHE-RSA-AES128-GCM-SHA256; c2=ECDHE-RSA-CHACHA20-POLY1305; c3=ECDHE-RSA-AES256-GCM-SHA384;; esac
  b_case "$p AES-128-GCM" $p $c1
  b_case "$p ChaCha20"    $p $c2
  b_case "$p AES-256-GCM" $p $c3
done
cat "$F/ec256-leaf.pem" "$F/ec256-int.pem" > "$D/chain.pem"
B_ENV="FERRO_COOKIE=0" b_case "ec256 no HelloVerifyRequest" ec256 ECDHE-ECDSA-AES128-GCM-SHA256
B_CLI="-mtu 300" b_case "ec256 client MTU 300" ec256 ECDHE-ECDSA-AES128-GCM-SHA256

# B-mTLS: the server requires a client certificate that openssl presents
np
: > "$D/f.err"  # truncate BEFORE the launch: `up` must not see the previous server's "listening" (stale-log race, Step 162)
env FERRO_CLIENT_CA="$F/ec256-root.pem" FERRO_CLIENT_REQUIRED=1 timeout 20 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>"$D/f.err" & sp=$!
up "$D/f.err" listening
out=$( (sleep 1; echo "hello mtls"; sleep 2) | timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$port -CAfile "$F/ec256-root.pem" \
      -cert "$F/cl-ec256.pem" -cert_chain "$F/ec256-int.pem" -key "$F/cl-ec256.key.pem" -verify_hostname ferro.test -servername ferro.test 2>&1)
echo "$out" | grep -q 'hello mtls' && grep -q 'PEER CERTS: [1-9]' "$D/f.err" && ok "B-mTLS server verified openssl's client certificate" || bad "B-mTLS ($out | $(cat $D/f.err))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# C: DTLS-SRTP (RFC 5764): profile agreement and identical exported SRTP keys on both sides, against openssl
srtp_a() { # label ferro-profile openssl-profile keybytes
  np
  (sleep 3; echo "pong"; sleep 3) | timeout 15 openssl s_server -dtls1_2 -accept $port -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" \
    -key "$F/ec256-leaf.key.pem" -use_srtp "$3" -keymatexport EXTRACTOR-dtls_srtp -keymatexportlen $4 >"$D/s.out" 2>&1 & sp=$!
  sleep 1
  out=$(FERRO_SRTP="$2" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  fk=$(echo "$out" | sed -n 's/^SRTP_KEYS: //p' | tr 'a-f' 'A-F')
  ok_k=$(tr -d ' \n' < "$D/s.out" | grep -o 'Keyingmaterial:[0-9A-Fa-f]*' | head -1 | sed 's/Keyingmaterial://' | tr 'a-f' 'A-F')
  [ -n "$fk" ] && [ "$fk" = "$ok_k" ] && grep -q "profile=$3" "$D/s.out" \
    && ok "C  srtp client -> openssl $1: same profile and $4 key bytes" || bad "C $1 (ferro=$fk openssl=$ok_k | $out)"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
srtp_a "AES128_CM_SHA1_80" aes128cm80 SRTP_AES128_CM_SHA1_80 60
srtp_a "AES128_CM_SHA1_32" aes128cm32 SRTP_AES128_CM_SHA1_32 60
srtp_a "AEAD_AES_128_GCM"  gcm128     SRTP_AEAD_AES_128_GCM  56
srtp_a "AEAD_AES_256_GCM"  gcm256     SRTP_AEAD_AES_256_GCM  88

srtp_b() { # label ferro-profile openssl-profile keybytes: openssl client -> ferro server
  np
  cat "$F/ec256-leaf.pem" "$F/ec256-int.pem" > "$D/chain.pem"
  : > "$D/f.err"  # truncate BEFORE the launch: `up` must not see the previous server's "listening" (stale-log race, Step 162)
  FERRO_SRTP="$2" timeout 20 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>"$D/f.err" & sp=$!
  up "$D/f.err" listening
  out=$( (sleep 1; echo "hello"; sleep 2) | timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:$port -CAfile "$F/ec256-root.pem" \
        -verify_hostname ferro.test -servername ferro.test -use_srtp "$3" -keymatexport EXTRACTOR-dtls_srtp -keymatexportlen $4 2>&1)
  fk=$(sed -n 's/^SRTP_KEYS: //p' "$D/f.err" | tr 'a-f' 'A-F')
  ok_k=$(echo "$out" | tr -d ' \n' | grep -o 'Keyingmaterial:[0-9A-Fa-f]*' | head -1 | sed 's/Keyingmaterial://' | tr 'a-f' 'A-F')
  [ -n "$fk" ] && [ "$fk" = "$ok_k" ] && echo "$out" | grep -q "profile=$3" \
    && ok "C  srtp openssl -> server $1: same profile and $4 key bytes" || bad "C-b $1 (ferro=$fk openssl=$ok_k | $(cat $D/f.err))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
srtp_b "AES128_CM_SHA1_80" aes128cm80 SRTP_AES128_CM_SHA1_80 60
srtp_b "AEAD_AES_128_GCM"  gcm128     SRTP_AEAD_AES_128_GCM  56

# D: certificate-fingerprint pinning (WebRTC style) with self-signed certificates, no CA anywhere
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/ss.key" -out "$D/ss.pem" -days 30 -subj "/CN=webrtc-a" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/cs.key" -out "$D/cs.pem" -days 30 -subj "/CN=webrtc-b" 2>/dev/null
sfp="sha-256 $(openssl x509 -in "$D/ss.pem" -noout -fingerprint -sha256 | sed 's/.*=//')"
cfp="sha-256 $(openssl x509 -in "$D/cs.pem" -noout -fingerprint -sha256 | sed 's/.*=//')"
wrong="sha-256 $(printf '00:%.0s' $(seq 31))00"
pin_a() { # label pin expect(ok|fail)
  np
  (sleep 3; echo "pong from openssl"; sleep 2) | timeout 12 openssl s_server -dtls1_2 -accept $port -cert "$D/ss.pem" -key "$D/ss.key" >"$D/s.out" 2>&1 & sp=$!
  sleep 1
  out=$(FERRO_PIN="$2" timeout 8 $B client 127.0.0.1:$port "$D/ss.pem" webrtc 2>&1)
  if [ "$3" = ok ]; then echo "$out" | grep -q 'pong from openssl' && ok "D  $1" || bad "D $1 ($out)"
  else echo "$out" | grep -q 'HANDSHAKE FAILED: Certificate' && ! echo "$out" | grep -q 'pong' && ok "D  $1" || bad "D $1 ($out)"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
pin_a "ferro client pinned to openssl's self-signed certificate" "$sfp" ok
pin_a "ferro client refuses a server whose certificate is not the pinned one" "$wrong" fail

pin_b() { # label peer-pin expect
  np
  : > "$D/f.err"  # truncate BEFORE the launch: `up` must not see the previous server's "listening" (stale-log race, Step 162)
  FERRO_PEER_PIN="$2" timeout 15 $B server $port "$D/ss.pem" "$D/ss.key" >"$D/f.out" 2>"$D/f.err" & sp=$!
  up "$D/f.err" listening
  out=$( (sleep 1; echo "hello pinned"; sleep 2) | timeout 8 openssl s_client -dtls1_2 -connect 127.0.0.1:$port -cert "$D/cs.pem" -key "$D/cs.key" 2>&1)
  if [ "$3" = ok ]; then grep -q 'hello pinned' "$D/f.out" && ok "D  $1" || bad "D $1 ($(cat $D/f.err))"
  else grep -q 'HANDSHAKE FAILED: Certificate' "$D/f.err" && ! grep -q hello "$D/f.out" && ok "D  $1" || bad "D $1 ($(cat $D/f.err))"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
pin_b "ferro server pinned to openssl's self-signed client certificate" "$cfp" ok
pin_b "ferro server refuses a client certificate that is not the pinned one" "$wrong" fail

rm -rf "$D"
[ $fail -eq 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; exit 1; }
