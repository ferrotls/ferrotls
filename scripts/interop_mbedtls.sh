#!/bin/sh
# Interop of FerroTLS against Mbed TLS (ssl_server2 / ssl_client2). Run from the crate root.
#   MBED=/path/to/mbedtls/build/programs/ssl  sh scripts/interop_mbedtls.sh
# Build Mbed TLS: git clone --recurse-submodules https://github.com/Mbed-TLS/mbedtls; cmake -DENABLE_TESTING=OFF ..; make
set -u
MBED=${MBED:-}; [ -x "$MBED/ssl_server2" ] || { echo "set MBED to the directory holding ssl_server2 and ssl_client2"; exit 2; }
cargo build --offline --release --example interop --example dtls_interop --example tls13_psk_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; B12=target/release/examples/dtls_interop; BP=target/release/examples/tls13_psk_interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
for k in ec256 ec384 rsa; do cat "$F/$k-leaf.pem" "$F/$k-int.pem" > "$D/$k-chain.pem"; done
port=47600; np() { port=$((port+1)); }

# A: FerroTLS client -> ssl_server2. label, ferro env, server args, cert kind, expected VERSION line
a() {
  l=$1; env=$2; sargs=$3; k=$4; ver=$5; np
  timeout 12 "$MBED/ssl_server2" server_port=$port crt_file="$D/$k-chain.pem" key_file="$F/$k-leaf.key.pem" $sargs >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
  out=$(env $env timeout 8 $B client-verify 127.0.0.1:$port "$F/$k-root.pem" ferro.test drain 2>&1); sleep 0.3
  echo "$out" | grep -q "VERSION: $ver" && echo "$out" | grep -q 'Mbed TLS Test Server' && echo "$out" | grep -q 'HANDSHAKE OK' \
    && ok "A  $l" || bad "A $l ($(echo "$out" | tail -2 | tr '\n' ' ') | $(grep -i 'error\|failed' "$D/s.out" | head -2 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
T12="min_version=tls12 max_version=tls12"; T13="min_version=tls13 max_version=tls13"
a "TLS 1.2 ECDSA P-256 + AES-128-GCM"  "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256" ec256 "TLS 1.2"
a "TLS 1.2 ECDSA P-256 + AES-256-GCM"  "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384" ec256 "TLS 1.2"
a "TLS 1.2 ECDSA P-256 + ChaCha20"     "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256" ec256 "TLS 1.2"
a "TLS 1.2 ECDSA P-384 certificate"    "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384" ec384 "TLS 1.2"
a "TLS 1.2 RSA + AES-128-GCM"          "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256" rsa "TLS 1.2"
a "TLS 1.2 RSA + AES-256-GCM"          "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384" rsa "TLS 1.2"
a "TLS 1.2 RSA + ChaCha20"             "FERRO_TLS12_ONLY=1" "$T12 force_ciphersuite=TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256" rsa "TLS 1.2"
a "TLS 1.2 group secp384r1"            "FERRO_TLS12_ONLY=1" "$T12 groups=secp384r1" ec256 "TLS 1.2"
a "TLS 1.3 AES-128-GCM"                "FERRO_SUITES=aes128" "$T13 force_ciphersuite=TLS1-3-AES-128-GCM-SHA256" ec256 "TLS 1.3"
a "TLS 1.3 AES-256-GCM"                "FERRO_SUITES=aes256" "$T13 force_ciphersuite=TLS1-3-AES-256-GCM-SHA384" ec256 "TLS 1.3"
a "TLS 1.3 ChaCha20"                   "FERRO_SUITES=chacha" "$T13 force_ciphersuite=TLS1-3-CHACHA20-POLY1305-SHA256" ec256 "TLS 1.3"
a "TLS 1.3 RSA-PSS certificate"        "FERRO_NO_TLS12=1" "$T13" rsa "TLS 1.3"
a "TLS 1.3 P-384 certificate"          "FERRO_NO_TLS12=1" "$T13" ec384 "TLS 1.3"
a "TLS 1.3 group secp256r1"            "FERRO_GROUPS=p256" "$T13 groups=secp256r1" ec256 "TLS 1.3"
a "TLS 1.3 group x25519"               "FERRO_GROUPS=x25519" "$T13 groups=x25519" ec256 "TLS 1.3"
a "default client vs 1.2-only server -> 1.2" "X=1" "$T12" ec256 "TLS 1.2"
a "default client vs 1.3-only server -> 1.3" "X=1" "$T13" ec256 "TLS 1.3"
a "default client vs 1.2+1.3 server -> 1.3" "X=1" "min_version=tls12 max_version=tls13" ec256 "TLS 1.3"

# C: ssl_client2 -> FerroTLS server. label, client args, ferro env, cert kind, expected protocol
c() {
  l=$1; cargs=$2; env=$3; k=$4; proto=$5; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  env $env timeout 12 $B server 127.0.0.1:$port "$D/$k-chain.pem" "$F/$k-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$(timeout 10 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/$k-root.pem" server_name=ferro.test $cargs 2>&1)
  echo "$out" | grep -q "Protocol is $proto" && echo "$out" | grep -q 'Verifying peer X.509 certificate... ok' && echo "$out" | grep -q 'Read from server' \
    && ok "C  $l" || bad "C $l ($(echo "$out" | grep -i 'failed\|error' | head -2 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
c "TLS 1.2 ECDSA P-256"       "$T12" "X=1" ec256 TLSv1.2
c "TLS 1.2 ECDSA P-384"       "$T12" "X=1" ec384 TLSv1.2
c "TLS 1.2 RSA"               "$T12" "X=1" rsa TLSv1.2
c "TLS 1.2 ChaCha20 forced"   "$T12 force_ciphersuite=TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256" "X=1" ec256 TLSv1.2
c "TLS 1.3 ECDSA P-256"       "$T13" "X=1" ec256 TLSv1.3
c "TLS 1.3 RSA-PSS"           "$T13" "X=1" rsa TLSv1.3
c "TLS 1.3 AES-256-GCM forced" "$T13 force_ciphersuite=TLS1-3-AES-256-GCM-SHA384" "X=1" ec256 TLSv1.3
c "default client (1.2+1.3) -> 1.3" "min_version=tls12 max_version=tls13" "X=1" ec256 TLSv1.3

cat "$F/cl-ec256.pem" "$F/ec256-int.pem" > "$D/cl-chain.pem"

# M: client certificates, both directions, TLS 1.2 and 1.3
m_a() { # FerroTLS client presents a certificate to ssl_server2 auth_mode=required
  l=$1; env=$2; sargs=$3; ver=$4; np
  timeout 12 "$MBED/ssl_server2" server_port=$port crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" ca_file="$F/ec256-root.pem" auth_mode=required $sargs >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
  out=$(env $env FERRO_CLIENT_CERT="$D/cl-chain.pem" FERRO_CLIENT_KEY="$F/cl-ec256.key.pem" timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); sleep 0.3
  echo "$out" | grep -q "VERSION: $ver" && echo "$out" | grep -q 'Mbed TLS Test Server' && grep -q 'Verifying peer X.509 certificate... ok' "$D/s.out" \
    && ok "M  $l" || bad "M $l ($(grep -i 'failed\|error' "$D/s.out" | head -2 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
m_a "FerroTLS client certificate -> ssl_server2 (TLS 1.2)" "FERRO_TLS12_ONLY=1" "$T12" "TLS 1.2"
m_a "FerroTLS client certificate -> ssl_server2 (TLS 1.3)" "FERRO_NO_TLS12=1" "$T13" "TLS 1.3"
m_c() { # ssl_client2 presents a certificate to a FerroTLS server that requires one
  l=$1; cargs=$2; proto=$3; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  FERRO_CLIENT_CA="$F/ec256-root.pem" FERRO_CLIENT_REQUIRED=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$(timeout 10 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test crt_file="$D/cl-chain.pem" key_file="$F/cl-ec256.key.pem" $cargs 2>&1)
  echo "$out" | grep -q "Protocol is $proto" && echo "$out" | grep -q 'Read from server' && grep -qE 'CLIENT CERTS: [12]' "$D/f.err" \
    && ok "M  $l" || bad "M $l ($(echo "$out" | grep -i 'failed\|error' | head -2 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
m_c "ssl_client2 certificate -> FerroTLS server, required (TLS 1.2)" "$T12" TLSv1.2
m_c "ssl_client2 certificate -> FerroTLS server, required (TLS 1.3)" "$T13" TLSv1.3

# R: session resumption through tickets, both directions
r_a() { # FerroTLS client connects twice to ssl_server2 exchanges=2
  l=$1; env=$2; sargs=$3; np
  timeout 14 "$MBED/ssl_server2" server_port=$port crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" exchanges=2 tickets=1 $sargs >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
  out=$(env $env FERRO_RESUME=1 timeout 10 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 0.3
  [ "$(echo "$out" | grep -c 'RESUMED: true')" = 1 ] && ok "R  $l" || bad "R $l ($(echo "$out" | grep 'RESUMED\|VERSION' | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
r_a "FerroTLS client resumes with an ssl_server2 ticket (TLS 1.2)" "FERRO_TLS12_ONLY=1" "$T12"
r_a "FerroTLS client resumes with an ssl_server2 ticket (TLS 1.3)" "FERRO_NO_TLS12=1" "$T13"
r_c() { # ssl_client2 reconnect=1 against a FerroTLS server that issues tickets
  l=$1; cargs=$2; proto=$3; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  FERRO_TICKETS=1 FERRO_ACCEPTS=2 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$(timeout 12 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test reconnect=1 $cargs 2>&1)
  echo "$out" | grep -qi "session was resumed\|Session resumed\|reconnect.*ok\|resumed" && ok "R  $l" || bad "R $l ($(echo "$out" | grep -i 'resum\|reconnect\|failed' | head -3 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
r_c "ssl_client2 reconnect=1 resumes with a FerroTLS ticket (TLS 1.2)" "$T12" TLSv1.2
r_c "ssl_client2 reconnect=1 resumes with a FerroTLS ticket (TLS 1.3)" "$T13" TLSv1.3

# N: negative controls, the checks above must be able to fail
np
timeout 10 "$MBED/ssl_server2" server_port=$port crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" $T13 >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
out=$(FERRO_TLS12_ONLY=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'HANDSHAKE OK' && bad "N  a TLS 1.2-only client reached a TLS 1.3-only server" || ok "N  TLS 1.2-only client vs TLS 1.3-only server -> refused"
np
timeout 10 "$MBED/ssl_server2" server_port=$port crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" $T13 >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
out=$(timeout 8 $B client-verify 127.0.0.1:$port "$F/rsa-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'HANDSHAKE OK' && bad "N  FerroTLS accepted a certificate from the wrong root" || ok "N  FerroTLS client with the wrong root -> refused"
np
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
FERRO_CLIENT_CA="$F/ec256-root.pem" FERRO_CLIENT_REQUIRED=1 timeout 10 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(timeout 8 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test $T13 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'Read from server' && bad "N  a client without a certificate was served" || ok "N  required client certificate missing -> ssl_client2 refused"
np
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
FERRO_NO_TLS12=1 timeout 10 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(timeout 8 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test $T12 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'Read from server' && bad "N  TLS 1.2-only ssl_client2 reached a TLS 1.3-only FerroTLS server" || ok "N  TLS 1.2-only ssl_client2 vs TLS 1.3-only FerroTLS server -> refused"

# P: external PSK (TLS 1.3), no certificates involved on the FerroTLS side. Mbed TLS sends a PSK-only ClientHello without
# signature_algorithms (allowed by RFC 8446 section 4.2.3; FerroTLS refused it before Step 139).
H=$(python3 -c "print('0123456789abcdef'*4)"); WRONG=$(python3 -c "print('fedcba9876543210'*4)")
p_a() { # FerroTLS client -> ssl_server2. label, FERRO_PSK_KE value (or X), mbed kex modes, expected KE flag
  l=$1; ke=$2; modes=$3; want=$4; np
  timeout 12 "$MBED/ssl_server2" server_port=$port min_version=tls13 max_version=tls13 psk=$H psk_identity=Client_identity tls13_kex_modes=$modes >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
  out=$(FERRO_PSK_MSG='GET / HTTP/1.0\r\n\r\n' FERRO_PSK_KE=$ke FERRO_PSK="Client_identity:$H:sha256" timeout 8 $BP client 127.0.0.1:$port 2>&1)
  echo "$out" | grep -q 'HANDSHAKE OK' && echo "$out" | grep -q 'PSK: Some(true)' && echo "$out" | grep -q "KE: Some($want)" && echo "$out" | grep -q 'Mbed TLS Test Server\|HTTP/1.0 200' \
    && ok "P  $l" || bad "P $l ($(echo "$out" | head -3 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
p_a "FerroTLS client PSK (psk_dhe_ke) -> ssl_server2" X psk_ephemeral false
p_a "FerroTLS client PSK (psk_ke, no key exchange) -> ssl_server2" only psk true
p_c() { # ssl_client2 -> FerroTLS PSK server
  l=$1; modes=$2; want=$3; kemode=$4; np
  FERRO_PSK_KE=$kemode FERRO_PSK="Client_identity:$H:sha256" timeout 10 $BP server 127.0.0.1:$port >"$D/f.out" 2>&1 & sp=$!; sleep 1
  out=$(timeout 8 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port min_version=tls13 max_version=tls13 psk=$H psk_identity=Client_identity tls13_kex_modes=$modes 2>&1); sleep 0.3
  echo "$out" | grep -q 'Protocol is TLSv1.3' && echo "$out" | grep -q 'Read from server' && grep -q "KE: Some($want)" "$D/f.out" && grep -q 'PSK: Some("Client_identity")' "$D/f.out" \
    && ok "P  $l" || bad "P $l ($(echo "$out" | grep -i 'failed\|error' | head -2 | tr '\n' ' ') | $(head -3 "$D/f.out" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
p_c "ssl_client2 PSK (psk_ephemeral) -> FerroTLS server" psk_ephemeral false X
p_c "ssl_client2 PSK (psk only, no key exchange; the ClientHello has no supported_groups and no key_share) -> FerroTLS server" psk true only
np
timeout 10 "$MBED/ssl_server2" server_port=$port min_version=tls13 max_version=tls13 psk=$WRONG psk_identity=Client_identity tls13_kex_modes=psk_ephemeral >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
out=$(FERRO_PSK_MSG='GET / HTTP/1.0\r\n\r\n' FERRO_PSK="Client_identity:$H:sha256" timeout 8 $BP client 127.0.0.1:$port 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'HANDSHAKE OK' && bad "N  a wrong PSK secret was accepted by ssl_server2" || ok "N  FerroTLS client with the wrong PSK secret -> refused"
np
FERRO_PSK="Client_identity:$H:sha256" timeout 10 $BP server 127.0.0.1:$port >"$D/f.out" 2>&1 & sp=$!; sleep 1
out=$(timeout 8 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port min_version=tls13 max_version=tls13 psk=$WRONG psk_identity=Client_identity tls13_kex_modes=psk_ephemeral 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'Read from server' && bad "N  a wrong PSK secret was accepted by FerroTLS" || ok "N  ssl_client2 with the wrong PSK secret -> refused by FerroTLS"

# L: ALPN and HelloRetryRequest
np
timeout 10 "$MBED/ssl_server2" server_port=$port crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" alpn=http/1.1 >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
out=$(FERRO_ALPN=h2,http/1.1 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'ALPN: http/1.1' && ok "L  ALPN: FerroTLS offers h2,http/1.1, ssl_server2 speaks http/1.1 -> http/1.1" || bad "L ALPN a ($out)"
np
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
FERRO_ALPN=h2,http/1.1 timeout 10 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(timeout 8 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test alpn=h2 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'Application Layer Protocol is h2' && ok "L  ALPN: ssl_client2 offers h2, FerroTLS server speaks h2,http/1.1 -> h2" || bad "L ALPN b ($(echo "$out" | grep -i 'alpn\|failed' | head -2 | tr '\n' ' '))"
np
timeout 10 "$MBED/ssl_server2" server_port=$port min_version=tls13 max_version=tls13 crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" groups=secp256r1 debug_level=3 >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
out=$(FERRO_GROUPS=x25519,p256 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1); sleep 0.3; kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'HANDSHAKE OK' && grep -qi 'HelloRetryRequest' "$D/s.out" && ok "L  HelloRetryRequest: FerroTLS key share x25519, ssl_server2 only secp256r1 -> retried" || bad "L HRR a ($out)"
np
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
FERRO_GROUPS=p256 timeout 10 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(timeout 8 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test min_version=tls13 max_version=tls13 groups=x25519,secp256r1 debug_level=3 2>&1); kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo "$out" | grep -q 'received HelloRetryRequest' && echo "$out" | grep -q 'Read from server' && ok "L  HelloRetryRequest: ssl_client2 key share x25519, FerroTLS server only p256 -> retried" || bad "L HRR b ($(echo "$out" | grep -i 'failed' | head -2 | tr '\n' ' '))"

# D: DTLS 1.2 (Mbed TLS has no DTLS 1.3), both directions
np
timeout 25 "$MBED/ssl_server2" dtls=1 server_port=$port crt_file="$D/ec256-chain.pem" key_file="$F/ec256-leaf.key.pem" >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
out=$(timeout 20 $B12 client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 0.3
echo "$out" | grep -q 'Mbed TLS Test Server' && echo "$out" | grep -q 'HANDSHAKE OK' && ok "D  DTLS 1.2 FerroTLS client -> ssl_server2 dtls=1 (cookie round included)" || bad "D1 ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np
timeout 25 $B12 server $port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>"$D/f.err" & sp=$!; sleep 1
out=$(timeout 15 "$MBED/ssl_client2" dtls=1 server_addr=127.0.0.1 server_port=$port ca_file="$F/ec256-root.pem" server_name=ferro.test 2>&1)
echo "$out" | grep -q 'Protocol is DTLSv1.2' && echo "$out" | grep -q 'Verifying peer X.509 certificate... ok' && echo "$out" | grep -q 'Read from server' && ok "D  DTLS 1.2 ssl_client2 dtls=1 -> FerroTLS server" || bad "D2 ($(echo "$out" | grep -i 'failed\|error' | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

rm -rf "$D"; [ $fail = 0 ] && echo "ALL PASS" || { echo "FAILURES"; exit 1; }
