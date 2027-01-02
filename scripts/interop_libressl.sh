#!/bin/sh
# Interop of FerroTLS against LibreSSL (its `openssl` s_server / s_client). Run from the crate root.
#   LIBRESSL=/path/to/libressl/build/apps/openssl/openssl  sh scripts/interop_libressl.sh
# Build LibreSSL: git clone https://github.com/libressl/portable src; cd src; LIBRESSL_GIT_OPTIONS="--depth 1" ./update.sh;
#                 mkdir ../build; cd ../build; cmake ../src -DCMAKE_BUILD_TYPE=Release -DLIBRESSL_TESTS=OFF; make -j
set -u
LS=${LIBRESSL:-}; [ -x "$LS" ] || { echo "set LIBRESSL to the libressl openssl binary"; exit 2; }
"$LS" version 2>&1 | grep -q LibreSSL || { echo "$LS is not LibreSSL"; exit 2; }
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
for k in ec256 ec384 rsa; do cat "$F/$k-leaf.pem" "$F/$k-int.pem" > "$D/$k-chain.pem"; done
cat "$F/cl-ec256.pem" "$F/ec256-int.pem" > "$D/cl-chain.pem"
cat "$F/ec256-root.pem" "$F/ec256-int.pem" > "$D/ca-bundle.pem"
port=48100; np() { port=$((port+1)); }
L() { "$LS" "$@" 2>&1; }   # libressl complains about its missing openssl.cnf on stderr; the checks below grep the output

# A: FerroTLS client -> LibreSSL s_server. label, ferro env, s_server args, cert kind, expected ssl version word
a() {
  l=$1; env=$2; sargs=$3; k=$4; ver=$5; np
  timeout 12 "$LS" s_server -accept $port -cert "$D/$k-chain.pem" -key "$F/$k-leaf.key.pem" -CAfile "$F/$k-int.pem" $sargs -www -quiet </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
  out=$(env $env timeout 8 $B client-verify 127.0.0.1:$port "$F/$k-root.pem" ferro.test 2>&1)
  echo "$out" | grep -q 'HANDSHAKE OK' && ok "A  $l" || bad "A $l ($(echo "$out" | tail -2 | tr '\n' ' ') | $(tail -2 "$D/s.out" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
# LibreSSL has no extended_master_secret, which FerroTLS requires for TLS 1.2 (RFC 7627, no opt-out): the handshake must be REFUSED with alert 40, so TLS 1.2 is checked as a refusal
r12() {
  l=$1; k=$2; np
  timeout 12 "$LS" s_server -accept $port -tls1_2 -cert "$D/$k-chain.pem" -key "$F/$k-leaf.key.pem" -CAfile "$F/$k-int.pem" -www -quiet </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
  out=$(FERRO_TLS12_ONLY=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/$k-root.pem" ferro.test 2>&1)
  echo "$out" | grep -q 'lacks extended_master_secret.*alert 40' && ok "A  TLS 1.2 $l: refused, the server has no extended_master_secret [expected]" || bad "A 12 $l ($(echo "$out" | tail -2 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
r12 "ECDSA P-256" ec256
r12 "RSA" rsa
a "TLS 1.3 ECDSA P-256"  "FERRO_NO_TLS12=1"   "-tls1_3" ec256 1.3
a "TLS 1.3 RSA-PSS"      "FERRO_NO_TLS12=1"   "-tls1_3" rsa 1.3
a "TLS 1.3 ECDSA P-384"  "FERRO_NO_TLS12=1"   "-tls1_3" ec384 1.3
a "TLS 1.3 group secp256r1" "FERRO_GROUPS=p256" "-tls1_3 -groups P-256" ec256 1.3
a "TLS 1.3 group x25519"    "FERRO_GROUPS=x25519" "-tls1_3 -groups X25519" ec256 1.3
a "default client vs LibreSSL default server" "X=1" "" ec256 1.3
a "ALPN h2 (client offers h2,http/1.1)" "FERRO_NO_TLS12=1 FERRO_ALPN=h2,http/1.1" "-tls1_3 -alpn h2" ec256 1.3

# C: LibreSSL s_client -> FerroTLS server. label, s_client args, ferro env, expected "Protocol version" word
c() {
  l=$1; cargs=$2; env=$3; ver=$4; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  env $env timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$( (echo hello; sleep 1) | timeout 8 "$LS" s_client -connect 127.0.0.1:$port -CAfile "$F/ec256-root.pem" -verify_return_error $cargs 2>&1)
  echo "$out" | grep -q "Verify return code: 0" && echo "$out" | grep -qE "(Protocol|New, TLSv).*$ver" && grep -q 'HANDSHAKE OK' "$D/f.err" \
    && ok "C  $l" || bad "C $l ($(echo "$out" | grep -iE 'error|alert|Verify return|Protocol|New,' | head -3 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
c "TLS 1.3" "-tls1_3" "X=1" "1.3"
c "TLS 1.3 group secp256r1" "-tls1_3 -groups P-256" "X=1" "1.3"
c "TLS 1.3 group x25519" "-tls1_3 -groups X25519" "X=1" "1.3"
c "ALPN h2" "-tls1_3 -alpn h2" "FERRO_ALPN=h2,http/1.1" "1.3"

# the other direction of the TLS 1.2 limit: a LibreSSL TLS 1.2 client has no extended_master_secret, the FerroTLS server must refuse it (alert 40)
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_TLS12_ONLY=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (echo hello; sleep 1) | timeout 8 "$LS" s_client -connect 127.0.0.1:$port -tls1_2 -CAfile "$F/ec256-root.pem" 2>&1)
echo "$out" | grep -qi 'sslv3 alert handshake failure' && grep -q 'client lacks extended_master_secret.*alert 40' "$D/f.err" && ok "C  TLS 1.2 client without extended_master_secret refused by the FerroTLS server [expected]" || bad "C 12 refusal ($(echo "$out" | grep -iE 'alert|error' | head -2 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# M: client certificates, TLS 1.3, both directions, with negative controls
np; timeout 12 "$LS" s_server -accept $port -tls1_3 -cert "$D/ec256-chain.pem" -key "$F/ec256-leaf.key.pem" -CAfile "$D/ca-bundle.pem" -Verify 3 -verify_return_error -www -quiet </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_NO_TLS12=1 FERRO_CLIENT_CERT="$D/cl-chain.pem" FERRO_CLIENT_KEY="$F/cl-ec256.key.pem" timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'HANDSHAKE OK' && ok "M  FerroTLS client certificate accepted by LibreSSL (-Verify)" || bad "M ferro->libressl ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; timeout 12 "$LS" s_server -accept $port -tls1_3 -cert "$D/ec256-chain.pem" -key "$F/ec256-leaf.key.pem" -CAfile "$D/ca-bundle.pem" -Verify 3 -verify_return_error -www -quiet </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_NO_TLS12=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test drain 2>&1)
echo "$out" | grep -q 'READ FAILED\|FAILED' && ! echo "$out" | grep -q 'drained' && ok "M  FerroTLS without a certificate: LibreSSL (-Verify) ends the connection [negative control]" || bad "M neg1 ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_CLIENT_REQUIRED=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (echo hello; sleep 1) | timeout 8 "$LS" s_client -connect 127.0.0.1:$port -tls1_3 -CAfile "$F/ec256-root.pem" -cert "$D/cl-chain.pem" -key "$F/cl-ec256.key.pem" 2>&1)
echo "$out" | grep -q 'Verify return code: 0' && grep -qE 'CLIENT CERTS: [12]' "$D/f.err" && ok "M  LibreSSL client certificate accepted by the FerroTLS server (required)" || bad "M libressl->ferro ($(tail -3 "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_CLIENT_REQUIRED=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
(echo hello; sleep 1) | timeout 8 "$LS" s_client -connect 127.0.0.1:$port -tls1_3 -CAfile "$F/ec256-root.pem" >/dev/null 2>&1; sleep 0.5
! grep -q 'HANDSHAKE OK' "$D/f.err" && ! grep -qE 'CLIENT CERTS: [12]' "$D/f.err" && ok "M  LibreSSL without a certificate: FerroTLS server (required) does not complete [negative control]" || bad "M neg2 ($(tail -3 "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# With the opt-in (FERRO_ALLOW_NO_EMS=1 -> allow_no_extended_master_secret) TLS 1.2 works against LibreSSL, with the legacy master secret
a "TLS 1.2 ECDSA P-256, opt-in legacy master secret" "FERRO_TLS12_ONLY=1 FERRO_ALLOW_NO_EMS=1" "-tls1_2" ec256 1.2
a "TLS 1.2 ECDSA P-384, opt-in legacy master secret" "FERRO_TLS12_ONLY=1 FERRO_ALLOW_NO_EMS=1" "-tls1_2" ec384 1.2
a "TLS 1.2 RSA, opt-in legacy master secret"         "FERRO_TLS12_ONLY=1 FERRO_ALLOW_NO_EMS=1" "-tls1_2" rsa 1.2
a "default client with the opt-in, LibreSSL server speaking only 1.2 -> 1.2" "FERRO_ALLOW_NO_EMS=1" "-tls1_2" ec256 1.2
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_ALLOW_NO_EMS=1 FERRO_TLS12_ONLY=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (echo hello; sleep 1) | timeout 8 "$LS" s_client -connect 127.0.0.1:$port -tls1_2 -CAfile "$F/ec256-root.pem" -verify_return_error 2>&1)
echo "$out" | grep -q 'Verify return code: 0' && echo "$out" | grep -q '^hello' && grep -q 'HANDSHAKE OK' "$D/f.err" && ok "C  TLS 1.2, opt-in legacy master secret (LibreSSL client -> FerroTLS server, echo)" || bad "C 12 opt-in ($(echo "$out" | grep -iE 'alert|error' | head -2 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
# no ticket and no resumption for such a connection: the server has tickets on, LibreSSL asks to resume (-reconnect), every connection must be a full handshake
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_ALLOW_NO_EMS=1 FERRO_TLS12_ONLY=1 FERRO_TICKETS=1 FERRO_ACCEPTS=3 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (echo hello; sleep 1) | timeout 10 "$LS" s_client -connect 127.0.0.1:$port -tls1_2 -CAfile "$F/ec256-root.pem" -reconnect 2>&1)
n=$(echo "$out" | grep -c '^Reused'); f=$(echo "$out" | grep -c '^New')
[ "$n" = 0 ] && [ "$f" -ge 1 ] && ok "C  no ticket and no resumption after a legacy-master-secret handshake (Reused=$n, New=$f)" || bad "C no-resume (Reused=$n New=$f)"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
# FerroTLS client with tickets and the opt-in: the second connection must NOT be resumed (no ticket was kept)
np; timeout 20 "$LS" s_server -accept $port -tls1_2 -cert "$D/ec256-chain.pem" -key "$F/ec256-leaf.key.pem" -CAfile "$F/ec256-int.pem" -www -quiet </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_TLS12_ONLY=1 FERRO_ALLOW_NO_EMS=1 FERRO_RESUME=1 timeout 12 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'HANDSHAKE OK' && ! echo "$out" | grep -q 'RESUMED: true' && ok "A  FerroTLS client with FERRO_RESUME and the opt-in: handshake ok, nothing resumed after a legacy-master-secret handshake" || bad "A resume ($(echo "$out" | tail -3 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# DTLS 1.2: the same extended_master_secret refusal, over UDP, both directions
cargo build --offline --release --example dtls_interop >/dev/null 2>&1 || { echo "dtls_interop build failed"; exit 1; }
B12=target/release/examples/dtls_interop
np; (sleep 3; echo "pong from libressl"; sleep 2) | timeout 10 "$LS" s_server -dtls1_2 -accept $port -cert "$D/ec256-chain.pem" -key "$F/ec256-leaf.key.pem" -CAfile "$F/ec256-int.pem" >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(timeout 8 $B12 client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'HANDSHAKE FAILED.*lacks extended_master_secret' && ok "D  DTLS 1.2 FerroTLS client -> LibreSSL: refused, no extended_master_secret [expected]" || bad "D client ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; timeout 10 $B12 server $port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1 & sp=$!; sleep 1
out=$( (sleep 1; echo "hello from libressl"; sleep 2) | timeout 8 "$LS" s_client -dtls1_2 -connect 127.0.0.1:$port -CAfile "$F/ec256-root.pem" 2>&1)
echo "$out" | grep -q 'sslv3 alert handshake failure' && ok "D  DTLS 1.2 LibreSSL client -> FerroTLS server: refused with alert 40 [expected]" || bad "D server ($(echo "$out" | grep -iE 'alert|error' | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# DTLS 1.2 with the opt-in: both directions work with the legacy master secret
np; (sleep 3; echo "pong from libressl"; sleep 2) | timeout 12 "$LS" s_server -dtls1_2 -accept $port -cert "$D/ec256-chain.pem" -key "$F/ec256-leaf.key.pem" -CAfile "$F/ec256-int.pem" >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_ALLOW_NO_EMS=1 timeout 10 $B12 client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'pong from libressl' && ok "D  DTLS 1.2 FerroTLS client (opt-in) -> LibreSSL: data both ways" || bad "D opt-in client ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; FERRO_ALLOW_NO_EMS=1 timeout 10 $B12 server $port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1 & sp=$!; sleep 1
out=$( (sleep 1; echo "hello from libressl"; sleep 2) | timeout 8 "$LS" s_client -dtls1_2 -connect 127.0.0.1:$port -CAfile "$F/ec256-root.pem" 2>&1)
echo "$out" | grep -q '^hello from libressl' && echo "$out" | grep -q 'Verify return code: 0' && ok "D  DTLS 1.2 LibreSSL client -> FerroTLS server (opt-in): echo, certificate verified" || bad "D opt-in server ($(echo "$out" | grep -iE 'alert|error|hello' | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# R: resumption cannot be tested against LibreSSL 4.4: its TLS 1.3 does not resume even with ITSELF (reference measured below), and TLS 1.2 is refused (no extended_master_secret)
np; timeout 14 "$LS" s_server -accept $port -tls1_3 -cert "$D/ec256-chain.pem" -key "$F/ec256-leaf.key.pem" -CAfile "$F/ec256-int.pem" -www -quiet </dev/null >"$D/s.out" 2>&1 & sp=$!; sleep 1
n=$( (echo hello; sleep 1) | timeout 10 "$LS" s_client -connect 127.0.0.1:$port -tls1_3 -CAfile "$F/ec256-root.pem" -reconnect 2>&1 | grep -c '^Reused')
kill $sp 2>/dev/null; wait $sp 2>/dev/null
[ "$n" = 0 ] && echo "NOTE  R  LibreSSL s_client -reconnect against LibreSSL s_server, TLS 1.3: 0 resumed connections, so TLS 1.3 resumption is not testable with this peer (not counted)" || echo "NOTE  R  LibreSSL now resumes TLS 1.3 ($n): add resumption checks (not counted)"

[ -n "${KEEP:-}" ] || rm -rf "$D"
[ $fail = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; exit 1; }
