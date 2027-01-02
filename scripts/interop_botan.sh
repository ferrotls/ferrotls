#!/bin/sh
# Interop of FerroTLS against Botan (botan tls_server / tls_client). Run from the crate root.
#   BOTAN=/path/to/botan-build-dir  sh scripts/interop_botan.sh      (the directory holding the `botan` binary and libbotan-3.so)
# Build Botan: git clone https://github.com/randombit/botan; python3 configure.py; make -j cli
set -u
BOTAN=${BOTAN:-}; [ -x "$BOTAN/botan" ] || { echo "set BOTAN to the directory holding the botan binary"; exit 2; }
export LD_LIBRARY_PATH="$BOTAN${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; BO="$BOTAN/botan"
cargo build --offline --release --example interop --example dtls_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; B12=target/release/examples/dtls_interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
for k in ec256 ec384 rsa; do cat "$F/$k-leaf.pem" "$F/$k-int.pem" > "$D/$k-chain.pem"; done
cat "$F/cl-ec256.pem" "$F/ec256-int.pem" > "$D/cl-chain.pem"
# the CA list of a certificate request holds root and intermediate: botan's CLI only offers a certificate whose DIRECT issuer is in the list
cat "$F/ec256-root.pem" "$F/ec256-int.pem" > "$D/ca-bundle.pem"
port=47800; np() { port=$((port+1)); }
# Botan policies (text policy files): version, cipher, groups
pol() { name=$1; shift; printf '%s\n' "$@" > "$D/$name.pol"; }
pol t12 "allow_tls12 = true" "allow_tls13 = false"
pol t13 "allow_tls12 = false" "allow_tls13 = true"
pol t12_a128 "allow_tls12 = true" "allow_tls13 = false" "ciphers = AES-128/GCM"
pol t12_a256 "allow_tls12 = true" "allow_tls13 = false" "ciphers = AES-256/GCM"
pol t12_chacha "allow_tls12 = true" "allow_tls13 = false" "ciphers = ChaCha20Poly1305"
pol t13_a128 "allow_tls12 = false" "allow_tls13 = true" "ciphers = AES-128/GCM"
pol t13_a256 "allow_tls12 = false" "allow_tls13 = true" "ciphers = AES-256/GCM"
pol t13_chacha "allow_tls12 = false" "allow_tls13 = true" "ciphers = ChaCha20Poly1305"
pol t13_p256 "allow_tls12 = false" "allow_tls13 = true" "key_exchange_groups = secp256r1"
pol t13_x25519 "allow_tls12 = false" "allow_tls13 = true" "key_exchange_groups = x25519"
pol t12_p384 "allow_tls12 = true" "allow_tls13 = false" "key_exchange_groups = secp384r1"
pol both "allow_tls12 = true" "allow_tls13 = true"

# A: FerroTLS client -> botan tls_server. label, ferro env, policy, cert kind, expected "TLS v1.x"
a() {
  l=$1; env=$2; p=$3; k=$4; ver=$5; np
  timeout 12 "$BO" tls_server "$D/$k-chain.pem" "$F/$k-leaf.key.pem" --port=$port --policy="$D/$p.pol" >"$D/s.out" 2>&1 & sp=$!; sleep 1
  out=$(env $env timeout 8 $B client-verify 127.0.0.1:$port "$F/$k-root.pem" ferro.test drain 2>&1); sleep 0.3
  echo "$out" | grep -q 'HANDSHAKE OK' && grep -q "Handshake complete, TLS $ver" "$D/s.out" \
    && ok "A  $l" || bad "A $l ($(echo "$out" | tail -2 | tr '\n' ' ') | $(grep -i 'alert\|error\|fail' "$D/s.out" | head -2 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
a "TLS 1.2 ECDSA P-256 + AES-128-GCM" "FERRO_TLS12_ONLY=1" t12_a128 ec256 v1.2
a "TLS 1.2 ECDSA P-256 + AES-256-GCM" "FERRO_TLS12_ONLY=1" t12_a256 ec256 v1.2
a "TLS 1.2 ECDSA P-256 + ChaCha20"    "FERRO_TLS12_ONLY=1" t12_chacha ec256 v1.2
a "TLS 1.2 ECDSA P-384 certificate"   "FERRO_TLS12_ONLY=1" t12 ec384 v1.2
a "TLS 1.2 RSA certificate"           "FERRO_TLS12_ONLY=1" t12 rsa v1.2
a "TLS 1.2 group secp384r1"           "FERRO_TLS12_ONLY=1" t12_p384 ec256 v1.2
a "TLS 1.3 AES-128-GCM"               "FERRO_SUITES=aes128" t13_a128 ec256 v1.3
a "TLS 1.3 AES-256-GCM"               "FERRO_SUITES=aes256" t13_a256 ec256 v1.3
a "TLS 1.3 ChaCha20"                  "FERRO_SUITES=chacha" t13_chacha ec256 v1.3
a "TLS 1.3 RSA-PSS certificate"       "FERRO_NO_TLS12=1" t13 rsa v1.3
a "TLS 1.3 P-384 certificate"         "FERRO_NO_TLS12=1" t13 ec384 v1.3
a "TLS 1.3 group secp256r1"           "FERRO_GROUPS=p256" t13_p256 ec256 v1.3
a "TLS 1.3 group x25519"              "FERRO_GROUPS=x25519" t13_x25519 ec256 v1.3
a "default client vs 1.2-only server -> 1.2" "X=1" t12 ec256 v1.2
a "default client vs 1.3-only server -> 1.3" "X=1" t13 ec256 v1.3
a "default client vs 1.2+1.3 server -> 1.3"  "X=1" both ec256 v1.3

# C: botan tls_client -> FerroTLS server. label, policy, ferro env, cert kind, expected "TLS v1.x"
c() {
  l=$1; p=$2; env=$3; k=$4; ver=$5; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  env $env timeout 12 $B server 127.0.0.1:$port "$D/$k-chain.pem" "$F/$k-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$(echo hello | timeout 10 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/$p.pol" --trusted-cas="$F/$k-root.pem" --skip-hostname-check 2>&1)
  echo "$out" | grep -q "Handshake complete, TLS $ver" && echo "$out" | grep -q 'Certificate validation status: Verified' \
    && ok "C  $l" || bad "C $l ($(echo "$out" | grep -i 'alert\|error\|fail\|Handshake' | head -3 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
c "TLS 1.2 ECDSA P-256"        t12 "X=1" ec256 v1.2
c "TLS 1.2 ECDSA P-384"        t12 "X=1" ec384 v1.2
c "TLS 1.2 RSA"                t12 "X=1" rsa v1.2
c "TLS 1.2 AES-256-GCM"        t12_a256 "X=1" ec256 v1.2
c "TLS 1.2 ChaCha20"           t12_chacha "X=1" ec256 v1.2
c "TLS 1.3 ECDSA P-256"        t13 "X=1" ec256 v1.3
c "TLS 1.3 RSA-PSS"            t13 "X=1" rsa v1.3
c "TLS 1.3 AES-128-GCM"        t13_a128 "X=1" ec256 v1.3
c "TLS 1.3 ChaCha20"           t13_chacha "X=1" ec256 v1.3
c "TLS 1.3 group secp256r1"    t13_p256 "X=1" ec256 v1.3
c "default client (1.2+1.3) -> 1.3" both "X=1" ec256 v1.3

# M: botan client certificate -> FerroTLS server that requires one
m_c() {
  l=$1; p=$2; ver=$3; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_CLIENT_REQUIRED=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$(echo hello | timeout 10 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/$p.pol" --trusted-cas="$F/ec256-root.pem" --skip-hostname-check --client-cert="$D/cl-chain.pem" --client-cert-key="$F/cl-ec256.key.pem" 2>&1)
  echo "$out" | grep -q "Handshake complete, TLS $ver" && grep -qE 'CLIENT CERTS: [12]' "$D/f.err" \
    && ok "M  $l" || bad "M $l ($(echo "$out" | grep -i 'alert\|error\|fail' | head -2 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
m_c "botan client certificate -> FerroTLS server, required (TLS 1.2)" t12 v1.2
m_c "botan client certificate -> FerroTLS server, required (TLS 1.3)" t13 v1.3
# a required client certificate that is not sent must fail (judged by the FerroTLS server: botan's TLS 1.3 client prints "Handshake complete" before the server's alert)
for pv in t12 t13; do
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_CLIENT_REQUIRED=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
echo hello | timeout 10 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/$pv.pol" --trusted-cas="$F/ec256-root.pem" --skip-hostname-check >/dev/null 2>&1; sleep 0.5
grep -q 'ACCEPT FAILED: protocol error: a client certificate is required' "$D/f.err" && ok "M  missing required client certificate fails on the server ($pv, negative control)" || bad "M2 missing client certificate not refused ($pv: $(tail -2 "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
done

# R: resumption: botan client with a sqlite session database (Botan must be configured with --with-sqlite3) connects twice to a FerroTLS server that
# issues tickets; the FerroTLS server reports RESUMED for each connection. stdin stays open for a moment so the TLS 1.3 ticket (sent after the
# handshake) is read before the client exits.
r_c() {
  l=$1; p=$2; np; rm -f "$D/sess.db"
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  FERRO_TICKETS=1 FERRO_ACCEPTS=2 timeout 30 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  for i in 1 2; do (echo hello; sleep 1.5) | timeout 10 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/$p.pol" --trusted-cas="$F/ec256-root.pem" --skip-hostname-check --session-db="$D/sess.db" --session-db-pass=pw >"$D/c$i.out" 2>&1; done
  sleep 1
  [ "$(grep -c 'RESUMED: false' "$D/f.err")" = 1 ] && [ "$(grep -c 'RESUMED: true' "$D/f.err")" = 1 ] && ok "R  $l" || bad "R $l ($(grep 'RESUMED' "$D/f.err" | tr '\n' ' ') | $(grep -i 'sqlite\|session db' "$D/c1.out" | head -1))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
r_c "botan client resumes with a FerroTLS ticket (TLS 1.2)" t12
r_c "botan client resumes with a FerroTLS ticket (TLS 1.3)" t13

# N: negative controls
np; timeout 12 "$BO" tls_server "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" --port=$port --policy="$D/t13.pol" >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(timeout 8 $B client-verify 127.0.0.1:$port "$F/rsa-root.pem" ferro.test drain 2>&1)
echo "$out" | grep -q 'HANDSHAKE OK' && bad "N1 FerroTLS client accepted a certificate from the wrong CA" || ok "N  FerroTLS client rejects an untrusted Botan server"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; env X=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(echo hello | timeout 10 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/t13.pol" --trusted-cas="$F/rsa-root.pem" --skip-hostname-check 2>&1)
echo "$out" | grep -q 'Certificate validation status: Verified' && bad "N2 botan client accepted a certificate from the wrong CA" || ok "N  botan client rejects an untrusted FerroTLS server"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
# host names (the certificate has DNS ferro.test, *.wild.ferro.test and IP 127.0.0.1; /etc/hosts maps ferro.test and wrong.test to 127.0.0.1)
if grep -q wrong.test /etc/hosts 2>/dev/null; then
for h in ferro.test wrong.test; do
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; env X=1 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(echo hello | timeout 10 "$BO" tls_client $h --port=$port --policy="$D/t13.pol" --trusted-cas="$F/ec256-root.pem" 2>&1)
if [ $h = ferro.test ]; then
  echo "$out" | grep -q 'Certificate validation status: Verified' && ok "N  botan client accepts the matching host name ferro.test" || bad "N3 botan client refused ferro.test ($(echo "$out" | head -3 | tr '\n' ' '))"
else
  echo "$out" | grep -q 'Certificate validation status: Verified' && bad "N4 botan client accepted wrong.test" || ok "N  botan client refuses a host name that is not in the certificate (wrong.test)"
fi
kill $sp 2>/dev/null; wait $sp 2>/dev/null
done
else echo "SKIP  host-name checks (add '127.0.0.1 ferro.test wrong.test' to /etc/hosts)"; fi

# P: external PSK (TLS 1.3), both directions; the FerroTLS side has no certificate in the client case
H=$(python3 -c "print('0123456789abcdef'*4)"); WRONG=$(python3 -c "print('fedcba9876543210'*4)")
cargo build --offline --release --example tls13_psk_interop >/dev/null 2>&1; BP=target/release/examples/tls13_psk_interop
np; timeout 10 "$BO" tls_server "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" --port=$port --policy="$D/t13.pol" --psk=$H --psk-identity=Client_identity >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_PSK_MSG='hello\n' FERRO_PSK="Client_identity:$H:sha256" timeout 8 $BP client 127.0.0.1:$port 2>&1); sleep 0.5
echo "$out" | grep -q 'HANDSHAKE OK' && echo "$out" | grep -q 'PSK: Some(true)' && grep -q 'utilized PSK identity: Client_identity' "$D/s.out" \
  && ok "P  FerroTLS client PSK -> botan tls_server" || bad "P a ($(echo "$out" | head -3 | tr '\n' ' ') | $(head -3 "$D/s.out" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; FERRO_PSK="Client_identity:$H:sha256" timeout 10 $BP server 127.0.0.1:$port >"$D/f.out" 2>&1 & sp=$!; sleep 1
out=$(echo hello | timeout 8 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/t13.pol" --psk=$H --psk-identity=Client_identity 2>&1); sleep 0.5
echo "$out" | grep -q 'Utilized PSK identity: Client_identity' && grep -q 'PSK: Some("Client_identity")' "$D/f.out" && grep -q 'GOT: hello' "$D/f.out" \
  && ok "P  botan tls_client PSK -> FerroTLS PSK server" || bad "P b ($(echo "$out" | grep -i 'alert\|error' | head -2 | tr '\n' ' ') | $(head -3 "$D/f.out" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; timeout 10 "$BO" tls_server "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" --port=$port --policy="$D/t13.pol" --psk=$WRONG --psk-identity=Client_identity >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_PSK_MSG='hello\n' FERRO_PSK="Client_identity:$H:sha256" timeout 8 $BP client 127.0.0.1:$port 2>&1)
echo "$out" | grep -q 'HANDSHAKE OK' && bad "N  a wrong PSK secret was accepted by botan" || ok "N  FerroTLS client with the wrong PSK secret -> refused by botan"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; FERRO_PSK="Client_identity:$H:sha256" timeout 10 $BP server 127.0.0.1:$port >"$D/f.out" 2>&1 & sp=$!; sleep 1
out=$(echo hello | timeout 8 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/t13.pol" --psk=$WRONG --psk-identity=Client_identity 2>&1)
grep -q 'GOT: hello' "$D/f.out" && bad "N  a wrong PSK secret was accepted by FerroTLS" || ok "N  botan client with the wrong PSK secret -> refused by FerroTLS"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# L: ALPN and group negotiation. (The HelloRetryRequest itself is not visible in botan's output: these two check that the handshake ends on the
# group only the server (resp. the client) has; scripts/interop_mbedtls.sh observes the retry in Mbed TLS's log.)
pol srv_p256 "allow_tls12 = false" "allow_tls13 = true" "key_exchange_groups = secp256r1"
pol cli_x_p "allow_tls12 = false" "allow_tls13 = true" "key_exchange_groups = x25519, secp256r1"
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_ALPN=h2,http/1.1 timeout 10 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >"$D/f.out" & sp=$!; up "$D/f.err"
out=$(echo hi | timeout 8 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/t13.pol" --trusted-cas="$F/ec256-root.pem" --skip-hostname-check --next-protocols=h2 2>&1)
echo "$out" | grep -q 'Server choose protocol: h2' && ok "L  ALPN: botan client offers h2, FerroTLS server speaks h2,http/1.1 -> h2" || bad "L ALPN ($(echo "$out" | grep -i 'protocol\|alert' | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; timeout 12 "$BO" tls_server "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" --port=$port --policy="$D/srv_p256.pol" >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(FERRO_GROUPS=x25519,p256 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 0.5
echo "$out" | grep -q 'HANDSHAKE OK' && grep -q 'Handshake complete, TLS v1.3' "$D/s.out" && ok "L  group: FerroTLS prefers x25519, botan server only secp256r1 -> handshake completes" || bad "L group a ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_GROUPS=p256 timeout 10 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$(echo hi | timeout 8 "$BO" tls_client 127.0.0.1 --port=$port --policy="$D/cli_x_p.pol" --trusted-cas="$F/ec256-root.pem" --skip-hostname-check 2>&1)
echo "$out" | grep -q 'Key exchange using secp256r1' && ok "L  group: botan offers x25519 and secp256r1, FerroTLS server only p256 -> secp256r1" || bad "L group b ($(echo "$out" | grep -i 'key exchange\|alert' | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# D: DTLS 1.2 (Botan has no DTLS 1.3), both directions
pol d12 "allow_dtls12 = true" "allow_tls12 = false" "allow_tls13 = false"
np; timeout 14 "$BO" tls_server "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" --port=$port --type=udp --policy="$D/d12.pol" >"$D/s.out" 2>&1 & sp=$!; sleep 1
out=$(timeout 10 $B12 client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 0.5
echo "$out" | grep -q 'HANDSHAKE OK' && grep -q 'Handshake complete, DTLS v1.2' "$D/s.out" && ok "D  DTLS 1.2 FerroTLS client -> botan tls_server --type=udp" || bad "D1 ($(echo "$out" | tail -2 | tr '\n' ' ') | $(head -3 "$D/s.out" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; timeout 14 $B12 server $port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>"$D/f.err" & sp=$!; sleep 1
out=$(echo hi | timeout 10 "$BO" tls_client 127.0.0.1 --port=$port --type=udp --policy="$D/d12.pol" --trusted-cas="$F/ec256-root.pem" --skip-hostname-check 2>&1); sleep 0.5
echo "$out" | grep -q 'Handshake complete, DTLS v1.2' && echo "$out" | grep -q 'Certificate validation status: Verified' && ok "D  DTLS 1.2 botan tls_client --type=udp -> FerroTLS server" || bad "D2 ($(echo "$out" | grep -i 'alert\|error' | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# H: FerroTLS client against a server written on Botan's C++ API (scripts/botan/botan_server.cpp), for what `botan tls_server` cannot do:
# request client certificates, issue tickets, choose ALPN, and log the handshake messages it saw (the HelloRetryRequest included).
# Needs Botan's headers (BOTAN/build/include/public) and a C++20 compiler; skipped otherwise.
if [ -d "$BOTAN/build/include/public" ] && command -v g++ >/dev/null 2>&1; then
  BS="$D/botan_server"
  g++ -std=c++20 -O1 -I "$BOTAN/build/include/public" -I "$BOTAN/build/include/external" scripts/botan/botan_server.cpp -L"$BOTAN" -lbotan-3 -o "$BS" 2>"$D/cxx.err" || { bad "H harness does not compile ($(head -3 "$D/cxx.err" | tr '\n' ' '))"; BS=; }
else BS=; echo "SKIP  H (no Botan headers or no g++)"; fi
if [ -n "$BS" ]; then
cat "$F/rsa-root.pem" > "$D/other-ca.pem"
h() { # label, server args, ferro env, client expectation regex (stdout), server-log expectation regex, server-log "must not" regex (or "-")
  l=$1; sargs=$2; cenv=$3; cwant=$4; swant=$5; snot=$6; np
  : > "$D/bs.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  timeout 20 "$BS" $port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" $sargs >/dev/null 2>"$D/bs.err" & sp=$!; up "$D/bs.err"
  out=$(env $cenv timeout 12 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 1
  if echo "$out" | grep -Eq "$cwant" && grep -Eq "$swant" "$D/bs.err" && { [ "$snot" = - ] || ! grep -Eq "$snot" "$D/bs.err"; }; then ok "H  $l"
  else bad "H $l ($(echo "$out" | tail -2 | tr '\n' ' ') | $(grep -E 'ERROR|ALERT|VERSION|CLIENT' "$D/bs.err" | head -3 | tr '\n' ' '))"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
CCERT="FERRO_CLIENT_CERT=$D/cl-chain.pem FERRO_CLIENT_KEY=$F/cl-ec256.key.pem"
h "client certificate, required (TLS 1.3)" "$D/ca-bundle.pem --tls13" "FERRO_NO_TLS12=1 $CCERT" 'HANDSHAKE OK' 'CLIENT SUBJECT: CN="leaf cl-ec256"' -
h "client certificate, required (TLS 1.2)" "$D/ca-bundle.pem --tls12" "FERRO_TLS12_ONLY=1 $CCERT" 'HANDSHAKE OK' 'CLIENT SUBJECT: CN="leaf cl-ec256"' -
h "no client certificate sent, one is required (TLS 1.3): the server refuses [negative control]" "$D/ca-bundle.pem --tls13" "FERRO_NO_TLS12=1" '.' 'ERROR: Policy requires client send a certificate' 'CLIENT SUBJECT'
h "no client certificate sent, one is required (TLS 1.2): the server refuses [negative control]" "$D/ca-bundle.pem --tls12" "FERRO_TLS12_ONLY=1" '.' 'ERROR: Policy requires client send a certificate' 'CLIENT SUBJECT'
h "client certificate from a CA the server does not trust (TLS 1.3): refused [negative control]" "$D/other-ca.pem --tls13" "FERRO_NO_TLS12=1 $CCERT" '.' 'ERROR: ' 'CLIENT SUBJECT'
h "client certificate from a CA the server does not trust (TLS 1.2): refused [negative control]" "$D/other-ca.pem --tls12" "FERRO_TLS12_ONLY=1 $CCERT" '.' 'ERROR: ' 'CLIENT SUBJECT'
h "ALPN: FerroTLS offers h2,http/1.1, botan chooses h2" "--tls13 --alpn=h2" "FERRO_NO_TLS12=1 FERRO_ALPN=h2,http/1.1" 'ALPN: h2' 'ALPN CHOSEN: h2' -
h "ALPN: botan speaks only h2, FerroTLS offers only http/1.1 -> no protocol chosen" "--tls13 --alpn=h2" "FERRO_NO_TLS12=1 FERRO_ALPN=http/1.1" 'HANDSHAKE OK' 'ALPN OFFERED: http/1.1' 'ALPN CHOSEN'
for v in 12 13; do
  : > "$D/bs.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  np; timeout 30 "$BS" $port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" --tickets --tls$v >/dev/null 2>"$D/bs.err" & sp=$!; up "$D/bs.err"
  ev=FERRO_NO_TLS12=1; [ $v = 12 ] && ev=FERRO_TLS12_ONLY=1
  out=$(env $ev FERRO_RESUME=1 timeout 14 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 1
  [ "$(echo "$out" | grep -c 'RESUMED: true')" = 1 ] && grep -q 'RESUMED: false' "$D/bs.err" && grep -q 'RESUMED: true' "$D/bs.err" && ok "H  FerroTLS client resumes with a botan ticket (TLS 1.$((v-10)))" || bad "H resume 1.$((v-10)) ($(echo "$out" | grep 'RESUMED' | tr '\n' ' ') | $(grep RESUMED "$D/bs.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
done
h "HelloRetryRequest observed: FerroTLS offers x25519 first, botan only has secp256r1" "--tls13 --groups=secp256r1" "FERRO_NO_TLS12=1 FERRO_GROUPS=x25519,p256" 'HANDSHAKE OK' 'HS: hello_retry_request' -
h "no HelloRetryRequest when the first group fits [negative control]" "--tls13 --groups=secp256r1" "FERRO_NO_TLS12=1 FERRO_GROUPS=p256,x25519" 'HANDSHAKE OK' 'VERSION: TLS v1.3' 'hello_retry_request'
fi

[ -n "${KEEP:-}" ] || rm -rf "$D"; [ $fail = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; exit 1; }
