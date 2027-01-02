#!/usr/bin/env bash
# Broad interop of FerroTLS with Go's crypto/tls (independent implementation), both directions. Dev-only.
# Needs a Go toolchain >= 1.24 (go.mod says 1.24 so that X25519MLKEM768 is on by default) in PATH (the negotiated group is not checked: ConnectionState.CurveID needs Go 1.25; see scripts/interop_go_mlkem.sh).
# Exit status 0 = all PASS. Not a conformance test: each line is one handshake plus an echo.
set -u
cd "$(dirname "$0")/.."
P=$PWD/tests/fixtures/pki; W=$(mktemp -d); trap 'rm -rf "$W"; kill $(jobs -p) 2>/dev/null' EXIT
cp scripts/go_matrix/* "$W"/
(cd "$W" && go build -o gomatrix .) || { echo "FAIL go build"; exit 1; }
cargo build --release --offline --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
B=$PWD/target/release/examples/interop; G=$W/gomatrix; fail=0; n=0
for k in ec256 ec384 rsa ed; do cat $P/$k-leaf.pem $P/$k-int.pem > $W/$k-chain.pem; cp $P/$k-leaf.key.pem $W/$k-key.pem; cat $P/$k-root.pem > $W/$k-root.pem; done
cat $P/cl-ec256.pem $P/ec256-int.pem > $W/cl-chain.pem; cp $P/cl-ec256.key.pem $W/cl-key.pem
cat $P/ec256-root.pem $P/ec256-int.pem > $W/ca.pem; cat $P/ec384-root.pem > $W/other-root.pem
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1  [$2]"; fail=1; }
port=47400; np() { port=$((port+1)); }
up() { i=0; while [ $i -lt 100 ]; do grep -q "listening" "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }

# A: FerroTLS client -> Go server.  a <label> <ferro env> <go env> <cert kind> <expected pattern in the Go server line> [accepts]
a() {
  local l=$1 fenv=$2 genv=$3 k=$4 pat=$5 acc=${6:-1}; np
  : > $W/s.out;
  env $genv GO_CHAIN=$W/$k-chain.pem GO_KEY=$W/$k-key.pem GO_ACCEPTS=$acc $G server 127.0.0.1:$port > $W/s.out 2>&1 & local sp=$!
  up $W/s.out || { bad "A $l" "go server did not start: $(head -2 $W/s.out)"; return; }
  out=$(env $fenv timeout 15 $B client-verify 127.0.0.1:$port $W/$k-root.pem ferro.test 2>&1); sleep 0.4
  if echo "$out" | grep -q 'HANDSHAKE OK' && grep -Eq "$pat" $W/s.out; then ok "A  $l"; else bad "A $l" "$(echo "$out" | tail -2 | tr '\n' ' ') | $(grep -v listening $W/s.out | head -2 | tr '\n' ' ')"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
# A-negative: the Ferro client must refuse (no HANDSHAKE OK) or the Go server must refuse.
an() {
  local l=$1 fenv=$2 genv=$3 k=$4 root=$5; np
  : > $W/s.out;
  env $genv GO_CHAIN=$W/$k-chain.pem GO_KEY=$W/$k-key.pem GO_ACCEPTS=1 $G server 127.0.0.1:$port > $W/s.out 2>&1 & local sp=$!
  up $W/s.out || { bad "A $l" "go server did not start"; return; }
  out=$(env $fenv timeout 15 $B client-verify 127.0.0.1:$port $root ferro.test 2>&1); sleep 0.4
  # in TLS 1.3 the client may finish before the server rejects its (missing) certificate, so the Go server's verdict counts too
  if ! echo "$out" | grep -q 'HANDSHAKE OK' || grep -q 'HANDSHAKE FAIL' $W/s.out; then ok "A  $l (refused as expected)"; else bad "A $l" "handshake succeeded but must fail"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
# C: Go client -> FerroTLS server.  c <label> <go env> <ferro env> <cert kind> <expected pattern in the Go client output> [accepts]
c() {
  local l=$1 genv=$2 fenv=$3 k=$4 pat=$5 acc=${6:-1}; np
  : > $W/f.out;
  env $fenv FERRO_ACCEPTS=$acc timeout 20 $B server 127.0.0.1:$port $W/$k-chain.pem $W/$k-key.pem > $W/f.out 2>&1 & local fp=$!
  up $W/f.out || { bad "C $l" "ferro server did not start: $(head -2 $W/f.out)"; return; }
  out=$(env $genv GO_ROOT=$W/$k-root.pem timeout 15 $G client 127.0.0.1:$port 2>&1); sleep 0.3
  if echo "$out" | grep -q 'echo ping' && echo "$out" | grep -Eq "$pat"; then ok "C  $l"; else bad "C $l" "$(echo "$out" | tail -3 | tr '\n' ' ') | $(grep -iE 'fail|error|alert' $W/f.out | head -2 | tr '\n' ' ')"; fi
  kill $fp 2>/dev/null; wait $fp 2>/dev/null
}
cn() {
  local l=$1 genv=$2 fenv=$3 k=$4 root=$5; np
  : > $W/f.out;
  env $fenv FERRO_ACCEPTS=1 FERRO_KEEP_GOING=1 timeout 20 $B server 127.0.0.1:$port $W/$k-chain.pem $W/$k-key.pem > $W/f.out 2>&1 & local fp=$!
  up $W/f.out || { bad "C $l" "ferro server did not start"; return; }
  out=$(env $genv GO_ROOT=$root timeout 15 $G client 127.0.0.1:$port 2>&1); sleep 0.3
  if ! echo "$out" | grep -q 'echo ping'; then ok "C  $l (refused as expected)"; else bad "C $l" "handshake succeeded but must fail"; fi
  kill $fp 2>/dev/null; wait $fp 2>/dev/null
}

T12="TLS 1.2"; T13="TLS 1.3"
# ---- A: TLS 1.2 suites (ECDSA and RSA certificates)
a "TLS 1.2 ECDSA AES-128-GCM"  "FERRO_TLS12_ONLY=1 FERRO_SUITES=aes128" "GO_TLS=12" ec256 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
a "TLS 1.2 ECDSA AES-256-GCM"  "FERRO_TLS12_ONLY=1 FERRO_SUITES=aes256" "GO_TLS=12" ec256 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
a "TLS 1.2 ECDSA ChaCha20"     "FERRO_TLS12_ONLY=1 FERRO_SUITES=chacha" "GO_TLS=12" ec256 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"
a "TLS 1.2 ECDSA P-384 cert"   "FERRO_TLS12_ONLY=1" "GO_TLS=12" ec384 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA"
a "TLS 1.2 RSA AES-128-GCM"    "FERRO_TLS12_ONLY=1 FERRO_SUITES=aes128" "GO_TLS=12" rsa "version=TLS 1.2 suite=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
a "TLS 1.2 RSA ChaCha20"       "FERRO_TLS12_ONLY=1 FERRO_SUITES=chacha" "GO_TLS=12" rsa "version=TLS 1.2 suite=TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"
a "TLS 1.2 Ed25519 cert"       "FERRO_TLS12_ONLY=1" "GO_TLS=12" ed "version=TLS 1.2"
# ---- A: TLS 1.3 suites, certificate types, groups
a "TLS 1.3 AES-128-GCM"        "FERRO_NO_TLS12=1 FERRO_SUITES=aes128" "GO_TLS=13" ec256 "version=TLS 1.3 suite=TLS_AES_128_GCM_SHA256"
a "TLS 1.3 AES-256-GCM"        "FERRO_NO_TLS12=1 FERRO_SUITES=aes256" "GO_TLS=13" ec256 "version=TLS 1.3 suite=TLS_AES_256_GCM_SHA384"
a "TLS 1.3 ChaCha20"           "FERRO_NO_TLS12=1 FERRO_SUITES=chacha" "GO_TLS=13" ec256 "version=TLS 1.3 suite=TLS_CHACHA20_POLY1305_SHA256"
a "TLS 1.3 RSA-PSS cert"       "FERRO_NO_TLS12=1" "GO_TLS=13" rsa "version=TLS 1.3"
a "TLS 1.3 P-384 cert"         "FERRO_NO_TLS12=1" "GO_TLS=13" ec384 "version=TLS 1.3"
a "TLS 1.3 Ed25519 cert"       "FERRO_NO_TLS12=1" "GO_TLS=13" ed "version=TLS 1.3"
for g in x25519 p256 p384 mlkem; do
a "TLS 1.3 group $g (client offers only it)" "FERRO_NO_TLS12=1 FERRO_GROUPS=$g" "GO_TLS=13" ec256 "version=TLS 1.3"
done
a "default Ferro client vs default Go server -> TLS 1.3" "X=1" "X=1" ec256 "version=TLS 1.3"
an "Ferro client TLS 1.2 only vs Go server TLS 1.3 only (no common version)" "FERRO_TLS12_ONLY=1" "GO_TLS=13" ec256 $W/ec256-root.pem
# ---- A: ALPN, mutual TLS, resumption
a "ALPN: Go picks http/1.1 from Ferro's h2,http/1.1 list" "FERRO_ALPN=h2,http/1.1" "GO_ALPN=http/1.1" ec256 'alpn="http/1.1"'
a "ALPN: Go prefers h2" "FERRO_ALPN=http/1.1,h2" "GO_ALPN=h2,http/1.1" ec256 'alpn="h2"'
a "mutual TLS 1.3 (Ferro client certificate EC P-256)" "FERRO_NO_TLS12=1 FERRO_CLIENT_CERT=$W/cl-chain.pem FERRO_CLIENT_KEY=$W/cl-key.pem" "GO_TLS=13 GO_CLIENT_CA=$W/ca.pem GO_CLIENT_REQUIRED=1" ec256 "version=TLS 1.3.*peercerts=[12]$"
a "mutual TLS 1.2 (Ferro client certificate EC P-256)" "FERRO_TLS12_ONLY=1 FERRO_CLIENT_CERT=$W/cl-chain.pem FERRO_CLIENT_KEY=$W/cl-key.pem" "GO_TLS=12 GO_CLIENT_CA=$W/ca.pem GO_CLIENT_REQUIRED=1" ec256 "version=TLS 1.2.*peercerts=[12]$"
an "mutual TLS required, Ferro client sends no certificate" "FERRO_NO_TLS12=1" "GO_TLS=13 GO_CLIENT_CA=$W/ca.pem GO_CLIENT_REQUIRED=1" ec256 $W/ec256-root.pem
an "server certificate from an unknown CA" "FERRO_NO_TLS12=1" "GO_TLS=13" ec256 $W/other-root.pem
# resumption: two connections, the second must resume (Go server issues tickets by default)
np; : > $W/s.out; GO_TLS=13 GO_CHAIN=$W/ec256-chain.pem GO_KEY=$W/ec256-key.pem GO_ACCEPTS=2 $G server 127.0.0.1:$port > $W/s.out 2>&1 & sp=$!; up $W/s.out
out=$(FERRO_NO_TLS12=1 FERRO_RESUME=1 timeout 20 $B client-verify 127.0.0.1:$port $W/ec256-root.pem ferro.test 2>&1); sleep 0.4
if [ "$(grep -c 'resumed=true' $W/s.out)" = 1 ] && [ "$(grep -c 'resumed=false' $W/s.out)" = 1 ]; then ok "A  TLS 1.3 ticket resumption (second connection resumed, Go side confirms)"; else bad "A TLS 1.3 resumption" "$(grep GO- $W/s.out | tr '\n' ' ')"; fi; kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; : > $W/s.out; GO_TLS=12 GO_CHAIN=$W/ec256-chain.pem GO_KEY=$W/ec256-key.pem GO_ACCEPTS=2 $G server 127.0.0.1:$port > $W/s.out 2>&1 & sp=$!; up $W/s.out
out=$(FERRO_TLS12_ONLY=1 FERRO_RESUME=1 timeout 20 $B client-verify 127.0.0.1:$port $W/ec256-root.pem ferro.test 2>&1); sleep 0.4
if [ "$(grep -c 'resumed=true' $W/s.out)" = 1 ] && [ "$(grep -c 'resumed=false' $W/s.out)" = 1 ]; then ok "A  TLS 1.2 ticket resumption (second connection resumed, Go side confirms)"; else bad "A TLS 1.2 resumption" "$(grep GO- $W/s.out | tr '\n' ' ')"; fi; kill $sp 2>/dev/null; wait $sp 2>/dev/null

# ---- C: Go client -> FerroTLS server
c "TLS 1.2 ECDSA AES-128-GCM" "GO_TLS=12 GO_CIPHERS12=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" "X=1" ec256 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
c "TLS 1.2 ECDSA AES-256-GCM" "GO_TLS=12 GO_CIPHERS12=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" "X=1" ec256 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
c "TLS 1.2 ECDSA ChaCha20" "GO_TLS=12 GO_CIPHERS12=TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" "X=1" ec256 "version=TLS 1.2 suite=TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"
c "TLS 1.2 RSA AES-128-GCM" "GO_TLS=12 GO_CIPHERS12=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" "X=1" rsa "version=TLS 1.2 suite=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
c "TLS 1.2 Ed25519 cert" "GO_TLS=12" "X=1" ed "version=TLS 1.2"
c "TLS 1.3 AES-128-GCM" "GO_TLS=13" "FERRO_SUITES=aes128" ec256 "version=TLS 1.3 suite=TLS_AES_128_GCM_SHA256"
c "TLS 1.3 AES-256-GCM" "GO_TLS=13" "FERRO_SUITES=aes256" ec256 "version=TLS 1.3 suite=TLS_AES_256_GCM_SHA384"
c "TLS 1.3 ChaCha20" "GO_TLS=13" "FERRO_SUITES=chacha" ec256 "version=TLS 1.3 suite=TLS_CHACHA20_POLY1305_SHA256"
c "TLS 1.3 RSA-PSS cert" "GO_TLS=13" "X=1" rsa "version=TLS 1.3"
c "TLS 1.3 P-384 cert" "GO_TLS=13" "X=1" ec384 "version=TLS 1.3"
c "TLS 1.3 Ed25519 cert" "GO_TLS=13" "X=1" ed "version=TLS 1.3"
for g in x25519 p256 p384 mlkem; do
c "TLS 1.3 group $g (Go offers only it)" "GO_TLS=13 GO_CURVES=$g" "X=1" ec256 "version=TLS 1.3"
done
c "default Go client vs default Ferro server -> TLS 1.3" "X=1" "X=1" ec256 "version=TLS 1.3"
c "ALPN: Ferro prefers h2 over http/1.1" "GO_ALPN=http/1.1,h2" "FERRO_ALPN=h2,http/1.1" ec256 'alpn="h2"'
c "ALPN: only http/1.1 in common" "GO_ALPN=http/1.1" "FERRO_ALPN=h2,http/1.1" ec256 'alpn="http/1.1"'
c "mutual TLS 1.3 (Go client certificate, required)" "GO_TLS=13 GO_CLIENT_CERT=$W/cl-chain.pem GO_CLIENT_KEY=$W/cl-key.pem" "FERRO_CLIENT_CA=$W/ca.pem FERRO_CLIENT_REQUIRED=1" ec256 "version=TLS 1.3"
c "mutual TLS 1.2 (Go client certificate, required)" "GO_TLS=12 GO_CLIENT_CERT=$W/cl-chain.pem GO_CLIENT_KEY=$W/cl-key.pem" "FERRO_CLIENT_CA=$W/ca.pem FERRO_CLIENT_REQUIRED=1" ec256 "version=TLS 1.2"
cn "mutual TLS required, Go client sends no certificate" "GO_TLS=13" "FERRO_CLIENT_CA=$W/ca.pem FERRO_CLIENT_REQUIRED=1" ec256 $W/ec256-root.pem
cn "server certificate from an unknown CA" "GO_TLS=13" "X=1" ec256 $W/other-root.pem
cn "Go TLS 1.2 only vs Ferro TLS 1.3 only server" "GO_TLS=12" "FERRO_NO_TLS12=1" ec256 $W/ec256-root.pem
c "TLS 1.3 ticket resumption (Go client, second connection resumed)" "GO_TLS=13 GO_RESUME=1" "FERRO_TICKETS=1" ec256 "resumed=true" 2
c "TLS 1.2 ticket resumption (Go client, second connection resumed)" "GO_TLS=12 GO_RESUME=1" "FERRO_TICKETS=1" ec256 "resumed=true" 2
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
