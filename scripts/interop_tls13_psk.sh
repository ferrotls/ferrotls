#!/bin/sh
# TLS 1.3 over TCP with an external PSK against wolfSSL (both directions, no certificate on the FerroTLS side).
# WOLFSSL_EX=<wolfSSL build>/examples WOLFSSL_ROOT=<wolfSSL source> sh scripts/interop_tls13_psk.sh
set -u
: "${WOLFSSL_EX:?}" "${WOLFSSL_ROOT:?}"
cd "$(dirname "$0")/.." || exit 1
cargo build --offline --release --example tls13_psk_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
HERE=$(pwd); B=$HERE/target/release/examples/tls13_psk_interop; D=$(mktemp -d); F=$HERE/tests/fixtures/pki; fail=0
cat "$F/ec256-leaf.pem" "$F/ec256-int.pem" > "$D/chain.pem"
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1" | cut -c1-${BADW:-300} | head -${BADH:-4}; fail=1; }
port=48700
np() { port=$((port+1)); }
PSKHEX=$(python3 -c "print('0123456789abcdef'*4)")
wsrv() { (cd "$WOLFSSL_ROOT" && exec timeout 14 stdbuf -o0 -e0 "$WOLFSSL_EX/server/server" -v 4 -p $port -c "$D/chain.pem" -k "$F/ec256-leaf.key.pem" "$@" >"$D/s.out" 2>&1) & sp=$!; sleep 2; }
wcli() { (cd "$WOLFSSL_ROOT" && echo "hello wolfssl" | timeout 8 "$WOLFSSL_EX/client/client" -v 4 -h 127.0.0.1 -p $port -A "$F/ec256-root.pem" "$@" 2>&1); }
stop() { kill $sp 2>/dev/null; wait $sp 2>/dev/null; pkill -f "server/server .*-p $port " 2>/dev/null; true; }

np; wsrv -d -s
out=$(FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port 2>&1)
echo "$out" | grep -q 'HANDSHAKE OK' && echo "$out" | grep -q 'PSK: Some(true) resumed: Some(false)' && echo "$out" | grep -q 'I hear you' && ok "TLS13-PSK  FerroTLS client without trust roots -> wolfSSL server" || bad "PSK client ($out) $(tail -5 $D/s.out)"
stop

np; wsrv -d -s
out=$(FERRO_PSK_DECOY=1 FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port 2>&1)
echo "$out" | grep -q 'PSK: Some(true)' && echo "$out" | grep -q 'I hear you' && ok "TLS13-PSK-MULTI  FerroTLS offers two PSKs -> wolfSSL server takes the second" || bad "PSK multi ($out) $(tail -5 $D/s.out)"
stop

np
(cd "$HERE" && FERRO_PSK="Client_identitySHA256:$PSKHEX:sha256" timeout 12 $B server 127.0.0.1:$port >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -s)
sleep 1
grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'PSK: Some("Client_identitySHA256")' "$D/f.out" && grep -q 'GOT: hello wolfssl' "$D/f.out" && ok "TLS13-PSK  wolfSSL client -> FerroTLS server without a certificate" || bad "PSK server ($out) $(cat $D/f.out)"
stop

# PSK-KE: psk_ke (no key exchange; wolfSSL -K), both directions
np; wsrv -d -s -K
out=$(FERRO_PSK_KE=only FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port 2>&1)
echo "$out" | grep -q 'PSK: Some(true)' && echo "$out" | grep -q 'KE: Some(true)' && echo "$out" | grep -q 'I hear you' && ok "TLS13-PSK-KE  FerroTLS client -> wolfSSL server (psk_ke, no key exchange)" || bad "PSK-KE client ($out) $(tail -5 $D/s.out)"
stop
np
(cd "$HERE" && FERRO_PSK_KE=only FERRO_PSK="Client_identitySHA256:$PSKHEX:sha256" timeout 12 $B server 127.0.0.1:$port >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -s -K)
sleep 1
grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'KE: Some(true)' "$D/f.out" && grep -q 'GOT: hello wolfssl' "$D/f.out" && ok "TLS13-PSK-KE  wolfSSL client -> FerroTLS server (psk_ke, no key exchange)" || bad "PSK-KE server ($out) $(cat $D/f.out)"
stop

[ $fail = 0 ] && echo "ALL PASSED" || { echo "SOME CASES FAILED"; exit 1; }
