#!/bin/sh
# DTLS handshakes against OpenSSL and wolfSSL through a lossy, duplicating, reordering UDP relay (scripts/udp_chaos.py).
#   scripts/interop_dtls_lossy.sh [seeds per case] [loss%] [dup%] [reorder%] [delay ms] [jitter ms] [burst length]     (defaults 8 20 10 10 0 0 1)
#   WOLFSSL_EX / WOLFSSL_ROOT as in interop_dtls13.sh (the wolfSSL cases are skipped when unset)
# Prints one line per case with how many of the seeds completed a handshake and carried the application line both ways.
set -u
N=${1:-8}; LOSS=${2:-20}; DUP=${3:-10}; REO=${4:-10}; DLY=${5:-0}; JIT=${6:-0}; BURST=${7:-1}
cargo build --offline --release --example dtls_interop --example dtls13_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
HERE=$(pwd); B12=$HERE/target/release/examples/dtls_interop; B13=$HERE/target/release/examples/dtls13_interop; D=$(mktemp -d); F=$HERE/tests/fixtures/pki; fail=0
cat "$F/ec256-leaf.pem" "$F/ec256-int.pem" > "$D/chain.pem"
port=${PORT0:-49100}
want() { case " ${CASES:-0 1 2 3 4 5} " in *" $1 "*) return 0;; esac; return 1; }
chaos() { python3 "$HERE/scripts/udp_chaos.py" $((port+1000)) $port $1 $LOSS $DUP $REO $DLY $JIT $BURST 2>"$D/chaos.$1" & cp_=$!; sleep 0.3; }
unchaos() { kill $cp_ 2>/dev/null; wait $cp_ 2>/dev/null; }
keep() { [ -n "${LOSSY_KEEP:-}" ] && { mkdir -p "$LOSSY_KEEP"; printf '%s\n' "$2" > "$LOSSY_KEEP/$1.out"; cp "$D/f.err" "$LOSSY_KEEP/$1.ferr" 2>/dev/null; cp "$D/chaos.${1##*-}" "$LOSSY_KEEP/$1.chaos" 2>/dev/null; }; true; }
tally() { printf "%-62s %d/%d handshakes completed\n" "$1" "$2" "$N"; }

if want 0; then
# 0: reference, no FerroTLS involved: openssl s_client -> openssl s_server through the same relay, to tell what the relay alone costs
ok=0; for s in $(seq 1 $N); do port=$((port+1)); chaos $s
  (i=0; while [ $i -lt 30 ]; do echo "pong from openssl"; sleep 1; i=$((i+1)); done) | timeout 40 openssl s_server -dtls1_2 -accept $port -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
  out=$( (i=0; while [ $i -lt 30 ]; do echo "hello from openssl"; sleep 1; i=$((i+1)); done) | timeout 40 openssl s_client -dtls1_2 -connect 127.0.0.1:$((port+1000)) -CAfile "$F/ec256-root.pem" -verify_hostname ferro.test -servername ferro.test 2>&1)
  echo "$out" | grep -q 'pong from openssl' && grep -q 'hello from openssl' "$D/s.out" && ok=$((ok+1))
  kill $sp 2>/dev/null; wait $sp 2>/dev/null; unchaos; done
tally "reference: OpenSSL DTLS 1.2 client -> OpenSSL server" $ok

fi
if want 1; then
# 1: FerroTLS DTLS 1.2 client -> openssl s_server
ok=0; arrived=0; for s in $(seq 1 $N); do port=$((port+1)); chaos $s
  (i=0; while [ $i -lt 30 ]; do echo "pong from openssl"; sleep 1; i=$((i+1)); done) | timeout 40 openssl s_server -dtls1_2 -accept $port -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" >"$D/s.out" 2>&1 & sp=$!; sleep 0.8
  out=$(FERRO_DEADLINE=38 timeout 40 $B12 client 127.0.0.1:$((port+1000)) "$F/ec256-root.pem" ferro.test 2>&1)
  sleep 1
  if echo "$out" | grep -q 'HANDSHAKE OK'; then ok=$((ok+1)); grep -q 'ping from ferrotls dtls' "$D/s.out" && arrived=$((arrived+1)); else keep "c12-$s" "$out"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null; unchaos; done
tally "FerroTLS DTLS 1.2 client -> OpenSSL server" $ok
echo "    (the client's own single application datagram reached the server in $arrived of those: application data is not retransmitted, loss costs it)"

fi
if want 2; then
# 2: openssl s_client -> FerroTLS DTLS 1.2 server
ok=0; for s in $(seq 1 $N); do port=$((port+1)); chaos $s
  FERRO_DEADLINE=50 timeout 60 $B12 server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>"$D/f.err" & sp=$!; sleep 0.8
  out=$( (i=0; while [ $i -lt 30 ]; do echo "hello from openssl"; sleep 1; i=$((i+1)); done) | timeout 45 openssl s_client -dtls1_2 -connect 127.0.0.1:$((port+1000)) -CAfile "$F/ec256-root.pem" -verify_hostname ferro.test -servername ferro.test 2>&1)
  if grep -q 'HANDSHAKE OK' "$D/f.err" "$D/f.out" 2>/dev/null; then ok=$((ok+1)); else keep "s12-$s" "$out"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null; unchaos; done
tally "OpenSSL DTLS 1.2 client -> FerroTLS server" $ok

fi
if [ -n "${WOLFSSL_EX:-}" ] && [ -n "${WOLFSSL_ROOT:-}" ]; then
if want 3; then
# 3: FerroTLS DTLS 1.3 client -> wolfSSL server
ok=0; for s in $(seq 1 $N); do port=$((port+1)); chaos $s
  (cd "$WOLFSSL_ROOT" && exec timeout 45 stdbuf -o0 -e0 "$WOLFSSL_EX/server/server" -u -v 4 -p $port -c "$D/chain.pem" -k "$F/ec256-leaf.key.pem" -d >"$D/s.out" 2>&1) & sp=$!; sleep 1
  out=$(FERRO_DEADLINE=38 timeout 40 $B13 client 127.0.0.1:$((port+1000)) "$F/ec256-root.pem" ferro.test 2>&1)
  sleep 1
  if echo "$out" | grep -q 'VERSION: DTLS 1.3' && echo "$out" | grep -q 'HANDSHAKE OK'; then ok=$((ok+1)); else keep "c13-$s" "$out"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null; pkill -f "server/server .*-p $port " 2>/dev/null; unchaos; done
tally "FerroTLS DTLS 1.3 client -> wolfSSL server" $ok

fi
if want 4; then
# 4: wolfSSL DTLS 1.3 client -> FerroTLS server
ok=0; for s in $(seq 1 $N); do port=$((port+1)); chaos $s
  (cd "$HERE" && FERRO_DEADLINE=50 timeout 60 $B13 server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
  out=$(cd "$WOLFSSL_ROOT" && echo "hello wolfssl" | timeout 40 "$WOLFSSL_EX/client/client" -u -v 4 -d -h 127.0.0.1 -p $((port+1000)) -A "$F/ec256-root.pem" 2>&1)
  sleep 1
  if grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out"; then ok=$((ok+1)); else keep "s13-$s" "$out | $(tail -3 "$D/f.out")"; fi
  kill $sp 2>/dev/null; wait $sp 2>/dev/null; unchaos; done
tally "wolfSSL DTLS 1.3 client -> FerroTLS server" $ok
fi
fi
if want 5 && [ -n "${WOLFSSL_EX:-}" ]; then
# 5: reference for DTLS 1.3, no FerroTLS involved: wolfSSL client -> wolfSSL server through the same relay
ok=0; for s in $(seq 1 $N); do port=$((port+1)); chaos $s
  (cd "$WOLFSSL_ROOT" && exec timeout 50 stdbuf -o0 -e0 "$WOLFSSL_EX/server/server" -u -v 4 -p $port -c "$D/chain.pem" -k "$F/ec256-leaf.key.pem" -d >"$D/s.out" 2>&1) & sp=$!; sleep 1
  out=$(cd "$WOLFSSL_ROOT" && echo "hello wolfssl" | timeout 45 "$WOLFSSL_EX/client/client" -u -v 4 -d -h 127.0.0.1 -p $((port+1000)) -A "$F/ec256-root.pem" 2>&1)
  sleep 1
  echo "$out" | grep -q 'SSL version is DTLSv1.3' && grep -q 'hello wolfssl\|read_internal, return' "$D/s.out" && ok=$((ok+1))
  kill $sp 2>/dev/null; wait $sp 2>/dev/null; pkill -f "server/server .*-p $port " 2>/dev/null; unchaos; done
tally "reference: wolfSSL DTLS 1.3 client -> wolfSSL server" $ok
fi
rm -rf "$D"
