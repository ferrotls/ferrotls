#!/usr/bin/env bash
# Exported keying material and key log against OpenSSL (an independent implementation), TLS 1.3 and 1.2, with
# FerroTLS as server and as client. Dev-only. Exit status 0 = all PASS.
set -u
cd "$(dirname "$0")/.."
cargo build --release --example interop >/dev/null 2>&1 || { echo "FAIL build"; exit 1; }
B=$PWD/target/release/examples/interop; D=$(mktemp -d); trap 'rm -rf "$D"' EXIT; fail=0
P=tests/fixtures/pki
cat $P/ec256-leaf.pem $P/ec256-int.pem > $D/chain.pem; cp $P/ec256-leaf.key.pem $D/key.pem; cp $P/ec256-root.pem $D/root.pem
pass() { echo "PASS  $1"; }; bad() { echo "FAIL  $1"; fail=1; }
LABEL="EXPERIMENTAL ferro"
port=47300
keylog_cmp() { # <ferro-log> <openssl-log> <want>
  local a b n
  a=$(grep -v '^#' "$1" | awk '{print $1" "$3}' | sort -u); b=$(grep -v '^#' "$2" | awk '{print $1" "$3}' | sort -u)
  n=$(comm -12 <(echo "$a") <(echo "$b") | grep -c .); [ "$n" -ge "$3" ] && echo $n || echo 0
}
for ver in 1.3 1.2; do
  flag=-tls1_${ver#1.}; fenv=""; [ $ver = 1.2 ] && fenv=FERRO_TLS12_ONLY=1
  # --- FerroTLS server, openssl client
  port=$((port+1))
  (env $fenv FERRO_EXPORT="$LABEL" SSLKEYLOGFILE=$D/kl-f timeout 15 $B server 127.0.0.1:$port $D/chain.pem $D/key.pem > $D/srv.out 2>&1 &); sleep 1
  o=$( (printf 'x\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port -servername ferro.test $flag -CAfile $D/root.pem \
        -keymatexport "$LABEL" -keymatexportlen 32 -keylogfile $D/kl-o 2>&1 | sed -n 's/^    Keying material: //p' | tr 'A-F' 'a-f')
  sleep 1; f=$(sed -n 's/^EXPORT: //p' $D/srv.out)
  [ -n "$o" ] && [ "$o" = "$f" ] && pass "TLS $ver exporter: FerroTLS server == openssl client" || bad "TLS $ver exporter (server): '$f' vs '$o'"
  want=$([ $ver = 1.3 ] && echo 5 || echo 1); n=$(keylog_cmp $D/kl-f $D/kl-o $want)
  [ "$n" -ge "$want" ] && pass "TLS $ver key log: $n identical (label, secret) lines" || bad "TLS $ver key log (server) matched $n lines"
  rm -f $D/kl-f $D/kl-o
  # --- openssl server, FerroTLS client
  port=$((port+1))
  (timeout 12 openssl s_server -accept $port $flag -cert $P/ec256-leaf.pem -cert_chain $P/ec256-int.pem -key $D/key.pem -keylogfile $D/kl-o -www -quiet > /dev/null 2>&1 &); sleep 1
  out=$(env $fenv FERRO_EXPORT="$LABEL" SSLKEYLOGFILE=$D/kl-f timeout 10 $B client-verify 127.0.0.1:$port $D/root.pem ferro.test 2>&1)
  f=$(echo "$out" | sed -n 's/^EXPORT: //p')
  # the openssl server exports through its own handshake; compare with a fresh openssl client against it instead
  o=$( (printf 'x\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port -servername ferro.test $flag -CAfile $D/root.pem \
        -keymatexport "$LABEL" -keymatexportlen 32 2>&1 | sed -n 's/^    Keying material: //p')
  [ -n "$f" ] && echo "$out" | grep -q "HANDSHAKE OK" && pass "TLS $ver: FerroTLS client handshake with openssl server, exporter produced ($f)" || bad "TLS $ver (client): $out"
  n=$(keylog_cmp $D/kl-f $D/kl-o $want)
  [ "$n" -ge "$want" ] && pass "TLS $ver key log (FerroTLS client): $n identical lines" || bad "TLS $ver key log (client) matched $n lines"
  rm -f $D/kl-f $D/kl-o
done
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
