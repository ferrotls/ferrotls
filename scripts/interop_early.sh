#!/bin/sh
# 0-RTT against OpenSSL, both directions. Run from the crate root. Exit status 0 = all PASS.
set -u
cd "$(dirname "$0")/.."
cargo build --release --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
trap 'rm -rf "$D"; kill $(jobs -p) 2>/dev/null' EXIT
ok() { echo "PASS  $1"; }; bad() { echo "FAIL  $1"; fail=1; }
$B gen-ca "$D" "early CA" ferro.test >/dev/null 2>&1; $B issue "$D" ferro.test >/dev/null 2>&1
# FerroTLS server <- openssl s_client -early_data
FERRO_TICKETS=1 FERRO_EARLY=16384 FERRO_ACCEPTS=2 timeout 40 $B server 127.0.0.1:47540 "$D/cert.pem" "$D/key.pem" 2> "$D/s.log" & sleep 1
printf 'x\r\n' | timeout 10 openssl s_client -connect 127.0.0.1:47540 -servername ferro.test -CAfile "$D/ca.pem" -sess_out "$D/sess.pem" -quiet >/dev/null 2>&1
printf 'EARLY-HELLO-0RTT' > "$D/early.txt"
printf 'y\r\n' | timeout 10 openssl s_client -connect 127.0.0.1:47540 -servername ferro.test -CAfile "$D/ca.pem" -sess_in "$D/sess.pem" -early_data "$D/early.txt" 2>&1 | grep -q "Early data was accepted" && ok "openssl client -> FerroTLS server: early data accepted" || bad "openssl client early data not accepted"
sleep 1; grep -q 'EARLY: true "EARLY-HELLO-0RTT"' "$D/s.log" && ok "  ...and delivered intact to the application" || bad "server did not get the early bytes"
# FerroTLS client -> openssl s_server -early_data
(sleep 25 | timeout 30 openssl s_server -accept 47541 -tls1_3 -early_data -max_early_data 16384 -cert $F/ec256-leaf.pem -cert_chain $F/ec256-int.pem -key $F/ec256-leaf.key.pem -num_tickets 2 >"$D/o.log" 2>&1) & sleep 1
FERRO_NO_TALK=1 FERRO_RESUME=1 FERRO_EARLY_DATA="GET /early HTTP/1.0" timeout 20 $B client-verify 127.0.0.1:47541 $F/ec256-root.pem ferro.test > "$D/c.log" 2>&1
grep -q "EARLY ACCEPTED: true" "$D/c.log" && ok "FerroTLS client -> openssl server: early data accepted" || bad "client early data not accepted"
sleep 1; grep -a -q "GET /early HTTP/1.0" "$D/o.log" && grep -a -q "Early data received" "$D/o.log" && ok "  ...and received by OpenSSL as early data" || bad "openssl did not report early data"
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
