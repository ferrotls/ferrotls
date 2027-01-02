#!/usr/bin/env bash
# STARTTLS interoperability: (1) OpenSSL `s_client -starttls <proto>` against FerroTLS's upgrade_server (examples/starttls_server);
# (2) FerroTLS's client negotiators against an independent Python/OpenSSL peer (scripts/starttls_peer.py).
set -u
cd "$(dirname "$0")/.."
cargo build --release --examples >/dev/null 2>&1 || { echo "FAIL build"; exit 1; }
W=$(mktemp -d); trap 'rm -rf "$W"; kill $(jobs -p) 2>/dev/null' EXIT
target/release/examples/interop gen-ca "$W" "starttls CA" localhost >/dev/null 2>&1; target/release/examples/interop issue "$W" localhost >/dev/null 2>&1
pass=0; fail=0
ok(){ echo "PASS $*"; pass=$((pass+1)); }; bad(){ echo "FAIL $*"; fail=$((fail+1)); }
port=24300
for p in smtp imap pop3 ldap; do
  port=$((port+1))
  target/release/examples/starttls_server $p $port "$W/cert.pem" "$W/key.pem" 2>"$W/srv.$p" &
  sleep 0.4
  out=$(printf 'hello\n' | timeout 15 openssl s_client -starttls $p -connect 127.0.0.1:$port -CAfile "$W/ca.pem" -verify_hostname localhost -verify_return_error -quiet 2>"$W/cli.$p")
  if echo "$out" | grep -q hello && grep -q "upgraded: Some(\"TLS 1.3\")" "$W/srv.$p"; then ok "openssl s_client -starttls $p -> FerroTLS server (TLS 1.3, echo, verified)"; else bad "openssl s_client -starttls $p -> FerroTLS server"; cat "$W/cli.$p" | tail -3; cat "$W/srv.$p" | tail -3; fi
  wait 2>/dev/null
done
for p in smtp imap pop3 ldap; do
  port=$((port+1))
  python3 scripts/starttls_peer.py $p $port "$W/cert.pem" "$W/key.pem" >"$W/peer.$p" 2>&1 &
  sleep 0.5
  out=$(timeout 15 target/release/examples/starttls_client $p localhost $port "$W/ca.pem" 2>&1)
  if echo "$out" | grep -q "TLS 1.3 hello over starttls"; then ok "FerroTLS client $p -> Python/OpenSSL peer (verified, echo)"; else bad "FerroTLS client $p -> peer: $out"; fi
  wait 2>/dev/null
done
echo "$pass PASS, $fail FAIL"; [ $fail -eq 0 ]
