#!/usr/bin/env bash
# FerroTLS as the ECH server against Go's crypto/tls ECH client (an independent implementation). Dev-only.
# Needs Go >= 1.25 in PATH. Exit status 0 = all PASS.
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"; kill $(jobs -p) 2>/dev/null' EXIT
cp scripts/go_ech/* "$W"/
(cd "$W" && go build -o goech .) || { echo "FAIL go build"; exit 1; }
cargo build --release --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
B=$PWD/target/release/examples/interop; fail=0
$B gen-ca "$W" "ech CA" ferro.test public.ferro.test >/dev/null 2>&1; $B issue "$W" ferro.test public.ferro.test >/dev/null 2>&1
mkdir -p "$W/a" "$W/b"
(cd "$W" && ./goech gen a public.ferro.test 7 && ./goech gen b public.ferro.test 9)
chk() { if grep -q -- "$2" "$3"; then echo "PASS  $1"; else echo "FAIL  $1"; sed 's/^/      /' "$3"; fail=1; fi; }
port=47500
srv() { port=$((port+1)); ("$B" server 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" > "$W/$LBL.s" 2>&1 &); sleep 1; }
cli() { timeout 20 "$W/goech" client 127.0.0.1:$port "$W/ca.pem" ferro.test "$@" > "$W/$LBL.c" 2>&1; sleep 0.5; }

LBL=ok; FERRO_ECH_KEY=$W/a/config.bin:$W/a/key.bin srv; cli "$W/a/list.bin"
chk "Go client, config accepted" "GO-CLIENT ech=true echo=hello" "$W/ok.c"
chk "  ...server saw the inner name and ECH" "SNI: ferro.test" "$W/ok.s"
chk "  ...server reports ECH" "SERVER ECH: true" "$W/ok.s"
# Go sends no P-256 share by default, so a P-256-only server must send a HelloRetryRequest
LBL=hrr; FERRO_GROUPS=p256 FERRO_ECH_KEY=$W/a/config.bin:$W/a/key.bin srv
cli "$W/a/list.bin"
chk "server wanting P-256 (HelloRetryRequest with ECH confirmation)" "GO-CLIENT ech=true" "$W/hrr.c"
LBL=rej; FERRO_ECH_KEY=$W/b/config.bin:$W/b/key.bin:retry srv; cli "$W/a/list.bin" "$W/retry.bin"
chk "stale config: Go client sees rejection and retry_configs" "GO-CLIENT rejected retry=true" "$W/rej.c"
cmp -s "$W/retry.bin" "$W/b/list.bin" && echo "PASS  retry_configs equal the server's list" || { echo "FAIL  retry_configs differ"; fail=1; }
LBL=retry; FERRO_ECH_KEY=$W/b/config.bin:$W/b/key.bin:retry srv; cli "$W/retry.bin"
chk "retry with the returned list is accepted" "GO-CLIENT ech=true" "$W/retry.c"
LBL=plain; FERRO_ECH_KEY=$W/a/config.bin:$W/a/key.bin srv; cli -
chk "client without ECH still works against an ECH server" "GO-CLIENT ech=false echo=hello" "$W/plain.c"
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
