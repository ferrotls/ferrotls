#!/usr/bin/env bash
# Encrypted Client Hello against Go's crypto/tls ECH server (an independent implementation). Dev-only.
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
port=47300
srv() { port=$((port+1)); (cd "$W" && ./goech serve 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" ${ACC:-1} "$@" > "$W/$LBL.s" 2>&1 &); sleep 1; }
cli() { timeout 20 $B client-verify 127.0.0.1:$port "$W/ca.pem" ferro.test > "$W/$LBL.c" 2>&1; echo "exit=$?" >> "$W/$LBL.c"; sleep 0.5; }

LBL=ok; srv "$W/a/config.bin" "$W/a/key.bin"; FERRO_ECH=$W/a/list.bin cli
chk "accepted: server saw the inner name and ECH" "sni=ferro.test ech=true" "$W/ok.s"
chk "  ...client reports ECH accepted and the echo" "ECH: true" "$W/ok.c"
LBL=hrr; GO_P256_ONLY=1 srv "$W/a/config.bin" "$W/a/key.bin"; FERRO_ECH=$W/a/list.bin FERRO_GROUPS=x25519,p256 cli
chk "HelloRetryRequest path (server wants P-256): accepted" "ech=true" "$W/hrr.s"
chk "  ...client side" "ECH: true" "$W/hrr.c"
LBL=rej; srv "$W/b/config.bin" "$W/b/key.bin" retry; FERRO_ECH=$W/a/list.bin FERRO_ECH_RETRY_OUT=$W/retry.bin cli
chk "stale config: client refuses and reports rejection with retry_configs" "ECH REJECTED: public_name=public.ferro.test retry_configs=true" "$W/rej.c"
cmp -s "$W/retry.bin" "$W/b/list.bin" && echo "PASS  retry_configs equal the server's current list" || { echo "FAIL  retry_configs differ"; fail=1; }
LBL=retry; srv "$W/b/config.bin" "$W/b/key.bin" retry; FERRO_ECH=$W/retry.bin cli
chk "retry with the returned configs is accepted" "ECH: true" "$W/retry.c"
LBL=noech; srv -; FERRO_ECH=$W/a/list.bin cli
chk "server without ECH: rejected (no retry_configs), never silently downgraded" "ECH REJECTED: public_name=public.ferro.test retry_configs=false" "$W/noech.c"
LBL=hrrrej; GO_P256_ONLY=1 srv -; FERRO_ECH=$W/a/list.bin FERRO_GROUPS=x25519,p256 cli
chk "HRR without ECH support: rejected cleanly" "ECH REJECTED" "$W/hrrrej.c"
LBL=gr1; srv -; FERRO_ECH_GREASE=1 cli
chk "GREASE to a server without ECH: handshake works, ECH not accepted" "ECH: false" "$W/gr1.c"
LBL=gr2; srv "$W/a/config.bin" "$W/a/key.bin" retry; FERRO_ECH_GREASE=1 cli
chk "GREASE to an ECH server: its retry_configs are ignored, connection works" "ECH: false" "$W/gr2.c"
LBL=gr3; GO_P256_ONLY=1 srv "$W/a/config.bin" "$W/a/key.bin" retry; FERRO_ECH_GREASE=1 FERRO_GROUPS=x25519,p256 cli
chk "GREASE through a HelloRetryRequest" "ECH: false" "$W/gr3.c"
LBL=t12; GO_TLS12_ONLY=1 srv -; FERRO_ECH=$W/a/list.bin cli
chk "TLS 1.2-only server answers the outer hello: rejected after authenticating the public name" "ECH REJECTED: public_name=public.ferro.test retry_configs=false" "$W/t12.c"
LBL=res; ACC=2 srv "$W/a/config.bin" "$W/a/key.bin"; FERRO_ECH=$W/a/list.bin FERRO_RESUME=1 cli
[ "$(grep -c 'ECH: true' "$W/res.c")" = 2 ] && grep -q "RESUMED: true" "$W/res.c" && echo "PASS  ECH + resumption: second connection resumes with ECH accepted" || { echo "FAIL  ECH + resumption"; sed 's/^/      /' "$W/res.c"; fail=1; }
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
