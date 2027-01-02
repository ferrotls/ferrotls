#!/usr/bin/env bash
# Exporter with context against Go's crypto/tls (it supports a context in TLS 1.3 and 1.2). Dev-only.
set -u
cd "$(dirname "$0")/.."
P=tests/fixtures/pki; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cp scripts/go_interop/* "$W"/; cat $P/ec256-leaf.pem $P/ec256-int.pem > "$W/chain.pem"
cp $P/ec256-leaf.key.pem "$W/key.pem"; cp $P/ec256-root.pem "$W/root.pem"
(cd "$W" && go build -o gointerop .) || { echo "FAIL go build"; exit 1; }
cargo build --release --example interop >/dev/null 2>&1
B=$PWD/target/release/examples/interop; fail=0; port=47500
for ver in 13 12; do
 for ctx in "with-context" ""; do
  for mode in ctx noctx; do
    [ "$mode" = noctx ] && [ -n "$ctx" ] && continue
    port=$((port+1))
    envf=""; [ $ver = 12 ] && envf="FERRO_TLS12_ONLY=1"
    if [ "$mode" = ctx ]; then fe="FERRO_EXPORT_CTX=$ctx"; ge="EXPORT_CTX=$ctx"; else fe="X=1"; ge="X=1"; fi
    (env $envf $fe FERRO_EXPORT="EXPERIMENTAL x" timeout 12 $B server 127.0.0.1:$port "$W/chain.pem" "$W/key.pem" > "$W/s.out" 2>&1 &); sleep 1
    g=$(cd "$W" && env $ge EXPORT_LABEL="EXPERIMENTAL x" $([ $ver = 12 ] && echo GOTLS12=1) timeout 8 ./gointerop client 127.0.0.1:$port 2>&1 | sed -n 's/^GO-EXPORT //p'); sleep 1
    f=$(sed -n 's/^EXPORT: //p' "$W/s.out")
    if [ -n "$g" ] && [ "$g" = "$f" ]; then echo "PASS  TLS 1.${ver#1} exporter ($mode, context='$ctx') equals Go's"; else echo "FAIL  TLS 1.${ver#1} ($mode, '$ctx'): ferro=$f go=$g"; fail=1; fi
  done
 done
done
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
