#!/usr/bin/env bash
# Interop of the X25519MLKEM768 hybrid group with Go's crypto/tls (an independent implementation). Dev-only.
# Needs a Go toolchain >= 1.24 in PATH. Uses the ec256 PKI fixtures. Exit status 0 = all PASS.
set -u
cd "$(dirname "$0")/.."
P=tests/fixtures/pki; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cp scripts/go_interop/* "$W"/; cat $P/ec256-leaf.pem $P/ec256-int.pem > "$W/chain.pem"
cp $P/ec256-leaf.key.pem "$W/key.pem"; cp $P/ec256-root.pem "$W/root.pem"
(cd "$W" && go build -o gointerop .) || { echo "FAIL go build"; exit 1; }
cargo build --release --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
B=$PWD/target/release/examples/interop; fail=0
chk() { if grep -q "$2" "$3"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
port=47200
srv() { port=$((port+1)); (cd "$W" && ./gointerop server 127.0.0.1:$port > "$W/$1.out" 2>&1 &); sleep 1; }
srv a; timeout 20 $B client-verify 127.0.0.1:$port "$W/root.pem" ferro.test >/dev/null 2>&1; sleep 1
chk "FerroTLS client (default) -> Go server negotiates X25519MLKEM768" "curve=X25519MLKEM768" "$W/a.out"
srv b; FERRO_GROUPS=x25519 timeout 20 $B client-verify 127.0.0.1:$port "$W/root.pem" ferro.test >/dev/null 2>&1; sleep 1
chk "FerroTLS client without hybrid -> Go server uses X25519" "curve=X25519$" "$W/b.out"
srv c; FERRO_GROUPS=mlkem timeout 20 $B client-verify 127.0.0.1:$port "$W/root.pem" ferro.test >/dev/null 2>&1; sleep 1
chk "FerroTLS hybrid-only client -> Go server" "curve=X25519MLKEM768" "$W/c.out"
port=$((port+1)); (timeout 15 $B server 127.0.0.1:$port "$W/chain.pem" "$W/key.pem" > "$W/f.out" 2>&1 &); sleep 1
(cd "$W" && timeout 10 ./gointerop client 127.0.0.1:$port > "$W/g.out" 2>&1)
chk "Go client -> FerroTLS server negotiates X25519MLKEM768 and echoes" "curve=X25519MLKEM768" "$W/g.out"
chk "  ...and the echo arrives" "echo ping" "$W/g.out"
[ $fail = 0 ] && echo "ALL PASS"; exit $fail
