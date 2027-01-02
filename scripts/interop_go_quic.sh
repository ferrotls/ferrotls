#!/usr/bin/env bash
# FerroTLS's QUIC TLS hook against Go's crypto/tls QUICConn (an independent implementation), both roles. Dev-only.
# Checks that both sides derive the same traffic secrets per level, the same ALPN and each other's transport parameters.
# Needs Go >= 1.25 in PATH. Exit status 0 = all PASS.
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"; kill $(jobs -p) 2>/dev/null' EXIT
cp scripts/go_quic/* "$W"/
(cd "$W" && go build -o goquic .) || { echo "FAIL go build"; exit 1; }
cargo build --release --example interop --example quic_tls_hook >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
I=$PWD/target/release/examples/interop; F=$PWD/target/release/examples/quic_tls_hook; fail=0
$I gen-ca "$W" "quic CA" ferro.test >/dev/null 2>&1; $I issue "$W" ferro.test >/dev/null 2>&1
chk() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1"; echo "  go:    $2"; echo "  ferro: $3"; fail=1; fi; }
port=47500
secrets() { grep '^SECRET' "$1" | sort; }
# 1. Ferro client, Go server
port=$((port+1)); (cd "$W" && ./goquic server 127.0.0.1:$port cert.pem key.pem h3 > "$W/gs.out" 2>&1 &); sleep 1
timeout 20 $F client 127.0.0.1:$port "$W/ca.pem" ferro.test h3 > "$W/fc.out" 2>&1; sleep 1
grep -q '^DONE' "$W/fc.out" && echo "PASS  Ferro client completes against Go server" || { echo "FAIL  Ferro client"; cat "$W/fc.out" "$W/gs.out"; fail=1; }
chk "client/server secrets equal (Ferro client, Go server)" "$(secrets "$W/gs.out")" "$(secrets "$W/fc.out")"
chk "secret lines present (hs+1rtt, two directions)" "4" "$(secrets "$W/fc.out" | wc -l | tr -d ' ')"
chk "ALPN" "ALPN h3" "$(grep '^ALPN' "$W/fc.out")"
chk "Ferro client saw Go server's transport parameters" "PEERTP 0401cc" "$(grep '^PEERTP' "$W/fc.out")"
chk "Go server saw Ferro client's transport parameters" "PEERTP 0102aabb" "$(grep '^PEERTP' "$W/gs.out")"
# 2. Go client, Ferro server
port=$((port+1)); ($F server 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" h3 > "$W/fs.out" 2>&1 &); sleep 1
(cd "$W" && timeout 20 ./goquic client 127.0.0.1:$port ca.pem ferro.test h3 > "$W/gc.out" 2>&1); sleep 1
grep -q '^DONE' "$W/gc.out" && echo "PASS  Go client completes against Ferro server" || { echo "FAIL  Go client"; cat "$W/gc.out" "$W/fs.out"; fail=1; }
chk "client/server secrets equal (Go client, Ferro server)" "$(secrets "$W/gc.out")" "$(secrets "$W/fs.out")"
chk "Ferro server saw Go client's transport parameters" "PEERTP 0102aabb" "$(grep '^PEERTP' "$W/fs.out")"
chk "Go client saw Ferro server's transport parameters" "PEERTP 0401cc" "$(grep '^PEERTP' "$W/gc.out")"
# 3. ALPN mismatch: Go client offers h3, Ferro server speaks something else
port=$((port+1)); ($F server 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" other > "$W/fs2.out" 2>&1 &); sleep 1
(cd "$W" && timeout 20 ./goquic client 127.0.0.1:$port ca.pem ferro.test h3 > "$W/gc2.out" 2>&1); sleep 1
grep -q 'alert=Some(Alert(120))' "$W/fs2.out" && echo "PASS  ALPN mismatch: Ferro server reports no_application_protocol (120)" || { echo "FAIL  ALPN mismatch"; cat "$W/fs2.out"; fail=1; }
# 4. Encrypted Client Hello over QUIC (Go-generated X25519 config, public name public.ferro.test)
mkdir -p "$W/ech"; cp scripts/go_ech/* "$W/ech/"; (cd "$W/ech" && go build -o goech . && ./goech gen "$W/ech" public.ferro.test 7)
port=$((port+1)); (cd "$W" && GOQUIC_ECH_CONFIG=$W/ech/config.bin GOQUIC_ECH_KEY=$W/ech/key.bin ./goquic server 127.0.0.1:$port cert.pem key.pem h3 > "$W/gs3.out" 2>&1 &); sleep 1
FERRO_ECH_LIST=$W/ech/list.bin timeout 20 $F client 127.0.0.1:$port "$W/ca.pem" ferro.test h3 > "$W/fc3.out" 2>&1; sleep 1
chk "ECH over QUIC: Ferro client accepted by Go server" "ECH true" "$(grep '^ECH' "$W/fc3.out")"
chk "  ...Go server saw the inner name" "SNI ferro.test" "$(grep '^SNI' "$W/gs3.out")"
chk "  ...secrets equal" "$(secrets "$W/gs3.out")" "$(secrets "$W/fc3.out")"
port=$((port+1)); (FERRO_ECH_CONFIG=$W/ech/config.bin FERRO_ECH_KEY=$W/ech/key.bin $F server 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" h3 > "$W/fs3.out" 2>&1 &); sleep 1
(cd "$W" && GOQUIC_ECH_LIST=$W/ech/list.bin timeout 20 ./goquic client 127.0.0.1:$port ca.pem ferro.test h3 > "$W/gc3.out" 2>&1); sleep 1
chk "ECH over QUIC: Go client accepted by Ferro server" "ECH true" "$(grep '^ECH' "$W/gc3.out")"
chk "  ...Ferro server saw the inner name" "SNI ferro.test" "$(grep '^SNI' "$W/fs3.out")"
chk "  ...secrets equal" "$(secrets "$W/gc3.out")" "$(secrets "$W/fs3.out")"
# 5. 0-RTT over QUIC (two connections, the second resumes with early data); compare the second connection's lines
second() { awk '/^CONN 2/{f=1} f' "$1"; }
chk2() { grep -c "$1" "$2" | tr -d ' '; }
port=$((port+1)); (cd "$W" && GOQUIC_CONNS=2 GOQUIC_TICKETS=1 ./goquic server 127.0.0.1:$port cert.pem key.pem h3 > "$W/gs4.out" 2>&1 &); sleep 1
FERRO_CONNS=2 FERRO_EARLY=1 timeout 30 $F client 127.0.0.1:$port "$W/ca.pem" ferro.test h3 > "$W/fc4.out" 2>&1; sleep 1
chk "0-RTT: Ferro client resumes at Go server" "RESUMED true" "$(second "$W/fc4.out" | grep '^RESUMED')"
chk "  ...early secret reported on both sides, equal" "$(second "$W/gs4.out" | grep 'SECRET early' | sort)" "$(second "$W/fc4.out" | grep 'SECRET early' | sort)"
chk "  ...an early secret exists" "1" "$(second "$W/fc4.out" | grep -c 'SECRET early')"
chk "  ...no rejection" "0" "$(second "$W/fc4.out" | grep -c EARLY-REJECTED)"
chk "  ...1-RTT secrets equal" "$(second "$W/gs4.out" | grep 'SECRET onertt' | sort)" "$(second "$W/fc4.out" | grep 'SECRET onertt' | sort)"
port=$((port+1)); (FERRO_CONNS=2 FERRO_EARLY=1 $F server 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" h3 > "$W/fs4.out" 2>&1 &); sleep 1
(cd "$W" && GOQUIC_CONNS=2 timeout 30 ./goquic client 127.0.0.1:$port ca.pem ferro.test h3 > "$W/gc4.out" 2>&1); sleep 1
chk "0-RTT: Go client resumes at Ferro server" "RESUMED true" "$(second "$W/gc4.out" | grep '^RESUMED')"
chk "  ...early secret reported on both sides, equal" "$(second "$W/fs4.out" | grep 'SECRET early' | sort)" "$(second "$W/gc4.out" | grep 'SECRET early' | sort)"
chk "  ...an early secret exists" "1" "$(second "$W/gc4.out" | grep -c 'SECRET early')"
chk "  ...1-RTT secrets equal" "$(second "$W/fs4.out" | grep 'SECRET onertt' | sort)" "$(second "$W/gc4.out" | grep 'SECRET onertt' | sort)"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"; exit $fail
