#!/usr/bin/env bash
# FerroTLS's QUIC TLS hook inside REAL QUIC packets against aioquic (an independent Python QUIC stack), both roles, QUIC v1 and v2.
# examples/quic_real.rs is a minimal test-only packet layer (no loss recovery); the packet keys come from the hook.
# Needs: AIOQUIC=<a git checkout of github.com/aiortc/aioquic> and python3 with `cryptography`. aioquic's C buffer extension is
# built into a scratch copy, and stub modules replace service_identity / OpenSSL / certifi (certificate checks are off in the
# aioquic client; the Ferro client verifies the aioquic server's certificate for real). Exit status 0 = all PASS.
set -u
cd "$(dirname "$0")/.."
: "${AIOQUIC:?set AIOQUIC to an aioquic checkout}"
W=$(mktemp -d); trap 'rm -rf "$W"; kill $(jobs -p) 2>/dev/null' EXIT
cp -r "$AIOQUIC/src" "$W/aq"
INC=$(python3 -c "import sysconfig;print(sysconfig.get_paths()['include'])"); SUF=$(python3 -c "import sysconfig;print(sysconfig.get_config_var('EXT_SUFFIX'))")
gcc -shared -fPIC -O2 -I"$INC" "$W/aq/aioquic/_buffer.c" -o "$W/aq/aioquic/_buffer$SUF" || { echo "FAIL building aioquic buffer"; exit 1; }
mkdir -p "$W/stub/service_identity" "$W/stub/OpenSSL" "$W/stub/certifi"
printf 'class CertificateError(Exception): pass\nclass VerificationError(Exception): pass\n' > "$W/stub/service_identity/__init__.py"; : > "$W/stub/service_identity/cryptography.py"
printf 'class X509Store: pass\nclass X509StoreContext: pass\nclass X509StoreContextError(Exception): pass\nclass X509: pass\nFILETYPE_PEM=0\n' > "$W/stub/OpenSSL/crypto.py"; echo 'from . import crypto' > "$W/stub/OpenSSL/__init__.py"
echo "def where(): return '/dev/null'" > "$W/stub/certifi/__init__.py"
export PYTHONPATH="$W/aq:$W/stub"
cargo build --release --example interop --example quic_real >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
I=$PWD/target/release/examples/interop; R=$PWD/target/release/examples/quic_real; fail=0
$I gen-ca "$W" "quic CA" ferro.test >/dev/null 2>&1; $I issue "$W" ferro.test >/dev/null 2>&1
chk() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1"; echo "  want: $2"; echo "  got:  $3"; fail=1; fi; }
port=47600
for v in v1 v2; do
  # Ferro client -> aioquic server
  port=$((port+1)); (python3 scripts/aioquic_peer/server.py 127.0.0.1 $port "$W/cert.pem" "$W/key.pem" h3 $v > "$W/as_$v.out" 2>&1 &); sleep 2
  timeout 25 $R client 127.0.0.1:$port "$W/ca.pem" ferro.test h3 $v > "$W/fc_$v.out" 2>&1
  chk "$v Ferro client: handshake complete in real QUIC packets" "COMPLETE true" "$(grep '^COMPLETE' "$W/fc_$v.out")"
  chk "$v Ferro client: 1-RTT stream echoed by aioquic" "ECHO hello from ferrotls" "$(grep '^ECHO' "$W/fc_$v.out")"
  chk "$v Ferro client: ALPN" "ALPN h3" "$(grep '^ALPN' "$W/fc_$v.out")"
  grep -q "stream b'hello from ferrotls'" "$W/as_$v.out" && echo "PASS  $v aioquic server received the client's 1-RTT stream data" || { echo "FAIL  $v aioquic server saw no stream"; cat "$W/as_$v.out" "$W/fc_$v.out"; fail=1; }
  # aioquic client -> Ferro server
  port=$((port+1)); ($R server 127.0.0.1:$port "$W/cert.pem" "$W/key.pem" h3 $v > "$W/fs_$v.out" 2>&1 &); sleep 1
  timeout 25 python3 scripts/aioquic_peer/client.py 127.0.0.1 $port ferro.test h3 $v > "$W/ac_$v.out" 2>&1
  chk "$v aioquic client: handshake against Ferro server" "AIOQUIC-CLIENT handshake alpn=h3" "$(grep 'AIOQUIC-CLIENT handshake' "$W/ac_$v.out")"
  chk "$v aioquic client: stream echoed by Ferro server" "AIOQUIC-CLIENT echo b'hello from aioquic'" "$(grep 'AIOQUIC-CLIENT echo' "$W/ac_$v.out")"
  sleep 1
done
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"; exit $fail
