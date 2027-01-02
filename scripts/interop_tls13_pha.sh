#!/bin/bash
# TLS 1.3 post-handshake client authentication (RFC 8446 section 4.6.2) against OpenSSL (needs `openssl`, `python3`, `cargo`).
#   A  OpenSSL s_client -enable_pha (certificate from a CA the server trusts)  ->  FerroTLS server that asks AFTER the handshake
#   B  FerroTLS client with an identity  ->  Python ssl server (OpenSSL) calling verify_client_post_handshake()
#   C  A's client with a certificate from an unknown CA: the FerroTLS server must refuse it (state never Authenticated)
# Run from the crate root.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); PIN=$($B gen "$D" | tail -1); fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }

mkca() { # name -> $D/<name>.pem/.key and a client cert $D/<name>-cl.pem/.key
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/$1.key" -out "$D/$1.pem" -subj "/CN=$1" -days 2 \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/$1-cl.key" -out "$D/$1-cl.csr" -subj "/CN=$1 client" >/dev/null 2>&1
  printf 'extendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n' > "$D/ext.cnf"
  openssl x509 -req -in "$D/$1-cl.csr" -CA "$D/$1.pem" -CAkey "$D/$1.key" -CAcreateserial -out "$D/$1-cl.pem" -days 2 -extfile "$D/ext.cnf" >/dev/null 2>&1
}
mkca good; mkca other

# A
: > "$D/a.log"
FERRO_CLIENT_CA="$D/good.pem" FERRO_POST_AUTH=1 timeout 12 $B server 127.0.0.1:47311 "$D/cert.pem" "$D/key.pem" 2>"$D/a.log" & sp=$!; up "$D/a.log"
(printf 'hello\n'; sleep 2; printf 'again\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:47311 -tls1_3 -enable_pha \
  -cert "$D/good-cl.pem" -key "$D/good-cl.key" -CAfile "$D/cert.pem" -quiet >/dev/null 2>&1
sleep 1; kill $sp 2>/dev/null
grep -q "CLIENT CERTS: 0" "$D/a.log" && grep -q "POST AUTH STATE: Authenticated CERTS: 1" "$D/a.log" \
  && ok "A  openssl client -> FerroTLS server asks after the handshake (Authenticated, 1 certificate)" || { bad "A"; cat "$D/a.log"; }

# B
python3 - "$D" <<'PY' > "$D/b.log" 2>&1 &
import ssl, socket, sys
d = sys.argv[1]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(d + "/cert.pem", d + "/key.pem")
ctx.load_verify_locations(d + "/good.pem")
ctx.verify_mode = ssl.CERT_OPTIONAL
ctx.post_handshake_auth = True
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 47312)); s.listen(1)
print("listening", flush=True)
c, _ = s.accept()
t = ctx.wrap_socket(c, server_side=True)
print("before:", t.getpeercert(), flush=True)
t.recv(100)
t.verify_client_post_handshake()
t.write(b"asked\n")
try: t.recv(100)
except Exception as e: print("recv error:", e, flush=True)
print("after:", t.getpeercert(), flush=True)
PY
sp=$!; up "$D/b.log"
FERRO_CLIENT_CERT="$D/good-cl.pem" FERRO_CLIENT_KEY="$D/good-cl.key" timeout 8 $B client 127.0.0.1:47312 "$PIN" ferrotls.test >/dev/null 2>&1
sleep 1; kill $sp 2>/dev/null
grep -q "^before: None" "$D/b.log" && grep -q "^after: {.*good client" "$D/b.log" \
  && ok "B  FerroTLS client answers OpenSSL's post-handshake request (OpenSSL verified the certificate)" || { bad "B"; cat "$D/b.log"; }

# C
: > "$D/c.log"
FERRO_CLIENT_CA="$D/good.pem" FERRO_POST_AUTH=1 timeout 12 $B server 127.0.0.1:47313 "$D/cert.pem" "$D/key.pem" 2>"$D/c.log" & sp=$!; up "$D/c.log"
(printf 'hello\n'; sleep 2; printf 'again\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:47313 -tls1_3 -enable_pha \
  -cert "$D/other-cl.pem" -key "$D/other-cl.key" -CAfile "$D/cert.pem" -quiet >/dev/null 2>&1
sleep 1; kill $sp 2>/dev/null
grep -q "POST AUTH REQUESTED" "$D/c.log" && ! grep -q "Authenticated" "$D/c.log" && grep -q "READ ERROR" "$D/c.log" \
  && ok "C  a certificate from an unknown CA is refused after the handshake" || { bad "C"; cat "$D/c.log"; }

rm -rf "$D"; exit $fail
