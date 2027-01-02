#!/bin/sh
# FFDHE (RFC 7919) groups in TLS 1.3 against OpenSSL, both directions, every group. Run from the crate root.
# FerroTLS only offers FFDHE when asked (FERRO_GROUPS=ffdheNNNN); this script does that on both roles.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); PIN=$($B gen "$D"); fail=0
CS=TLS_CHACHA20_POLY1305_SHA256
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
osl() { # wait for s_server (pid $sp is the timeout wrapper) to listen on its -accept port
  i=0
  while [ $i -lt 100 ]; do
    for c in $(pgrep -P $sp 2>/dev/null); do
      p=$(tr '\0' ' ' </proc/$c/cmdline 2>/dev/null | sed -n 's/.*-accept \([0-9][0-9]*\).*/\1/p')
      [ -n "$p" ] && { grep -qi ":$(printf '%04X' $p) [0-9A-F:]* 0A " /proc/net/tcp && return 0; }
    done
    sleep 0.1; i=$((i+1))
  done
  sleep 1; return 0
}
port=47600
for g in 2048 3072 4096 6144 8192; do
  port=$((port+2))
  # A: openssl s_client (ffdhe only) -> FerroTLS server (ffdhe only); s_client prints the negotiated group
  : > "$D/a$g.log"
  FERRO_GROUPS=ffdhe$g timeout 20 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/a$g.log" & sp=$!; up "$D/a$g.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 15 openssl s_client -connect 127.0.0.1:$port -tls1_3 -ciphersuites $CS -groups ffdhe$g \
        -sigalgs ed25519 -CAfile "$D/cert.pem" -verify_return_error 2>&1)
  echo "$out" | grep -q '^hello' && echo "$out" | grep -q "Server Temp Key: DH, $g bits" && grep -q 'VERSION: TLS 1.3' "$D/a$g.log" \
    && ok "A  ffdhe$g openssl client -> FerroTLS server" || { bad "A ffdhe$g"; echo "$out" | head -5; }
  kill $sp 2>/dev/null
  # B: FerroTLS client -> openssl s_server
  port=$((port+1))
  timeout 20 openssl s_server -accept $port -tls1_3 -ciphersuites $CS -groups ffdhe$g -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet \
    </dev/null >/dev/null 2>&1 & sp=$!; osl
  out=$(FERRO_GROUPS=ffdhe$g timeout 15 $B client 127.0.0.1:$port "$PIN" ferrotls.test 2>/dev/null); kill $sp 2>/dev/null
  [ "$out" = "sltorref morf gnip" ] && ok "B  ffdhe$g FerroTLS client -> openssl server" || bad "B ffdhe$g ($out)"
done
# C: a group the peer does not offer must fail closed (openssl client x25519 only against FerroTLS ffdhe2048-only server)
port=$((port+1)); : > "$D/c.log"
FERRO_GROUPS=ffdhe2048 timeout 10 $B server 127.0.0.1:$port "$D/cert.pem" "$D/key.pem" 2>"$D/c.log" & sp=$!; up "$D/c.log"
out=$( (printf 'hello\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$port -tls1_3 -groups X25519 -CAfile "$D/cert.pem" -brief 2>&1)
echo "$out" | grep -q '^hello' && bad "C no-common-group was not refused" || ok "C  no common group: refused"
kill $sp 2>/dev/null
# W: wolfSSL (its example programs only offer ffdhe2048 with -y), both directions, certificate chain verified
if [ -n "${WOLFSSL_EX:-}" ] && [ -x "$WOLFSSL_EX/client/client" ] && [ -n "${WOLFSSL_ROOT:-}" ]; then
  P=$D/pki; mkdir -p $P
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $P/ca.key -out $P/ca.pem -subj /CN=testca -days 5 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $P/k.pem -out $P/l.csr -subj /CN=localhost 2>/dev/null
  printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n' > $P/ext
  openssl x509 -req -in $P/l.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -out $P/c.pem -days 5 -extfile $P/ext 2>/dev/null
  port=$((port+1)); : > "$D/w1.log"
  FERRO_GROUPS=ffdhe2048 timeout 20 $B server 127.0.0.1:$port $P/c.pem $P/k.pem 2>"$D/w1.log" & sp=$!; up "$D/w1.log"
  out=$(cd "$WOLFSSL_ROOT" && echo hi | WOLFSSL_ROOT="$WOLFSSL_ROOT" timeout 10 "$WOLFSSL_EX/client/client" -h 127.0.0.1 -p $port -v 4 -A $P/ca.pem -y 2>&1)
  echo "$out" | grep -q "SSL curve name is FFDHE_2048" && echo "$out" | grep -q "hello wolfssl!" && ok "W1 ffdhe2048 wolfSSL client -> FerroTLS server" || { bad "W1"; echo "$out" | tail -3; }
  kill $sp 2>/dev/null
  port=$((port+1))
  (cd "$WOLFSSL_ROOT" && echo hi | WOLFSSL_ROOT="$WOLFSSL_ROOT" timeout 10 "$WOLFSSL_EX/server/server" -p $port -v 4 -c $P/c.pem -k $P/k.pem -y -i >"$D/w2.out" 2>&1 &)
  sleep 1.5
  out=$(FERRO_GROUPS=ffdhe2048 timeout 8 $B client-verify 127.0.0.1:$port $P/ca.pem localhost 2>&1)
  echo "$out" | grep -q "HANDSHAKE OK" && ok "W2 ffdhe2048 FerroTLS client -> wolfSSL server (handshake)" || { bad "W2"; echo "$out" | tail -3; }
else
  echo "SKIP  W (set WOLFSSL_EX and WOLFSSL_ROOT)"
fi
# X: Botan (BOTAN=<build dir with ./botan>, LD_LIBRARY_PATH set by this script), both directions, every group, certificate chain verified
if [ -n "${BOTAN:-}" ] && [ -x "$BOTAN/botan" ]; then
  export LD_LIBRARY_PATH="$BOTAN${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  P=$D/pki; mkdir -p $P
  if [ ! -f $P/c.pem ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $P/ca.key -out $P/ca.pem -subj /CN=testca -days 5 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $P/k.pem -out $P/l.csr -subj /CN=localhost 2>/dev/null
    printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n' > $P/ext
    openssl x509 -req -in $P/l.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -out $P/c.pem -days 5 -extfile $P/ext 2>/dev/null
  fi
  for g in 2048 3072 4096 6144 8192; do
    printf 'key_exchange_groups = ffdhe/ietf/%s\nallow_tls12 = false\nallow_tls13 = true\n' $g > $D/pol$g.txt
    port=$((port+1)); : > "$D/x1.log"
    FERRO_GROUPS=ffdhe$g timeout 20 $B server 127.0.0.1:$port $P/c.pem $P/k.pem 2>"$D/x1.log" >/dev/null & sp=$!; up "$D/x1.log"
    out=$( (echo hello; sleep 2) | timeout 15 "$BOTAN/botan" tls_client localhost --port=$port --policy=$D/pol$g.txt --trusted-cas=$P/ca.pem --tls-version=1.3 2>&1)
    echo "$out" | grep -q "Key exchange using ffdhe/ietf/$g" && echo "$out" | grep -q '^hello' && ok "X1 ffdhe$g Botan client -> FerroTLS server" || { bad "X1 ffdhe$g"; echo "$out" | tail -3; }
    kill $sp 2>/dev/null
    port=$((port+1))
    (timeout 20 "$BOTAN/botan" tls_server $P/c.pem $P/k.pem --port=$port --policy=$D/pol$g.txt >"$D/x2.log" 2>&1 &)
    i=0; while [ $i -lt 100 ]; do grep -qi ":$(printf '%04X' $port) [0-9A-F:]* 0A " /proc/net/tcp && break; sleep 0.1; i=$((i+1)); done
    out=$(FERRO_GROUPS=ffdhe$g timeout 10 $B client-verify 127.0.0.1:$port $P/ca.pem localhost 2>&1)
    echo "$out" | grep -q "HANDSHAKE OK" && echo "$out" | grep -q "ping from ferrotls" && ok "X2 ffdhe$g FerroTLS client -> Botan server" || { bad "X2 ffdhe$g"; echo "$out" | tail -3; }
    sleep 0.5
  done
else
  echo "SKIP  X (set BOTAN=<dir containing ./botan>)"
fi
# M: Mbed TLS (MBED=<build>/programs/ssl with ssl_client2 and ssl_server2), both directions, every group, certificate chain verified
if [ -n "${MBED:-}" ] && [ -x "$MBED/ssl_client2" ]; then
  P=$D/pki; mkdir -p $P
  if [ ! -f $P/c.pem ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $P/ca.key -out $P/ca.pem -subj /CN=testca -days 5 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $P/k.pem -out $P/l.csr -subj /CN=localhost 2>/dev/null
    printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n' > $P/ext
    openssl x509 -req -in $P/l.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -out $P/c.pem -days 5 -extfile $P/ext 2>/dev/null
  fi
  for g in 2048 3072 4096 6144 8192; do
    port=$((port+1)); : > "$D/m1.log"
    FERRO_GROUPS=ffdhe$g FERRO_HTTP=1 timeout 20 $B server 127.0.0.1:$port $P/c.pem $P/k.pem 2>"$D/m1.log" >/dev/null & sp=$!; up "$D/m1.log"
    out=$(timeout 15 "$MBED/ssl_client2" server_addr=127.0.0.1 server_port=$port server_name=localhost ca_file=$P/ca.pem force_version=tls13 groups=ffdhe$g request_page=hi 2>&1)
    echo "$out" | grep -q "Protocol is TLSv1.3" && echo "$out" | grep -q "Read from server" && grep -q 'VERSION: TLS 1.3' "$D/m1.log" && ok "M1 ffdhe$g Mbed TLS client -> FerroTLS server" || { bad "M1 ffdhe$g"; echo "$out" | tail -3; }
    kill $sp 2>/dev/null
    port=$((port+1))
    (timeout 20 "$MBED/ssl_server2" server_port=$port crt_file=$P/c.pem key_file=$P/k.pem groups=ffdhe$g force_version=tls13 >"$D/m2.log" 2>&1 &)
    i=0; while [ $i -lt 100 ]; do grep -qi ":$(printf '%04X' $port) [0-9A-F:]* 0A " /proc/net/tcp && break; sleep 0.1; i=$((i+1)); done
    out=$(FERRO_GROUPS=ffdhe$g timeout 10 $B client-verify 127.0.0.1:$port $P/ca.pem localhost 2>&1)
    echo "$out" | grep -q "HANDSHAKE OK" && echo "$out" | grep -q "Successful connection" && ok "M2 ffdhe$g FerroTLS client -> Mbed TLS server" || { bad "M2 ffdhe$g"; echo "$out" | tail -3; }
    sleep 0.5
  done
else
  echo "SKIP  M (set MBED=<build>/programs/ssl)"
fi
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"; exit $fail
