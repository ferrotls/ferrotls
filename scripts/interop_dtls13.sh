#!/bin/sh
# DTLS 1.3 interop of FerroTLS against wolfSSL's example server/client (built with --enable-dtls13). Run from the crate root.
#   WOLFSSL_EX=/path/to/wolfssl/examples  (directory holding server/server and client/client)  WOLFSSL_ROOT=/path/to/wolfssl (its examples need their cwd there)
# The resumption checks need wolfSSL built with session tickets and PSK (cmake -DWOLFSSL_SESSION_TICKET=yes -DWOLFSSL_PSK=yes).
# OpenSSL 3.0 has no DTLS 1.3, so wolfSSL is the only independent implementation checked here.
set -u
: "${WOLFSSL_EX:?set WOLFSSL_EX to the wolfSSL examples directory}"; : "${WOLFSSL_ROOT:?set WOLFSSL_ROOT to the wolfSSL source directory}"
cargo build --offline --release --example dtls13_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
HERE=$(pwd); B=$HERE/target/release/examples/dtls13_interop; D=$(mktemp -d); F=$HERE/tests/fixtures/pki; fail=0
cat "$F/ec256-leaf.pem" "$F/ec256-int.pem" > "$D/chain.pem"
# client certificates here are issued by the intermediate and sent alone, so the verifying side needs root and intermediate
cat "$F/ec256-root.pem" "$F/ec256-int.pem" > "$D/ca.pem"
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1" | cut -c1-${BADW:-160} | head -${BADH:-3}; fail=1; }
port=48600
np() { port=$((port+1)); }
wsrv() { (cd "$WOLFSSL_ROOT" && exec timeout 14 stdbuf -o0 -e0 "$WOLFSSL_EX/server/server" -u -v 4 -p $port -c "$D/chain.pem" -k "$F/ec256-leaf.key.pem" "$@" >"$D/s.out" 2>&1) & sp=$!; sleep 1; }
wcli() { (cd "$WOLFSSL_ROOT" && echo "hello wolfssl" | timeout 8 "$WOLFSSL_EX/client/client" -u -v 4 -h 127.0.0.1 -p $port -A "$F/ec256-root.pem" "$@" 2>&1); }
# wolfSSL answers 'I hear you fa shizzle!' only after it read our 23 bytes; its own 'Client message' line is sometimes missing from the
# redirected log (stdout buffering), so the debug log's read result is accepted as well
got_ping() { echo "$out" | grep -q 'I hear you' || grep -q 'read_internal, return 23' "$D/s.out" || grep -q 'ping from ferrotls dtls' "$D/s.out"; }
waitsrv() { i=0; while kill -0 $sp 2>/dev/null && [ $i -lt 40 ]; do sleep 0.1; i=$((i+1)); done; }
stop() { kill $sp 2>/dev/null; wait $sp 2>/dev/null; pkill -f "server/server .*-p $port " 2>/dev/null; true; }

# A: FerroTLS client -> wolfSSL server
a_case() { # label, wolf server args..., (client env in A_ENV)
  np; l=$1; shift; wsrv -d "$@"
  out=$(env "${A_ENV:-X=1}" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  waitsrv # wolfSSL prints what it received when it exits; search its log only after that
  echo "$out" | grep -q 'VERSION: DTLS 1.3' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "A  client -> wolfSSL: $l" || { bad "A $l ($out)"; [ -n "${DEBUG_WOLF:-}" ] && cp "$D/s.out" /tmp/failed_s.out;  }
  stop
}
a_case "plain (HelloRetryRequest with cookie, certificate chain)"
A_ENV="FERRO_MTU=300" a_case "small MTU (flights fragmented, ACKs)"
A_ENV="FERRO_EXPORT=EXPERIMENTAL-test" a_case "exporter run"
PIN=$(openssl x509 -in "$F/ec256-leaf.pem" -outform der | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n' | tr a-f A-F | sed 's/../&:/g; s/:$//')
A_ENV="FERRO_PIN=sha-256 $PIN" a_case "pinned server fingerprint (no chain validation)"

# KeyUpdate: FerroTLS asks, then wolfSSL answers with its own KeyUpdate and keeps talking under the new keys; and wolfSSL starts one
A_ENV="FERRO_KEYUPDATE=1" a_case "KeyUpdate started by FerroTLS (wolfSSL processes it and answers)"
grep -q 'DoTls13KeyUpdate' "$D/s.out" && ok "A  wolfSSL saw the KeyUpdate" || bad "A wolfSSL did not log a KeyUpdate"
np; wsrv -d -U
out=$(timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'I hear you' && grep -q 'SendTls13KeyUpdate' "$D/s.out" && ok "A  KeyUpdate started by wolfSSL, FerroTLS reads the answer under the new keys" || bad "A-KU(wolf) ($out)"
stop

# A-resume: two FerroTLS connections in a row; the second offers the NewSessionTicket wolfSSL sent and must resume (wolfSSL checks the binder)
np; wsrv -d -i -r
out=$(FERRO_ROUNDS=2 timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
[ "$(echo "$out" | grep 'RESUMED' | tr -d '\n ')" = "RESUMED:falseRESUMED:true" ] && grep -q 'DoClientTicket' "$D/s.out" && ok "A  second connection resumes from wolfSSL's ticket (PSK binder verified by wolfSSL)" || bad "A-resume ($out)"
stop

# A-mTLS: FerroTLS client presents a certificate
np; wsrv -A "$D/ca.pem"
out=$(FERRO_CLIENT_CERT="$F/cl-ec256.pem" FERRO_CLIENT_KEY="$F/cl-ec256.key.pem" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "A-mTLS client certificate accepted by wolfSSL" || bad "A-mTLS ($out)"
stop

# B: wolfSSL client -> FerroTLS server
b_case() { # label, server env (B_ENV), wolf client args...
  np; l=$1; shift
  (cd "$HERE" && env ${B_ENV:-X=1} timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
  out=$(wcli "$@")
  echo "$out" | grep -q 'SSL version is DTLSv1.3' && grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "B  wolfSSL -> server: $l" || bad "B $l ($out)"
  stop
}
b_case "plain (stateless cookie)" -d
B_ENV="FERRO_COOKIE=0" b_case "no cookie exchange" -d
B_ENV="FERRO_MTU=300" b_case "small MTU" -d
B_ENV="FERRO_CLIENT_CA=$D/ca.pem FERRO_CLIENT_REQUIRED=1" b_case "client certificate required" -d -c "$F/cl-ec256.pem" -k "$F/cl-ec256.key.pem"

# B-resume: wolfSSL reconnects with the ticket the FerroTLS server issued; FerroTLS checks the binder and resumes
np
(cd "$HERE" && FERRO_TICKETS=1 FERRO_SESSIONS=2 timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -r)
[ "$(grep 'RESUMED' "$D/f.out" | tr -d '\n ')" = "RESUMED:falseRESUMED:true" ] && echo "$out" | grep -q 'resumed session' && ok "B  wolfSSL resumes from the FerroTLS server's ticket (binder verified by FerroTLS)" || bad "B-resume ($out)"
stop

# PSK: external pre-shared key (RFC 8446 section 4.2.11), SHA-256 (wolfSSL derives the key from a fixed pattern; the 384 variant needs a wolfSSL built with AES-256 and SHA-384).
# wolfSSL appends the hash name to the identity of a TLS 1.3 PSK ("Client_identity" + "SHA256"); the FerroTLS server is told that identity.
PSKHEX=$(python3 -c "
b=1;o=''
for i in range(32):
    if b>=0x100: b=1
    o+='%02x'%b; b+=0x22
print(o)")
np; wsrv -d -s
out=$(FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
waitsrv
echo "$out" | grep -q 'PSK: true' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "PSK  FerroTLS client -> wolfSSL server (external PSK, no certificate)" || bad "PSK client ($out)"
stop
np
(cd "$HERE" && FERRO_PSK="Client_identitySHA256:$PSKHEX:sha256" timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -s)
grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'PSK: Some("Client_identitySHA256")' "$D/f.out" && grep -q 'PEER CERTS: 0' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "PSK  wolfSSL client -> FerroTLS server (external PSK, no certificate)" || bad "PSK server ($out)"
stop

# PSK-MULTI: the client offers a PSK the server does not know first, then the real one (several PSKs in one hello)
np; wsrv -d -s
out=$(FERRO_PSK_DECOY=1 FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
waitsrv
echo "$out" | grep -q 'PSK: true' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "PSK-MULTI  FerroTLS client offers two PSKs -> wolfSSL server takes the second" || bad "PSK-MULTI client ($out)"
stop

# PSK-KE: psk_ke (PSK without a key exchange; wolfSSL -K), both directions
np; wsrv -d -s -K
out=$(FERRO_PSK_KE=only FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
waitsrv
echo "$out" | grep -q 'PSK: true KE: true' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "PSK-KE  FerroTLS client -> wolfSSL server (psk_ke, no key exchange)" || bad "PSK-KE client ($out)"
stop
np
(cd "$HERE" && FERRO_PSK_KE=only FERRO_PSK="Client_identitySHA256:$PSKHEX:sha256" timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -s -K)
grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'KE: true' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "PSK-KE  wolfSSL client -> FerroTLS server (psk_ke, no key exchange)" || bad "PSK-KE server ($out)"
stop

# PSK-ONLY: FerroTLS side has no certificate and no trust roots at all
np; wsrv -d -s
out=$(FERRO_PSK_ONLY=1 FERRO_PSK="Client_identity:$PSKHEX:sha256" timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
waitsrv
echo "$out" | grep -q 'PSK: true' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "PSK-ONLY  FerroTLS client without trust roots -> wolfSSL server" || bad "PSK-ONLY client ($out)"
stop
np
(cd "$HERE" && FERRO_PSK_ONLY=1 FERRO_PSK="Client_identitySHA256:$PSKHEX:sha256" timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -s)
grep -q 'HANDSHAKE OK' "$D/f.out" && grep -q 'PSK: Some' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "PSK-ONLY  wolfSSL client -> FerroTLS server without a certificate" || bad "PSK-ONLY server ($out)"
stop

# B-KU: wolfSSL starts a KeyUpdate before its data; FerroTLS starts one after it
np
(cd "$HERE" && timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d -I)
echo "$out" | grep -q 'DoTls13KeyUpdate' && grep -q 'hello wolfssl' "$D/f.out" && ok "B  KeyUpdate started by wolfSSL, FerroTLS server keeps working" || bad "B-KU(wolf) ($out)"
stop
np
(cd "$HERE" && FERRO_KEYUPDATE=1 timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d)
echo "$out" | grep -q 'DoTls13KeyUpdate' && echo "$out" | grep -q 'SSL version is DTLSv1.3' && ok "B  KeyUpdate started by the FerroTLS server is processed by wolfSSL" || bad "B-KU(ferro) ($out)"
stop

# Connection IDs (RFC 9146): needs a wolfSSL built with -DWOLFSSL_DTLS_CID=yes; WOLFSSL_CID_EX is its examples directory (skipped when unset)
if [ -n "${WOLFSSL_CID_EX:-}" ]; then
  SAVE_EX=$WOLFSSL_EX; WOLFSSL_EX=$WOLFSSL_CID_EX
  np; wsrv -d --cid wolf
  out=$(FERRO_CID=4 timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  waitsrv
  echo "$out" | grep -q 'HANDSHAKE OK' && echo "$out" | grep -q 'peer=Some("776f6c66")' && grep -q 'CID extension was negotiated' "$D/s.out" && got_ping && ok "A-CID  FerroTLS client and wolfSSL server agree on connection IDs and talk through them" || bad "A-CID ($out)"
  stop
  np
  (cd "$HERE" && FERRO_CID=4 timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
  out=$(wcli -d --cid abcd)
  echo "$out" | grep -q 'CID extension was negotiated' && grep -q 'peer=Some("61626364")' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "B-CID  wolfSSL client and FerroTLS server agree on connection IDs and talk through them" || bad "B-CID ($out)"
  stop
  np; wsrv -d
  out=$(FERRO_CID=4 timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  waitsrv
  echo "$out" | grep -q 'HANDSHAKE OK' && echo "$out" | grep -q 'peer=None' && got_ping && ok "A-CID  a server that does not answer the extension: FerroTLS runs without IDs" || bad "A-CID-declined ($out)"
  stop
  # NewConnectionId (RFC 9147 section 9): FerroTLS issues a new ID with cid_immediate; wolfSSL must switch to it and everything it sends afterwards must carry it
  np; wsrv -d --cid wolf
  out=$(FERRO_CID=4 FERRO_CID_UPDATE=1 timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  waitsrv
  new=$(echo "$out" | sed -n 's/^NEWCID: //p')
  [ -n "$new" ] && [ "$(echo "$out" | sed -n 's/^RXCID: //p' | tail -1)" = "$new" ] && echo "$out" | sed -n 's/^RXCID: //p' | head -1 | grep -qv "^$new\$" && got_ping && ok "A-CID-UPDATE  wolfSSL switches to the ID FerroTLS issued with NewConnectionId (cid_immediate)" || bad "A-CID-UPDATE ($out)"
  stop
  # the same for DTLS 1.2 (tls12_cid records)
  cargo build --offline --release --example dtls_interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
  B12=$HERE/target/release/examples/dtls_interop
  np; wsrv -d -v 3 --cid wolf
  out=$(FERRO_CID=4 timeout 12 $B12 client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  waitsrv
  echo "$out" | grep -q 'VERSION: DTLS 1.2' && echo "$out" | grep -q 'peer=Some("776f6c66")' && grep -q 'CID extension was negotiated' "$D/s.out" && got_ping && ok "A-CID12  FerroTLS DTLS 1.2 client and wolfSSL server agree on connection IDs (tls12_cid records both ways)" || bad "A-CID12 ($out)"
  stop
  np
  (cd "$HERE" && FERRO_CID=4 timeout 12 $B12 server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
  out=$(wcli -d -v 3 --cid abcd)
  echo "$out" | grep -q 'CID extension was negotiated' && grep -q 'peer=Some("61626364")' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "B-CID12  wolfSSL DTLS 1.2 client and FerroTLS server agree on connection IDs (tls12_cid records both ways)" || bad "B-CID12 ($out)"
  stop
  WOLFSSL_EX=$SAVE_EX
fi

# C: one FerroTLS listener for both versions (needs openssl for the 1.2 client; skipped without it)
cargo build --offline --release --example dtls_auto_server >/dev/null 2>&1 || { echo "build failed"; exit 1; }
AS=$HERE/target/release/examples/dtls_auto_server
np
(timeout 12 $AS $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
out=$(wcli -d)
echo "$out" | grep -q 'SSL version is DTLSv1.3' && grep -q 'VERSION: DTLS 1.3' "$D/f.out" && ok "C  combined listener: wolfSSL DTLS 1.3 client" || bad "C wolfSSL ($out)"
stop
if command -v openssl >/dev/null 2>&1; then
  np
  (timeout 12 $AS $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
  out=$( (echo "hello from openssl"; sleep 2) | timeout 8 openssl s_client -dtls1_2 -connect 127.0.0.1:$port -CAfile "$F/ec256-root.pem" -verify_return_error 2>&1)
  echo "$out" | grep -q 'DTLSv1.2' && grep -q 'VERSION: DTLS 1.2' "$D/f.out" && grep -q 'hello from openssl' "$D/f.out" && ok "C  combined listener: OpenSSL DTLS 1.2 client (sentinel does not upset it)" || bad "C openssl ($out)"
  stop
fi

# D: one ClientHello for both versions (FerroTLS dual client): a DTLS 1.3 server must give 1.3, DTLS 1.2-only servers (wolfSSL, OpenSSL) must give 1.2
cargo build --offline --release --example dtls_dual_client >/dev/null 2>&1 || { echo "build failed"; exit 1; }
DC=$HERE/target/release/examples/dtls_dual_client
np; wsrv -d
out=$(timeout 12 $DC 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
waitsrv
echo "$out" | grep -q 'VERSION: DTLS 1.3' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "D  dual client -> wolfSSL DTLS 1.3 server: DTLS 1.3" || bad "D wolfSSL 1.3 ($out)"
stop
np; wsrv -d -v 3
out=$(timeout 12 $DC 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
waitsrv
echo "$out" | grep -q 'VERSION: DTLS 1.2' && echo "$out" | grep -q 'HANDSHAKE OK' && got_ping && ok "D  dual client -> wolfSSL DTLS 1.2-only server: falls back to DTLS 1.2 (cookie round, same ClientHello)" || bad "D wolfSSL 1.2 ($out)"
stop
if command -v openssl >/dev/null 2>&1; then
  # without -listen OpenSSL answers the first ClientHello itself; with it, it runs the HelloVerifyRequest round first
  for mode in "direct answer:" "HelloVerifyRequest round:-listen"; do
    np
    (printf 'reply from openssl\n'; sleep 3) | timeout 10 openssl s_server -dtls1_2 -accept 127.0.0.1:$port -cert "$F/ec256-leaf.pem" -cert_chain "$F/ec256-int.pem" -key "$F/ec256-leaf.key.pem" -naccept 1 ${mode#*:} >"$D/o.out" 2>&1 & sp=$!; sleep 1
    out=$(timeout 12 $DC 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
    echo "$out" | grep -q 'VERSION: DTLS 1.2' && echo "$out" | grep -q 'HANDSHAKE OK' && echo "$out" | grep -q 'reply from openssl' && ok "D  dual client -> OpenSSL DTLS 1.2-only server (${mode%%:*}): falls back to DTLS 1.2" || bad "D openssl ${mode%%:*} ($out)"
    kill $sp 2>/dev/null; wait $sp 2>/dev/null
  done
fi

# E: the post-quantum hybrid X25519MLKEM768 (0x11ec). Needs a wolfSSL built with ML-KEM, PQC hybrids and X25519 (WOLFSSL_PQC_EX = its examples directory).
# wolfSSL puts no key share in its first hello (it would not fit a datagram) and waits for a HelloRetryRequest that asks for the hybrid;
# FerroTLS lists the hybrid and answers such a request with a second ClientHello that is split over datagrams.
if [ -n "${WOLFSSL_PQC_EX:-}" ]; then
  np; (cd "$WOLFSSL_ROOT" && exec timeout 14 stdbuf -o0 -e0 "$WOLFSSL_PQC_EX/server/server" -u -v 4 -p $port -c "$D/chain.pem" -k "$F/ec256-leaf.key.pem" -d --pqc X25519MLKEM768 >"$D/s.out" 2>&1) & sp=$!; sleep 1
  out=$(timeout 12 $B client 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  waitsrv
  echo "$out" | grep -q 'GROUP: 11ec' && echo "$out" | grep -q 'VERSION: DTLS 1.3' && got_ping && ok "E  FerroTLS client <-> wolfSSL server restricted to X25519MLKEM768: hybrid key exchange (HelloRetryRequest, split second hello)" || bad "E client ($out)"
  stop
  for cookie in 1 0; do
    np
    (cd "$HERE" && FERRO_COOKIE=$cookie timeout 12 $B server $port "$D/chain.pem" "$F/ec256-leaf.key.pem" >"$D/f.out" 2>&1) & sp=$!; sleep 1
    out=$(cd "$WOLFSSL_ROOT" && echo "hello wolfssl" | timeout 8 "$WOLFSSL_PQC_EX/client/client" -u -v 4 -h 127.0.0.1 -p $port -A "$F/ec256-root.pem" -d --pqc X25519MLKEM768 2>&1)
    sleep 1
    echo "$out" | grep -q 'Using Post-Quantum KEM: X25519MLKEM768' && grep -q 'GROUP: 11ec' "$D/f.out" && grep -q 'hello wolfssl' "$D/f.out" && ok "E  wolfSSL client with X25519MLKEM768 -> FerroTLS server (cookie=$cookie): hybrid key exchange" || bad "E server cookie=$cookie ($out)"
    stop
  done
fi

echo; [ $fail = 0 ] && echo "all DTLS 1.3 interop cases passed" || echo "SOME CASES FAILED"
rm -rf "$D"; exit $fail
