#!/bin/sh
# Interop of FerroTLS against NSS (Mozilla's selfserv server and tstclnt client). Run from the crate root.
#   NSS_DIST=/path/to/nss/dist/<OBJ dir>  sh scripts/interop_nss.sh      (holds bin/ and lib/)
# Build: git clone --depth 1 https://github.com/nss-dev/nss; git clone --depth 1 https://github.com/mozilla/nspr (side by side);
#   cd nss; BUILD_OPT=1 USE_64=1 NSS_DISABLE_GTESTS=1 NSS_DISABLE_DBM=1 make nss_build_all       (NO -j: the objects list is read from sub-make output)
# selfserv of this NSS aborts at startup with "PR_SetFDInheritable returned error -5987" on this machine: the check in
# cmd/selfserv/selfserv.c (the single-process branch) was made non-fatal in the local build, nothing else was changed.
# Needs "127.0.0.1 ferro.test public.ferro.test" in /etc/hosts (the second name only for the ECH checks) (tstclnt resolves the host name it verifies).
set -u
NSS=${NSS_DIST:-}; [ -x "$NSS/bin/selfserv" ] || { echo "set NSS_DIST to the NSS dist directory (holding bin/selfserv)"; exit 2; }
export LD_LIBRARY_PATH="$NSS/lib"; SS=$NSS/bin/selfserv; TC=$NSS/bin/tstclnt; CU=$NSS/bin/certutil; PK=$NSS/bin/pk12util
getent hosts ferro.test >/dev/null 2>&1 || { echo "SKIP  no 127.0.0.1 ferro.test in /etc/hosts"; exit 0; }
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); F=tests/fixtures/pki; fail=0
# DEAD_PEERS=1: self-test of the checks. selfserv, tstclnt and the FerroTLS example are replaced by `true`, so nothing is ever received. Every check
# that still PASSES then asserts only an absence ([negative control] lines are expected to; a PASS without that tag would be a vacuous positive check).
[ -n "${DEAD_PEERS:-}" ] && { SS=true; TC=true; B=true; }
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
port=49700; np() { port=$((port+1)); }
# the NSS database: three server identities (nick srv-ec256 / srv-rsa / srv-ec384), the client identity (cl) and the roots
mkdir "$D/db"; "$CU" -N -d sql:$D/db --empty-password >/dev/null 2>&1
for k in ec256 rsa ec384; do
  openssl pkcs12 -export -inkey $F/$k-leaf.key.pem -in $F/$k-leaf.pem -certfile $F/$k-int.pem -name srv-$k -passout pass:x -out $D/$k.p12 2>/dev/null
  "$PK" -i $D/$k.p12 -d sql:$D/db -W x >/dev/null 2>&1; "$CU" -A -d sql:$D/db -n root-$k -t "CT,," -i $F/$k-root.pem >/dev/null 2>&1
  cat $F/$k-leaf.pem $F/$k-int.pem > $D/$k-chain.pem
done
openssl pkcs12 -export -inkey $F/cl-ec256.key.pem -in $F/cl-ec256.pem -certfile $F/ec256-int.pem -name cl -passout pass:x -out $D/cl.p12 2>/dev/null; "$PK" -i $D/cl.p12 -d sql:$D/db -W x >/dev/null 2>&1
cat $F/cl-ec256.pem $F/ec256-int.pem > $D/cl-chain.pem; cat $F/ec256-root.pem $F/ec256-int.pem > $D/ca-bundle.pem
"$CU" -L -d sql:$D/db 2>/dev/null | grep -q srv-ec256 || { echo "FAIL  the NSS database was not built"; exit 1; }

# A: FerroTLS client -> selfserv. label, kind (ec256|rsa|ec384), selfserv args, ferro env, regex the client output must match
a() {
  l=$1; k=$2; sargs=$3; cenv=$4; want=${5:-HANDSHAKE OK}; np
  timeout 14 "$SS" -d sql:$D/db -p $port -n srv-$k -v $sargs >"$D/s.log" 2>&1 & sp=$!; sleep 1.5
  out=$(env $cenv timeout 8 $B client-verify 127.0.0.1:$port "$F/$k-root.pem" ferro.test 2>&1); sleep 0.5
  echo "$out" | grep -Eq "$want" && ok "A  $l" || bad "A $l ($(echo "$out" | tail -2 | tr '\n' ' ') | $(tail -2 "$D/s.log" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
a "TLS 1.3 ECDSA P-256"       ec256 "-V tls1.3:tls1.3" "FERRO_NO_TLS12=1"
a "TLS 1.3 ECDSA P-384"       ec384 "-V tls1.3:tls1.3" "FERRO_NO_TLS12=1"
a "TLS 1.3 RSA-PSS"           rsa   "-V tls1.3:tls1.3" "FERRO_NO_TLS12=1"
a "TLS 1.2 ECDSA P-256 (EMS)" ec256 "-V tls1.2:tls1.2 -G" "FERRO_TLS12_ONLY=1"
a "TLS 1.2 ECDSA P-384 (EMS)" ec384 "-V tls1.2:tls1.2 -G" "FERRO_TLS12_ONLY=1"
a "TLS 1.2 RSA (EMS)"         rsa   "-V tls1.2:tls1.2 -G" "FERRO_TLS12_ONLY=1"
a "TLS 1.3 group x25519"      ec256 "-V tls1.3:tls1.3 -I x25519" "FERRO_NO_TLS12=1 FERRO_GROUPS=x25519"
a "TLS 1.3 group secp256r1"   ec256 "-V tls1.3:tls1.3 -I P256" "FERRO_NO_TLS12=1 FERRO_GROUPS=p256"
a "TLS 1.3 group secp384r1"   ec256 "-V tls1.3:tls1.3 -I P384" "FERRO_NO_TLS12=1 FERRO_GROUPS=p384"
a "TLS 1.3 group ffdhe2048 (opt-in)" ec256 "-V tls1.3:tls1.3 -I FF2048" "FERRO_NO_TLS12=1 FERRO_GROUPS=ffdhe2048"
a "TLS 1.3 group ffdhe3072 (opt-in)" ec256 "-V tls1.3:tls1.3 -I FF3072" "FERRO_NO_TLS12=1 FERRO_GROUPS=ffdhe3072"
a "TLS 1.3 group ffdhe4096 (opt-in)" ec256 "-V tls1.3:tls1.3 -I FF4096" "FERRO_NO_TLS12=1 FERRO_GROUPS=ffdhe4096"
a "TLS 1.3 HelloRetryRequest (FerroTLS offers x25519 first, NSS only secp256r1)" ec256 "-V tls1.3:tls1.3 -I P256" "FERRO_NO_TLS12=1 FERRO_GROUPS=x25519,p256"
# certificate compression (RFC 8879, zlib): selfserv -q / tstclnt --zlib-certificate-compression are NSS's own zlib implementation
a "certificate compression: FerroTLS offers, selfserv -q sends a CompressedCertificate (TLS 1.3, P-256 chain)" ec256 "-V tls1.3:tls1.3 -q" "FERRO_NO_TLS12=1 FERRO_CERT_COMP=1" 'CERT_COMPRESSED: true'
a "certificate compression: same with an RSA chain" rsa "-V tls1.3:tls1.3 -q" "FERRO_NO_TLS12=1 FERRO_CERT_COMP=1" 'CERT_COMPRESSED: true'
a "certificate compression: selfserv without -q does not compress [negative control]" ec256 "-V tls1.3:tls1.3" "FERRO_NO_TLS12=1 FERRO_CERT_COMP=1" 'CERT_COMPRESSED: false'
a "certificate compression: FerroTLS does not offer, selfserv -q does not compress [negative control]" ec256 "-V tls1.3:tls1.3 -q" "FERRO_NO_TLS12=1" 'CERT_COMPRESSED: false'
a "ALPN http/1.1 (TLS 1.3)"   ec256 "-V tls1.3:tls1.3 -Q" "FERRO_NO_TLS12=1 FERRO_ALPN=http/1.1" 'ALPN: http/1.1'
a "ALPN http/1.1 (TLS 1.2)"   ec256 "-V tls1.2:tls1.2 -G -Q" "FERRO_TLS12_ONLY=1 FERRO_ALPN=http/1.1" 'ALPN: http/1.1'
a "tickets: FerroTLS resumes (TLS 1.3)" ec256 "-V tls1.3:tls1.3 -u" "FERRO_NO_TLS12=1 FERRO_RESUME=1 FERRO_NO_TALK=1" 'RESUMED: true'
a "tickets: FerroTLS resumes (TLS 1.2)" ec256 "-V tls1.2:tls1.2 -G -u" "FERRO_TLS12_ONLY=1 FERRO_RESUME=1 FERRO_NO_TALK=1" 'RESUMED: true'
CC="FERRO_CLIENT_CERT=$D/cl-chain.pem FERRO_CLIENT_KEY=$F/cl-ec256.key.pem"
a "client certificate required (TLS 1.3)" ec256 "-V tls1.3:tls1.3 -r -r" "FERRO_NO_TLS12=1 $CC"
a "client certificate required (TLS 1.2)" ec256 "-V tls1.2:tls1.2 -G -r -r" "FERRO_TLS12_ONLY=1 $CC"
# client certificate compression (RFC 8879 section 4.1): selfserv -q puts compress_certificate into its CertificateRequest (-r -r asks for a client certificate)
a "client certificate compression: selfserv -q accepts it, FerroTLS client sends a CompressedCertificate" ec256 "-V tls1.3:tls1.3 -q -r -r" "FERRO_NO_TLS12=1 FERRO_CERT_COMP=1 $CC" 'CLIENT_CERT_COMPRESSED: true'
a "client certificate compression: FerroTLS client did not opt in [negative control]" ec256 "-V tls1.3:tls1.3 -q -r -r" "FERRO_NO_TLS12=1 $CC" 'CLIENT_CERT_COMPRESSED: false'
a "client certificate compression: selfserv without -q does not ask for it [negative control]" ec256 "-V tls1.3:tls1.3 -r -r" "FERRO_NO_TLS12=1 FERRO_CERT_COMP=1 $CC" 'CLIENT_CERT_COMPRESSED: false'
# negative control: no certificate sent, NSS requires one -> NSS sends alert 116 (certificate_required) which the FerroTLS client reports.
# (An earlier version of this control looked for the client's subject in selfserv's log; selfserv never prints it, so that control could not fail.)
np; timeout 14 "$SS" -d sql:$D/db -p $port -n srv-ec256 -v -V tls1.3:tls1.3 -r -r >"$D/s.log" 2>&1 & sp=$!; sleep 1.5
out=$(FERRO_NO_TLS12=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -q 'READ FAILED: peer sent fatal alert 116' && ok "A  no client certificate sent, NSS requires one: alert 116 certificate_required [negative control]" || bad "A neg client cert ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; timeout 14 "$SS" -d sql:$D/db -p $port -n srv-ec256 -v -V tls1.2:tls1.2 -G -r -r >"$D/s.log" 2>&1 & sp=$!; sleep 1.5
out=$(FERRO_TLS12_ONLY=1 timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
echo "$out" | grep -qi 'alert 40\|alert 42\|alert 116\|FAILED' && ! echo "$out" | grep -q 'HANDSHAKE OK' && ok "A  no client certificate sent, NSS requires one (TLS 1.2): the handshake fails [negative control]" || bad "A neg client cert 1.2 ($(echo "$out" | tail -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# A (post-handshake authentication): selfserv -E with three -r asks for a certificate after reading the request head; FerroTLS must
# offer post_handshake_auth (it does when it has an identity) and answer. Proof is on the server side: it logs the client subject and
# "Certificate Validated" only when a certificate arrived and verified. The example client sends a real HTTP head (FERRO_REQUEST), because selfserv
# waits for one (the plain ping line never reaches the point where selfserv looks at the client certificate).
pha() {
  l=$1; sargs=$2; cenv=$3; want=$4; np   # want: yes = certificate validated by selfserv and an HTTP 200 reached the client; no = neither
  stdbuf -o0 timeout 14 "$SS" -d sql:$D/db -p $port -n srv-ec256 -v $sargs >"$D/s.log" 2>&1 & sp=$!; sleep 1.5
  out=$(env FERRO_NO_TLS12=1 FERRO_REQUEST='GET / HTTP/1.1\r\nHost: ferro.test\r\nConnection: close\r\n\r\n' $cenv timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1); sleep 0.7
  got=no; echo "$out" | grep -q '200 OK' && grep -q 'Certificate Validated' "$D/s.log" && grep -q 'Subject: CN=leaf cl-ec256' "$D/s.log" && got=yes
  [ "$got" = "$want" ] && ok "A  $l" || bad "A $l (want $want, got $got: $(echo "$out" | tail -1) | $(grep -i 'error' "$D/s.log" | head -1))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
pha "post-handshake authentication: FerroTLS client answers selfserv -E (TLS 1.3), certificate validated by NSS" "-V tls1.3:tls1.3 -E -r -r -r" "$CC" yes
pha "post-handshake authentication: client without identity (does not offer it): no certificate, no response [negative control]" "-V tls1.3:tls1.3 -E -r -r -r" "" no
pha "post-handshake authentication: server without -E (cannot ask later): no response [negative control]" "-V tls1.3:tls1.3 -r -r -r" "$CC" no
pha "initial-handshake client certificate with a request head: NSS logs and validates it" "-V tls1.3:tls1.3 -r -r" "$CC" yes

printf 'GET / HTTP/1.1\r\nHost: ferro.test\r\nConnection: close\r\n\r\n' > "$D/req.txt"
# C: tstclnt -> FerroTLS server. label, tstclnt args, ferro env, expected regex in tstclnt output
c() {
  l=$1; cargs=$2; env=$3; want=${4:-^hello}; np
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  env $env FERRO_ACCEPTS=4 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$( (echo hello; sleep 1) | timeout 10 "$TC" -d sql:$D/db -h ferro.test -p $port $cargs 2>&1); sleep 0.3
  echo "$out" | grep -Eq "$want" && grep -q 'HANDSHAKE OK\|SNI: ferro.test' "$D/f.err" && ok "C  $l" || bad "C $l ($(echo "$out" | grep -v Poll | tail -2 | tr '\n' ' ') | $(tail -2 "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
# certificate compression, other direction: the FerroTLS server logs CERT_COMPRESSED
cz() {
  l=$1; cargs=$2; env=$3; srv=$4; np
  : > "$D/f.err"
  env $env FERRO_ACCEPTS=4 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$( (echo hello; sleep 1) | timeout 10 "$TC" -d sql:$D/db -h ferro.test -p $port $cargs 2>&1); sleep 0.3
  echo "$out" | grep -q '^hello' && grep -q "$srv" "$D/f.err" && ok "C  $l" || bad "C $l ($(echo "$out" | grep -v Poll | tail -2 | tr '\n' ' ') | $(tail -3 "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
}
cz "certificate compression: tstclnt offers, FerroTLS server compresses" "-V tls1.3:tls1.3 --zlib-certificate-compression" "FERRO_CERT_COMP=1" "CERT_COMPRESSED: true"
cz "certificate compression: FerroTLS server not enabled [negative control]" "-V tls1.3:tls1.3 --zlib-certificate-compression" "X=1" "CERT_COMPRESSED: false"
cz "certificate compression: tstclnt does not offer [negative control]" "-V tls1.3:tls1.3" "FERRO_CERT_COMP=1" "CERT_COMPRESSED: false"
cz "client certificate compression: tstclnt compresses its certificate, FerroTLS server accepts it" "-V tls1.3:tls1.3 --zlib-certificate-compression -n cl" "FERRO_CERT_COMP=1 FERRO_CLIENT_CA=$D/ca-bundle.pem FERRO_CLIENT_REQUIRED=1" "CLIENT_CERT_COMPRESSED: true"
cz "client certificate compression: FerroTLS server not enabled [negative control]" "-V tls1.3:tls1.3 --zlib-certificate-compression -n cl" "FERRO_CLIENT_CA=$D/ca-bundle.pem FERRO_CLIENT_REQUIRED=1" "CLIENT_CERT_COMPRESSED: false"
c "TLS 1.3" "-V tls1.3:tls1.3" "X=1"
c "TLS 1.2 (EMS)" "-V tls1.2:tls1.2 -G" "X=1"
c "TLS 1.3 group x25519" "-V tls1.3:tls1.3 -I x25519" "X=1"
c "TLS 1.3 group secp256r1" "-V tls1.3:tls1.3 -I P256" "X=1"
c "TLS 1.3 group secp384r1" "-V tls1.3:tls1.3 -I P384" "X=1"
c "TLS 1.3 group ffdhe2048 (opt-in)" "-V tls1.3:tls1.3 -I FF2048" "FERRO_GROUPS=ffdhe2048"
c "TLS 1.3 group ffdhe3072 (opt-in)" "-V tls1.3:tls1.3 -I FF3072" "FERRO_GROUPS=ffdhe3072"
c "TLS 1.3 group ffdhe4096 (opt-in)" "-V tls1.3:tls1.3 -I FF4096" "FERRO_GROUPS=ffdhe4096"
c "TLS 1.3 group ffdhe6144 (opt-in)" "-V tls1.3:tls1.3 -I FF6144" "FERRO_GROUPS=ffdhe6144"
c "TLS 1.3 group ffdhe8192 (opt-in)" "-V tls1.3:tls1.3 -I FF8192" "FERRO_GROUPS=ffdhe8192"
c "TLS 1.3 tickets: 3 connections, NSS reports 2 resumed" "-V tls1.3:tls1.3 -u -L 3 -A $D/req.txt" "FERRO_TICKETS=1 FERRO_HTTP=1" '2 stateless resumes'
c "TLS 1.3 without server tickets: 3 connections, none resumed [negative control]" "-V tls1.3:tls1.3 -u -L 3 -A $D/req.txt" "FERRO_HTTP=1" '^0 stateless resumes'

c "TLS 1.2 tickets: 3 connections, NSS reports 2 resumed" "-V tls1.2:tls1.2 -G -u -L 3 -A $D/req.txt" "FERRO_TICKETS=1 FERRO_HTTP=1" '2 stateless resumes'
c "client certificate (TLS 1.3)" "-V tls1.3:tls1.3 -n cl" "FERRO_CLIENT_CA=$D/ca-bundle.pem FERRO_CLIENT_REQUIRED=1"
c "client certificate (TLS 1.2)" "-V tls1.2:tls1.2 -G -n cl" "FERRO_CLIENT_CA=$D/ca-bundle.pem FERRO_CLIENT_REQUIRED=1"
# negative control: no -n, so NSS sends no certificate; the FerroTLS server (required) must not echo
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_CLIENT_REQUIRED=1 FERRO_ACCEPTS=2 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (echo hello; sleep 1) | timeout 8 "$TC" -D -o -h ferro.test -p $port -V tls1.3:tls1.3 2>&1)
! echo "$out" | grep -q '^hello' && ok "C  no client certificate, FerroTLS requires one: no application data [negative control]" || bad "C neg client cert"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
# negative control: a name that is not in the certificate
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_ACCEPTS=2 timeout 12 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (echo hello; sleep 1) | timeout 8 "$TC" -d sql:$D/db -h wrong.test -p $port -V tls1.3:tls1.3 2>&1)
getent hosts wrong.test >/dev/null 2>&1 && { ! echo "$out" | grep -q '^hello' && ok "C  host name not in the certificate: NSS refuses [negative control]" || bad "C neg host name"; } || echo "SKIP  C host-name negative control (no wrong.test in /etc/hosts)"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# E: Encrypted Client Hello. The test certificate is valid for ferro.test only, NOT for the public name public.ferro.test: a handshake that
# completes therefore proves ECH was accepted (a rejection would be verified against the public name and fail). Neither NSS tool prints it.
getent hosts public.ferro.test >/dev/null 2>&1 && PUB=public.ferro.test || PUB=
if [ -n "$PUB" ]; then
  start_ech() { # starts selfserv with an ephemeral ECH key, writes the config list (binary) to $1
    np; stdbuf -o0 timeout 20 "$SS" -d sql:$D/db -p $port -n srv-ec256 -V tls1.3:tls1.3 -X publicname:$PUB -v >"$D/e.out" 2>"$D/e.err" & sp=$!; sleep 2
    head -1 "$D/e.out" | base64 -d > "$1" 2>/dev/null
  }
  start_ech "$D/nss-ech.bin"
  out=$(FERRO_NO_TLS12=1 FERRO_ECH="$D/nss-ech.bin" timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  echo "$out" | grep -q '^ECH: true' && echo "$out" | grep -q 'HANDSHAKE OK' && ok "E  FerroTLS client offers ECH, NSS selfserv accepts it" || bad "E ferro->nss ($(echo "$out" | tail -2 | tr '\n' ' '))"
  # negative control: the config of ANOTHER selfserv run (a different key) -> not accepted, the handshake must not complete as ECH
  cp "$D/nss-ech.bin" "$D/stale.bin"; kill $sp 2>/dev/null; wait $sp 2>/dev/null; start_ech "$D/nss-ech2.bin"
  out=$(FERRO_NO_TLS12=1 FERRO_ECH="$D/stale.bin" timeout 8 $B client-verify 127.0.0.1:$port "$F/ec256-root.pem" ferro.test 2>&1)
  ! echo "$out" | grep -q '^ECH: true' && ! echo "$out" | grep -q 'HANDSHAKE OK' && ok "E  config with another key than the server's: no ECH, no handshake [negative control]" || bad "E neg stale ($(echo "$out" | tail -2 | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  mkdir "$D/ech" "$D/ech2"; B64=$($B ech-gen "$D/ech" $PUB 7 2>/dev/null | tail -1); B64B=$($B ech-gen "$D/ech2" $PUB 9 2>/dev/null | tail -1)
  : > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
  np; FERRO_ECH_KEY="$D/ech/config.bin:$D/ech/key.bin" FERRO_ACCEPTS=2 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  out=$( (echo hello; sleep 1) | timeout 8 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -N "$B64" 2>&1)
  echo "$out" | grep -q '^hello' && grep -q 'SERVER ECH: true' "$D/f.err" && ok "E  NSS tstclnt offers ECH (-N), FerroTLS server accepts it and echoes" || bad "E nss->ferro ($(echo "$out" | grep -v Poll | tail -2 | tr '\n' ' ') | $(grep ECH "$D/f.err" | tr '\n' ' '))"
  out=$( (echo hello; sleep 1) | timeout 8 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -N "$B64B" 2>&1)
  ! echo "$out" | grep -q '^hello' && grep -q 'SERVER ECH: false' "$D/f.err" && ok "E  NSS offers a config the FerroTLS server does not have: no ECH, no data [negative control]" || bad "E neg nss->ferro ($(grep ECH "$D/f.err" | tr '\n' ' '))"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
else echo "SKIP  E (no public.ferro.test in /etc/hosts)"; fi

# Z: 0-RTT, NSS client -> FerroTLS server. (FerroTLS client -> selfserv is not testable: NSS tstclnt against its own selfserv with -Z -u also gets "Early data rejected".)
printf 'GET / HTTP/1.1\r\nHost: ferro.test\r\nConnection: close\r\n\r\n' > "$D/req.txt"
# NSS tstclnt sends its request as early data only if it writes it before the server's flight has arrived; on a loaded machine it sometimes writes it
# after (strace, Step 163: sendto ClientHello, then the request record, versus recvfrom ServerHello first), and then it is ordinary 1-RTT data - the
# FerroTLS server logs `EARLY: true ""` (offer accepted, nothing sent). So: up to 8 attempts; the check demands that the early data arrived. Only if EVERY attempt looks like that late write (offer accepted, no early bytes, connection resumed) the result is SKIP, anything else is FAIL.
zok=0; zlate=0
for za in 1 2 3 4 5 6 7 8; do
  : > "$D/f.err"
  np; FERRO_HTTP=1 FERRO_TICKETS=1 FERRO_EARLY=16384 FERRO_ACCEPTS=3 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
  timeout 10 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -u -Z -L 2 -A "$D/req.txt" >"$D/z.out" 2>&1; sleep 0.5
  grep -q 'EARLY: true "GET / HTTP/1.1' "$D/f.err" && ! grep -q 'Early data rejected' "$D/z.out" && zok=1
  [ $zok = 0 ] && grep -q 'EARLY: true ""' "$D/f.err" && grep -q 'stateless resumes' "$D/z.out" && zlate=$((zlate+1))
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  [ $zok = 1 ] && break
done
if [ $zok = 1 ]; then ok "Z  NSS 0-RTT request accepted by the FerroTLS server (second connection; attempt $za of 8)"
elif [ $zlate = 8 ]; then echo "SKIP  Z  inconclusive: in all 8 attempts NSS wrote its request only after the server's flight had arrived (offer accepted, no early bytes sent; machine under heavy load?)"
else bad "Z ($(grep EARLY "$D/f.err" | tr '\n' ' ') | $(grep -i early "$D/z.out" | head -2 | tr '\n' ' '))"; fi
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_HTTP=1 FERRO_TICKETS=1 FERRO_ACCEPTS=3 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
timeout 10 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -u -Z -L 2 -A "$D/req.txt" >"$D/z.out" 2>&1; sleep 0.5
! grep -q 'EARLY: true' "$D/f.err" && grep -q 'stateless resumes' "$D/z.out" && ok "Z  server that offers no early data: none is sent or accepted, the connections still work [negative control]" || bad "Z neg ($(grep EARLY "$D/f.err" | tr '\n' ' ') | $(grep -i early "$D/z.out" | head -2 | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# P: external PSK, NSS tstclnt -z -> FerroTLS PSK server (selfserv -z is not testable: it falls back to its certificate even against tstclnt -z)
PSK=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
cargo build --offline --release --example tls13_psk_interop >/dev/null 2>&1; BP=target/release/examples/tls13_psk_interop
np; FERRO_PSK_ONLY=1 FERRO_PSK="Client_identity:$PSK:sha256" timeout 12 $BP server 127.0.0.1:$port >"$D/p.out" 2>&1 & sp=$!; sleep 1
out=$( (echo hello; sleep 1) | timeout 8 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -z 0x$PSK 2>&1)
echo "$out" | grep -q '^hello' && grep -q 'PSK: Some("Client_identity")' "$D/p.out" && ok "P  NSS tstclnt external PSK -> FerroTLS PSK server (no certificate)" || bad "P ($(tail -3 "$D/p.out" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
np; FERRO_PSK_ONLY=1 FERRO_PSK="Client_identity:$PSK:sha256" timeout 12 $BP server 127.0.0.1:$port >"$D/p.out" 2>&1 & sp=$!; sleep 1
out=$( (echo hello; sleep 1) | timeout 8 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -z 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff 2>&1)
! echo "$out" | grep -q '^hello' && ok "P  NSS with a wrong PSK secret: no data [negative control]" || bad "P neg wrong secret"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

# H: post-handshake client authentication, NSS tstclnt -E -> FerroTLS server (asks after the first data)
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_POST_AUTH=1 FERRO_ACCEPTS=2 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
out=$( (printf 'hello\n'; sleep 2; printf 'again\n'; sleep 2) | timeout 10 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -E -n cl 2>&1)
grep -q 'CLIENT CERTS: 0' "$D/f.err" && grep -q 'POST AUTH STATE: Authenticated CERTS: 2' "$D/f.err" && echo "$out" | grep -q '^again' && ok "H  post-handshake authentication: NSS answers the FerroTLS request with its certificate (Authenticated, 2 certificates)" || bad "H ($(grep POST "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null
: > "$D/f.err"  # truncate before the launch: `up` must not see the previous server's "listening" (Step 162)
np; FERRO_CLIENT_CA="$D/ca-bundle.pem" FERRO_POST_AUTH=1 FERRO_ACCEPTS=2 timeout 14 $B server 127.0.0.1:$port "$D/ec256-chain.pem" "$F/ec256-leaf.key.pem" 2>"$D/f.err" >/dev/null & sp=$!; up "$D/f.err"
(printf 'hello\n'; sleep 2; printf 'again\n'; sleep 2) | timeout 10 "$TC" -d sql:$D/db -h ferro.test -p $port -V tls1.3:tls1.3 -n cl >/dev/null 2>&1
! grep -q 'Authenticated' "$D/f.err" && ok "H  NSS without -E (no post-handshake auth offered): never Authenticated [negative control]" || bad "H neg ($(grep POST "$D/f.err" | tr '\n' ' '))"
kill $sp 2>/dev/null; wait $sp 2>/dev/null

[ -n "${KEEP:-}" ] || rm -rf "$D"
[ $fail = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; exit 1; }
