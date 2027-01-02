#!/bin/sh
# Interop of FerroTLS (server) against curl (client). Needs `curl` and `cargo`; run from the crate root.
# curl is a real-world HTTPS client; this build of curl uses its TLS backend (see the printed "curl:" line), so it is only as independent
# as that backend is from FerroTLS. The FerroTLS example server answers HTTP/1.1 with FERRO_HTTP=1.
set -u
command -v curl >/dev/null 2>&1 || { echo "SKIP curl not installed"; exit 0; }
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); fail=0
echo "curl: $(curl --version | head -1)"
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
$B gen-ecdsa "$D" localhost 127.0.0.1
srv() { # port, then env assignments: starts a server for many connections, pid in $sp
  p=$1; shift; : > "$D/s$p.log"
  env FERRO_HTTP=1 FERRO_KEEP_GOING=1 FERRO_ACCEPTS=100 "$@" $B server 127.0.0.1:$p "$D/cert.pem" "$D/key.pem" 2>"$D/s$p.log" >/dev/null & sp=$!
  up "$D/s$p.log"
}
c() { curl -sS --noproxy '*' --max-time 10 --cacert "$D/cert.pem" "$@"; }  # --noproxy: a sandbox https_proxy must not carry the test names away

# A: TLS 1.3, certificate verified by name
srv 47601; out=$(c -v https://localhost:47601/a 2>"$D/a.err")
echo "$out" | grep -q 'hello from ferrotls: GET /a' && grep -q 'TLSv1.3' "$D/a.err" && ok "A  curl TLS 1.3, certificate verified for localhost" || bad "A ($out)"

# B: TLS 1.2 only (extended_master_secret, ECDHE, AEAD)
out=$(c -v --tls-max 1.2 https://localhost:47601/b 2>"$D/b.err")
echo "$out" | grep -q 'GET /b' && grep -q 'TLSv1.2' "$D/b.err" && ok "B  curl TLS 1.2 only" || bad "B ($out)"

# C: keep-alive: two requests on one connection
c -v https://localhost:47601/c1 https://localhost:47601/c2 >"$D/c.out" 2>"$D/c.err"
grep -q 'GET /c1' "$D/c.out" && grep -q 'GET /c2' "$D/c.out" && grep -qi 're-using existing' "$D/c.err" && ok "C  two requests, one connection" || bad "C"

# D: wrong host name is refused (certificate is for localhost / 127.0.0.1 only)
curl -sS --noproxy "*" --max-time 10 --cacert "$D/cert.pem" --resolve wrong.example:47601:127.0.0.1 https://wrong.example:47601/ >/dev/null 2>"$D/d.err"; rc=$?
[ $rc -eq 60 ] && ok "D  wrong host name refused (curl exit 60)" || bad "D (exit $rc)"

# E: unknown CA is refused
curl -sS --noproxy "*" --max-time 10 https://localhost:47601/ >/dev/null 2>"$D/e.err"; rc=$?
[ $rc -eq 60 ] && ok "E  certificate not trusted without --cacert (exit 60)" || bad "E (exit $rc)"
kill $sp 2>/dev/null

# F: ALPN http/1.1
srv 47602 FERRO_ALPN=http/1.1; c -v --http1.1 https://localhost:47602/f >"$D/f.out" 2>"$D/f.err"
grep -qi 'ALPN.*http/1.1' "$D/f.err" && grep -q 'GET /f' "$D/f.out" && ok "F  ALPN http/1.1 negotiated" || bad "F"
kill $sp 2>/dev/null

# G: client certificate required, curl presents one
# the generated identity is serverAuth only (FerroTLS rightly refuses it as a client certificate), so make one with clientAuth
mkdir -p "$D/cl"; command -v openssl >/dev/null 2>&1 || { echo "SKIP G,H (no openssl)"; exit $fail; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$D/cl/key.pem" -out "$D/cl/cert.pem" -days 2 \
  -subj /CN=client.test -addext "extendedKeyUsage=clientAuth" -addext "keyUsage=digitalSignature" -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
srv 47603 FERRO_CLIENT_CA="$D/cl/cert.pem" FERRO_CLIENT_REQUIRED=1
out=$(c --cert "$D/cl/cert.pem" --key "$D/cl/key.pem" https://localhost:47603/g 2>&1)
echo "$out" | grep -q 'GET /g' && ok "G  mutual TLS: curl presents a client certificate" || bad "G ($out)"
curl -sS --noproxy "*" --max-time 10 --cacert "$D/cert.pem" https://localhost:47603/g >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ] && ok "H  no client certificate: refused (exit $rc)" || bad "H"
kill $sp 2>/dev/null

echo; [ $fail -eq 0 ] && echo "all curl interop checks passed" || echo "SOME curl checks FAILED (logs in $D)"
exit $fail
