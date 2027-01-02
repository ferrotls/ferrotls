#!/bin/sh
# Interop of FerroTLS against GnuTLS (gnutls-cli client and gnutls-serv server). Run from the crate root.
# STATUS: written WITHOUT gnutls available (Step 121): never run. The expected output strings are from memory of gnutls-cli 3.x; if a check
# fails, look at the printed log before suspecting FerroTLS. Skips when gnutls-cli / gnutls-serv are missing.
set -u
command -v gnutls-cli >/dev/null 2>&1 && command -v gnutls-serv >/dev/null 2>&1 || { echo "SKIP gnutls-cli / gnutls-serv not installed"; exit 0; }
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); fail=0
echo "gnutls: $(gnutls-cli --version | head -1)"
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1  (log: $D/$2)"; fail=1; }
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
$B gen-ecdsa "$D" localhost 127.0.0.1
REQ=$(printf 'GET /g HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')

: > "$D/s.log"; env FERRO_HTTP=1 FERRO_KEEP_GOING=1 FERRO_ACCEPTS=100 $B server 127.0.0.1:47701 "$D/cert.pem" "$D/key.pem" 2>"$D/s.log" >/dev/null & sp=$!; up "$D/s.log"
gc() { printf '%s' "$REQ" | timeout 10 gnutls-cli --x509cafile "$D/cert.pem" -p 47701 "$@" localhost 2>&1; }

# A/B: FerroTLS server <- gnutls-cli, TLS 1.3 and TLS 1.2, certificate verified for the host name
gc --priority "NORMAL:-VERS-ALL:+VERS-TLS1.3" --verify-hostname=localhost >"$D/a.log"
grep -q 'TLS1.3' "$D/a.log" && grep -q 'hello from ferrotls: GET /g' "$D/a.log" && ok "A  gnutls-cli TLS 1.3, certificate verified" || bad A a.log
gc --priority "NORMAL:-VERS-ALL:+VERS-TLS1.2" --verify-hostname=localhost >"$D/b.log"
grep -q 'TLS1.2' "$D/b.log" && grep -q 'hello from ferrotls: GET /g' "$D/b.log" && ok "B  gnutls-cli TLS 1.2, certificate verified" || bad B b.log

# C/D: wrong host name and unknown CA are refused
gc --verify-hostname=wrong.example >"$D/c.log"; grep -qi 'NOT trusted\|does not match\|verification' "$D/c.log" && ok "C  wrong host name refused" || bad C c.log
printf '%s' "$REQ" | timeout 10 gnutls-cli -p 47701 localhost >"$D/d.log" 2>&1
grep -qi 'NOT trusted\|signer\|verification' "$D/d.log" && ok "D  untrusted certificate refused" || bad D d.log
kill $sp 2>/dev/null

# E: FerroTLS client (pinned Ed25519 key) -> gnutls-serv --echo
PIN=$($B gen "$D")
timeout 10 gnutls-serv --port 47702 --x509certfile "$D/cert.pem" --x509keyfile "$D/key.pem" --echo --priority "NORMAL:-VERS-ALL:+VERS-TLS1.3" \
  >"$D/gs.log" 2>&1 & sp=$!; sleep 1
out=$(timeout 5 $B client 127.0.0.1:47702 "$PIN" ferrotls.test 2>"$D/e.err")
[ "$out" = "ping from ferrotls" ] && ok "E  FerroTLS client -> gnutls-serv (echo)" || { echo "got: $out"; bad E e.err; }
kill $sp 2>/dev/null

echo; [ $fail -eq 0 ] && echo "all gnutls interop checks passed" || echo "SOME gnutls checks FAILED"
exit $fail
