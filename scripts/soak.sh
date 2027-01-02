#!/usr/bin/env bash
# Soak test (Step 186): one FerroTLS server (examples/soak.rs) under a long mixed load, with its own memory / descriptor / thread
# counters sampled every 10 s. Load: the FerroTLS client driver in the same example (good connections of every kind plus garbage,
# half-open and abandoned ones), and, when available, loops of OpenSSL s_client, LibreSSL s_client and NSS tstclnt.
#   scripts/soak.sh [seconds]     (default 1800)
# Optional env: LIBRESSL=<openssl binary>, NSS_DIST=<nss dist dir>, THREADS=4, PORT=47600 (and PORT+1), OUT=<dir>.
# Pass criteria (printed at the end, nothing is relaxed afterwards): no unexpected failure on a well-behaved connection, after the
# load stops the server is back at its idle descriptor and thread counts with 0 active connections, and the RSS median of the last
# quarter of the run is at most 10 percent plus 2 MB above the median of the second quarter.
set -u
cd "$(dirname "$0")/.."
DUR=${1:-1800}; THREADS=${THREADS:-4}; PORT=${PORT:-47600}; PORT2=$((PORT+1))
OUT=${OUT:-$(mktemp -d)}; mkdir -p "$OUT"
B=target/release/examples/soak; [ -x $B ] || cargo build --release --offline --example soak || exit 2
PKI=$OUT/pki; rm -rf "$PKI" $OUT/*.result $OUT/peer_errors.txt $OUT/*.sess
$B server 127.0.0.1:$PORT "$PKI" >"$OUT/server.out" 2>"$OUT/server.err" & SP=$!
trap 'kill $SP 2>/dev/null; kill $(jobs -p) 2>/dev/null' EXIT
sleep 2; kill -0 $SP 2>/dev/null || { echo "server did not start"; cat "$OUT/server.err"; exit 2; }
CA=$PKI/ca.pem
sleep 12   # idle baseline STAT line(s) before any load
echo "soak: ${DUR}s, server pid $SP, output in $OUT"
END=$(( $(date +%s) + DUR ))

# peer loops: each iteration is one connection; "ok" when the echo of "hello" comes back
loop_openssl() { # name binary  (OpenSSL / LibreSSL s_client)
  n=$1; ob=$2; ok=0; bad=0; i=0
  while [ $(date +%s) -lt $END ]; do
    i=$((i+1)); sess=$OUT/$n.sess
    case $((i % 6)) in
      0) a="-tls1_3 -connect 127.0.0.1:$PORT -sess_out $sess";;
      1) a="-tls1_3 -connect 127.0.0.1:$PORT -sess_in $sess";;
      2) a="-tls1_2 -connect 127.0.0.1:$PORT";;
      3) a="-tls1_3 -connect 127.0.0.1:$PORT2 -cert $PKI/client.pem -key $PKI/client-key.pem";;
      4) a="-tls1_2 -connect 127.0.0.1:$PORT2 -cert $PKI/client.pem -key $PKI/client-key.pem";;
      5) a="-connect 127.0.0.1:$PORT";;
    esac
    [ -f $sess ] || a=${a/-sess_in/-sess_out}
    vh="-verify_hostname localhost"; [ $n = libressl ] && vh=""
    out=$( (echo hello; sleep 0.3) | timeout 15 $ob s_client $a -CAfile $CA -verify_return_error -servername localhost $vh -quiet -no_ign_eof 2>&1)
    if echo "$out" | grep -q '^hello'; then ok=$((ok+1))
    # LibreSSL has no extended_master_secret, which FerroTLS requires: a TLS 1.2 connection from it must be refused (alert 40), see interop_libressl.sh
    elif [ $n = libressl ] && echo "$a" | grep -q tls1_2 && echo "$out" | grep -qi 'handshake failure'; then ok=$((ok+1))
    else bad=$((bad+1)); echo "$n failed: args $a: $(echo "$out" | tail -2 | tr '\n' ' ')" >> $OUT/peer_errors.txt; fi
    # every 7th iteration: abandon a connection in the middle (killed after 30 ms)
    if [ $((i % 7)) -eq 0 ]; then (echo hello; sleep 1) | timeout 0.03 $ob s_client -connect 127.0.0.1:$PORT -quiet >/dev/null 2>&1; fi
  done
  echo "$n ok=$ok unexpected_failures=$bad" > $OUT/$n.result
}
loop_nss() {
  NSS=$NSS_DIST; export LD_LIBRARY_PATH=$NSS/lib; ok=0; bad=0; i=0
  rm -rf $OUT/nssdb; mkdir $OUT/nssdb; "$NSS/bin/certutil" -N -d sql:$OUT/nssdb --empty-password >/dev/null 2>&1
  "$NSS/bin/certutil" -A -d sql:$OUT/nssdb -n soakca -t "C,," -i $CA >/dev/null 2>&1
  while [ $(date +%s) -lt $END ]; do
    i=$((i+1))
    case $((i % 3)) in
      0) a="-V tls1.3:tls1.3 --zlib-certificate-compression";;
      1) a="-V tls1.2:tls1.2 -G";;
      2) a="-V tls1.3:tls1.3";;
    esac
    out=$( (echo hello; sleep 1) | timeout 3 "$NSS/bin/tstclnt" -d sql:$OUT/nssdb -h localhost -p $PORT $a 2>&1)
    if echo "$out" | grep -q '^hello'; then ok=$((ok+1)); else bad=$((bad+1)); echo "nss failed: $a: $(echo "$out" | tail -2 | tr '\n' ' ')" >> $OUT/peer_errors.txt; fi
  done
  echo "nss ok=$ok unexpected_failures=$bad" > $OUT/nss.result
}
$B client 127.0.0.1:$PORT "$PKI" $DUR $THREADS $$ > $OUT/client.out 2>&1 & CP=$!
command -v openssl >/dev/null && { loop_openssl openssl openssl & }
[ -n "${LIBRESSL:-}" ] && [ -x "$LIBRESSL" ] && { loop_openssl libressl "$LIBRESSL" & }
[ -n "${NSS_DIST:-}" ] && [ -x "${NSS_DIST:-}/bin/tstclnt" ] && { loop_nss & }
wait $CP; CRC=$?
wait $(jobs -p | grep -v "^$SP$") 2>/dev/null
echo "soak: load stopped, draining 25 s"
sleep 25
kill $SP 2>/dev/null; wait $SP 2>/dev/null
cat $OUT/client.out | grep -v "^FIRST"; cat $OUT/*.result 2>/dev/null
python3 -I "$(dirname "$0")/soak_analyze.py" "$OUT" "$CRC"