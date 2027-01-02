#!/usr/bin/env bash
# tlsfuzzer (https://github.com/tlsfuzzer/tlsfuzzer) against a FerroTLS server: its negative/edge-case conversations
# (malformed messages, bad alerts, truncation, bit errors, ...). Each script gets a fresh FerroTLS server.
#   TLSFUZZER=<tlsfuzzer checkout>  TLSLITE=<tlslite-ng checkout>  ECDSA_SRC=<python-ecdsa checkout>   (default: clone into $WORK)
#   scripts/tlsfuzzer.sh [glob]      default glob: 'test-tls13-*.py'   e.g.  scripts/tlsfuzzer.sh 'test-*.py' (all but the TLS 1.3 ones)
# Output: one line per script (PASS/FAIL counts, status) and tlsfuzzer-report.txt with the failing conversation names.
# tlsfuzzer is Python and needs: tlslite-ng, ecdsa (python-ecdsa), six. No network is needed once they are checked out.
set -u
cd "$(dirname "$0")/.."
GLOB=${1:-'test-tls13-*.py'}
W=${WORK:-$(mktemp -d)}
get() { [ -d "$2" ] || git clone --depth 1 "$1" "$2" >/dev/null 2>&1 || { echo "cannot get $1 (set $3)"; exit 2; }; }
TLSFUZZER=${TLSFUZZER:-$W/tlsfuzzer}; TLSLITE=${TLSLITE:-$W/tlslite-ng}; ECDSA_SRC=${ECDSA_SRC:-$W/python-ecdsa}
get https://github.com/tlsfuzzer/tlsfuzzer.git "$TLSFUZZER" TLSFUZZER
get https://github.com/tlsfuzzer/tlslite-ng.git "$TLSLITE" TLSLITE
get https://github.com/tlsfuzzer/python-ecdsa.git "$ECDSA_SRC" ECDSA_SRC
export PYTHONPATH=$TLSLITE:$ECDSA_SRC/src:$TLSFUZZER
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d)
# tlsfuzzer's default conversations offer RSA signature algorithms, so the server needs an RSA certificate (openssl makes one)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/key.pem" -out "$D/cert.pem" -days 30 -subj /CN=localhost \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null || { echo "openssl needed"; exit 2; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/eckey.pem" -out "$D/eccert.pem" -days 30 \
  -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
# client authentication: a CA, and RSA and EC client certificates (clientAuth, CA:FALSE) that the server is told to require
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/ca.key" -out "$D/ca.pem" -days 30 -subj /CN=tfca \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
mkclient() { openssl req -new -newkey "$2" ${3:+-pkeyopt $3} -nodes -keyout "$D/$1.key.pem" -out "$D/$1.csr" -subj /CN=client 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:client\n' > "$D/$1.ext"
  openssl x509 -req -in "$D/$1.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -out "$D/$1.cert.pem" -days 30 -extfile "$D/$1.ext" 2>/dev/null; }
mkclient rsa rsa:2048; mkclient ec ec ec_paramgen_curve:prime256v1
# scripts that exercise an option the default server does not have on
extra_env() { case "$1" in
  test-tls13-symetric-ciphers.py) echo FERRO_SUITES=chacha,aes128,aes256,ccm,ccm8 ;;  # CCM suites are off by default
  test-tls13-session-resumption.py) echo FERRO_TICKETS=1 ;;
  test-certificate-verify.py|test-certificate-malformed.py|test-certificate-verify-malformed.py|test-certificate-verify-malformed-sig.py|test-rsa-sigs-on-certificate-verify.py|test-rsa-pss-sigs-on-certificate-verify.py|test-ecdsa-in-certificate-verify.py) echo FERRO_CLIENT_CA=$D/ca.pem FERRO_CLIENT_REQUIRED=1 ;;
  test-tls13-ffdhe-groups.py|test-tls13-ffdhe-sanity.py|test-tls13-dhe-shared-secret-padding.py|test-tls13-serverhello-random.py) echo FERRO_GROUPS=x25519,p256,p384,ffdhe2048,ffdhe3072,ffdhe4096,ffdhe6144,ffdhe8192 ;;  # FFDHE is opt-in (Step 179)
  test-aesccm.py) echo FERRO_HTTP=1 FERRO_SUITES=ccm,ccm8,ccm256,ccm256_8 ;;  # RFC 7251 suites are opt-in and need an ECDSA certificate
  test-record-layer-fragmentation.py|test-record-size-limit.py|test-tls13-keyupdate.py) echo FERRO_HTTP=1 ;;  # one response per request, not a byte echo
  esac; }
# TLS12_SHIM=1: complete the TLS 1.2 ClientHellos (EMS, groups, signature_algorithms) the scripts omit; see scripts/tlsfuzzer_shim.py
SHIMPY=; [ -n "${TLS12_SHIM:-}" ] && SHIMPY="$(cd "$(dirname "$0")" && pwd)/tlsfuzzer_shim.py"
PER=${PER_SCRIPT_TIMEOUT:-300}; port=${PORT_BASE:-47200}; REPORT=${REPORT:-tlsfuzzer-report.txt}; : > "$REPORT"
for f in $(cd "$TLSFUZZER/scripts" && ls $GLOB 2>/dev/null); do
  case "$GLOB:$f" in test-tls13-*:*) ;; *:test-tls13-*) continue ;; esac  # a TLS 1.3 script runs only when the glob asks for them
  port=$((port+1)); : > "$D/s.log"
  c=cert; k=key; case "$f" in test-aesccm.py|test-ecdsa-sig-flexibility.py) c=eccert; k=eckey ;; esac
  env FERRO_KEEP_GOING=1 FERRO_ACCEPTS=1000000 $(extra_env "$f") $B server 127.0.0.1:$port "$D/$c.pem" "$D/$k.pem" 2>"$D/s.log" >/dev/null & sp=$!
  for _ in $(seq 50); do grep -q listening "$D/s.log" && break; sleep 0.1; done
  args=""
  case "$f" in test-tls13-*) ;; *)
    # TLS 1.2 scripts default to static-RSA / CBC suites, which FerroTLS does not have: steer them to ECDHE + AEAD (+ extended master secret)
    app="$TLSFUZZER/tlsfuzzer/_apps/$(echo "${f%.py}" | tr - _).py"
    grep -q "opt == '-C'" "$app" 2>/dev/null && args="$args -C ${CIPHER12:-TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}"
    grep -q "'--ems'" "$app" 2>/dev/null && args="$args -M"
    # client-authentication scripts: the client key and certificate, and the options each one takes
    ck=rsa; ca=""; unset TLS12_CBC2GCM
    case "$f" in
      test-certificate-verify.py|test-certificate-malformed.py|test-certificate-verify-malformed.py) ca="-d -M" ;;
      test-certificate-verify-malformed-sig.py|test-rsa-sigs-on-certificate-verify.py) ca="-d -M"; export TLS12_CBC2GCM=1 ;;
      test-rsa-pss-sigs-on-certificate-verify.py) ca=""; export TLS12_CBC2GCM=1 ;;
      test-ecdsa-in-certificate-verify.py) ck=ec; ca=""; export TLS12_CBC2GCM=1 ;;
      *) ck= ;;
    esac
    [ -n "$ck" ] && args="$args $ca -k $D/$ck.key.pem -c $D/$ck.cert.pem"
    case "$f" in test-ecdsa-sig-flexibility.py) args="-C TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" ;; esac
    # a script with no -C but a -d switch (DHE next to ECDHE) gets -d: the server then takes the ECDHE suite it offers
    case "$args" in *-C*|*-k*) ;; *) grep -q "opt == '-d'" "$app" 2>/dev/null && args="$args -d" ;; esac ;;
  esac
  # scripts whose subject is the very extensions or ClientHello shape the shim completes run as they are
  shim=$SHIMPY; case "$f" in test-signature-algorithms.py|test-sig-algs*.py|test-truncating-of-client-hello.py|test-client-compatibility.py|test-extended-master-secret-extension*.py) shim= ;; esac
  # TLS12_NO_EMS=1: no extended_master_secret anywhere (the shim leaves it out and a script's own -M is dropped); pair with FERRO_ALLOW_NO_EMS=1 for the server opt-in
  [ -n "${TLS12_NO_EMS:-}" ] && { args=$(echo " $args" | sed 's/ -M\b//g'); export TLS12_SHIM_NO_EMS=1; }
  [ -n "${TF_DEBUG:-}" ] && echo "ARGS[$f]: $args shim=${shim:+on}" >&2
  out=$(cd "$TLSFUZZER" && timeout "$PER" python3 $shim "scripts/$f" -h 127.0.0.1 -p $port $args 2>&1); rc=$?
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  tot=$(echo "$out" | sed -n 's/^TOTAL: //p' | tail -1); pass=$(echo "$out" | sed -n 's/^PASS: //p' | tail -1)
  fail=$(echo "$out" | sed -n 's/^FAIL: //p' | tail -1); skip=$(echo "$out" | sed -n 's/^SKIP: //p' | tail -1)
  if [ "$rc" = 124 ]; then st=TIMEOUT; elif [ -z "$tot" ]; then st=ERROR; elif [ "${fail:-0}" = 0 ]; then st=PASS; else st=FAIL; fi
  printf '%-52s %-7s total=%s pass=%s fail=%s skip=%s\n' "$f" "$st" "${tot:--}" "${pass:--}" "${fail:--}" "${skip:--}"
  { echo "=== $f $st"; echo "$out" | sed -n '/^FAILED:/,/^$/p;/^XPASS:/,/^$/p'; [ "$st" = ERROR ] && echo "$out" | tail -15; } >> "$REPORT"
done
