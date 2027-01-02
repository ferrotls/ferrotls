#!/bin/sh
# Generates TEST-ONLY OCSP response fixtures in tests/fixtures/ocsp (DER) with `openssl ocsp` from the test PKI
# (chain ec256-leaf -> ec256-int -> ec256-root). Needs openssl >= 3.0. Nothing here is secret.
set -eu
PKI=$(cd "${1:-tests/fixtures/pki}" && pwd); OUT=${2:-tests/fixtures/ocsp}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); rm -f "$OUT"/*.der "$OUT"/*.pem
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
serial() { openssl x509 -in "$1" -noout -serial | sed 's/serial=//'; }
EXP=491231000000Z
idx() { # status serial -> index line
  if [ "$1" = R ]; then printf 'R\t%s\t260102000000Z\t%s\tunknown\t/CN=x\n' "$EXP" "$2"; else printf 'V\t%s\t\t%s\tunknown\t/CN=x\n' "$EXP" "$2"; fi
}
# resp name status leaf signer-cert signer-key [ndays] [extra openssl args]
resp() {
  n=$1; st=$2; leaf=$3; sc=$4; sk=$5; nd=${6:-36500}; if [ $# -ge 6 ]; then shift 6; else shift $#; fi
  idx "$st" "$(serial "$PKI/$leaf.pem")" > "$W/$n.idx"
  [ "$st" = U ] && : > "$W/$n.idx"
  openssl ocsp -index "$W/$n.idx" -CA "$PKI/ec256-int.pem" -rsigner "$sc" -rkey "$sk" -issuer "$PKI/ec256-int.pem" \
    -cert "$PKI/$leaf.pem" -ndays "$nd" -respout "$OUT/$n.der" "$@" >/dev/null 2>&1
}
INT="$PKI/ec256-int.pem"; INTK="$PKI/ec256-int.key.pem"
resp good            V ec256-leaf "$INT" "$INTK"
resp revoked         R ec256-leaf "$INT" "$INTK"
resp unknown         U ec256-leaf "$INT" "$INTK"
resp good-short      V ec256-leaf "$INT" "$INTK" 1
# a genuine, good response about a DIFFERENT certificate (the intermediate itself, asked of the root)
idx V "$(serial "$PKI/ec256-int.pem")" > "$W/other.idx"
openssl ocsp -index "$W/other.idx" -CA "$PKI/ec256-root.pem" -rsigner "$PKI/ec256-root.pem" -rkey "$PKI/ec256-root.key.pem" -issuer "$PKI/ec256-root.pem" -cert "$INT" -ndays 36500 -respout "$OUT/other-cert-good.der" >/dev/null 2>&1
# delegated responder: a certificate issued by the intermediate with EKU OCSPSigning
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt > "$W/resp.key"
openssl req -new -key "$W/resp.key" -subj "/CN=Ferro Test OCSP Responder" -out "$W/resp.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=OCSPSigning\n' > "$W/resp.cnf"
openssl x509 -req -in "$W/resp.csr" -CA "$INT" -CAkey "$INTK" -CAcreateserial -days 36500 -sha256 -extfile "$W/resp.cnf" -out "$W/resp.pem" 2>/dev/null
resp delegated V ec256-leaf "$W/resp.pem" "$W/resp.key" 36500 -resp_no_certs
openssl ocsp -index "$W/delegated.idx" -CA "$INT" -rsigner "$W/resp.pem" -rkey "$W/resp.key" -issuer "$INT" -cert "$PKI/ec256-leaf.pem" -ndays 36500 -respout "$OUT/delegated.der" >/dev/null 2>&1
# a delegated responder WITHOUT the OCSPSigning EKU (must be refused)
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > "$W/bad.cnf"
openssl x509 -req -in "$W/resp.csr" -CA "$INT" -CAkey "$INTK" -CAcreateserial -days 36500 -sha256 -extfile "$W/bad.cnf" -out "$W/badresp.pem" 2>/dev/null
openssl ocsp -index "$W/delegated.idx" -CA "$INT" -rsigner "$W/badresp.pem" -rkey "$W/resp.key" -issuer "$INT" -cert "$PKI/ec256-leaf.pem" -ndays 36500 -respout "$OUT/delegated-noeku.der" >/dev/null 2>&1
# signed by an unrelated key (an impostor claiming to be the CA's responder)
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt > "$W/imp.key"
openssl req -x509 -new -key "$W/imp.key" -subj "/CN=Ferro Test ec256-int" -days 36500 -sha256 -out "$W/imp.pem"
openssl ocsp -index "$W/delegated.idx" -CA "$W/imp.pem" -rsigner "$W/imp.pem" -rkey "$W/imp.key" -issuer "$W/imp.pem" -cert "$PKI/ec256-leaf.pem" -ndays 36500 -respout "$OUT/impostor.der" >/dev/null 2>&1 || true
ls -la "$OUT"
