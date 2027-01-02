#!/bin/sh
# Generates TEST-ONLY CRL fixtures in tests/fixtures/crl from the existing test PKI (tests/fixtures/pki).
# Needs openssl >= 3.0. Run after scripts/gen_test_pki.sh; nothing here is secret.
set -eu
PKI=$(cd "${1:-tests/fixtures/pki}" && pwd); OUT=${2:-tests/fixtures/crl}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); rm -f "$OUT"/*.pem
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
gen() { # name issuer-cert issuer-key [revoked-cert...]  -> $OUT/name.pem (fresh, valid ~100 years)
  n=$1; ic=$2; ik=$3; shift 3
  d="$W/$n"; mkdir -p "$d"; : > "$d/index.txt"; echo 01 > "$d/crlnumber"
  printf '[ca]\ndefault_ca=c\n[c]\ndatabase=%s/index.txt\ncrlnumber=%s/crlnumber\ndefault_md=sha256\ndefault_crl_days=36500\ncertificate=%s\nprivate_key=%s\nnew_certs_dir=%s\npolicy=p\n[p]\ncommonName=optional\n' "$d" "$d" "$ic" "$ik" "$d" > "$d/cnf"
  for r in "$@"; do openssl ca -config "$d/cnf" -revoke "$r" -batch 2>/dev/null; done
  openssl ca -config "$d/cnf" -gencrl -crl_lastupdate 20260101000000Z -out "$OUT/$n.pem" 2>/dev/null
}
gen int-empty      "$PKI/ec256-int.pem"  "$PKI/ec256-int.key.pem"
gen int-revokes-leaf "$PKI/ec256-int.pem" "$PKI/ec256-int.key.pem" "$PKI/ec256-leaf.pem"
gen root-empty     "$PKI/ec256-root.pem" "$PKI/ec256-root.key.pem"
gen root-revokes-int "$PKI/ec256-root.pem" "$PKI/ec256-root.key.pem" "$PKI/ec256-int.pem"
# a stale CRL (nextUpdate long past) and a not-yet-valid one
d="$W/stale"; mkdir -p "$d"; : > "$d/index.txt"; echo 01 > "$d/crlnumber"
printf '[ca]\ndefault_ca=c\n[c]\ndatabase=%s/index.txt\ncrlnumber=%s/crlnumber\ndefault_md=sha256\ndefault_crl_days=1\ncertificate=%s\nprivate_key=%s\nnew_certs_dir=%s\npolicy=p\n[p]\ncommonName=optional\n' "$d" "$d" "$PKI/ec256-int.pem" "$PKI/ec256-int.key.pem" "$d" > "$d/cnf"
openssl ca -config "$d/cnf" -revoke "$PKI/ec256-leaf.pem" -batch 2>/dev/null
openssl ca -config "$d/cnf" -gencrl -crl_lastupdate 20200101000000Z -crl_nextupdate 20200102000000Z -out "$OUT/int-stale-revokes-leaf.pem" 2>/dev/null
openssl ca -config "$d/cnf" -gencrl -crl_lastupdate 20990101000000Z -crl_nextupdate 21000101000000Z -out "$OUT/int-future-revokes-leaf.pem" 2>/dev/null
# a CRL for the same issuer NAME signed by a different key (an impostor): same subject as ec256-int, other key
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt > "$W/imp.key"
openssl req -x509 -new -key "$W/imp.key" -subj "$(openssl x509 -in "$PKI/ec256-int.pem" -noout -subject -nameopt compat | sed 's/^subject=//')" -days 36500 -sha256 -out "$W/imp.pem"
gen impostor-revokes-nothing "$W/imp.pem" "$W/imp.key"
ls "$OUT"
