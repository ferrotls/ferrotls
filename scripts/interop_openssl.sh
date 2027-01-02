#!/bin/sh
# Interop of FerroTLS against OpenSSL (needs `openssl` and `cargo`). Run from the crate root.
# FerroTLS profile: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, X25519, Ed25519, pinned server key.
set -u
cargo build --offline --release --example interop >/dev/null 2>&1 || { echo "build failed"; exit 1; }
B=target/release/examples/interop; D=$(mktemp -d); PIN=$($B gen "$D"); fail=0
CS=TLS_CHACHA20_POLY1305_SHA256
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }

# wait until a FerroTLS server (stderr -> $1) has printed "listening", at most 5 s
up() { i=0; while [ $i -lt 150 ]; do grep -q listening "$1" 2>/dev/null && return 0; sleep 0.1; i=$((i+1)); done; return 1; }
# wait for an openssl s_server on $1 by giving it a moment (it has no ready line when -quiet)
# waits (up to 10 s) until the s_server just started in the background (pid $sp is its `timeout` wrapper) listens on its -accept port; a fixed
# 1 s sleep lost the race to s_server under CPU load (Step 160). Falls back to the old 1 s if the port cannot be read. TCP only.
osl() {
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

# A: FerroTLS server <- openssl s_client (also verifies our certificate chain)
: > "$D/a.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
timeout 10 $B server 127.0.0.1:47001 "$D/cert.pem" "$D/key.pem" 2>"$D/a.log" & sp=$!; up "$D/a.log"
out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:47001 -tls1_3 -ciphersuites $CS -groups X25519 \
      -sigalgs ed25519 -CAfile "$D/cert.pem" -verify_return_error -quiet 2>&1)
echo "$out" | grep -q '^hello' && grep -q 'HANDSHAKE OK' "$D/a.log" && ok "A  openssl client -> FerroTLS server (echo + cert verify)" || bad "A"
kill $sp 2>/dev/null

# B: FerroTLS client -> openssl s_server (-rev reverses each line, proves app data both ways)
timeout 10 openssl s_server -accept 47002 -tls1_3 -ciphersuites $CS -groups X25519 -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet \
  </dev/null >/dev/null 2>&1 & sp=$!; osl
out=$(timeout 5 $B client 127.0.0.1:47002 "$PIN" ferrotls.test 2>/dev/null); kill $sp 2>/dev/null
[ "$out" = "sltorref morf gnip" ] && ok "B  FerroTLS client -> openssl server (reversed echo)" || bad "B ($out)"

# C: FerroTLS client receives OpenSSL's close_notify as a clean EOF
timeout 10 openssl s_server -accept 47003 -tls1_3 -ciphersuites $CS -groups X25519 -cert "$D/cert.pem" -key "$D/key.pem" -www -quiet \
  </dev/null >/dev/null 2>&1 & sp=$!; osl
timeout 5 $B client 127.0.0.1:47003 "$PIN" ferrotls.test drain 2>&1 | grep -q 'clean close_notify' && ok "C  close_notify from OpenSSL read as clean EOF" || bad "C"
kill $sp 2>/dev/null

# N: negotiation failures must produce the right alert on the wire (openssl prints the alert number)
negp=47100
neg() { # label expected_alert s_client-args...
  l=$1; want=$2; shift 2; negp=$((negp+1))
  : > "$D/up.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  timeout 12 $B server 127.0.0.1:$negp "$D/cert.pem" "$D/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  # stdin stays open for 1 s: with an immediate EOF s_client can start its own shutdown before it has read the server's alert,
  # which made this check flaky (found 2026-12-29: one failure in several runs, none on the next ones)
  (printf 'x\n'; sleep 1) | timeout 6 openssl s_client -connect 127.0.0.1:$negp "$@" -quiet 2>&1 | grep -q "SSL alert number $want" \
    && ok "N  $l -> alert $want" || bad "N $l"; kill $sp 2>/dev/null
}
neg "AES-128-CCM only (unsupported)" 40 -tls1_3 -ciphersuites TLS_AES_128_CCM_SHA256 -groups X25519 -sigalgs ed25519
neg "TLS 1.1 only (TLS 1.2 is handled by interop_tls12.sh)" 70 -tls1_1 -cipher 'DEFAULT@SECLEVEL=0'
neg "only ffdhe2048 group" 40 -tls1_3 -ciphersuites $CS -groups ffdhe2048 -sigalgs ed25519
neg "no ed25519 sigalg"   40 -tls1_3 -ciphersuites $CS -groups X25519 -sigalgs rsa_pss_rsae_sha256

# S: cipher-suite selection and TLS_AES_128_GCM_SHA256 in both directions (-brief prints the negotiated suite)
AES=TLS_AES_128_GCM_SHA256
selp=47140
sel() { # label suites_offered_by_openssl_client expected_suite
  l=$1; offer=$2; want=$3; selp=$((selp+1))
  : > "$D/up.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  timeout 10 $B server 127.0.0.1:$selp "$D/cert.pem" "$D/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$selp -tls1_3 -ciphersuites "$offer" -groups X25519 \
        -sigalgs ed25519 -CAfile "$D/cert.pem" -verify_return_error -brief 2>&1)
  echo "$out" | grep -q "Ciphersuite: $want" && echo "$out" | grep -q '^hello' && ok "S  $l -> $want, echo ok" || bad "S $l"
  kill $sp 2>/dev/null
}
sel "client offers AES only"           $AES                 $AES
sel "client offers AES first, ChaCha"  "$AES:$CS"           $CS

timeout 10 openssl s_server -accept 47006 -tls1_3 -ciphersuites $AES -groups X25519 -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet \
  </dev/null >/dev/null 2>&1 & sp=$!; osl
out=$(timeout 5 $B client 127.0.0.1:47006 "$PIN" ferrotls.test 2>/dev/null); kill $sp 2>/dev/null
[ "$out" = "sltorref morf gnip" ] && ok "S  FerroTLS client <-> openssl server restricted to AES-128-GCM" || bad "S client aes ($out)"

# L: 400 KB each way through many records, under each suite, byte-for-byte
big() { # suite port
  head -c 300000 /dev/urandom | base64 -w 76 > "$D/big.txt"
  : > "$D/up.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  timeout 20 $B server 127.0.0.1:$2 "$D/cert.pem" "$D/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  (cat "$D/big.txt"; sleep 2) | timeout 15 openssl s_client -connect 127.0.0.1:$2 -tls1_3 -ciphersuites "$1" -groups X25519 \
      -sigalgs ed25519 -quiet 2>/dev/null > "$D/big.out"
  cmp -s "$D/big.txt" "$D/big.out" && ok "L  $(wc -c < "$D/big.txt") bytes echoed intact under $1" || bad "L $1 (got $(wc -c < "$D/big.out") bytes)"
  kill $sp 2>/dev/null
}
big $AES 47007
big $CS  47008

# K: KeyUpdate from OpenSSL (k = update requested, K = not requested); data must keep flowing under both suites
ku() { # suite port
  : > "$D/ku.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  timeout 15 $B server 127.0.0.1:$2 "$D/cert.pem" "$D/key.pem" 2>"$D/ku.log" & sp=$!; up "$D/ku.log"
  (sleep 0.4; printf 'before\n'; sleep 0.4; printf 'k\n'; sleep 0.4; printf 'mid\n'; sleep 0.4; printf 'K\n'; sleep 0.4; printf 'after\n'; sleep 1) \
    | timeout 8 openssl s_client -connect 127.0.0.1:$2 -tls1_3 -ciphersuites "$1" -groups X25519 -sigalgs ed25519 -msg > "$D/ku.out" 2>&1
  n=$(grep -cE '^(before|mid|after)$' "$D/ku.out"); r=$(grep -c '<<< TLS 1.3, Handshake.*KeyUpdate' "$D/ku.out")
  [ "$n" = 3 ] && [ "$r" = 1 ] && grep -q 'peer sent close_notify' "$D/ku.log" && ok "K  KeyUpdate x2 under $1, reply only when requested" || bad "K $1 (echoed=$n replies=$r)"
  kill $sp 2>/dev/null
}
ku $AES 47009
ku $CS  47010

# V: the certificate-VERIFYING client against OpenSSL servers presenting real chains (leaf + intermediate sent,
#    the root is the client's trust anchor). ECDSA/Ed25519 CertificateVerify, RSA-signed chain over an ECDSA leaf.
F=tests/fixtures/pki
vs() { # port prefix [sigalgs] : start s_server in the background (sets $sp); -msg lets us read the scheme it signed with
  timeout 12 openssl s_server -accept $1 -tls1_3 -ciphersuites $CS -cert "$F/$2-leaf.pem" -cert_chain "$F/$2-int.pem" \
    -key "$F/$2-leaf.key.pem" ${3:+-sigalgs $3} -www -msg </dev/null >"$D/vs.out" 2>&1 & sp=$!; osl
}
vgood() { # label prefix host port
  vs $4 $2
  out=$(timeout 6 $B client-verify 127.0.0.1:$4 "$F/$2-root.pem" "$3" drain 2>&1)
  echo "$out" | grep -q 'HTTP/1.0 200 ok' && echo "$out" | grep -q 'clean close_notify' && ok "V  $1" || bad "V $1 ($out)"
  kill $sp 2>/dev/null
}
vgood "ECDSA P-256 chain"                     ec256  ferro.test        47101
vgood "ECDSA P-384 chain (sha384)"            ec384  ferro.test        47102
vgood "Ed25519 chain"                         ed     ferro.test        47103
vgood "ECDSA leaf under an RSA-signed chain"  mixed  ferro.test        47104
vgood "wildcard SAN"                          ec256  a.wild.ferro.test 47105
vgood "IPv4 literal SAN"                      ec256  127.0.0.1         47106
vgood "IPv6 literal SAN"                      ec256  ::1               47107
vbad() { # label prefix root host port client-says openssl-says
  vs $5 $2
  out=$(timeout 6 $B client-verify 127.0.0.1:$5 "$F/$3.pem" "$4" 2>&1); sleep 0.3
  echo "$out" | grep -q "$6" && grep -q "$7" "$D/vs.out" && ok "V  $1" || bad "V $1 (client: $out)"
  kill $sp 2>/dev/null
}
vbad "wrong host name -> bad_certificate"     ec256  ec256-root  wrong.test  47111 "not valid for this name" "alert number 42"
vbad "wildcard must not match 2 labels"       ec256  ec256-root  a.b.wild.ferro.test 47112 "not valid for this name" "alert number 42"
vbad "unknown root -> unknown_ca"             ec256  other-root  ferro.test  47113 "unknown issuer" "unknown ca"
vsig() { # label prefix sigalgs expected-scheme-hex port : which CertificateVerify scheme the server really used
  vs $5 $2 "$3"
  out=$(timeout 6 $B client-verify 127.0.0.1:$5 "$F/$2-root.pem" ferro.test drain 2>&1); sleep 0.3
  used=$(grep -A1 CertificateVerify "$D/vs.out" | tail -1 | awk '{print $5 $6}')
  echo "$out" | grep -q 'HTTP/1.0 200 ok' && [ "$used" = "$4" ] && ok "V  $1 [scheme 0x$used]" || bad "V $1 (scheme=$used client: $out)"
  kill $sp 2>/dev/null
}
vsig "ECDSA P-256: ecdsa_secp256r1_sha256"            ec256  ""                     0403 47121
vsig "ECDSA P-384: ecdsa_secp384r1_sha384"            ec384  ""                     0503 47122
vsig "Ed25519"                                        ed     ""                     0807 47123
vsig "RSA key, OpenSSL default: rsa_pss_rsae_sha256"  rsa    ""                     0804 47124
vsig "RSA key, server forced to rsa_pss_rsae_sha384"  rsa    rsa_pss_rsae_sha384    0805 47125
vsig "RSA key, server forced to rsa_pss_rsae_sha512"  rsa    rsa_pss_rsae_sha512    0806 47126
vsig "RSA chain with sha384-signed certificates"      rsa384 ""                     0804 47127

# S2: the FerroTLS SERVER with every key type; OpenSSL verifies the chain, the host name and the CertificateVerify
#     signature (ECDSA made by the constant-time code, RSA-PSS, Ed25519) and we read which scheme the server chose.
sk() { # label prefix client-sigalgs expected-scheme port
  cat "$F/$2-leaf.pem" "$F/$2-int.pem" > "$D/$2-chain.pem"
  : > "$D/sk.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  timeout 14 $B server 127.0.0.1:$5 "$D/$2-chain.pem" "$F/$2-leaf.key.pem" 2>"$D/sk.log" & sp=$!; up "$D/sk.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 9 openssl s_client -connect 127.0.0.1:$5 -tls1_3 -ciphersuites $CS \
        -servername ferro.test -verify_hostname ferro.test -CAfile "$F/$2-root.pem" -verify_return_error \
        ${3:+-sigalgs $3} -brief -msg 2>&1 )
  used=$(echo "$out" | grep -A1 '<<< TLS 1.3, Handshake.*CertificateVerify' | tail -1 | awk '{print $5 $6}')
  echo "$out" | grep -q '^hello' && echo "$out" | grep -q 'Verification: OK' && [ "$used" = "$4" ] \
    && ok "S2 $1 [scheme 0x$used]" || bad "S2 $1 (scheme=$used) $(echo "$out" | grep -i 'error\|alert' | head -2 | tr '\n' ' ')"
  kill $sp 2>/dev/null
}
skbad() { # label prefix client-sigalgs port : the client offers nothing the key can sign -> handshake_failure (40)
  cat "$F/$2-leaf.pem" "$F/$2-int.pem" > "$D/$2-chain.pem"
  : > "$D/sk.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  timeout 10 $B server 127.0.0.1:$4 "$D/$2-chain.pem" "$F/$2-leaf.key.pem" 2>"$D/sk.log" & sp=$!; up "$D/sk.log"
  out=$(printf 'x\n' | timeout 6 openssl s_client -connect 127.0.0.1:$4 -tls1_3 -ciphersuites $CS -sigalgs "$3" -CAfile "$F/$2-root.pem" -quiet 2>&1)
  echo "$out" | grep -q 'alert number 40' && ok "S2 $1 -> handshake_failure" || bad "S2 $1 ($out)"
  kill $sp 2>/dev/null
}
sk "ECDSA P-256 server"                          ec256  ""                    0403 47201
sk "ECDSA P-384 server"                          ec384  ""                    0503 47202
sk "Ed25519 server"                              ed     ""                    0807 47203
sk "RSA server: rsa_pss_rsae_sha256"             rsa    ""                    0804 47204
sk "RSA server, client wants rsa_pss_rsae_sha384" rsa   rsa_pss_rsae_sha384   0805 47205
sk "RSA server, client wants rsa_pss_rsae_sha512" rsa   rsa_pss_rsae_sha512   0806 47206
sk "ECDSA leaf under an RSA-signed chain"        mixed  ""                    0403 47207
sk "RSA server, sha384-signed certificates"      rsa384 ""                    0804 47208
skbad "P-256 key, client only offers P-384"      ec256  ecdsa_secp384r1_sha384 47211
skbad "RSA key, client only offers ECDSA"        rsa    ecdsa_secp256r1_sha256 47212
skbad "Ed25519 key, client only offers RSA-PSS"  ed     rsa_pss_rsae_sha256    47213

# A3: ALPN (RFC 7301). Our server follows ITS OWN preference order and answers no_application_protocol (120)
#     when there is no overlap; OpenSSL reports the negotiated protocol itself.
cat "$F/ed-leaf.pem" "$F/ed-int.pem" > "$D/ed-chain.pem"
al_srv() { # label server-alpn client-alpn expected(h2|http/1.1|none|alert120) port
  : > "$D/al.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  FERRO_ALPN="$2" timeout 12 $B server 127.0.0.1:$5 "$D/ed-chain.pem" "$F/ed-leaf.key.pem" 2>"$D/al.log" & sp=$!; up "$D/al.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$5 -tls1_3 -ciphersuites $CS ${3:+-alpn $3} \
        -CAfile "$F/ed-root.pem" -verify_hostname ferro.test -verify_return_error 2>&1 ); sleep 0.3
  got=$(echo "$out" | sed -n 's/^ALPN protocol: //p' | head -1)
  case $4 in
    alert120) echo "$out" | grep -q 'alert number 120' && ok "A3 $1" || bad "A3 $1 ($got)" ;;
    none)     echo "$out" | grep -q '^hello' && [ -z "$got" ] || echo "$got" | grep -q 'No ALPN negotiated\|^$' && ok "A3 $1" || bad "A3 $1 (got=$got)" ;;
    *)        echo "$out" | grep -q '^hello' && [ "$got" = "$4" ] && grep -q "ALPN: $4" "$D/al.log" && ok "A3 $1 [$4]" || bad "A3 $1 (got=$got)" ;;
  esac
  kill $sp 2>/dev/null
}
al_srv "server prefers h2 over the client's order"     "h2,http/1.1" "http/1.1,h2" h2        47301
al_srv "only http/1.1 in common"                       "h2,http/1.1" "http/1.1"    http/1.1  47302
al_srv "no protocol in common -> no_application_protocol" "h2"       "spdy/3"      alert120  47303
al_srv "client offers no ALPN: handshake still works"  "h2"          ""            none      47304
al_cli() { # label openssl-server-alpn our-client-alpn expected(proto|none|any) port
  timeout 12 openssl s_server -accept $5 -tls1_3 -ciphersuites $CS -cert "$F/ed-leaf.pem" -cert_chain "$F/ed-int.pem" \
    -key "$F/ed-leaf.key.pem" ${2:+-alpn $2} -www -quiet </dev/null >/dev/null 2>&1 & sp=$!; osl
  out=$(FERRO_ALPN="$3" timeout 6 $B client-verify 127.0.0.1:$5 "$F/ed-root.pem" ferro.test drain 2>&1)
  got=$(echo "$out" | sed -n 's/^ALPN: //p' | head -1)
  if [ "$4" = alert120 ]; then
    echo "$out" | grep -q 'peer sent fatal alert 120' && ok "A3 $1" || bad "A3 $1 ($out)"
  else
    echo "$out" | grep -q 'HANDSHAKE OK' && { [ "$got" = "$4" ] || { [ "$4" = none ] && [ -z "$got" ]; }; } \
      && ok "A3 $1 [${got:-none}]" || bad "A3 $1 (got=$got: $out)"
  fi
  kill $sp 2>/dev/null
}
al_cli "our client, OpenSSL server prefers http/1.1"   "http/1.1,h2" "h2,http/1.1" http/1.1  47311
al_cli "our client, both speak h2"                     "h2"          "h2"          h2         47312
al_cli "our client offers none"                        "h2"          ""            none       47313
al_cli "our client, OpenSSL server without ALPN"       ""            "h2"          none       47314
al_cli "no overlap: OpenSSL s_server answers no_application_protocol (120)" "spdy" "h2" alert120 47315

# N2: SNI-based identity selection. One FerroTLS server, five identities (default sni-b, then *.sni.test,
#     exact.sni.test, a.sni.test ECDSA and a.sni.test RSA); every identity has its own root.
SNI_IDS="$F/sni-b-leaf.pem $F/sni-b-leaf.key.pem $F/sni-w-leaf.pem $F/sni-w-leaf.key.pem $F/sni-x-leaf.pem $F/sni-x-leaf.key.pem $F/sni-a-leaf.pem $F/sni-a-leaf.key.pem $F/sni-arsa-leaf.pem $F/sni-arsa-leaf.key.pem"
snc() { # label servername root client-sigalgs port [server env assignment]
  : > "$D/sn.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  env ${6:-} timeout 12 $B server 127.0.0.1:$5 $SNI_IDS 2>"$D/sn.log" & sp=$!; up "$D/sn.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$5 -tls1_3 -ciphersuites $CS -servername "$2" \
        -verify_hostname "$2" -CAfile "$F/$3.pem" -verify_return_error ${4:+-sigalgs $4} -brief 2>&1 ); sleep 0.3
  echo "$out" | grep -q '^hello' && echo "$out" | grep -q 'Verification: OK' && grep -q "SNI: $2" "$D/sn.log" \
    && ok "N2 $1" || bad "N2 $1 ($(echo "$out" | grep -i 'error\|alert' | head -1))"
  kill $sp 2>/dev/null
}
snc "a.sni.test -> the exact ECDSA identity"          a.sni.test      sni-a-root     ""                      47321
snc "a.sni.test + RSA-PSS only -> the RSA identity"   a.sni.test      sni-arsa-root  rsa_pss_rsae_sha256     47322
snc "a.sni.test + ECDSA only -> the ECDSA identity"   a.sni.test      sni-a-root     ecdsa_secp256r1_sha256  47323
snc "exact.sni.test beats the wildcard added earlier" exact.sni.test  sni-x-root     ""                      47324
snc "other.sni.test -> the wildcard identity"         other.sni.test  sni-w-root     ""                      47325
snc "b.sni.test -> the Ed25519 default"               b.sni.test      sni-b-root     ""                      47326
unkp=47160
unk() { # label servername env expected-client-says
  unkp=$((unkp+1))
  : > "$D/sn.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  env $3 timeout 10 $B server 127.0.0.1:$unkp $SNI_IDS 2>"$D/sn.log" & sp=$!; up "$D/sn.log"
  out=$(printf 'x\n' | timeout 6 openssl s_client -connect 127.0.0.1:$unkp -tls1_3 -ciphersuites $CS -servername "$2" -CAfile "$F/sni-b-root.pem" -quiet 2>&1)
  echo "$out" | grep -q "$4" && ok "N2 $1" || bad "N2 $1 ($out)"
  kill $sp 2>/dev/null; sleep 0.3
}
unk "unknown name gets the default (Ed25519) identity" unknown.example "FERRO_X=1" "x"
unk "unknown name refused with unrecognized_name (112)" unknown.example "FERRO_REJECT_SNI=1" "alert number 112"

# M: mutual TLS. FerroTLS server asks for client certificates (roots = the client's PKI) and OpenSSL presents one;
#    and FerroTLS client presents a certificate to an OpenSSL server run with -Verify.
cat "$F/ed-leaf.pem" "$F/ed-int.pem" > "$D/ed-chain.pem"
mtls_srv() { # label leaf pki required(1|"") port intermediate expect(N certs | alertNN)
  : > "$D/mt.log"  # truncate BEFORE the launch: `up` must not see the previous server's "listening"
  env FERRO_CLIENT_CA="$F/$3-root.pem" ${4:+FERRO_CLIENT_REQUIRED=1} timeout 12 $B server 127.0.0.1:$5 "$D/ed-chain.pem" "$F/ed-leaf.key.pem" 2>"$D/mt.log" & sp=$!; up "$D/mt.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 8 openssl s_client -connect 127.0.0.1:$5 -tls1_3 -ciphersuites $CS \
        ${2:+-cert $F/$2.pem -key $F/$2.key.pem} ${6:+-cert_chain $F/$6.pem} -CAfile "$F/ed-root.pem" -verify_hostname ferro.test -verify_return_error -quiet 2>&1 ); sleep 0.3
  case $7 in
    alert*) echo "$out" | grep -q "alert number ${7#alert}" && ok "M  $1" || bad "M $1 ($(echo "$out" | grep -i 'alert\|error' | head -1))" ;;
    *)      echo "$out" | grep -q '^hello' && grep -q "CLIENT CERTS: $7" "$D/mt.log" && ok "M  $1 [$7 certificate(s) seen]" || bad "M $1 ($(grep -i 'FAILED\|CLIENT' "$D/mt.log" | head -2 | tr '\n' ' '))" ;;
  esac
  kill $sp 2>/dev/null
}
mtls_srv "OpenSSL ECDSA P-256 client certificate"      cl-ec256 ec256 1 47601 ec256-int 2
mtls_srv "OpenSSL ECDSA P-384 client certificate"      cl-ec384 ec384 1 47602 ec384-int 2
mtls_srv "OpenSSL RSA (PSS) client certificate"        cl-rsa   rsa   1 47603 rsa-int   2
mtls_srv "OpenSSL Ed25519 client certificate"          cl-ed    ed    1 47604 ed-int    2
mtls_srv "OpenSSL ECDSA leaf under an RSA-signed chain" cl-mixed mixed 1 47605 mixed-int 2
mtls_srv "client certificate optional: none sent"      ""       ec256 "" 47606 ""        0
mtls_srv "client certificate required: none -> certificate_required (116)" "" ec256 1 47607 "" alert116
mtls_srv "client certificate from an unknown CA -> unknown_ca (48)"  cl-other ec256 1 47608 "" alert48
mtls_srv "serverAuth-only certificate as client certificate -> bad_certificate (42)" ec256-leaf ec256 1 47609 ec256-int alert42
mtls_cli() { # label leaf pki-for-intermediate-and-root required-root expect(ok|alertNN) port
  timeout 12 openssl s_server -accept $6 -tls1_3 -ciphersuites $CS -cert "$F/ed-leaf.pem" -cert_chain "$F/ed-int.pem" -key "$F/ed-leaf.key.pem" \
    -Verify 3 -CAfile "$F/$4-root.pem" -verify_return_error -www -quiet </dev/null >/dev/null 2>&1 & sp=$!; osl
  if [ -n "$2" ]; then cat "$F/$2.pem" ${3:+"$F/$3-int.pem"} > "$D/cl-chain.pem"; fi
  out=$(${2:+env FERRO_CLIENT_CERT=$D/cl-chain.pem FERRO_CLIENT_KEY=$F/$2.key.pem} timeout 6 $B client-verify 127.0.0.1:$6 "$F/ed-root.pem" ferro.test drain 2>&1)
  case $5 in
    alert*) echo "$out" | grep -q "peer sent fatal alert ${5#alert}" && ok "M  $1" || bad "M $1 ($out)" ;;
    *)      echo "$out" | grep -q 'HTTP/1.0 200 ok' && echo "$out" | grep -q 'Client certificate' && ok "M  $1" || bad "M $1 ($out)" ;;
  esac
  kill $sp 2>/dev/null
}
mtls_cli "our client presents an ECDSA P-256 certificate"  cl-ec256 ec256 ec256 ok 47611
mtls_cli "our client presents an ECDSA P-384 certificate"  cl-ec384 ec384 ec384 ok 47612
mtls_cli "our client presents an RSA certificate (PSS)"    cl-rsa   rsa   rsa   ok 47613
mtls_cli "our client presents an Ed25519 certificate"      cl-ed    ed    ed    ok 47614
mtls_cli "our client presents an ECDSA leaf, RSA-signed chain" cl-mixed mixed mixed ok 47615
mtls_cli "our client has no certificate -> OpenSSL answers certificate_required (116)" "" "" ec256 alert116 47616
mtls_cli "our client's certificate from an unknown CA -> unknown_ca (48)" cl-other "" ec256 alert48 47617

# G: suites x groups, including HelloRetryRequest, in both roles (-brief prints suite and group)
gp=47700
g_srv() { # label suite openssl-groups ferro-groups expected-group-regex
  l=$1; suite=$2; grp=$3; fg=$4; ofs=$5; gp=$((gp+1))
  : > "$D/up.log"
  FERRO_GROUPS=$fg timeout 10 $B server 127.0.0.1:$gp "$D/cert.pem" "$D/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$gp -tls1_3 -ciphersuites "$suite" -groups "$grp" \
        -sigalgs ed25519 -CAfile "$D/cert.pem" -verify_return_error -brief 2>&1)
  echo "$out" | grep -q "Ciphersuite: $suite" && echo "$out" | grep -q '^hello' && echo "$out" | grep -qi "$ofs" && ok "G  $l" || bad "G $l ($out)"
  kill $sp 2>/dev/null
}
g_srv "server: AES-256-GCM + P-256"  TLS_AES_256_GCM_SHA384 P-256 x25519,p256,p384 "P-256\|prime256v1"
g_srv "server: AES-256-GCM + P-384"  TLS_AES_256_GCM_SHA384 P-384 x25519,p256,p384 "P-384\|secp384r1"
g_srv "server: AES-128-GCM + P-384"  TLS_AES_128_GCM_SHA256 P-384 x25519,p256,p384 "P-384\|secp384r1"
g_srv "server: ChaCha + P-256"       TLS_CHACHA20_POLY1305_SHA256 P-256 p256 "P-256\|prime256v1"
g_srv "server: HRR (client shares P-256, also lists X25519; server wants X25519)" TLS_AES_256_GCM_SHA384 P-256:X25519 x25519 "X25519"
g_cli() { # label suite openssl-groups ferro-suites ferro-groups
  l=$1; suite=$2; grp=$3; fs=$4; fg=$5; gp=$((gp+1))
  timeout 10 openssl s_server -accept $gp -tls1_3 -ciphersuites "$suite" -groups "$grp" -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet \
    </dev/null >/dev/null 2>&1 & sp=$!; osl
  out=$(FERRO_SUITES=$fs FERRO_GROUPS=$fg timeout 5 $B client 127.0.0.1:$gp "$PIN" ferrotls.test 2>/dev/null); kill $sp 2>/dev/null
  [ "$out" = "sltorref morf gnip" ] && ok "G  $l" || bad "G $l ($out)"
}
g_cli "client: AES-256-GCM + P-256"  TLS_AES_256_GCM_SHA384 P-256 aes256 p256
g_cli "client: AES-256-GCM + P-384"  TLS_AES_256_GCM_SHA384 P-384 aes256 p384
g_cli "client: AES-128-GCM + P-384"  TLS_AES_128_GCM_SHA256 P-384 aes128 p384
g_cli "client: HRR (x25519 first, server wants P-256)" TLS_AES_256_GCM_SHA384 P-256 aes256 x25519,p256
g_cli "client: HRR (x25519 first, server wants P-384)" TLS_CHACHA20_POLY1305_SHA256 P-384 chacha x25519,p256,p384

# R: session resumption (PSK, psk_dhe_ke) in both roles
rp=47900
r_srv() { # label suite group : openssl client saves a session, then resumes it against a FerroTLS server
  l=$1; suite=$2; grp=$3; rp=$((rp+1))
  : > "$D/up.log"
  FERRO_TICKETS=1 FERRO_ACCEPTS=2 timeout 15 $B server 127.0.0.1:$rp "$D/cert.pem" "$D/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  rm -f "$D/sess"
  (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$rp -tls1_3 -ciphersuites "$suite" -groups "$grp" -sigalgs ed25519 \
      -CAfile "$D/cert.pem" -verify_return_error -sess_out "$D/sess" -brief >/dev/null 2>&1
  out=$( (printf 'again\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$rp -tls1_3 -ciphersuites "$suite" -groups "$grp" -sigalgs ed25519 \
      -CAfile "$D/cert.pem" -verify_return_error -sess_in "$D/sess" -brief 2>&1)
  sleep 0.5
  [ "$(grep -c 'RESUMED: true' "$D/up.log")" = 1 ] && [ "$(grep -c 'RESUMED: false' "$D/up.log")" = 1 ] && echo "$out" | grep -q '^again' \
    && ok "R  $l" || bad "R $l ($(tr '\n' ' ' < "$D/up.log"))"
  kill $sp 2>/dev/null
}
r_srv "openssl client resumes at FerroTLS server (ChaCha, X25519)" TLS_CHACHA20_POLY1305_SHA256 X25519
r_srv "openssl client resumes at FerroTLS server (AES-256, P-384)" TLS_AES_256_GCM_SHA384 P-384
r_srv "openssl client resumes at FerroTLS server (AES-128, P-256)" TLS_AES_128_GCM_SHA256 P-256
export FERRO_CACHE=16
r_srv "openssl client resumes at FerroTLS server (cache-backed tickets, ChaCha, X25519)" TLS_CHACHA20_POLY1305_SHA256 X25519
export FERRO_CACHE=16:single
r_srv "openssl client resumes at FerroTLS server (single-use cache tickets, AES-256, P-384)" TLS_AES_256_GCM_SHA384 P-384
unset FERRO_CACHE
r_cli() { # label suite groups : FerroTLS client connects twice to an OpenSSL server
  l=$1; suite=$2; grp=$3; fs=$4; fg=$5; rp=$((rp+1))
  timeout 15 openssl s_server -accept $rp -tls1_3 -ciphersuites "$suite" -groups "$grp" -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet \
    </dev/null >/dev/null 2>&1 & sp=$!; osl
  out=$(FERRO_RESUME=1 FERRO_SUITES=$fs FERRO_GROUPS=$fg timeout 8 $B client 127.0.0.1:$rp "$PIN" ferrotls.test 2>&1); kill $sp 2>/dev/null
  [ "$(echo "$out" | grep -c 'RESUMED: false')" = 1 ] && [ "$(echo "$out" | grep -c 'RESUMED: true')" = 1 ] \
    && [ "$(echo "$out" | grep -c 'sltorref morf gnip')" = 2 ] && ok "R  $l" || bad "R $l ($(echo "$out" | tr '\n' ' '))"
}
r_cli "FerroTLS client resumes at OpenSSL server (ChaCha, X25519)" TLS_CHACHA20_POLY1305_SHA256 X25519 chacha x25519
r_cli "FerroTLS client resumes at OpenSSL server (AES-256, P-384)" TLS_AES_256_GCM_SHA384 P-384 aes256 p384
r_cli "FerroTLS client resumes at OpenSSL server (HRR: x25519 first, server wants P-256)" TLS_AES_128_GCM_SHA256 P-256 aes128 x25519,p256

# E: the sans-IO engine (driven by hand over a socket) against OpenSSL, both roles
ep=48000
e_cli() { # label suite groups ferro-suites ferro-groups
  l=$1; suite=$2; grp=$3; fs=$4; fg=$5; ep=$((ep+1))
  timeout 10 openssl s_server -accept $ep -tls1_3 -ciphersuites "$suite" -groups "$grp" -cert "$D/cert.pem" -key "$D/key.pem" -rev -quiet \
    </dev/null >/dev/null 2>&1 & sp=$!; osl
  out=$(FERRO_SUITES=$fs FERRO_GROUPS=$fg timeout 5 $B engine-client 127.0.0.1:$ep "$PIN" 2>/dev/null); kill $sp 2>/dev/null
  [ "$out" = "sltorref morf gnip" ] && ok "E  engine client: $l" || bad "E client $l ($out)"
}
e_cli "ChaCha, X25519" TLS_CHACHA20_POLY1305_SHA256 X25519 chacha x25519
e_cli "AES-256, P-384" TLS_AES_256_GCM_SHA384 P-384 aes256 p384
e_cli "AES-128, HRR to P-256" TLS_AES_128_GCM_SHA256 P-256 aes128 x25519,p256
e_srv() { # label suite group
  l=$1; suite=$2; grp=$3; ep=$((ep+1))
  : > "$D/up.log"
  FERRO_GROUPS=x25519,p256,p384 timeout 10 $B engine-server 127.0.0.1:$ep "$D/cert.pem" "$D/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$ep -tls1_3 -ciphersuites "$suite" -groups "$grp" -sigalgs ed25519 \
        -CAfile "$D/cert.pem" -verify_return_error -quiet 2>&1)
  echo "$out" | grep -q '^hello' && grep -q 'HANDSHAKE OK' "$D/up.log" && ok "E  engine server: $l" || bad "E server $l ($out)"
  kill $sp 2>/dev/null
}
e_srv "ChaCha, X25519" TLS_CHACHA20_POLY1305_SHA256 X25519
e_srv "AES-256, P-384" TLS_AES_256_GCM_SHA384 P-384

# W: browser-compatible ECDSA identity (generate_identity_ecdsa) with a Firefox-like signature algorithm list
W=$(mktemp -d); $B gen-ecdsa "$W" localhost 127.0.0.1 ::1
openssl x509 -in "$W/cert.pem" -noout -text 2>/dev/null | grep -q 'DNS:localhost, IP Address:127.0.0.1' && ok "W  certificate parses in OpenSSL with DNS and IP SAN" || bad "W cert text"
wp=48100
w_cli() { # label verify-args
  l=$1; shift; wp=$((wp+1))
  : > "$D/up.log"
  timeout 8 $B server 127.0.0.1:$wp "$W/cert.pem" "$W/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$wp -tls1_3 -sigalgs 'ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384' \
        -CAfile "$W/cert.pem" -verify_return_error "$@" -quiet 2>&1)
  echo "$out" | grep -q '^hello' && ok "W  $l" || bad "W $l ($out)"
  kill $sp 2>/dev/null
}
w_cli "verified by host name localhost" -verify_hostname localhost
w_cli "verified by IP 127.0.0.1" -verify_ip 127.0.0.1
rm -rf "$W"
# L: local CA + CA-issued identity (what a browser needs for a secure padlock once the CA is imported)
L=$(mktemp -d); $B gen-ca "$L" "FerroTLS Local Dev CA" localhost 127.0.0.1 ::1; $B issue "$L" localhost 127.0.0.1 ::1
openssl verify -CAfile "$L/ca.pem" -verify_hostname localhost -verify_ip 127.0.0.1 "$L/cert.pem" >/dev/null 2>&1 && ok "L  OpenSSL verifies the issued certificate against the CA" || bad "L verify"
mkdir "$L/evil"; cp "$L/ca.pem" "$L/ca-key.pem" "$L/evil/"; $B issue "$L/evil" evil.example
openssl verify -CAfile "$L/ca.pem" "$L/evil/cert.pem" 2>&1 | grep -q 'permitted subtree violation' && ok "L  name constraint rejects a certificate for another site" || bad "L name constraint"
lp=48200
l_cli() { # label verify-args
  l=$1; shift; lp=$((lp+1))
  : > "$D/up.log"
  timeout 8 $B server 127.0.0.1:$lp "$L/cert.pem" "$L/key.pem" 2>"$D/up.log" & sp=$!; up "$D/up.log"
  out=$( (printf 'hello\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:$lp -tls1_3 -sigalgs 'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256' \
        -CAfile "$L/ca.pem" -verify_return_error "$@" -quiet 2>&1)
  echo "$out" | grep -q '^hello' && ok "L  $l" || bad "L $l ($out)"
  kill $sp 2>/dev/null
}
l_cli "TLS handshake trusting only the CA, host name localhost" -verify_hostname localhost
l_cli "TLS handshake trusting only the CA, IP 127.0.0.1" -verify_ip 127.0.0.1
rm -rf "$L"
rm -rf "$D"; exit $fail
