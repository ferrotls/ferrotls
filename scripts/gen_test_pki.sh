#!/bin/sh
# Generates the TEST-ONLY PKI fixtures in tests/fixtures/pki (certs, keys, RSA-PSS signatures). Needs openssl >= 3.0 and python3.
# Nothing here is secret or reusable: every key is published in the repository on purpose.
set -eu
OUT=${1:-tests/fixtures/pki}; mkdir -p "$OUT"; cd "$OUT"; rm -f ./*.pem ./*.srl ./*.cnf ./*.sig ./*.bin
DAYS=36500
SAN="subjectAltName=DNS:ferro.test,DNS:*.wild.ferro.test,IP:127.0.0.1,IP:::1"

genkey() { # keyspec -> PKCS#8 PEM on stdout
  case $1 in
    ec:*)   openssl ecparam -name "${1#ec:}" -genkey -noout | openssl pkcs8 -topk8 -nocrypt ;;
    rsa:*)  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${1#rsa:}" ;;
    ed25519) openssl genpkey -algorithm ed25519 ;;
  esac
}
dg() { [ "$2" = none ] && return 0; echo "-$2"; }  # digest flag, empty for ed25519

# mkca name keyspec digest [parent_name] [extensions-line]
mkca() {
  n=$1; ks=$2; d=$3; parent=${4:-}; ext=${5:-basicConstraints=critical,CA:TRUE,pathlen:0}
  genkey "$ks" > "$n.key.pem"
  if [ -z "$parent" ]; then
    openssl req -x509 -new -key "$n.key.pem" -subj "/CN=Ferro Test ${CNOVR:-$n}" -days $DAYS $(dg x "$d") \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$n.pem"
  else
    openssl req -new -key "$n.key.pem" -subj "/CN=Ferro Test ${CNOVR:-$n}" -out "$n.csr"
    printf '%s\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$ext" > "$n.cnf"
    openssl x509 -req -in "$n.csr" -CA "$parent.pem" -CAkey "$parent.key.pem" -CAcreateserial -days $DAYS \
      $(dg x "$d") -extfile "$n.cnf" -out "$n.pem"
    rm -f "$n.csr" "$n.cnf"
  fi
}
# mkleaf name keyspec digest issuer [extfile-lines...]
mkleaf() {
  n=$1; ks=$2; d=$3; iss=$4; shift 4
  genkey "$ks" > "$n.key.pem"
  openssl req -new -key "$n.key.pem" -subj "/CN=leaf $n" -out "$n.csr"
  : > "$n.cnf"; for l in "$@"; do echo "$l" >> "$n.cnf"; done
  openssl x509 -req -in "$n.csr" -CA "$iss.pem" -CAkey "$iss.key.pem" -CAcreateserial -days $DAYS \
    $(dg x "$d") -extfile "$n.cnf" -out "$n.pem"
  rm -f "$n.csr" "$n.cnf"
}
GOOD="basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
$SAN"

# ---- good chains: root -> intermediate -> leaf, one per key/signature type
for spec in "ec256 ec:prime256v1 sha256" "ec384 ec:secp384r1 sha384" "rsa rsa:2048 sha256" "rsa384 rsa:2048 sha384" "ed ed25519 none"; do
  set -- $spec; p=$1; ks=$2; d=$3
  mkca "$p-root" "$ks" "$d"
  mkca "$p-int" "$ks" "$d" "$p-root"
  mkleaf "$p-leaf" "$ks" "$d" "$p-int" basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
done

# ---- mixed: an ECDSA leaf issued under an RSA root/intermediate (the shape many public sites have)
mkca mixed-root rsa:2048 sha256
mkca mixed-int rsa:2048 sha256 mixed-root
mkleaf mixed-leaf ec:prime256v1 sha256 mixed-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"

# ---- negative cases, all issued under the ec256 PKI unless noted
R=ec256-int; K=ec:prime256v1
mkleaf bad-eku-client   $K sha256 $R basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=clientAuth "$SAN"
mkleaf bad-eku-none-ok  $K sha256 $R basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature "$SAN"
mkleaf bad-ku-enc       $K sha256 $R basicConstraints=critical,CA:FALSE keyUsage=critical,keyEncipherment extendedKeyUsage=serverAuth "$SAN"
mkleaf bad-leaf-is-ca   $K sha256 $R basicConstraints=critical,CA:TRUE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
mkleaf bad-no-san       $K sha256 $R basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth
mkleaf bad-unknown-crit $K sha256 $R basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN" "1.2.3.4.5=critical,ASN1:NULL"
# intermediate that is not a CA signs a leaf
mkca  bad-int-notca ec:prime256v1 sha256 ec256-root "basicConstraints=critical,CA:FALSE"
mkleaf bad-leaf-under-notca $K sha256 bad-int-notca basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
# pathlen: ec256-int has pathlen:0, so a second CA below it must not be accepted
mkca  deep-int ec:prime256v1 sha256 ec256-int "basicConstraints=critical,CA:TRUE"
mkleaf bad-leaf-too-deep $K sha256 deep-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
# intermediate carrying nameConstraints (not implemented -> must fail closed)
mkca  nc-int ec:prime256v1 sha256 ec256-root "basicConstraints=critical,CA:TRUE,pathlen:0
nameConstraints=critical,permitted;DNS:ferro.test"
mkleaf nc-leaf $K sha256 nc-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
# end-entity certificate that itself carries nameConstraints
mkleaf nc-in-leaf $K sha256 $R basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN" "nameConstraints=permitted;DNS:ferro.test"
# an unrelated PKI (unknown issuer)
mkca other-root ec:prime256v1 sha256
mkleaf other-leaf $K sha256 other-root basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"

# forged leaf: an attacker intermediate that CLAIMS the real intermediate's name but has its own key
CNOVR=ec256-int mkca fake-int ec:prime256v1 sha256 other-root "basicConstraints=critical,CA:TRUE,pathlen:0"
mkleaf forged-leaf $K sha256 fake-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
# weak RSA key (1024 bit) and a SHA-1 signature, both under otherwise fine intermediates
mkleaf weak-rsa-leaf rsa:1024 sha256 rsa-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
mkleaf sha1-leaf $K sha1 $R basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "$SAN"
# self-signed leaf (also used as its own trust anchor in one test)
genkey $K > selfsigned.key.pem
openssl req -x509 -new -key selfsigned.key.pem -subj "/CN=selfsigned" -days $DAYS -sha256 \
  -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" -addext "$SAN" -out selfsigned.pem

# ---- RSASSA-PSS known-answer signatures made by OpenSSL over pss-msg.bin (independent implementation).
# TLS 1.3 needs salt length == digest length and MGF1 over the same hash; the "bad" ones must be refused.
# rsa2049 has modBits = 1 (mod 8), which exercises the emLen = k-1 case of EMSA-PSS.
head -c 1000 /dev/urandom > pss-msg.bin
genkey rsa:3072 > rsa3072.key.pem
# OpenSSL rounds an odd request such as 2049 bits down to 2048, so a modulus of exactly 2049 bits is built here
# (python3, two random primes) and then handed to OpenSSL as an ordinary PKCS#1 key.
python3 - <<'PY' > rsa2049.pkcs1.pem
import base64, math, secrets
def is_prime(n, rounds=40):
    if n < 2: return False
    for sp in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % sp == 0: return n == sp
    d, r = n - 1, 0
    while d % 2 == 0: d //= 2; r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else: return False
    return True
def gen_prime(bits):
    while True:
        c = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if is_prime(c): return c
e = 65537
while True:
    p, q = gen_prime(1025), gen_prime(1024)       # 1025 + 1024 bits with both top bits set => 2049-bit modulus
    lam = math.lcm(p - 1, q - 1)
    if p != q and math.gcd(e, lam) == 1: break
n = p * q
assert n.bit_length() == 2049
d = pow(e, -1, lam)
def length(l): return bytes([l]) if l < 128 else bytes([0x80 | (len(b := l.to_bytes((l.bit_length() + 7) // 8, "big")))]) + b
def der_int(x): return b"\x02" + length((x.bit_length() + 8) // 8) + x.to_bytes((x.bit_length() + 8) // 8, "big")
body = b"".join(der_int(v) for v in (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)))
der = b"\x30" + length(len(body)) + body
b64 = base64.encodebytes(der).decode().replace("\n", "")
print("-----BEGIN RSA PRIVATE KEY-----")
for i in range(0, len(b64), 64): print(b64[i:i + 64])
print("-----END RSA PRIVATE KEY-----")
PY
openssl pkcs8 -topk8 -nocrypt -in rsa2049.pkcs1.pem -out rsa2049.key.pem; rm -f rsa2049.pkcs1.pem
for bits in 2049 3072; do
  openssl req -x509 -new -key rsa$bits.key.pem -subj "/CN=rsa$bits" -days $DAYS -sha256 -out rsa$bits.pem
done
[ "$(openssl rsa -in rsa2049.key.pem -noout -modulus | cut -d= -f2 | python3 -c 'import sys; print(int(sys.stdin.read().strip(),16).bit_length())')" = 2049 ] || { echo "rsa2049 is not 2049 bits"; exit 1; }
pss() { # key out hash saltlen mgf1md
  openssl pkeyutl -sign -rawin -digest "$3" -in pss-msg.bin -inkey "$1" \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:"$4" -pkeyopt rsa_mgf1_md:"$5" -out "$2"
}
for k in rsa-leaf rsa2049 rsa3072; do
  for h in sha256 sha384 sha512; do pss $k.key.pem pss-$k-$h.sig $h digest $h; done
done
pss rsa-leaf.key.pem pss-bad-salt0.sig      sha256 0      sha256
pss rsa-leaf.key.pem pss-bad-saltmax.sig    sha256 max    sha256
pss rsa-leaf.key.pem pss-bad-mgf1sha1.sig   sha256 digest sha1
openssl pkeyutl -sign -rawin -digest sha256 -in pss-msg.bin -inkey rsa-leaf.key.pem -pkeyopt rsa_padding_mode:pkcs1 -out pkcs1-sha256.sig
pss rsa-leaf.key.pem pss-sha1.sig sha1 digest sha1   # a valid RSASSA-PSS/SHA-1 signature: SHA-1 must still be refused

# ---- near-valid PSS signatures: a Python EMSA-PSS encoder + raw RSA signing by OpenSSL (`rsautl -sign -raw`).
# "pyref" ones are valid (they prove the encoder); each "forged" one breaks exactly ONE rule of RFC 8017 9.1.2
# and every conforming verifier (OpenSSL included: checked below) must refuse it.
python3 - <<'PY'
import hashlib, secrets, subprocess, sys
H = hashlib.sha256
def mgf1(seed, n):
    out = b""; c = 0
    while len(out) < n:
        out += H(seed + c.to_bytes(4, "big")).digest(); c += 1
    return out[:n]
def modulus(key):
    o = subprocess.run(["openssl", "rsa", "-in", key, "-noout", "-modulus"], capture_output=True, text=True, check=True).stdout
    return int(o.strip().split("=")[1], 16)
def encode(msg, em_bits, salt, flip_top=False, trailer=0xBC, ps_nonzero=False, no_sep=False):
    hlen = H().digest_size; em_len = (em_bits + 7) // 8
    h = H(b"\0" * 8 + H(msg).digest() + salt).digest()
    ps = bytearray(em_len - len(salt) - hlen - 2)
    if ps_nonzero: ps[len(ps) // 2] = 1
    db = bytes(ps) + (b"\x02" if no_sep else b"\x01") + salt
    masked = bytearray(a ^ b for a, b in zip(db, mgf1(h, len(db))))
    top = 8 * em_len - em_bits
    if flip_top: masked[0] |= 0x80
    elif top: masked[0] &= 0xFF >> top
    return bytes(masked) + h + bytes([trailer])
def make(key, out, **kw):
    n = modulus(key); k = (n.bit_length() + 7) // 8; em_bits = n.bit_length() - 1
    msg = open("pss-msg.bin", "rb").read()
    lead = kw.pop("lead", None)
    while True:                                   # retry until the encoded block is < n (raw RSA needs that)
        em = encode(msg, em_bits, secrets.token_bytes(32), **kw)
        block = em.rjust(k, b"\0") if lead is None else bytes([lead]) + em
        if len(block) == k and int.from_bytes(block, "big") < n: break
    open("em.tmp", "wb").write(block)
    subprocess.run(["openssl", "rsautl", "-sign", "-raw", "-inkey", key, "-in", "em.tmp", "-out", out], check=True, stderr=subprocess.DEVNULL)
make("rsa-leaf.key.pem", "pss-pyref-rsa-leaf.sig")
make("rsa2049.key.pem",  "pss-pyref-rsa2049.sig")
make("rsa-leaf.key.pem", "pss-forged-topbit.sig",   flip_top=True)       # maskedDB top bit set (2048-bit key: 1 spare bit)
make("rsa-leaf.key.pem", "pss-forged-trailer.sig",  trailer=0xCC)
make("rsa-leaf.key.pem", "pss-forged-ps.sig",       ps_nonzero=True)
make("rsa-leaf.key.pem", "pss-forged-sep.sig",      no_sep=True)
make("rsa2049.key.pem",  "pss-forged-leadzero.sig", lead=1)              # modBits = 1 mod 8: leading octet must be 0
# sig + n encodes the same residue mod n; a verifier that does not require sig < n would accept it. It only fits in
# k octets when sig < 2^(8k) - n, so keep signing (random salt) until a signature qualifies.
def sigplusn(key, out):
    n = modulus(key); k = (n.bit_length() + 7) // 8
    for _ in range(3000):
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-digest", "sha256", "-in", "pss-msg.bin", "-inkey", key,
                        "-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", "rsa_pss_saltlen:digest", "-pkeyopt", "rsa_mgf1_md:sha256", "-out", "tmp.sig"], check=True)
        t = int.from_bytes(open("tmp.sig", "rb").read(), "big") + n
        if t < (1 << (8 * k)):
            open(out, "wb").write(t.to_bytes(k, "big")); return
    sys.exit("no signature with sig + n < 2^(8k) found")
sigplusn("rsa-leaf.key.pem", "pss-forged-sigplusn.sig")
PY
rm -f em.tmp tmp.sig
ossl_pss_ok() { openssl pkeyutl -verify -rawin -digest sha256 -in pss-msg.bin -sigfile "$2" -inkey "$1" \
  -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest -pkeyopt rsa_mgf1_md:sha256 >/dev/null 2>&1; }
openssl pkeyutl -verify -rawin -digest sha1 -in pss-msg.bin -sigfile pss-sha1.sig -inkey rsa-leaf.key.pem \
  -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest -pkeyopt rsa_mgf1_md:sha1 >/dev/null 2>&1 \
  || { echo "fixture check: pss-sha1.sig is not a valid PSS/SHA-1 signature"; exit 1; }
ossl_pss_ok rsa-leaf.key.pem pss-rsa-leaf-sha256.sig    || { echo "fixture check: OpenSSL rejects its own PSS signature"; exit 1; }
ossl_pss_ok rsa-leaf.key.pem pss-pyref-rsa-leaf.sig     || { echo "fixture check: python PSS encoder (2048) disagrees with OpenSSL"; exit 1; }
ossl_pss_ok rsa2049.key.pem  pss-pyref-rsa2049.sig      || { echo "fixture check: python PSS encoder (2049) disagrees with OpenSSL"; exit 1; }
for f in topbit trailer ps sep sigplusn; do ossl_pss_ok rsa-leaf.key.pem pss-forged-$f.sig && { echo "fixture check: OpenSSL ACCEPTS forged-$f"; exit 1; }; done
ossl_pss_ok rsa2049.key.pem pss-forged-leadzero.sig && { echo "fixture check: OpenSSL ACCEPTS forged-leadzero"; exit 1; }

# ---- private key formats for the server side: SEC1 / PKCS#1 spellings of keys above, plus keys that must be refused
openssl ec  -in ec256-leaf.key.pem -out ec256-leaf.sec1.pem 2>/dev/null
openssl ec  -in ec384-leaf.key.pem -out ec384-leaf.sec1.pem 2>/dev/null
openssl rsa -in rsa-leaf.key.pem -traditional -out rsa-leaf.pkcs1.pem 2>/dev/null
openssl pkcs8 -topk8 -in ec256-leaf.key.pem -v2 aes-256-cbc -passout pass:secret -out encrypted.key.pem
openssl ecparam -name secp521r1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out p521.key.pem

# ---- SNI identities: each has its OWN root, so a test can tell which certificate was served by which root it trusts
sni() { # name keyspec digest subjectAltName
  mkca "$1-root" "$2" "$3"
  mkleaf "$1-leaf" "$2" "$3" "$1-root" basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth "subjectAltName=$4"
}
sni sni-a    ec:prime256v1 sha256 DNS:a.sni.test          # ECDSA
sni sni-arsa rsa:2048      sha256 DNS:a.sni.test          # same name, RSA key
sni sni-b    ed25519       none   DNS:b.sni.test          # Ed25519 (also the default identity in the tests)
sni sni-w    ec:prime256v1 sha256 DNS:*.sni.test          # wildcard
sni sni-x    ec:prime256v1 sha256 DNS:exact.sni.test      # exact name that the wildcard also covers

# ---- client certificates (mTLS): EKU clientAuth under the existing PKIs, plus ones that must be refused
CLEXT="basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=clientAuth subjectAltName=email:alice@ferro.test"
mkleaf cl-ec256 ec:prime256v1 sha256 ec256-int $CLEXT
mkleaf cl-ec384 ec:secp384r1  sha384 ec384-int $CLEXT
mkleaf cl-rsa   rsa:2048      sha256 rsa-int   $CLEXT
mkleaf cl-ed    ed25519       none   ed-int    $CLEXT
mkleaf cl-mixed ec:prime256v1 sha256 mixed-int $CLEXT                 # ECDSA leaf under an RSA-signed chain
# acceptable: serverAuth+clientAuth, and no extendedKeyUsage at all (= any purpose)
mkleaf cl-both  ec:prime256v1 sha256 ec256-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature "extendedKeyUsage=serverAuth,clientAuth"
mkleaf cl-noeku ec:prime256v1 sha256 ec256-int basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature
# must be refused as a client certificate
mkleaf cl-bad-ku   ec:prime256v1 sha256 ec256-int basicConstraints=critical,CA:FALSE keyUsage=critical,keyEncipherment extendedKeyUsage=clientAuth
mkleaf cl-bad-ca   ec:prime256v1 sha256 ec256-int basicConstraints=critical,CA:TRUE  keyUsage=critical,digitalSignature extendedKeyUsage=clientAuth
mkleaf cl-other    ec:prime256v1 sha256 other-root basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=clientAuth
mkca   cl-int-srvonly ec:prime256v1 sha256 ec256-root "basicConstraints=critical,CA:TRUE,pathlen:0
extendedKeyUsage=serverAuth"
mkleaf cl-under-srvint ec:prime256v1 sha256 cl-int-srvonly basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=clientAuth
rm -f ./*.srl
echo "generated $(ls ./*.pem | wc -l) pem files and $(ls ./*.sig | wc -l) signatures in $OUT"
