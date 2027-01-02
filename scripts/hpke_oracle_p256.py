#!/usr/bin/env python3
"""Usage: hpke_oracle_p256.py [p256|p384|p521|x448] [sha256|sha384|sha512] (default p256). Independent check of the DHKEM(P-256, HKDF-SHA256) / DHKEM(P-384, HKDF-SHA384) side of FerroCrypto's src/primitives/hpke.rs: re-implements RFC 9180 base mode with Python's
`cryptography` (ECDH, AEADs) and compares with `examples/hpke_oracle p256`. Run from the crate root after `cargo build --release --example hpke_oracle`."""
import hashlib, hmac, subprocess, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

MODE = sys.argv[1] if len(sys.argv) > 1 else "p256"
KDFNAME = sys.argv[2] if len(sys.argv) > 2 else "sha256"
HKDF_H, KDF_ID = {"sha256": (hashlib.sha256, 1), "sha384": (hashlib.sha384, 2), "sha512": (hashlib.sha512, 3)}[KDFNAME]
if MODE == "x448":
    from cryptography.hazmat.primitives.asymmetric import x448
    KH, KID, NSK, CURVE = hashlib.sha512, 0x21, 56, None
    N = 0
elif MODE == "p521":
    KH, KID, NSK, CURVE = hashlib.sha512, 0x12, 66, ec.SECP521R1()
    N = 0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
elif MODE == "p384":
    KH, KID, NSK, CURVE = hashlib.sha384, 0x11, 48, ec.SECP384R1()
    N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
else:
    KH, KID, NSK, CURVE = hashlib.sha256, 0x10, 32, ec.SECP256R1()
    N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
def hx(h, salt, ikm): return hmac.new(salt or b"\0" * h().digest_size, ikm, h).digest()
def hexp(h, prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), h).digest(); out += t; i += 1
    return out[:n]
def extract(salt, ikm): return hx(HKDF_H, salt, ikm)   # the HPKE KDF (default HKDF-SHA256)
def expand(prk, info, n): return hexp(HKDF_H, prk, info, n)
KEM = b"KEM" + KID.to_bytes(2, "big")
def sid(aead): return b"HPKE" + KID.to_bytes(2, "big") + (KDF_ID).to_bytes(2, "big") + aead.to_bytes(2, "big")
def le(s, lab, ikm): return b"HPKE-v1" + s + lab + ikm
def lx(s, lab, info, n): return n.to_bytes(2, "big") + b"HPKE-v1" + s + lab + info

def derive(ikm):
    prk = hx(KH, b"", le(KEM, b"dkp_prk", ikm))
    if MODE == "x448":  # DeriveKeyPair of the X-curve KEMs: sk = LabeledExpand(prk, "sk", "", Nsk)
        sk = hexp(KH, prk, lx(KEM, b"sk", b"", NSK), NSK)
        k = x448.X448PrivateKey.from_private_bytes(sk)
        return sk, k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw), k
    for c in range(256):
        sk = hexp(KH, prk, lx(KEM, b"candidate", bytes([c]), NSK), NSK)
        if MODE == "p521": sk = bytes([sk[0] & 0x01]) + sk[1:]   # RFC 9180 section 7.1.3: bitmask for P-521
        if MODE == "x448" or 0 < int.from_bytes(sk, "big") < N: break
    if MODE == "x448":
        k = x448.X448PrivateKey.from_private_bytes(sk)
        return sk, k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw), k
    k = ec.derive_private_key(int.from_bytes(sk, "big"), CURVE)
    return sk, k.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint), k

sk_r, pk_r, kr = derive(b"oracle recipient ikm"); sk_e, pk_e, ke = derive(b"oracle ephemeral ikm")
dh = ke.exchange(kr.public_key()) if MODE == "x448" else ke.exchange(ec.ECDH(), kr.public_key())
ss = hexp(KH, hx(KH, b"", le(KEM, b"eae_prk", dh)), lx(KEM, b"shared_secret", pk_e + pk_r, KH().digest_size), KH().digest_size)
want = {}
for name, code, nk, cls in [("aes128", 1, 16, AESGCM), ("aes256", 2, 32, AESGCM), ("chacha", 3, 32, ChaCha20Poly1305)]:
    s = sid(code)
    ctx = b"\0" + extract(b"", le(s, b"psk_id_hash", b"")) + extract(b"", le(s, b"info_hash", b"oracle info"))
    secret = extract(ss, le(s, b"secret", b""))
    key = expand(secret, lx(s, b"key", ctx, nk), nk); base = expand(secret, lx(s, b"base_nonce", ctx, 12), 12)
    want[f"{name} enc"] = pk_e.hex()
    for i in range(3):
        nonce = bytes(a ^ b for a, b in zip(base, (i).to_bytes(12, "big")))
        want[f"{name} ct{i}"] = cls(key).encrypt(nonce, bytes([i + 1]) * (20 + 7 * i), bytes([i, 9])).hex()
out = subprocess.run(["target/release/examples/hpke_oracle", MODE, KDFNAME], capture_output=True, text=True, check=True).stdout
got = dict(l.rsplit(" ", 1) for l in out.splitlines() if l.split()[0] in ("aes128", "aes256", "chacha"))
bad = [k for k in want if got.get(k) != want[k]]
for k in want: print("OK  " if k not in bad else "FAIL", k)
sys.exit(1 if bad else 0)
