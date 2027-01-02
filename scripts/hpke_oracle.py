#!/usr/bin/env python3
"""Independent check of FerroCrypto's src/primitives/hpke.rs: re-implements RFC 9180 (base mode, DHKEM(X25519,HKDF-SHA256), HKDF-SHA256) with
Python's `cryptography` for X25519 and the AEADs, and compares with examples/hpke_oracle.rs output. Run from the crate root."""
import hashlib, hmac, subprocess, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

def extract(salt, ikm): return hmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()
def expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
KEM = b"KEM" + (0x20).to_bytes(2, "big")
def sid(aead): return b"HPKE" + (0x20).to_bytes(2, "big") + (1).to_bytes(2, "big") + aead.to_bytes(2, "big")
def le(s, lab, ikm): return b"HPKE-v1" + s + lab + ikm
def lx(s, lab, info, n): return n.to_bytes(2, "big") + b"HPKE-v1" + s + lab + info

def derive(ikm):
    prk = extract(b"", le(KEM, b"dkp_prk", ikm))
    sk = expand(prk, lx(KEM, b"sk", b"", 32), 32)
    return sk, X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()

sk_r, pk_r = derive(b"oracle recipient ikm"); sk_e, pk_e = derive(b"oracle ephemeral ikm")
dh = X25519PrivateKey.from_private_bytes(sk_e).exchange(X25519PublicKey.from_public_bytes(pk_r))
ss = expand(extract(b"", le(KEM, b"eae_prk", dh)), lx(KEM, b"shared_secret", pk_e + pk_r, 32), 32)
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
out = subprocess.run(["target/release/examples/hpke_oracle"], capture_output=True, text=True, check=True).stdout
got = dict(l.rsplit(" ", 1) for l in out.splitlines() if l.split()[0] in ("aes128", "aes256", "chacha"))
bad = [k for k in want if got.get(k) != want[k]]
for k in want: print("OK  " if k not in bad else "FAIL", k)
sys.exit(1 if bad else 0)
