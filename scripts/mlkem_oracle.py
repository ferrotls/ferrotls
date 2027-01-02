#!/usr/bin/env python3
"""Cross-checks FerroTLS ML-KEM-768 against OpenSSL (through the `cryptography` package). Dev-only; nothing here
is part of the library. Usage: python3 -I scripts/mlkem_oracle.py [rounds]"""
import os, subprocess, sys
from cryptography.hazmat.primitives.asymmetric import mlkem

rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 50
here = os.path.dirname(os.path.abspath(__file__))
subprocess.run(["cargo", "build", "--release", "--example", "mlkem_oracle"], cwd=os.path.join(here, ".."), check=True)
p = subprocess.Popen([os.path.join(here, "..", "target", "release", "examples", "mlkem_oracle")],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(line):
    p.stdin.write(line + "\n"); p.stdin.flush()
    return p.stdout.readline().split()

for i in range(rounds):
    seed = os.urandom(64)
    ref = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
    ref_ek = ref.public_key().public_bytes_raw()
    # 1. key generation from the same seed
    assert bytes.fromhex(ask(f"keygen {seed.hex()}")[0]) == ref_ek, f"keygen differs (round {i})"
    # 2. OpenSSL encapsulates, we decapsulate
    ss, ct = ref.public_key().encapsulate()
    assert bytes.fromhex(ask(f"decaps {seed.hex()} {ct.hex()}")[0]) == ss, f"decaps differs (round {i})"
    # 3. we encapsulate, OpenSSL decapsulates
    ct2, ss2 = ask(f"encaps {ref_ek.hex()} {os.urandom(32).hex()}")
    assert ref.decapsulate(bytes.fromhex(ct2)) == bytes.fromhex(ss2), f"encaps differs (round {i})"
    # 4. implicit rejection: same pseudorandom key as OpenSSL for a damaged ciphertext
    bad = bytearray(ct); bad[i % len(bad)] ^= 1 << (i % 8)
    assert bytes.fromhex(ask(f"decaps {seed.hex()} {bytes(bad).hex()}")[0]) == ref.decapsulate(bytes(bad)), f"rejection differs (round {i})"
print(f"ML-KEM-768: {rounds} rounds agree with OpenSSL (keygen, encaps, decaps, implicit rejection)")
