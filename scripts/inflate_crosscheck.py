#!/usr/bin/env python3
"""Cross-check src/tls/inflate.rs against CPython's zlib. Usage: python3 scripts/inflate_crosscheck.py [cases] [seed]
Part 1: valid streams (random, repetitive, text-like, empty; every level and strategy, window sizes 9..15): must decode to the same bytes.
Part 2: the same streams with 1 to 3 random byte edits, truncations and appended bytes: whenever OUR decoder accepts, zlib must
accept and give the same bytes (a violation is a bug); where zlib accepts and we refuse it is listed as 'stricter' (expected for
FDICT, an incomplete literal tree, trailing bytes)."""
import random, struct, subprocess, sys, zlib, os, tempfile, collections
cases = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
rnd = random.Random(seed)
def fnv(b):
    h = 1469598103934665603
    for x in b:
        h = ((h ^ x) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h
def gen():
    k = rnd.randrange(6)
    n = rnd.choice([0, 1, 2, 10, 100, 1000, 5000, 40000, 70000])
    if k == 0: return bytes(rnd.randrange(256) for _ in range(n))
    if k == 1: return bytes([rnd.randrange(256)]) * n
    if k == 2: return (b"-----BEGIN CERTIFICATE-----\nMIIB" + bytes(rnd.choice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789+/") for _ in range(min(n, 3000))) + b"\n") * rnd.randrange(1, 4)
    if k == 3:
        w = [bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 12))) for _ in range(8)]
        return b"".join(rnd.choice(w) for _ in range(n // 4 + 1))
    if k == 4: return bytes(rnd.choice(b"ab") for _ in range(n))
    return os.urandom(n // 8) * 8
def comp(d):
    lvl = rnd.choice([0, 1, 2, 3, 6, 9]); strat = rnd.choice([zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FIXED])
    wb = rnd.randrange(9, 16)
    c = zlib.compressobj(lvl, zlib.DEFLATED, wb, 9, strat)
    out = c.compress(d)
    extra = b""
    if rnd.random() < 0.3:
        out += c.flush(zlib.Z_FULL_FLUSH) + c.compress(d[:100]); extra = d[:100]
    return out + c.flush(), d + extra
def run(streams):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        for s in streams: f.write(struct.pack(">I", len(s)) + s)
        name = f.name
    r = subprocess.run(["target/release/examples/inflate_batch", name], capture_output=True, text=True, timeout=600)
    os.unlink(name)
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()
def py(s):
    try:
        d = zlib.decompress(s)
        return ("ok", fnv(d), len(d))
    except Exception:
        return ("err",)
valid = [(gen(),) for _ in range(cases)]
streams = []; exp = []
for (d,) in valid:
    s, full = comp(d); streams.append(s); exp.append(full)
res = run(streams)
bad = 0
for s, d, line in zip(streams, exp, res):
    want = "ok %016x %d" % (fnv(d), len(d))
    if line != want:
        bad += 1
        if bad <= 10: print("VALID MISMATCH", line, want)
print(f"part 1: {len(streams)} valid streams, {bad} mismatches")
mut = []
for s in streams:
    for _ in range(3):
        m = bytearray(s); k = rnd.randrange(5)
        if k == 0 and m: m[rnd.randrange(len(m))] ^= 1 << rnd.randrange(8)
        elif k == 1 and m: m[rnd.randrange(len(m))] = rnd.randrange(256)
        elif k == 2 and m: m = m[:rnd.randrange(len(m))]
        elif k == 3: m += bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 5)))
        elif m:
            for _ in range(3): m[rnd.randrange(len(m))] = rnd.randrange(256)
        mut.append(bytes(m))
res = run(mut)
viol = 0; stricter = collections.Counter(); both_ok = both_err = 0
for s, line in zip(mut, res):
    p = py(s)
    ours_ok = line.startswith("ok")
    if ours_ok:
        if p[0] != "ok" or line != "ok %016x %d" % (p[1], p[2]):
            viol += 1; print("VIOLATION: we accept, zlib:", p, "ours:", line, s[:20].hex())
        else: both_ok += 1
    else:
        if p[0] == "ok": stricter[line] += 1
        else: both_err += 1
print(f"part 2: {len(mut)} damaged streams: both accept {both_ok}, both refuse {both_err}, we refuse but zlib accepts {dict(stricter)}, VIOLATIONS {viol}")
# part 3: our compressor, decoded by CPython's zlib
inp = [d for (d,) in valid]
with tempfile.NamedTemporaryFile(delete=False) as f:
    for d in inp: f.write(struct.pack(">I", len(d)) + d)
    name = f.name
r = subprocess.run(["target/release/examples/deflate_batch", name], capture_output=True, timeout=600)
os.unlink(name)
out = r.stdout; i = 0; badc = 0; tot_in = tot_out = 0
for d in inp:
    n = struct.unpack(">I", out[i:i+4])[0]; c = out[i+4:i+4+n]; i += 4 + n
    try:
        ok = zlib.decompress(c) == d
    except Exception:
        ok = False
    if not ok: badc += 1
    tot_in += len(d); tot_out += len(c)
print(f"part 3: our compressor on {len(inp)} inputs, CPython decodes {len(inp) - badc} correctly, {badc} wrong; total {tot_in} -> {tot_out} bytes")
sys.exit(1 if bad or viol or badc else 0)
