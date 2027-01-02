#!/usr/bin/env python3
"""A seeded, lossy UDP relay for interop runs: client -> LISTEN port -> relay -> TARGET port (127.0.0.1).

  udp_chaos.py LISTEN TARGET SEED LOSS DUP REORDER [DELAY_MS JITTER_MS [BURST]]   (percentages per datagram, per direction)

DELAY_MS/JITTER_MS: every datagram is delayed by DELAY_MS plus a uniform 0..JITTER_MS (so jitter reorders on its own).
BURST: mean length of a loss burst in datagrams (Gilbert model with the same overall LOSS%); 1 or absent = independent loss.

Loss drops a datagram, DUP sends it twice, REORDER holds it back until the next datagram of that direction has gone (or 200 ms).
One client at a time (the first source address seen). Prints a summary line to stderr on SIGTERM.
"""
import heapq, random, select, signal, socket, sys, time

listen, target, seed, loss, dup, reorder = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), *(float(x) for x in sys.argv[4:7])
delay = float(sys.argv[7]) / 1000 if len(sys.argv) > 7 else 0.0
jitter = float(sys.argv[8]) / 1000 if len(sys.argv) > 8 else 0.0
burst = float(sys.argv[9]) if len(sys.argv) > 9 else 1.0
bad = {"c2s": False, "s2c": False}
queue = []
qseq = 0
rng = random.Random(seed)
front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); front.bind(("127.0.0.1", listen))
back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client = None
held = {"c2s": None, "s2c": None}
stats = {"seen": 0, "dropped": 0, "duplicated": 0, "reordered": 0}

def send(d, direction):
    global qseq
    if delay > 0 or jitter > 0:
        qseq += 1
        heapq.heappush(queue, (time.time() + delay + rng.random() * jitter, qseq, d, direction))
        return
    raw_send(d, direction)

def raw_send(d, direction):
    if direction == "c2s":
        back.sendto(d, ("127.0.0.1", target))
    elif client:
        front.sendto(d, client)

def relay(d, direction):
    stats["seen"] += 1
    if burst > 1:
        p = loss / 100
        if bad[direction]:
            bad[direction] = rng.random() >= 1 / burst
        else:
            bad[direction] = rng.random() < p / (burst * (1 - p)) if p < 1 else True
        lost = bad[direction]
    else:
        lost = rng.random() * 100 < loss
    if lost:
        stats["dropped"] += 1
        return
    copies = 2 if rng.random() * 100 < dup else 1
    stats["duplicated"] += copies - 1
    for _ in range(copies):
        if held[direction] is None and rng.random() * 100 < reorder:
            held[direction] = (d, time.time())
            stats["reordered"] += 1
            continue
        send(d, direction)
        if held[direction] is not None:
            send(held[direction][0], direction)
            held[direction] = None

def done(*_):
    print(f"chaos seed {seed}: {stats}", file=sys.stderr)
    sys.exit(0)

signal.signal(signal.SIGTERM, done)
while True:
    r, _, _ = select.select([front, back], [], [], 0.01)
    for s in r:
        d, addr = s.recvfrom(65535)
        if s is front:
            client = client or addr
            relay(d, "c2s")
        else:
            relay(d, "s2c")
    now = time.time()
    while queue and queue[0][0] <= now:
        _, _, d, direction = heapq.heappop(queue)
        raw_send(d, direction)
    for k in held:
        if held[k] is not None and now - held[k][1] > 0.2:
            send(held[k][0], k)
            held[k] = None
