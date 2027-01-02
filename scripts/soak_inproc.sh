#!/usr/bin/env bash
# In-process soak (Step 187): QUIC handshakes through the QuicTls hook (full, 0-RTT resumption, failing) and DTLS 1.3 through a
# simulated lossy network (0/3/10 percent loss, duplicates, garbage, client certificates, KeyUpdate), in worker threads without sockets.
# Same sampling and pass criteria as scripts/soak.sh. Usage: scripts/soak_inproc.sh [seconds] (default 600; plus 12 s idle and 25 s drain)
set -u
cd "$(dirname "$0")/.."
DUR=${1:-600}; THREADS=${THREADS:-3}; OUT=${OUT:-$(mktemp -d)}; mkdir -p "$OUT"
B=target/release/examples/soak; [ -x $B ] || cargo build --release --offline --example soak || exit 2
echo "soak_inproc: ${DUR}s, $THREADS threads, output in $OUT"
$B inproc "$OUT/pki" $DUR $THREADS $$ > "$OUT/server.out"; CRC=$?
grep -v "^STAT" "$OUT/server.out"
python3 -I "$(dirname "$0")/soak_analyze.py" "$OUT" "$CRC"
