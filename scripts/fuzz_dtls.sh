#!/usr/bin/env bash
# Mutation fuzzing of DTLS 1.2 and 1.3 through the simulated network (tests/dtls_mutation.rs).
# usage: scripts/fuzz_dtls.sh [iterations-per-run] [seeds]   (iterations are per profile; defaults 1500 iterations, 3 seeds, three mutation rates)
# A failure prints the seed; replay it with: FERRO_DTLS_SEED=<seed> FERRO_DTLS_ITERS=1 cargo test --release --test dtls_mutation -- --nocapture
set -u
cd "$(dirname "$0")/.."
N=${1:-1500}; S=${2:-3}; fail=0
for rate in 40 120 400; do
  for i in $(seq 1 "$S"); do
    seed=$((1000003 * i + rate))
    out=$(FERRO_DTLS_ITERS=$N FERRO_DTLS_SEED=$seed FERRO_DTLS_RATE=$rate cargo test --release --test dtls_mutation -- --nocapture 2>&1)
    echo "$out" | grep -E "^DTLS (1\.[23]|auto)" | sed "s/^/rate=$rate seed=$seed  /"
    echo "$out" | grep -q "^test result: ok" || { fail=1; echo "$out" | grep -E "^seed |violations|panicked" | head -8; }
  done
done
[ $fail = 0 ] && echo "ALL PASS" || { echo "FAILURES"; exit 1; }
