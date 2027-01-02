#!/usr/bin/env bash
# Coverage-guided fuzzing (examples/fuzz.rs). Dev tool: nothing here is part of the library, and it needs no
# dependencies: the coverage instrumentation is LLVM's SanitizerCoverage, enabled by rustc flags on a separate build.
#   scripts/fuzz.sh [seconds per target] [target ...]      (no target: all of them)
# Crashes are saved in fuzz-artifacts/; replay with: target/fuzz/release/examples/fuzz <target> --replay <file>
set -u
cd "$(dirname "$0")/.."
secs=${1:-20}; shift || true
export RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -C debug-assertions=on"
CARGO_TARGET_DIR=target/fuzz cargo build --release --example fuzz 2>&1 | grep -E "^(error|warning: unused)" -A6
B=target/fuzz/release/examples/fuzz
targets=${*:-$($B 2>&1 | sed 's/^targets: //')}
rc=0
for t in $targets; do $B $t $secs | tail -3 || rc=1; done
exit $rc
