#!/usr/bin/env bash
# Builds the C test against include/ferrotls.h and the static and the shared library, runs it (and under Valgrind when present).
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
./scripts/check_header.sh || exit 1
cargo build --release --lib --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
target/release/examples/interop gen-ca "$W" "c abi CA" ferro.test >/dev/null 2>&1; target/release/examples/interop issue "$W" ferro.test >/dev/null 2>&1
CFLAGS="-std=c11 -Wall -Wextra -Werror -O1 -g"
cc $CFLAGS tests/c/test_ffi.c target/release/libferrotls.a -lpthread -ldl -lm -o "$W/test_static" || { echo "FAIL compile (static)"; exit 1; }
cc $CFLAGS tests/c/test_ffi.c -Ltarget/release -lferrotls -lpthread -o "$W/test_shared" || { echo "FAIL compile (shared)"; exit 1; }
cc $CFLAGS tests/c/test_sni_ca.c target/release/libferrotls.a -lpthread -ldl -lm -o "$W/test_sni_ca" || { echo "FAIL compile (sni/ca test)"; exit 1; }
fail=0
"$W/test_sni_ca" || fail=1
"$W/test_static" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test || fail=1
LD_LIBRARY_PATH=target/release "$W/test_shared" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test | tail -1 || fail=1
if command -v valgrind >/dev/null; then
  valgrind -q --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=definite "$W/test_sni_ca" > "$W/vg2.out" 2>&1 \
    && echo "PASS  Valgrind (sni/ca test): no errors, no definite leaks" || { echo "FAIL  Valgrind (sni/ca test)"; tail -30 "$W/vg2.out"; fail=1; }
  valgrind -q --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=definite "$W/test_static" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test > "$W/vg.out" 2>&1 \
    && echo "PASS  Valgrind: no errors, no definite leaks" || { echo "FAIL  Valgrind"; tail -30 "$W/vg.out"; fail=1; }
fi
[ $fail = 0 ] || exit 1
