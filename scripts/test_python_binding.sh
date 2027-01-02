#!/usr/bin/env bash
# Tests the Python (ctypes) binding in bindings/python against the shared library. Needs python3 (standard library only).
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cargo build --release --lib --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
target/release/examples/interop gen-ca "$W" "python binding CA" ferro.test >/dev/null 2>&1; target/release/examples/interop issue "$W" ferro.test >/dev/null 2>&1
FERROTLS_LIB="$PWD/target/release/libferrotls.so" FERROTLS_TEST_PKI="$W" python3 -I -c "pass" 2>/dev/null
cd bindings/python && FERROTLS_LIB="$OLDPWD/target/release/libferrotls.so" FERROTLS_TEST_PKI="$W" python3 -m unittest discover -s tests -v 2>&1 | tail -15
