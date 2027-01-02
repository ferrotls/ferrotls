#!/usr/bin/env bash
# Tests the Go (cgo) binding in bindings/go/ferrotls against the static library. Needs a Go toolchain and a C compiler.
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cargo build --release --lib --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
target/release/examples/interop gen-ca "$W" "go binding CA" ferro.test >/dev/null 2>&1; target/release/examples/interop issue "$W" ferro.test >/dev/null 2>&1
cd bindings/go/ferrotls && FERROTLS_TEST_PKI="$W" GOFLAGS=-mod=mod GOPROXY=off go test -timeout 90s -count=1 -v ./... 2>&1 | grep -E "^(--- |ok|FAIL|PASS|panic)" && FERROTLS_TEST_PKI="$W" GOFLAGS=-mod=mod GOPROXY=off go vet ./... && echo "PASS  go vet"
