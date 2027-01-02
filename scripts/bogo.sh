#!/bin/sh
# BoGo (BoringSSL runner) conformance run for FerroTLS. DEV TOOL ONLY: it needs a BoringSSL checkout and a Go
# toolchain (neither is part of, or a dependency of, the library). See docs/BOGO.md.
#   BORINGSSL=/path/to/boringssl scripts/bogo.sh <logfile> [extra `go test` flags, e.g. -test 'Basic*']
set -e
: "${BORINGSSL:?set BORINGSSL to a BoringSSL checkout}"
here=$(cd "$(dirname "$0")/.." && pwd)
cargo build --release --example bogo_shim --manifest-path "$here/Cargo.toml"
out=$(realpath -m "$1"); shift
cd "$BORINGSSL/ssl/test/runner"
go test -timeout 480s -shim-path "$here/target/release/examples/bogo_shim" \
  -allow-unimplemented -loose-errors -shim-config "$here/scripts/bogo_shim_config.json" -num-workers 8 "$@" > "$out" 2>&1 || true
grep -c '^PASSED' "$out" | sed 's/^/PASSED: /'; grep -c '^UNIMPLEMENTED' "$out" | sed 's/^/UNIMPLEMENTED: /'; grep -c '^FAILED' "$out" | sed 's/^/FAILED: /'
