# Sourced by the per-language binding test scripts: builds the library + PKI helper and exports
# FERROTLS_LIB, FERROTLS_TEST_PKI, LD_LIBRARY_PATH (and DYLD_LIBRARY_PATH).
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT=$PWD
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cargo build --release --lib --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
target/release/examples/interop gen-ca "$W" "binding test CA" ferro.test >/dev/null 2>&1
target/release/examples/interop issue "$W" ferro.test >/dev/null 2>&1
case "$(uname -s)" in Darwin) EXT=dylib;; MINGW*|MSYS*|CYGWIN*) EXT=dll;; *) EXT=so;; esac
export FERROTLS_LIB="$ROOT/target/release/libferrotls.$EXT" FERROTLS_TEST_PKI="$W"
export LD_LIBRARY_PATH="$ROOT/target/release:${LD_LIBRARY_PATH:-}" DYLD_LIBRARY_PATH="$ROOT/target/release:${DYLD_LIBRARY_PATH:-}"
