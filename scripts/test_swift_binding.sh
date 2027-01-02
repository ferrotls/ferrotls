#!/usr/bin/env bash
# swift binding test (STATUS: written, untested until run with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
(cd bindings/swift && swift run -Xlinker -L"$ROOT/target/release" -Xlinker -rpath -Xlinker "$ROOT/target/release" ferrotls-test)
