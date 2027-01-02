#!/usr/bin/env bash
# zig binding test (STATUS: written, untested until run on a machine with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
zig test bindings/zig/ferrotls_test.zig -I include -L target/release -lferrotls -lc
