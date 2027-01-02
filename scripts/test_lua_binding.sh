#!/usr/bin/env bash
# lua binding test (STATUS: written, untested until run on a machine with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
luajit bindings/lua/test_ferrotls.lua
