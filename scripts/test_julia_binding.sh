#!/usr/bin/env bash
# julia binding test (STATUS: written, untested until run on a machine with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
julia --project=bindings/julia/FerroTLS bindings/julia/FerroTLS/test/runtests.jl
