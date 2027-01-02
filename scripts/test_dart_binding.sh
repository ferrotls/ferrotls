#!/usr/bin/env bash
# dart binding test (STATUS: written, untested until run on a machine with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
(cd bindings/dart && dart pub get && dart test)
