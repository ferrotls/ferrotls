#!/usr/bin/env bash
# node binding test (STATUS: written, untested until run with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
(cd bindings/node && npm install --no-audit --no-fund && node test/test.js && node test/ca_sni.js && node test/net.js)
