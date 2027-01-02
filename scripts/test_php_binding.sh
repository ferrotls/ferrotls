#!/usr/bin/env bash
# PHP binding test (needs ext-ffi, PHP 8.1+).
set -u
. "$(dirname "$0")/_binding_env.sh"
php -d ffi.enable=1 bindings/php/tests/run.php
php -d ffi.enable=1 bindings/php/tests/dtls.php
php -d ffi.enable=1 bindings/php/tests/ca_sni.php
php -d ffi.enable=1 bindings/php/tests/net.php
