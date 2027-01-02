#!/usr/bin/env bash
# The C header must declare exactly the functions src/ffi.rs exports (names and count). Dev-only.
set -u
cd "$(dirname "$0")/.."
a=$(grep -oE 'pub (unsafe )?extern "C" fn ferrotls_[a-z0-9_]+' src/ffi.rs | grep -oE 'ferrotls_[a-z0-9_]+' | sort)
b=$(grep -oE '\bferrotls_[a-z0-9_]+\(' include/ferrotls.h | tr -d '(' | sort -u)
if [ "$a" = "$b" ]; then echo "PASS  header declares the same $(echo "$a" | wc -l) functions as src/ffi.rs"; else echo "FAIL  header and ffi.rs differ"; diff <(echo "$a") <(echo "$b"); exit 1; fi
