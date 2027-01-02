#!/usr/bin/env bash
# Builds and runs the C++ wrapper test (include/ferrotls.hpp) against the static library.
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cargo build --release --lib --example interop >/dev/null 2>&1 || { echo "FAIL cargo build"; exit 1; }
target/release/examples/interop gen-ca "$W" "cpp CA" ferro.test >/dev/null 2>&1; target/release/examples/interop issue "$W" ferro.test >/dev/null 2>&1
g++ -std=c++17 -Wall -Wextra -Werror -O1 -g tests/cpp/test_ffi.cpp target/release/libferrotls.a -lpthread -ldl -lm -o "$W/t" || { echo "FAIL compile"; exit 1; }
"$W/t" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test || exit 1
g++ -std=c++17 -Wall -Wextra -Werror -O1 -g tests/cpp/test_sni_ca.cpp target/release/libferrotls.a -lpthread -ldl -lm -o "$W/t2" || { echo "FAIL compile (sni/ca)"; exit 1; }
"$W/t2" || exit 1
g++ -std=c++17 -Wall -Wextra -Werror -O1 -g tests/cpp/test_net.cpp target/release/libferrotls.a -lpthread -ldl -lm -o "$W/t3" || { echo "FAIL compile (net)"; exit 1; }
"$W/t3" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test || exit 1
command -v valgrind >/dev/null && { valgrind -q --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=definite "$W/t3" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test >/dev/null 2>"$W/vg3" && echo "PASS  Valgrind clean (C++ socket layer)" || { echo "FAIL Valgrind (net)"; tail -20 "$W/vg3"; exit 1; }; }
command -v valgrind >/dev/null && { valgrind -q --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=definite "$W/t2" >/dev/null 2>"$W/vg2" && echo "PASS  Valgrind clean (C++ sni/ca)" || { echo "FAIL Valgrind (sni/ca)"; tail -20 "$W/vg2"; exit 1; }; }
command -v valgrind >/dev/null && { valgrind -q --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=definite "$W/t" "$W/ca.pem" "$W/cert.pem" "$W/key.pem" ferro.test >/dev/null 2>"$W/vg" && echo "PASS  Valgrind clean (C++)" || { echo "FAIL Valgrind"; tail -20 "$W/vg"; exit 1; }; }
exit 0
