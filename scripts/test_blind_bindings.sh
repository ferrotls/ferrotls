#!/usr/bin/env bash
# Runs the bindings that were written without a toolchain (Step 118/119): Node, Kotlin, Swift, C#, Zig, Dart, Lua, Julia, Fortran.
# Each is skipped when its toolchain is missing. Output: one line per language, full logs in blind-bindings-report.txt.
# Usage: scripts/test_blind_bindings.sh [--all]  (--all adds Python, Go, Ruby, PHP, Java). Lua needs LuaJIT (command luajit), not plain Lua.
# Needs the library built first (cargo build --release) and FERROTLS_TEST_PKI (the per-language scripts set it up via _binding_env.sh).
set -u
cd "$(dirname "$0")/.."
report=blind-bindings-report.txt; : > "$report"
run() { # name, tool-to-find, script
  local name=$1 tool=$2 script=$3
  if ! command -v "$tool" >/dev/null 2>&1; then printf '%-8s SKIP (no %s)\n' "$name" "$tool" | tee -a "$report"; return; fi
  echo "=== $name ===" >> "$report"
  if bash "$script" >> "$report" 2>&1; then printf '%-8s PASS\n' "$name" | tee -a "$report"
  else printf '%-8s FAIL (see %s)\n' "$name" "$report" | tee -a "$report"; fi
}
run node    node     scripts/test_node_binding.sh
run kotlin  kotlinc  scripts/test_kotlin_binding.sh
run swift   swift    scripts/test_swift_binding.sh
run csharp  dotnet   scripts/test_csharp_binding.sh
run zig     zig      scripts/test_zig_binding.sh
run dart    dart     scripts/test_dart_binding.sh
run lua     luajit   scripts/test_lua_binding.sh
run julia   julia    scripts/test_julia_binding.sh
run fortran gfortran scripts/test_fortran_binding.sh
if [ "${1:-}" = "--all" ]; then # the five that already passed in the cloud workspace, for a second machine
  run python  python3  scripts/test_python_binding.sh
  run go      go       scripts/test_go_binding.sh
  run ruby    ruby     scripts/test_ruby_binding.sh
  run php     php      scripts/test_php_binding.sh
  run java    java     scripts/test_java_binding.sh
fi
echo "Send blind-bindings-report.txt if anything FAILs: the errors will show what to fix."
