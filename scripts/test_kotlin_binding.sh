#!/usr/bin/env bash
# kotlin binding test (STATUS: written, untested until run with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
KC=$(readlink -f "$(command -v kotlinc)"); KSTD=$(ls "$(dirname "$KC")"/../lib/kotlin-stdlib.jar "${KOTLIN_HOME:-/nonexistent}"/lib/kotlin-stdlib.jar 2>/dev/null | head -1)
[ -n "$KSTD" ] || KSTD=$(find / -name "kotlin-stdlib.jar" -o -name "kotlin-stdlib-[0-9]*.jar" 2>/dev/null | grep -v sources | head -1)
echo "kotlin stdlib: $KSTD"
J=$(mktemp -d -p "$W"); javac --enable-preview --release 21 -d "$J" bindings/java/src/dev/ferrotls/FerroTls.java && kotlinc bindings/kotlin/src/*.kt -cp "$J" -d "$J/kt" && java --enable-preview --enable-native-access=ALL-UNNAMED -cp "$J:$J/kt:$KSTD" TestKt
