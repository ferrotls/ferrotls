#!/usr/bin/env bash
# Java binding test (java.lang.foreign). JDK 21 uses --enable-preview; JDK 22+ needs no flag.
set -u
. "$(dirname "$0")/_binding_env.sh"
V=$(javac -version 2>&1 | grep -v Picked | sed -E 's/javac ([0-9]+).*/\1/')
if [ "$V" -ge 22 ]; then F=""; R=""; else F="--enable-preview"; R="--release 21"; fi
mkdir -p "$W/jout"
javac $F $R -d "$W/jout" bindings/java/src/dev/ferrotls/*.java 2>&1 | grep -v "^Note:\|Picked up" 
java $F --enable-native-access=ALL-UNNAMED -cp "$W/jout" dev.ferrotls.Test 2>&1 | grep -v "Picked up"
rc=${PIPESTATUS[0]}
java $F --enable-native-access=ALL-UNNAMED -cp "$W/jout" dev.ferrotls.CaSniTest 2>&1 | grep -v "Picked up"
rc2=${PIPESTATUS[0]}
java $F --enable-native-access=ALL-UNNAMED -cp "$W/jout" dev.ferrotls.NetTest 2>&1 | grep -v "Picked up"
rc3=${PIPESTATUS[0]}
[ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && [ "$rc3" -eq 0 ]
exit $?
