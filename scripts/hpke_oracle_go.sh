#!/bin/sh
# HPKE (RFC 9180) against Go's crypto/hpke (Go 1.26 or newer), both directions, for every KEM (X25519, P-256, P-384, P-521) x KDF
# (HKDF-SHA256/384/512) x AEAD (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305). Run from the crate root with a new Go on PATH.
set -eu
cargo build --offline --release --example hpke_oracle >/dev/null 2>&1 || { echo "build failed"; exit 1; }
go version | grep -q 'go1\.\(2[6-9]\|[3-9]\)' || { echo "needs Go 1.26+ (crypto/hpke)"; exit 2; }
D=$(mktemp -d); cp scripts/go_hpke/main.go "$D/main.go"
( cd "$D" && printf 'module hpkeoracle\ngo 1.26\n' > go.mod && GOFLAGS=-mod=mod GOPROXY=off go build -o oracle . )
target/release/examples/hpke_oracle suites | "$D/oracle" > "$D/go.out"
target/release/examples/hpke_oracle check < "$D/go.out"
echo "ALL PASS"
