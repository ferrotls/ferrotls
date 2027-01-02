#!/usr/bin/env bash
# Builds the API documentation with the FerroTLS theme (docs/rustdoc/). Warnings are errors, so a missing doc comment or a broken
# link fails the build. Output: target/doc/ferrotls/index.html. Extra arguments go to `cargo doc` (e.g. --open).
#   scripts/rustdoc.sh [cargo doc args]
set -eu
cd "$(dirname "$0")/.."
D=docs/rustdoc
rustdoc --check-theme $D/ferro.css >/dev/null
export RUSTDOCFLAGS="-D warnings --theme $D/ferro.css --default-theme ferro --extend-css $D/extra.css --html-in-header $D/header.html --html-before-content $D/banner.html ${RUSTDOCFLAGS:-}"
exec cargo doc --no-deps --offline "$@"
