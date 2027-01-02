# FerroTLS 0.1.0-alpha.1

First alpha. Version string: `0.1.0-alpha.1` (Cargo, `ferrotls_version()`, Node `package.json`, Julia `Project.toml`). The C ABI version (`ferrotls_abi_version`) is unchanged.

## Publishing FerroCrypto and FerroTLS together (maintainer steps, not done here)
FerroTLS depends on `ferrocrypto = "=0.1.0-alpha.1"` and the FerroTLS package has no `vendor/` or `.cargo/`, so it only builds once FerroCrypto is on crates.io.
1. FerroCrypto: `cargo publish --dry-run`, `cargo publish`; wait until `cargo search ferrocrypto` or the index shows `0.1.0-alpha.1`.
2. FerroTLS: delete `vendor/` and `.cargo/config.toml` in the working tree, `cargo build --release && cargo test --release` (now against the published crate), `cargo publish --dry-run`, `cargo publish`.
3. Tag `v0.1.0-alpha.1` in both repositories.
Checked here instead (no network): both `.crate` files were extracted into an empty directory next to each other with a path patch, and FerroTLS built (rlib, staticlib, cdylib), `cargo doc -D warnings` with the theme and the FerroCrypto doc test passed.

## What the published package contains
`cargo package --list`: 53 files under `src/`, `include/ferrotls.h`, licence, NOTICE, README, CHANGELOG, SECURITY.md, the docs.rs theme files and 15 user-facing documents. A whitelist (`include` in Cargo.toml): tests, scripts, fuzz targets, bindings (also under `bindings/` in the repository for other languages), adapters, soak/verify reports, vendor and `.cargo` are not shipped. 521 KB compressed.

## What an alpha means here
- Experimental. No independent security review or audit (see SECURITY.md). Do not protect real secrets with it.
- API, C ABI and wire behaviour may still change between alpha releases without notice.
- Not published: nothing was uploaded to crates.io or any package registry, and no git tag was made (no repository here, no network).

## What is in it
TLS 1.2/1.3, DTLS 1.2/1.3, QUIC TLS hook, ECH, hybrid KEM, certificate compression (zlib), C ABI with bindings for 14 languages, API reference (`scripts/rustdoc.sh`). Test and interop evidence: CHANGELOG.md, docs/STATUS.md; known gaps: docs/OPEN-ITEMS.md.

## Before it can be published (maintainer)
1. Publish FerroCrypto with `primitives`, then remove `.cargo/config.toml` and `vendor/` and point `Cargo.toml` at the published version (docs/FERROCRYPTO.md). Without this `cargo publish` cannot work.
2. Check the metadata in `Cargo.toml` (repository, license, readme paths) and run `cargo publish --dry-run`.
3. Run `scripts/verify_all.sh` on a machine with all peers; the current peers' builds were lost with the container (Step 187).
4. Tag `v0.1.0-alpha.1`.
