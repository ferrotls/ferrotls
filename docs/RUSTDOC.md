# API reference (rustdoc)

Build: `scripts/rustdoc.sh` (add `--open` to view). Output: `target/doc/ferrotls/index.html`.
The script checks the theme (`rustdoc --check-theme`), then builds with `-D warnings`, so a missing or broken doc link fails the build.

## What is customised (all in `docs/rustdoc/`)
- `ferro.css`: theme "ferro" (all 99 variables rustdoc requires), set as the default theme. Readers can still switch to light/dark/ayu.
- `extra.css`: larger text, table styling, banner styling; hides the compiler-generated "Auto Trait Implementations" and "Blanket Implementations" sections (CSS only, the HTML still contains them).
- `header.html`: JavaScript that adds a plain-language tooltip to `Result`, `Option`, `Arc`, `Vec`, `String`, `Box`, `Duration`, `Instant`, `Read`, `Write`, `Self` in signatures.
- `banner.html`: top banner pointing non-Rust developers to the C ABI (`ffi`), the main API (`api`) and the "Reading this documentation if you do not know Rust" section of the front page.

Without JavaScript the pages stay readable; only tooltips and the banner are missing.

## Which modules are documented
`crypto` and `tls` (and `dtls::{frag,record,rec13}`) are `#[doc(hidden)]`: they are internals, not a supported API. `#![warn(missing_docs)]` is on for the rest.

## Limits
- The theme was checked with rustdoc 1.97 only; a different rustdoc may need new variables (`--check-theme` tells).
- The doc comments were written from reading the code; no second person has reviewed them against behaviour.
- `--default-setting` (preselect options) is nightly-only and not used.
- docs.rs would use `[package.metadata.docs.rs]` in `Cargo.toml`; not tested there (no network).
