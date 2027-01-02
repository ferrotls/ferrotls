# Publish checklist for 0.1.0-alpha.1 (FerroCrypto first, then FerroTLS)

For the maintainer. Written 2026-12-18 (Step 200). Nothing here has been done: the sandbox that prepared these packages cannot reach
crates.io or GitHub and holds no token. Both crates are alpha, not security-reviewed (see each crate's README and `docs/OPEN-ITEMS.md`).
This file is not part of either `.crate`.

## 0. Before anything
| # | Decide / do | Why |
|---|---|---|
| 1 | Put a **real security contact** into FerroCrypto `SECURITY.md` (currently "TO BE SET BY THE MAINTAINER"; the file is marked DRAFT). Rebuild the crate afterwards: that file is inside the package, so the sha256 changes. | Reporters need a private channel. |
| 2 | Check the **repository URLs** in both `Cargo.toml` files (`github.com/FerroCrypto/FerroCrypto`, `.../FerroTLS`) and create or confirm those repositories. | crates.io shows them as links. |
| 3 | Check **authors/owner**: FerroCrypto says "The Neus Foundation", FerroTLS says "FerroLibrary". Make them what you intend. Changing either file changes that crate's sha256. | Consistency of the public record. |
| 4 | Confirm the **licences**: FerroCrypto `Apache-2.0 OR ISC OR MIT` (3 licence files), FerroTLS `Apache-2.0` (LICENSE, NOTICE). | Written by the project, not legally reviewed. |
| 5 | Decide the **mark of alpha**: pre-release versions are not picked by `cargo add ferrocrypto` or a `"0.1"` requirement; users must ask for `0.1.0-alpha.1`. FerroTLS requires `=0.1.0-alpha.1`. | Intended; tell users. |

## 1. Verify what you hold (needs only Rust)
* `sha256sum ferrocrypto-0.1.0-alpha.1.crate` must equal the value in the newest `CHANGELOG.md` entry of FerroTLS (Step 199 or later), and in `vendor/VENDOR.md`. If you changed anything in 0.x above, rebuild with `cargo package` and take the new sha256.
* Push the CI workflows (`.github/workflows/ci.yml` in both repositories) and read the first runs. They have **never run**; expect failures on Windows/macOS/FreeBSD and for MSRV 1.85 (never tried). Fix or gate; only then edit `docs/SUPPORT_MATRIX.md`.
* Optional but recommended: `tools/ctcheck.sh` (FerroCrypto) and `scripts/ctcheck.sh` (FerroTLS) on your machine with Valgrind; both were 50/50 and 23/23 CLEAN in the sandbox.

## 2. Publish FerroCrypto
```
cd ferrocrypto
cargo publish --dry-run          # a rehearsal: packs and builds, uploads nothing
cargo publish                    # needs `cargo login` with a crates.io token
```
Then wait until `cargo search`/the crates.io page shows it and docs.rs finishes building (docs.rs uses the `[package.metadata.docs.rs]` theme arguments; the build has never run there).

## 3. Publish FerroTLS (after FerroCrypto is live)
1. Delete `vendor/` and `.cargo/config.toml` from your working copy (they are not in the package; they only let it build before FerroCrypto existed). See `docs/RELEASE-alpha1.md`.
2. `cargo build --release` and `cargo test --release`: now against the crates.io copy of FerroCrypto. If this fails, stop and do not publish.
3. `cargo publish --dry-run`, then `cargo publish`.

## 4. After publishing
* Tag both repositories `v0.1.0-alpha.1` on the exact commit you published.
* Create the SBOMs of the release: `scripts/sbom.sh` in each repository (CycloneDX JSON; FerroCrypto lists no dependencies, FerroTLS lists ferrocrypto) and attach them to the release.
* `scripts/rustdoc.sh` output is the same documentation docs.rs will build; compare the front page there with the local one.
* A published version cannot be deleted, only yanked (`cargo yank`). Fix problems with `0.1.0-alpha.2`.

## What this does not cover
Independent security review, BoGo and the older peer-interop scripts on the final tree, AArch64/Windows/macOS results, and long fuzzing campaigns are still open (docs/HARDENING-STATUS.md in FerroCrypto, docs/OPEN-ITEMS.md here).
