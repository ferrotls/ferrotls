# Hosted CI: how to switch it on (owner's checklist)

**Status: the workflows are written; none of them has ever run on a hosted runner.** Every command in them was run by hand on Linux x86-64 and passed there (the last time on 2026-12-29). Windows, macOS, FreeBSD and the minimum Rust version 1.85 have never been built. Do not change any "tested on" wording in the docs until a real run says so.

## What exists

| Repository | File | Jobs |
|---|---|---|
| FerroCrypto | `.github/workflows/ci.yml` | `msrv` (Rust 1.85), `test` (Linux, Windows, macOS; default and all features), `overflow-checks`, `no-dependencies`, `docs` (rustdoc with warnings denied + doc tests), `constant-time` (Valgrind), `fuzz-smoke`, `package` |
| FerroTLS | `.github/workflows/ci.yml` | `test` (Linux, Windows, macOS), `msrv`, `freebsd`, `linux-evidence` (header check, STARTTLS), `interop` (OpenSSL, curl, TLS 1.2, post-handshake auth, DTLS, 0-RTT, CCM, async), `quality` (rustdoc, overflow checks, constant-time) |
| FerroTLS | `.github/workflows/bindings.yml` | one job per language wrapper (Python, Go, C/C++, C#, Zig, Julia, Dart, Lua, Fortran, Ruby, PHP, Java, Node.js, Kotlin, Swift) |
| FerroSSH | `.github/workflows/ci.yml` | `test` (three systems; also with the `gssapi` feature), `msrv`, `no-third-party-crates`, `docs`, `ffi`, `package` |

FerroTLS and FerroSSH carry a `vendor/` copy of FerroCrypto and a `.cargo/config.toml`, so their jobs build offline from the repository alone. Nothing downloads a crate.

## Steps

1. Push each repository to GitHub (the three are separate repositories). Actions are enabled by default.
2. Open the Actions tab and run the workflows. Expect red on the first run. The likely causes, in order of probability:
   - **Windows and macOS:** tests that assume Unix file modes or paths, and the root-store code (Windows and macOS certificate stores have never been run). Fix the code or gate the test with `#[cfg(unix)]`, and say so in the changelog.
   - **MSRV:** the declared minimum is 1.85 and has never been measured. If the job fails, raise `rust-version` in `Cargo.toml` to the first version that builds, and change the number in README and docs.
   - **FreeBSD:** the VM action installs Rust from the package manager, which may be older than 1.85.
   - **Bindings:** the Kotlin, Swift, C#, Zig, Julia, Dart, Lua and Fortran scripts were written against `include/ferrotls.h` and never run. Their toolchain setup lines (versions, install commands) are guesses.
   - **`interop`:** needs `openssl`, `curl` and the host names `ferro.test`, `wrong.test`, `public.ferro.test`; the job adds them to `/etc/hosts`. A newer OpenSSL on the runner than on the author's machine may change an expected message.
3. When a job is green on a real run, and only then, update `docs/SUPPORT_MATRIX.md` and the platform sentence in README. Keep one row per system, with the run's link.
4. Make `ci` a required check on the default branch before the first public release tag.

## What CI will not tell you

- Whether the code is secure. No job replaces an independent review.
- Constant-time behaviour on real hardware. The Valgrind job does not model AES-NI, PCLMULQDQ or SHA-NI paths.
- Long fuzzing. `fuzz-smoke` runs a short, fixed number of inputs.
- Anything on AArch64 or 32-bit systems: no job exists for them yet. Add a runner with `ubuntu-24.04-arm` for AArch64 when you want that evidence.
