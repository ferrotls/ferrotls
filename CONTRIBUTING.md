# Contributing

FerroTLS is pre-release and has no independent review. Careful, small, evidence-backed changes are welcome.

## Rules
1. **No third-party dependencies.** The only dependency is the author's own FerroCrypto from crates.io (`docs/FERROCRYPTO.md`); no other crates, no build scripts that fetch things. Offline builds: `cargo vendor` (see docs/FERROCRYPTO.md). Primitive code (hashes, AEADs, curves, ML-KEM, HPKE, RNG) lives in `vendor/ferrocrypto/src/primitives`, not in `src/`; read `vendor/ferrocrypto/VENDOR.md` before changing it.
2. **Original code.** Write it yourself; do not copy code or structure from other TLS libraries. Cite RFCs and test vectors, not other implementations.
3. **Fail closed.** No option may disable certificate verification or fall back to something weaker. Risky features are opt-in.
4. **Secrets.** Secret-dependent branches/indexing are bugs; keep secrets in types that wipe on drop; never log them.
5. **Honest status.** Use the labels in docs/STATUS.md (Planned / Implemented / Build-verified / Test-verified / Interoperability-verified / Security-reviewed /
   Security-audited / Production-ready). Never claim more than the evidence you ran. Update README, docs/STATUS.md and CHANGELOG.md together.
6. **Tests with every change.** `cargo build --release --all-targets` has no warnings; `cargo test --release` passes. For protocol changes also run the
   relevant interop scripts (`scripts/interop_*.sh`), `scripts/bogo.sh` and `scripts/ctcheck_handshake.sh` when secret paths are touched, and
   `scripts/test_c_abi.sh`, `test_cpp.sh`, `test_go_binding.sh` and `scripts/check_header.sh` when `src/ffi.rs` or `include/` changes.
7. **C ABI.** Additions only within ABI version 1; update `include/ferrotls.h`, the C++ wrapper and docs/bindings.md.
8. **New language bindings** are listed Planned until a test passes in an environment that has the toolchain.

## Security reports
Do not open public issues for vulnerabilities; see SECURITY.md.

## License
FerroTLS is licensed under the Apache License 2.0 (`LICENSE`). Unless you state otherwise, a contribution you submit for inclusion is licensed under the same terms (Apache-2.0 section 5). Do not copy code from other TLS implementations (project rule); every file must be written from the published specifications.
