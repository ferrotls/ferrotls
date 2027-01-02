Spec layout folder. The targets live in `examples/fuzz.rs` (no separate crate: zero dependencies): `x509`, `crl`, `ocsp`.
Run: `scripts/fuzz.sh <seconds> x509 crl ocsp`. Seeded mutation tests for the same parsers (and PEM/key files): `tests/fuzz_parsers.rs`.
