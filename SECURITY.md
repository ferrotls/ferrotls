# Security policy

FerroTLS is experimental pre-release software. It has not received an independent security review or audit. Do not rely on it to protect real secrets or use it in production. Security testing and verification are not final.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository:

https://github.com/FerroTLS/FerroTLS/security/advisories/new

Do not disclose vulnerability details, exploit code, real keys, or private data in a public issue. If the form above is unavailable, contact the repository maintainers through a non-sensitive channel and ask them to provide or enable a private reporting channel; do not include vulnerability details in that initial message.

No response-time commitment is currently stated. Acknowledgement, mitigation, and disclosure timelines will be coordinated with the reporter.

Include the affected FerroTLS version, operating system, CPU architecture, Rust toolchain version, and a minimal reproduction where safe. Do not include real credentials, keys, or personal data.

## What counts

Examples include any way to make a verification succeed that should fail, recover secret material, crash or hang a peer with network input, downgrade a negotiated parameter, or bypass certificate or hostname validation.

## Design rules

Fail closed on validation errors. No option silently disables certificate verification. No weak fallback for randomness. Error values and logs must not contain secret material. Security claims must match the evidence documented in `docs/STATUS.md` and `docs/security.md`.
