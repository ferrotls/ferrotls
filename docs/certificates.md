# Certificates

What FerroTLS checks, what it does not, and how to get trust material in. Evidence labels as in docs/STATUS.md; nothing here is audited.

## Server certificate validation (client side)
Done for every handshake, with no switch to skip it:
* Chain building to a configured trust root; signature verification of each link (Ed25519, ECDSA P-256/P-384, RSA PKCS#1 and PSS).
* Validity period against the current time (or a caller-supplied time in the lower-level API).
* Host name or IP match against subjectAltName (RFC 6125 wildcard rules); the common name is not used as a fallback.
* basicConstraints/path length, keyUsage, extendedKeyUsage (`serverAuth`, or `clientAuth` for client certificates).
* Name constraints (DNS, IP) of a **trust anchor** are enforced against the end-entity certificate's SAN (Step 213; tests/anchor_name_constraints.rs). A presented intermediate or leaf that carries `nameConstraints` is still rejected (not supported). An anchor whose constraints use `minimum`/`maximum` or are malformed is not added to the store. Other name types (email, URI, directoryName) in constraints are ignored.
* Unknown critical extensions cause rejection.
* CertificateVerify is checked against the leaf key; TLS 1.3 signature schemes are restricted to the allowed list.

## Client certificates (mutual TLS)
`ServerConfig::with_client_auth(&roots, ClientAuth::Required | Optional)`; a presented certificate is always validated (chain, `clientAuth` EKU,
validity, proof of possession). A server with a client-certificate policy issues and accepts no resumption tickets (by design).
Example: `examples/mutual_tls.rs`.

## Revocation
* **OCSP stapling** (`OcspPolicy`): Off, Opportunistic (default: a valid "revoked" staple ends the handshake; a missing staple is
  tolerated unless the certificate is must-staple, RFC 7633), Require. A server can supply a staple with `with_ocsp_response`.
* **CRLs** (`RevocationList`): supplied by the application; FerroTLS never downloads anything. A CRL counts only if signed by the issuing CA
  and within its validity window. Delta, indirect and partial-reason CRLs are refused when added. `UnknownRevocation::Allow` (soft-fail)
  or `Deny` (hard-fail) decides what happens to a certificate no CRL speaks for.
* No online OCSP client, no CRL distribution-point fetching.

## Trust roots
* `TrustRoots::from_system()`: reads Linux bundle files (e.g. `/etc/ssl/certs/ca-certificates.crt`). Windows and macOS code exists but has never been built or run; elsewhere it fails closed.
* `TrustRoots::add` / `add_parsable_certificates` / PEM loading: unparsable certificates are counted, not trusted.
* An empty trust store is refused when building a client config; there is no "trust everything" mode.
* **Pinned-key mode** (no PKI) exists in the lower-level `tls::conn` API for peers identified by a known public key.

## Making certificates for development
`api::identity` (nothing talks to a network):
* `self_signed(names)`: ECDSA P-256, one year, SAN from `names`. Browsers still ask once.
* `local_ca(cn, permitted)`: a name-constrained local CA (critical constraint, path length 0, refused if the permitted list is empty); import
  `ca.pem` into a browser or system store once. Keep the CA key private.
* `issue(ca, ca_key, names)`: a 397-day server identity from that CA (usable also as a client certificate in the demos).
Not for production: use a public CA for real host names. `examples/tls_server.rs` generates these into a directory.

## Keys
PEM PKCS#8 (Ed25519, ECDSA P-256/P-384, RSA); key types are checked against the certificate. Encrypted PEM keys are not supported.

## Not implemented / limits
Certificate transparency (SCT) checking; delegated credentials; online revocation fetching; AIA chasing (missing intermediates are not
downloaded); EV/policy processing; certificate compression; Windows/macOS trust stores tested; independent review of the X.509 parser
(it is covered by hostile-input tests and fuzzing only).
