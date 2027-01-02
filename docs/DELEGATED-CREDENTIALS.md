# Delegated credentials (RFC 9345): Step 208

TLS 1.3 only (TCP and QUIC), **opt-in on both sides**. A server's certificate (which must carry the DelegationUsage extension and the
digitalSignature key usage) signs a short-lived credential for a different key; that key then signs `CertificateVerify`. The long-term
key can stay offline or in a vault, the online key lives for at most 7 days.

```rust
// operator, with the CA that issued the certificate:
let (cert_pem, key_pem) = identity::issue_delegating(&ca_pem, &ca_key, &["example.test"])?;
// renew regularly (here: valid until 5 days after the certificate's notBefore, which is at most 7 days from now):
let (credential, dkey_pem) = identity::delegated_credential(&cert_pem, &key_pem, valid_secs)?;
let server = ServerConfig::new(certs, key)?.with_delegated_credential(&credential, &dkey_pem)?;
// client:
let client = ClientConfig::new(&roots)?.offer_delegated_credentials();
// afterwards on either side:  session.delegated_credential()  // true when the delegated key signed
```

## What is checked (client, `tls::dc::DelegatedCredential::verify`)
* The credential's signature scheme is one the client offered in the `delegated_credential` extension, and the delegated key's scheme is in its
  `signature_algorithms` (and is Ed25519 or ECDSA P-256/P-384: no RSA delegated keys).
* The leaf certificate has DelegationUsage and keyUsage digitalSignature.
* Not expired (`notBefore + valid_time`), and not more than 7 days away (RFC 9345 section 4.1.3), measured on the client's clock.
* The signature over `64 x 0x20 || "TLS, server delegated credentials" || 0x00 || leaf DER || credential up to algorithm` verifies with the leaf key.
* `CertificateVerify` uses exactly the scheme named in the credential and verifies with the delegated key.
* The certificate chain, name, revocation and OCSP checks are the same as without delegated credentials.
* The extension is accepted only in the leaf's Certificate entry, once, non-empty, and only if offered; otherwise `unsupported_extension` / `illegal_parameter`.

## Server (`ServerConfig::with_delegated_credential`)
The credential is attached to the most recently added identity. It is checked at configuration (parses, belongs to that certificate, the key is the
credential's, not expired). It is used only for a TLS 1.3 client that offered the extension with the scheme the credential is signed with and accepts the
delegated key's scheme; everyone else gets the ordinary handshake. **Renewal is the operator's job**: an expired credential makes clients that offered the
extension refuse the connection (the server does not notice, there is no timer). Rebuild the `ServerConfig` with a fresh credential before it expires.

## Evidence and limits
* Tests: `tests/delegated_credentials.rs` (20): end-to-end with and without offer, TLS 1.2 client, mismatched key/certificate, issuing limits, round trip,
  every truncation malformed, every single-bit change rejected, expiry and the 7-day rule with exact boundaries, offered-scheme rules, credential not valid
  on another certificate; and, through a test-only hook that makes the server misbehave inside a live handshake (control case included, so the refusals mean
  something): a tampered signature, an expired credential, one valid for 29 days, one made for another certificate, and one sent to a client that did not
  offer the extension are each refused with the specific reason. `tests/ffi_delegated.rs` (2) covers the C ABI, 4 unit tests in `tls/handshake.rs` the
  extension rules.
* **No other TLS implementation was available**, so none of this was checked against a foreign peer; the signed-content layout and the checks are written
  from RFC 9345 and could be wrong in a way only an interop run would show. NSS has client support (`tstclnt -B`) but no way to produce a credential here.
* C ABI: `ferrotls_client_config_offer_delegated_credentials`, `ferrotls_server_config_set_delegated_credential`, `ferrotls_delegated_credential_issue`,
  `ferrotls_session_delegated_credential` (the header and `ferrotls_abi_version` 1 are unchanged in kind: functions were only added). The language bindings do not wrap them yet.
* Not covered: DTLS (not implemented), the language bindings, a C program (only Rust calling the C ABI), RSA delegated keys, the client-certificate direction (RFC 9345 is server-side only),
  resumed handshakes (no certificate is sent, so nothing is delegated), a pinned-key client (the extension is not offered).
