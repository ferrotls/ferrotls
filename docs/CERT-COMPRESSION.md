# Certificate compression (RFC 8879, zlib) — Steps 182 and 183

TLS 1.3 only (TCP and QUIC), **opt-in on both sides**, zlib (algorithm 1) only, for the *server's* certificate chain.

```rust
let client = ClientConfig::new(&roots)?.offer_certificate_compression();
let server = ServerConfig::new(chain, key)?.with_certificate_compression();
// after the handshake:  session.certificate_compressed()  (QuicTls::certificate_compressed() too)
```

## What happens
* A client that opted in sends `compress_certificate(27)` with `[zlib]` in its ClientHello (also in the ECH inner and outer hello).
* A server that opted in and sees zlib in that extension sends a `CompressedCertificate` (type 25) instead of `Certificate`: algorithm, the
  uncompressed length (u24) and the zlib stream of the Certificate message body. The transcript hash covers the message that was sent
  (the compressed one), as RFC 8879 requires. Resumed handshakes carry no certificate and so no compression.
* The client decompresses with `tls::inflate::inflate_zlib` and parses the result exactly like a normal Certificate. The chain
  verification, OCSP staple handling and everything after it are unchanged.

## Limits of the decoder (src/tls/handshake.rs `decompress_certificate`, src/tls/inflate.rs)
| Input | Result |
|---|---|
| CompressedCertificate when the client did not offer it, or an algorithm other than zlib | `unexpected_message` (not offered) / `illegal_parameter` (unknown algorithm) |
| announced length 0 or above 64 KiB (`MAX_HANDSHAKE_BODY`, also the cap of an ordinary Certificate) | `bad_certificate` |
| stream that does not decompress to exactly the announced length, bad checksum, FDICT, trailing data | `bad_certificate` |
| length fields that disagree with the message length, truncation | `decode_error` |
The decoder never writes beyond the announced length (a 16 MiB bomb is refused at 1000 bytes in a test).

## Not done
* Client certificate (Step 185): a server with compression enabled puts compress_certificate (zlib) into its handshake CertificateRequest; a client that opted in then sends a CompressedCertificate (only for a non-empty chain). The server accepts a CompressedCertificate only if its CertificateRequest said so (otherwise unexpected_message), with the same decoder and limits as the client side. Not done: post-handshake authentication requests (they carry no extension, the client never compresses there), DTLS. `client_certificate_compressed()` reports it (`Session`, `QuicTls`).
* No brotli, no zstd. A peer that offers only those gets an ordinary Certificate. 
* DTLS 1.3 does not implement it; TLS 1.2 cannot.
* Our compressor is not zlib: greedy LZ77, one block, fixed or dynamic Huffman (whichever is smaller; since Step 184). Earlier
  (fixed-Huffman only, Step 183) a two-certificate chain went from 949 to 708 bytes (P-256) and from 1733 to 1529 bytes (RSA). On a
  different P-256 two-certificate chain (792 bytes) the Step 184 compressor gives 587 bytes, exactly what CPython `zlib.compress(level 9)`
  gives. I did not measure the old and the new compressor on the same chains, so there is no before/after number for certificates; keys
  and signatures are random bytes and do not compress, the gain comes from names, extensions and OIDs (`examples/certcomp_size.rs`).
* Compression of secret data next to attacker-chosen data is the CRIME/BREACH pattern; a certificate chain is public, so it does not apply here.

## Evidence
* `cargo test`: unit tests for the message decoder (every wrong form, the bomb, the extension body), the compressor (round trips; 600 sizes),
  the decoder (CPython vectors); `tests/cert_compression.rs` (both on / one side only / TLS 1.2 / resumption), `tests/quic.rs`, `tests/ech_server.rs`
  (together with ECH, also across a HelloRetryRequest).
* `scripts/inflate_crosscheck.py`: our decoder against CPython zlib on 3000+ valid and 9000+ damaged streams, our compressor decoded by CPython (3000 inputs).
* Real peer: **NSS** (`selfserv -q`, `tstclnt --zlib-certificate-compression`, NSS's own zlib) in both directions, with a P-256 chain and an RSA chain,
  and negative controls (peer not enabled; FerroTLS not offering): `scripts/interop_nss.sh`. This also proves the Certificate-body format and the
  transcript handling, since both handshakes complete.
* Fuzz targets `inflate_zlib` and `compressed_certificate` (about 1 and 0.85 million executions, no crash; short runs).
* Not run: any peer other than NSS (OpenSSL 3.0, wolfSSL, Botan, Mbed TLS and LibreSSL on this machine do not implement it; BoringSSL/Chrome, Go and rustls were not available).
