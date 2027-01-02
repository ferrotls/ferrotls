# A server that picks its certificate from the ClientHello

For programs that terminate TLS on behalf of many names: take a TCP stream, read the ClientHello, choose the certificate by the server name
(SNI), finish the handshake, and then use the connection as plain `Read + Write`. This page is the recipe; the code that runs it is
`tests/inspection_server.rs` (7 tests, real TCP sockets).

## The three pieces

1. **Certificates**: `ferrocrypto::encoding::x509_build` (FerroCrypto) makes a P-256 certificate authority (`CA:TRUE, pathlen:0`,
   `keyUsage keyCertSign,cRLSign`, optional name constraints) and server certificates from it (`subjectAltName` DNS or IP,
   `extendedKeyUsage serverAuth`, validity of your choice, random serial). Keys and certificates come out as PEM and DER.
2. **The callback**: implement `api::ResolvesServerCert`; it receives `ClientHelloInfo { server_name, alpn, signature_schemes }` and returns
   `Option<Arc<CertifiedKey>>`. Build the `CertifiedKey` once per name and keep it in a map; the callback itself must be quick and must not
   block on the network. Install it with `ServerConfig::with_cert_resolver`.
3. **The stream**: `ServerSession::accept(config, tcp_stream)` runs the whole handshake and returns a `SecureStream`, which is `Read + Write`.
   `stream.conn.server_name()` and `stream.conn.alpn_protocol()` say what the client asked for and what was agreed.

```rust
let ca = CertificateAuthority::create(CaParams::new("My local CA", 365))?;
let cfg = Arc::new(ServerConfig::new(fallback_chain, fallback_key)?
    .with_alpn(&[b"http/1.1"])?
    .with_cert_resolver(Arc::new(MyResolver { ca, cache: Default::default() })));
for tcp in listener.incoming() {
    let cfg = cfg.clone();
    std::thread::spawn(move || {
        let tcp = tcp.unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).ok();   // a silent client must not hold the thread
        let mut tls = ServerSession::accept(cfg, tcp)?;
        // plain reads and writes from here
    });
}
```

## What to know

* **ALPN.** With `with_alpn(&[b"http/1.1"])` a client that offers `h2` and `http/1.1` is moved down to `http/1.1`; a client that offers only `h2`
  is refused with alert 120 (`no_application_protocol`) (both tested). The callback sees the client's offered list in `hello.alpn`. `h2` can be
  negotiated by listing it in `with_alpn`, but the HTTP/2 framing is the application's job; FerroTLS only carries the bytes.
* **No server name.** A client that connects to an IP address sends no SNI, so the callback gets `None`. Returning `None` serves the identity
  of the `ServerConfig`. If the program knows the destination from somewhere else (for example the request that opened the tunnel), build
  the `ServerConfig` for that connection around a certificate with that IP in its `subjectAltName` (`LeafParams::for_names(&["192.0.2.7"], 3)`);
  creating a config per connection is cheap next to the handshake. Tested with `127.0.0.1`.
* **Pinned certificates cannot work.** A program that checks for one specific certificate or key refuses the substituted certificate; that is
  the pinning working. The test `a_client_that_does_not_trust_the_authority_refuses_the_connection` shows the failure on both sides.
  A client can only accept these certificates if it trusts the authority's certificate (`cert_pem()`), which is the owner's decision.
* **Name constraints.** Give the authority `CaParams::permit(Constraint::Dns(...))` / `IpRange(...)` so that a leaked authority key can only
  vouch for the names you list. The constraint is marked critical; OpenSSL, FerroCrypto's `x509_path` and (since Step 213) FerroTLS's own client verifier enforce it (each checked; other
  stacks were not tried). FerroTLS applies the trust anchor's permitted/excluded dNSName and iPAddress subtrees to the server certificate's subjectAltName
  entries (a wildcard is judged by every name it could match); other name types are ignored because they cannot match those entries.
* **Validity.** Make leaves short (days) and the cache honour it: drop a cached certificate before it expires. The cache in the test never expires.
* **Keep the authority key safe.** Whoever has it can issue certificates for every name its constraints allow. `CertificateAuthority::from_pem`
  reloads a saved one.

## From C and other languages

The same pieces are in the C ABI (`ferrotls_ca_*`, `ferrotls_server_config_set_cert_resolver`, `ferrotls_session_server_name`; sans-IO sessions, so the program moves the bytes itself) and wrapped in Python, Go, Ruby and PHP (`docs/bindings.md`).

## Checked with curl (OpenSSL)

`examples/sni_server.rs` runs the recipe (authority limited to `example.test`). With the curl in the build sandbox, trusting only its `ca.pem`:
`a.example.test` gets a certificate for that name (verify ok, SAN matched, TLS 1.3); curl offering `h2,http/1.1` ends on HTTP/1.1; `evil.test` is
refused by OpenSSL with "permitted subtree violation" (the name constraint works in a foreign stack); without `--cacert` the certificate is refused.

## Not tested

Browsers, Java and Windows trust stores with such a certificate; other TLS stacks' handling of the name constraints; many thousands of
simultaneous names (the cache is a plain map); resumption across different minted certificates; TLS 1.2-only clients (the callback works for
TLS 1.2 too, tested in `tests/api.rs`, but not through this recipe).
