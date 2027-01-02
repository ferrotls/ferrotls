# Benchmarks (step 41, 2026-11-17)

Machine: 2 vCPU Intel Xeon @ 2.1 GHz (AES-NI, PCLMULQDQ, AVX2), Linux, shared with other processes; `cargo build --release`.
Tool: `examples/bench.rs` (dev only). These are rough single runs, not a ranking; no confidence intervals.

## Record-layer throughput (FerroTLS client -> FerroTLS server over loopback TCP, TLS 1.3, 512 MiB)

| Suite | Before step 41 | After step 41 (PCLMULQDQ) | After step 42 (8-block AES-NI, 4-block GHASH) |
|---|---|---|---|
| ChaCha20-Poly1305 | 211 MiB/s | 223 MiB/s (noise) | 188-223 MiB/s (unchanged code, noise); 330 MiB/s after step 43 (AVX2) |
| AES-128-GCM | 38 MiB/s | 248 MiB/s | 305 MiB/s |
| AES-256-GCM | 32 MiB/s | 213 MiB/s | 298-356 MiB/s |

Seal only (`bench aead`, 16 KiB records, no TLS, no sockets, AES-128-GCM): 365 MiB/s after step 41, 628 MiB/s after step 42 (one run each). The TLS
loop is slower than that because it also runs the second side (open) and TCP on the same 2 vCPUs.

Cause of the old GCM number: GHASH was a bitwise software multiply (~50 MB/s). Step 41 adds a PCLMULQDQ product (constant time,
runtime-detected); the bitwise code stays as the fallback and as the test oracle (`clmul_product_equals_the_portable_one`: edge
cases plus 20,000 random pairs equal). The full suite passes (468), `scripts/ctcheck.sh aes-gcm` is Valgrind-CLEAN, `interop_openssl.sh` 103 PASS.

For scale, `openssl speed -evp` on the same machine (raw AEAD on 16 KiB blocks, no TLS, no TCP): AES-128-GCM about 10.6 GiB/s,
ChaCha20-Poly1305 about 2.6 GiB/s. FerroTLS is therefore still slower than OpenSSL per byte (roughly 15-30 times for AES-GCM after step 42, more for ChaCha20; the two numbers are not the same
measurement because ours includes two threads, TCP and record framing, but the gap is real): what is left: Poly1305 is scalar (about 1500 MiB/s), AES-CTR and GHASH are not fused into one pass, GHASH aggregates 4 blocks (OpenSSL 8 and more), the bit reversal of every block costs time (a byte-swap formulation would avoid it), allocation and copying in the record layer were not looked at. Not done.

ChaCha20 alone (`bench chacha`, 16 KiB buffers): 324 MiB/s scalar, 1370 MiB/s with the AVX2 eight-block path (step 43). Poly1305 alone: about 940-990 MiB/s
(scalar, 26-bit limbs) before step 47 and about 1500 MiB/s after it (three 44-bit limbs with 128-bit products); ChaCha20-Poly1305 in the TLS loop 330 -> about 420-435 MiB/s. A vectorised Poly1305 was not done.

## Full handshakes per second (client and server in one process, 8 s, one thread each, so each side gets about half the CPU)

| Group | Handshakes/s |
|---|---|
| X25519 | 713 |
| X25519MLKEM768 (default) | 581 |
| secp256r1 | 73 before step 44, 252 after step 44, 364 after step 45, 479 after step 46 |

P-256 key exchange was about 10x slower than X25519 (generic constant-time Montgomery code on heap vectors); step 44 made it about 3x slower (see below).

## Constant-time curve operations (`bench ec`, single thread, per call; one run, shared 2 vCPU machine)

| Curve | public key before -> after | ECDH before -> after | ECDSA sign before -> after |
|---|---|---|---|
| P-256 | 2.51 -> 0.17 ms | 2.51 -> 0.75 ms | 3.21 -> 0.39 ms |
| P-384 | 4.82 -> 0.41 ms | 4.61 -> 2.0 ms | 5.10 -> 1.15 ms |
| P-521 | 9.36 -> 1.82 ms | 9.61 -> 4.9 ms | 10.33 -> 1.34 ms |

For scale, OpenSSL's P-256 operations are tens of microseconds; FerroTLS is still about 10-20 times slower for ECDH. What changed (step 44): field elements are inline arrays (no heap allocation per operation) and fixed-base multiplication (public key, signing nonce) uses a precomputed table of generator multiples. Variable-base multiplication (ECDH) kept its 4-bit window with doublings and gained only from the allocation change. Step 45 then removed the bit-by-bit conversion into Montgomery form (it dominated small operations): P-256 public key 0.10 ms, ECDH 0.39 ms, sign 0.17 ms; P-384 0.25 / 0.87 / 0.35 ms; P-521 0.57 / 2.1 / 0.82 ms (one run).

## ECDSA verification (`bench ecv`, nist.rs, public data)

| Curve | Before | Step 45 |
|---|---|---|
| P-256 | 1.72 ms | 0.36 ms |
| P-384 | 4.42 ms | 0.96 ms |
| P-521 | 6.46 ms | 2.15 ms |

Changes: inline limbs for the Jacobian points, Shamir's trick (u1*G + u2*Q in one pass over the bits) and the faster conversion into Montgomery form. A chain of three ECDSA P-256 signatures now costs about 1 ms of verification. Not done: dedicated squaring and doubling formulas, specialised P-256 field arithmetic, wNAF/endomorphism-free tricks, ECDSA verification (still `nist.rs`, which allocates and branches on public data).

## Handshakes against OpenSSL's own client (`openssl s_time -new`, TLS 1.3, Ed25519 pinned-key cert, 6 s)

| Server | Connections/s (real) | per user-CPU second |
|---|---|---|
| FerroTLS (`bench serve`) | about 560 | 1195 |
| OpenSSL 3.0.13 `s_server` | about 630 | 1186 |

The client (`s_time`) is the same process type in both rows and probably the limiting side, so this shows only that FerroTLS as a
server is not slower than OpenSSL for X25519 + Ed25519 full handshakes on this machine, not that it is faster. ECDSA/RSA certificates and P-256 were not compared.

## RSA-2048 (`bench rsa`, PSS with SHA-256, one run)

| Operation | FerroTLS before | After step 46 | `openssl speed rsa2048` (same machine) |
|---|---|---|---|
| verify (e = 65537) | 0.74 ms | 0.16 ms | 0.022 ms |
| sign without CRT parameters (plain d) | 9.0 ms | 6.9 ms | 0.40 ms |
| sign with the key's CRT parameters (step 48) | - | 2.1 ms | 0.40 ms |

The verify gain is `Mont::new`: R^2 mod n was computed by 128*len doublings with an allocation each; it is now one subtraction, fewer than 64 doublings and about eleven Montgomery squarings. This also speeds up every elliptic-curve constructor (`by_name` builds two Montgomery contexts per call). Step 48 added CRT signing (`PrivateKey::from_pkcs1` keeps p, q, dp, dq, qinv): 2.1 ms, still about 5 times slower than OpenSSL (no dedicated squaring, 4-bit window with a masked 16-entry table scan). Keys without usable CRT parameters sign with d as before.

## Not measured
Windows/macOS, other CPUs, software-AES fallback speed, memory/latency over real sockets (kernel buffers), connection counts above 5,000, long-running (hours) memory growth, a comparison with OpenSSL/rustls for the numbers in the step-63 section.

## Re-measurement after step 53 (primitives moved into the vendored FerroCrypto, 2026-11-20)

Same machine type, one run each, shared vCPUs, so differences of ±10% are noise. Purpose: check that moving the code across a crate boundary did not
slow it down. It did not: seal-only AES-128-GCM 798 MiB/s (was 628), ChaCha20 1276 MiB/s (1370), Poly1305 1470 MiB/s (1500); TLS loop ChaCha20-Poly1305
371 MiB/s (420-435 earlier, a noisy number), AES-128-GCM 415 MiB/s (305-356); X25519 handshakes 892/s (713); P-256 public key / ECDH / sign
0.11 / 0.40 / 0.14 ms (0.10 / 0.39 / 0.17), P-384 0.25 / 0.92 / 0.32, P-521 0.59 / 2.08 / 0.77; ECDSA verify P-256/384/521 0.36 / 0.90 / 2.12 ms.
Not re-run: RSA (`bench rsa` needs a key file), `bench serve` against OpenSSL, P-256 / ML-KEM handshake rates.

## Memory, concurrency, resumption, TLS 1.2 (step 63, `examples/perf.rs`, 2026-11-22)

Same 2 vCPU machine type, one run each (the 5,000-pair memory run was repeated and gave identical numbers), in memory: no sockets, client and server in the
same process. Heap figures come from a counting allocator inside the example (live bytes requested by Rust code), RSS from `/proc/self/status`.
Reproduce: `cargo run --release --example perf -- mem 5000` (also `cache`, `conc`, `resume`, `threads`).

| Measurement | Result |
|---|---|
| Idle established connection, TLS 1.3, client + server together (5,000 pairs) | 11.0 KiB heap per pair; RSS grew 11.2 KiB per pair |
| Same, TLS 1.2 | 6.0 KiB heap per pair (RSS number not meaningful: the allocator reused memory freed by the TLS 1.3 run) |
| Session-cache entry (server side, 2,000 and 5,000 entries) | about 191-204 bytes per entry |
| 2,000 connections open at once, TLS 1.3 | set up at 556 full handshakes/s (one thread, both sides); 10,000 ping-pongs over them: round trip p50 2 us, p99 5 us, max 54 us (in memory: no network, no kernel) |
| Full handshake, TLS 1.3 / TLS 1.2 (one thread, both sides, fresh client state) | 539 / 625 per second |
| Ticket resumption, TLS 1.3 / TLS 1.2 | 1,445 / 3,907 per second (every connection resumed) |
| Cache resumption, TLS 1.3 / TLS 1.2 | 1,419 / 3,770 per second (every connection resumed) |
| Full handshakes with 1 / 2 / 4 threads sharing one server config | 555 / 999 / 1,018 per second (2 CPUs: scaling to 2 threads is about 1.8x; 4 threads cannot help) |

What this does and does not say:
* The per-connection figure counts both ends. A server alone holds less, but the split is not reported: dropping one side and measuring the rest gave a
  negative number for the TLS 1.2 server (shared allocations), so only the pair total is a measurement. It excludes socket buffers and any application buffers.
* The session structs are large and stored inline (the Vec holding 5,000 pairs is part of the 11 KiB). Reducing them was not attempted.
* Cache and ticket resumption cost the same to within noise, as expected: both skip the certificate signature and the key exchange. TLS 1.2 resumes
  faster than TLS 1.3 here, probably because a TLS 1.3 resumed handshake still runs a fresh (EC)DHE exchange (the default X25519MLKEM768 includes ML-KEM). Not investigated.
* TLS 1.2 full handshakes are faster than TLS 1.3 full handshakes in this setup; the groups and certificate type differ (TLS 1.2 uses ECDHE, TLS 1.3 the
  hybrid default), so this is not a protocol comparison.
* Latency numbers are in-memory round trips of 4 bytes; they say nothing about network latency or tail behaviour under load.
* No comparison against OpenSSL or rustls was made for these measurements.

### Where the per-connection memory goes (step 65, `perf allocs 1000`, one run)

Per established client+server pair: the two session structs are stored inline and are 2,016 bytes each (4.0 KiB together); the rest is heap. TLS 1.3
(about 7.4 KiB heap): two blocks of 1,488 B (one per side, most likely the AES-GCM state of the traffic keys; not confirmed), one of 1,888 B and one of
1,216 B (one each per pair, client-side state; not identified further), two of 448 B, three of 96 B and a few small ones. TLS 1.2 (about 2 KiB heap):
blocks of 656, 464, 448 and 2 x 208 B. The client resumption store is bounded (oldest ticket dropped), so tickets do not accumulate per connection.

Decision: no restructuring. Moving the session structs to the heap only moves the 4 KiB, and the largest remaining items are cipher state that every
connection needs; identifying and shrinking the 1.9 KiB and 1.2 KiB client blocks could save at most about 3 KiB of 11 KiB per pair and was not
attempted (risk to the handshake code for a modest gain). The measured cost is already small next to socket buffers and application buffers.

## Same-machine comparison with rustls and OpenSSL (2026-12-26 first run, then 2026-12-27, 12-28 and 12-30 after performance passes)

Harness: the separate `ferrotls-bench` project (in-memory, single thread; each side's calls timed separately; TLS 1.3, X25519, ECDSA P-256 certificate with chain and name verified; one ticket; 16 KiB records). Versions: rustls 0.23.49 (ring), OpenSSL 3.0.13, rustc 1.97.0. Machine: shared 2-vCPU VM. Seven runs of 1.5 s, 256 MiB bulk; medians. Raw numbers: `ferrotls-web/tools/results.csv`.

| AES-128-GCM | FerroTLS 12-26 | FerroTLS 12-27 | FerroTLS 12-28 | FerroTLS 12-30 | rustls 12-30 | OpenSSL 12-30 |
|---|---|---|---|---|---|---|
| Full handshakes/s, server | 1,541 | 2,518 | 1,666 | 2,410 | 8,624 | 4,689 |
| Full handshakes/s, client | 1,268 | 2,206 | 1,498 | 2,610 | 4,848 | 1,917 |
| Resumed handshakes/s, server | 4,986 | 8,167 | 5,702 | 5,933 | 10,580 | 5,016 |
| Resumed handshakes/s, client | 8,454 | 14,470 | 10,314 | 10,687 | 17,459 | 5,367 |
| Bulk send MB/s | 690 | 1,865 | 2,954 | 2,677 | 5,845 | 5,811 |
| Bulk receive MB/s | 626 | 1,551 | 2,472 | 2,222 | 5,266 | 4,994 |

The 12-28 and 12-30 columns were measured on a slower VM than 12-27 (12-28 more so; the handshake numbers of FerroTLS fell by about 20 % between the two runs although the handshake code did not change, rustls and OpenSSL by 3 to 6 %): compare FerroTLS with the other two libraries within the same column, and treat differences between columns of less than about 20 % as noise. ChaCha20-Poly1305 12-30 (FerroTLS / rustls / OpenSSL): send 993 / 1,585 / 2,070 MB/s, receive 921 / 1,537 / 1,955 MB/s (12-28: FerroTLS 1,125 / 1,053, rustls 2,266 / 2,179, OpenSSL 2,287 / 2,180: the machine was in a different state, again compare within a run).

What changed on 12-28: GHASH key powers are computed once per key instead of once per record (the AEAD primitive went from about 2.3 to 3.5 GB/s); records are sealed and opened in place (the send path made about seven copies of every record, now about two); the wipe of consumed plaintext writes eight bytes per volatile store instead of one (the receive path wiped every 16 KiB record twice, byte by byte, which was the largest single cost of receiving: 1.47 to about 2.5 GB/s); `Session::feed` was made public so a caller with bytes in memory does not need a `Read`; an eight-block aggregated GHASH was added (measured gain about 4 %).

Reading (12-30): FerroTLS is behind rustls in every row (full server 3.6x, full client 1.9x, resumed server 1.8x, resumed client 1.6x, bulk send 2.2x, receive 2.4x). Against OpenSSL it is ahead on full client handshakes (1.4x), on resumed server (1.2x) and on resumed client (2.0x); behind on full server handshakes (1.9x) and on bulk data (2.2x send, 2.2x receive). Between the 12-28 and 12-30 runs the code that changed was P-256 verification and field add/sub, which is where the full-handshake rows moved; bulk and resumed rows did not change code and their movement (-10 % to +5 %) is noise. What changed on 12-27, from a callgrind profile: GCM counter mode in vector registers, hardware SHA-256, ChaCha20 transpose and rotations, two-block Poly1305, P-256 field multiplication, and a public ECDSA verify path that was 12x slower than the one TLS used. Not measured: other CPUs, real sockets, multiple threads, rustls with aws-lc-rs, BoringSSL, RSA/Ed25519 certificates, memory use of the other libraries. The 12-27 run and the 12-26 run were not made in the same minute, so differences of a few percent are noise on a shared VM.

An x86-64 assembly kernel (MULX/ADX) was tried for X25519 and P-256 and dropped: +7-10% on X25519, slower on P-256 (see the FerroCrypto changelog).
