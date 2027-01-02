# Soak test (Step 186)

`scripts/soak.sh [seconds]` runs one FerroTLS server (`examples/soak.rs server`) under a long mixed load and samples the server's own
RSS, open descriptors and threads every 10 s. Needs only the crate; `LIBRESSL=<openssl binary>` and `NSS_DIST=<nss dist>` add those
peers, the system `openssl` is used when present. Ports 47600 and 47601 (change with `PORT`), output in `$OUT` (default a temp dir).

What the load is (see `examples/soak.rs`):
* The FerroTLS client driver, 4 threads: plain TLS 1.3, certificate-compressed, with client certificate, with client certificate and
  compression, TLS 1.2, TLS 1.2 with client certificate, "connect twice and the second must resume", a 1 MiB echo, plus two kinds of
  bad connection (garbage or a cut-off ClientHello; connect, wait 0.5-2 s, send three bytes, drop). Every echoed byte is compared.
* Loops of OpenSSL `s_client`, LibreSSL `s_client` and NSS `tstclnt` (TLS 1.3 with and without ticket resumption, TLS 1.2, client
  certificates, NSS with zlib certificate compression, and a client that is killed after 30 ms every seventh connection). LibreSSL's
  TLS 1.2 connections must be *refused* (it has no extended_master_secret, see interop_libressl.sh); that refusal counts as ok.
* The server listens on port and port+1: the second asks for optional client certificates. They are separate because a server that
  asks for client certificates issues no tickets, by design (README "Not implemented").

Pass criteria are in the script header and are printed with the result; nothing was relaxed after the run.

## The run of 2026-12-14/15 (docs/soak-report-step186.txt)
2700 s, 2 CPUs, everything on one machine, TLS 1.3 and 1.2, FerroTLS server release build.
* 104,218 connections accepted by the server; the FerroTLS client driver: 0 unexpected failures in ~82,000 well-behaved scenarios
  (plus ~10,600 deliberately bad ones); OpenSSL 5,974 ok / 0 failed, LibreSSL 5,968 / 0, NSS 898 / 0 (NSS is slow: `tstclnt` is killed
  after 3 s because it does not exit on its own).
* The server's own "failed" counter (15,057) is not an error count: it includes every deliberately bad connection, the killed
  clients and the NSS clients killed by the timeout. I did not break it down further.
* RSS: 3.5 MB idle; after warm-up 7.1-7.9 MB; median of the second quarter 7,804 kB, of the fourth 7,848 kB; max 7,940 kB. Peak 10
  threads, 13 descriptors, 7 active connections.
* After the load stopped: 0 active connections, 6 descriptors and 3 threads, the same as before the load.
* Valgrind (`--leak-check=full`, same server, 90 s of the same client driver, 3 threads): 2,516,704 allocations / 2,516,645 frees,
  0 errors, 0 definitely and 0 indirectly lost. "Possibly lost" is 2,432 bytes in 8 blocks; I looked at the 6 blocks of a second, shorter
  run: they are glibc thread-local storage of the accept and statistics threads that are still alive when the server is stopped.

## Step 187: extended (docs/soak-report-step187.txt)
New in the driver: 0-RTT (second connection of a fresh config with early data; the echo must work, early data accepted or not) and
KeyUpdate (`rotate_keys()` every second round of an 8-round echo); the server has `with_early_data(16384)`. New `soak inproc` mode
(`scripts/soak_inproc.sh`): no sockets; QUIC handshakes through the `QuicTls` hook (full with optional client certificate and
compression, 0-RTT resumption, untrusted server must fail with an alert) and DTLS 1.3 through the simulated network of tests/dtls13.rs
(0, 3 and 10 percent loss, duplicates, garbage at the listener, client certificates, KeyUpdate from both sides, close). The analysis moved to `scripts/soak_analyze.py`.
* TCP, 1800 s, FerroTLS driver and system OpenSSL (NSS and LibreSSL no longer exist in this container, so they were not part of this run): 78,954 connections; 0
  unexpected failures (FerroTLS driver: 0-RTT 3,301 ok, KeyUpdate 2,724 ok, 66,000+ others; OpenSSL 3,995 ok / 0); the server saw 3,301 accepted 0-RTT, 35,589 resumed, 12,260 TLS 1.2,
  15,337 compressed certificates, 17,491 client certificates. RSS idle 3,956 kB, median 2nd quarter 7,208, 4th 7,448 (+3.3 percent, inside the 10 percent + 2 MB criterion; the slow rise is worth a longer run), max 7,500;
  after the drain 0 active, 6 descriptors (idle 6), 3 threads (idle 3). PASS.
* In-process, 1200 s, 3 threads: 1,143,969 handshakes (8 kinds, 142,000-143,000 each), 0 unexpected failures, 143,210 QUIC 0-RTT resumptions accepted;
  RSS idle 3,884 kB, 5,872 kB in the 2nd and in the 4th quarter (flat), peak threads 5; after the drain 4 descriptors and 2 threads (both idle values). PASS.
* Valgrind on `soak inproc` (60 s, 2 threads, 4,744,865 allocations / 4,744,851 frees): 0 errors, 0 definitely and 0 indirectly lost, 304 bytes possibly lost in 1 block (thread-local storage of the statistics thread, as before).

## Limits
* One run of 45 minutes, one machine, loopback. It shows no leak and no descriptor or thread build-up for these code paths; it says
  nothing about much longer runs, about memory under many *simultaneous* connections (peak was 7) or about slow networks.
* Not exercised (Step 186 list; DTLS 1.3, QUIC, 0-RTT and KeyUpdate were added in Step 187): DTLS 1.2, ECH, post-handshake authentication, QUIC packet protection and transport (only the TLS hook), real UDP sockets, FFDHE and the ML-KEM hybrid groups
  (the defaults are used), the ticket store hitting its capacity (tickets last 300 s here, the run is longer, so expiry did occur, but
  nothing was counted), a server with many threads at once.
* The `soak` example is a development tool, not a production server.
