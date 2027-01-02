#!/usr/bin/env python3
"""Independent STARTTLS server for scripts/interop_starttls.sh: plaintext dialogue written separately from the Rust
negotiators, TLS by Python's ssl module (OpenSSL). Usage: starttls_peer.py <smtp|imap|pop3|ldap> <port> <cert> <key>.
Serves one connection, echoes one chunk over TLS."""
import socket, ssl, sys

proto, port, cert, key = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(1)
print("listening", flush=True)
c, _ = srv.accept()
f = c.makefile("rwb", buffering=0)

def line():
    return f.readline().rstrip(b"\r\n")

if proto == "smtp":
    f.write(b"220 peer ESMTP\r\n"); assert line().upper().startswith(b"EHLO")
    f.write(b"250-peer\r\n250-PIPELINING\r\n250 STARTTLS\r\n"); assert line().upper() == b"STARTTLS"
    f.write(b"220 go ahead\r\n")
elif proto == "imap":
    f.write(b"* OK IMAP4rev1 ready\r\n")
    t = line().split(b" "); assert t[1].upper() == b"CAPABILITY"
    f.write(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n" + t[0] + b" OK done\r\n")
    t = line().split(b" "); assert t[1].upper() == b"STARTTLS"
    f.write(t[0] + b" OK begin TLS\r\n")
elif proto == "pop3":
    f.write(b"+OK ready\r\n"); assert line().upper() == b"STLS"; f.write(b"+OK go\r\n")
elif proto == "ldap":
    hdr = c.recv(2); n = hdr[1]; body = c.recv(n)
    assert b"1.3.6.1.4.1.1466.20037" in body
    msgid = body[2]
    c.sendall(bytes([0x30, 0x0c, 0x02, 0x01, msgid, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]))
t = ctx.wrap_socket(c, server_side=True)
data = t.recv(4096); t.sendall(data); t.close()
print("done", t.version() if hasattr(t, "version") else "", flush=True)
