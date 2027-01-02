"""High-level, socket-style API on top of the sans-IO Session: blocking sockets, asyncio streams, listeners, an http.client connection and a threaded HTTPS server.

    import ferrotls
    ctx = ferrotls.ClientContext()                       # system trust roots (Linux), or ClientContext(ca_file="ca.pem")
    with ctx.connect("example.org", 443) as s:
        s.sendall(b"GET / HTTP/1.1\\r\\nHost: example.org\\r\\nConnection: close\\r\\n\\r\\n")
        print(s.recv(4096))

Certificate verification cannot be turned off here (the C ABI has no such switch). One TLSSocket belongs to one thread at a time.
Status: Implemented; Test-verified on Linux x86-64 (tests/test_net.py). Not Security-reviewed.
"""
import asyncio
import http.client
import http.server
import io
import socket
import socketserver
import threading
import urllib.parse

from . import (CLEAN_EOF, OK, WANT_INPUT, ClientConfig, Error, Roots, ServerConfig, Session)

__all__ = ["ClientContext", "ServerContext", "TLSSocket", "TLSListener", "AsyncStream", "open_connection", "start_server", "HTTPSConnection",
           "HTTPSServer", "request", "get", "Response"]

_CHUNK = 16384


class TLSSocket:
    """A TLS connection over a connected blocking socket, with the familiar socket methods (recv, send, sendall, close, settimeout, makefile ...)."""

    def __init__(self, sock, session, *, do_handshake_on_connect=True, server_side=False):
        self.sock = sock
        self._s = session
        self._server_side = server_side
        self._eof = False
        self._closed = False
        self._hs_done = False
        if do_handshake_on_connect:
            self.do_handshake()

    # -- plumbing
    def _flush(self):
        out = self._s.take_output()
        if out:
            self.sock.sendall(out)

    def _advance(self):
        try:
            self._s.advance()
        except Error:
            try:
                self._flush()  # the alert, if the library produced one
            except OSError:
                pass
            raise
        self._flush()

    def _fill(self):
        data = self.sock.recv(_CHUNK)
        if not data:
            self._eof = True
            self._s.feed_eof()
        else:
            self._s.feed(data)
        self._advance()

    def do_handshake(self):
        if self._hs_done:
            return
        if not self._server_side:
            self._advance()
        while self._s.handshaking:
            if self._eof:
                raise ConnectionResetError("the peer closed the connection during the TLS handshake")
            self._fill()
        self._hs_done = True
        self._flush()

    # -- socket API
    def recv(self, bufsize=_CHUNK, flags=0):
        if flags:
            raise ValueError("flags are not supported")
        self.do_handshake()
        if bufsize <= 0:
            return b""
        while True:
            data, st = self._s.read(min(bufsize, _CHUNK))
            if data:
                return data
            if st == CLEAN_EOF:
                return b""
            if self._eof:
                return b""
            self._fill()

    def recv_into(self, buffer, nbytes=0):
        data = self.recv(nbytes or len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def send(self, data, flags=0):
        self.sendall(data)
        return len(data)

    def sendall(self, data, flags=0):
        if flags:
            raise ValueError("flags are not supported")
        self.do_handshake()
        self._s.write(bytes(data))
        self._flush()

    def shutdown_tls(self):
        """Sends close_notify (a clean end of the TLS stream); the TCP connection stays open."""
        if not self._closed:
            try:
                self._s.close_notify()
                self._flush()
            except (Error, OSError):
                pass

    def close(self):
        if self._closed:
            return
        self.shutdown_tls()
        self._closed = True
        try:
            self.sock.close()
        finally:
            self._s.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def settimeout(self, t):
        self.sock.settimeout(t)

    def gettimeout(self):
        return self.sock.gettimeout()

    def fileno(self):
        return self.sock.fileno()

    def getpeername(self):
        return self.sock.getpeername()

    def getsockname(self):
        return self.sock.getsockname()

    # -- TLS facts
    def version(self):
        """'TLS 1.3', 'TLS 1.2' ... (completes the handshake first if it has not happened yet)."""
        self.do_handshake()
        return self._s.protocol

    def selected_alpn_protocol(self):
        self.do_handshake()
        a = self._s.alpn
        return a.decode() if a else None

    @property
    def session_reused(self):
        self.do_handshake()
        return self._s.resumed

    @property
    def server_name(self):
        """Server side: the name the client asked for (SNI), or None. Completes the handshake first if it has not happened yet."""
        self.do_handshake()
        return self._s.server_name

    @property
    def session(self):
        """The underlying sans-IO Session, for anything not covered here (exporters, post-handshake auth ...)."""
        return self._s

    def makefile(self, mode="r", buffering=None, *, encoding=None, errors=None, newline=None):
        """Like socket.makefile: file objects over the decrypted stream (so http.client and friends work)."""
        rw = set(mode)
        raw = _Raw(self)
        if rw - set("rwb"):
            raise ValueError("invalid mode %r" % mode)
        reading, writing, binary = "r" in rw, "w" in rw, "b" in rw
        if buffering is None or buffering < 0:
            buffering = io.DEFAULT_BUFFER_SIZE
        if reading and writing:
            buf = io.BufferedRWPair(raw, raw, buffering)
        elif reading:
            buf = io.BufferedReader(raw, buffering)
        else:
            buf = io.BufferedWriter(raw, buffering)
        if binary:
            return buf
        return io.TextIOWrapper(buf, encoding, errors, newline)


class _Raw(io.RawIOBase):
    def __init__(self, s):
        self._t = s

    def readable(self):
        return True

    def writable(self):
        return True

    def readinto(self, b):
        data = self._t.recv(len(b))
        b[: len(data)] = data
        return len(data)

    def write(self, b):
        self._t.sendall(b)
        return len(b)

    def close(self):
        # closing a file object does not close the connection, as with socket.makefile
        super().close()


def _roots(ca_pem, ca_file, system):
    r = Roots()
    n = 0
    try:
        if ca_pem is not None:
            n += r.add_pem(ca_pem if isinstance(ca_pem, bytes) else ca_pem.encode())
        if ca_file is not None:
            with open(ca_file, "rb") as f:
                n += r.add_pem(f.read())
    except Error as e:
        raise ValueError("no usable certificate in the CA material: %s" % e.message) from e
    if n == 0 and (ca_pem is not None or ca_file is not None):
        raise ValueError("no usable certificate in the CA material")
    if ca_pem is None and ca_file is None:
        if system is False:
            raise ValueError("no trust roots: give ca_pem or ca_file")
        return Roots.from_system()
    return r


class ClientContext:
    """Client settings shared by many connections (trust roots, ALPN, TLS 1.3 only, a client certificate). Create once, connect many times."""

    def __init__(self, *, ca_pem=None, ca_file=None, system_roots=None, alpn=(), tls13_only=False, client_cert=None):
        self._roots = _roots(ca_pem, ca_file, system_roots)
        self._cfg = ClientConfig(self._roots)
        if alpn:
            self._cfg.set_alpn(*alpn)
        if tls13_only:
            self._cfg.tls13_only()
        if client_cert:
            self._cfg.set_identity(*client_cert)

    def wrap_socket(self, sock, server_hostname, *, do_handshake_on_connect=True):
        if not server_hostname:
            raise ValueError("server_hostname is required: the certificate is checked against it")
        return TLSSocket(sock, Session.client(self._cfg, server_hostname), do_handshake_on_connect=do_handshake_on_connect)

    def connect(self, host, port, *, timeout=None, server_hostname=None):
        sock = socket.create_connection((host, port), timeout)
        try:
            return self.wrap_socket(sock, server_hostname or host)
        except BaseException:
            sock.close()
            raise


class ServerContext:
    """Server settings: certificate and key (PEM), ALPN, tickets, optional client-certificate requirement, optional per-name certificate chooser."""

    def __init__(self, cert_pem, key_pem, *, alpn=(), tls13_only=False, session_tickets=False, client_ca_pem=None, require_client_cert=True):
        c = cert_pem if isinstance(cert_pem, bytes) else cert_pem.encode()
        k = key_pem if isinstance(key_pem, bytes) else key_pem.encode()
        self._cfg = ServerConfig(c, k)
        if alpn:
            self._cfg.set_alpn(*alpn)
        if tls13_only:
            self._cfg.tls13_only()
        if session_tickets:
            self._cfg.enable_session_tickets()
        if client_ca_pem is not None:
            roots = Roots()
            roots.add_pem(client_ca_pem if isinstance(client_ca_pem, bytes) else client_ca_pem.encode())
            self._cfg.set_client_auth(roots, optional=not require_client_cert)
            self._client_roots = roots

    @classmethod
    def from_files(cls, cert_file, key_file, **kw):
        with open(cert_file, "rb") as a, open(key_file, "rb") as b:
            return cls(a.read(), b.read(), **kw)

    def set_cert_chooser(self, fn):
        """fn(server_name_or_None, alpn_list) -> ServerIdentity or None (use the default certificate)."""
        self._cfg.set_cert_resolver(fn)

    def wrap_socket(self, sock, *, do_handshake_on_connect=True):
        return TLSSocket(sock, Session.server(self._cfg), do_handshake_on_connect=do_handshake_on_connect, server_side=True)

    def listen(self, host="127.0.0.1", port=0, *, backlog=128, do_handshake_on_accept=False):
        s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(backlog)
        return TLSListener(self, s, do_handshake_on_accept)


class TLSListener:
    """A listening socket whose accepted connections speak TLS. The handshake happens on the first read or write by default, so a slow client cannot block accept()."""

    def __init__(self, ctx, sock, hs):
        self._ctx, self.sock, self._hs = ctx, sock, hs
        self._closed = False

    @property
    def port(self):
        return self.sock.getsockname()[1]

    def accept(self):
        conn, addr = self.sock.accept()
        return self._ctx.wrap_socket(conn, do_handshake_on_connect=self._hs), addr

    def serve_forever(self, handler):
        """Runs handler(tls_socket, address) in a new thread for each connection until close() is called. Errors in a handler (a client with a bad handshake ...) end that connection only."""
        while not self._closed:
            try:
                conn, addr = self.accept()
            except OSError:
                if self._closed:
                    return
                raise

            def run(c=conn, a=addr):
                try:
                    handler(c, a)
                except (Error, OSError):
                    pass
                finally:
                    try:
                        c.close()
                    except Exception:
                        pass

            threading.Thread(target=run, daemon=True).start()

    def start(self, handler):
        t = threading.Thread(target=self.serve_forever, args=(handler,), daemon=True)
        t.start()
        return t

    def close(self):
        self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


# ------------------------------------------------------------------ asyncio
class AsyncStream:
    """TLS over an asyncio (reader, writer) pair: read, readexactly, readline, readuntil, write, drain, close."""

    def __init__(self, reader, writer, session, server_side):
        self._r, self._w, self._s, self._server = reader, writer, session, server_side
        self._buf = bytearray()
        self._eof = False
        self._hs = False

    async def _flush(self):
        out = self._s.take_output()
        if out:
            self._w.write(out)
            await self._w.drain()

    async def _advance(self):
        try:
            self._s.advance()
        except Error:
            try:
                await self._flush()
            except OSError:
                pass
            raise
        await self._flush()

    async def _fill(self):
        data = await self._r.read(_CHUNK)
        if not data:
            self._eof = True
            self._s.feed_eof()
        else:
            self._s.feed(data)
        await self._advance()

    async def handshake(self):
        if self._hs:
            return
        if not self._server:
            await self._advance()
        while self._s.handshaking:
            if self._eof:
                raise ConnectionResetError("the peer closed the connection during the TLS handshake")
            await self._fill()
        self._hs = True
        await self._flush()

    async def _pull(self):
        """Moves one piece of plaintext into the buffer; False at the end of the stream."""
        await self.handshake()
        while True:
            data, st = self._s.read(_CHUNK)
            if data:
                self._buf += data
                return True
            if st == CLEAN_EOF or self._eof:
                return False
            await self._fill()

    async def read(self, n=-1):
        if n == 0:
            return b""
        if n < 0:
            while await self._pull():
                pass
            out, self._buf = bytes(self._buf), bytearray()
            return out
        if not self._buf:
            await self._pull()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def readexactly(self, n):
        while len(self._buf) < n:
            if not await self._pull():
                part = bytes(self._buf)
                self._buf = bytearray()
                raise asyncio.IncompleteReadError(part, n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def readuntil(self, sep=b"\n"):
        start = 0
        while True:
            i = self._buf.find(sep, start)
            if i >= 0:
                out = bytes(self._buf[: i + len(sep)])
                del self._buf[: i + len(sep)]
                return out
            start = max(0, len(self._buf) - len(sep) + 1)
            if not await self._pull():
                part = bytes(self._buf)
                self._buf = bytearray()
                raise asyncio.IncompleteReadError(part, None)

    async def readline(self):
        try:
            return await self.readuntil(b"\n")
        except asyncio.IncompleteReadError as e:
            return e.partial

    def write(self, data):
        """Queues plaintext; call `await drain()` (or `await sendall(data)`) to push it out."""
        self._s.write(bytes(data))

    async def drain(self):
        await self.handshake()
        await self._flush()

    async def sendall(self, data):
        self.write(data)
        await self.drain()

    async def close(self):
        try:
            self._s.close_notify()
            await self._flush()
        except (Error, OSError):
            pass
        self._w.close()
        try:
            await self._w.wait_closed()
        except OSError:
            pass
        self._s.close()

    @property
    def version(self):
        return self._s.protocol

    @property
    def alpn(self):
        a = self._s.alpn
        return a.decode() if a else None

    @property
    def server_name(self):
        return self._s.server_name

    async def __aenter__(self):
        await self.handshake()
        return self

    async def __aexit__(self, *a):
        await self.close()


async def open_connection(host, port, ctx=None, *, server_hostname=None):
    """Like asyncio.open_connection, with TLS. Returns an AsyncStream whose handshake has completed."""
    ctx = ctx or ClientContext()
    r, w = await asyncio.open_connection(host, port)
    s = AsyncStream(r, w, Session.client(ctx._cfg, server_hostname or host), False)
    try:
        await s.handshake()
    except BaseException:
        w.close()
        raise
    return s


async def start_server(handler, ctx, host="127.0.0.1", port=0):
    """Like asyncio.start_server: `async handler(stream)` is called with an AsyncStream (handshake happens on first use) and the stream is closed afterwards."""

    async def on_conn(r, w):
        s = AsyncStream(r, w, Session.server(ctx._cfg), True)
        try:
            await handler(s)
        except (Error, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                await s.close()
            except Exception:
                pass

    return await asyncio.start_server(on_conn, host, port)


# ------------------------------------------------------------------ HTTP
class HTTPSConnection(http.client.HTTPConnection):
    """http.client over FerroTLS: same interface as http.client.HTTPSConnection (request, getresponse ...), certificate always verified."""
    default_port = 443

    def __init__(self, host, port=None, *, context=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, **kw):
        super().__init__(host, port, timeout=timeout, **kw)
        self._ctx = context or ClientContext(alpn=("http/1.1",))

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self._ctx.wrap_socket(sock, self.host)
        except BaseException:
            sock.close()
            raise


class Response:
    def __init__(self, status, reason, headers, body):
        self.status, self.reason, self.headers, self.body = status, reason, headers, body

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    def json(self):
        import json
        return json.loads(self.body)

    def __repr__(self):
        return f"<Response {self.status} {self.reason} {len(self.body)} bytes>"


def request(method, url, *, headers=None, body=None, context=None, timeout=30, max_redirects=5):
    """One-call HTTPS request: returns Response(status, reason, headers, body). Follows up to max_redirects redirects to https:// locations."""
    for _ in range(max_redirects + 1):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https":
            raise ValueError("only https:// URLs are supported (got %r)" % u.scheme)
        conn = HTTPSConnection(u.hostname, u.port, context=context, timeout=timeout)
        try:
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            h = {"User-Agent": "ferrotls-python", "Accept-Encoding": "identity"}
            h.update(headers or {})
            conn.request(method, path, body=body, headers=h)
            r = conn.getresponse()
            data = r.read()
            if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
                url = urllib.parse.urljoin(url, r.getheader("Location"))
                if r.status == 303:
                    method, body = "GET", None
                continue
            return Response(r.status, r.reason, dict(r.getheaders()), data)
        finally:
            conn.close()
    raise RuntimeError("too many redirects")


def get(url, **kw):
    return request("GET", url, **kw)


class HTTPSServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """http.server over FerroTLS: HTTPSServer((host, port), RequestHandlerClass, ctx). Each connection is handled (and handshaken) in its own thread."""
    daemon_threads = True

    def __init__(self, addr, handler, ctx):
        self._ctx = ctx
        super().__init__(addr, handler)

    def get_request(self):
        conn, addr = self.socket.accept()
        return self._ctx.wrap_socket(conn, do_handshake_on_connect=False), addr

    def shutdown_request(self, request):
        try:
            request.close()
        except Exception:
            pass

    def handle_error(self, request, client_address):
        pass  # a failed handshake or a reset connection is the client's problem
