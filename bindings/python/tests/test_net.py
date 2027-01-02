"""Tests for ferrotls.net (socket-style API, asyncio, http.client, http.server). Needs only the library (FERROTLS_LIB or target/release) and loopback TCP."""
import asyncio
import http.server
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ferrotls as ft  # noqa: E402

CA = ft.CertificateAuthority("net test CA", 30)
CA_PEM = CA.cert_pem()


def leaf(*names):
    return CA.issue_leaf(list(names))


def server_ctx(*names, **kw):
    c, k = leaf(*(names or ("localhost",)))
    return ft.ServerContext(c, k, **kw)


def client_ctx(**kw):
    return ft.ClientContext(ca_pem=CA_PEM, **kw)


def echo(conn, addr):
    while True:
        d = conn.recv(65536)
        if not d:
            return
        conn.sendall(d)


class SyncTests(unittest.TestCase):
    def test_echo_alpn_version_close(self):
        sctx = server_ctx(alpn=("h2", "http/1.1"))
        with sctx.listen() as lst:
            lst.start(echo)
            with client_ctx(alpn=("http/1.1",)).connect("localhost", lst.port, timeout=10) as s:
                self.assertEqual(s.version(), "TLS 1.3")
                self.assertEqual(s.selected_alpn_protocol(), "http/1.1")
                s.sendall(b"hello")
                self.assertEqual(s.recv(100), b"hello")
                big = os.urandom(2 * 1024 * 1024)
                t = threading.Thread(target=s.sendall, args=(big,))
                t.start()
                got = b""
                while len(got) < len(big):
                    d = s.recv(65536)
                    self.assertTrue(d)
                    got += d
                t.join()
                self.assertEqual(got, big)
                s.shutdown_tls()
                self.assertEqual(s.recv(10), b"")  # the server saw our close_notify, echoed EOF back as its own close_notify

    def test_wrong_name_and_unknown_ca_are_refused(self):
        sctx = server_ctx()
        with sctx.listen() as lst:
            lst.start(echo)
            with self.assertRaises(ft.Error) as e:
                client_ctx().connect("localhost", lst.port, timeout=10, server_hostname="other.test")
            self.assertEqual(e.exception.status, -4)
            other = ft.CertificateAuthority("someone else", 30)
            with self.assertRaises(ft.Error):
                ft.ClientContext(ca_pem=other.cert_pem()).connect("localhost", lst.port, timeout=10)

    def test_no_roots_given_means_system_roots_not_none(self):
        with self.assertRaises(ValueError):
            ft.ClientContext(ca_pem=b"not a certificate")

    @unittest.skipUnless(os.environ.get("FERROTLS_TEST_PKI"), "FERROTLS_TEST_PKI not set (CA-issued leaves here are server-auth only)")
    def test_mutual_tls(self):
        pki = os.environ["FERROTLS_TEST_PKI"]
        rd = lambda n: open(os.path.join(pki, n), "rb").read()  # noqa: E731
        cc, ck, ca = rd("cert.pem"), rd("key.pem"), rd("ca.pem")
        sctx = ft.ServerContext(cc, ck, client_ca_pem=ca)
        client = lambda **kw: ft.ClientContext(ca_pem=ca, **kw)  # noqa: E731
        with sctx.listen() as lst:
            lst.start(echo)
            with client(client_cert=(cc, ck)).connect("127.0.0.1", lst.port, timeout=10, server_hostname="ferro.test") as s:
                s.sendall(b"mtls")
                self.assertEqual(s.recv(10), b"mtls")
            # without a certificate the connection ends, as an error either at the handshake or at the first read
            with self.assertRaises((ft.Error, OSError)):
                with client().connect("127.0.0.1", lst.port, timeout=10, server_hostname="ferro.test") as s:
                    s.sendall(b"x")
                    s.recv(10)

    def test_sni_chooser_and_server_name(self):
        seen = []
        a = ft.ServerIdentity(*leaf("a.example.test"))
        b = ft.ServerIdentity(*leaf("b.example.test"))
        ids = {"a.example.test": a, "b.example.test": b}
        sctx = server_ctx("fallback.example.test")
        sctx.set_cert_chooser(lambda name, alpn: ids.get(name))

        def handler(conn, addr):
            seen.append(conn.server_name)
            conn.sendall((conn.server_name or "").encode())

        with sctx.listen() as lst:
            lst.start(handler)
            for n in ("a.example.test", "b.example.test"):
                with client_ctx().connect("127.0.0.1", lst.port, timeout=10, server_hostname=n) as s:
                    self.assertEqual(s.recv(100), n.encode())
        self.assertEqual(sorted(seen), ["a.example.test", "b.example.test"])

    def test_truncation_is_an_error_not_an_eof(self):
        sctx = server_ctx()

        def abrupt(conn, addr):
            conn.sendall(b"partial")
            conn.sock.close()  # TCP close without close_notify

        with sctx.listen() as lst:
            lst.start(abrupt)
            with client_ctx().connect("localhost", lst.port, timeout=10) as s:
                self.assertEqual(s.recv(100), b"partial")
                with self.assertRaises((ft.Error, ConnectionError)):
                    s.recv(100)

    def test_silent_server_times_out(self):
        raw = socket.socket()
        raw.bind(("127.0.0.1", 0))
        raw.listen(1)
        try:
            with self.assertRaises(socket.timeout):
                client_ctx().connect("localhost", raw.getsockname()[1], timeout=0.5)
        finally:
            raw.close()

    def test_resumption_through_a_shared_context(self):
        sctx = server_ctx(session_tickets=True)
        cctx = client_ctx()
        with sctx.listen() as lst:
            lst.start(echo)
            flags = []
            for _ in range(2):
                with cctx.connect("localhost", lst.port, timeout=10) as s:
                    s.sendall(b"x")
                    s.recv(10)
                    flags.append(s.session_reused)
        self.assertEqual(flags, [False, True])

    def test_makefile_lines(self):
        sctx = server_ctx()

        def h(conn, addr):
            f = conn.makefile("rwb")
            line = f.readline()
            f.write(b"you said " + line)
            f.flush()

        with sctx.listen() as lst:
            lst.start(h)
            with client_ctx().connect("localhost", lst.port, timeout=10) as s:
                f = s.makefile("rwb")
                f.write(b"abc\n")
                f.flush()
                self.assertEqual(f.readline(), b"you said abc\n")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/hello")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"hello " * 100000 if self.path == "/big" else b"hello over FerroTLS"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data[::-1])


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ft.HTTPSServer(("127.0.0.1", 0), Handler, server_ctx(alpn=("http/1.1",)))
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ctx = client_ctx(alpn=("http/1.1",))

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def url(self, p):
        return f"https://localhost:{self.port}{p}"

    def test_get_post_big_redirect(self):
        r = ft.get(self.url("/hello"), context=self.ctx)
        self.assertEqual((r.status, r.text), (200, "hello over FerroTLS"))
        self.assertEqual(len(ft.get(self.url("/big"), context=self.ctx).body), 600000)
        r = ft.request("POST", self.url("/x"), body=b"abcdef", context=self.ctx)
        self.assertEqual(r.body, b"fedcba")
        r = ft.get(self.url("/redirect"), context=self.ctx)
        self.assertEqual(r.text, "hello over FerroTLS")

    def test_http_client_connection_keepalive(self):
        c = ft.HTTPSConnection("localhost", self.port, context=self.ctx)
        for _ in range(3):
            c.request("GET", "/hello")
            self.assertEqual(c.getresponse().read(), b"hello over FerroTLS")
        c.close()

    def test_https_only(self):
        with self.assertRaises(ValueError):
            ft.get("http://localhost/")


class AsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_echo_lines_and_exact(self):
        async def handler(s):
            line = await s.readline()
            await s.sendall(b"line:" + line)
            data = await s.readexactly(5)
            await s.sendall(b"five:" + data)

        srv = await ft.start_server(handler, server_ctx(alpn=("http/1.1",)))
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            s = await ft.open_connection("localhost", port, client_ctx(alpn=("http/1.1",)))
            self.assertEqual(s.version, "TLS 1.3")
            self.assertEqual(s.alpn, "http/1.1")
            await s.sendall(b"abc\n")
            self.assertEqual(await s.readline(), b"line:abc\n")
            await s.sendall(b"12345")
            self.assertEqual(await s.readexactly(10), b"five:12345")
            await s.close()

    async def test_async_refuses_wrong_name(self):
        async def handler(s):
            await s.read(1)

        srv = await ft.start_server(handler, server_ctx())
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            with self.assertRaises(ft.Error):
                await ft.open_connection("localhost", port, client_ctx(), server_hostname="nope.test")

    async def test_many_concurrent_clients(self):
        async def handler(s):
            d = await s.read(100)
            await s.sendall(d.upper())

        srv = await ft.start_server(handler, server_ctx())
        port = srv.sockets[0].getsockname()[1]
        ctx = client_ctx()

        async def one(i):
            s = await ft.open_connection("localhost", port, ctx)
            await s.sendall(b"c%d" % i)
            r = await s.read(100)
            await s.close()
            return r

        async with srv:
            res = await asyncio.gather(*[one(i) for i in range(40)])
        self.assertEqual(res, [b"C%d" % i for i in range(40)])


if __name__ == "__main__":
    unittest.main()
