"""Tests for the FerroTLS Python binding. Needs FERROTLS_TEST_PKI (a directory with ca.pem, cert.pem, key.pem for name ferro.test;
scripts/test_python_binding.sh makes it) and the library (FERROTLS_LIB or target/release)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ferrotls as ft  # noqa: E402

PKI = os.environ.get("FERROTLS_TEST_PKI")


def rd(n):
    with open(os.path.join(PKI, n), "rb") as f:
        return f.read()


def pump(a, b, rounds=16):
    for _ in range(rounds):
        moved = False
        for src, dst in ((a, b), (b, a)):
            out = src.take_output()
            if out:
                dst.feed(out)
                dst.advance()
                moved = True
        if not moved:
            break


@unittest.skipUnless(PKI, "FERROTLS_TEST_PKI not set")
class Tests(unittest.TestCase):
    def pair(self, name="ferro.test", tickets=False):
        roots = ft.Roots()
        self.assertEqual(roots.add_pem(rd("ca.pem")), 1)
        cc = ft.ClientConfig(roots)
        cc.set_alpn("h2", "http/1.1")
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.set_alpn("http/1.1")
        if tickets:
            sc.enable_session_tickets()
        c = ft.Session.client(cc, name)
        s = ft.Session.server(sc)
        c.advance()
        return c, s

    def test_version(self):
        self.assertEqual(ft.abi_version(), 1)
        self.assertTrue(ft.version())

    def test_handshake_data_alpn_close(self):
        c, s = self.pair()
        pump(c, s)
        self.assertFalse(c.handshaking)
        self.assertFalse(s.handshaking)
        self.assertEqual(c.protocol, "TLS 1.3")
        self.assertEqual(c.alpn, b"http/1.1")
        self.assertGreaterEqual(c.peer_certificate_count, 1)
        c.write(b"hello from python")
        pump(c, s)
        data, st = s.read()
        self.assertEqual((data, st), (b"hello from python", ft.OK))
        s.write(b"and back")
        pump(s, c)
        self.assertEqual(c.read()[0], b"and back")
        self.assertEqual(c.read()[1], ft.WANT_INPUT)
        self.assertEqual(c.export_keying_material("EXPERIMENTAL python", 32), s.export_keying_material("EXPERIMENTAL python", 32))
        c.close_notify()
        pump(c, s)
        self.assertEqual(s.read()[1], ft.CLEAN_EOF)

    def test_wrong_server_name_is_refused(self):
        c, s = self.pair(name="other.example")
        with self.assertRaises(ft.Error) as cm:
            pump(c, s)
        self.assertLess(cm.exception.status, 0)

    def test_truncation_is_not_a_clean_end(self):
        c, s = self.pair()
        pump(c, s)
        c.write(b"x")
        pump(c, s)
        s.read()
        s.feed_eof()
        try:
            s.advance()
            data, st = s.read()
            self.fail(f"truncation looked clean: {data!r} {st}")
        except ft.Error:
            pass

    def test_resumption_with_tickets(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        cc = ft.ClientConfig(roots)
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.enable_session_tickets()
        for want in (False, True):
            c = ft.Session.client(cc, "ferro.test")
            s = ft.Session.server(sc)
            c.advance()
            pump(c, s)
            c.write(b"x")
            pump(c, s)
            s.write(b"y")
            pump(s, c)
            c.read()
            self.assertEqual(c.resumed, want)

    def test_errors_carry_text_and_status(self):
        with self.assertRaises(ft.Error) as cm:
            ft.ServerConfig(b"not pem", b"not pem")
        self.assertLess(cm.exception.status, 0)
        self.assertTrue(cm.exception.message)

    def test_frozen_configuration(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        cc = ft.ClientConfig(roots)
        ft.Session.client(cc, "ferro.test")
        with self.assertRaises(ft.Error):
            cc.tls13_only()

    def _mtls(self, resolver=None, add_identity=False):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        cc = ft.ClientConfig(roots)
        if resolver is not None:
            cc.set_cert_resolver(resolver)
        if add_identity:
            cc.add_identity(rd("cert.pem"), rd("key.pem"))
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.set_client_auth(roots, optional=False)
        c = ft.Session.client(cc, "ferro.test")
        s = ft.Session.server(sc)
        c.advance()
        try:
            pump(c, s)
        except ft.Error:
            return cc, c, s, False
        return cc, c, s, not s.handshaking

    def test_client_cert_resolver_returns_identity(self):
        ident = ft.Identity(rd("cert.pem"), rd("key.pem"))
        seen = []

        def resolver(sigs, auths):
            seen.append((len(sigs), len(auths)))
            return ident

        cc, c, s, ok = self._mtls(resolver)
        self.assertTrue(ok)
        self.assertEqual(len(seen), 1)
        self.assertGreater(seen[0][0], 0)
        self.assertGreaterEqual(s.peer_certificate_count, 1)
        self.assertIsNone(cc.resolver_error)

    def test_client_cert_resolver_none_and_exception_send_no_certificate(self):
        def boom(sigs, auths):
            raise RuntimeError("resolver bug")

        for resolver in (lambda sigs, auths: None, boom):
            cc, c, s, ok = self._mtls(resolver)
            self.assertFalse(ok, "a required client certificate that is not sent must fail the handshake")
        self.assertIsInstance(cc.resolver_error, RuntimeError)

    def test_add_identity_and_bad_identity(self):
        cc, c, s, ok = self._mtls(add_identity=True)
        self.assertTrue(ok)
        with self.assertRaises(ft.Error):
            ft.Identity(rd("cert.pem"), b"not a key")

    def test_server_session_cache_resumes_and_checks_arguments(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        cc = ft.ClientConfig(roots)
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.enable_session_cache(16, single_use=True, lifetime_secs=600)
        for want in (False, True):
            c = ft.Session.client(cc, "ferro.test")
            s = ft.Session.server(sc)
            c.advance()
            pump(c, s)
            c.write(b"x")
            pump(c, s)
            s.write(b"y")
            pump(s, c)
            c.read()
            self.assertEqual(c.resumed, want)
        with self.assertRaises(ft.Error):
            ft.ServerConfig(rd("cert.pem"), rd("key.pem")).enable_session_cache(0)

    def test_post_handshake_client_auth_over_tcp(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.set_client_auth_post_handshake(roots)
        cc = ft.ClientConfig(roots)
        cc.set_identity(rd("cert.pem"), rd("key.pem"))
        c, s = ft.Session.client(cc, "ferro.test"), ft.Session.server(sc)
        c.advance()
        pump(c, s)
        self.assertEqual(s.post_auth_state, "none")
        self.assertEqual(s.peer_certificate_count, 0)
        self.assertIsNone(c.post_auth_state)
        with self.assertRaises(ft.Error) as cm:
            c.request_client_auth()
        self.assertEqual(cm.exception.status, -1)
        s.request_client_auth()
        self.assertEqual(s.post_auth_state, "requested")
        pump(c, s)
        self.assertEqual(s.post_auth_state, "authenticated")
        self.assertGreaterEqual(s.peer_certificate_count, 1)
        # a client with no identity never offers the extension
        c2, s2 = ft.Session.client(ft.ClientConfig(roots), "ferro.test"), ft.Session.server(sc)
        c2.advance()
        pump(c2, s2)
        with self.assertRaises(ft.Error) as cm:
            s2.request_client_auth()
        self.assertEqual(cm.exception.status, -6)

    def test_ticket_replay_protection_and_cookie_arguments(self):
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        with self.assertRaises(ft.Error):
            sc.enable_ticket_replay_protection(0)
        sc2 = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc2.enable_session_tickets()
        sc2.enable_ticket_replay_protection(64)
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        cc = ft.ClientConfig(roots)
        for want in (False, True):
            c, s = ft.Session.client(cc, "ferro.test"), ft.Session.server(sc2)
            c.advance()
            pump(c, s)
            pump(s, c)
            self.assertEqual(c.resumed, want)
        for secret, life in ((b"short", 60), (b"s" * 32, 0)):
            with self.assertRaises(ft.Error):
                ft.ServerConfig(rd("cert.pem"), rd("key.pem")).enable_retry_cookies(secret, life)

    def test_retry_cookies_stateless_front_end(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.enable_retry_cookies(b"k" * 32, 60, always=True)
        cc = ft.ClientConfig(roots)
        c = ft.Session.client(cc, "ferro.test")
        c.advance()
        ch1 = c.take_output()
        hrr = sc.stateless_hello_retry(ch1)
        self.assertIsNotNone(hrr)
        c.feed(hrr)
        c.advance()
        s = ft.Session.server(sc)  # a NEW session: nothing was kept
        s.feed(c.take_output())
        s.advance()
        pump(c, s)
        self.assertFalse(c.handshaking)
        self.assertFalse(s.handshaking)
        # no cookies configured: the front-end never retries
        plain = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        c3 = ft.Session.client(ft.ClientConfig(roots), "ferro.test")
        c3.advance()
        self.assertIsNone(plain.stateless_hello_retry(c3.take_output()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
