"""Python binding: local certificate authority, server certificate callback (SNI), delegated-credential entry points. Needs only the library."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ferrotls as ft  # noqa: E402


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


class Tests(unittest.TestCase):
    def setUp(self):
        self.ca = ft.CertificateAuthority("python binding CA", 30, permitted=["example.test", "10.0.0.0/8"])
        self.roots = ft.Roots()
        self.assertEqual(self.roots.add_pem(self.ca.cert_pem()), 1)

    def server(self, resolver):
        c, k = self.ca.issue_leaf("fallback.example.test")
        sc = ft.ServerConfig(c, k)
        sc.set_alpn("http/1.1")
        sc.set_cert_resolver(resolver)
        return sc

    def connect(self, sc, name, roots=None):
        cc = ft.ClientConfig(roots or self.roots)
        cc.set_alpn("h2", "http/1.1")
        c = ft.Session.client(cc, name)
        s = ft.Session.server(sc)
        c.advance()
        pump(c, s)
        return c, s

    def test_authority_and_leaf(self):
        again = ft.CertificateAuthority.from_pem(self.ca.cert_pem(), self.ca.key_pem())
        cert, key = again.issue_leaf(["www.example.test", "10.1.2.3"], days=2)
        self.assertTrue(cert.startswith(b"-----BEGIN CERTIFICATE-----"))
        self.assertTrue(key.startswith(b"-----BEGIN PRIVATE KEY-----"))
        with self.assertRaises(ft.Error):
            self.ca.issue_leaf("bad name")
        with self.assertRaises(ft.Error):
            ft.CertificateAuthority("x", 1, permitted=["10.0.0.0/99"])
        with self.assertRaises(ft.Error):
            ft.CertificateAuthority.from_pem(cert, key)  # a leaf is not an authority

    def test_the_name_picks_the_identity(self):
        ids, seen = {}, []
        for n in ("a.example.test", "b.example.test"):
            c, k = self.ca.issue_leaf(n)
            ids[n] = ft.ServerIdentity(c, k)

        def resolver(name, alpn):
            seen.append((name, alpn))
            return ids.get(name)

        sc = self.server(resolver)
        c, s = self.connect(sc, "a.example.test")
        self.assertFalse(c.handshaking or s.handshaking)
        self.assertEqual(s.server_name, "a.example.test")
        self.assertEqual(c.alpn, b"http/1.1")
        self.assertEqual(seen[0], ("a.example.test", [b"h2", b"http/1.1"]))
        c, s = self.connect(sc, "b.example.test")
        self.assertEqual(s.server_name, "b.example.test")
        self.assertFalse(c.handshaking)

    def test_unknown_name_is_refused_by_the_client_and_an_exception_is_contained(self):
        sc = self.server(lambda name, alpn: None)  # no opinion: the fallback certificate (another name) is served
        with self.assertRaises(ft.Error):
            self.connect(sc, "c.example.test")

        def boom(name, alpn):
            raise RuntimeError("resolver failed")

        sc2 = self.server(boom)
        with self.assertRaises(ft.Error):
            self.connect(sc2, "x.example.test")
        self.assertIsInstance(sc2.resolver_error, RuntimeError)

    def test_a_client_that_trusts_another_authority_refuses(self):
        other = ft.CertificateAuthority("other CA", 30)
        roots = ft.Roots()
        roots.add_pem(other.cert_pem())
        c, k = self.ca.issue_leaf("a.example.test")
        ident = ft.ServerIdentity(c, k)
        with self.assertRaises(ft.Error):
            self.connect(self.server(lambda n, a: ident), "a.example.test", roots=roots)

    def test_delegated_credential_entry_points(self):
        cc = ft.ClientConfig(self.roots)
        cc.offer_delegated_credentials()
        cert, key = self.ca.issue_leaf("a.example.test")
        with self.assertRaises(ft.Error):  # an ordinary certificate carries no DelegationUsage extension
            ft.issue_delegated_credential(cert, key, 3600)
        sc = ft.ServerConfig(cert, key)
        with self.assertRaises(ft.Error):
            sc.set_delegated_credential(b"junk", key)
        c = ft.Session.client(cc, "a.example.test")
        self.assertFalse(c.delegated_credential)


if __name__ == "__main__":
    unittest.main(verbosity=2)
