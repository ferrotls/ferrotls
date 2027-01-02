"""Tests for the DTLS part of the Python binding (written in Step 71). Same environment as test_ferrotls.py (FERROTLS_TEST_PKI, library)."""
import hashlib
import os
import ssl
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ferrotls as ft  # noqa: E402

PKI = os.environ.get("FERROTLS_TEST_PKI")


def rd(n):
    with open(os.path.join(PKI, n), "rb") as f:
        return f.read()


class Net:
    """Moves datagrams between a client session and a listener/session, with a manual clock."""

    def __init__(self, version, copts=None, sopts=None, ccfg=None, scfg=None, early=None):
        if ccfg is None:
            roots = ft.Roots()
            roots.add_pem(rd("ca.pem"))
            ccfg = ft.ClientConfig(roots)
        self.now = 1000
        self.listener = ft.DtlsListener(scfg or ft.ServerConfig(rd("cert.pem"), rd("key.pem")), sopts, self.now)
        if early is not None:
            self.client = ft.DtlsSession.client_early(ccfg, "ferro.test", early, copts, self.now)
        else:
            self.client = ft.DtlsSession.client(ccfg, "ferro.test", version, copts, self.now)
        self.server = None
        self.pump()

    def pump(self):
        for _ in range(60):
            moved = False
            for d in self.client.transmit_all():
                moved = True
                if self.server is None:
                    kind, v = self.listener.accept(b"peer-1", d, self.now)
                    if kind == "reply":
                        self.client.handle_datagram(v, self.now)
                    elif kind == "session":
                        self.server = v
                else:
                    self.server.handle_datagram(d, self.now)
            if self.server is not None:
                for d in self.server.transmit_all():
                    moved = True
                    self.client.handle_datagram(d, self.now)
            if not moved:
                return
        raise AssertionError("did not settle")


@unittest.skipUnless(PKI, "FERROTLS_TEST_PKI not set")
class DtlsTests(unittest.TestCase):
    def test_both_versions_data_export_close(self):
        for version, text in ((13, "DTLS 1.3"), (12, "DTLS 1.2")):
            n = Net(version)
            self.assertFalse(n.client.handshaking)
            self.assertFalse(n.server.handshaking)
            self.assertEqual((n.client.protocol, n.server.protocol), (text, text))
            self.assertTrue(n.client.peer_certificates and n.client.peer_certificates[0])
            n.client.write(b"ping")
            n.pump()
            self.assertEqual(n.server.read(), (b"ping", ft.OK))
            n.server.write(b"pong")
            n.pump()
            self.assertEqual(n.client.read(), (b"pong", ft.OK))
            self.assertEqual(n.client.read(), (b"", ft.WANT_INPUT))
            self.assertEqual(n.client.export_keying_material("EXPERIMENTAL-py", 32), n.server.export_keying_material("EXPERIMENTAL-py", 32))
            n.client.close_notify()
            n.pump()
            self.assertEqual(n.server.read(), (b"", ft.CLEAN_EOF))

    def test_key_update_is_dtls13_only(self):
        n = Net(13)
        n.client.key_update(request_peer=True)
        n.pump()
        n.client.write(b"after")
        n.pump()
        self.assertEqual(n.server.read()[0], b"after")
        n12 = Net(12)
        with self.assertRaises(ft.Error) as cm:
            n12.client.key_update()
        self.assertEqual(cm.exception.status, -6)

    def test_post_handshake_client_auth_in_dtls13(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))

        def pair(version, identity):
            cc = ft.ClientConfig(roots)
            if identity:
                cc.set_identity(rd("cert.pem"), rd("key.pem"))
            sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
            sc.set_client_auth_post_handshake(roots)
            return Net(version, ccfg=cc, scfg=sc)

        n = pair(13, True)
        self.assertEqual(n.server.post_auth_state, "none")
        self.assertIsNone(n.client.post_auth_state)
        self.assertEqual(n.server.peer_certificates, [])
        n.server.request_client_auth()
        self.assertEqual(n.server.post_auth_state, "requested")
        n.pump()
        self.assertEqual(n.server.post_auth_state, "authenticated")
        self.assertEqual(len(n.server.peer_certificates), 1)
        n.client.write(b"after")
        n.pump()
        self.assertEqual(n.server.read()[0], b"after")
        n = pair(13, False)  # a client with no identity does not offer it
        with self.assertRaises(ft.Error) as cm:
            n.server.request_client_auth()
        self.assertEqual(cm.exception.status, -6)
        n = pair(12, True)  # DTLS 1.2 asks in the handshake and has no such request
        self.assertEqual(len(n.server.peer_certificates), 1)
        with self.assertRaises(ft.Error):
            n.server.request_client_auth()

    def test_external_psk_modes_and_certificate_less_endpoints(self):
        psk = bytes(range(32))
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))

        def pair(sc, cc, version=13):
            return Net(version, ccfg=cc, scfg=sc)

        for mode in ("dhe", "ke_only"):
            sc = ft.ServerConfig.psk_only()
            sc.add_external_psk(b"dev-1", psk, mode=mode)
            cc = ft.ClientConfig.psk_only()
            cc.set_external_psk(b"dev-1", psk, mode=mode)
            n = pair(sc, cc)
            self.assertTrue(n.client.used_external_psk)
            self.assertEqual(n.client.psk_ke, mode == "ke_only")
            self.assertEqual(n.server.psk_ke, mode == "ke_only")
            self.assertEqual(n.server.psk_identity, b"dev-1")
            self.assertIsNone(n.client.psk_identity)
            n.client.write(b"hi")
            n.pump()
            self.assertEqual(n.server.read()[0], b"hi")
        # a server with a certificate and a client that has the key: no certificate is exchanged either
        sc = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        sc.add_external_psk(b"dev-1", psk)
        cc = ft.ClientConfig(roots)
        cc.set_external_psk(b"dev-1", psk)
        self.assertTrue(pair(sc, cc).client.used_external_psk)
        # unknown identity: the certificate handshake
        cc = ft.ClientConfig(roots)
        cc.set_external_psk(b"other", psk)
        n = pair(sc, cc)
        self.assertFalse(n.client.used_external_psk)
        self.assertIsNone(n.server.psk_identity)
        # arguments
        with self.assertRaises(ft.Error):
            ft.ClientConfig(roots).set_external_psk(b"id", b"short")
        with self.assertRaises(ValueError):
            ft.ClientConfig(roots).set_external_psk(b"id", psk, mode="bogus")

    def test_srtp(self):
        o = ft.DtlsOptions(srtp_profiles=[7, 1], srtp_required=True)
        n = Net(13, o, o)
        self.assertEqual((n.client.srtp_profile, n.server.srtp_profile), (7, 7))
        a, b = n.client.srtp_keys(), n.server.srtp_keys()
        self.assertEqual(len(a.client_write_key), 16)
        self.assertEqual(len(a.client_write_salt), 12)
        self.assertEqual((a.client_write_key, a.server_write_key, a.client_write_salt, a.server_write_salt),
                         (b.client_write_key, b.server_write_key, b.client_write_salt, b.server_write_salt))
        self.assertNotIn(a.client_write_key.hex(), repr(a))
        self.assertIsNone(Net(12).client.srtp_keys())

    def test_timer_and_timeout(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        c = ft.DtlsSession.client(ft.ClientConfig(roots), "ferro.test", 13, None, 5000)
        self.assertEqual(len(c.transmit_all()), 1)
        self.assertIsNone(c.poll_transmit())
        dl = c.poll_timeout(5000)
        self.assertTrue(5001 <= dl <= 6000, dl)
        with self.assertRaises(ft.Error) as cm:
            now = 5000
            for _ in range(30):
                now = c.poll_timeout(now)
                c.handle_timeout(now)
                c.transmit_all()
        self.assertEqual(cm.exception.status, -13)

    def test_errors_and_garbage(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        cfg = ft.ClientConfig(roots)
        with self.assertRaises(ft.Error) as cm:
            ft.DtlsSession.client(cfg, "ferro.test", 11)
        self.assertEqual(cm.exception.status, -1)
        listener = ft.DtlsListener(ft.ServerConfig(rd("cert.pem"), rd("key.pem")))
        self.assertEqual(listener.accept(b"x", b"\0" * 80), ("drop", None))
        n = Net(13)
        with self.assertRaises(ft.Error) as cm:
            n.client.write(b"x" * 4000)
        self.assertEqual(cm.exception.status, -14)

    def test_fingerprint_pinning_without_trust_roots(self):
        pem = rd("cert.pem").decode()
        begin = pem.index("-----BEGIN CERTIFICATE-----")
        end = pem.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")
        der = ssl.PEM_cert_to_DER_cert(pem[begin:end])
        fp = "sha-256 " + ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
        n = Net(13, ft.DtlsOptions(peer_fingerprint=fp), None, ft.ClientConfig.for_pinned_peers())
        self.assertFalse(n.client.handshaking)
        bad = "sha-256 " + ":".join(["00"] * 32)
        with self.assertRaises(ft.Error) as cm:
            Net(13, ft.DtlsOptions(peer_fingerprint=bad), None, ft.ClientConfig.for_pinned_peers())
        self.assertEqual(cm.exception.status, -4)

    def test_wrong_name_is_a_certificate_error(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        listener = ft.DtlsListener(ft.ServerConfig(rd("cert.pem"), rd("key.pem")))
        c = ft.DtlsSession.client(ft.ClientConfig(roots), "other.example", 13)
        server = None
        with self.assertRaises(ft.Error) as cm:
            for _ in range(20):
                for d in c.transmit_all():
                    if server is None:
                        kind, v = listener.accept(b"p", d)
                        if kind == "reply":
                            c.handle_datagram(v)
                        elif kind == "session":
                            server = v
                    else:
                        server.handle_datagram(d)
                if server:
                    for d in server.transmit_all():
                        c.handle_datagram(d)
        self.assertEqual(cm.exception.status, -4)


class Resumption(unittest.TestCase):
    def test_dtls13_resumes_from_a_ticket_and_dtls12_does_not(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        ccfg = ft.ClientConfig(roots)
        scfg = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        scfg.enable_session_tickets()
        first = Net(13, ccfg=ccfg, scfg=scfg)
        self.assertEqual((first.client.resumed, first.server.resumed), (False, False))
        second = Net(13, ccfg=ccfg, scfg=scfg)
        self.assertEqual((second.client.resumed, second.server.resumed), (True, True))
        self.assertEqual(second.client.protocol, "DTLS 1.3")
        old = Net(12, ccfg=ccfg, scfg=scfg)
        self.assertEqual((old.client.resumed, old.server.resumed), (False, False))


    def test_dtls13_zero_rtt_rides_on_the_client_hello_after_a_first_connection(self):
        roots = ft.Roots()
        roots.add_pem(rd("ca.pem"))
        ccfg = ft.ClientConfig(roots)
        scfg = ft.ServerConfig(rd("cert.pem"), rd("key.pem"))
        scfg.enable_session_tickets()
        scfg.enable_early_data(4096)
        first = Net(13, ccfg=ccfg, scfg=scfg, early=b"GET /once")
        self.assertFalse(first.client.early_data_offered)  # no ticket yet
        self.assertIsNone(first.server.read_early())
        first.server.write(b"hi")
        first.pump()
        second = Net(13, ccfg=ccfg, scfg=scfg, early=b"GET /once")
        self.assertTrue(second.client.early_data_offered)
        self.assertTrue(second.client.resumed)
        self.assertEqual((second.client.early_data_accepted, second.server.early_data_accepted), (True, True))
        self.assertEqual(second.server.read_early(), b"GET /once")
        self.assertIsNone(second.server.read_early())
        # DTLS 1.2 never has early data
        old = Net(12, ccfg=ccfg, scfg=scfg)
        self.assertFalse(old.client.early_data_offered)
        self.assertIsNone(old.client.early_data_accepted)
        self.assertIsNone(old.server.read_early())


@unittest.skipUnless(PKI, "FERROTLS_TEST_PKI not set")
class RecordPadding(unittest.TestCase):
    def datagram_len(self, version, cid, block, n):
        o = ft.DtlsOptions(connection_id=4 if cid else None, record_padding=block)
        net = Net(version, o, o)
        net.client.write(b"x" * n)
        d = net.client.poll_transmit()
        net.server.handle_datagram(d)
        self.assertEqual(net.server.read(), (b"x" * n, ft.OK))
        return len(d)

    def test_records_grow_to_whole_blocks_in_dtls13_and_in_dtls12_with_a_connection_id(self):
        for version, cid in ((13, False), (13, True), (12, True)):
            a = self.datagram_len(version, cid, 0, 10)
            self.assertEqual(self.datagram_len(version, cid, 64, 10), a + 64 - 11)
            self.assertEqual(self.datagram_len(version, cid, 64, 100), a + 64 - 11 + 64)
        self.assertEqual(self.datagram_len(12, False, 64, 10), self.datagram_len(12, False, 0, 10))


@unittest.skipUnless(PKI, "FERROTLS_TEST_PKI not set")
class RandomPadding(unittest.TestCase):
    def test_lengths_vary_within_the_bound_and_data_survives(self):
        o = ft.DtlsOptions(record_padding_random=30)
        net = Net(13, o, o)
        lens = set()
        for _ in range(60):
            net.client.write(b"x" * 20)
            d = net.client.poll_transmit()
            net.server.handle_datagram(d)
            self.assertEqual(net.server.read(), (b"x" * 20, ft.OK))
            lens.add(len(d))
        self.assertGreaterEqual(len(lens), 8)
        self.assertLessEqual(max(lens) - min(lens), 30)


@unittest.skipUnless(PKI, "FERROTLS_TEST_PKI not set")
class ConnectionIds(unittest.TestCase):
    def test_negotiated_routed_and_absent_for_dtls12(self):
        n = Net(13, ft.DtlsOptions(connection_id=4), ft.DtlsOptions(connection_id=8))
        c_in, s_in = n.client.connection_id, n.server.connection_id
        self.assertEqual((len(c_in), len(s_in)), (4, 8))
        self.assertEqual((n.client.peer_connection_id, n.server.peer_connection_id), (s_in, c_in))
        n.client.write(b"via id")
        d = n.client.poll_transmit()
        self.assertEqual(ft.datagram_connection_id(d, 8), s_in)
        self.assertIsNone(ft.datagram_connection_id(d, 0))
        n.server.handle_datagram(d, n.now)
        self.assertEqual(n.server.read()[0], b"via id")
        self.assertIsNone(Net(13).client.connection_id)
        old = Net(12, ft.DtlsOptions(connection_id=4), ft.DtlsOptions(connection_id=8))
        self.assertEqual((len(old.client.connection_id), len(old.server.connection_id)), (4, 8))  # DTLS 1.2 too (tls12_cid)
        with self.assertRaises(ft.Error):
            Net(13, ft.DtlsOptions(connection_id=33))

    def test_updates_issue_switch_and_answer_requests(self):
        n = Net(13, ft.DtlsOptions(connection_id=4), ft.DtlsOptions(connection_id=8))
        self.assertEqual(len(n.client.connection_ids), 1)
        n.client.provide_connection_ids(2, immediate=False)
        n.pump()
        self.assertEqual((n.server.spare_connection_ids, n.client.retired_connection_ids), (2, 0))
        ids = n.client.connection_ids
        self.assertEqual((len(ids), ids[0]), (3, n.client.connection_id))
        self.assertTrue(n.server.use_next_connection_id())
        self.assertEqual(n.server.spare_connection_ids, 1)
        n.server.write(b"on the new id")
        d = n.server.poll_transmit()
        self.assertEqual(ft.datagram_connection_id(d, 4), ids[1])
        n.client.handle_datagram(d, n.now)
        self.assertEqual(n.client.read()[0], b"on the new id")
        n.server.request_connection_ids(2)
        n.pump()
        self.assertEqual(n.server.spare_connection_ids, 3)
        old = Net(12, ft.DtlsOptions(connection_id=4), ft.DtlsOptions(connection_id=8))
        with self.assertRaises(ft.Error):
            old.client.provide_connection_ids(1, immediate=True)
        self.assertFalse(old.client.use_next_connection_id())
        with self.assertRaises(ft.Error):
            n.client.request_connection_ids(0)

    def test_version_zero_offers_both_and_the_listener_picks_1_3(self):
        n = Net(0, ft.DtlsOptions(connection_id=4), ft.DtlsOptions(connection_id=8))
        self.assertEqual((n.client.protocol, n.server.protocol), ("DTLS 1.3", "DTLS 1.3"))
        self.assertEqual((len(n.client.connection_id), len(n.server.connection_id)), (4, 8))
        with self.assertRaises(ft.Error):
            Net(14)


if __name__ == "__main__":
    unittest.main()
