"""FerroTLS Python binding (ctypes over the C ABI, include/ferrotls.h). Sans-IO: you move bytes between a Session and your socket.
DTLS (RFC 6347 / 9147) is in DtlsListener / DtlsSession: datagrams in and out, with a millisecond clock you pass in (default: time.monotonic).

Status: Implemented; Test-verified on Linux x86-64 (tests/test_ferrotls.py, scripts/test_python_binding.sh). Not Security-reviewed.
Certificate verification cannot be turned off through this API. One object, one thread at a time.
"""
import ctypes as C
import os
import sys
import time

__all__ = ["Error", "Roots", "Identity", "ClientConfig", "ServerConfig", "Session", "abi_version", "version",
           "WANT_INPUT", "CLEAN_EOF", "OK", "DtlsOptions", "DtlsListener", "DtlsSession", "SrtpKeys",
           "ServerIdentity", "CertificateAuthority", "ClientContext", "ServerContext", "TLSSocket", "TLSListener", "AsyncStream", "open_connection",
           "start_server", "HTTPSConnection", "HTTPSServer", "request", "get", "Response"]

OK, WANT_INPUT, CLEAN_EOF, NONE, REPLY = 0, 1, 2, 3, 4
_NAMES = {-1: "ARGUMENT", -2: "STATE", -3: "CONFIG", -4: "CERTIFICATE", -5: "PEER_MISBEHAVED", -6: "PEER_INCOMPATIBLE",
          -7: "ALERT_RECEIVED", -8: "IO", -9: "BUFFER_TOO_SMALL", -10: "ECH_REJECTED", -11: "PANIC", -12: "OTHER", -13: "TIMEOUT", -14: "TOO_LARGE"}


def _load():
    env = os.environ.get("FERROTLS_LIB")
    cands = [env] if env else []
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    ext = {"win32": "ferrotls.dll", "darwin": "libferrotls.dylib"}.get(sys.platform, "libferrotls.so")
    cands += [os.path.join(root, "target", "release", ext), ext]
    last = None
    for c in cands:
        try:
            return C.CDLL(c)
        except OSError as e:
            last = e
    raise OSError(f"cannot load the FerroTLS library (set FERROTLS_LIB to the path of {ext}): {last}")


_L = _load()
_u8p = C.POINTER(C.c_uint8)
_sz = C.c_size_t
_szp = C.POINTER(C.c_size_t)
_vp = C.c_void_p


def _sig(name, res, *args):
    f = getattr(_L, name)
    f.restype = res
    f.argtypes = list(args)
    return f


_abi = _sig("ferrotls_abi_version", C.c_uint32)
_ver = _sig("ferrotls_version", C.c_char_p)
_last = _sig("ferrotls_last_error_message", C.c_int, _u8p, _sz, _szp)
_roots_new = _sig("ferrotls_roots_new", C.c_int, C.POINTER(_vp))
_roots_add = _sig("ferrotls_roots_add_pem", C.c_int, _vp, C.c_char_p, _sz, _szp, _szp)
_roots_sys = _sig("ferrotls_roots_from_system", C.c_int, C.POINTER(_vp))
_roots_free = _sig("ferrotls_roots_free", None, _vp)
_cc_psk = _sig("ferrotls_client_config_set_external_psk_ke", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz, C.c_int, C.c_int)
_cc_pskonly = _sig("ferrotls_client_config_new_psk_only", C.c_int, C.POINTER(_vp))
_sc_psk = _sig("ferrotls_server_config_add_external_psk_ke", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz, C.c_int, C.c_int)
_sc_pskonly = _sig("ferrotls_server_config_new_psk_only", C.c_int, C.POINTER(_vp))
_d_usedpsk = _sig("ferrotls_dtls_used_external_psk", C.c_int, _vp)
_d_pskke = _sig("ferrotls_dtls_psk_ke", C.c_int, _vp)
_d_pskid = _sig("ferrotls_dtls_psk_identity", C.c_int, _vp, _u8p, _sz, _szp)
_PSK_MODES = {"dhe": 0, "dhe_or_ke": 1, "ke_only": 2}


def _psk_args(identity, secret, sha384, mode):
    if mode not in _PSK_MODES:
        raise ValueError("mode must be 'dhe', 'dhe_or_ke' or 'ke_only'")
    i, s = bytes(identity), bytes(secret)
    return i, len(i), s, len(s), 1 if sha384 else 0, _PSK_MODES[mode]


_cc_new = _sig("ferrotls_client_config_new", C.c_int, _vp, C.POINTER(_vp))
_cc_alpn = _sig("ferrotls_client_config_set_alpn", C.c_int, _vp, C.POINTER(_u8p), _szp, _sz)
_cc_13 = _sig("ferrotls_client_config_set_tls13_only", C.c_int, _vp)
_cc_id = _sig("ferrotls_client_config_set_identity_pem", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz)
_cc_addid = _sig("ferrotls_client_config_add_identity_pem", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz)
_CERT_CB = C.CFUNCTYPE(_vp, _vp, C.POINTER(C.c_uint16), _sz, C.POINTER(_u8p), _szp, _sz)
_cc_resolver = _sig("ferrotls_client_config_set_cert_resolver", C.c_int, _vp, _CERT_CB, _vp)
_id_new = _sig("ferrotls_identity_from_pem", C.c_int, C.c_char_p, _sz, C.c_char_p, _sz, C.POINTER(_vp))
_id_free = _sig("ferrotls_identity_free", None, _vp)
_cc_free = _sig("ferrotls_client_config_free", None, _vp)
_SCERT_CB = C.CFUNCTYPE(_vp, _vp, C.c_char_p, C.POINTER(_u8p), _szp, _sz)
_sc_resolver = _sig("ferrotls_server_config_set_cert_resolver", C.c_int, _vp, _SCERT_CB, _vp)
_sid_new = _sig("ferrotls_server_identity_from_pem", C.c_int, C.c_char_p, _sz, C.c_char_p, _sz, C.POINTER(_vp))
_sid_free = _sig("ferrotls_server_identity_free", None, _vp)
_s_sname = _sig("ferrotls_session_server_name", C.c_int, _vp, _u8p, _sz, _szp)
_ca_new = _sig("ferrotls_ca_create", C.c_int, C.c_char_p, C.c_uint32, C.POINTER(C.c_char_p), _sz, C.POINTER(_vp))
_ca_load = _sig("ferrotls_ca_from_pem", C.c_int, C.c_char_p, _sz, C.c_char_p, _sz, C.POINTER(_vp))
_ca_cert = _sig("ferrotls_ca_cert_pem", C.c_int, _vp, _u8p, _sz, _szp)
_ca_key = _sig("ferrotls_ca_key_pem", C.c_int, _vp, _u8p, _sz, _szp)
_ca_leaf = _sig("ferrotls_ca_issue_leaf", C.c_int, _vp, C.POINTER(C.c_char_p), _sz, C.c_uint32, _u8p, _sz, _szp, _u8p, _sz, _szp)
_ca_free = _sig("ferrotls_ca_free", None, _vp)
_cc_dc = _sig("ferrotls_client_config_offer_delegated_credentials", C.c_int, _vp)
_sc_dc = _sig("ferrotls_server_config_set_delegated_credential", C.c_int, C.c_void_p, C.c_char_p, _sz, C.c_char_p, _sz)
_dc_issue = _sig("ferrotls_delegated_credential_issue", C.c_int, C.c_char_p, _sz, C.c_char_p, _sz, C.c_uint32, _u8p, _sz, _szp, _u8p, _sz, _szp)
_s_dc = _sig("ferrotls_session_delegated_credential", C.c_int, _vp)
_sc_new = _sig("ferrotls_server_config_new", C.c_int, C.c_char_p, _sz, C.c_char_p, _sz, C.POINTER(_vp))
_sc_alpn = _sig("ferrotls_server_config_set_alpn", C.c_int, _vp, C.POINTER(_u8p), _szp, _sz)
_sc_13 = _sig("ferrotls_server_config_set_tls13_only", C.c_int, _vp)
_sc_tix = _sig("ferrotls_server_config_enable_session_tickets", C.c_int, _vp, C.c_uint32)
_sc_early = _sig("ferrotls_server_config_enable_early_data", C.c_int, _vp, C.c_uint32)
_sc_cache = _sig("ferrotls_server_config_enable_session_cache", C.c_int, _vp, _sz, C.c_int, C.c_uint32)
_sc_replay = _sig("ferrotls_server_config_enable_ticket_replay_protection", C.c_int, _vp, _sz)
_sc_cookies = _sig("ferrotls_server_config_enable_retry_cookies", C.c_int, _vp, C.c_char_p, _sz, C.c_uint32, C.c_int)
_sc_stateless = _sig("ferrotls_server_config_stateless_hello_retry", C.c_int, _vp, C.c_char_p, _sz, _u8p, _sz, _szp)
_s_rca = _sig("ferrotls_session_request_client_auth", C.c_int, _vp)
_s_pas = _sig("ferrotls_session_post_auth_state", C.c_int, _vp)
_sc_auth = _sig("ferrotls_server_config_set_client_auth", C.c_int, _vp, _vp, C.c_int)
_sc_free = _sig("ferrotls_server_config_free", None, _vp)
_cs_new = _sig("ferrotls_client_session_new", C.c_int, _vp, C.c_char_p, C.POINTER(_vp))
_ss_new = _sig("ferrotls_server_session_new", C.c_int, _vp, C.POINTER(_vp))
_s_free = _sig("ferrotls_session_free", None, _vp)
_s_feed = _sig("ferrotls_session_feed", C.c_int, _vp, C.c_char_p, _sz)
_s_eof = _sig("ferrotls_session_feed_eof", C.c_int, _vp)
_s_adv = _sig("ferrotls_session_advance", C.c_int, _vp)
_s_outlen = _sig("ferrotls_session_output_len", _sz, _vp)
_s_take = _sig("ferrotls_session_take_output", C.c_int, _vp, _u8p, _sz, _szp)
_s_read = _sig("ferrotls_session_read", C.c_int, _vp, _u8p, _sz, _szp)
_s_write = _sig("ferrotls_session_write", C.c_int, _vp, C.c_char_p, _sz)
_s_close = _sig("ferrotls_session_close", C.c_int, _vp)
_s_hs = _sig("ferrotls_session_is_handshaking", C.c_int, _vp)
_s_alpn = _sig("ferrotls_session_alpn", C.c_int, _vp, _u8p, _sz, _szp)
_s_proto = _sig("ferrotls_session_protocol", C.c_char_p, _vp)
_s_ncerts = _sig("ferrotls_session_peer_certificate_count", _sz, _vp)
_s_resumed = _sig("ferrotls_session_resumed", C.c_int, _vp)
_s_export = _sig("ferrotls_session_export_keying_material", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz, _u8p, _sz)


class Error(Exception):
    def __init__(self, status, message):
        super().__init__(f"ferrotls: {message} ({_NAMES.get(status, status)})")
        self.status = status
        self.message = message


def _message():
    need = _sz(0)
    _last(None, 0, C.byref(need))
    if need.value == 0:
        return ""
    buf = (C.c_uint8 * need.value)()
    _last(buf, need.value, C.byref(need))
    return bytes(buf[: need.value]).decode("utf-8", "replace")


def _check(st):
    if st < 0:
        raise Error(st, _message())
    return st


def _sized(fn, *lead):
    """Calls fn(*lead, buf, cap, &needed) with the (buf, cap, needed) protocol and returns the bytes."""
    need = _sz(0)
    st = fn(*lead, None, 0, C.byref(need))
    if st not in (0, -9):
        _check(st)
    if need.value == 0:
        return b""
    buf = (C.c_uint8 * need.value)()
    _check(fn(*lead, buf, need.value, C.byref(need)))
    return bytes(buf[: need.value])


def _protos(protos):
    bs = [p.encode() if isinstance(p, str) else bytes(p) for p in protos]
    keep = [(C.c_uint8 * max(len(b), 1)).from_buffer_copy(b or b"\0") for b in bs]
    ptrs = (_u8p * len(bs))(*[C.cast(k, _u8p) for k in keep])
    lens = (_sz * len(bs))(*[len(b) for b in bs])
    return keep, ptrs, lens, len(bs)


def abi_version():
    return _abi()


def version():
    return _ver().decode()


class _Handle:
    _free = None

    def __init__(self, h):
        self._h = h

    def close(self):
        if self._h:
            type(self)._free(self._h)
            self._h = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class Roots(_Handle):
    _free = staticmethod(_roots_free)

    def __init__(self):
        h = _vp()
        _check(_roots_new(C.byref(h)))
        super().__init__(h)

    @classmethod
    def from_system(cls):
        h = _vp()
        _check(_roots_sys(C.byref(h)))
        r = cls.__new__(cls)
        _Handle.__init__(r, h)
        return r

    def add_pem(self, pem):
        added, skipped = _sz(0), _sz(0)
        _check(_roots_add(self._h, bytes(pem), len(pem), C.byref(added), C.byref(skipped)))
        return added.value


class Identity(_Handle):
    """A client certificate chain and private key (PEM), checked when loaded. Keep it alive while a resolver may return it."""
    _free = staticmethod(_id_free)

    def __init__(self, cert_pem, key_pem):
        h = _vp()
        _check(_id_new(bytes(cert_pem), len(cert_pem), bytes(key_pem), len(key_pem), C.byref(h)))
        super().__init__(h)


class ServerIdentity(_Handle):
    """A server certificate chain and private key (PEM), checked when loaded; for `ServerConfig.set_cert_resolver`. The library keeps its own
    reference to an identity the resolver returns, but keep your object alive while you still hand it out."""
    _free = staticmethod(_sid_free)

    def __init__(self, cert_pem, key_pem):
        h = _vp()
        _check(_sid_new(bytes(cert_pem), len(cert_pem), bytes(key_pem), len(key_pem), C.byref(h)))
        super().__init__(h)


class CertificateAuthority(_Handle):
    """A local P-256 certificate authority that signs TLS server certificates. Holds the private key: keep it secret.
    `permitted` limits the names it may vouch for (critical nameConstraints): DNS names ("example.com" covers everything below it)
    and address ranges ("10.0.0.0/8")."""
    _free = staticmethod(_ca_free)

    def __init__(self, common_name, days=365, permitted=()):
        h = _vp()
        ps = [p.encode() for p in permitted]
        arr = (C.c_char_p * max(len(ps), 1))(*ps)
        _check(_ca_new(common_name.encode(), days, arr, len(ps), C.byref(h)))
        super().__init__(h)

    @classmethod
    def from_pem(cls, cert_pem, key_pem):
        h = _vp()
        _check(_ca_load(bytes(cert_pem), len(cert_pem), bytes(key_pem), len(key_pem), C.byref(h)))
        obj = cls.__new__(cls)
        _Handle.__init__(obj, h)
        return obj

    def cert_pem(self):
        """The authority certificate: what clients trust."""
        return _sized(_ca_cert, self._h)

    def key_pem(self):
        """The authority private key (PKCS#8 PEM). Secret."""
        return _sized(_ca_key, self._h)

    def issue_leaf(self, names, days=3):
        """A server certificate for DNS names / IP literals; returns (cert_pem, key_pem). The validity must end inside the authority's."""
        if isinstance(names, str):
            names = [names]
        ns = [n.encode() for n in names]
        arr = (C.c_char_p * max(len(ns), 1))(*ns)
        cl, kl = _sz(0), _sz(0)
        st = _ca_leaf(self._h, arr, len(ns), days, None, 0, C.byref(cl), None, 0, C.byref(kl))
        if st != -9:
            _check(st)
        cb, kb = (C.c_uint8 * cl.value)(), (C.c_uint8 * kl.value)()
        _check(_ca_leaf(self._h, arr, len(ns), days, cb, cl.value, C.byref(cl), kb, kl.value, C.byref(kl)))
        return bytes(cb[: cl.value]), bytes(kb[: kl.value])


def issue_delegated_credential(cert_pem, cert_key_pem, valid_secs):
    """RFC 9345: for a certificate carrying the DelegationUsage extension, returns (credential, delegated_key_pem). valid_secs: at most 7 days."""
    cl, kl = _sz(0), _sz(0)
    st = _dc_issue(bytes(cert_pem), len(cert_pem), bytes(cert_key_pem), len(cert_key_pem), valid_secs, None, 0, C.byref(cl), None, 0, C.byref(kl))
    if st != -9:
        _check(st)
    cb, kb = (C.c_uint8 * cl.value)(), (C.c_uint8 * kl.value)()
    _check(_dc_issue(bytes(cert_pem), len(cert_pem), bytes(cert_key_pem), len(cert_key_pem), valid_secs, cb, cl.value, C.byref(cl), kb, kl.value, C.byref(kl)))
    return bytes(cb[: cl.value]), bytes(kb[: kl.value])


class ClientConfig(_Handle):
    _free = staticmethod(_cc_free)

    def __init__(self, roots):
        h = _vp()
        _check(_cc_new(roots._h, C.byref(h)))
        super().__init__(h)

    @classmethod
    def psk_only(cls):
        """A client with no trust roots, for a server reached by a pre-shared key only (see set_external_psk)."""
        h = _vp()
        _check(_cc_pskonly(C.byref(h)))
        obj = cls.__new__(cls)
        _Handle.__init__(obj, h)
        return obj

    def set_external_psk(self, identity, secret, sha384=False, mode="dhe"):
        """DTLS 1.3 external pre-shared key (secret of at least 16 bytes). mode: 'dhe' (psk_dhe_ke), 'dhe_or_ke' (offer both) or 'ke_only'
        (psk_ke: no key exchange, NO forward secrecy). With "dhe" or "dhe_or_ke" a server that does not take it runs the certificate handshake; with "ke_only" the hello names no groups, so the handshake just fails."""
        _check(_cc_psk(self._h, *_psk_args(identity, secret, sha384, mode)))

    def set_alpn(self, *protos):
        keep, p, l, n = _protos(protos)
        _check(_cc_alpn(self._h, p, l, n))

    def tls13_only(self):
        _check(_cc_13(self._h))

    def offer_delegated_credentials(self):
        """TLS 1.3: tell servers this client accepts a delegated credential (RFC 9345)."""
        _check(_cc_dc(self._h))

    def set_identity(self, cert_pem, key_pem):
        _check(_cc_id(self._h, bytes(cert_pem), len(cert_pem), bytes(key_pem), len(key_pem)))

    def add_identity(self, cert_pem, key_pem):
        """One more client identity; with several, the library picks by the server's signature schemes and CA hint."""
        _check(_cc_addid(self._h, bytes(cert_pem), len(cert_pem), bytes(key_pem), len(key_pem)))

    def set_cert_resolver(self, resolver):
        """`resolver(sig_algs, authorities)` -> Identity or None. `sig_algs` is a list of signature scheme codes the server accepts,
        `authorities` a list of DER-encoded CA names (may be empty). None means: send no certificate (final). It runs during a handshake,
        possibly on any thread that drives a session of this configuration: keep it quick and thread-safe. The Identity it returns
        must stay alive while the config is in use. An exception inside the resolver is swallowed and counts as None (no certificate
        is sent: it never sends a different one); it is stored in `self.resolver_error`."""
        self.resolver_error = None

        def cb(_user, sigs, n_sig, auths, lens, n_auth):
            try:
                ident = resolver([sigs[i] for i in range(n_sig)], [bytes(auths[i][:lens[i]]) for i in range(n_auth)])
                return None if ident is None else ident._h.value
            except Exception as e:  # never let an exception cross into the library
                self.resolver_error = e
                return None

        c_cb = _CERT_CB(cb)
        _check(_cc_resolver(self._h, c_cb, None))
        self._resolver_cb = c_cb  # the C side keeps only the function pointer: the object must outlive the config

class ServerConfig(_Handle):
    _free = staticmethod(_sc_free)

    def __init__(self, cert_pem, key_pem):
        h = _vp()
        _check(_sc_new(bytes(cert_pem), len(cert_pem), bytes(key_pem), len(key_pem), C.byref(h)))
        super().__init__(h)

    @classmethod
    def psk_only(cls):
        """A server with NO certificate: only clients that prove a PSK added with add_external_psk are served (DTLS 1.3)."""
        h = _vp()
        _check(_sc_pskonly(C.byref(h)))
        obj = cls.__new__(cls)
        _Handle.__init__(obj, h)
        return obj

    def add_external_psk(self, identity, secret, sha384=False, mode="dhe"):
        """Accept an external PSK (once per identity). mode 'dhe_or_ke' / 'ke_only' also accepts psk_ke (no forward secrecy) from a client that
        offers nothing better."""
        _check(_sc_psk(self._h, *_psk_args(identity, secret, sha384, mode)))

    def set_alpn(self, *protos):
        keep, p, l, n = _protos(protos)
        _check(_sc_alpn(self._h, p, l, n))

    def tls13_only(self):
        _check(_sc_13(self._h))

    def enable_session_tickets(self, lifetime_secs=0):
        _check(_sc_tix(self._h, lifetime_secs))

    def enable_early_data(self, max_size):
        """Accept up to `max_size` bytes of 0-RTT data per resumed connection (needs session tickets). 0-RTT data is REPLAYABLE."""
        _check(_sc_early(self._h, max_size))

    def enable_session_cache(self, capacity, single_use=False, lifetime_secs=0):
        """Server-side session cache: bounded (1..10,000,000), this process only; `single_use` makes TLS 1.3 tickets redeemable once."""
        _check(_sc_cache(self._h, capacity, 1 if single_use else 0, lifetime_secs))

    def set_cert_resolver(self, resolver):
        """`resolver(server_name, alpn)` -> ServerIdentity or None. `server_name` is the lower-case SNI name or None (no name, or an IP literal),
        `alpn` the list of protocols the client offered. None means "no opinion": the certificate of this config is served. Runs during the
        handshake, possibly on any thread that drives a session of this config: quick and thread-safe, build identities once and reuse them.
        An exception inside it is stored in `self.resolver_error` and counts as None."""
        self.resolver_error = None

        def cb(_user, name, alpn, lens, n):
            try:
                ident = resolver(name.decode() if name else None, [bytes(alpn[i][:lens[i]]) for i in range(n)])
                return None if ident is None else ident._h.value
            except Exception as e:
                self.resolver_error = e
                return None

        c_cb = _SCERT_CB(cb)
        _check(_sc_resolver(self._h, c_cb, None))
        self._resolver_cb = c_cb

    def set_delegated_credential(self, cred, key_pem):
        """Serve a delegated credential (from `issue_delegated_credential`) to TLS 1.3 clients that offered the extension."""
        _check(_sc_dc(self._h, bytes(cred), len(cred), bytes(key_pem), len(key_pem)))

    def set_client_auth(self, roots, optional=False):
        _check(_sc_auth(self._h, roots._h, 1 if optional else 0))

    def set_client_auth_post_handshake(self, roots):
        """TLS 1.3 and DTLS 1.3: ask nothing in the handshake; the application asks later with `Session.request_client_auth()` /
        `DtlsSession.request_client_auth()`. A client that cannot do it (TLS 1.2, no post_handshake_auth extension) is asked in the handshake, as optional client auth."""
        _check(_sc_auth(self._h, roots._h, 2))

    def enable_ticket_replay_protection(self, capacity):
        """Single-use TLS 1.3 sealed tickets (call `enable_session_tickets` first): a ticket redeemed once gets a full handshake the second time.
        In-memory, per process, bounded to `capacity` (1..10,000,000), fails closed when full. TLS 1.2 tickets stay reusable."""
        _check(_sc_replay(self._h, capacity))

    def enable_retry_cookies(self, secret, lifetime_secs, always=False):
        """TLS 1.3 HelloRetryRequest cookies: `secret` >= 16 bytes, `lifetime_secs` >= 1; `always` forces a cookie-only round. Not bound to the
        client address; not used with ECH. A failed call leaves this configuration unusable (as every failed edit)."""
        s = bytes(secret)
        _check(_sc_cookies(self._h, s, len(s), lifetime_secs, 1 if always else 0))

    def stateless_hello_retry(self, first_flight):
        """Stateless front-end for the cookies: returns the bytes to send back (a HelloRetryRequest record, plus a ChangeCipherSpec record when needed;
        forget `first_flight`, keep no state, give the client's NEXT flight to a new `Session.server(self)`), or None when the flight belongs to a
        session as usual. Freezes the configuration."""
        d = bytes(first_flight)
        out = (C.c_uint8 * 1024)()
        n = _sz(0)
        r = _check(_sc_stateless(self._h, d, len(d), out, 1024, C.byref(n)))
        return bytes(out[:n.value]) if r == 1 else None


class Session(_Handle):
    """A TLS session. `read()` returns (data, status): status OK, WANT_INPUT or CLEAN_EOF."""
    _free = staticmethod(_s_free)

    @classmethod
    def client(cls, cfg, server_name):
        h = _vp()
        _check(_cs_new(cfg._h, server_name.encode(), C.byref(h)))
        return cls(h)

    @classmethod
    def server(cls, cfg):
        h = _vp()
        _check(_ss_new(cfg._h, C.byref(h)))
        return cls(h)

    def feed(self, data):
        _check(_s_feed(self._h, bytes(data), len(data)))

    def feed_eof(self):
        _check(_s_eof(self._h))

    def advance(self):
        """Runs the handshake / decryption. After an error the alert to send is still available from take_output()."""
        return _check(_s_adv(self._h))

    def take_output(self):
        n = _s_outlen(self._h)
        if n == 0:
            return b""
        buf = (C.c_uint8 * n)()
        w = _sz(0)
        _check(_s_take(self._h, buf, n, C.byref(w)))
        return bytes(buf[: w.value])

    def write(self, data):
        _check(_s_write(self._h, bytes(data), len(data)))

    def read(self, cap=16384):
        buf = (C.c_uint8 * cap)()
        n = _sz(0)
        st = _check(_s_read(self._h, buf, cap, C.byref(n)))
        return bytes(buf[: n.value]), st

    def close_notify(self):
        _check(_s_close(self._h))

    @property
    def handshaking(self):
        return _s_hs(self._h) != 0

    @property
    def protocol(self):
        p = _s_proto(self._h)
        return p.decode() if p else None

    @property
    def alpn(self):
        return _sized(_s_alpn, self._h) or None

    @property
    def server_name(self):
        """On a server session: the SNI name the client asked for, or None."""
        return _sized(_s_sname, self._h).decode() or None

    @property
    def delegated_credential(self):
        """True when a delegated credential signed the server's CertificateVerify."""
        return _s_dc(self._h) == 1

    @property
    def peer_certificate_count(self):
        return _s_ncerts(self._h)

    @property
    def resumed(self):
        return _s_resumed(self._h) == 1

    def request_client_auth(self):
        """TLS 1.3 server: ask the client for a certificate after the handshake (server config `set_client_auth_post_handshake`). Send the output, keep
        feeding; the answer is handled by `advance()`. Raises Error(STATE) before the handshake ends or while a request is open,
        Error(PEER_INCOMPATIBLE) when the client did not offer post_handshake_auth (or on 1.2), Error(ARGUMENT) on a client."""
        _check(_s_rca(self._h))

    @property
    def post_auth_state(self):
        """Server: 'none', 'requested', 'authenticated' or 'declined'; None on a client."""
        return {0: "none", 1: "requested", 2: "authenticated", 3: "declined"}.get(_s_pas(self._h))

    def export_keying_material(self, label, length, context=None):
        lab = label.encode() if isinstance(label, str) else bytes(label)
        out = (C.c_uint8 * length)()
        _check(_s_export(self._h, lab, len(lab), context, len(context) if context is not None else 0, out, length))
        return bytes(out)


# ---------------------------------------------------------------------------------------------------- DTLS (written in Step 71)


class _Opts(C.Structure):
    _fields_ = [("srtp_profiles", C.POINTER(C.c_uint16)), ("srtp_count", _sz), ("srtp_required", C.c_int), ("peer_fingerprint", C.c_char_p),
                ("connection_id_enabled", C.c_int), ("connection_id_len", _sz), ("record_padding", _sz), ("record_padding_random", _sz)]


class _SrtpKeys(C.Structure):
    _fields_ = [("profile", C.c_uint16), ("key_len", C.c_uint8), ("salt_len", C.c_uint8), ("client_key", C.c_uint8 * 32),
                ("server_key", C.c_uint8 * 32), ("client_salt", C.c_uint8 * 14), ("server_salt", C.c_uint8 * 14)]


_cc_pinned = _sig("ferrotls_client_config_new_for_pinned_peers", C.c_int, C.POINTER(_vp))
_d_client = _sig("ferrotls_dtls_client_new", C.c_int, _vp, C.c_char_p, C.c_int, C.POINTER(_Opts), C.c_uint64, C.POINTER(_vp))
_d_client_early = _sig("ferrotls_dtls_client_new_early", C.c_int, _vp, C.c_char_p, C.POINTER(_Opts), _u8p, _sz, C.c_uint64, C.POINTER(_vp))
_d_early_off = _sig("ferrotls_dtls_early_data_offered", C.c_int, _vp)
_d_early_acc = _sig("ferrotls_dtls_early_data_accepted", C.c_int, _vp)
_d_read_early = _sig("ferrotls_dtls_read_early", C.c_int, _vp, _u8p, _sz, _szp)
_d_free = _sig("ferrotls_dtls_free", None, _vp)
_dl_new = _sig("ferrotls_dtls_listener_new", C.c_int, _vp, C.POINTER(_Opts), C.c_uint64, C.POINTER(_vp))
_dl_free = _sig("ferrotls_dtls_listener_free", None, _vp)
_dl_accept = _sig("ferrotls_dtls_listener_accept", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz, C.c_uint64, _u8p, _sz, _szp, C.POINTER(_vp))
_d_handle = _sig("ferrotls_dtls_handle_datagram", C.c_int, _vp, C.c_char_p, _sz, C.c_uint64)
_d_timeout = _sig("ferrotls_dtls_handle_timeout", C.c_int, _vp, C.c_uint64)
_d_tx = _sig("ferrotls_dtls_poll_transmit", C.c_int, _vp, _u8p, _sz, _szp)
_d_deadline = _sig("ferrotls_dtls_poll_timeout", C.c_int, _vp, C.c_uint64, C.POINTER(C.c_uint64))
_d_write = _sig("ferrotls_dtls_write", C.c_int, _vp, C.c_char_p, _sz)
_d_read = _sig("ferrotls_dtls_read", C.c_int, _vp, _u8p, _sz, _szp)
_d_close = _sig("ferrotls_dtls_close", C.c_int, _vp)
_d_ku = _sig("ferrotls_dtls_key_update", C.c_int, _vp, C.c_int)
_d_rca = _sig("ferrotls_dtls_request_client_auth", C.c_int, _vp)
_d_pas = _sig("ferrotls_dtls_post_auth_state", C.c_int, _vp)
_d_hs = _sig("ferrotls_dtls_is_handshaking", C.c_int, _vp)
_d_alert = _sig("ferrotls_dtls_peer_alert", C.c_int, _vp)
_d_proto = _sig("ferrotls_dtls_protocol", C.c_char_p, _vp)
_d_resumed = _sig("ferrotls_dtls_resumed", C.c_int, _vp)
_d_cid = _sig("ferrotls_dtls_connection_id", C.c_int, _vp, _u8p, _sz, _szp)
_d_pcid = _sig("ferrotls_dtls_peer_connection_id", C.c_int, _vp, _u8p, _sz, _szp)
_d_reqcid = _sig("ferrotls_dtls_request_connection_ids", C.c_int, _vp, C.c_int)
_d_provcid = _sig("ferrotls_dtls_provide_connection_ids", C.c_int, _vp, _sz, C.c_int)
_d_sparecid = _sig("ferrotls_dtls_spare_connection_ids", _sz, _vp)
_d_nextcid = _sig("ferrotls_dtls_use_next_connection_id", C.c_int, _vp)
_d_retcid = _sig("ferrotls_dtls_retired_connection_ids", _sz, _vp)
_d_ncid = _sig("ferrotls_dtls_connection_id_count", _sz, _vp)
_d_cidat = _sig("ferrotls_dtls_connection_id_at", C.c_int, _vp, _sz, _u8p, _sz, _szp)
_d_dcid = _sig("ferrotls_dtls_datagram_connection_id", C.c_int, _u8p, _sz, _sz, _u8p, _sz, _szp)
_d_alpn = _sig("ferrotls_dtls_alpn", C.c_int, _vp, _u8p, _sz, _szp)
_d_ncerts = _sig("ferrotls_dtls_peer_certificate_count", _sz, _vp)
_d_cert = _sig("ferrotls_dtls_peer_certificate", C.c_int, _vp, _sz, _u8p, _sz, _szp)
_d_export = _sig("ferrotls_dtls_export_keying_material", C.c_int, _vp, C.c_char_p, _sz, C.c_char_p, _sz, _u8p, _sz)
_d_srtp_profile = _sig("ferrotls_dtls_srtp_profile", C.c_int, _vp)
_d_srtp_keys = _sig("ferrotls_dtls_srtp_keys", C.c_int, _vp, C.POINTER(_SrtpKeys))
_srtp_wipe = _sig("ferrotls_srtp_keys_wipe", None, C.POINTER(_SrtpKeys))


def _now(now_ms):
    return int(time.monotonic() * 1000) if now_ms is None else int(now_ms)


def _client_config_pinned(cls):
    """A client configuration with no trust roots, only for DTLS sessions that pin the server by fingerprint
    (DtlsOptions(peer_fingerprint=...)). Anything else rejects every server."""
    h = _vp()
    _check(_cc_pinned(C.byref(h)))
    obj = cls.__new__(cls)
    _Handle.__init__(obj, h)
    return obj


ClientConfig.for_pinned_peers = classmethod(_client_config_pinned)


def _cid(fn, *lead):
    """fn(*lead, buf, cap, &needed) where status 3 (NONE) means "no such ID" and an empty ID is b""."""
    need = _sz(0)
    buf = (C.c_uint8 * 64)()
    st = fn(*lead, buf, 64, C.byref(need))
    if st == NONE:
        return None
    _check(st)
    return bytes(buf[: need.value])


def datagram_connection_id(datagram, cid_len):
    """The connection ID of a DTLS datagram for a session whose IDs are `cid_len` bytes (what a server routes by), or None."""
    d = (C.c_uint8 * max(len(datagram), 1)).from_buffer_copy(bytes(datagram) or b"\0")
    return _cid(_d_dcid, d, len(datagram), cid_len)


class DtlsOptions:
    """srtp_profiles: RFC 5764/7714 numbers (1, 2, 7, 8), most preferred first. peer_fingerprint: "sha-256 AA:BB:.." -
    accept exactly that certificate and examine no chain (on a listener this also requires a client certificate).
    connection_id: None (not used) or the length 0..32 of the DTLS connection ID (RFC 9146) to ask the peer to put in records to us
    (0 = "send yours, I need none").
    record_padding: 0 (none) or a block size: pad every application record we send to a multiple of it (DTLS 1.3, and DTLS 1.2 with a connection ID).
    record_padding_random: add 0..this many random padding bytes to every application record on top of that."""

    def __init__(self, srtp_profiles=(), srtp_required=False, peer_fingerprint=None, connection_id=None, record_padding=0, record_padding_random=0):
        self.record_padding_random = record_padding_random
        self.record_padding = record_padding
        self.srtp_profiles = list(srtp_profiles)
        self.srtp_required = srtp_required
        self.peer_fingerprint = peer_fingerprint
        self.connection_id = connection_id

    def _c(self):
        prof = (C.c_uint16 * max(len(self.srtp_profiles), 1))(*self.srtp_profiles)
        fp = self.peer_fingerprint.encode() if self.peer_fingerprint else None
        o = _Opts(C.cast(prof, C.POINTER(C.c_uint16)), len(self.srtp_profiles), 1 if self.srtp_required else 0, fp,
                  0 if self.connection_id is None else 1, self.connection_id or 0, self.record_padding, self.record_padding_random)
        return o, (prof, fp)  # the second item keeps the buffers alive during the call


def _opts_arg(options):
    if options is None:
        return None, None
    o, keep = options._c()
    return C.byref(o), (o, keep)


class SrtpKeys:
    """RFC 5764 section 4.2 keying material. Treat as secret."""

    def __init__(self, k):
        self.profile = k.profile
        kl, sl = k.key_len, k.salt_len
        self.client_write_key = bytes(k.client_key[:kl])
        self.server_write_key = bytes(k.server_key[:kl])
        self.client_write_salt = bytes(k.client_salt[:sl])
        self.server_write_salt = bytes(k.server_salt[:sl])

    def __repr__(self):
        return f"SrtpKeys(profile={self.profile}, ..)"  # never prints key material


class DtlsSession(_Handle):
    """A DTLS session (client from `DtlsSession.client`, server from `DtlsListener.accept`). One datagram per call, both ways."""
    _free = staticmethod(_d_free)

    @classmethod
    def client(cls, cfg, server_name, version=13, options=None, now_ms=None):
        """`version` is 12, 13, or 0 for ONE ClientHello that offers both (the server decides; `protocol` tells the result). There is no retry-after-failure fallback (it would be a downgrade lever)."""
        h = _vp()
        arg, keep = _opts_arg(options)
        _check(_d_client(cfg._h, server_name.encode(), version, arg, _now(now_ms), C.byref(h)))
        return cls(h)

    @classmethod
    def client_early(cls, cfg, server_name, early, options=None, now_ms=None):
        """A DTLS 1.3 client that sends `early` as 0-RTT data with its ClientHello when a ticket from an earlier connection (same ClientConfig)
        allows it. REPLAYABLE: use it only for requests that are safe to repeat. Check `early_data_offered` / `early_data_accepted`;
        when the server did not take it, send it again with `write`."""
        h = _vp()
        arg, keep = _opts_arg(options)
        data = bytes(early)
        buf = (C.c_uint8 * max(len(data), 1)).from_buffer_copy(data or b"\0")
        _check(_d_client_early(cfg._h, server_name.encode(), arg, buf, len(data), _now(now_ms), C.byref(h)))
        return cls(h)

    @property
    def early_data_offered(self):
        """Client: True when early data went out with the ClientHello."""
        return _d_early_off(self._h) == 1

    @property
    def early_data_accepted(self):
        """Client: True/False once the server answered, None before. Server: True when this connection accepted early data."""
        v = _d_early_acc(self._h)
        return None if v < 0 else v == 1

    def read_early(self):
        """Server: the next 0-RTT datagram, or None. REPLAYABLE data."""
        cap = 2048
        while True:
            buf = (C.c_uint8 * cap)()
            n = _sz(0)
            st = _d_read_early(self._h, buf, cap, C.byref(n))
            if st == -9:
                cap = n.value
                continue
            if st == WANT_INPUT:
                return None
            _check(st)
            return bytes(buf[: n.value])

    def handle_datagram(self, data, now_ms=None):
        _check(_d_handle(self._h, bytes(data), len(data), _now(now_ms)))

    def handle_timeout(self, now_ms=None):
        """Call when `poll_timeout()` has passed: retransmits, or raises Error(TIMEOUT) after the last retry."""
        _check(_d_timeout(self._h, _now(now_ms)))

    def poll_transmit(self):
        """The next datagram to send, or None."""
        cap = 2048
        while True:
            buf = (C.c_uint8 * cap)()
            n = _sz(0)
            st = _d_tx(self._h, buf, cap, C.byref(n))
            if st == NONE:
                return None
            if st == -9:
                cap = n.value
                continue
            _check(st)
            return bytes(buf[: n.value])

    def transmit_all(self):
        out = []
        while True:
            d = self.poll_transmit()
            if d is None:
                return out
            out.append(d)

    def poll_timeout(self, now_ms=None):
        """The deadline (same unit as now_ms) for `handle_timeout`, or None when no timer is running."""
        now = _now(now_ms)
        dl = C.c_uint64(0)
        st = _check(_d_deadline(self._h, now, C.byref(dl)))
        return None if st == NONE else dl.value

    def write(self, data):
        _check(_d_write(self._h, bytes(data), len(data)))

    def read(self):
        """(datagram, status): status OK, WANT_INPUT (nothing waiting) or CLEAN_EOF (the peer sent close_notify)."""
        cap = 2048
        while True:
            buf = (C.c_uint8 * cap)()
            n = _sz(0)
            st = _d_read(self._h, buf, cap, C.byref(n))
            if st == -9:
                cap = n.value
                continue
            _check(st)
            return bytes(buf[: n.value]), st

    def close_notify(self):
        _check(_d_close(self._h))

    def request_client_auth(self):
        """DTLS 1.3 server: ask the client for a certificate after the handshake. Raises Error(PEER_INCOMPATIBLE) when the client did not offer it (or on 1.2), Error(OTHER) while a KeyUpdate or an earlier request is open."""
        _check(_d_rca(self._h))

    @property
    def post_auth_state(self):
        """Server: 'none', 'requested', 'authenticated' or 'declined'; None on a client."""
        return {0: "none", 1: "requested", 2: "authenticated", 3: "declined"}.get(_d_pas(self._h))

    def key_update(self, request_peer=False):
        """DTLS 1.3 only (raises Error(PEER_INCOMPATIBLE) on 1.2); raises Error(OTHER) while a flight or an earlier KeyUpdate is still being delivered."""
        _check(_d_ku(self._h, 1 if request_peer else 0))

    @property
    def handshaking(self):
        return _d_hs(self._h) != 0

    @property
    def peer_alert(self):
        a = _d_alert(self._h)
        return None if a < 0 else a

    @property
    def resumed(self):
        """True when the handshake resumed an earlier session from a ticket (DTLS 1.3)."""
        return bool(_d_resumed(self._h))

    @property
    def used_external_psk(self):
        """Client: True when the server took our external PSK (no certificates were exchanged)."""
        return bool(_d_usedpsk(self._h))

    @property
    def psk_ke(self):
        """True when the PSK was taken in psk_ke mode: no key exchange, no forward secrecy."""
        return bool(_d_pskke(self._h))

    @property
    def psk_identity(self):
        """Server: the identity of the PSK that authenticated the client, or None."""
        return _cid(_d_pskid, self._h)

    @property
    def protocol(self):
        p = _d_proto(self._h)
        return p.decode() if p else None

    @property
    def alpn(self):
        return _sized(_d_alpn, self._h) or None

    @property
    def connection_id(self):
        """The connection ID the peer puts in records to us (route datagrams by it), or None when none was negotiated."""
        return _cid(_d_cid, self._h)

    @property
    def peer_connection_id(self):
        """The connection ID we put in the records we send, or None."""
        return _cid(_d_pcid, self._h)

    def request_connection_ids(self, num):
        """DTLS 1.3 only (Error(PEER_INCOMPATIBLE) on 1.2): ask the peer for 1..255 more IDs of ours to send with; it answers by itself."""
        _check(_d_reqcid(self._h, num))

    def provide_connection_ids(self, count, immediate=False):
        """DTLS 1.3 only: give the peer 1..8 new IDs to send to us with; immediate=True makes it switch to the first at once."""
        _check(_d_provcid(self._h, count, 1 if immediate else 0))

    @property
    def spare_connection_ids(self):
        """How many spare IDs the peer gave us that are not used yet."""
        return _d_sparecid(self._h)

    def use_next_connection_id(self):
        """Switch the ID we send with to the next spare (do it when sending from a new address). True when switched."""
        return _d_nextcid(self._h) == 1

    @property
    def retired_connection_ids(self):
        """How many of the IDs we issued were retired (the peer moved on to a later one and left it quiet for 30 s)."""
        return _d_retcid(self._h)

    @property
    def connection_ids(self):
        """Every ID of ours accepted in incoming records (the first is connection_id)."""
        return [_cid(_d_cidat, self._h, i) for i in range(_d_ncid(self._h))]

    @property
    def peer_certificates(self):
        return [_sized(_d_cert, self._h, i) for i in range(_d_ncerts(self._h))]

    def export_keying_material(self, label, length, context=None):
        lab = label.encode() if isinstance(label, str) else bytes(label)
        out = (C.c_uint8 * length)()
        _check(_d_export(self._h, lab, len(lab), context, len(context) if context is not None else 0, out, length))
        return bytes(out)

    @property
    def srtp_profile(self):
        return _d_srtp_profile(self._h) or None

    def srtp_keys(self):
        k = _SrtpKeys()
        try:
            st = _check(_d_srtp_keys(self._h, C.byref(k)))
            return None if st == NONE else SrtpKeys(k)
        finally:
            _srtp_wipe(C.byref(k))


class DtlsListener(_Handle):
    """Serves DTLS 1.2 and 1.3 clients. The first hello of each peer is answered statelessly (cookie bound to `peer`)."""
    _free = staticmethod(_dl_free)

    def __init__(self, cfg, options=None, now_ms=None):
        h = _vp()
        arg, keep = _opts_arg(options)
        _check(_dl_new(cfg._h, arg, _now(now_ms), C.byref(h)))
        super().__init__(h)

    def accept(self, peer, datagram, now_ms=None):
        """For a datagram from a peer without a session. Returns ("session", DtlsSession) (it consumed the datagram; route this peer's
        later datagrams to it), ("reply", bytes) (send back to the peer) or ("drop", None)."""
        cap = 2048
        peer = bytes(peer)
        while True:
            reply = (C.c_uint8 * cap)()
            rl = _sz(0)
            out = _vp()
            st = _dl_accept(self._h, peer, len(peer), bytes(datagram), len(datagram), _now(now_ms), reply, cap, C.byref(rl), C.byref(out))
            if st == -9:
                cap = rl.value
                continue
            _check(st)
            if st == REPLY:
                return "reply", bytes(reply[: rl.value])
            if st == NONE:
                return "drop", None
            return "session", DtlsSession(out)

from .net import (AsyncStream, ClientContext, HTTPSConnection, HTTPSServer, Response, ServerContext, TLSListener, TLSSocket, get,  # noqa: E402
                  open_connection, request, start_server)
