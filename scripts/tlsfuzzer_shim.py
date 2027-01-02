"""Runs a tlsfuzzer script with its TLS 1.2 ClientHellos completed for FerroTLS.

FerroTLS needs extended_master_secret, supported_groups and signature_algorithms in a TLS 1.2 ClientHello. Many tlsfuzzer
scripts omit them (they probe other things), so the server refuses them at the first flight and tells nothing about the
feature under test. This shim adds the missing extensions to every ClientHello that offers an ECDHE suite and does not
already carry them, then runs the script unchanged. Scripts that test those extensions themselves are not meaningful here.

usage: PYTHONPATH=... python3 tlsfuzzer_shim.py scripts/test-x.py -h host -p port ...
"""
import os
import runpy
import sys

from tlslite.constants import CipherSuite, ExtensionType, GroupName, HashAlgorithm, SignatureAlgorithm
from tlslite.extensions import SignatureAlgorithmsExtension, SupportedGroupsExtension, ECPointFormatsExtension
from tlsfuzzer import messages

# TLS12_CBC2GCM=1: ECDHE-*-CBC suites in the script's list become the same key exchange with AES-128-GCM. Only for scripts whose
# subject is client authentication, where the record cipher is beside the point; never for padding or MAC scripts.
CBC2GCM = bool(os.environ.get("TLS12_CBC2GCM"))
SWAP = {CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}

orig = messages.ClientHelloGenerator.__init__
ECDHE = [v for k, v in vars(CipherSuite).items() if k.startswith("TLS_ECDHE_") and isinstance(v, int)]


def patched(self, ciphers=None, extensions=None, *a, **kw):
    orig(self, ciphers, extensions, *a, **kw)
    ver = self.version
    if CBC2GCM and ciphers:
        self.ciphers = ciphers = [SWAP.get(c, c) for c in ciphers]
    if not ciphers or not any(c in ECDHE for c in ciphers) or (ver is not None and ver != (3, 3)):
        return
    ext = dict(self.extensions) if self.extensions else {}
    if ExtensionType.supported_versions in ext:
        return  # a TLS 1.3 hello
    if not os.environ.get("TLS12_SHIM_NO_EMS"):  # TLS12_SHIM_NO_EMS=1: complete everything EXCEPT extended_master_secret
        ext.setdefault(ExtensionType.extended_master_secret, None)
    if ExtensionType.supported_groups not in ext:
        ext[ExtensionType.supported_groups] = SupportedGroupsExtension().create(
            [GroupName.x25519, GroupName.secp256r1, GroupName.secp384r1])
    if ExtensionType.ec_point_formats not in ext:
        ext[ExtensionType.ec_point_formats] = ECPointFormatsExtension().create([0])
    if ExtensionType.signature_algorithms not in ext:
        ext[ExtensionType.signature_algorithms] = SignatureAlgorithmsExtension().create([
            (HashAlgorithm.sha256, SignatureAlgorithm.rsa), (HashAlgorithm.sha384, SignatureAlgorithm.rsa),
            (HashAlgorithm.sha256, SignatureAlgorithm.ecdsa), (HashAlgorithm.sha384, SignatureAlgorithm.ecdsa),
            (8, 4), (8, 5)])
    # a script that forces PKCS#1 v1.5 hashes for the client's signatures still needs a scheme the server can sign its
    # ServerKeyExchange with (RSA-PSS here): append rsa_pss_rsae to the list the script gave, never replace it
    sa = ext.get(ExtensionType.signature_algorithms)
    if isinstance(sa, SignatureAlgorithmsExtension) and sa.sigalgs and not any(a[0] == 8 for a in sa.sigalgs):
        sa.sigalgs = list(sa.sigalgs) + [(8, 4), (8, 5), (8, 6)]
    self.extensions = ext


messages.ClientHelloGenerator.__init__ = patched
script = sys.argv[1]
sys.argv = sys.argv[1:]
sys.path.insert(0, script.rsplit("/", 1)[0] if "/" in script else ".")
runpy.run_path(script, run_name="__main__")
