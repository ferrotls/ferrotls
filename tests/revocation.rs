//! CRL checking against fixtures from `scripts/gen_test_crl.sh` (CRLs made by `openssl ca -gencrl`, chain from
//! `scripts/gen_test_pki.sh`): chain ec256-leaf -> ec256-int -> ec256-root.

use ferrotls::tls::cert::{
    verify_client_chain_rev, verify_server_chain_rev, CertError, Certificate, Revocation, TrustStore, UnknownStatus,
};
use ferrotls::tls::pem::pem_decode;

fn pki(name: &str) -> Vec<u8> {
    let t = std::fs::read_to_string(format!("{}/tests/fixtures/pki/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap();
    pem_decode("CERTIFICATE", &t).unwrap()
}
fn crl_pem(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/crl/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn crl_der(name: &str) -> Vec<u8> {
    pem_decode("X509 CRL", &crl_pem(name)).unwrap()
}
fn now() -> u64 {
    Certificate::parse(&pki("ec256-root")).unwrap().not_before + 86_400
}
fn rev(policy: UnknownStatus, crls: &[&str]) -> Revocation {
    let mut r = Revocation::new(policy);
    for c in crls {
        r.add_crl_der(&crl_der(c)).unwrap_or_else(|e| panic!("{c}: {e}"));
    }
    r
}
fn check(r: &Revocation) -> Result<(), CertError> {
    let (leaf, int) = (pki("ec256-leaf"), pki("ec256-int"));
    let mut roots = TrustStore::new();
    roots.add_der(&pki("ec256-root")).unwrap();
    verify_server_chain_rev(&[&leaf, &int], &roots, now(), "ferro.test", r).map(|_| ())
}

#[test]
fn no_revocation_configured_changes_nothing() {
    assert_eq!(check(&Revocation::none()), Ok(()));
    assert!(!Revocation::none().is_enabled());
}

#[test]
fn complete_crls_that_list_nothing_pass_even_under_deny() {
    assert_eq!(check(&rev(UnknownStatus::Deny, &["int-empty", "root-empty"])), Ok(()));
}

#[test]
fn a_revoked_leaf_is_refused_with_certificate_revoked() {
    for policy in [UnknownStatus::Allow, UnknownStatus::Deny] {
        let e = check(&rev(policy, &["int-revokes-leaf", "root-empty"])).unwrap_err();
        assert_eq!(e, CertError::Revoked);
        assert_eq!(e.alert(), 44);
    }
}

#[test]
fn a_revoked_intermediate_is_refused() {
    assert_eq!(check(&rev(UnknownStatus::Allow, &["int-empty", "root-revokes-int"])), Err(CertError::Revoked));
}

#[test]
fn missing_coverage_follows_the_policy() {
    // only the intermediate's CRL: the intermediate itself (issued by the root) has no CRL
    assert_eq!(check(&rev(UnknownStatus::Allow, &["int-empty"])), Ok(()));
    assert_eq!(check(&rev(UnknownStatus::Deny, &["int-empty"])), Err(CertError::RevocationStatusUnknown));
    // no CRLs at all
    assert_eq!(check(&rev(UnknownStatus::Deny, &[])), Err(CertError::RevocationStatusUnknown));
    assert_eq!(check(&rev(UnknownStatus::Allow, &[])), Ok(()));
}

#[test]
fn stale_and_future_crls_are_not_evidence() {
    // a stale CRL that lists the leaf must NOT be used, so under Allow the leaf passes and under Deny it is unknown
    for crl in ["int-stale-revokes-leaf", "int-future-revokes-leaf"] {
        assert_eq!(check(&rev(UnknownStatus::Allow, &[crl, "root-empty"])), Ok(()), "{crl}");
        assert_eq!(check(&rev(UnknownStatus::Deny, &[crl, "root-empty"])), Err(CertError::RevocationStatusUnknown), "{crl}");
    }
}

#[test]
fn a_crl_signed_by_the_wrong_key_says_nothing() {
    // same issuer NAME, different key: it cannot revoke (or vouch for) anything
    let r = rev(UnknownStatus::Deny, &["impostor-revokes-nothing", "root-empty"]);
    assert_eq!(check(&r), Err(CertError::RevocationStatusUnknown));
    // and a tampered genuine CRL (last signature byte flipped) is equally ignored
    let mut der = crl_der("int-revokes-leaf");
    *der.last_mut().unwrap() ^= 1;
    let mut r = Revocation::new(UnknownStatus::Allow);
    if r.add_crl_der(&der).is_ok() {
        r.add_crl_der(&crl_der("root-empty")).unwrap();
        assert_eq!(check(&r), Ok(()), "a forged CRL must not be able to revoke");
    }
}

#[test]
fn garbage_is_not_a_crl() {
    let mut r = Revocation::new(UnknownStatus::Deny);
    assert!(r.add_crl_der(&[]).is_err());
    assert!(r.add_crl_der(&[0x30, 0x00]).is_err());
    assert!(r.add_crl_der(&pki("ec256-leaf")).is_err(), "a certificate is not a CRL");
    let der = crl_der("int-empty");
    for cut in [1, 5, der.len() / 2, der.len() - 1] {
        assert!(r.add_crl_der(&der[..cut]).is_err(), "truncated at {cut}");
    }
    assert_eq!(r.add_crl_pem("not pem"), (0, 0));
    assert_eq!(r.add_crl_pem(&crl_pem("int-empty")), (1, 0));
    assert_eq!(r.len(), 1);
}

#[test]
fn client_chains_use_the_same_checks() {
    // the ec256 leaf is a server certificate (EKU serverAuth), so as a CLIENT chain it fails on EKU before revocation
    let (leaf, int) = (pki("ec256-leaf"), pki("ec256-int"));
    let mut roots = TrustStore::new();
    roots.add_der(&pki("ec256-root")).unwrap();
    let r = rev(UnknownStatus::Allow, &["int-revokes-leaf", "root-empty"]);
    assert_eq!(
        verify_client_chain_rev(&[&leaf, &int], &roots, now(), &r).map(|_| ()),
        Err(CertError::ExtendedKeyUsage)
    );
}

// ---- end to end through the public `api`

mod e2e {
    use super::*;
    use ferrotls::api::{
        pem_load, BorrowedStream, ClientConfig, ClientSession, Error, PeerName, RevocationList, ServerConfig,
        ServerSession, TrustRoots, UnknownRevocation,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/pki/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// Serves one connection with the ec256 leaf + intermediate; errors on the server side are ignored.
    fn serve_once() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let chain = pem_load::certs(&format!("{}{}", fixture("ec256-leaf"), fixture("ec256-int"))).unwrap();
        let key = pem_load::private_key(&fixture("ec256-leaf.key")).unwrap().unwrap();
        let cfg = Arc::new(ServerConfig::new(chain, key).unwrap());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(cfg).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 16];
            if let Ok(n) = tls.read(&mut b) {
                let _ = tls.write_all(&b[..n]);
                let _ = tls.flush();
            }
        });
        (addr, h)
    }

    fn connect(list: Option<RevocationList>) -> Result<Vec<u8>, Error> {
        let mut roots = TrustRoots::empty();
        roots.add_parsable_certificates(pem_load::certs(&fixture("ec256-root")).unwrap());
        let mut cfg = ClientConfig::new(&roots).unwrap().without_resumption();
        if let Some(l) = list {
            cfg = cfg.with_revocation(l);
        }
        let (addr, h) = serve_once();
        let mut sock = TcpStream::connect(addr).unwrap();
        let mut conn = ClientSession::new(Arc::new(cfg), PeerName::try_from("ferro.test".to_string()).unwrap())?;
        let r = (|| -> std::io::Result<Vec<u8>> {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.write_all(b"ping")?;
            let mut got = [0u8; 4];
            tls.read_exact(&mut got)?;
            Ok(got.to_vec())
        })();
        drop(sock);
        let _ = h.join();
        r.map_err(|e| Error::General(e.to_string()))
    }

    fn list(policy: UnknownRevocation, names: &[&str]) -> RevocationList {
        let mut l = RevocationList::new(policy);
        for n in names {
            l.add_crl(&crl_der(n)).unwrap();
        }
        l
    }

    #[test]
    fn without_crls_the_connection_works() {
        assert_eq!(connect(None).unwrap(), b"ping");
    }

    #[test]
    fn clean_crls_allow_the_connection_even_under_deny() {
        let l = list(UnknownRevocation::Deny, &["int-empty", "root-empty"]);
        assert_eq!(connect(Some(l)).unwrap(), b"ping");
    }

    #[test]
    fn a_revoked_server_certificate_stops_the_handshake() {
        let l = list(UnknownRevocation::Allow, &["int-revokes-leaf", "root-empty"]);
        let e = connect(Some(l)).unwrap_err();
        assert!(e.to_string().contains("revoked"), "{e}");
    }

    #[test]
    fn deny_without_coverage_stops_the_handshake() {
        let e = connect(Some(RevocationList::new(UnknownRevocation::Deny))).unwrap_err();
        assert!(e.to_string().contains("revocation status unknown"), "{e}");
    }
}

// ---- stapled OCSP (fixtures from scripts/gen_test_ocsp.sh)

mod ocsp {
    use super::*;
    use ferrotls::tls::cert::{verify_server_chain_checks, Checks};

    fn resp(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/ocsp/{name}.der", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }
    fn real_now() -> u64 {
        ferrotls::tls::cert::now_unix()
    }
    fn run(staple: Option<&[u8]>, require: bool, rev: &Revocation, now: u64) -> Result<(), CertError> {
        let (leaf, int) = (pki("ec256-leaf"), pki("ec256-int"));
        let mut roots = TrustStore::new();
        roots.add_der(&pki("ec256-root")).unwrap();
        let chk = Checks { rev, ocsp: staple, require_ocsp: require };
        verify_server_chain_checks(&[&leaf, &int], &roots, now, "ferro.test", &chk).map(|_| ())
    }
    fn go(name: &str, require: bool) -> Result<(), CertError> {
        run(Some(&resp(name)), require, &Revocation::none(), real_now())
    }

    #[test]
    fn a_good_staple_satisfies_even_a_required_policy() {
        assert_eq!(go("good", true), Ok(()));
        assert_eq!(go("delegated", true), Ok(()), "responder certificate issued by the CA with the OCSPSigning EKU");
    }

    #[test]
    fn a_revoked_staple_is_final_whatever_the_policy() {
        assert_eq!(go("revoked", false), Err(CertError::Revoked));
        assert_eq!(go("revoked", true), Err(CertError::Revoked));
    }

    #[test]
    fn staples_that_prove_nothing_are_ignored_unless_one_is_required() {
        for bad in ["unknown", "impostor", "delegated-noeku", "other-cert-good"] {
            assert_eq!(go(bad, false), Ok(()), "{bad}: soft-fail without a requirement");
            assert_eq!(go(bad, true), Err(CertError::OcspStapleRequired), "{bad}: not evidence, so a requirement fails");
        }
    }

    #[test]
    fn a_stale_staple_is_not_evidence() {
        // good-short has a one-day window (thisUpdate 2026-11-10 09:54:30Z), so this test pins its own clock inside and
        // outside that window instead of using the real time, which the fixture would eventually outlive.
        let this_update = 1794304470;
        assert_eq!(run(Some(&resp("good-short")), true, &Revocation::none(), this_update + 10 * 86_400), Err(CertError::OcspStapleRequired));
        assert_eq!(run(Some(&resp("good-short")), true, &Revocation::none(), this_update + 3_600), Ok(()));
    }

    #[test]
    fn no_staple_follows_the_policy() {
        assert_eq!(run(None, false, &Revocation::none(), real_now()), Ok(()));
        assert_eq!(run(None, true, &Revocation::none(), real_now()), Err(CertError::OcspStapleRequired));
    }

    #[test]
    fn garbage_and_truncations_never_pass_a_requirement() {
        let good = resp("good");
        for cut in [0, 1, 4, good.len() / 2, good.len() - 1] {
            assert_eq!(run(Some(&good[..cut]), true, &Revocation::none(), real_now()), Err(CertError::OcspStapleRequired), "cut {cut}");
        }
        // every single-byte corruption either leaves a still-valid staple or fails the requirement; it never panics
        for i in 0..good.len() {
            let mut m = good.clone();
            m[i] ^= 0x55;
            let r = run(Some(&m), true, &Revocation::none(), real_now());
            assert!(matches!(r, Ok(()) | Err(CertError::OcspStapleRequired) | Err(CertError::Revoked)), "byte {i}: {r:?}");
        }
    }

    #[test]
    fn ocsp_good_covers_a_leaf_that_no_crl_speaks_for_under_deny() {
        // CRL policy Deny; the intermediate has a CRL from the root, the leaf has none, but a good staple covers it
        let r = rev(UnknownStatus::Deny, &["root-empty"]);
        assert_eq!(run(Some(&resp("good")), false, &r, real_now()), Ok(()));
        assert_eq!(run(None, false, &r, real_now()), Err(CertError::RevocationStatusUnknown));
    }
}

mod stapling_e2e {
    use ferrotls::api::{
        pem_load, BorrowedStream, ClientConfig, ClientSession, Error, OcspPolicy, PeerName, ServerConfig, ServerSession,
        TrustRoots,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    fn pki(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/pki/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }
    fn resp(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/ocsp/{name}.der", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn run(staple: Option<&str>, policy: OcspPolicy, tls12: bool) -> Result<Vec<u8>, Error> {
        let chain = pem_load::certs(&format!("{}{}", pki("ec256-leaf"), pki("ec256-int"))).unwrap();
        let key = pem_load::private_key(&pki("ec256-leaf.key")).unwrap().unwrap();
        let mut scfg = ServerConfig::new(chain, key).unwrap();
        if let Some(n) = staple {
            scfg = scfg.with_ocsp_response(resp(n)).unwrap();
        }
        let scfg = Arc::new(scfg);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = ServerSession::new(scfg).unwrap();
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            let mut b = [0u8; 16];
            if let Ok(n) = tls.read(&mut b) {
                let _ = tls.write_all(&b[..n]);
                let _ = tls.flush();
            }
        });
        let mut roots = TrustRoots::empty();
        roots.add_parsable_certificates(pem_load::certs(&pki("ec256-root")).unwrap());
        let mut cfg = ClientConfig::new(&roots).unwrap().without_resumption().with_ocsp(policy);
        if tls12 {
            cfg = cfg.tls12_only();
        }
        let mut sock = TcpStream::connect(addr).unwrap();
        let mut conn = ClientSession::new(Arc::new(cfg), PeerName::try_from("ferro.test".to_string()).unwrap())?;
        let r = (|| -> std::io::Result<Vec<u8>> {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.write_all(b"ping")?;
            let mut got = [0u8; 4];
            tls.read_exact(&mut got)?;
            Ok(got.to_vec())
        })();
        drop(sock);
        let _ = h.join();
        r.map_err(|e| Error::General(e.to_string()))
    }

    #[test]
    fn good_staple_works_and_satisfies_require() {
        for t12 in [false, true] {
            assert_eq!(run(Some("good"), OcspPolicy::Require, t12).unwrap(), b"ping", "tls12={t12}");
        }
    }
    #[test]
    fn revoked_staple_stops_the_handshake_in_both_versions() {
        for t12 in [false, true] {
            for p in [OcspPolicy::Opportunistic, OcspPolicy::Require] {
                assert!(run(Some("revoked"), p, t12).is_err(), "tls12={t12} {p:?}");
            }
        }
    }
    #[test]
    fn no_staple_is_fine_opportunistically_and_refused_when_required() {
        for t12 in [false, true] {
            assert_eq!(run(None, OcspPolicy::Opportunistic, t12).unwrap(), b"ping");
            assert!(run(None, OcspPolicy::Require, t12).is_err(), "tls12={t12}");
        }
    }
    #[test]
    fn unusable_staples_are_ignored_opportunistically() {
        for t12 in [false, true] {
            assert_eq!(run(Some("other-cert-good"), OcspPolicy::Opportunistic, t12).unwrap(), b"ping");
            assert!(run(Some("other-cert-good"), OcspPolicy::Require, t12).is_err());
        }
    }
    #[test]
    fn off_never_asks_and_a_staple_does_no_harm() {
        for t12 in [false, true] {
            assert_eq!(run(Some("revoked"), OcspPolicy::Off, t12).unwrap(), b"ping", "Off ignores staples entirely");
        }
    }
}
