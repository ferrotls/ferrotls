//! RFC 9345 delegated credentials between two FerroTLS peers, and the checks a client makes on a credential.
//! No other TLS implementation was available to test against.

use ferrotls::api::{identity, pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, TrustRoots};
use ferrotls::tls::dc::{DcError, DelegatedCredential, MAX_VALIDITY_SECS};
use ferrotls::tls::handshake::{SIG_ECDSA_SECP256R1_SHA256, SIG_ED25519};
use ferrotls::tls::key::PrivateKey;
use ferrotls::tls::pem::pem_decode;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki(delegating: bool) -> Pki {
    let (ca_pem, ca_key) = identity::local_ca("dc test CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = if delegating {
        identity::issue_delegating(&ca_pem, &ca_key, &["localhost"]).unwrap()
    } else {
        identity::issue(&ca_pem, &ca_key, &["localhost"]).unwrap()
    };
    Pki { ca_pem, cert_pem, key_pem }
}

fn roots(pem: &str) -> TrustRoots {
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(pem).unwrap());
    r
}

fn base_server(p: &Pki) -> ServerConfig {
    ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap()
}

/// One echo exchange; returns (client used a delegated credential, server used one).
fn run(sc: ServerConfig, cc: ClientConfig) -> Result<(bool, bool), String> {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sc = Arc::new(sc);
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut b = [0u8; 4];
        let r = {
            let mut tls = BorrowedStream::new(&mut conn, &mut sock);
            tls.read_exact(&mut b).and_then(|_| tls.write_all(&b)).and_then(|_| tls.flush())
        };
        r.map(|_| conn.delegated_credential())
    });
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientSession::new(Arc::new(cc), PeerName::try_from("localhost".to_string()).unwrap()).unwrap();
    let r = {
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut b = [0u8; 4];
        tls.write_all(b"ping").and_then(|_| tls.read_exact(&mut b)).map(|_| b)
    };
    let server = h.join().unwrap();
    match (r, server) {
        (Ok(b), Ok(s)) => {
            assert_eq!(&b, b"ping");
            Ok((conn.delegated_credential(), s))
        }
        (Err(e), _) => Err(format!("client: {e}")),
        (_, Err(e)) => Err(format!("server: {e}")),
    }
}

#[test]
fn offered_and_configured_means_the_delegated_key_signs() {
    let p = pki(true);
    let (wire, dkey) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    let sc = base_server(&p).with_delegated_credential(&wire, &dkey).unwrap();
    let cc = ClientConfig::new(&roots(&p.ca_pem)).unwrap().offer_delegated_credentials();
    assert_eq!(run(sc, cc), Ok((true, true)));
}

#[test]
fn a_client_that_did_not_offer_gets_an_ordinary_handshake() {
    let p = pki(true);
    let (wire, dkey) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    let sc = base_server(&p).with_delegated_credential(&wire, &dkey).unwrap();
    let cc = ClientConfig::new(&roots(&p.ca_pem)).unwrap();
    assert_eq!(run(sc, cc), Ok((false, false)));
}

#[test]
fn a_server_without_a_credential_is_unaffected_by_an_offer() {
    let p = pki(true);
    let cc = ClientConfig::new(&roots(&p.ca_pem)).unwrap().offer_delegated_credentials();
    assert_eq!(run(base_server(&p), cc), Ok((false, false)));
}

#[test]
fn a_tls12_client_does_not_use_it() {
    let p = pki(true);
    let (wire, dkey) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    let sc = base_server(&p).with_delegated_credential(&wire, &dkey).unwrap();
    let cc = ClientConfig::new(&roots(&p.ca_pem)).unwrap().offer_delegated_credentials().tls12_only();
    assert_eq!(run(sc, cc), Ok((false, false)));
}

#[test]
fn a_credential_for_a_different_key_or_certificate_is_refused_at_configuration() {
    let p = pki(true);
    let (wire, _dkey) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    let (_w2, other_key) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    assert!(base_server(&p).with_delegated_credential(&wire, &other_key).is_err(), "key is not the credential's");
    let q = pki(true);
    let (wq, kq) = identity::delegated_credential(&q.cert_pem, &q.key_pem, 3600 * 24 * 6).unwrap();
    assert!(base_server(&p).with_delegated_credential(&wq, &kq).is_err(), "credential belongs to another certificate");
    assert!(base_server(&p).with_delegated_credential(&wire[..wire.len() - 1], &_dkey).is_err(), "truncated credential");
}

#[test]
fn issuing_needs_a_delegating_certificate_and_a_short_validity() {
    let plain = pki(false);
    assert!(identity::delegated_credential(&plain.cert_pem, &plain.key_pem, 3600).is_err(), "no DelegationUsage");
    let p = pki(true);
    assert!(identity::delegated_credential(&p.cert_pem, &p.key_pem, 0).is_err());
    // the certificate is valid from yesterday: 30 days from its notBefore is more than 7 days from now only after 23 more days, so
    // a one-year validity (counted from notBefore) is refused
    assert!(identity::delegated_credential(&p.cert_pem, &p.key_pem, 365 * 24 * 3600).is_err(), "longer than 7 days from now");
    assert!(identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600).is_err(), "already expired: counted from notBefore (yesterday)");
}

// ------------------------------------------------------------------ the checks a client makes

struct Parts {
    cert: Vec<u8>,
    cert_key: PrivateKey,
    dkey: PrivateKey,
    not_before: u64,
}

fn parts() -> Parts {
    let p = pki(true);
    let cert = pem_decode("CERTIFICATE", &p.cert_pem).unwrap();
    let c = ferrotls::tls::cert::Certificate::parse(&cert).unwrap();
    let not_before = c.not_before;
    let (_, dkey_pem) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    Parts { cert, cert_key: PrivateKey::from_pem(&p.key_pem).unwrap(), dkey: PrivateKey::from_pem(&dkey_pem).unwrap(), not_before }
}

const ALGS: [u16; 3] = [SIG_ED25519, SIG_ECDSA_SECP256R1_SHA256, 0x0804];

fn issued(p: &Parts, valid: u32, now: u64) -> DelegatedCredential {
    DelegatedCredential::issue(&p.cert, &p.cert_key, &p.dkey, SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP256R1_SHA256, valid, now).unwrap()
}

#[test]
fn encode_parse_and_verify_round_trip() {
    let p = parts();
    let now = p.not_before + 3600;
    let c = issued(&p, 3600 * 24 * 3, now);
    let back = DelegatedCredential::parse(&c.encode()).unwrap();
    assert!(back == c);
    let (_key, scheme) = back.verify(&p.cert, &ALGS, &ALGS, now).unwrap();
    assert_eq!(scheme, SIG_ECDSA_SECP256R1_SHA256);
}

#[test]
fn every_truncation_and_trailing_byte_is_malformed() {
    let p = parts();
    let w = issued(&p, 3600 * 24 * 3, p.not_before + 10).encode();
    for n in 0..w.len() {
        assert!(DelegatedCredential::parse(&w[..n]).is_err(), "prefix of {n} bytes");
    }
    let mut longer = w.clone();
    longer.push(0);
    assert!(DelegatedCredential::parse(&longer).is_err());
}

#[test]
fn a_changed_byte_never_verifies() {
    let p = parts();
    let now = p.not_before + 10;
    let w = issued(&p, 3600 * 24 * 3, now).encode();
    let mut accepted = 0;
    for i in 0..w.len() {
        let mut x = w.clone();
        x[i] ^= 0x01;
        if let Ok(c) = DelegatedCredential::parse(&x) {
            if c.verify(&p.cert, &ALGS, &ALGS, now).is_ok() {
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 0);
}

#[test]
fn expiry_and_the_seven_day_rule() {
    let p = parts();
    let issue_now = p.not_before + 100;
    let valid = 3600 * 24 * 3;
    let c = issued(&p, valid, issue_now);
    let expiry = p.not_before + valid as u64;
    assert!(c.verify(&p.cert, &ALGS, &ALGS, expiry).is_ok(), "valid up to and including the expiry second");
    assert_eq!(c.verify(&p.cert, &ALGS, &ALGS, expiry + 1).unwrap_err(), DcError::Invalid("the delegated credential has expired"));
    // a client whose clock is far in the past sees more than 7 days remaining and refuses
    let early = expiry - MAX_VALIDITY_SECS - 1;
    assert_eq!(c.verify(&p.cert, &ALGS, &ALGS, early).unwrap_err(), DcError::Invalid("the delegated credential is valid for more than 7 days"));
    assert!(c.verify(&p.cert, &ALGS, &ALGS, expiry - MAX_VALIDITY_SECS).is_ok());
}

#[test]
fn the_credential_must_use_what_the_client_offered() {
    let p = parts();
    let now = p.not_before + 10;
    let c = issued(&p, 3600 * 24 * 3, now);
    // signed with ecdsa_secp256r1_sha256: refused when only ed25519 was offered for delegated credentials
    assert!(matches!(c.verify(&p.cert, &[SIG_ED25519], &ALGS, now), Err(DcError::NotOffered(_))));
    // the delegated key's scheme must be in signature_algorithms
    assert!(matches!(c.verify(&p.cert, &ALGS, &[SIG_ED25519], now), Err(DcError::NotOffered(_))));
}

#[test]
fn a_credential_does_not_move_to_another_certificate() {
    let p = parts();
    let q = parts();
    let now = p.not_before.max(q.not_before) + 10;
    let c = issued(&p, 3600 * 24 * 3, now);
    assert!(matches!(c.verify(&q.cert, &ALGS, &ALGS, now), Err(DcError::Invalid(_))));
}

#[test]
fn a_certificate_without_delegation_usage_cannot_carry_one() {
    let plain = pki(false);
    let cert = pem_decode("CERTIFICATE", &plain.cert_pem).unwrap();
    let key = PrivateKey::from_pem(&plain.key_pem).unwrap();
    let d = parts();
    let err = DelegatedCredential::issue(&cert, &key, &d.dkey, SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP256R1_SHA256, 3600, 0);
    assert!(err.unwrap_err().contains("DelegationUsage"));
}

// ------------------------------------------------------------------ a misbehaving server inside a live handshake

/// A server that hands out `wire` (signed with whatever the test wants) next to the real certificate, `force`d on every client.
fn hostile(p: &Pki, wire: &[u8], dkey_pem: &str, force: bool) -> ServerConfig {
    base_server(p).with_delegated_credential_unchecked_for_tests(wire, dkey_pem, force).unwrap()
}

struct Bits {
    pki: Pki,
    cert: Vec<u8>,
    cert_key: PrivateKey,
    dkey: PrivateKey,
    dkey_pem: String,
    not_before: u64,
}

fn bits() -> Bits {
    let p = pki(true);
    let cert = pem_decode("CERTIFICATE", &p.cert_pem).unwrap();
    let not_before = ferrotls::tls::cert::Certificate::parse(&cert).unwrap().not_before;
    let (_, dkey_pem) = identity::delegated_credential(&p.cert_pem, &p.key_pem, 3600 * 24 * 6).unwrap();
    Bits { cert_key: PrivateKey::from_pem(&p.key_pem).unwrap(), dkey: PrivateKey::from_pem(&dkey_pem).unwrap(), dkey_pem, cert, not_before, pki: p }
}

fn client_offering(b: &Bits) -> ClientConfig {
    ClientConfig::new(&roots(&b.pki.ca_pem)).unwrap().offer_delegated_credentials()
}

fn good(b: &Bits, valid: u32, now: u64) -> Vec<u8> {
    DelegatedCredential::issue(&b.cert, &b.cert_key, &b.dkey, SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP256R1_SHA256, valid, now).unwrap().encode()
}

#[test]
fn the_control_case_works_with_the_same_hook() {
    // if this fails, the refusals below prove nothing
    let b = bits();
    let w = good(&b, 3600 * 24 * 3, b.not_before + 10);
    assert_eq!(run(hostile(&b.pki, &w, &b.dkey_pem, false), client_offering(&b)), Ok((true, true)));
}

#[test]
fn a_tampered_signature_ends_the_handshake() {
    let b = bits();
    let mut w = good(&b, 3600 * 24 * 3, b.not_before + 10);
    let n = w.len();
    w[n - 1] ^= 1;
    let e = run(hostile(&b.pki, &w, &b.dkey_pem, false), client_offering(&b)).unwrap_err();
    assert!(e.contains("signature is invalid"), "{e}");
}

#[test]
fn an_expired_credential_ends_the_handshake() {
    let b = bits();
    // valid for 100 s after the certificate's notBefore, which was yesterday
    let w = good(&b, 100, b.not_before + 10);
    let e = run(hostile(&b.pki, &w, &b.dkey_pem, false), client_offering(&b)).unwrap_err();
    assert!(e.contains("has expired"), "{e}");
}

#[test]
fn a_credential_valid_for_more_than_seven_days_ends_the_handshake() {
    let b = bits();
    // signed as if at notBefore + 25 days with 30 days validity: legal for its issuer's clock, 29 days ahead of ours
    let w = good(&b, 3600 * 24 * 30, b.not_before + 3600 * 24 * 25);
    let e = run(hostile(&b.pki, &w, &b.dkey_pem, false), client_offering(&b)).unwrap_err();
    assert!(e.contains("more than 7 days"), "{e}");
}

#[test]
fn a_credential_made_for_another_certificate_ends_the_handshake() {
    let b = bits();
    let other = bits();
    let w = good(&other, 3600 * 24 * 3, other.not_before + 10);
    // the server's chain is `b`'s, the credential and its key belong to `other`
    let e = run(hostile(&b.pki, &w, &other.dkey_pem, false), client_offering(&b)).unwrap_err();
    assert!(e.contains("signature is invalid"), "{e}");
}

#[test]
fn a_credential_the_client_did_not_ask_for_ends_the_handshake() {
    let b = bits();
    let w = good(&b, 3600 * 24 * 3, b.not_before + 10);
    let plain = ClientConfig::new(&roots(&b.pki.ca_pem)).unwrap();
    let e = run(hostile(&b.pki, &w, &b.dkey_pem, true), plain).unwrap_err();
    assert!(e.contains("unsolicited extension"), "{e}");
}

#[test]
fn the_test_hook_still_parses_the_credential() {
    let b = bits();
    assert!(base_server(&b.pki).with_delegated_credential_unchecked_for_tests(&[0u8; 40], &b.dkey_pem, true).is_err());
}
