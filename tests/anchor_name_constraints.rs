//! A trust anchor's nameConstraints (permitted / excluded dNSName and iPAddress subtrees) are enforced against the end-entity certificate's
//! subjectAltName by the FerroTLS verifier. Authorities and leaves come from `ferrocrypto::encoding::x509_build`.

use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, Constraint, LeafParams};
use ferrotls::tls::cert::{verify_server_chain, CertError, TrustStore};

fn now() -> u64 {
    ferrocrypto::encoding::x509_build::unix_now() as u64
}

/// Verify `names` issued by a CA with `params`, connecting to `host`.
fn run(params: CaParams, names: &[&str], host: &str) -> Result<(), CertError> {
    let ca = CertificateAuthority::create(params).unwrap();
    let leaf = ca.issue_leaf(&LeafParams::for_names(names, 3).unwrap()).unwrap();
    let mut roots = TrustStore::new();
    assert_eq!(roots.add_pem_bundle(&ca.cert_pem()), (1, 0));
    verify_server_chain(&[leaf.cert_der()], &roots, now(), host).map(|_| ())
}

fn permit(d: &str) -> CaParams {
    CaParams::new("NC test CA", 30).permit(Constraint::Dns(d.into()))
}

#[test]
fn unconstrained_anchor_behaves_as_before() {
    assert!(run(CaParams::new("plain", 30), &["anything.test"], "anything.test").is_ok());
}

#[test]
fn permitted_dns_subtree() {
    assert!(run(permit("example.test"), &["example.test"], "example.test").is_ok());
    assert!(run(permit("example.test"), &["a.b.example.test"], "a.b.example.test").is_ok());
    assert_eq!(run(permit("example.test"), &["evil.other"], "evil.other"), Err(CertError::NameConstraintViolation));
    // a label boundary, not a string suffix
    assert_eq!(run(permit("example.test"), &["badexample.test"], "badexample.test"), Err(CertError::NameConstraintViolation));
}

#[test]
fn leading_dot_means_below_only() {
    assert!(run(permit(".example.test"), &["a.example.test"], "a.example.test").is_ok());
    assert_eq!(run(permit(".example.test"), &["example.test"], "example.test"), Err(CertError::NameConstraintViolation));
}

#[test]
fn every_name_of_the_leaf_is_checked() {
    assert_eq!(run(permit("example.test"), &["a.example.test", "evil.other"], "a.example.test"), Err(CertError::NameConstraintViolation));
}

#[test]
fn excluded_dns_subtree() {
    let p = || CaParams::new("excl", 30).exclude(Constraint::Dns("bank.test".into()));
    assert!(run(p(), &["shop.test"], "shop.test").is_ok());
    assert_eq!(run(p(), &["bank.test"], "bank.test"), Err(CertError::NameConstraintViolation));
    assert_eq!(run(p(), &["www.bank.test"], "www.bank.test"), Err(CertError::NameConstraintViolation));
}

#[test]
fn wildcards_are_judged_by_everything_they_can_match() {
    assert!(run(permit("example.test"), &["*.example.test"], "a.example.test").is_ok());
    // would also match b.example.test, outside the permitted subtree a.example.test
    assert_eq!(run(permit("a.example.test"), &["*.example.test"], "x.example.test"), Err(CertError::NameConstraintViolation));
    // would match the excluded name
    let p = CaParams::new("wild", 30).exclude(Constraint::Dns("bank.example.test".into()));
    assert_eq!(run(p, &["*.example.test"], "shop.example.test"), Err(CertError::NameConstraintViolation));
}

#[test]
fn ip_ranges() {
    let p = || CaParams::new("ip", 30).permit(Constraint::IpRange("10.0.0.0".parse().unwrap(), 8));
    assert!(run(p(), &["10.1.2.3"], "10.1.2.3").is_ok());
    assert_eq!(run(p(), &["192.0.2.1"], "192.0.2.1"), Err(CertError::NameConstraintViolation));
    let q = || CaParams::new("ipx", 30).exclude(Constraint::IpRange("10.9.0.0".parse().unwrap(), 16));
    assert_eq!(run(q(), &["10.9.1.1"], "10.9.1.1"), Err(CertError::NameConstraintViolation));
    assert!(run(q(), &["10.8.1.1"], "10.8.1.1").is_ok());
    let v6 = || CaParams::new("v6", 30).permit(Constraint::IpRange("2001:db8::".parse().unwrap(), 32));
    assert!(run(v6(), &["2001:db8::1"], "2001:db8::1").is_ok());
    assert_eq!(run(v6(), &["2001:db9::1"], "2001:db9::1"), Err(CertError::NameConstraintViolation));
}

#[test]
fn a_dns_only_constraint_does_not_restrict_ip_names() {
    assert!(run(permit("example.test"), &["192.0.2.1"], "192.0.2.1").is_ok());
}
