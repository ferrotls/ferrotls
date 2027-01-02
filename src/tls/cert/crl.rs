//! Certificate revocation lists (RFC 5280 section 5), supplied by the application.
//!
//! FerroTLS never fetches anything: no HTTP, no LDAP, no OCSP responder queries. The caller hands over CRLs it
//! obtained itself; each is checked here before it can say anything about a certificate:
//!  * the signature must verify under the key of the CA that issued the certificate in question (and that CA's
//!    keyUsage, if present, must allow cRLSign),
//!  * thisUpdate must not be in the future and nextUpdate must not be in the past (a stale CRL is not evidence),
//!  * features this code does not implement make the CRL unusable instead of being ignored: delta CRLs, indirect
//!    CRLs, CRLs limited to some revocation reasons or to attribute certificates, unknown critical extensions.
//!
//! A certificate no usable CRL speaks for has status UNKNOWN; whether that is an error is the caller's policy
//! (`UnknownStatus`). Nothing here ever turns "unknown" into "good" by itself except when the caller chose `Allow`.
use super::*;
use std::collections::HashSet;

const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];
const OID_CRL_REASON: &[u8] = &[0x55, 0x1d, 0x15];
const OID_INVALIDITY_DATE: &[u8] = &[0x55, 0x1d, 0x18];
const OID_DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1d, 0x1b];
const OID_IDP: &[u8] = &[0x55, 0x1d, 0x1c];
const OID_CERT_ISSUER: &[u8] = &[0x55, 0x1d, 0x1d];

/// Largest CRL accepted, and most entries kept from one.
pub const MAX_CRL_BYTES: usize = 32 * 1024 * 1024;
const MAX_REVOKED: usize = 2_000_000;

/// What an absent or unusable CRL means for a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownStatus {
    /// Accept certificates no usable CRL covers (soft-fail; browsers do this). Revoked ones are still refused.
    Allow,
    /// Refuse certificates no usable CRL covers (hard-fail).
    Deny,
}

pub(super) struct Crl {
    issuer: Vec<u8>,
    sig_alg: SigAlg,
    tbs: Vec<u8>,
    signature: Vec<u8>,
    this_update: u64,
    next_update: Option<u64>,
    revoked: HashSet<Vec<u8>>,
    /// IDP: only user (non-CA) certificates / only CA certificates are covered.
    only_user: bool,
    only_ca: bool,
    /// IDP distributionPoint fullName URIs; empty = the CRL is not partitioned by distribution point.
    dp_uris: Vec<Vec<u8>>,
}

fn strip_zeros(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| b == 0).count();
    &s[n.min(s.len().saturating_sub(1))..]
}

/// Parses an Issuing Distribution Point extension value.
fn parse_idp(value: &[u8], crl: &mut Crl) -> Res<()> {
    let mut v = Der::new(value);
    let (seq, _) = v.expect(T_SEQ)?;
    v.finish()?;
    let mut s = Der::new(seq);
    while !s.is_empty() {
        let (tag, c, _) = s.read()?;
        match tag {
            0xa0 => {
                // distributionPoint: DistributionPointName ::= CHOICE { fullName [0] GeneralNames, relative [1] }
                let mut n = Der::new(c);
                let (t, names, _) = n.read()?;
                n.finish()?;
                if t != 0xa0 {
                    return Err(CertError::UnsupportedCriticalExtension); // nameRelativeToCRLIssuer: not supported
                }
                let mut g = Der::new(names);
                while !g.is_empty() {
                    let (gt, gc, _) = g.read()?;
                    if gt == 0x86 {
                        crl.dp_uris.push(gc.to_vec());
                    }
                }
                if crl.dp_uris.is_empty() {
                    return Err(CertError::UnsupportedCriticalExtension);
                }
            }
            0x81 => crl.only_user = c == [0xff],
            0x82 => crl.only_ca = c == [0xff],
            // onlySomeReasons [3], indirectCRL [4], onlyContainsAttributeCerts [5]
            0x83 | 0x84 | 0x85 => {
                // a FALSE (default) value is legal and means "not limited"; anything else is unsupported
                if !(tag != 0x83 && c == [0x00]) {
                    return Err(CertError::UnsupportedCriticalExtension);
                }
            }
            _ => return bad("issuingDistributionPoint"),
        }
    }
    Ok(())
}

impl Crl {
    pub(super) fn parse(der: &[u8]) -> Res<Crl> {
        if der.len() > MAX_CRL_BYTES {
            return bad("CRL too large");
        }
        let mut top = Der::new(der);
        let (list, _) = top.expect(T_SEQ)?;
        top.finish()?;
        let mut l = Der::new(list);
        let (tbs_content, tbs_raw) = l.expect(T_SEQ)?;
        let (outer_alg, outer_alg_raw) = l.expect(T_SEQ)?;
        let (sig_bits, _) = l.expect(T_BITS)?;
        l.finish()?;
        let signature = octet_bits(sig_bits)?.to_vec();

        let mut d = Der::new(tbs_content);
        // version: absent (v1, no extensions allowed) or INTEGER 1 (v2)
        let v2 = match d.opt(T_INT)? {
            Some((c, _)) => {
                if c != [1] {
                    return Err(CertError::UnsupportedVersion);
                }
                true
            }
            None => false,
        };
        let (_, inner_alg_raw) = d.expect(T_SEQ)?;
        if inner_alg_raw != outer_alg_raw {
            return bad("signatureAlgorithm mismatch between TBSCertList and CertificateList");
        }
        let sig_alg = parse_sig_alg(outer_alg)?;
        let (_, issuer) = d.expect(T_SEQ)?;
        let (t_tag, t_val, _) = d.read()?;
        let this_update = parse_time(t_tag, t_val)?;
        let next_update = match d.peek() {
            Some(T_UTC) | Some(T_GEN) => {
                let (tag, val, _) = d.read()?;
                Some(parse_time(tag, val)?)
            }
            _ => None,
        };
        let mut crl = Crl {
            issuer: issuer.to_vec(),
            sig_alg,
            tbs: tbs_raw.to_vec(),
            signature,
            this_update,
            next_update,
            revoked: HashSet::new(),
            only_user: false,
            only_ca: false,
            dp_uris: Vec::new(),
        };
        if let Some((entries, _)) = d.opt(T_SEQ)? {
            let mut e = Der::new(entries);
            while !e.is_empty() {
                let (entry, _) = e.expect(T_SEQ)?;
                let mut x = Der::new(entry);
                let (serial, _) = x.expect(T_INT)?;
                let serial = uint(serial)?;
                if serial.is_empty() || serial.len() > 21 {
                    return bad("CRL entry serial number size");
                }
                let (dt, dv, _) = x.read()?;
                parse_time(dt, dv)?; // revocationDate: well-formed, otherwise unused
                if let Some((exts, _)) = x.opt(T_SEQ)? {
                    if !v2 {
                        return bad("CRL entry extensions in a v1 CRL");
                    }
                    let mut xe = Der::new(exts);
                    if xe.is_empty() {
                        return bad("empty CRL entry extensions");
                    }
                    while !xe.is_empty() {
                        let (ext, _) = xe.expect(T_SEQ)?;
                        let mut y = Der::new(ext);
                        let (oid, _) = y.expect(T_OID)?;
                        let critical = match y.opt(T_BOOL)? {
                            Some((c, _)) => boolean(c)?,
                            None => false,
                        };
                        y.expect(T_OCTS)?;
                        y.finish()?;
                        // certificateIssuer would make this an indirect CRL; unknown critical extensions cannot be ignored
                        if oid == OID_CERT_ISSUER || (critical && oid != OID_CRL_REASON && oid != OID_INVALIDITY_DATE) {
                            return Err(CertError::UnsupportedCriticalExtension);
                        }
                    }
                }
                x.finish()?;
                if crl.revoked.len() >= MAX_REVOKED {
                    return bad("too many revoked entries");
                }
                crl.revoked.insert(serial.to_vec());
            }
        }
        if let Some((exts, _)) = d.opt(T_CTX0)? {
            if !v2 {
                return bad("CRL extensions in a v1 CRL");
            }
            let mut ex = Der::new(exts);
            let (seq, _) = ex.expect(T_SEQ)?;
            ex.finish()?;
            let mut xe = Der::new(seq);
            let mut seen: Vec<&[u8]> = Vec::new();
            while !xe.is_empty() {
                let (ext, _) = xe.expect(T_SEQ)?;
                let mut y = Der::new(ext);
                let (oid, _) = y.expect(T_OID)?;
                let critical = match y.opt(T_BOOL)? {
                    Some((c, _)) => boolean(c)?,
                    None => false,
                };
                let (value, _) = y.expect(T_OCTS)?;
                y.finish()?;
                if seen.contains(&oid) {
                    return bad("duplicate CRL extension");
                }
                seen.push(oid);
                match oid {
                    o if o == OID_IDP => parse_idp(value, &mut crl)?,
                    o if o == OID_DELTA_CRL_INDICATOR => return Err(CertError::UnsupportedCriticalExtension),
                    o if o == OID_AKI || o == OID_CRL_NUMBER => {}
                    _ => {
                        if critical {
                            return Err(CertError::UnsupportedCriticalExtension);
                        }
                    }
                }
            }
        }
        d.finish()?;
        Ok(crl)
    }

    /// True if this CRL, taken as authentic, speaks for `cert` (issuer name, scope flags and distribution point).
    fn covers(&self, cert: &Certificate<'_>) -> bool {
        if self.issuer != cert.issuer {
            return false;
        }
        if (self.only_user && cert.is_ca) || (self.only_ca && !cert.is_ca) {
            return false;
        }
        if !self.dp_uris.is_empty() && !cert.crl_uris.iter().any(|u| self.dp_uris.iter().any(|d| d == u)) {
            return false;
        }
        true
    }
}

/// The CRLs the application supplied, and what to do about certificates none of them covers.
pub struct Revocation {
    crls: Vec<Crl>,
    unknown: UnknownStatus,
    enabled: bool,
}

impl Revocation {
    /// No revocation checking at all (the default of every verifying entry point).
    pub fn none() -> Revocation {
        Revocation { crls: Vec::new(), unknown: UnknownStatus::Allow, enabled: false }
    }

    /// Revocation checking is on. With no CRLs added, `Deny` refuses every certificate and `Allow` checks nothing.
    pub fn new(unknown: UnknownStatus) -> Revocation {
        Revocation { crls: Vec::new(), unknown, enabled: true }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Adds a DER CRL. Syntax and unsupported features are checked now; the signature is checked against the
    /// issuing CA when a certificate is verified (the CA is only known then).
    pub fn add_crl_der(&mut self, der: &[u8]) -> Res<()> {
        self.crls.push(Crl::parse(der)?);
        Ok(())
    }

    /// Adds every `X509 CRL` block of a PEM text; returns (added, skipped).
    pub fn add_crl_pem(&mut self, pem: &str) -> (usize, usize) {
        const BEGIN: &str = "-----BEGIN X509 CRL-----";
        const END: &str = "-----END X509 CRL-----";
        let (mut added, mut skipped) = (0, 0);
        let mut rest = pem;
        while let Some(b) = rest.find(BEGIN) {
            let Some(e) = rest[b..].find(END) else { break };
            let block = &rest[b..b + e + END.len()];
            rest = &rest[b + e + END.len()..];
            match super::super::pem::pem_decode("X509 CRL", block) {
                Ok(der) if self.add_crl_der(&der).is_ok() => added += 1,
                _ => skipped += 1,
            }
        }
        (added, skipped)
    }

    pub fn len(&self) -> usize {
        self.crls.len()
    }

    /// Whether a usable CRL of the CA that issued `cert` (key `issuer_key`, keyUsage `issuer_ku` when it is a
    /// certificate we hold; a bare trust anchor has none) lists it: `Err(Revoked)` if so, `Ok(true)` if a usable
    /// CRL covers it and does not, `Ok(false)` if none speaks for it.
    pub(super) fn status(
        &self,
        cert: &Certificate<'_>,
        issuer_key: &PublicKey<'_>,
        issuer_ku: Option<u16>,
        now: u64,
    ) -> Res<bool> {
        if !self.enabled {
            return Ok(false);
        }
        // cRLSign is bit 6 (0x0200 in our big-endian packing of the first two keyUsage octets)
        if matches!(issuer_ku, Some(ku) if ku & 0x0200 == 0) {
            return Ok(false);
        }
        let mut covered = false;
        for crl in self.crls.iter().filter(|c| c.covers(cert)) {
            if crl.this_update > now || matches!(crl.next_update, Some(n) if now > n) {
                continue; // not yet valid or stale
            }
            if !verify_signature(crl.sig_alg, issuer_key, &crl.tbs, &crl.signature) {
                continue; // not from the CA that issued the certificate: says nothing
            }
            covered = true;
            if crl.revoked.contains(strip_zeros(cert.serial)) {
                return Err(CertError::Revoked);
            }
        }
        Ok(covered)
    }

    pub(super) fn unknown_result(&self) -> Res<()> {
        self.when_unknown()
    }

    fn when_unknown(&self) -> Res<()> {
        match self.unknown {
            UnknownStatus::Allow => Ok(()),
            UnknownStatus::Deny => Err(CertError::RevocationStatusUnknown),
        }
    }
}
