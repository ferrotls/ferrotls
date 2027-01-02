//! OCSP responses (RFC 6960) as stapled by a TLS server (RFC 6066 section 8, RFC 8446 section 4.4.2.1).
//!
//! FerroTLS never contacts a responder. A staple is evidence only after every check below passed:
//!  * the response is a `successful` BasicOCSPResponse and is well-formed DER,
//!  * it is signed by the CA that issued the certificate, or by a responder certificate that CA issued directly
//!    (valid now, extendedKeyUsage id-kp-OCSPSigning),
//!  * one SingleResponse names exactly this certificate (issuer name hash, issuer key hash, serial),
//!  * thisUpdate is not in the future (5 minutes of clock skew tolerated) and nextUpdate exists and is not past.
//! Anything else is "not a usable staple"; the caller decides whether that is fatal.
use super::*;

const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const T_ENUM: u8 = 0x0a;
const SKEW: u64 = 300;
/// Largest response accepted (a real one is a few hundred bytes to a few KB).
pub const MAX_OCSP_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspStatus {
    Good,
    Revoked,
    /// The responder says it does not know the certificate: not evidence of anything.
    Unknown,
}

/// The CA that issued the certificate being checked.
pub(super) struct Issuer<'a> {
    pub subject: &'a [u8],
    pub key: &'a PublicKey<'a>,
    pub key_bits: &'a [u8],
}

fn hash_of(oid: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if oid == OID_SHA1 {
        Some(crate::crypto::sha1::sha1(data).to_vec())
    } else if oid == OID_SHA256 {
        Some(sha2::sha256(data).to_vec())
    } else {
        None
    }
}

/// Verifies a stapled response for `cert` issued by `issuer` at time `now`.
pub(super) fn verify_response(der: &[u8], cert: &Certificate<'_>, issuer: &Issuer<'_>, now: u64) -> Res<OcspStatus> {
    if der.len() > MAX_OCSP_BYTES {
        return bad("OCSP response too large");
    }
    let mut top = Der::new(der);
    let (resp, _) = top.expect(T_SEQ)?;
    top.finish()?;
    let mut r = Der::new(resp);
    let (status, _) = r.expect(T_ENUM)?;
    if status != [0] {
        return bad("OCSP responseStatus is not successful");
    }
    let (rb, _) = r.expect(T_CTX0)?;
    r.finish()?;
    let mut rb = Der::new(rb);
    let (rbs, _) = rb.expect(T_SEQ)?;
    rb.finish()?;
    let mut rbs = Der::new(rbs);
    let (ty, _) = rbs.expect(T_OID)?;
    if ty != OID_OCSP_BASIC {
        return bad("OCSP response type is not id-pkix-ocsp-basic");
    }
    let (basic_oct, _) = rbs.expect(T_OCTS)?;
    rbs.finish()?;

    let mut b = Der::new(basic_oct);
    let (basic, _) = b.expect(T_SEQ)?;
    b.finish()?;
    let mut b = Der::new(basic);
    let (tbs_content, tbs_raw) = b.expect(T_SEQ)?;
    let (alg, _) = b.expect(T_SEQ)?;
    let sig_alg = parse_sig_alg(alg)?;
    let (sig_bits, _) = b.expect(T_BITS)?;
    let signature = octet_bits(sig_bits)?;
    let certs_block = b.opt(T_CTX0)?;
    b.finish()?;

    // ResponseData
    let mut t = Der::new(tbs_content);
    if let Some((v, _)) = t.opt(T_CTX0)? {
        if v != [0x02, 0x01, 0x00] {
            return bad("OCSP response version");
        }
    }
    let (rid_tag, rid, _) = t.read()?;
    let (pa_tag, pa, _) = t.read()?;
    parse_time(pa_tag, pa)?; // producedAt: well-formed; the validity window below is what is enforced
    let (singles, _) = t.expect(T_SEQ)?;
    // responseExtensions [1] are ignored (nonce etc.); critical ones cannot be honoured, so refuse them
    if let Some((exts, _)) = t.opt(0xa1)? {
        let mut e = Der::new(exts);
        let (seq, _) = e.expect(T_SEQ)?;
        e.finish()?;
        let mut s = Der::new(seq);
        while !s.is_empty() {
            let (ext, _) = s.expect(T_SEQ)?;
            let mut x = Der::new(ext);
            x.expect(T_OID)?;
            if let Some((c, _)) = x.opt(T_BOOL)? {
                if boolean(c)? {
                    return Err(CertError::UnsupportedCriticalExtension);
                }
            }
        }
    }
    t.finish()?;

    // who may sign
    let responder_matches = |subject: &[u8], key_bits: &[u8]| -> bool {
        match rid_tag {
            0xa1 => {
                // byName: [1] EXPLICIT Name
                let mut n = Der::new(rid);
                matches!(n.expect(T_SEQ), Ok((_, raw)) if raw == subject)
            }
            0xa2 => {
                // byKey: [2] EXPLICIT OCTET STRING (SHA-1 of the key bits)
                let mut n = Der::new(rid);
                matches!(n.expect(T_OCTS), Ok((h, _)) if h == crate::crypto::sha1::sha1(key_bits))
            }
            _ => false,
        }
    };
    let signed_ok = if responder_matches(issuer.subject, issuer.key_bits) {
        verify_signature(sig_alg, issuer.key, tbs_raw, signature)
    } else {
        // a delegated responder: a certificate the CA issued directly, allowed to sign OCSP, valid now
        let mut ok = false;
        if let Some((blk, _)) = certs_block {
            let mut bd = Der::new(blk);
            let (list, _) = bd.expect(T_SEQ)?;
            bd.finish()?;
            let mut l = Der::new(list);
            while !l.is_empty() {
                let (_, raw) = l.expect(T_SEQ)?;
                let Ok(rc) = Certificate::parse(raw) else { continue };
                if !responder_matches(rc.subject, rc.key_bits) || rc.issuer != issuer.subject {
                    continue;
                }
                if rc.eku_ocsp_signing != Some(true) || rc.is_ca || check_validity(&rc, now).is_err() {
                    continue;
                }
                if !rc.signed_by(issuer.key) {
                    continue;
                }
                if matches!(rc.key_usage, Some(ku) if ku & KU_DIGITAL_SIGNATURE == 0) {
                    continue;
                }
                if verify_signature(sig_alg, &rc.key, tbs_raw, signature) {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    if !signed_ok {
        return Err(CertError::BadSignature);
    }

    // find the SingleResponse for this certificate
    let mut s = Der::new(singles);
    let mut found: Option<OcspStatus> = None;
    while !s.is_empty() {
        let (single, _) = s.expect(T_SEQ)?;
        let mut x = Der::new(single);
        let (cid, _) = x.expect(T_SEQ)?;
        let (st_tag, _, _) = x.read()?;
        let (tu_tag, tu, _) = x.read()?;
        let this_update = parse_time(tu_tag, tu)?;
        let next_update = match x.opt(T_CTX0)? {
            Some((n, _)) => {
                let mut nd = Der::new(n);
                let (nt, nv, _) = nd.read()?;
                nd.finish()?;
                Some(parse_time(nt, nv)?)
            }
            None => None,
        };
        // singleExtensions [1] ignored
        let mut c = Der::new(cid);
        let (halg, _) = c.expect(T_SEQ)?;
        let (name_hash, _) = c.expect(T_OCTS)?;
        let (key_hash, _) = c.expect(T_OCTS)?;
        let (serial, _) = c.expect(T_INT)?;
        c.finish()?;
        let (hoid, _) = alg_id(halg)?;
        let (Some(nh), Some(kh)) = (hash_of(hoid, issuer.subject_for_hash(cert)), hash_of(hoid, issuer.key_bits)) else {
            continue; // a hash algorithm we do not know: this entry cannot be matched
        };
        if nh != name_hash || kh != key_hash || strip_zeros_pub(serial) != strip_zeros_pub(cert.serial) {
            continue;
        }
        if this_update > now.saturating_add(SKEW) {
            return bad("OCSP response is not valid yet");
        }
        match next_update {
            Some(n) if now <= n.saturating_add(SKEW) => {}
            Some(_) => return bad("OCSP response is stale"),
            None => return bad("OCSP response has no nextUpdate"),
        }
        found = Some(match st_tag {
            0x80 => OcspStatus::Good,
            0xa1 => OcspStatus::Revoked,
            0x82 => OcspStatus::Unknown,
            _ => return bad("OCSP certStatus"),
        });
        break;
    }
    found.ok_or(CertError::Malformed("OCSP response does not cover this certificate"))
}

fn strip_zeros_pub(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| b == 0).count();
    &s[n.min(s.len().saturating_sub(1))..]
}

impl Issuer<'_> {
    /// The OCSP issuerNameHash covers the DER of the NAME the certificate carries as its issuer.
    fn subject_for_hash<'c>(&self, cert: &'c Certificate<'_>) -> &'c [u8] {
        cert.issuer
    }
}
