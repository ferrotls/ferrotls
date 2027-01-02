//! HelloRetryRequest cookies for TLS 1.3 (RFC 8446 section 4.2.2). A cookie lets a server keep no state between its HelloRetryRequest and
//! the second ClientHello: it carries what is needed to rebuild the transcript (cipher suite, requested group, the client's
//! legacy_session_id and the hash of the first ClientHello), authenticated with an HMAC-SHA-256 under a server secret and valid for a short
//! time. Not bound to a network address (this layer does not know one); see `stateless_hello_retry` for the stateless front-end.

use super::handshake::{self as hs, put_u16, put_vec8};
use super::hmac;
use super::util::ct_eq;

const VERSION: u8 = 1;
const LABEL: &[u8] = b"ferrotls tls13 hrr cookie v1";

/// The server's cookie settings.
#[derive(Clone)]
pub struct RetryCookies {
    key: [u8; 32],
    pub(crate) lifetime: u64,
    /// Send a cookie-only HelloRetryRequest even when the client's key share is usable (proves the client answers before any key exchange).
    pub(crate) always: bool,
}

/// What a cookie carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CookieData {
    pub(crate) suite: u16,
    /// 0 = the request named no group (cookie only)
    pub(crate) group: u16,
    pub(crate) session_id: Vec<u8>,
    /// the client random of the first ClientHello (the second must repeat it)
    pub(crate) random: Vec<u8>,
    pub(crate) ch1_hash: Vec<u8>,
}

impl RetryCookies {
    /// `secret`: at least 16 bytes of server-side secret (all servers that should accept each other's cookies share it).
    pub fn new(secret: &[u8], lifetime_secs: u32, always: bool) -> Result<RetryCookies, String> {
        if secret.len() < 16 {
            return Err("the cookie secret needs at least 16 bytes".into());
        }
        if lifetime_secs == 0 {
            return Err("the cookie lifetime must be at least one second".into());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(hmac::hmac_sha256(secret, b"ferrotls tls13 hrr cookie key").as_ref());
        Ok(RetryCookies { key, lifetime: u64::from(lifetime_secs), always })
    }

    fn mac(&self, body: &[u8]) -> [u8; 32] {
        let mut data = LABEL.to_vec();
        data.extend_from_slice(body);
        let mut out = [0u8; 32];
        out.copy_from_slice(hmac::hmac_sha256(&self.key, &data).as_ref());
        out
    }

    pub(crate) fn seal(&self, now: u64, d: &CookieData) -> Vec<u8> {
        let mut b = vec![VERSION];
        b.extend_from_slice(&now.to_be_bytes());
        put_u16(&mut b, d.suite);
        put_u16(&mut b, d.group);
        put_vec8(&mut b, &d.session_id);
        put_vec8(&mut b, &d.random);
        put_vec8(&mut b, &d.ch1_hash);
        let tag = self.mac(&b);
        b.extend_from_slice(&tag);
        b
    }

    /// `None` for anything that was not issued by a holder of the secret, is malformed, too old, or from the future.
    pub(crate) fn open(&self, now: u64, cookie: &[u8]) -> Option<CookieData> {
        if cookie.len() < 1 + 8 + 4 + 3 + 32 {
            return None;
        }
        let (body, tag) = cookie.split_at(cookie.len() - 32);
        if !ct_eq(tag, &self.mac(body)) {
            return None;
        }
        if body[0] != VERSION {
            return None;
        }
        let issued = u64::from_be_bytes(body[1..9].try_into().ok()?);
        if issued > now.saturating_add(5) || now.saturating_sub(issued) > self.lifetime {
            return None;
        }
        let mut r = hs::Rd(&body[9..]);
        let suite = r.u16().ok()?;
        let group = r.u16().ok()?;
        let session_id = r.vec8().ok()?.to_vec();
        let random = r.vec8().ok()?.to_vec();
        let ch1_hash = r.vec8().ok()?.to_vec();
        r.done().ok()?;
        Some(CookieData { suite, group, session_id, random, ch1_hash })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> CookieData {
        CookieData { suite: 0x1301, group: 23, session_id: vec![9; 32], random: vec![5; 32], ch1_hash: vec![7; 32] }
    }

    #[test]
    fn roundtrip_and_every_flipped_bit_is_refused() {
        let c = RetryCookies::new(&[1u8; 32], 60, false).unwrap();
        let s = c.seal(1000, &data());
        assert_eq!(c.open(1000, &s), Some(data()));
        assert_eq!(c.open(1030, &s), Some(data()));
        for i in 0..s.len() {
            for bit in 0..8 {
                let mut t = s.clone();
                t[i] ^= 1 << bit;
                assert_eq!(c.open(1000, &t), None, "byte {i} bit {bit}");
            }
        }
        assert_eq!(c.open(1000, &s[..s.len() - 1]), None);
        assert_eq!(c.open(1000, &[]), None);
    }

    #[test]
    fn expiry_future_and_other_secret() {
        let c = RetryCookies::new(&[1u8; 32], 60, false).unwrap();
        let s = c.seal(1000, &data());
        assert_eq!(c.open(1061, &s), None, "expired");
        assert_eq!(c.open(994, &s), None, "from the future beyond the skew");
        assert!(c.open(996, &s).is_some(), "small clock skew tolerated");
        let other = RetryCookies::new(&[2u8; 32], 60, false).unwrap();
        assert_eq!(other.open(1000, &s), None);
        assert!(RetryCookies::new(&[1u8; 15], 60, false).is_err());
        assert!(RetryCookies::new(&[1u8; 16], 0, false).is_err());
    }
}
