//! Ephemeral key exchange groups for TLS 1.3 (RFC 8446 section 4.2.8): x25519, secp256r1, secp384r1 and the
//! post-quantum hybrid X25519MLKEM768 (codepoint 0x11EC, ML-KEM-768 first, then X25519; TLS 1.3 only).
//!
//! Private scalars are used only through constant-time code (`x25519`, `crypto::ecdsa_ct`) and are wiped when the
//! `Ephemeral` is dropped. Peer shares are fully validated (length, curve membership, low-order points) before use;
//! an invalid share makes `agree` return `None`, which callers turn into an `illegal_parameter` alert.
//! Status: Implemented; checked against OpenSSL-derived vectors, round trips, and live interop.

use super::mlkem;
use super::random;
use super::util::zeroize;
use super::x25519;
use crate::crypto::ecdsa_ct::CtCurve;
use std::io;

pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
/// RFC 7919 finite-field groups, TLS 1.3 only, never in the default list (opt in with `with_groups`).
pub const GROUP_FFDHE2048: u16 = 0x0100;
pub const GROUP_FFDHE3072: u16 = 0x0101;
pub const GROUP_FFDHE4096: u16 = 0x0102;
pub const GROUP_FFDHE6144: u16 = 0x0103;
pub const GROUP_FFDHE8192: u16 = 0x0104;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    X25519,
    Secp256r1,
    Secp384r1,
    /// ML-KEM-768 + X25519 hybrid: the shared secret is the two secrets concatenated (ML-KEM first). TLS 1.3 only.
    X25519MlKem768,
    /// RFC 7919 FFDHE groups (TLS 1.3 only; opt-in, see `ffdhe`).
    Ffdhe2048,
    Ffdhe3072,
    Ffdhe4096,
    Ffdhe6144,
    Ffdhe8192,
}

impl Group {
    /// Every group this crate implements, in the default preference order.
    pub const ALL: [Group; 4] = [Group::X25519MlKem768, Group::X25519, Group::Secp256r1, Group::Secp384r1];

    /// Every group that can be negotiated when listed: the defaults plus the opt-in FFDHE groups.
    pub const EVERY: [Group; 9] = [
        Group::X25519MlKem768,
        Group::X25519,
        Group::Secp256r1,
        Group::Secp384r1,
        Group::Ffdhe2048,
        Group::Ffdhe3072,
        Group::Ffdhe4096,
        Group::Ffdhe6144,
        Group::Ffdhe8192,
    ];

    /// Whether TLS 1.2 may use this group (the hybrid and the FFDHE groups are TLS 1.3 only here).
    pub fn tls12_ok(self) -> bool {
        self != Group::X25519MlKem768 && self.ffdhe_bits().is_none()
    }
    /// The modulus size in bits for an FFDHE group.
    pub fn ffdhe_bits(self) -> Option<usize> {
        match self {
            Group::Ffdhe2048 => Some(2048),
            Group::Ffdhe3072 => Some(3072),
            Group::Ffdhe4096 => Some(4096),
            Group::Ffdhe6144 => Some(6144),
            Group::Ffdhe8192 => Some(8192),
            _ => None,
        }
    }
    pub fn is_hybrid(self) -> bool {
        self == Group::X25519MlKem768
    }

    pub fn code(self) -> u16 {
        match self {
            Group::X25519 => GROUP_X25519,
            Group::Secp256r1 => GROUP_SECP256R1,
            Group::Secp384r1 => GROUP_SECP384R1,
            Group::X25519MlKem768 => GROUP_X25519_MLKEM768,
            Group::Ffdhe2048 => GROUP_FFDHE2048,
            Group::Ffdhe3072 => GROUP_FFDHE3072,
            Group::Ffdhe4096 => GROUP_FFDHE4096,
            Group::Ffdhe6144 => GROUP_FFDHE6144,
            Group::Ffdhe8192 => GROUP_FFDHE8192,
        }
    }
    pub fn from_code(c: u16) -> Option<Group> {
        Group::EVERY.into_iter().find(|g| g.code() == c)
    }
    /// Length of a *client's* key_share key_exchange field for this group.
    pub fn share_len(self) -> usize {
        match self {
            Group::X25519 => 32,
            Group::Secp256r1 => 65,
            Group::Secp384r1 => 97,
            Group::X25519MlKem768 => mlkem::EK_LEN + 32,
            g => g.ffdhe_bits().map_or(0, |b| b / 8),
        }
    }
    /// Length of a *server's* key_share key_exchange field (the hybrid answers with an ML-KEM ciphertext).
    pub fn server_share_len(self) -> usize {
        match self {
            Group::X25519MlKem768 => mlkem::CT_LEN + 32,
            g => g.share_len(),
        }
    }
    fn curve(self) -> Option<CtCurve> {
        match self {
            Group::X25519 | Group::X25519MlKem768 => None,
            Group::Secp256r1 => CtCurve::by_name("nistp256"),
            Group::Secp384r1 => CtCurve::by_name("nistp384"),
            _ => None,
        }
    }
}

/// The shared secret of a key exchange. Up to 64 bytes for the curves and the hybrid, up to 1024 for FFDHE (so not a
/// `hashalg::Secret`, which holds at most 64). Zeroed on drop, constant-time comparison.
#[derive(Clone)]
pub struct Shared(Vec<u8>);

impl Shared {
    pub fn from_slice(b: &[u8]) -> Shared {
        Shared(b.to_vec())
    }
    pub fn zeros(len: usize) -> Shared {
        Shared(vec![0u8; len])
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Shared {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}
impl PartialEq for Shared {
    fn eq(&self, o: &Shared) -> bool {
        self.0.len() == o.0.len() && crate::crypto::ct::eq(&self.0, &o.0)
    }
}
impl Eq for Shared {}
impl std::ops::Deref for Shared {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Shared(<{} bytes>)", self.0.len())
    }
}

/// One side's ephemeral key pair for a single handshake.
pub struct Ephemeral {
    group: Group,
    secret: Vec<u8>,
    public: Vec<u8>,
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        zeroize(&mut self.secret);
    }
}

impl Ephemeral {
    pub fn generate(group: Group) -> io::Result<Ephemeral> {
        match group {
            Group::X25519MlKem768 => {
                // secret = ML-KEM decapsulation key (2400) || X25519 scalar (32); public = ek || X25519 public
                let (dk, ek) = mlkem::keygen()?;
                let mut k = random::array::<32>()?;
                let xp = x25519::x25519_base(&k);
                let mut secret = dk.to_bytes().to_vec();
                secret.extend_from_slice(&k);
                zeroize(&mut k);
                let mut public = ek.to_vec();
                public.extend_from_slice(&xp);
                super::ctmark::public(&public);
                Ok(Ephemeral { group, secret, public })
            }
            Group::X25519 => {
                let mut k = random::array::<32>()?;
                let public = x25519::x25519_base(&k).to_vec();
                super::ctmark::public(&public);
                let e = Ephemeral { group, secret: k.to_vec(), public };
                zeroize(&mut k);
                Ok(e)
            }
            g if g.ffdhe_bits().is_some() => {
                let (secret, public) = super::ffdhe::generate(g.ffdhe_bits().unwrap_or(2048))?;
                Ok(Ephemeral { group, secret, public })
            }
            _ => {
                let c = group.curve().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "curve unavailable"))?;
                let d = c
                    .generate_scalar()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "could not draw an ephemeral scalar"))?;
                let public = c
                    .public_key(&d)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "could not derive the public point"))?;
                super::ctmark::public(&public);
                Ok(Ephemeral { group, secret: d, public })
            }
        }
    }

    /// The server's side of the exchange: answers the client's share. Returns the ephemeral whose `public()` is the
    /// server's key_share and the shared secret, or `None` when the client's share is invalid. For the plain
    /// groups this is `generate` + `agree`; for the hybrid it encapsulates to the client's ML-KEM key.
    pub fn accept(group: Group, client_share: &[u8]) -> io::Result<Option<(Ephemeral, Shared)>> {
        if group != Group::X25519MlKem768 {
            let e = Ephemeral::generate(group)?;
            return Ok(e.agree(client_share).map(|s| (e, s)));
        }
        if client_share.len() != mlkem::EK_LEN + 32 {
            return Ok(None);
        }
        let Some((ct, mut kem)) = mlkem::encaps(&client_share[..mlkem::EK_LEN])? else {
            return Ok(None);
        };
        let mut k = random::array::<32>()?;
        let xp = x25519::x25519_base(&k);
        let peer: [u8; 32] = client_share[mlkem::EK_LEN..].try_into().unwrap();
        let xs = x25519::shared_secret(&k, &peer);
        zeroize(&mut k);
        let Some(mut xs) = xs else {
            zeroize(&mut kem);
            return Ok(None);
        };
        let mut both = [0u8; 64];
        both[..32].copy_from_slice(&kem);
        both[32..].copy_from_slice(&xs);
        let secret = Shared::from_slice(&both);
        zeroize(&mut kem);
        zeroize(&mut xs);
        zeroize(&mut both);
        let mut public = ct.to_vec();
        public.extend_from_slice(&xp);
        super::ctmark::public(&public);
        Ok(Some((Ephemeral { group, secret: Vec::new(), public }, secret)))
    }

    pub fn group(&self) -> Group {
        self.group
    }

    /// The key_share key_exchange bytes to send.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The shared secret with the peer's share: the raw X25519 output, or the X coordinate for the NIST curves.
    /// `None` when the peer share is malformed, not on the curve, or a low-order point.
    pub fn agree(&self, peer: &[u8]) -> Option<Shared> {
        match self.group {
            Group::X25519MlKem768 => {
                // `peer` is the server's share: ML-KEM ciphertext || X25519 public
                if peer.len() != mlkem::CT_LEN + 32 || self.secret.len() != mlkem::DK_LEN + 32 {
                    return None;
                }
                let dk = mlkem::DecapsKey::from_bytes(self.secret[..mlkem::DK_LEN].try_into().ok()?);
                let mut kem = dk.decaps(&peer[..mlkem::CT_LEN])?;
                let k: [u8; 32] = self.secret[mlkem::DK_LEN..].try_into().ok()?;
                let xp: [u8; 32] = peer[mlkem::CT_LEN..].try_into().ok()?;
                let mut xs = x25519::shared_secret(&k, &xp)?;
                let mut both = [0u8; 64];
                both[..32].copy_from_slice(&kem);
                both[32..].copy_from_slice(&xs);
                let out = Shared::from_slice(&both);
                zeroize(&mut kem);
                zeroize(&mut xs);
                zeroize(&mut both);
                Some(out)
            }
            Group::X25519 => {
                let peer: [u8; 32] = peer.try_into().ok()?;
                let k: [u8; 32] = self.secret.as_slice().try_into().ok()?;
                let mut s = x25519::shared_secret(&k, &peer)?;
                let out = Shared::from_slice(&s);
                zeroize(&mut s);
                Some(out)
            }
            g if g.ffdhe_bits().is_some() => {
                let mut z = super::ffdhe::agree(g.ffdhe_bits()?, &self.secret, peer)?;
                let out = Shared::from_slice(&z);
                zeroize(&mut z);
                Some(out)
            }
            g => {
                let c = g.curve()?;
                let mut s = c.ecdh(&self.secret, peer)?;
                let out = Shared::from_slice(&s);
                zeroize(&mut s);
                Some(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::util::{hex, unhex};

    // Vectors made with OpenSSL 3.0 (`openssl ecparam -genkey`, `openssl pkeyutl -derive`).
    fn fixed(group: Group, d: &str, peer: &str, want: &str) {
        let e = Ephemeral { group, secret: unhex(d).unwrap(), public: Vec::new() };
        let got = e.agree(&unhex(peer).unwrap()).expect("valid peer");
        assert_eq!(hex(got.as_slice()), want);
    }

    #[test]
    fn p256_matches_openssl() {
        fixed(
            Group::Secp256r1,
            "0b487c61323b494d0c2e33de98e585636f9417b3ca249de01a056160c19f6e4b",
            "04d223b7ff14310e3c5081d64040930dd2e6b248210b86e7dafe72948e307c4977d3516e97d489ae208c905ee04ce233c717a669ff3f734a47cb175ad9267bd32c",
            "43f49180c80a435326e3304c54d6ac16bf744cac9c4f34eb153ee20689af76e2",
        );
    }

    #[test]
    fn p384_matches_openssl() {
        fixed(
            Group::Secp384r1,
            "910883e65f2a2d4a1fe6a727fd4f78b3433c30a9202dfc836e4f24f7322655f34ade1ad6500c7ae0825410e652df8f11",
            "04bab0e4d4e4a788b22a22d3567f3d943382277b648aca1c1baa0ad04391287df5111542818759e78de296a38a35135486cece381f698cf9c9542efd8898138fb5e7b52f4c8ea6659f3b1e5f5ba046922f02721198aa7f362a508734a80c9a87ff",
            "7b185414d6d81af071153d5c0b1fc7c7975ba7343f4fd91b69ae91522b19b246bec5fad298c56809cd5f873c450aebd1",
        );
    }

    #[test]
    fn both_sides_agree_for_every_group() {
        for g in Group::ALL.into_iter().filter(|g| !g.is_hybrid()) {
            let (a, b) = (Ephemeral::generate(g).unwrap(), Ephemeral::generate(g).unwrap());
            assert_eq!(a.public().len(), g.share_len());
            assert_eq!(a.agree(b.public()).unwrap(), b.agree(a.public()).unwrap(), "{g:?}");
            assert!(a.public() != b.public());
        }
    }

    #[test]
    fn group_codes_round_trip() {
        for g in Group::EVERY {
            assert_eq!(Group::from_code(g.code()), Some(g));
        }
        assert!(Group::ALL.iter().all(|g| g.ffdhe_bits().is_none()), "FFDHE is never a default");
        assert_eq!(Group::from_code(0x0019), None); // secp521r1 is not offered
        assert_eq!(Group::from_code(0x0100), Some(Group::Ffdhe2048));
        assert_eq!(Group::from_code(0x0105), None); // no ffdhe10240
    }

    #[test]
    fn invalid_peer_shares_are_rejected() {
        for g in [Group::Secp256r1, Group::Secp384r1] {
            let a = Ephemeral::generate(g).unwrap();
            let good = Ephemeral::generate(g).unwrap().public().to_vec();
            assert!(a.agree(&good).is_some());
            assert!(a.agree(&good[..good.len() - 1]).is_none(), "short");
            let mut long = good.clone();
            long.push(0);
            assert!(a.agree(&long).is_none(), "long");
            let mut compressed = good.clone();
            compressed[0] = 2;
            assert!(a.agree(&compressed).is_none(), "not uncompressed");
            let mut off_curve = good.clone();
            let last = off_curve.len() - 1;
            off_curve[last] ^= 1;
            assert!(a.agree(&off_curve).is_none(), "off the curve");
            let mut zero = vec![0u8; g.share_len()];
            zero[0] = 4;
            assert!(a.agree(&zero).is_none(), "(0,0) is not on the curve");
            let mut big = vec![0xffu8; g.share_len()];
            big[0] = 4;
            assert!(a.agree(&big).is_none(), "coordinates >= p");
            assert!(a.agree(&[]).is_none());
        }
        let x = Ephemeral::generate(Group::X25519).unwrap();
        assert!(x.agree(&[0u8; 32]).is_none(), "all-zero (low order) share");
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(x.agree(&one).is_none(), "u = 1 is low order");
        assert!(x.agree(&[9u8; 31]).is_none(), "short");
        assert!(x.agree(&[9u8; 33]).is_none(), "long");
    }

    #[test]
    fn a_curve_share_is_not_accepted_by_another_group() {
        let p256 = Ephemeral::generate(Group::Secp256r1).unwrap();
        let p384 = Ephemeral::generate(Group::Secp384r1).unwrap();
        assert!(p256.agree(p384.public()).is_none());
        assert!(p384.agree(p256.public()).is_none());
    }

    #[test]
    fn hybrid_client_and_server_agree_on_64_bytes() {
        let g = Group::X25519MlKem768;
        let c = Ephemeral::generate(g).unwrap();
        assert_eq!(c.public().len(), 1216);
        let (srv, s_secret) = Ephemeral::accept(g, c.public()).unwrap().expect("valid share");
        assert_eq!(srv.public().len(), 1120);
        assert_eq!(srv.public().len(), g.server_share_len());
        let c_secret = c.agree(srv.public()).unwrap();
        assert_eq!(c_secret, s_secret);
        assert_eq!(c_secret.as_slice().len(), 64);
        assert_eq!(Group::from_code(0x11ec), Some(g));
        assert!(!g.tls12_ok());
    }

    #[test]
    fn hybrid_invalid_shares_are_refused() {
        let g = Group::X25519MlKem768;
        let c = Ephemeral::generate(g).unwrap();
        let good = c.public().to_vec();
        assert!(Ephemeral::accept(g, &good[..good.len() - 1]).unwrap().is_none(), "short");
        let mut bad_ek = good.clone();
        bad_ek[0] = 0xff;
        bad_ek[1] |= 0x0f;
        assert!(Ephemeral::accept(g, &bad_ek).unwrap().is_none(), "ML-KEM key with a coefficient >= q");
        let mut low = good.clone();
        let n = low.len();
        low[n - 32..].fill(0);
        assert!(Ephemeral::accept(g, &low).unwrap().is_none(), "low-order X25519 part");
        let (srv, _) = Ephemeral::accept(g, &good).unwrap().unwrap();
        assert!(c.agree(&srv.public()[..1119]).is_none(), "short server share");
        let mut xlow = srv.public().to_vec();
        let n = xlow.len();
        xlow[n - 32..].fill(0);
        assert!(c.agree(&xlow).is_none(), "low-order X25519 in the server share");
        // a damaged ciphertext is not an error (implicit rejection) but gives a different secret
        let mut dmg = srv.public().to_vec();
        dmg[5] ^= 1;
        let a = c.agree(srv.public()).unwrap();
        let b = c.agree(&dmg).unwrap();
        assert_ne!(a, b);
    }
}
