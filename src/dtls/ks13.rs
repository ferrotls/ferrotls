//! DTLS 1.3 key schedule (RFC 9147 section 5.9): the TLS 1.3 schedule with the HKDF label prefix "dtls13" instead of "tls13 ",
//! plus the record-number-encryption key `sn`.

use crate::tls::aead::Alg;
use crate::tls::hashalg::{hkdf_expand, hkdf_extract, hmac, HashAlg, Secret};
use crate::tls::util::zeroize;

pub(crate) const DTLS_PREFIX: &str = "dtls13";
#[cfg(test)]
pub(crate) const TLS_PREFIX: &str = "tls13 ";

/// HKDF-Expand-Label with a chosen prefix (`"dtls13"` here; `"tls13 "` is only used by the unit tests to tie this code to the TLS one).
pub(crate) fn expand_label(prefix: &str, alg: HashAlg, secret: &[u8], label: &str, context: &[u8], out: &mut [u8]) {
    let full = prefix.len() + label.len();
    assert!(full <= 255 && context.len() <= 255 && out.len() <= 0xffff, "fixed, in-range arguments");
    let mut info = Vec::with_capacity(4 + full + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full as u8);
    info.extend_from_slice(prefix.as_bytes());
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(alg, secret, &info, out).expect("output within the HKDF limit");
}

/// The schedule for one hash, with a fixed prefix.
#[derive(Clone, Copy)]
pub(crate) struct Ks {
    pub hash: HashAlg,
    prefix: &'static str,
}

impl Ks {
    pub fn dtls(hash: HashAlg) -> Ks {
        Ks { hash, prefix: DTLS_PREFIX }
    }
    #[cfg(test)]
    pub fn tls_for_tests(hash: HashAlg) -> Ks {
        Ks { hash, prefix: TLS_PREFIX }
    }
    fn label(&self, secret: &Secret, label: &str, ctx: &[u8], len: usize) -> Secret {
        let mut out = Secret::zeros(len);
        expand_label(self.prefix, self.hash, secret.as_slice(), label, ctx, out.as_mut_slice());
        out
    }
    pub fn empty_hash(&self) -> Secret {
        self.hash.digest(b"")
    }
    /// Derive-Secret(secret, label, transcript hash).
    pub fn derive(&self, secret: &Secret, label: &str, th: &Secret) -> Secret {
        self.label(secret, label, th.as_slice(), self.hash.len())
    }
    #[allow(dead_code)] // kept: the 0-RTT key schedule uses `early_secret_with`; this is the no-PSK shorthand
    pub fn early_secret(&self) -> Secret {
        self.early_secret_with(None)
    }
    /// The early secret of a resumed handshake: the PSK takes the place of the zero input (RFC 8446 section 7.1).
    pub fn early_secret_with(&self, psk: Option<&Secret>) -> Secret {
        let zeros = vec![0u8; self.hash.len()];
        hkdf_extract(self.hash, &zeros, psk.map(|p| p.as_slice()).unwrap_or(&zeros))
    }
    /// The key of the PSK binder: Derive-Secret(early_secret, "res binder", "").
    pub fn binder_key(&self, early: &Secret) -> Secret {
        self.derive(early, "res binder", &self.empty_hash())
    }
    /// The binder key of an external PSK: Derive-Secret(early_secret, "ext binder", "") (RFC 8446 section 7.1).
    pub fn binder_key_external(&self, early: &Secret) -> Secret {
        self.derive(early, "ext binder", &self.empty_hash())
    }
    /// resumption_master_secret = Derive-Secret(master, "res master", transcript through the client Finished).
    pub fn resumption_master(&self, master: &Secret, th_through_client_finished: &Secret) -> Secret {
        self.derive(master, "res master", th_through_client_finished)
    }
    /// The PSK of one ticket: HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length).
    pub fn resumption_psk(&self, resumption_master: &Secret, nonce: &[u8]) -> Secret {
        self.label(resumption_master, "resumption", nonce, self.hash.len())
    }
    pub fn handshake_secret(&self, early: &Secret, ecdhe: &[u8]) -> Secret {
        let salt = self.derive(early, "derived", &self.empty_hash());
        hkdf_extract(self.hash, salt.as_slice(), ecdhe)
    }
    pub fn master_secret(&self, handshake: &Secret) -> Secret {
        let salt = self.derive(handshake, "derived", &self.empty_hash());
        hkdf_extract(self.hash, salt.as_slice(), &vec![0u8; self.hash.len()])
    }
    pub fn finished(&self, base_key: &Secret, th: &Secret) -> Secret {
        let fk = self.label(base_key, "finished", b"", self.hash.len());
        hmac(self.hash, fk.as_slice(), th.as_slice())
    }
    /// application_traffic_secret_N+1.
    pub fn next_traffic_secret(&self, secret: &Secret) -> Secret {
        self.label(secret, "traffic upd", b"", self.hash.len())
    }
    pub fn traffic_keys(&self, secret: &Secret, alg: Alg) -> Keys13 {
        let mut k = Keys13 { alg, key: [0; 32], iv: [0; 12], sn: [0; 32] };
        let n = alg.key_len();
        expand_label(self.prefix, self.hash, secret.as_slice(), "key", b"", &mut k.key[..n]);
        expand_label(self.prefix, self.hash, secret.as_slice(), "iv", b"", &mut k.iv);
        expand_label(self.prefix, self.hash, secret.as_slice(), "sn", b"", &mut k.sn[..n]);
        k
    }
    /// RFC 8446 section 7.5 exporter (the label prefix applies here too in DTLS 1.3).
    pub fn export(&self, exporter_secret: &Secret, label: &str, context: Option<&[u8]>, out: &mut [u8]) {
        let derived = self.label(exporter_secret, label, self.empty_hash().as_slice(), self.hash.len());
        let ctx_hash = self.hash.digest(context.unwrap_or(&[]));
        expand_label(self.prefix, self.hash, derived.as_slice(), "exporter", ctx_hash.as_slice(), out);
    }
}

/// Record protection keys of one epoch and direction.
pub(crate) struct Keys13 {
    pub alg: Alg,
    pub key: [u8; 32],
    pub iv: [u8; 12],
    pub sn: [u8; 32],
}

impl Drop for Keys13 {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.iv);
        zeroize(&mut self.sn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::keysched as k;

    #[test]
    fn with_the_tls_prefix_the_schedule_equals_the_tls_one_and_the_dtls_prefix_changes_everything() {
        for (hash, alg) in [(HashAlg::Sha256, Alg::Aes128Gcm), (HashAlg::Sha384, Alg::Aes256Gcm), (HashAlg::Sha256, Alg::ChaCha20Poly1305)] {
            let (t, d) = (Ks::tls_for_tests(hash), Ks::dtls(hash));
            let shared = [7u8; 32];
            let th = hash.digest(b"transcript");
            let (e, e2) = (t.early_secret(), k::early_secret(hash, None));
            assert_eq!(e.as_slice(), e2.as_slice());
            let (h, h2) = (t.handshake_secret(&e, &shared), k::handshake_secret(hash, &e2, &shared));
            assert_eq!(h.as_slice(), h2.as_slice());
            let (m, m2) = (t.master_secret(&h), k::master_secret(hash, &h2));
            assert_eq!(m.as_slice(), m2.as_slice());
            assert_eq!(t.derive(&h, "c hs traffic", &th).as_slice(), k::derive_secret(hash, &h2, "c hs traffic", &th).as_slice());
            assert_eq!(t.finished(&h, &th).as_slice(), k::finished_verify_data(hash, &h2, &th).as_slice());
            assert_eq!(t.next_traffic_secret(&m).as_slice(), k::next_application_secret(hash, &m2).as_slice());
            let (tk, tk2) = (t.traffic_keys(&m, alg), k::traffic_keys(&m2, alg));
            assert_eq!((&tk.key, &tk.iv), (&tk2.key, &tk2.iv));
            // the DTLS prefix gives different secrets everywhere
            let hd = d.handshake_secret(&d.early_secret(), &shared);
            assert_ne!(hd.as_slice(), h.as_slice());
            assert_ne!(d.derive(&hd, "c hs traffic", &th).as_slice(), t.derive(&h, "c hs traffic", &th).as_slice());
            assert_ne!(d.traffic_keys(&m, alg).key, tk.key);
            // the sn key is not the write key
            assert_ne!(tk.sn, tk.key);
        }
    }

    #[test]
    fn resumption_secrets_with_the_tls_prefix_equal_the_tls_ones() {
        let hash = HashAlg::Sha256;
        let t = Ks::tls_for_tests(hash);
        let psk = Secret::from_slice(&[3u8; 32]);
        let (e, e2) = (t.early_secret_with(Some(&psk)), k::early_secret(hash, Some(&psk)));
        assert_eq!(e.as_slice(), e2.as_slice());
        assert_eq!(t.binder_key(&e).as_slice(), k::binder_key(hash, &e2).as_slice());
        let m = Secret::from_slice(&[5u8; 32]);
        let th = hash.digest(b"through client finished");
        assert_eq!(t.resumption_master(&m, &th).as_slice(), k::resumption_master(hash, &m, &th).as_slice());
        let rm = t.resumption_master(&m, &th);
        assert_eq!(t.resumption_psk(&rm, &[1]).as_slice(), k::resumption_psk(hash, &rm, &[1]).as_slice());
        // the DTLS prefix gives other values
        let d = Ks::dtls(hash);
        assert_ne!(d.resumption_psk(&rm, &[1]).as_slice(), t.resumption_psk(&rm, &[1]).as_slice());
        assert_ne!(d.binder_key(&d.early_secret_with(Some(&psk))).as_slice(), t.binder_key(&e).as_slice());
    }

    #[test]
    fn exporter_with_the_tls_prefix_matches_the_tls_exporter() {
        use crate::tls::keylog::Exporter;
        let hash = HashAlg::Sha256;
        let secret = Secret::from_slice(&[9u8; 32]);
        let mut a = [0u8; 40];
        Ks::tls_for_tests(hash).export(&secret, "EXPERIMENTAL-x", Some(b"ctx"), &mut a);
        let mut b = [0u8; 40];
        // the TLS exporter derives from the exporter_master_secret the same way
        let e = Exporter::V13 { hash, secret: secret.clone() };
        e.export(b"EXPERIMENTAL-x", Some(b"ctx"), &mut b).unwrap();
        assert_eq!(a, b);
    }
}
