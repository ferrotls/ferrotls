//! The protected record layer of an established connection, for either protocol version. TLS 1.3 keeps traffic
//! secrets (so keys can be rotated with KeyUpdate); TLS 1.2 keeps fixed keys (it has no KeyUpdate, and FerroTLS
//! refuses renegotiation).

use super::aead::Alg;
use super::keysched::{self as ks, Secret};
use super::record::{ContentType, RecordError, RecordOpener, RecordSealer, HEADER_LEN, MAX_CIPHERTEXT};
use super::tls12::{Opener12, Sealer12, MAX_CIPHERTEXT12};

pub(super) enum Tx {
    V13 { sealer: RecordSealer, secret: Secret, alg: Alg },
    V12(Sealer12),
}

impl Tx {
    pub(super) fn v13(secret: Secret, alg: Alg) -> Tx {
        Tx::V13 { sealer: RecordSealer::new(&ks::traffic_keys(&secret, alg)), secret, alg }
    }
    pub(super) fn seal(&mut self, ty: ContentType, data: &[u8]) -> Result<Vec<u8>, RecordError> {
        match self {
            Tx::V13 { sealer, .. } => sealer.seal(ty, data),
            Tx::V12(s) => s.seal(ty, data),
        }
    }
    /// Appends the protected record to `out` (TLS 1.3 encrypts it in place; TLS 1.2 copies).
    pub(super) fn seal_into(&mut self, ty: ContentType, data: &[u8], out: &mut Vec<u8>) -> Result<(), RecordError> {
        match self {
            Tx::V13 { sealer, .. } => sealer.seal_into(ty, data, out),
            Tx::V12(s) => {
                out.extend(s.seal(ty, data)?);
                Ok(())
            }
        }
    }
    /// The current traffic secret (TLS 1.3).
    pub(super) fn secret(&self) -> Option<Secret> {
        match self {
            Tx::V13 { secret, .. } => Some(secret.clone()),
            Tx::V12(_) => None,
        }
    }
    /// True when this version has KeyUpdate (TLS 1.3).
    pub(super) fn can_rotate(&self) -> bool {
        matches!(self, Tx::V13 { .. })
    }
    /// Moves to the next sending keys (call right after the KeyUpdate message was sealed). No-op for TLS 1.2.
    pub(super) fn rotate(&mut self) {
        if let Tx::V13 { sealer, secret, alg } = self {
            let next = ks::next_application_secret(alg.hash(), secret);
            *sealer = RecordSealer::new(&ks::traffic_keys(&next, *alg));
            *secret = next; // the old secret is wiped when it is dropped here
        }
    }
}

pub(super) enum Rx {
    V13 { opener: RecordOpener, secret: Secret, alg: Alg },
    V12(Opener12),
}

impl Rx {
    pub(super) fn v13(secret: Secret, alg: Alg) -> Rx {
        Rx::V13 { opener: RecordOpener::new(&ks::traffic_keys(&secret, alg)), secret, alg }
    }
    /// `open` for an owned body: TLS 1.3 decrypts it in place, TLS 1.2 borrows it.
    pub(super) fn open_owned(&mut self, hdr: &[u8; HEADER_LEN], body: Vec<u8>) -> Result<(ContentType, Vec<u8>), RecordError> {
        match self {
            Rx::V13 { opener, .. } => opener.open_owned(hdr, body),
            Rx::V12(o) => o.open(hdr, &body),
        }
    }
    /// The current traffic secret (TLS 1.3).
    pub(super) fn secret(&self) -> Option<Secret> {
        match self {
            Rx::V13 { secret, .. } => Some(secret.clone()),
            Rx::V12(_) => None,
        }
    }
    pub(super) fn max_record(&self) -> usize {
        match self {
            Rx::V13 { .. } => MAX_CIPHERTEXT,
            Rx::V12(_) => MAX_CIPHERTEXT12,
        }
    }
    pub(super) fn is_v13(&self) -> bool {
        matches!(self, Rx::V13 { .. })
    }
    /// Applies a received KeyUpdate. Returns false (and changes nothing) for TLS 1.2.
    pub(super) fn rotate(&mut self) -> bool {
        if let Rx::V13 { opener, secret, alg } = self {
            let next = ks::next_application_secret(alg.hash(), secret);
            *opener = RecordOpener::new(&ks::traffic_keys(&next, *alg));
            *secret = next;
            true
        } else {
            false
        }
    }
}
