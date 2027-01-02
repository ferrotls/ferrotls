//! Key export: the RFC 5705 / RFC 8446 section 7.5 exporter and an opt-in NSS-format key log.
//!
//! The key log writes live traffic secrets, so nothing logs unless the application hands a `KeyLog` to the
//! configuration. `KeyLogFile::from_env()` is a convenience that reads `SSLKEYLOGFILE`, and is only used when the
//! application calls it. Wireshark and similar tools read the format.

use super::hashalg::{HashAlg, Secret};
use super::keysched as ks;
use super::tls12 as t12;
use std::fmt;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// A sink for key log lines (`label`, the connection's `client_random`, and the secret), in NSS key log format.
pub trait KeyLog: Send + Sync {
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]);
}

/// A shared key log, as stored in the preferences.
#[derive(Clone)]
pub struct KeyLogHandle(pub Arc<dyn KeyLog>);

impl fmt::Debug for KeyLogHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyLogHandle(..)") // never prints anything secret
    }
}
impl PartialEq for KeyLogHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for KeyLogHandle {}

/// Appends key log lines to a file.
pub struct KeyLogFile {
    file: Mutex<std::fs::File>,
}

impl KeyLogFile {
    /// Opens (creating, appending to) `path`. On Unix the file is created readable by its owner only.
    pub fn open(path: &str) -> std::io::Result<KeyLogFile> {
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        Ok(KeyLogFile { file: Mutex::new(o.open(path)?) })
    }

    /// Reads the file name from the `SSLKEYLOGFILE` environment variable. `None` when it is unset, empty or the file
    /// cannot be opened (logging then stays off).
    pub fn from_env() -> Option<Arc<KeyLogFile>> {
        let p = std::env::var("SSLKEYLOGFILE").ok().filter(|p| !p.is_empty())?;
        KeyLogFile::open(&p).ok().map(Arc::new)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl KeyLog for KeyLogFile {
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
        let line = format!("{label} {} {}\n", hex(client_random), hex(secret));
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(line.as_bytes()); // one write per line keeps lines whole between connections
    }
}

/// Why an export was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// The label is empty, too long, or (TLS 1.2) one RFC 5705 reserves for the protocol itself.
    BadLabel,
    /// The context is too long for this protocol version.
    ContextTooLong,
    /// More output than the key derivation can give.
    OutputTooLong,
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExportError::BadLabel => "the exporter label is empty, too long or reserved",
            ExportError::ContextTooLong => "the exporter context is too long",
            ExportError::OutputTooLong => "the requested exporter output is too long",
        })
    }
}
impl std::error::Error for ExportError {}

/// What a finished handshake keeps to answer export requests. Zeroed on drop (through `Secret`).
#[derive(Clone)]
pub(crate) enum Exporter {
    /// TLS 1.3: the exporter_master_secret.
    V13 { hash: HashAlg, secret: Secret },
    /// TLS 1.2: the (extended) master secret and both hello randoms.
    V12 { hash: HashAlg, master: Secret, client_random: [u8; 32], server_random: [u8; 32] },
}

impl fmt::Debug for Exporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Exporter(..)") // never prints secrets
    }
}

impl Exporter {
    pub(crate) fn v13(hash: HashAlg, master: &Secret, th_server_finished: &Secret) -> Exporter {
        Exporter::V13 { hash, secret: ks::derive_secret(hash, master, "exp master", th_server_finished) }
    }

    pub(crate) fn export(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), ExportError> {
        if label.is_empty() {
            return Err(ExportError::BadLabel);
        }
        match self {
            Exporter::V13 { hash, secret } => {
                // RFC 8446 section 7.5: HKDF-Expand-Label(Derive-Secret(secret, label, ""), "exporter", Hash(context), L)
                let label = std::str::from_utf8(label).map_err(|_| ExportError::BadLabel)?;
                let empty = ks::empty_hash(*hash);
                let mut derived = Secret::zeros(hash.len());
                ks::hkdf_expand_label(*hash, secret.as_slice(), label, empty.as_slice(), derived.as_mut_slice())
                    .map_err(|_| ExportError::BadLabel)?;
                let ctx_hash = hash.digest(context.unwrap_or(&[]));
                ks::hkdf_expand_label(*hash, derived.as_slice(), "exporter", ctx_hash.as_slice(), out).map_err(|e| match e {
                    ks::KeyError::LabelTooLong | ks::KeyError::EmptyLabel => ExportError::BadLabel,
                    _ => ExportError::OutputTooLong,
                })
            }
            Exporter::V12 { hash, master, client_random, server_random } => {
                // RFC 5705 section 4: PRF(master_secret, label, client_random + server_random [+ len(context) + context])
                const RESERVED: [&[u8]; 5] =
                    [b"client finished", b"server finished", b"master secret", b"key expansion", b"extended master secret"];
                if RESERVED.iter().any(|r| label.starts_with(r)) || label.len() > 255 || !label.is_ascii() {
                    return Err(ExportError::BadLabel);
                }
                let mut seed = Vec::with_capacity(64 + 2 + context.map_or(0, |c| c.len()));
                seed.extend_from_slice(client_random);
                seed.extend_from_slice(server_random);
                if let Some(c) = context {
                    if c.len() > 0xffff {
                        return Err(ExportError::ContextTooLong);
                    }
                    seed.extend_from_slice(&(c.len() as u16).to_be_bytes());
                    seed.extend_from_slice(c);
                }
                if out.len() > 0xffff {
                    return Err(ExportError::OutputTooLong);
                }
                t12::prf(*hash, master.as_slice(), std::str::from_utf8(label).unwrap_or(""), &seed, out);
                Ok(())
            }
        }
    }
}

/// Writes the TLS 1.3 handshake traffic secrets of a connection to `log`, if there is one.
pub(crate) fn log_handshake13(log: &Option<KeyLogHandle>, client_random: &[u8; 32], c_hs: &Secret, s_hs: &Secret) {
    if let Some(l) = log {
        l.0.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random, c_hs.as_slice());
        l.0.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random, s_hs.as_slice());
    }
}

/// Writes the 0-RTT client traffic secret (NSS label CLIENT_EARLY_TRAFFIC_SECRET).
pub(crate) fn log_early13(log: &Option<KeyLogHandle>, client_random: &[u8; 32], c_e: &Secret) {
    if let Some(l) = log {
        l.0.log("CLIENT_EARLY_TRAFFIC_SECRET", client_random, c_e.as_slice());
    }
}

/// Writes the TLS 1.3 application traffic secrets and the exporter secret.
pub(crate) fn log_application13(log: &Option<KeyLogHandle>, client_random: &[u8; 32], c_ap: &Secret, s_ap: &Secret, exp: &Exporter) {
    if let Some(l) = log {
        l.0.log("CLIENT_TRAFFIC_SECRET_0", client_random, c_ap.as_slice());
        l.0.log("SERVER_TRAFFIC_SECRET_0", client_random, s_ap.as_slice());
        if let Exporter::V13 { secret, .. } = exp {
            l.0.log("EXPORTER_SECRET", client_random, secret.as_slice());
        }
    }
}

/// Writes the TLS 1.2 master secret.
pub(crate) fn log_master12(log: &Option<KeyLogHandle>, client_random: &[u8; 32], master: &Secret) {
    if let Some(l) = log {
        l.0.log("CLIENT_RANDOM", client_random, master.as_slice());
    }
}
