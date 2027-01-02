//! DTLS-SRTP (RFC 5764): the `use_srtp` extension, SRTP key export, and certificate fingerprints (RFC 8122 / RFC 8827) for WebRTC.
//!
//! This only negotiates a profile and exports keys; the SRTP packet protection itself is not part of FerroTLS.

use crate::tls::hashalg::HashAlg;
use crate::tls::util::ct_eq;

/// The extension number of `use_srtp`.
pub(crate) const EXT_USE_SRTP: u16 = 14;
/// The RFC 5764 exporter label.
pub const EXPORT_LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

/// SRTP protection profiles (IANA "DTLS-SRTP Protection Profiles").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrtpProfile {
    /// SRTP_AES128_CM_HMAC_SHA1_80 (0x0001)
    Aes128CmSha1_80,
    /// SRTP_AES128_CM_HMAC_SHA1_32 (0x0002)
    Aes128CmSha1_32,
    /// SRTP_AEAD_AES_128_GCM (0x0007, RFC 7714)
    AeadAes128Gcm,
    /// SRTP_AEAD_AES_256_GCM (0x0008, RFC 7714)
    AeadAes256Gcm,
}

impl SrtpProfile {
    /// The IANA protection-profile number sent on the wire (for example 0x0001).
    pub fn code(self) -> u16 {
        match self {
            SrtpProfile::Aes128CmSha1_80 => 0x0001,
            SrtpProfile::Aes128CmSha1_32 => 0x0002,
            SrtpProfile::AeadAes128Gcm => 0x0007,
            SrtpProfile::AeadAes256Gcm => 0x0008,
        }
    }
    /// Maps an IANA profile number back to a profile; `None` if this library does not support it.
    pub fn from_code(c: u16) -> Option<SrtpProfile> {
        [SrtpProfile::Aes128CmSha1_80, SrtpProfile::Aes128CmSha1_32, SrtpProfile::AeadAes128Gcm, SrtpProfile::AeadAes256Gcm].into_iter().find(|p| p.code() == c)
    }
    /// Master key length in bytes.
    pub fn key_len(self) -> usize {
        match self {
            SrtpProfile::AeadAes256Gcm => 32,
            _ => 16,
        }
    }
    /// Master salt length in bytes.
    pub fn salt_len(self) -> usize {
        match self {
            SrtpProfile::Aes128CmSha1_80 | SrtpProfile::Aes128CmSha1_32 => 14,
            SrtpProfile::AeadAes128Gcm | SrtpProfile::AeadAes256Gcm => 12,
        }
    }
}

/// The keying material of one DTLS-SRTP session (RFC 5764 section 4.2). Zeroed when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct SrtpKeys {
    /// The profile that was negotiated; it fixes the key and salt lengths below.
    pub profile: SrtpProfile,
    /// Master key (bytes) for SRTP packets sent by the DTLS client.
    pub client_write_key: Vec<u8>,
    /// Master key (bytes) for SRTP packets sent by the DTLS server.
    pub server_write_key: Vec<u8>,
    /// Master salt (bytes) for SRTP packets sent by the DTLS client.
    pub client_write_salt: Vec<u8>,
    /// Master salt (bytes) for SRTP packets sent by the DTLS server.
    pub server_write_salt: Vec<u8>,
}

impl std::fmt::Debug for SrtpKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SrtpKeys({:?}, ..)", self.profile) // never prints key material
    }
}

impl Drop for SrtpKeys {
    fn drop(&mut self) {
        for v in [&mut self.client_write_key, &mut self.server_write_key, &mut self.client_write_salt, &mut self.server_write_salt] {
            for b in v.iter_mut() {
                // volatile so the wipe is not optimised away
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
    }
}

impl SrtpKeys {
    /// Splits exporter output `client_key | server_key | client_salt | server_salt`.
    pub(crate) fn split(profile: SrtpProfile, out: &[u8]) -> SrtpKeys {
        let (k, s) = (profile.key_len(), profile.salt_len());
        SrtpKeys {
            profile,
            client_write_key: out[..k].to_vec(),
            server_write_key: out[k..2 * k].to_vec(),
            client_write_salt: out[2 * k..2 * k + s].to_vec(),
            server_write_salt: out[2 * k + s..2 * k + 2 * s].to_vec(),
        }
    }
    pub(crate) fn export_len(profile: SrtpProfile) -> usize {
        2 * (profile.key_len() + profile.salt_len())
    }
}

/// The `use_srtp` extension data of a ClientHello: the profiles (most preferred first) and an empty MKI.
pub(crate) fn encode_offer(profiles: &[SrtpProfile]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&((profiles.len() * 2) as u16).to_be_bytes());
    for p in profiles {
        b.extend_from_slice(&p.code().to_be_bytes());
    }
    b.push(0); // srtp_mki: empty
    b
}

/// Parses ClientHello `use_srtp` data into the profile codes (unknown ones are kept so the server can skip them).
pub(crate) fn parse_offer(d: &[u8]) -> Result<Vec<u16>, &'static str> {
    if d.len() < 3 {
        return Err("use_srtp is too short");
    }
    let n = u16::from_be_bytes([d[0], d[1]]) as usize;
    if n < 2 || n % 2 != 0 || d.len() < 2 + n + 1 {
        return Err("use_srtp profile list is malformed");
    }
    let profiles = d[2..2 + n].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    let mki_len = d[2 + n] as usize;
    if d.len() != 2 + n + 1 + mki_len {
        return Err("use_srtp has trailing or missing bytes");
    }
    Ok(profiles)
}

/// ServerHello `use_srtp` data: the one chosen profile and an empty MKI.
pub(crate) fn encode_selected(p: SrtpProfile) -> Vec<u8> {
    let mut b = vec![0, 2];
    b.extend_from_slice(&p.code().to_be_bytes());
    b.push(0);
    b
}

/// Parses the server's choice; it must be exactly one profile that was offered, without an MKI.
pub(crate) fn parse_selected(d: &[u8], offered: &[SrtpProfile]) -> Result<SrtpProfile, &'static str> {
    if d.len() != 5 || d[0] != 0 || d[1] != 2 {
        return Err("the server's use_srtp must name exactly one profile");
    }
    if d[4] != 0 {
        return Err("the server answered with an MKI that was not offered");
    }
    let code = u16::from_be_bytes([d[2], d[3]]);
    match SrtpProfile::from_code(code) {
        Some(p) if offered.contains(&p) => Ok(p),
        _ => Err("the server selected an SRTP profile that was not offered"),
    }
}

/// First profile in the server's preference order that the client also offered.
pub(crate) fn choose(server_prefs: &[SrtpProfile], client_offer: &[u16]) -> Option<SrtpProfile> {
    server_prefs.iter().copied().find(|p| client_offer.contains(&p.code()))
}

/// Appends an extension to a ServerHello body (the extensions block is its last element).
pub(crate) fn append_extension(sh_body: &mut Vec<u8>, ty: u16, data: &[u8]) {
    // version(2) random(32) session_id(1+n) suite(2) compression(1) then the u16 extensions length
    let sid = sh_body[34] as usize;
    let at = 35 + sid + 2 + 1;
    let old = u16::from_be_bytes([sh_body[at], sh_body[at + 1]]) as usize;
    sh_body[at..at + 2].copy_from_slice(&((old + 4 + data.len()) as u16).to_be_bytes());
    sh_body.extend_from_slice(&ty.to_be_bytes());
    sh_body.extend_from_slice(&(data.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(data);
}

/// Hash algorithms accepted in a certificate fingerprint. SHA-1 (legacy in SDP) is deliberately not supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintAlg {
    /// SHA-256 (32-byte digest); SDP name `sha-256`.
    Sha256,
    /// SHA-384 (48-byte digest); SDP name `sha-384`.
    Sha384,
    /// SHA-512 (64-byte digest); SDP name `sha-512`.
    Sha512,
}

/// A certificate fingerprint: the hash of the peer's DER certificate, as exchanged out of band (SDP `a=fingerprint`, RFC 8122).
/// Pinning to one is an explicit choice to trust that exact certificate instead of a CA chain; expiry and names are not checked then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    alg: FingerprintAlg,
    digest: Vec<u8>,
}

impl Fingerprint {
    /// Parses SDP form: `sha-256 AB:CD:...` (hash name case-insensitive, upper- or lower-case hex pairs separated by colons).
    pub fn parse_sdp(s: &str) -> Result<Fingerprint, &'static str> {
        let (name, hex) = s.trim().split_once(' ').ok_or("expected `<hash> <hex bytes>`")?;
        let alg = match name.to_ascii_lowercase().as_str() {
            "sha-256" => FingerprintAlg::Sha256,
            "sha-384" => FingerprintAlg::Sha384,
            "sha-512" => FingerprintAlg::Sha512,
            _ => return Err("unsupported fingerprint hash (sha-256, sha-384 and sha-512 are supported)"),
        };
        let mut digest = Vec::new();
        for pair in hex.trim().split(':') {
            if pair.len() != 2 {
                return Err("fingerprint bytes must be two hex digits each");
            }
            digest.push(u8::from_str_radix(pair, 16).map_err(|_| "fingerprint is not hexadecimal")?);
        }
        if digest.len() != alg.len() {
            return Err("fingerprint length does not match its hash");
        }
        Ok(Fingerprint { alg, digest })
    }
    /// The fingerprint of a DER certificate.
    pub fn of_certificate(alg: FingerprintAlg, der: &[u8]) -> Fingerprint {
        Fingerprint { alg, digest: alg.hash().digest(der).as_slice().to_vec() }
    }
    /// SDP form, upper-case.
    pub fn to_sdp(&self) -> String {
        let name = match self.alg {
            FingerprintAlg::Sha256 => "sha-256",
            FingerprintAlg::Sha384 => "sha-384",
            FingerprintAlg::Sha512 => "sha-512",
        };
        let hex: Vec<String> = self.digest.iter().map(|b| format!("{b:02X}")).collect();
        format!("{name} {}", hex.join(":"))
    }
    /// Whether `der` is the pinned certificate (constant-time comparison of the digests).
    pub fn matches(&self, der: &[u8]) -> bool {
        let d = self.alg.hash().digest(der);
        ct_eq(d.as_slice(), &self.digest)
    }
}

impl FingerprintAlg {
    fn hash(self) -> HashAlg {
        match self {
            FingerprintAlg::Sha256 => HashAlg::Sha256,
            FingerprintAlg::Sha384 => HashAlg::Sha384,
            FingerprintAlg::Sha512 => HashAlg::Sha512,
        }
    }
    fn len(self) -> usize {
        self.hash().len()
    }
}

/// Options of a DTLS endpoint beyond what `ClientConfig` / `ServerConfig` carry.
#[derive(Clone, Debug, Default)]
pub struct DtlsOptions {
    /// SRTP profiles to offer (client) or accept (server), most preferred first. Empty: no `use_srtp`.
    pub srtp: Vec<SrtpProfile>,
    /// Fail the handshake when no SRTP profile is agreed (instead of continuing without one).
    pub srtp_required: bool,
    /// Trust exactly this peer certificate instead of verifying a chain (WebRTC). When set on a server, a client certificate is requested and required.
    pub peer_fingerprint: Option<Fingerprint>,
    /// DTLS connection ID (RFC 9146, DTLS 1.2 and 1.3): the length (0 to 32) of the ID we ask the peer to put in the records it sends us; the ID is random. `Some(0)` means "I will
    /// send your ID but need none back". `None`: the extension is not used. The ID is only in effect when both sides agree.
    pub connection_id: Option<usize>,
    /// Record padding (RFC 9146 section 4, RFC 9147 section 4.2.3): grow the protected content of every application-data record we send to a multiple of this many
    /// bytes (0 or 1: no padding), so its length says less about the data. Applies to DTLS 1.3 and to DTLS 1.2 with a connection ID; plain DTLS 1.2 records have no
    /// room for padding. The padding never makes a datagram exceed the MTU, so the last bytes of a large write may be padded less.
    pub record_padding: usize,
    /// On top of `record_padding` (or alone), add 0 to this many random padding bytes to every application-data record we send (same limits: DTLS 1.3, and DTLS 1.2 with
    /// a connection ID; never beyond the MTU). With a block size set, the record is first rounded up to the block and the random bytes come after, so lengths are no
    /// longer multiples of the block. The random amount is uniform over 0..=this value (drawn with a small modulo bias).
    pub record_padding_random: usize,
    /// DTLS 1.2 only, default `false`: also talk to a peer that does not support extended_master_secret (RFC 7627), e.g. LibreSSL.
    /// Such a connection uses the legacy master secret of RFC 5246 (replaced by RFC 7627 because of the triple-handshake attack).
    /// Leave this off unless a known peer needs it. Has no effect on DTLS 1.3, which has no such secret.
    pub allow_no_ems: bool,
}

impl DtlsOptions {
    /// The padding bytes for one record of `len` content bytes: `base` (block rounding, from the sealer) plus the random part, within `room`.
    pub(crate) fn extra_padding(&self, base: usize, room: usize) -> usize {
        let mut pad = base;
        if self.record_padding_random > 0 {
            if let Ok(b) = crate::tls::random::array_public::<4>() {
                pad += (u32::from_be_bytes(b) as usize) % (self.record_padding_random + 1);
            }
        }
        pad.min(room)
    }
}

pub(crate) const EXT_CONNECTION_ID: u16 = 54;
pub(crate) const MAX_CID: usize = 32;
