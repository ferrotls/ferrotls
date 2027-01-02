//! Base64 (RFC 4648, standard alphabet, padded) and PEM armor (RFC 7468) for certificates and keys.

use std::fmt;

#[cfg(test)]
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug, PartialEq, Eq)]
pub enum PemError {
    BadBase64,
    MissingArmor,
    LabelMismatch,
}

impl fmt::Display for PemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PemError::BadBase64 => "invalid base64",
            PemError::MissingArmor => "missing or malformed PEM armor",
            PemError::LabelMismatch => "unexpected PEM label",
        })
    }
}
impl std::error::Error for PemError {}

/// The base64 character for a 6-bit value, without a table lookup or a branch (the encoded data can be a private key).
fn b64_char(v: u8) -> u8 {
    let v = v as i32;
    let mut diff = 0x41;
    diff += ((25 - v) >> 8) & 6;
    diff -= ((51 - v) >> 8) & 75;
    diff -= ((61 - v) >> 8) & 15;
    diff += ((62 - v) >> 8) & 3;
    (v + diff) as u8
}

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(b64_char((n >> 18) as u8 & 63) as char);
        out.push(b64_char((n >> 12) as u8 & 63) as char);
        out.push(if c.len() > 1 { b64_char((n >> 6) as u8 & 63) as char } else { '=' });
        out.push(if c.len() > 2 { b64_char(n as u8 & 63) as char } else { '=' });
    }
    out
}

/// The 6-bit value of a base64 character and whether it is one, without table search (the text can be a private key).
fn b64_value(c: u8) -> Option<u32> {
    let c = c as i32;
    let up = ((64 - c) & (c - 91)) >> 31; // all ones for 'A'..='Z'
    let lo = ((96 - c) & (c - 123)) >> 31; // 'a'..='z'
    let dg = ((47 - c) & (c - 58)) >> 31; // '0'..='9'
    let pl = ((42 - c) & (c - 44)) >> 31; // '+'
    let sl = ((46 - c) & (c - 48)) >> 31; // '/'
    let v = (up & (c - 65)) | (lo & (c - 71)) | (dg & (c + 4)) | (pl & 62) | (sl & 63);
    let valid = up | lo | dg | pl | sl;
    if valid != 0 {
        Some(v as u32)
    } else {
        None
    }
}

/// Strict decoder: ASCII whitespace is skipped, everything else must be alphabet or correct padding,
/// and the unused trailing bits must be zero (canonical encoding only).
pub fn base64_decode(s: &str) -> Result<Vec<u8>, PemError> {
    let sym: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if sym.len() % 4 != 0 {
        return Err(PemError::BadBase64);
    }
    let val = b64_value;
    let mut out = Vec::with_capacity(sym.len() / 4 * 3);
    let chunks = sym.len() / 4;
    for (i, c) in sym.chunks(4).enumerate() {
        let last = i + 1 == chunks;
        let pad = c.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) || c[..4 - pad].contains(&b'=') {
            return Err(PemError::BadBase64);
        }
        let mut n = 0u32;
        for &b in &c[..4 - pad] {
            n = n << 6 | val(b).ok_or(PemError::BadBase64)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        if bytes[keep..].iter().any(|&b| b != 0) {
            return Err(PemError::BadBase64); // non-zero padding bits
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Ok(out)
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// Decodes the FIRST PEM block, which must carry `label`. Anything before/after is ignored.
pub fn pem_decode(label: &str, text: &str) -> Result<Vec<u8>, PemError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    if let Some(start) = text.find("-----BEGIN ") {
        if !text[start..].starts_with(&begin) {
            return Err(PemError::LabelMismatch);
        }
        let body_start = start + begin.len();
        let body_end = text[body_start..]
            .find(&end)
            .ok_or(PemError::MissingArmor)?
            + body_start;
        return base64_decode(&text[body_start..body_end]);
    }
    Err(PemError::MissingArmor)
}

#[cfg(test)]
mod tests {
    #[test]
    fn branch_free_base64_matches_the_alphabet_for_every_input() {
        for v in 0u8..64 {
            assert_eq!(super::b64_char(v), super::ALPHABET[v as usize], "encode {v}");
        }
        for c in 0u8..=255 {
            let expected = super::ALPHABET.iter().position(|&a| a == c).map(|p| p as u32);
            assert_eq!(super::b64_value(c), expected, "decode {c:#x}");
        }
    }

    use super::*;

    // RFC 4648 section 10
    #[test]
    fn rfc4648_vectors() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), enc);
            assert_eq!(base64_decode(enc).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn roundtrip_all_lengths() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
        for n in 0..data.len() {
            assert_eq!(
                base64_decode(&base64_encode(&data[..n])).unwrap(),
                &data[..n]
            );
        }
    }

    #[test]
    fn strict_decoding() {
        for bad in [
            "Zg",
            "Zg=",
            "Z===",
            "Zm9v=",
            "=Zm9",
            "Zm=v",
            "Zm9!",
            "Zh==",
            "Zm9=\u{e9}",
        ] {
            assert!(base64_decode(bad).is_err(), "{bad:?}");
        }
        assert!(
            base64_decode("Zm9v\nYmFy\r\n").is_ok(),
            "whitespace is tolerated"
        );
        assert!(
            base64_decode("Zm9vYg==Zm9v").is_err(),
            "padding only at the very end"
        );
    }

    #[test]
    fn pem_roundtrip_and_errors() {
        let der: Vec<u8> = (0..200u8).collect();
        let pem = pem_encode("CERTIFICATE", &der);
        assert!(
            pem.starts_with("-----BEGIN CERTIFICATE-----\n")
                && pem.ends_with("-----END CERTIFICATE-----\n")
        );
        assert!(pem.lines().all(|l| l.len() <= 64 || l.starts_with("-----")));
        assert_eq!(pem_decode("CERTIFICATE", &pem).unwrap(), der);
        assert_eq!(
            pem_decode("PRIVATE KEY", &pem),
            Err(PemError::LabelMismatch)
        );
        assert_eq!(
            pem_decode("CERTIFICATE", "nothing here"),
            Err(PemError::MissingArmor)
        );
        assert_eq!(
            pem_decode("CERTIFICATE", "-----BEGIN CERTIFICATE-----\nZm9v\n"),
            Err(PemError::MissingArmor)
        );
        assert!(pem_decode("CERTIFICATE", &format!("junk before\n{pem}trailing")).is_ok());
    }
}
