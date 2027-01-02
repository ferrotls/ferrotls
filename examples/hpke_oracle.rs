//! Prints HPKE (DHKEM X25519 / HKDF-SHA256) sealed messages for fixed inputs, for scripts/hpke_oracle.py to compare.
use ferrotls::tls::aead::Alg;
use ferrotls::tls::hpke;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn nist(kem: hpke::Kem, kdf: hpke::Kdf) {
    let (sk_r, pk_r) = hpke::derive_key_pair_kem(kem, b"oracle recipient ikm");
    let (sk_e, _) = hpke::derive_key_pair_kem(kem, b"oracle ephemeral ikm");
    println!("pkR {}", hex(&pk_r));
    println!("skR {}", hex(&sk_r));
    println!("skE {}", hex(&sk_e));
    for (name, alg) in [("aes128", Alg::Aes128Gcm), ("aes256", Alg::Aes256Gcm), ("chacha", Alg::ChaCha20Poly1305)] {
        let (enc, mut s) = hpke::setup_base_s_suite_with(kem, kdf, &sk_e, &pk_r, b"oracle info", alg).unwrap();
        println!("{name} enc {}", hex(&enc));
        for i in 0..3u8 {
            let ct = s.seal(&[i, 9], &vec![i + 1; 20 + 7 * i as usize]).unwrap();
            println!("{name} ct{i} {}", hex(&ct));
        }
    }
}

const KEMS: [hpke::Kem; 5] = [hpke::Kem::X25519, hpke::Kem::P256, hpke::Kem::P384, hpke::Kem::P521, hpke::Kem::X448];
const KDFS: [hpke::Kdf; 3] = [hpke::Kdf::Sha256, hpke::Kdf::Sha384, hpke::Kdf::Sha512];
const AEADS: [Alg; 3] = [Alg::Aes128Gcm, Alg::Aes256Gcm, Alg::ChaCha20Poly1305];

fn keys(kem: hpke::Kem) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (sk_r, pk_r) = hpke::derive_key_pair_kem(kem, b"oracle recipient ikm");
    let (sk_e, _) = hpke::derive_key_pair_kem(kem, b"oracle ephemeral ikm");
    (sk_r, pk_r, sk_e)
}

/// `suites`: one line per KEM x KDF x AEAD for scripts/go_hpke (Go's crypto/hpke opens them).
fn suites() {
    for kem in KEMS {
        if kem == hpke::Kem::X448 {
            continue; // Go's crypto/hpke has no X448; it is checked by scripts/hpke_oracle_p256.py x448
        }
        let (sk_r, pk_r, sk_e) = keys(kem);
        for kdf in KDFS {
            for aead in AEADS {
                let (enc, mut s) = hpke::setup_base_s_suite_with(kem, kdf, &sk_e, &pk_r, b"oracle info", aead).unwrap();
                let cts: Vec<String> = (0..3u8).map(|i| hex(&s.seal(&[i, 9], &vec![i + 1; 20 + 7 * i as usize]).unwrap())).collect();
                println!("suite {:04x} {:04x} {:04x} {} {} {} {}", kem.id(), kdf.id(), hpke::aead_code(aead), hex(&sk_r), hex(&pk_r), hex(&enc), cts.join(","));
            }
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
}

/// `check`: reads the lines Go printed (sealed to our public keys) and opens them.
fn check() {
    use std::io::BufRead;
    let (mut ok, mut bad) = (0, 0);
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 6 || f[0] != "go" {
            continue;
        }
        let id = |s: &str| u16::from_str_radix(s, 16).unwrap();
        let (kem, kdf, aead) = (hpke::Kem::from_id(id(f[1])).unwrap(), hpke::Kdf::from_id(id(f[2])).unwrap(), hpke::aead_from_code(id(f[3])).unwrap());
        let (sk_r, _, _) = keys(kem);
        let mut r = hpke::setup_base_r_suite(kem, kdf, &unhex(f[4]), &sk_r, b"oracle info", aead).unwrap();
        for (i, ct) in f[5].split(',').enumerate() {
            match r.open(&[i as u8, 9], &unhex(ct)) {
                Ok(pt) if pt == vec![i as u8 + 1; 20 + 7 * i] => ok += 1,
                _ => {
                    bad += 1;
                    eprintln!("BAD {line}");
                }
            }
        }
    }
    eprintln!("ferro check: {ok} messages opened, {bad} failed");
    if bad != 0 || ok == 0 {
        std::process::exit(1);
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("suites") => return suites(),
        Some("check") => return check(),
        // `<kem> [sha256|sha384|sha512]`: the KEM with the given HPKE KDF (default HKDF-SHA256)
        Some(k @ ("p256" | "p384" | "p521" | "x448")) => {
            let kdf = match std::env::args().nth(2).as_deref() {
                None | Some("sha256") => hpke::Kdf::Sha256,
                Some("sha384") => hpke::Kdf::Sha384,
                Some("sha512") => hpke::Kdf::Sha512,
                Some(o) => panic!("unknown KDF {o}"),
            };
            let kem = match k {
                "p256" => hpke::Kem::P256,
                "p384" => hpke::Kem::P384,
                "p521" => hpke::Kem::P521,
                _ => hpke::Kem::X448,
            };
            return nist(kem, kdf);
        }
        _ => {}
    }
    let (sk_r, pk_r) = hpke::derive_key_pair(b"oracle recipient ikm");
    let (sk_e, _) = hpke::derive_key_pair(b"oracle ephemeral ikm");
    println!("pkR {}", hex(&pk_r));
    println!("skR {}", hex(&sk_r));
    println!("skE {}", hex(&sk_e));
    for (name, alg) in [("aes128", Alg::Aes128Gcm), ("aes256", Alg::Aes256Gcm), ("chacha", Alg::ChaCha20Poly1305)] {
        let (enc, mut s) = hpke::setup_base_s_with(&sk_e, &pk_r, b"oracle info", alg).unwrap();
        println!("{name} enc {}", hex(&enc));
        for i in 0..3u8 {
            let ct = s.seal(&[i, 9], &vec![i + 1; 20 + 7 * i as usize]).unwrap();
            println!("{name} ct{i} {}", hex(&ct));
        }
    }
}
