//! Dev-only helper for scripts/mlkem_oracle.py: reads one hex command per line, answers with hex.
//!   keygen <seed128hex>             -> <ek>
//!   encaps <ek> <m64hex>            -> <ct> <ss>
//!   decaps <seed128hex> <ct>        -> <ss>
use ferrotls::tls::mlkem;
use ferrotls::tls::util::{hex, unhex};
use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let p: Vec<&str> = line.split_whitespace().collect();
        match p.as_slice() {
            ["keygen", seed] => {
                let s: [u8; 64] = unhex(seed).unwrap().try_into().unwrap();
                println!("{}", hex(&mlkem::keygen_from_seed(&s).1));
            }
            ["encaps", ek, m] => {
                let m: [u8; 32] = unhex(m).unwrap().try_into().unwrap();
                match mlkem::encaps_with(&unhex(ek).unwrap(), &m) {
                    Some((ct, ss)) => println!("{} {}", hex(&ct), hex(&ss)),
                    None => println!("invalid"),
                }
            }
            ["decaps", seed, ct] => {
                let s: [u8; 64] = unhex(seed).unwrap().try_into().unwrap();
                let (dk, _) = mlkem::keygen_from_seed(&s);
                println!("{}", hex(&dk.decaps(&unhex(ct).unwrap()).unwrap()));
            }
            // commands that work on the FIPS 203 byte encodings (used by scripts/mlkem_acvp.py)
            ["keygen_dk", seed] => {
                let s: [u8; 64] = unhex(seed).unwrap().try_into().unwrap();
                let (dk, ek) = mlkem::keygen_from_seed(&s);
                println!("{} {}", hex(&ek), hex(&dk.to_bytes()));
            }
            ["decaps_dk", dk, ct] => match mlkem::DecapsKey::from_bytes_checked(&unhex(dk).unwrap()) {
                Some(k) => match k.decaps(&unhex(ct).unwrap()) {
                    Some(ss) => println!("{}", hex(&ss)),
                    None => println!("invalid"),
                },
                None => println!("invalid"),
            },
            ["ek_check", ek] => println!("{}", mlkem::ek_is_valid(&unhex(ek).unwrap())),
            ["dk_check", dk] => println!("{}", mlkem::DecapsKey::from_bytes_checked(&unhex(dk).unwrap()).is_some()),
            _ => println!("bad"),
        }
    }
}
