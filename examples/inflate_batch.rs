//! Reads a batch file (records of: u32be len, zlib bytes) and prints one line per record: "ok <hex sha-like adler> <len>" or "err <kind>".
//! Used by scripts/inflate_crosscheck.py to compare `inflate_zlib` with CPython's zlib on valid and damaged streams.
use ferrotls::tls::inflate::inflate_zlib;
use std::io::Write;
fn main() {
    let d = std::fs::read(std::env::args().nth(1).expect("batch file")).unwrap();
    let max: usize = std::env::args().nth(2).map(|v| v.parse().unwrap()).unwrap_or(1 << 24);
    let (mut i, mut o) = (0, std::io::BufWriter::new(std::io::stdout()));
    while i + 4 <= d.len() {
        let n = u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize;
        i += 4;
        match inflate_zlib(&d[i..i + n], max) {
            Ok(v) => {
                // adler-like check value plus length plus the bytes in hex (short outputs only)
                let h: u64 = v.iter().fold(1469598103934665603u64, |h, b| (h ^ *b as u64).wrapping_mul(1099511628211));
                writeln!(o, "ok {:016x} {}", h, v.len()).unwrap();
            }
            Err(e) => writeln!(o, "err {e:?}").unwrap(),
        }
        i += n;
    }
}
