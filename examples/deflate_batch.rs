//! Reads a batch file (records of: u32be len, raw bytes) and writes records (u32be len, zlib stream) to stdout.
//! scripts/inflate_crosscheck.py checks that CPython's zlib decodes every output to the input.
use ferrotls::tls::deflate::compress_zlib;
use std::io::Write;
fn main() {
    let d = std::fs::read(std::env::args().nth(1).expect("batch file")).unwrap();
    let (mut i, mut o) = (0, std::io::BufWriter::new(std::io::stdout()));
    while i + 4 <= d.len() {
        let n = u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize;
        i += 4;
        let c = compress_zlib(&d[i..i + n]);
        o.write_all(&(c.len() as u32).to_be_bytes()).unwrap();
        o.write_all(&c).unwrap();
        i += n;
    }
}
