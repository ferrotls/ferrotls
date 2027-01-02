//! Time of one FFDHE key pair + shared secret per group (a rough number, not a benchmark suite): `cargo run --release --example ffdhe_time`
use ferrotls::tls::ffdhe;
use std::time::Instant;
fn main() {
    for bits in ffdhe::SIZES {
        let n = if bits >= 6144 { 5 } else { 20 };
        let t = Instant::now();
        let mut last = (Vec::new(), Vec::new());
        for _ in 0..n {
            last = ffdhe::generate(bits).unwrap();
        }
        let gen = t.elapsed() / n;
        let (_, peer) = ffdhe::generate(bits).unwrap();
        let t = Instant::now();
        for _ in 0..n {
            ffdhe::agree(bits, &last.0, &peer).unwrap();
        }
        println!("ffdhe{bits}: generate {:?}, agree {:?} (mean of {n})", gen, t.elapsed() / n);
    }
}
