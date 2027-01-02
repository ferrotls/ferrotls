//! Statistical timing checks (dudect-style, Reparaz/Balasch/Verbauwhede 2016): run an operation on two classes of
//! secret input (a fixed value and random values), interleaved at random, and compare the two timing distributions with
//! Welch's t-test at several outlier-cropping thresholds. |t| above 4.5 that repeats on fresh samples means the
//! running time depends on the secret.
//!
//! What this is and is not: it can reveal secret-dependent timing that is large enough to see on THIS machine with
//! THIS compiler; it cannot prove the absence of leaks (a pass means "no leak found with this many samples"), and a
//! shared, noisy machine makes it less sensitive. A positive control (a deliberately leaky comparison) proves the
//! harness can see a leak at all. Run: `cargo test --release --test timing -- --ignored --nocapture --test-threads=1`.

use std::hint::black_box;
use std::time::Instant;

use ferrotls::crypto::aes::{Aes, Ccm, Gcm};
use ferrotls::crypto::ct;
use ferrotls::crypto::ecdsa_ct::CtCurve;
use ferrotls::tls::{aead, ed25519, x25519, x448};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*; test inputs only
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let r = self.next().to_le_bytes();
            c.copy_from_slice(&r[..c.len()]);
        }
    }
}

/// Max |t| over crop thresholds for two sample sets.
fn max_t(a: &[f64], b: &[f64]) -> f64 {
    let mut all: Vec<f64> = a.iter().chain(b).copied().collect();
    all.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let mut worst = 0f64;
    for pct in [1.0, 0.99, 0.95, 0.9, 0.8, 0.6, 0.4] {
        let cut = all[((all.len() as f64 * pct) as usize).min(all.len() - 1)];
        let (ma, va, na) = stats(a, cut);
        let (mb, vb, nb) = stats(b, cut);
        if na < 30.0 || nb < 30.0 {
            continue;
        }
        let t = (ma - mb) / (va / na + vb / nb).sqrt();
        worst = worst.max(t.abs());
    }
    worst
}

fn stats(x: &[f64], cut: f64) -> (f64, f64, f64) {
    let v: Vec<f64> = x.iter().copied().filter(|&t| t <= cut).collect();
    let n = v.len() as f64;
    let m = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|t| (t - m) * (t - m)).sum::<f64>() / (n - 1.0);
    (m, var.max(1e-12), n)
}

/// `prepare(class, rng)` builds the input for one measurement (class 0 = fixed, 1 = random); `run` is timed.
fn measure<I>(samples: usize, rng: &mut Rng, mut prepare: impl FnMut(u8, &mut Rng) -> I, mut run: impl FnMut(&I)) -> f64 {
    // warm up
    for i in 0..200 {
        let inp = prepare((i & 1) as u8, rng);
        run(&inp);
    }
    let mut inputs = Vec::with_capacity(samples);
    for _ in 0..samples {
        let class = (rng.next() & 1) as u8;
        inputs.push((class, prepare(class, rng)));
    }
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for (class, inp) in &inputs {
        let t0 = Instant::now();
        run(black_box(inp));
        let dt = t0.elapsed().as_nanos() as f64;
        if *class == 0 { a.push(dt) } else { b.push(dt) }
    }
    max_t(&a, &b)
}

/// Passes when at least one of three independent attempts stays under the threshold; a real leak shows up in all three.
fn check<I>(name: &str, samples: usize, leaky: bool, mut prepare: impl FnMut(u8, &mut Rng) -> I, mut run: impl FnMut(&I)) {
    // FERRO_TIMING_SCALE=10 multiplies every sample count (more sensitive, slower)
    let scale: usize = std::env::var("FERRO_TIMING_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let samples = samples * scale.max(1);
    let mut rng = Rng(0x1234_5678_9abc_def1 ^ name.len() as u64);
    let mut ts = Vec::new();
    for _ in 0..3 {
        let t = measure(samples, &mut rng, &mut prepare, &mut run);
        ts.push(t);
        if !leaky && t < 4.5 {
            break;
        }
    }
    eprintln!("{name:<44} max|t| per attempt: {ts:.1?}  ({samples} samples)");
    if leaky {
        assert!(ts.iter().all(|&t| t > 10.0), "{name}: the harness failed to see a deliberate leak");
    } else {
        assert!(ts.iter().any(|&t| t < 4.5), "{name}: timing depends on the secret (|t| = {ts:.1?})");
    }
}

fn early_exit_eq(a: &[u8], b: &[u8]) -> bool {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return false;
        }
    }
    true
}

#[test]
#[ignore]
fn positive_control_early_exit_compare_is_detected() {
    let mut secret = vec![0u8; 8192];
    Rng(7).fill(&mut secret);
    check(
        "control: early-exit compare (must leak)",
        20_000,
        true,
        |class, rng| {
            if class == 0 {
                secret.clone() // matches fully
            } else {
                let mut g = vec![0u8; 8192];
                rng.fill(&mut g); // differs at byte 0
                g
            }
        },
        |g| {
            black_box(early_exit_eq(&secret.clone(), g));
        },
    );
}

#[test]
#[ignore]
fn ct_eq_does_not_depend_on_where_inputs_differ() {
    let mut secret = vec![0u8; 8192];
    Rng(7).fill(&mut secret);
    check(
        "ct::eq",
        20_000,
        false,
        |class, rng| {
            if class == 0 {
                secret.clone()
            } else {
                let mut g = vec![0u8; 8192];
                rng.fill(&mut g);
                g
            }
        },
        |g| {
            black_box(ct::eq(&secret, g));
        },
    );
}

#[test]
#[ignore]
fn aes_software_block_vs_plaintext_and_key() {
    let mut key = [0u8; 16];
    Rng(11).fill(&mut key);
    let aes = Aes::new(&key);
    check("AES-128 soft encrypt (plaintext class)", 40_000, false, |class, rng| {
        let mut b = [0u8; 16];
        if class == 1 {
            rng.fill(&mut b);
        }
        b
    }, |b| {
        black_box(aes.encrypt_block_soft(b));
    });
    check("AES-128 key schedule (key class)", 20_000, false, |class, rng| {
        let mut k = [0u8; 16];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(Aes::new(k));
    });
    let mut key32 = [0u8; 32];
    Rng(12).fill(&mut key32);
    let aes256 = Aes::new(&key32);
    check("AES-256 soft encrypt (plaintext class)", 40_000, false, |class, rng| {
        let mut b = [0xffu8; 16];
        if class == 1 {
            rng.fill(&mut b);
        }
        b
    }, |b| {
        black_box(aes256.encrypt_block_soft(b));
    });
}

#[test]
#[ignore]
fn gcm_ghash_and_chacha_poly_vs_data_and_key() {
    let gcm = Gcm::new(&[7u8; 16]);
    check("AES-GCM seal 1 KiB (data class)", 15_000, false, |class, rng| {
        let mut d = vec![0u8; 1024];
        if class == 1 {
            rng.fill(&mut d);
        }
        d
    }, |d| {
        let mut x = d.clone();
        black_box(gcm.seal(&[1u8; 12], b"aad", &mut x));
    });
    check("AES-GCM key setup (key class)", 15_000, false, |class, rng| {
        let mut k = [0u8; 16];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(Gcm::new(k));
    });
    check("ChaCha20-Poly1305 seal 1 KiB (key class)", 15_000, false, |class, rng| {
        let mut k = [0u8; 32];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(aead::seal(k, &[2u8; 12], b"aad", &[0x55u8; 1024]).unwrap());
    });
    check("ChaCha20-Poly1305 seal 1 KiB (data class)", 15_000, false, |class, rng| {
        let mut d = vec![0u8; 1024];
        if class == 1 {
            rng.fill(&mut d);
        }
        d
    }, |d| {
        black_box(aead::seal(&[9u8; 32], &[2u8; 12], b"aad", d).unwrap());
    });
}

#[test]
#[ignore]
fn x25519_scalar_class() {
    let mut u = [0u8; 32];
    Rng(21).fill(&mut u);
    check("X25519 (scalar class: low weight vs random)", 3_000, false, |class, rng| {
        let mut k = [0u8; 32];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(x25519::x25519(k, &u));
    });
    check("X25519 (scalar class: all ones vs random)", 3_000, false, |class, rng| {
        let mut k = [0xffu8; 32];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(x25519::x25519(k, &u));
    });
}

#[test]
#[ignore]
fn ed25519_sign_seed_class() {
    check("Ed25519 sign (seed class)", 2_000, false, |class, rng| {
        let mut k = [0u8; 32];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(ed25519::sign(k, b"timing test message"));
    });
}

fn scalar(rng: &mut Rng, class: u8, len: usize) -> Vec<u8> {
    let mut d = vec![0u8; len];
    if class == 1 {
        rng.fill(&mut d);
        d[0] &= if len == 66 { 0x01 } else { 0x7f }; // keep below the group order
        d[0] |= 0x01;
    } else {
        d[len - 1] = 1; // the smallest scalar: all high bits zero
    }
    d
}

#[test]
#[ignore]
fn nist_curves_scalar_class() {
    for (name, len, n) in [("nistp256", 32usize, 400usize), ("nistp384", 48, 150), ("nistp521", 66, 100)] {
        let c = CtCurve::by_name(name).unwrap();
        let hash = vec![0x42u8; len];
        check(&format!("{name} public key (scalar class)"), n, false, |class, rng| scalar(rng, class, len), |d| {
            black_box(c.public_key(d));
        });
        check(&format!("{name} ECDSA sign (key class)"), n, false, |class, rng| scalar(rng, class, len), |d| {
            black_box(c.sign(d, &hash));
        });
        let peer = c.public_key(&scalar(&mut Rng(5), 1, len)).unwrap();
        check(&format!("{name} ECDH (scalar class)"), n, false, |class, rng| scalar(rng, class, len), |d| {
            black_box(c.ecdh(d, &peer));
        });
    }
}

#[test]
#[ignore]
fn ed25519_components() {
    check("Ed25519 public_key (seed class)", 2_000, false, |class, rng| {
        let mut k = [0u8; 32];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(ed25519::public_key(k));
    });
    check("Ed25519 sc_reduce512 (value class)", 20_000, false, |class, rng| {
        let mut k = [0u8; 64];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(ed25519::sc_reduce512(k));
    });
    check("Ed25519 sc_mul_add (value class)", 20_000, false, |class, rng| {
        let mut k = [0u8; 32];
        if class == 1 {
            rng.fill(&mut k);
            k[31] &= 0x0f;
        }
        k
    }, |k| {
        black_box(ed25519::sc_mul_add(k, k, k));
    });
}

#[test]
#[ignore]
fn ed25519_reduce_fixed_random_vs_random() {
    let mut fixed = [0u8; 64];
    Rng(99).fill(&mut fixed);
    check("sc_reduce512 (fixed random vs random)", 20_000, false, |class, rng| {
        let mut k = fixed;
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(ed25519::sc_reduce512(k));
    });
}

#[test]
#[ignore]
fn rsa_modexp_exponent_and_base_class() {
    use ferrotls::crypto::bignum::Mont;
    let mut n = vec![0u8; 256];
    Rng(1234).fill(&mut n);
    n[0] |= 0x80;
    n[255] |= 1;
    let m = Mont::new(&n).unwrap();
    let mut base = vec![0u8; 256];
    Rng(55).fill(&mut base);
    base[0] &= 0x7f;
    check("RSA-2048 modexp (exponent class: 1 vs random)", 300, false, |class, rng| {
        let mut e = vec![0u8; 256];
        if class == 1 {
            rng.fill(&mut e);
        } else {
            e[255] = 1;
        }
        e
    }, |e| {
        black_box(m.modexp(&base, e));
    });
    let mut e = vec![0u8; 256];
    Rng(77).fill(&mut e);
    check("RSA-2048 modexp (base class: 1 vs random)", 300, false, |class, rng| {
        let mut b = vec![0u8; 256];
        if class == 1 {
            rng.fill(&mut b);
            b[0] &= 0x7f;
        } else {
            b[255] = 1;
        }
        b
    }, |b| {
        black_box(m.modexp(b, &e));
    });
}

#[test]
#[ignore]
fn ccm_cbc_mac_and_ctr_vs_data_and_key() {
    for tag_len in [16usize, 8] {
        let ccm = Ccm::new(&[7u8; 16], tag_len);
        check(&format!("AES-CCM-{tag_len} seal 1 KiB (data class)"), 15_000, false, |class, rng| {
            let mut d = vec![0u8; 1024];
            if class == 1 {
                rng.fill(&mut d);
            }
            d
        }, |d| {
            let mut x = d.clone();
            black_box(ccm.seal(&[1u8; 12], b"aad", &mut x));
        });
        check(&format!("AES-CCM-{tag_len} key setup + seal 64 B (key class)"), 15_000, false, |class, rng| {
            let mut k = [0u8; 16];
            if class == 1 {
                rng.fill(&mut k);
            }
            k
        }, |k| {
            let c = Ccm::new(k, tag_len);
            let mut x = [0x55u8; 64];
            black_box(c.seal(&[1u8; 12], b"aad", &mut x));
        });
        // open: valid tag (class 0) vs a forged tag (class 1) must take the same time up to the verdict itself, which is public
        let mut sealed = vec![0x33u8; 1024];
        let tag = ccm.seal(&[1u8; 12], b"aad", &mut sealed);
        check(&format!("AES-CCM-{tag_len} open: tag differs in first byte vs last byte (secret-free position)"), 15_000, false, |class, _| {
            let mut t = tag.clone();
            let at = if class == 0 { 0 } else { tag_len - 1 };
            t[at] ^= 1;
            t
        }, |t| {
            let mut x = sealed.clone();
            black_box(ccm.open(&[1u8; 12], b"aad", &mut x, t));
        });
    }
}

#[test]
#[ignore]
fn x448_scalar_class() {
    let mut u = [0u8; 56];
    Rng(22).fill(&mut u);
    check("X448 (scalar class: low weight vs random)", 150, false, |class, rng| {
        let mut k = [0u8; 56];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(x448::x448(k, &u));
    });
    check("X448 (scalar class: all ones vs random)", 150, false, |class, rng| {
        let mut k = [0xffu8; 56];
        if class == 1 {
            rng.fill(&mut k);
        }
        k
    }, |k| {
        black_box(x448::x448(k, &u));
    });
}

#[test]
#[ignore]
fn ffdhe_agree_exponent_class() {
    // secret exponent: class 0 = the value 1 (all high bytes zero), class 1 = random; a third run uses all-ones vs random
    for (bits, xlen, samples) in [(2048usize, 29usize, 1500usize), (3072, 32, 800)] {
        let mut y = vec![0u8; bits / 8];
        Rng(4242 + bits as u64).fill(&mut y);
        y[0] &= 0x7f;
        y[bits / 8 - 1] |= 2;
        check(&format!("ffdhe{bits} agree (exponent: 1 vs random)"), samples, false, |class, rng| {
            let mut x = vec![0u8; xlen];
            if class == 1 {
                rng.fill(&mut x);
                x[0] |= 1;
            } else {
                x[xlen - 1] = 1;
            }
            x
        }, |x| {
            black_box(ferrotls::tls::ffdhe::agree(bits, x, &y).unwrap());
        });
        check(&format!("ffdhe{bits} agree (exponent: all ones vs random)"), samples, false, |class, rng| {
            let mut x = vec![0xffu8; xlen];
            if class == 1 {
                rng.fill(&mut x);
                x[0] |= 1;
            }
            x
        }, |x| {
            black_box(ferrotls::tls::ffdhe::agree(bits, x, &y).unwrap());
        });
    }
}
