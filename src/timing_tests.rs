//! Timing-leak measurements in the style of dudect (Reparaz, Balasch,
//! Verbauwhede 2017): measure an operation many times with a FIXED secret
//! and with RANDOM secrets, interleaved at random, and compare the two
//! timing distributions with Welch's t-test (also after cropping the slowest
//! measurements at several percentiles). Rule of thumb from dudect:
//! |t| < 4.5 no leak detected, |t| > 10 a definite leak.
//!
//! Run with: cargo test --release timing -- --ignored --nocapture --test-threads=1

use rand::{Rng, RngCore};
use std::hint::black_box;

#[inline(always)]
fn cycles() -> u64 {
    // Serialising timestamp read.
    unsafe {
        let mut aux = 0u32;
        core::arch::x86_64::__rdtscp(&mut aux)
    }
}

/// Welch's t for two samples.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], m: f64| v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() as f64 - 1.0);
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (var(a, ma), var(b, mb));
    (ma - mb) / (va / a.len() as f64 + vb / b.len() as f64).sqrt()
}

/// Max |t| over the raw data and crops at several percentiles.
fn max_t(samples: &[(u8, u64)]) -> f64 {
    let mut sorted: Vec<u64> = samples.iter().map(|s| s.1).collect();
    sorted.sort_unstable();
    let mut worst: f64 = 0.0;
    for pct in [1.0, 0.99, 0.95, 0.90, 0.80, 0.60] {
        let cut = sorted[((sorted.len() - 1) as f64 * pct) as usize];
        let a: Vec<f64> = samples.iter().filter(|s| s.0 == 0 && s.1 <= cut).map(|s| s.1 as f64).collect();
        let b: Vec<f64> = samples.iter().filter(|s| s.0 == 1 && s.1 <= cut).map(|s| s.1 as f64).collect();
        if a.len() > 100 && b.len() > 100 {
            worst = worst.max(welch(&a, &b).abs());
        }
    }
    worst
}

/// `make(class)` builds an input (class 0 = fixed secret, 1 = random);
/// `op` is the operation under test. Inputs are prepared before timing.
fn dudect<I>(name: &str, rounds: usize, batch: usize, mut make: impl FnMut(u8) -> I, mut op: impl FnMut(&I)) -> f64 {
    let mut rng = rand::thread_rng();
    let mut samples = Vec::with_capacity(rounds * batch);
    for _ in 0..rounds {
        let classes: Vec<u8> = (0..batch).map(|_| rng.gen_range(0..2u8)).collect();
        let inputs: Vec<I> = classes.iter().map(|&c| make(c)).collect();
        for (c, inp) in classes.iter().zip(&inputs) {
            let t0 = cycles();
            op(inp);
            let t1 = cycles();
            samples.push((*c, t1 - t0));
        }
    }
    let t = max_t(&samples);
    let verdict = if t < 4.5 { "no leak detected" } else if t < 10.0 { "UNCLEAR" } else { "LEAK" };
    eprintln!("{name:<52} n={:>8}  max|t|={t:>6.2}  {verdict}", samples.len());
    t
}

fn rand32() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    k
}

#[test]
#[ignore]
fn timing_report() {
    const R: usize = 200;
    const B: usize = 5_000;
    let fixed_key = [0x5au8; 32];
    let mut results = vec![];

    // Own Serpent: key schedule + one 64-byte CTR block, fixed vs random key.
    results.push(("serpent", dudect("Serpent (own): key schedule + encrypt, secret key", R, B,
        |c| if c == 0 { fixed_key } else { rand32() },
        |k| {
            let s = crate::serpent::Serpent::new(k);
            let mut d = [0u8; 64];
            s.ctr_xor(&[0u8; 16], &mut d);
            black_box(d);
        })));

    // Own Serpent with a fixed key: fixed vs random data (counter blocks).
    let s = crate::serpent::Serpent::new(&fixed_key);
    results.push(("serpent", dudect("Serpent (own): encrypt, secret data", R, B,
        |c| if c == 0 { [0u8; 16] } else { rand32()[..16].try_into().unwrap() },
        |iv: &[u8; 16]| {
            let mut d = [0u8; 64];
            s.ctr_xor(iv, &mut d);
            black_box(d);
        })));

    // AES-256-GCM (RustCrypto, AES-NI or bitsliced fallback): fixed vs random key.
    {
        use aes_gcm::aead::{AeadInPlace, KeyInit};
        results.push(("aes", dudect("AES-256-GCM: key setup + encrypt 64 B, secret key", R, B,
            |c| if c == 0 { fixed_key } else { rand32() },
            |k| {
                let g = aes_gcm::Aes256Gcm::new(k.into());
                let mut d = [0u8; 64];
                black_box(g.encrypt_in_place_detached(&[0u8; 12].into(), b"", &mut d).unwrap());
            })));
    }

    // XChaCha20: fixed vs random key.
    {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        results.push(("xchacha", dudect("XChaCha20: encrypt 64 B, secret key", R, B,
            |c| if c == 0 { fixed_key } else { rand32() },
            |k| {
                let mut d = [0u8; 64];
                chacha20::XChaCha20::new(k.into(), (&[0u8; 24]).into()).apply_keystream(&mut d);
                black_box(d);
            })));
    }

    // Tag check: wrong tag differing in the FIRST byte vs in the LAST byte.
    // A naive comparison stops at the first difference and leaks how many
    // leading bytes were right; ours must take the same time.
    {
        use subtle::ConstantTimeEq;
        let good = rand32().repeat(2);
        results.push(("tag", dudect("HMAC tag check (ct_eq): early vs late mismatch", R, B,
            |c| {
                let mut t = good.clone();
                if c == 0 { t[0] ^= 1 } else { t[63] ^= 1 }
                t
            },
            |t| {
                black_box(bool::from(good.as_slice().ct_eq(black_box(t.as_slice()))));
            })));
    }

    // For contrast: the old RustCrypto serpent crate (removed from the program).
    {
        use ctr::cipher::{KeyInit, StreamCipher};
        type Ref = ctr::Ctr128BE<serpent::Serpent>;
        dudect("[reference only] old serpent crate: secret key", 40, B,
            |c| if c == 0 { fixed_key } else { rand32() },
            |k| {
                let c = <serpent::Serpent as KeyInit>::new_from_slice(k).unwrap();
                let core = <ctr::CtrCore<serpent::Serpent, ctr::flavors::Ctr128BE> as ctr::cipher::InnerIvInit>::inner_iv_slice_init(c, &[0u8; 16]).unwrap();
                let mut d = [0u8; 64];
                Ref::from_core(core).apply_keystream(&mut d);
                black_box(d);
            });
    }

    // Sanity check of the method: a deliberately leaky comparison must be caught.
    let secret = rand32();
    let leak = dudect("[method check] deliberately leaky compare", 40, B,
        |c| {
            let mut t = secret;
            if c == 0 { t[0] ^= 1 } else { t[31] ^= 1 }
            t
        },
        |t| {
            // byte-by-byte with early exit and a little work per byte
            let mut ok = true;
            for i in 0..32 {
                if black_box(t[i]) != secret[i] { ok = false; break; }
                black_box((0..8).fold(0u64, |a, x| a.wrapping_mul(31).wrapping_add(x)));
            }
            black_box(ok);
        });
    assert!(leak > 10.0, "the method must detect an obvious leak (t = {leak:.1})");

    for (name, t) in results {
        assert!(t < 10.0, "{name}: timing leak, |t| = {t:.1}");
    }
}
