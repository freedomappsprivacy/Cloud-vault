//! Fast, constant-time Serpent (encryption direction) and CTR mode.
//!
//! Gives exactly the same output as `ctr::Ctr128BE<serpent::Serpent>` from
//! RustCrypto (checked by the tests below against that crate, for 128- and
//! 256-bit keys), so all old files keep opening. That crate is about 40x
//! slower: it evaluates every S-box bit by bit with table lookups indexed by
//! secret data. Here each S-box is evaluated as boolean formulas on whole
//! words (its algebraic normal form, derived at compile time from the
//! official S-box table), on 4 blocks at once, with no secret-dependent
//! table lookups or branches.

type W = [u32; 4]; // one 32-bit word for 4 blocks side by side

const S: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];
const PHI: u32 = 0x9e37_79b9;

/// Algebraic normal form of each output bit: bit m of mask l says whether the
/// monomial "AND of the input bits in m" appears in output bit l.
const fn anf(s: &[u8; 16]) -> [u16; 4] {
    let mut out = [0u16; 4];
    let mut l = 0;
    while l < 4 {
        let mut t = [0u8; 16];
        let mut x = 0;
        while x < 16 {
            t[x] = (s[x] >> l) & 1;
            x += 1;
        }
        let mut i = 0;
        while i < 4 {
            let mut x = 0;
            while x < 16 {
                if x & (1 << i) != 0 {
                    t[x] ^= t[x ^ (1 << i)];
                }
                x += 1;
            }
            i += 1;
        }
        let mut m = 0u16;
        let mut x = 0;
        while x < 16 {
            if t[x] == 1 {
                m |= 1 << x;
            }
            x += 1;
        }
        out[l] = m;
        l += 1;
    }
    out
}

const ANF: [[u16; 4]; 8] = [anf(&S[0]), anf(&S[1]), anf(&S[2]), anf(&S[3]), anf(&S[4]), anf(&S[5]), anf(&S[6]), anf(&S[7])];

#[inline(always)]
fn and(a: W, b: W) -> W {
    [a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3]]
}
#[inline(always)]
fn xor(a: W, b: W) -> W {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}
#[inline(always)]
fn rotl(a: W, n: u32) -> W {
    [a[0].rotate_left(n), a[1].rotate_left(n), a[2].rotate_left(n), a[3].rotate_left(n)]
}
#[inline(always)]
fn shl(a: W, n: u32) -> W {
    [a[0] << n, a[1] << n, a[2] << n, a[3] << n]
}

#[inline(always)]
fn sbox<const I: usize>(x: [W; 4]) -> [W; 4] {
    let mut mono = [[0u32; 4]; 16];
    mono[0] = [!0; 4];
    let mut m = 1;
    while m < 16 {
        mono[m] = and(mono[m & (m - 1)], x[(m as u32).trailing_zeros() as usize]);
        m += 1;
    }
    let mut out = [[0u32; 4]; 4];
    let mut l = 0;
    while l < 4 {
        let mask = ANF[I][l];
        let mut m = 0;
        while m < 16 {
            if (mask >> m) & 1 == 1 {
                out[l] = xor(out[l], mono[m]);
            }
            m += 1;
        }
        l += 1;
    }
    out
}

#[inline(always)]
fn sbox_n(i: usize, x: [W; 4]) -> [W; 4] {
    match i & 7 {
        0 => sbox::<0>(x),
        1 => sbox::<1>(x),
        2 => sbox::<2>(x),
        3 => sbox::<3>(x),
        4 => sbox::<4>(x),
        5 => sbox::<5>(x),
        6 => sbox::<6>(x),
        _ => sbox::<7>(x),
    }
}

#[inline(always)]
fn lt(x: &mut [W; 4]) {
    x[0] = rotl(x[0], 13);
    x[2] = rotl(x[2], 3);
    x[1] = xor(xor(x[1], x[0]), x[2]);
    x[3] = xor(xor(x[3], x[2]), shl(x[0], 3));
    x[1] = rotl(x[1], 1);
    x[3] = rotl(x[3], 7);
    x[0] = xor(xor(x[0], x[1]), x[3]);
    x[2] = xor(xor(x[2], x[3]), shl(x[1], 7));
    x[0] = rotl(x[0], 5);
    x[2] = rotl(x[2], 22);
}

pub struct Serpent {
    k: [[u32; 4]; 33],
}

impl Drop for Serpent {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.k);
    }
}

impl Serpent {
    /// Key of 16..=32 bytes (shorter keys are padded as in the Serpent spec).
    pub fn new(key: &[u8]) -> Serpent {
        assert!((16..=32).contains(&key.len()), "serpent key length");
        let mut k = zeroize::Zeroizing::new([0u8; 32]);
        k[..key.len()].copy_from_slice(key);
        if key.len() < 32 {
            k[key.len()] |= 1;
        }
        let mut w = zeroize::Zeroizing::new([0u32; 140]);
        for i in 0..8 {
            w[i] = u32::from_le_bytes(k[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 0..132 {
            let s = i + 8;
            w[s] = (w[s - 8] ^ w[s - 5] ^ w[s - 3] ^ w[s - 1] ^ PHI ^ i as u32).rotate_left(11);
        }
        let mut out = Serpent { k: [[0; 4]; 33] };
        for i in 0..33 {
            let b = &w[8 + 4 * i..8 + 4 * i + 4];
            let x = [[b[0]; 4], [b[1]; 4], [b[2]; 4], [b[3]; 4]];
            let y = sbox_n((32 + 3 - i) % 32, x);
            out.k[i] = [y[0][0], y[1][0], y[2][0], y[3][0]];
        }
        out
    }

    /// Encrypts 4 blocks at once; x[j][b] = little-endian word j of block b.
    #[inline]
    fn encrypt4(&self, x: &mut [W; 4]) {
        for i in 0..32 {
            for j in 0..4 {
                x[j] = xor(x[j], [self.k[i][j]; 4]);
            }
            *x = sbox_n(i, *x);
            if i == 31 {
                for j in 0..4 {
                    x[j] = xor(x[j], [self.k[32][j]; 4]);
                }
            } else {
                lt(x);
            }
        }
    }

    /// CTR mode, same as `ctr::Ctr128BE`: the counter is the 16-byte IV read
    /// as a big-endian number, plus 1 per block.
    pub fn ctr_xor(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut ctr = u128::from_be_bytes(*iv);
        let mut ks = [0u8; 64];
        for chunk in data.chunks_mut(64) {
            let mut x = [[0u32; 4]; 4];
            for b in 0..4 {
                let c = ctr.wrapping_add(b as u128).to_be_bytes();
                for j in 0..4 {
                    x[j][b] = u32::from_le_bytes(c[4 * j..4 * j + 4].try_into().unwrap());
                }
            }
            self.encrypt4(&mut x);
            for b in 0..4 {
                for j in 0..4 {
                    ks[16 * b + 4 * j..16 * b + 4 * j + 4].copy_from_slice(&x[j][b].to_le_bytes());
                }
            }
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
            ctr = ctr.wrapping_add(4);
        }
        zeroize::Zeroize::zeroize(&mut ks);
    }
}

#[cfg(test)]
impl Serpent {
    /// One block, for the official test vectors.
    pub(crate) fn encrypt_block(&self, b: &[u8; 16]) -> [u8; 16] {
        let mut x = [[0u32; 4]; 4];
        for j in 0..4 {
            x[j] = [u32::from_le_bytes(b[4 * j..4 * j + 4].try_into().unwrap()); 4];
        }
        self.encrypt4(&mut x);
        let mut out = [0u8; 16];
        for j in 0..4 {
            out[4 * j..4 * j + 4].copy_from_slice(&x[j][0].to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every S-box, all 16 inputs at once: bit j of the input words holds
    /// input value j; output bit j must equal the official table entry S[i][j].
    #[test]
    fn sboxes_match_official_tables_exhaustively() {
        let mut x = [[0u32; 4]; 4];
        for j in 0..16u32 {
            for l in 0..4 {
                if (j >> l) & 1 == 1 {
                    x[l][0] |= 1 << j;
                }
            }
        }
        for i in 0..8 {
            let y = sbox_n(i, x);
            for j in 0..16 {
                let got = (0..4).fold(0u8, |a, l| a | ((((y[l][0] >> j) & 1) as u8) << l));
                assert_eq!(got, S[i][j], "S-box {i}, input {j}");
            }
        }
    }

    /// The 4 blocks computed side by side must not influence each other
    /// (the NESSIE test uses the same block in all lanes, so it cannot see this).
    #[test]
    fn lanes_are_independent() {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        for _ in 0..200 {
            let mut key = [0u8; 32];
            rng.fill_bytes(&mut key);
            let s = Serpent::new(&key);
            let mut blocks = [[0u8; 16]; 4];
            for b in &mut blocks {
                rng.fill_bytes(b);
            }
            let mut x = [[0u32; 4]; 4];
            for (lane, b) in blocks.iter().enumerate() {
                for j in 0..4 {
                    x[j][lane] = u32::from_le_bytes(b[4 * j..4 * j + 4].try_into().unwrap());
                }
            }
            s.encrypt4(&mut x);
            for (lane, b) in blocks.iter().enumerate() {
                let single = s.encrypt_block(b);
                let mut together = [0u8; 16];
                for j in 0..4 {
                    together[4 * j..4 * j + 4].copy_from_slice(&x[j][lane].to_le_bytes());
                }
                assert_eq!(single, together, "lane {lane}");
            }
        }
    }

    /// Unusual key lengths (17..31 bytes) against the reference crate.
    #[test]
    /// Found by mutation testing: nothing checked that the key schedule is
    /// wiped when a Serpent value goes away.
    fn key_schedule_is_wiped_on_drop() {
        let mut slot = std::mem::MaybeUninit::new(Serpent::new(&[0xa5u8; 32]));
        let p = slot.as_mut_ptr();
        unsafe {
            assert!((*p).k.iter().flatten().any(|&w| w != 0));
            std::ptr::drop_in_place(p);
            // The storage is still ours; the plain integers left behind must be zero.
            let k = std::ptr::read_volatile(std::ptr::addr_of!((*p).k));
            assert!(k.iter().flatten().all(|&w| w == 0), "subkeys left in memory after drop");
        }
    }

    #[test]
    fn odd_key_lengths_match_reference() {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        for klen in 16..=32 {
            for _ in 0..20 {
                let mut key = vec![0u8; klen];
                rng.fill_bytes(&mut key);
                let mut iv = [0u8; 16];
                rng.fill_bytes(&mut iv);
                let mut a = vec![0u8; 333];
                rng.fill_bytes(&mut a);
                let mut b = a.clone();
                reference(&key, &iv, &mut a);
                Serpent::new(&key).ctr_xor(&iv, &mut b);
                assert_eq!(a, b, "key length {klen}");
            }
        }
    }

    /// Official NESSIE vectors: this checks the implementation against the
    /// Serpent standard itself, not just against another library.
    #[test]
    fn nessie_test_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data/serpent-nessie");
        let mut total = 0;
        for (file, klen) in [("serpent128.blb", 16), ("serpent192.blb", 24), ("serpent256.blb", 32)] {
            let data = std::fs::read(dir.join(file)).unwrap();
            let mut n = 0;
            for blobs in blobby::Blob3Iterator::new(&data).unwrap() {
                let [key, pt, ct] = blobs.unwrap();
                assert_eq!(key.len(), klen);
                let got = Serpent::new(key).encrypt_block(pt.try_into().unwrap());
                assert_eq!(&got[..], ct, "{file} vector {n}");
                n += 1;
            }
            assert!(n > 100, "{file}: only {n} vectors");
            total += n;
        }
        eprintln!("NESSIE: {total} Serpent vectors OK");
    }
    use ctr::cipher::{KeyInit, StreamCipher};
    use rand::{Rng, RngCore};

    type Ref = ctr::Ctr128BE<serpent::Serpent>;

    fn reference(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
        let c = <serpent::Serpent as KeyInit>::new_from_slice(key).unwrap();
        let core = <ctr::CtrCore<serpent::Serpent, ctr::flavors::Ctr128BE> as ctr::cipher::InnerIvInit>::inner_iv_slice_init(c, iv).unwrap();
        let mut s = Ref::from_core(core);
        s.apply_keystream(data);
    }

    #[test]
    fn matches_rustcrypto_serpent_ctr() {
        let mut rng = rand::thread_rng();
        for n in 0..300 {
            let klen = [16usize, 24, 32][n % 3];
            let mut key = vec![0u8; klen];
            rng.fill_bytes(&mut key);
            let mut iv = [0u8; 16];
            rng.fill_bytes(&mut iv);
            if n % 10 == 0 {
                iv = [0xff; 16]; // counter wrap-around
                iv[0] = rng.r#gen();
            }
            let len = rng.gen_range(0..700);
            let mut a = vec![0u8; len];
            rng.fill_bytes(&mut a);
            let mut b = a.clone();
            reference(&key, &iv, &mut a);
            Serpent::new(&key).ctr_xor(&iv, &mut b);
            assert_eq!(a, b, "key {klen} bytes, len {len}");
        }
    }

    #[test]
    #[ignore]
    fn speed() {
        let s = Serpent::new(&[7u8; 32]);
        let mut d = vec![0u8; 32 << 20];
        let t = std::time::Instant::now();
        s.ctr_xor(&[0; 16], &mut d);
        eprintln!("fast serpent-ctr: {:.0} MB/s", 32.0 / t.elapsed().as_secs_f64());
    }
}
