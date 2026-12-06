//! Optional recovery kit: lets a group of trusted people together recover the
//! three passwords, for example when the owner is ill, has died, or forgot
//! them.
//!
//! A random 256-bit recovery key R encrypts the three passwords into
//! `recovery.kit` in the vault folder. R itself is never stored: it is split
//! with Shamir's secret sharing (over GF(2^8)) into `n` shares, any `t` of
//! which give R back; fewer than `t` reveal nothing about it. Each person keeps
//! one share (a line of text) somewhere safe.
//!
//! Kit file: "VLTR1" | kit_id[8] | t u8 | n u8 | nonce[12] | AES-256-GCM(
//! key = HKDF-SHA3-256(R, salt = kit_id, info = "vault-recovery/v1"),
//! aad = everything before the ciphertext,
//! plaintext = (u32 BE len | password) x 3 ).
//!
//! Share text: `VAULT-SHARE-1 <kit_id hex> <t> <n> <x> <y: 64 hex> <check: 8 hex>`
//! where check = first 4 bytes of SHA3-256("vault-share/v1" | kit_id | t | n | x | y),
//! so typing errors and shares of another kit are caught.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use hkdf::Hkdf;
use rand::RngCore;
use sha3::{Digest, Sha3_256};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const KIT_FILE: &str = "recovery.kit";
const MAGIC: &[u8; 5] = b"VLTR1";
const HEAD: usize = 5 + 8 + 2 + 12;

/// Multiplication in GF(2^8) with the AES polynomial, without tables or
/// data-dependent branches.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (hi & 0x1b);
        b >>= 1;
    }
    p
}

/// a^254 = a^-1 (and 0 for 0).
fn ginv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    for _ in 0..8 {
        let m = 0u8.wrapping_sub(e & 1);
        r = (gmul(r, base) & m) | (r & !m);
        base = gmul(base, base);
        e >>= 1;
    }
    r
}

/// Splits `secret` into `n` shares, any `t` of which recover it.
/// Returns (x, y) pairs with x = 1..=n.
pub fn split(secret: &[u8; 32], t: u8, n: u8) -> Result<Vec<(u8, Zeroizing<[u8; 32]>)>> {
    if t < 2 || n < t {
        bail!("need at least 2 shares, and no more needed than made");
    }
    let mut coef = Zeroizing::new(vec![[0u8; 32]; t as usize]);
    coef[0] = *secret;
    for c in coef.iter_mut().skip(1) {
        rand::rngs::OsRng.fill_bytes(c);
    }
    let mut out = Vec::with_capacity(n as usize);
    for x in 1..=n {
        let mut y = Zeroizing::new([0u8; 32]);
        for b in 0..32 {
            // Horner: highest coefficient first
            let mut acc = 0u8;
            for c in coef.iter().rev() {
                acc = gmul(acc, x) ^ c[b];
            }
            y[b] = acc;
        }
        out.push((x, y));
    }
    Ok(out)
}

/// Lagrange interpolation at 0.
pub fn combine(shares: &[(u8, Zeroizing<[u8; 32]>)]) -> Result<Zeroizing<[u8; 32]>> {
    for (i, a) in shares.iter().enumerate() {
        if a.0 == 0 || shares[..i].iter().any(|b| b.0 == a.0) {
            bail!("the same share was given twice");
        }
    }
    let mut s = Zeroizing::new([0u8; 32]);
    for (i, (xi, yi)) in shares.iter().enumerate() {
        let mut l = 1u8;
        for (j, (xj, _)) in shares.iter().enumerate() {
            if i != j {
                l = gmul(l, gmul(*xj, ginv(*xj ^ *xi)));
            }
        }
        for b in 0..32 {
            s[b] ^= gmul(yi[b], l);
        }
    }
    Ok(s)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn check(kit: &[u8; 8], t: u8, n: u8, x: u8, y: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha3_256::new();
    h.update(b"vault-share/v1");
    h.update(kit);
    h.update([t, n, x]);
    h.update(y);
    h.finalize()[..4].try_into().unwrap()
}

fn kit_key(r: &[u8; 32], kit_id: &[u8; 8]) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha3_256>::new(Some(kit_id), r).expand(b"vault-recovery/v1", &mut *k).expect("32 bytes");
    k
}

pub fn kit_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(KIT_FILE)
}

/// Does this vault have a recovery kit? Returns (t, n).
pub fn kit_info(vault_dir: &Path) -> Option<(u8, u8)> {
    let b = std::fs::read(kit_path(vault_dir)).ok()?;
    (b.len() > HEAD && &b[..5] == MAGIC).then(|| (b[13], b[14]))
}

/// Writes a new recovery kit for these passwords and returns the share lines.
/// Replaces an older kit (whose shares then stop working).
pub fn create_kit(vault_dir: &Path, pw: [&[u8]; 3], t: u8, n: u8) -> Result<Vec<String>> {
    let mut r = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *r);
    let mut kit_id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut kit_id);
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let shares = split(&r, t, n)?;
    let mut blob = Vec::new();
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&kit_id);
    blob.extend_from_slice(&[t, n]);
    blob.extend_from_slice(&nonce);
    let mut plain = Zeroizing::new(Vec::new());
    for p in pw {
        plain.extend_from_slice(&(p.len() as u32).to_be_bytes());
        plain.extend_from_slice(p);
    }
    let key = kit_key(&r, &kit_id);
    let tag = Aes256Gcm::new((&*key).into())
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &blob, &mut *plain)
        .map_err(|_| anyhow!("encryption failed"))?;
    blob.extend_from_slice(&plain);
    blob.extend_from_slice(&tag);
    crate::index::atomic_write(&kit_path(vault_dir), &blob).context("could not write the recovery kit")?;
    Ok(shares.iter().map(|(x, y)| {
        format!("VAULT-SHARE-1 {} {t} {n} {x} {} {}", hex(&kit_id), hex(&y[..]), hex(&check(&kit_id, t, n, *x, y)))
    }).collect())
}

/// Parses one share line; checks it belongs to this kit and has no typos.
fn parse_share(line: &str, kit_id: &[u8; 8], t: u8, n: u8) -> Result<(u8, Zeroizing<[u8; 32]>)> {
    let w: Vec<&str> = line.split_whitespace().collect();
    if w.len() != 7 || w[0] != "VAULT-SHARE-1" {
        bail!("not a Vault recovery share");
    }
    let kid = unhex(w[1]).filter(|k| k.len() == 8).ok_or_else(|| anyhow!("damaged share"))?;
    if kid != kit_id {
        bail!("this share belongs to another (or older) recovery kit");
    }
    let (st, sn, x): (u8, u8, u8) = (w[2].parse()?, w[3].parse()?, w[4].parse()?);
    if (st, sn) != (t, n) || x == 0 || x > n {
        bail!("damaged share");
    }
    let mut yv = unhex(w[5]).filter(|y| y.len() == 32).ok_or_else(|| anyhow!("damaged share (typing error?)"))?;
    let mut y = Zeroizing::new([0u8; 32]);
    y.copy_from_slice(&yv);
    yv.zeroize();
    let c = unhex(w[6]).ok_or_else(|| anyhow!("damaged share"))?;
    if c[..] != check(kit_id, t, n, x, &y)[..] {
        bail!("share number {x} has a typing error");
    }
    Ok((x, y))
}

/// Recovers the three passwords from share lines (one per line; other lines
/// are ignored).
pub fn recover(vault_dir: &Path, text: &str) -> Result<[Zeroizing<Vec<u8>>; 3]> {
    let blob = std::fs::read(kit_path(vault_dir)).context("this vault folder has no recovery kit (recovery.kit)")?;
    if blob.len() < HEAD + 16 || &blob[..5] != MAGIC {
        bail!("recovery.kit is damaged");
    }
    let kit_id: [u8; 8] = blob[5..13].try_into().unwrap();
    let (t, n) = (blob[13], blob[14]);
    let mut shares = Vec::new();
    for l in text.lines().filter(|l| l.contains("VAULT-SHARE")) {
        let s = parse_share(l.trim(), &kit_id, t, n)?;
        if !shares.iter().any(|(x, _): &(u8, Zeroizing<[u8; 32]>)| *x == s.0) {
            shares.push(s);
        }
    }
    if shares.len() < t as usize {
        bail!("{} of the {t} needed shares given", shares.len());
    }
    shares.truncate(t as usize);
    let r = combine(&shares)?;
    let key = kit_key(&r, &kit_id);
    let (head, rest) = blob.split_at(HEAD);
    let (ct, tag) = rest.split_at(rest.len() - 16);
    let mut plain = Zeroizing::new(ct.to_vec());
    Aes256Gcm::new((&*key).into())
        .decrypt_in_place_detached(Nonce::from_slice(&head[15..27]), head, &mut *plain, tag.into())
        .map_err(|_| anyhow!("the shares do not open this recovery kit"))?;
    let mut out: [Zeroizing<Vec<u8>>; 3] = Default::default();
    let mut p = &plain[..];
    for o in out.iter_mut() {
        if p.len() < 4 {
            bail!("recovery.kit is damaged");
        }
        let n = u32::from_be_bytes(p[..4].try_into().unwrap()) as usize;
        if p.len() < 4 + n {
            bail!("recovery.kit is damaged");
        }
        o.extend_from_slice(&p[4..4 + n]);
        p = &p[4 + n..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_inverse_is_correct_for_all() {
        for a in 1..=255u8 {
            assert_eq!(gmul(a, ginv(a)), 1, "{a}");
        }
        assert_eq!(gmul(0x57, 0x83), 0xc1); // FIPS-197 example
    }

    #[test]
    fn any_t_of_n_recover_and_fewer_do_not() {
        let mut s = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut s);
        for (t, n) in [(2u8, 2u8), (2, 3), (3, 5), (5, 5)] {
            let sh = split(&s, t, n).unwrap();
            // every subset of size t
            for mask in 0u32..(1 << n) {
                let pick: Vec<_> = sh.iter().enumerate().filter(|(i, _)| mask >> i & 1 == 1).map(|(_, x)| x.clone()).collect();
                if pick.len() == t as usize {
                    assert_eq!(*combine(&pick).unwrap(), s);
                } else if pick.len() == t as usize - 1 && !pick.is_empty() {
                    assert_ne!(*combine(&pick).unwrap(), s);
                }
            }
        }
        assert!(split(&s, 1, 3).is_err());
        assert!(split(&s, 4, 3).is_err());
    }

    /// With t-1 shares, every possible secret byte is equally consistent:
    /// for t=2 one share is uniformly random whatever the secret.
    #[test]
    fn one_share_says_nothing() {
        let mut counts = [0u32; 256];
        for _ in 0..20000 {
            let sh = split(&[0u8; 32], 2, 2).unwrap();
            counts[sh[0].1[0] as usize] += 1;
        }
        let (min, max) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(*min > 30 && *max < 130, "share bytes not uniform: {min}..{max}");
    }

    #[test]
    fn kit_roundtrip_typos_and_foreign_shares() {
        let d = std::env::temp_dir().join(format!("vault-kit-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        let lines = create_kit(&d, [b"een-1111", b"twee-2222", "drie-3333-é".as_bytes()], 2, 3).unwrap();
        assert_eq!(kit_info(&d), Some((2, 3)));
        assert!(!std::fs::read(kit_path(&d)).unwrap().windows(8).any(|w| w == b"een-1111"));
        let pw = recover(&d, &format!("{}\nnoise\n{}", lines[2], lines[0])).unwrap();
        assert_eq!(&pw[0][..], b"een-1111");
        assert_eq!(&pw[2][..], "drie-3333-é".as_bytes());
        assert!(recover(&d, &lines[1]).is_err(), "one share was enough");
        assert!(recover(&d, &format!("{}\n{}", lines[1], lines[1])).is_err(), "same share twice counted");
        // a typing error is caught and named
        let mut bad = lines[0].clone().into_bytes();
        let i = bad.len() - 20;
        bad[i] = if bad[i] == b'0' { b'1' } else { b'0' };
        let e = recover(&d, &format!("{}\n{}", String::from_utf8(bad).unwrap(), lines[1])).unwrap_err();
        assert!(format!("{e}").contains("typing error"), "{e}");
        // shares of an older kit stop working when a new kit is made
        let new_lines = create_kit(&d, [b"a-11111111", b"b-22222222", b"c-33333333"], 2, 2).unwrap();
        assert!(recover(&d, &format!("{}\n{}", lines[0], lines[1])).is_err());
        assert_eq!(&recover(&d, &new_lines.join("\n")).unwrap()[1][..], b"b-22222222");
        std::fs::remove_dir_all(d).ok();
    }
}
