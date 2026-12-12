//! Legacy formats (read-only) and shared primitives.
//!
//! * **v1** (Android 0.1.0, Linux 0.4.0): no header.
//! * **v2** (Vault 0.5.x): `VLT2` header with Argon2 parameters.
//!
//! Both use one password per layer, so each password can be guessed on its
//! own. New files are always written as v3 (see `crypto3.rs`), which derives
//! every key from all passwords together.
//!
//! Inner layer (password 1): Argon2id -> AES-256-GCM.
//! Cascade (password 2, or 3 for the index): Argon2id -> HKDF-SHA3 ->
//! XChaCha20 + Serpent-CTR, then HMAC-SHA3-512 (encrypt-then-MAC).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::XChaCha20;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha3::{Sha3_256, Sha3_512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha3 = Hmac<Sha3_512>;

pub const MAGIC: &[u8; 4] = b"VLT2";
pub const V2: u8 = 2;

/// Argon2id settings. Stored in the header of v2 and v3 files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Kdf {
    pub mem_kib: u32,
    pub iters: u32,
    pub lanes: u32,
}

impl Kdf {
    /// "Standard" from the old apps: 256 MiB, 3 passes, 4 lanes.
    pub const STANDARD: Kdf = Kdf { mem_kib: 262_144, iters: 3, lanes: 4 };
    /// "Paranoid" from the old apps: 1 GiB, 4 passes, 4 lanes.
    pub const PARANOID: Kdf = Kdf { mem_kib: 1_048_576, iters: 4, lanes: 4 };
    /// "Lite": 64 MiB, 3 passes, 4 lanes. The default. Light enough to run on
    /// live systems working entirely from RAM with no swap (Tails, Kali,
    /// Whonix), while still far above common safe minimums. Same passes and
    /// lanes as Standard, a quarter of the memory.
    pub const LITE: Kdf = Kdf { mem_kib: 65_536, iters: 3, lanes: 4 };

    /// Only the settings this program writes are accepted (and a fast one for
    /// tests). A file asking for anything else was not made by Vault: refusing
    /// it before running Argon2 stops planted files from making unlocking take
    /// minutes or run out of memory.
    pub fn check(&self) -> Result<()> {
        #[cfg(any(test, fuzzing))]
        if *self == (Kdf { mem_kib: 65_536, iters: 1, lanes: 1 }) {
            return Ok(());
        }
        if *self != Kdf::STANDARD && *self != Kdf::PARANOID && *self != Kdf::LITE {
            bail!("unknown key settings in file header ({} MiB, {} passes, {} lanes); not a file made by Vault",
                  self.mem_kib / 1024, self.iters, self.lanes);
        }
        Ok(())
    }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// Fuzzing builds only: a cheap stand-in so millions of inputs can be tried.
/// Never compiled into the real program (needs `--cfg fuzzing`).
#[cfg(fuzzing)]
pub(crate) fn argon2id(pw: &[u8], salt: &[u8], _k: Kdf) -> Result<Zeroizing<[u8; 32]>> {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    h.update(pw);
    h.update(salt);
    Ok(Zeroizing::new(h.finalize().into()))
}

#[cfg(not(fuzzing))]
pub(crate) fn argon2id(pw: &[u8], salt: &[u8], k: Kdf) -> Result<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(k.mem_kib, k.iters, k.lanes, Some(32)).map_err(|e| anyhow!("Argon2: {e}"))?;
    let blocks = params.block_count();
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    // Own working memory, so it can be wiped afterwards (it is derived from the password).
    let mut mem = vec![argon2::Block::default(); blocks];
    let r = a.hash_password_into_with_memory(pw, salt, out.as_mut(), &mut mem);
    for b in mem.iter_mut() {
        zeroize::Zeroize::zeroize(b);
    }
    r.map_err(|e| anyhow!("Argon2: {e}"))?;
    Ok(out)
}

fn hkdf(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    // Same as BouncyCastle HKDFParameters(ikm, salt=null, info).
    Hkdf::<Sha3_256>::new(None, ikm).expand(info, out).expect("hkdf length");
}

struct CascadeKeys {
    xchacha: Zeroizing<[u8; 32]>,
    serpent: Zeroizing<Vec<u8>>,
    mac: Zeroizing<[u8; 32]>,
}

/// v1 uses a 128-bit Serpent key, v2 a 256-bit key and different HKDF labels.
fn cascade_keys(pw: &[u8], salt: &[u8], k: Kdf, v2: bool) -> Result<CascadeKeys> {
    let master = argon2id(pw, salt, k)?;
    let mut xchacha = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    let mut serpent = Zeroizing::new(vec![0u8; if v2 { 32 } else { 16 }]);
    if v2 {
        hkdf(master.as_ref(), b"vault-v2/xchacha20", xchacha.as_mut());
        hkdf(master.as_ref(), b"vault-v2/serpent256", serpent.as_mut());
        hkdf(master.as_ref(), b"vault-v2/hmac-sha3-512", mac.as_mut());
    } else {
        hkdf(master.as_ref(), b"xchacha20-layer", xchacha.as_mut());
        hkdf(master.as_ref(), b"serpent-layer", serpent.as_mut());
        hkdf(master.as_ref(), b"auth-layer", mac.as_mut());
    }
    Ok(CascadeKeys { xchacha, serpent, mac })
}

fn apply_stream(keys: &CascadeKeys, n1: &[u8], n2: &[u8], data: &mut [u8], encrypt: bool) {
    let x = |d: &mut [u8]| XChaCha20::new(keys.xchacha.as_ref().into(), n1.into()).apply_keystream(d);
    let s = |d: &mut [u8]| crate::serpent::Serpent::new(&keys.serpent).ctr_xor(n2.try_into().expect("serpent iv"), d);
    if encrypt {
        x(data);
        s(data);
    } else {
        s(data);
        x(data);
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut m = <HmacSha3 as Mac>::new_from_slice(key).expect("hmac");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub const WRONG: &str = "wrong password, or the file is damaged or was modified";

// ---------------------------------------------------------------- cascade

/// Reads a cascade block (v1 or v2). `v1_kdf` is only used for v1.
pub fn cascade_decrypt(pw: &[u8], blob: &[u8], v1_kdf: Kdf) -> Result<Zeroizing<Vec<u8>>> {
    if blob.starts_with(MAGIC) {
        return cascade_decrypt_v2(pw, blob);
    }
    if blob.len() < 120 {
        bail!("file is too short to be valid");
    }
    let (salt, rest) = blob.split_at(16);
    let (n1, rest) = rest.split_at(24);
    let (n2, rest) = rest.split_at(16);
    let (ct, tag) = rest.split_at(rest.len() - 64);
    let keys = cascade_keys(pw, salt, v1_kdf, false)?;
    let want = mac(keys.mac.as_ref(), &[salt, n1, n2, ct]);
    if !bool::from(want.ct_eq(tag)) {
        bail!(WRONG);
    }
    let mut out = Zeroizing::new(ct.to_vec());
    apply_stream(&keys, n1, n2, &mut out, false);
    Ok(out)
}

// v2 header: MAGIC(4) | version(1) | kind(1) | mem_kib(4) | iters(4) | lanes(4)
//            | salt(32) | nonce1(24) | nonce2(16) = 90 bytes, then data, then a 64-byte MAC.
const V2_HDR: usize = 4 + 1 + 1 + 12 + 32 + 24 + 16;

#[cfg(test)]
pub const KIND_FILE: u8 = b'F';
pub const KIND_INDEX: u8 = b'I';

#[cfg(test)]
pub fn cascade_encrypt_v2(pw: &[u8], plain: &[u8], k: Kdf, kind: u8) -> Result<Vec<u8>> {
    k.check()?;
    let salt: [u8; 32] = random();
    let n1: [u8; 24] = random();
    let n2: [u8; 16] = random();
    let keys = cascade_keys(pw, &salt, k, true)?;
    let mut out = Vec::with_capacity(V2_HDR + plain.len() + 64);
    out.extend_from_slice(MAGIC);
    out.push(V2);
    out.push(kind);
    out.extend_from_slice(&k.mem_kib.to_be_bytes());
    out.extend_from_slice(&k.iters.to_be_bytes());
    out.extend_from_slice(&k.lanes.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&n1);
    out.extend_from_slice(&n2);
    let start = out.len();
    out.extend_from_slice(plain);
    apply_stream(&keys, &n1, &n2, &mut out[start..], true);
    let tag = mac(keys.mac.as_ref(), &[&out]);
    out.extend_from_slice(&tag);
    Ok(out)
}

pub struct V2Info {
    pub kind: u8,
    pub kdf: Kdf,
}

pub fn v2_info(blob: &[u8]) -> Option<V2Info> {
    if blob.len() < V2_HDR + 64 || !blob.starts_with(MAGIC) || blob[4] != V2 {
        return None;
    }
    let u = |i: usize| u32::from_be_bytes(blob[i..i + 4].try_into().unwrap());
    Some(V2Info { kind: blob[5], kdf: Kdf { mem_kib: u(6), iters: u(10), lanes: u(14) } })
}

fn cascade_decrypt_v2(pw: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let info = v2_info(blob).ok_or_else(|| anyhow!("unknown or damaged file version"))?;
    info.kdf.check()?;
    let salt = &blob[18..50];
    let n1 = &blob[50..74];
    let n2 = &blob[74..90];
    let (body, tag) = blob.split_at(blob.len() - 64);
    let keys = cascade_keys(pw, salt, info.kdf, true)?;
    let want = mac(keys.mac.as_ref(), &[body]);
    if !bool::from(want.ct_eq(tag)) {
        bail!(WRONG);
    }
    let mut out = Zeroizing::new(body[V2_HDR..].to_vec());
    apply_stream(&keys, n1, n2, &mut out, false);
    Ok(out)
}

// ---------------------------------------------------------------- inner layer

/// Inner layer: salt(16) | nonce(12) | AES-256-GCM(data). v2 adds a small
/// header (MAGIC, version, kdf); header + path are bound as associated data.
#[cfg(test)]
pub fn layer1_encrypt_v2(pw: &[u8], plain: &[u8], k: Kdf, aad: &[u8]) -> Result<Vec<u8>> {
    k.check()?;
    let salt: [u8; 32] = random();
    let nonce: [u8; 12] = random();
    let key = argon2id(pw, &salt, k)?;
    let mut hdr = Vec::with_capacity(62);
    hdr.extend_from_slice(MAGIC);
    hdr.push(V2);
    hdr.push(b'1');
    hdr.extend_from_slice(&k.mem_kib.to_be_bytes());
    hdr.extend_from_slice(&k.iters.to_be_bytes());
    hdr.extend_from_slice(&k.lanes.to_be_bytes());
    hdr.extend_from_slice(&salt);
    hdr.extend_from_slice(&nonce);
    let mut full_aad = hdr.clone();
    full_aad.extend_from_slice(aad);
    let ct = Aes256Gcm::new(key.as_ref().into())
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: &full_aad })
        .map_err(|_| anyhow!("AES-GCM error"))?;
    hdr.extend_from_slice(&ct);
    Ok(hdr)
}

pub fn layer1_decrypt(pw: &[u8], blob: &[u8], v1_kdf: Kdf, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (key, nonce, ct, full_aad) = if blob.starts_with(MAGIC) {
        if blob.len() < 62 + 16 || blob[4] != V2 || blob[5] != b'1' {
            bail!("unknown or damaged file version");
        }
        let u = |i: usize| u32::from_be_bytes(blob[i..i + 4].try_into().unwrap());
        let k = Kdf { mem_kib: u(6), iters: u(10), lanes: u(14) };
        k.check()?;
        let mut a = blob[..62].to_vec();
        a.extend_from_slice(aad);
        (argon2id(pw, &blob[18..50], k)?, &blob[50..62], &blob[62..], a)
    } else {
        if blob.len() < 28 + 16 {
            bail!("file is too short to be valid");
        }
        (argon2id(pw, &blob[..16], v1_kdf)?, &blob[16..28], &blob[28..], Vec::new())
    };
    let pt = Aes256Gcm::new(key.as_ref().into())
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &full_aad })
        .map_err(|_| anyhow!(WRONG))?;
    Ok(Zeroizing::new(pt))
}

// ---------------------------------------------------------------- container

/// Payload: [u32 BE path length][path][data]. The path is the original
/// relative folder or file name.
#[cfg(test)]
pub fn build_payload(rel: &str, layer1: &[u8]) -> Vec<u8> {
    let p = rel.replace('\\', "/");
    let mut v = Vec::with_capacity(4 + p.len() + layer1.len());
    v.extend_from_slice(&(p.len() as u32).to_be_bytes());
    v.extend_from_slice(p.as_bytes());
    v.extend_from_slice(layer1);
    v
}

pub fn parse_payload(p: &[u8]) -> Result<(String, &[u8])> {
    if p.len() < 4 {
        bail!("payload too short");
    }
    let n = u32::from_be_bytes(p[..4].try_into().unwrap()) as usize;
    if n > 4096 || 4 + n > p.len() {
        bail!("invalid path length in payload");
    }
    let s = std::str::from_utf8(&p[4..4 + n]).map_err(|_| anyhow!("path is not valid text"))?;
    Ok((s.to_string(), &p[4 + n..]))
}

/// Writes a v2 file. Only used by tests (to prove v2 files still open).
#[cfg(test)]
pub fn encrypt_container(rel: &str, archive: &[u8], pw1: &[u8], pw2: &[u8], k: Kdf) -> Result<Vec<u8>> {
    let l1 = layer1_encrypt_v2(pw1, archive, k, rel.as_bytes())?;
    let payload = Zeroizing::new(build_payload(rel, &l1));
    let out = cascade_encrypt_v2(pw2, &payload, k, KIND_FILE);
    drop(payload);
    out
}

/// Opens a v1 or v2 .vault. Returns (relative path, 7z archive).
pub fn decrypt_container(blob: &[u8], pw1: &[u8], pw2: &[u8], v1_kdf: Kdf) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let outer = cascade_decrypt(pw2, blob, v1_kdf)?;
    let (rel, l1) = parse_payload(&outer)?;
    let aad = if l1.starts_with(MAGIC) { rel.as_bytes().to_vec() } else { Vec::new() };
    let inner = layer1_decrypt(pw1, l1, v1_kdf, &aad)?;
    Ok((rel, inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    const FAST: Kdf = Kdf { mem_kib: 65_536, iters: 1, lanes: 1 };

    #[test]
    fn v2_roundtrip_and_tamper() {
        let blob = encrypt_container("2020/Jan", b"archief", b"een", b"twee", FAST).unwrap();
        let (rel, data) = decrypt_container(&blob, b"een", b"twee", Kdf::STANDARD).unwrap();
        assert_eq!(rel, "2020/Jan");
        assert_eq!(&data[..], b"archief");
        assert!(decrypt_container(&blob, b"een", b"fout", Kdf::STANDARD).is_err());
        assert!(decrypt_container(&blob, b"fout", b"twee", Kdf::STANDARD).is_err());
        for i in [0usize, 7, 20, 60, 95, blob.len() - 1] {
            let mut b = blob.clone();
            b[i] ^= 1;
            assert!(decrypt_container(&b, b"een", b"twee", Kdf::STANDARD).is_err(), "byte {i}");
        }
    }
}

/// Tests only: writes the OLD v1 format exactly like Android 0.1.0 / Linux 0.4.0.
#[cfg(test)]
pub fn encrypt_container_v1(rel: &str, archive: &[u8], pw1: &[u8], pw2: &[u8], k: Kdf) -> Result<Vec<u8>> {
    let salt1: [u8; 16] = random();
    let nonce: [u8; 12] = random();
    let key = argon2id(pw1, &salt1, k)?;
    let ct = Aes256Gcm::new(key.as_ref().into()).encrypt(Nonce::from_slice(&nonce), archive).map_err(|_| anyhow!("gcm"))?;
    let mut l1 = salt1.to_vec();
    l1.extend_from_slice(&nonce);
    l1.extend_from_slice(&ct);
    let mut data = build_payload(rel, &l1);
    let salt: [u8; 16] = random();
    let n1: [u8; 24] = random();
    let n2: [u8; 16] = random();
    let keys = cascade_keys(pw2, &salt, k, false)?;
    apply_stream(&keys, &n1, &n2, &mut data, true);
    let tag = mac(keys.mac.as_ref(), &[&salt, &n1, &n2, &data]);
    let mut out = salt.to_vec();
    out.extend_from_slice(&n1);
    out.extend_from_slice(&n2);
    out.extend_from_slice(&data);
    out.extend_from_slice(&tag);
    Ok(out)
}
