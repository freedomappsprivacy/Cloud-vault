//! Encrypts fuzzer-chosen data, then changes the result in fuzzer-chosen
//! ways (flip, overwrite, cut, insert, swap chunks). Decryption must fail
//! for EVERY change; it may only succeed if the bytes are identical.
#![no_main]
use libfuzzer_sys::fuzz_target;
use vault::crypto::Kdf;
use vault::crypto3::{self, Keyring, KIND_FILE};

const KDF: Kdf = Kdf { mem_kib: 65_536, iters: 1, lanes: 1 };

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 { return; }
    let n_plain = (u16::from_le_bytes([data[0], data[1]]) as usize).min(data.len() - 2);
    let (plain, ops) = data[2..].split_at(n_plain);
    // Sometimes make it span several chunks.
    let mut plain = plain.to_vec();
    if data[2] % 32 == 1 { plain.resize(crypto3::CHUNK * 2 + plain.len() % 97, data[3]); }
    let ring = Keyring::new(KIND_FILE, &[b"fuzz-password-1", b"fuzz-password-2"]);
    let blob = crypto3::encrypt_bytes(&ring, KDF, &plain).unwrap();
    assert_eq!(&crypto3::decrypt_bytes(&ring, &blob).unwrap()[..], &plain[..]);
    let mut m = blob.clone();
    for op in ops.chunks(5).take(8) {
        if op.len() < 5 || m.is_empty() { break; }
        let pos = u32::from_le_bytes([op[1], op[2], op[3], op[4]]) as usize % m.len();
        match op[0] % 6 {
            0 => m[pos] ^= op[1] | 1,
            1 => m[pos] = op[2],
            2 => m.truncate(pos),
            3 => m.insert(pos, op[3]),
            4 => { m.remove(pos); }
            _ => {
                // swap two whole chunks if there are at least two
                let full = crypto3::CHUNK + 80;
                let n = (m.len().saturating_sub(crypto3::HEADER)) / full;
                if n >= 2 {
                    let (a, b) = (crypto3::HEADER, crypto3::HEADER + full);
                    let tmp = m[a..a + full].to_vec();
                    m.copy_within(b..b + full, a);
                    m[b..b + full].copy_from_slice(&tmp);
                }
            }
        }
    }
    match crypto3::decrypt_bytes(&ring, &m) {
        Ok(p) => assert!(m == blob && &p[..] == &plain[..], "a changed file was accepted!"),
        Err(_) => assert!(m != blob, "an unchanged file was refused"),
    }
});
