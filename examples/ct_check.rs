//! Constant-time check of the compiled machine code with Valgrind (the
//! TIMECOP / ctgrind method). Secret bytes are marked "undefined" for
//! Valgrind's memcheck; every branch or memory address that depends on them
//! is then reported as "depends on uninitialised value(s)".
//!
//!   cargo build --release --example ct_check
//!   valgrind --error-exitcode=1 target/release/examples/ct_check <test>
//!
//! Tests: serpent-key serpent-data aes-key xchacha-key hmac-key tag-compare hkdf argon2 nfc control
use std::arch::asm;
use std::hint::black_box;

const MC_BASE: usize = ((b'M' as usize) << 24) | ((b'C' as usize) << 16);
const MAKE_MEM_UNDEFINED: usize = MC_BASE + 1;
const MAKE_MEM_DEFINED: usize = MC_BASE + 2;

/// Valgrind client request (amd64 magic sequence). A no-op outside Valgrind.
unsafe fn vg(req: usize, a1: usize, a2: usize) -> usize {
    let args: [usize; 6] = [req, a1, a2, 0, 0, 0];
    let mut res: usize = 0;
    unsafe {
        asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
            "xchg rbx, rbx",
            inout("rdx") res,
            in("rax") args.as_ptr(),
            inout("rdi") 0usize => _,
            options(nostack)
        );
    }
    res
}

fn secret<T>(x: &mut T) {
    unsafe { vg(MAKE_MEM_UNDEFINED, x as *mut T as usize, std::mem::size_of::<T>()) };
}
fn public<T>(x: &T) {
    unsafe { vg(MAKE_MEM_DEFINED, x as *const T as usize, std::mem::size_of::<T>()) };
}

fn main() {
    let t = std::env::args().nth(1).unwrap_or_default();
    match t.as_str() {
        "serpent-key" => {
            let mut k = [0x5au8; 32];
            secret(&mut k);
            let s = vault::serpent::Serpent::new(&k);
            let mut d = [0u8; 256];
            s.ctr_xor(&[0u8; 16], &mut d);
            public(&d);
            black_box(d);
        }
        "serpent-data" => {
            let s = vault::serpent::Serpent::new(&[7u8; 32]);
            let mut iv = [3u8; 16];
            let mut d = [0x11u8; 256];
            secret(&mut iv);
            secret(&mut d);
            s.ctr_xor(&iv, &mut d);
            public(&d);
            black_box(d);
        }
        "aes-key" => {
            use aes_gcm::aead::{AeadInPlace, KeyInit};
            let mut k = [0x5au8; 32];
            let mut d = [0x22u8; 256];
            secret(&mut k);
            secret(&mut d);
            let g = aes_gcm::Aes256Gcm::new(&k.into());
            let tag = g.encrypt_in_place_detached(&[0u8; 12].into(), b"aad", &mut d).unwrap();
            public(&d);
            black_box((d, tag));
        }
        "xchacha-key" => {
            use chacha20::cipher::{KeyIvInit, StreamCipher};
            let mut k = [0x5au8; 32];
            let mut d = [0x22u8; 256];
            secret(&mut k);
            secret(&mut d);
            chacha20::XChaCha20::new(&k.into(), &[1u8; 24].into()).apply_keystream(&mut d);
            public(&d);
            black_box(d);
        }
        "hmac-key" => {
            use hmac::{Hmac, Mac};
            let mut k = [0x5au8; 64];
            let mut d = [0x22u8; 300];
            secret(&mut k);
            secret(&mut d);
            let mut m = <Hmac<sha3::Sha3_512> as Mac>::new_from_slice(&k).unwrap();
            m.update(&d);
            let out: [u8; 64] = m.finalize().into_bytes().into();
            black_box(out);
        }
        "tag-compare" => {
            use subtle::ConstantTimeEq;
            let mut a = [9u8; 64];
            let b = [9u8; 64];
            secret(&mut a);
            let mut ok = bool::from(a.ct_eq(&b)) as u8;
            // The final yes/no is public by design (we stop on a wrong tag).
            public(&ok);
            ok = black_box(ok);
            black_box(ok);
        }
        "hkdf" => {
            let mut ikm = [0x5au8; 32];
            secret(&mut ikm);
            let h = hkdf::Hkdf::<sha3::Sha3_256>::new(Some(&[1u8; 32]), &ikm);
            let mut o = [0u8; 64];
            h.expand(b"vault-v3/hmac-sha3-512", &mut o).unwrap();
            public(&o);
            black_box(o);
        }
        "argon2" => {
            use argon2::{Algorithm, Argon2, Params, Version};
            let mut pw = *b"correct horse battery staple";
            secret(&mut pw);
            let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(1024, 2, 1, Some(32)).unwrap());
            let mut o = [0u8; 32];
            a.hash_password_into(&pw, &[1u8; 32], &mut o).unwrap();
            public(&o);
            black_box(o);
        }
        "nfc" => {
            // How Vault turns passwords into a key secret (before Argon2).
            let mut pw = *b"correct-horse-battery-staple";
            secret(&mut pw);
            let r = vault::crypto3::Keyring::new(vault::crypto3::KIND_FILE, &[&pw, b"second-password"]);
            black_box(&r);
        }
        "nfc-nonascii" => {
            let mut pw = *b"caf\xc3\xa9-wachtwoord";
            secret(&mut pw);
            let r = vault::crypto3::Keyring::new(vault::crypto3::KIND_FILE, &[&pw, b"second-password"]);
            black_box(&r);
        }
        "control" => {
            // Deliberately leaky: a secret-dependent branch with a call inside, and
            // a table lookup with a secret index. Must be reported, or the method
            // is not working.
            #[inline(never)]
            fn side(x: u8) -> u8 { black_box(x).wrapping_mul(3) }
            let mut k = [0x5au8; 16];
            secret(&mut k);
            let table: [u8; 256] = black_box(core::array::from_fn(|i| (i as u8).wrapping_mul(7)));
            let mut acc = 0u8;
            for b in k {
                if b == 0x5a { acc = side(acc); }
                acc ^= table[b as usize];
            }
            public(&acc);
            black_box(acc);
        }
        "probe" => {
            let r = unsafe { vg(0x1001, 0, 0) }; // RUNNING_ON_VALGRIND
            println!("running on valgrind: {r}");
        }
        _ => eprintln!("unknown test"),
    }
}
