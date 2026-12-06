//! Arbitrary bytes as a v3 vault or index file. Must never panic, hang or
//! allocate wildly, and must never return plaintext for a forged file.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Read;
use vault::crypto3::{self, Keyring, KIND_FILE, KIND_INDEX};

fuzz_target!(|data: &[u8]| {
    let _ = crypto3::info(data);
    let files = Keyring::new(KIND_FILE, &[b"fuzz-password-1", b"fuzz-password-2"]);
    let index = Keyring::new(KIND_INDEX, &[b"fuzz-password-1", b"fuzz-password-2", b"fuzz-password-3"]);
    for ring in [&files, &index] {
        if let Ok(p) = crypto3::decrypt_bytes(ring, data) {
            // Only possible for a file really made with these keys (seed corpus).
            let mut r = &p[..];
            let _ = crypto3::read_path(&mut r);
        }
        // Streaming with tiny reads.
        if let Ok(mut r) = crypto3::Reader::open(data, data.len() as u64, ring) {
            let mut b = [0u8; 7];
            while let Ok(n) = r.read(&mut b) {
                if n == 0 { break; }
            }
        }
    }
});
