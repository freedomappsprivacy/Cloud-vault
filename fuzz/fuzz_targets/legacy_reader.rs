//! Arbitrary bytes as an old v1/v2 vault or index file.
#![no_main]
use libfuzzer_sys::fuzz_target;
use vault::crypto::{self, Kdf};

fuzz_target!(|data: &[u8]| {
    let _ = crypto::v2_info(data);
    let _ = crypto::decrypt_container(data, b"fuzz-password-1", b"fuzz-password-2", Kdf::STANDARD);
    let _ = crypto::cascade_decrypt(b"fuzz-password-3", data, Kdf::STANDARD);
});
