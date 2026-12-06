//! Arbitrary bytes as a decrypted index database (any schema version).
#![no_main]
use libfuzzer_sys::fuzz_target;
use vault::index::{Index, IndexFormat};

fuzz_target!(|data: &[u8]| {
    let path = std::path::Path::new("/nonexistent/vault-fuzz/index.db");
    if let Ok(ix) = Index::from_plain(path, data, IndexFormat::V2) {
        let _ = ix.categories();
        if let Ok(ds) = ix.dossiers() {
            for d in ds.iter().take(50) {
                let _ = ix.thumbnail(&d.id);
                for f in d.files.iter().take(20) {
                    let _ = ix.contents(&f.token);
                }
            }
        }
        let _ = ix.known_tokens();
        let _ = ix.thumb_stats();
        let _ = ix.plain_size();
    }
});
