//! Arbitrary bytes as the 7z archive inside a vault file (what someone who
//! knows the passwords could put there). Listing and unpacking must never
//! panic, and nothing may ever be written outside the destination folder.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::{Path, PathBuf};

fn walk(p: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let ft = e.file_type().unwrap();
            assert!(!ft.is_symlink(), "unpack created a symlink: {:?}", e.path());
            out.push(e.path());
            if ft.is_dir() { walk(&e.path(), out); }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = vault::pack::list(Cursor::new(data));
    let _ = vault::pack::unpack_single(data);
    let base = std::env::temp_dir().join(format!("vault-fuzz-{}", std::process::id()));
    let dest = base.join("dest");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&dest).unwrap();
    for rel in ["Practice/2020/Person/", "photo.jpg"] {
        let _ = vault::pack::unpack(Cursor::new(data), &dest, rel);
    }
    let mut all = vec![];
    walk(&base, &mut all);
    for p in &all {
        assert!(p.starts_with(&dest), "written outside destination: {p:?}");
    }
    let _ = std::fs::remove_dir_all(&base);
});
