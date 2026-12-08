//! Integration tests: old and new files, layout, safety.
use crate::crypto::{self, Kdf};
use crate::index::{Index, IndexFormat, Passwords};
use crate::keys::{Creds, Shared};
use crate::ops::{self, EncryptOptions};
use crate::pack::{self, Depth};
use crate::scratch::{TempCfg, TempMode};
use std::fs;
use std::path::{Path, PathBuf};

const FAST: Kdf = Kdf { mem_kib: 65_536, iters: 1, lanes: 1 };
const P1: &[u8] = b"first-password-1";
const P2: &[u8] = b"second-password-2";
const P3: &[u8] = b"third-password-33";

fn creds() -> Shared {
    Creds::new(P1, P2, P3)
}

fn noop() -> impl FnMut(usize, usize, &str) {
    |_, _, _| {}
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vaulttest-{name}-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&p).unwrap();
    p
}

fn opts(depth: Depth, temp: TempCfg) -> EncryptOptions<'static> {
    EncryptOptions { depth, kdf: FAST, category_override: None, labels: vec![], note: String::new(),
                     thumbs: crate::thumbs::ThumbCfg::DEFAULT, temp, cancel: None }
}

fn tree(root: &Path) {
    for (p, c) in [
        ("Practice/2020/John Doe/intake.txt", "john"),
        ("Practice/2020/John Doe/photo/xray.bin", "xray"),
        ("Practice/2020/Jane Smith/note.txt", "jane"),
        ("Practice/2021/Emily Doe/letter.txt", "emily"),
        ("Practice/2021/loose.txt", "loose"),
        ("Practice/list.txt", "top"),
    ] {
        let f = root.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, c).unwrap();
    }
    fs::create_dir_all(root.join("Practice/2022/Empty")).unwrap();
}

fn walk(p: &Path) -> Vec<PathBuf> {
    let mut v = vec![];
    for e in fs::read_dir(p).unwrap().flatten() {
        if e.path().is_dir() {
            v.extend(walk(&e.path()));
        } else {
            v.push(e.path());
        }
    }
    v
}

#[test]
fn plan_category_person() {
    let r = tmp("plan");
    tree(&r);
    let jobs = pack::plan(&r.join("Practice"), Depth::CategoryPerson).unwrap();
    let v: Vec<(String, Option<String>, String, bool)> = jobs.iter().map(|j| (j.rel.clone(), j.category.clone(), j.name.clone(), j.loose)).collect();
    assert_eq!(v, vec![
        ("Practice/".into(), None, "Practice (loose files)".into(), true),
        ("Practice/2020/Jane Smith/".into(), Some("2020".into()), "Jane Smith".into(), false),
        ("Practice/2020/John Doe/".into(), Some("2020".into()), "John Doe".into(), false),
        ("Practice/2021/".into(), Some("2021".into()), "2021 (loose files)".into(), true),
        ("Practice/2021/Emily Doe/".into(), Some("2021".into()), "Emily Doe".into(), false),
    ]);
    fs::remove_dir_all(r).ok();
}

fn roundtrip(temp: TempCfg) {
    let r = tmp("rt");
    tree(&r);
    let vault = r.join("vault");
    let ixp = vault.join("index.db");
    fs::create_dir_all(&vault).unwrap();
    let c = creds();
    let mut ix = Index::create(&ixp).unwrap();
    let mut opt = opts(Depth::CategoryPerson, temp.clone());
    opt.labels = vec!["test".into()];
    let rep = ops::encrypt_tree(&r.join("Practice"), &vault, Some(&mut ix), &c, &opt, &mut noop()).unwrap();
    assert_eq!(rep.written.len(), 5);
    assert!(rep.failed.is_empty(), "{:?}", rep.failed);
    for f in ops::list_vaults(&vault).unwrap() {
        assert_eq!(ops::file_format(&f), 3);
    }
    // Reopen the index with fresh credentials: needs all three passwords.
    let ix2 = Index::open(&ixp, &creds(), &[]).unwrap();
    assert_eq!(ix2.loaded_format, IndexFormat::V3);
    let cats = ix2.categories().unwrap();
    assert!(cats.iter().any(|(c, n)| c.as_deref() == Some("2020") && *n == 2));
    let john = ix2.dossiers().unwrap().into_iter().find(|d| d.name == "John Doe").unwrap();
    assert_eq!(john.labels, vec!["test".to_string()]);
    assert_eq!(john.files[0].format, 3);
    assert_eq!(ix2.contents(&john.files[0].token).unwrap().len(), 2);
    for bad in [Creds::new(b"wrong-password-1", P2, P3), Creds::new(P1, b"wrong-password-2", P3), Creds::new(P1, P2, b"wrong-password-3")] {
        assert!(Index::open(&ixp, &bad, &[Kdf::STANDARD]).is_err());
    }
    // Restore.
    let out = r.join("restored");
    let files = ops::list_vaults(&vault).unwrap();
    let d = ops::decrypt_files(&files, &out, &creds(), &[], None, &temp, None, &mut noop()).unwrap();
    assert!(d.failed.is_empty(), "{:?}", d.failed);
    assert_eq!(fs::read_to_string(out.join("Practice/2020/John Doe/photo/xray.bin")).unwrap(), "xray");
    assert_eq!(fs::read_to_string(out.join("Practice/2021/loose.txt")).unwrap(), "loose");
    // Restoring again never overwrites.
    ops::decrypt_files(&files, &out, &c, &[], None, &temp, None, &mut noop()).unwrap();
    assert!(out.join("Practice/2021/loose (2).txt").exists());
    // Wrong file passwords fail.
    let bad = Creds::new(P1, b"wrong-password-2", b"");
    let d = ops::decrypt_files(&files[..1], &r.join("bad"), &bad, &[], None, &temp, None, &mut noop()).unwrap();
    assert_eq!(d.failed.len(), 1);
    // Verify.
    let v = ops::verify_files(&files, &c, &[], None, &mut noop());
    assert_eq!(v.ok, 5);
    // Originals are still there; no leftovers in the temp folder or vault.
    assert!(r.join("Practice/2020/John Doe/intake.txt").exists());
    if temp.dir.exists() {
        assert_eq!(fs::read_dir(&temp.dir).unwrap().count(), 0, "temp folder must be empty");
    }
    assert!(!fs::read_dir(&vault).unwrap().flatten().any(|e| e.file_name().to_string_lossy().ends_with(".part")));
    fs::remove_dir_all(r).ok();
}

#[test]
fn full_roundtrip_memory() {
    roundtrip(TempCfg::memory());
}

#[test]
fn full_roundtrip_temp_folder() {
    let t = tmp("tempdir");
    roundtrip(TempCfg { mode: TempMode::Folder, dir: t.join("Vault-temp") });
    fs::remove_dir_all(t).ok();
}

#[test]
fn big_file_spans_many_chunks() {
    let r = tmp("big");
    let src = r.join("Big/Person");
    fs::create_dir_all(&src).unwrap();
    // 3.5 MiB of incompressible-ish data plus an already-compressed type
    let data: Vec<u8> = (0..(3 * crate::crypto3::CHUNK + 12345)).map(|i| ((i as u64).wrapping_mul(2654435761) >> 7) as u8).collect();
    fs::write(src.join("scan.bin"), &data).unwrap();
    fs::write(src.join("photo.jpg"), &data[..100_000]).unwrap();
    let vault = r.join("vault");
    let temp = TempCfg { mode: TempMode::Folder, dir: r.join("t") };
    let c = creds();
    let rep = ops::encrypt_tree(&r.join("Big"), &vault, None, &c, &opts(Depth::Sub, temp.clone()), &mut noop()).unwrap();
    assert_eq!(rep.written.len(), 1);
    let files = ops::list_vaults(&vault).unwrap();
    let out = r.join("out");
    ops::decrypt_files(&files, &out, &c, &[], None, &temp, None, &mut noop()).unwrap();
    assert_eq!(fs::read(out.join("Big/Person/scan.bin")).unwrap(), data);
    assert_eq!(fs::read(out.join("Big/Person/photo.jpg")).unwrap(), &data[..100_000]);
    // Damage one byte in the middle: verify must catch it.
    let mut b = fs::read(&files[0]).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 0x40;
    fs::write(&files[0], &b).unwrap();
    let v = ops::verify_files(&files, &c, &[], None, &mut noop());
    assert_eq!(v.ok, 0);
    assert_eq!(v.failed.len(), 1);
    fs::remove_dir_all(r).ok();
}

#[test]
fn android_style_v1_file_and_conversion() {
    // Old Android file: 7z with one file, path without trailing '/'.
    let r = tmp("android");
    let src = r.join("photo.jpg");
    fs::write(&src, b"jpegdata").unwrap();
    let job = pack::Job { rel: "photo.jpg".into(), category: None, name: "x".into(), loose: false,
        items: vec![pack::Item { abs: src.clone(), name: "photo.jpg".into(), size: 8 }], skipped: vec![] };
    let mut archive = std::io::Cursor::new(Vec::new());
    pack::pack(&job, &mut archive, None).unwrap();
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    let blob = crypto::encrypt_container_v1("photo.jpg", archive.get_ref(), P1, P2, Kdf::STANDARD).unwrap();
    fs::write(vault.join("aaaa.vault"), &blob).unwrap();
    let c = creds();
    let mem = TempCfg::memory();
    let out = r.join("out");
    let d = ops::decrypt_files(&[vault.join("aaaa.vault")], &out, &c, &ops::v1_order(None), None, &mem, None, &mut noop()).unwrap();
    assert!(d.failed.is_empty(), "{:?}", d.failed);
    assert_eq!(fs::read(out.join("photo.jpg")).unwrap(), b"jpegdata");
    // Convert to v3; the old version is kept; the name stays the same.
    let rep = ops::convert_old(&vault, None, &c, &[Kdf::STANDARD], FAST, &mem, None, &mut noop()).unwrap();
    assert_eq!(rep.converted, 1, "{:?}", rep.failed);
    assert_eq!(ops::file_format(&vault.join("aaaa.vault")), 3);
    assert!(vault.join("_old_format/aaaa.vault").exists());
    let out2 = r.join("out2");
    let d = ops::decrypt_files(&[vault.join("aaaa.vault")], &out2, &c, &[], None, &mem, None, &mut noop()).unwrap();
    assert!(d.failed.is_empty());
    assert_eq!(fs::read(out2.join("photo.jpg")).unwrap(), b"jpegdata");
    fs::remove_dir_all(r).ok();
}

#[test]
fn zip_slip_refused() {
    assert!(pack::safe_rel("../../etc/passwd").is_err());
    assert!(pack::safe_rel("/etc/passwd").is_err());
    assert!(pack::safe_rel("a/../../b").is_err());
    assert_eq!(pack::safe_rel("Practice/2020/Jan/").unwrap(), PathBuf::from("Practice/2020/Jan"));
    let r = tmp("slip");
    let src = r.join("x.txt");
    fs::write(&src, b"x").unwrap();
    let job = pack::Job { rel: "../outside/".into(), category: None, name: "x".into(), loose: false,
        items: vec![pack::Item { abs: src, name: "x.txt".into(), size: 1 }], skipped: vec![] };
    let mut a = std::io::Cursor::new(Vec::new());
    pack::pack(&job, &mut a, None).unwrap();
    a.set_position(0);
    // Restoring never escapes the destination, and never gives up on the
    // whole dossier: the unsafe folder name is made safe inside it.
    let (w, notes) = pack::unpack_noted(&mut a, &r.join("dest"), "../outside/").unwrap();
    assert!(!r.join("outside").exists());
    assert_eq!(w, vec![r.join("dest/__/outside/x.txt")]);
    assert_eq!(notes.len(), 1);
    for (bad, good) in [("../../etc/passwd", "__/__/etc/passwd"), ("/etc/passwd", "etc/passwd"), ("\\tmp\\x", "tmp/x"),
                        ("a/../../b", "a/__/__/b"), ("..", "__"), ("", "")] {
        assert_eq!(pack::sanitize_rel(bad).0, PathBuf::from(good), "{bad}");
    }
    assert_eq!(pack::sanitize_rel("Practice/2020/Jan/"), (PathBuf::from("Practice/2020/Jan"), false));
    fs::remove_dir_all(r).ok();
}

#[test]
fn weak_or_equal_passwords_refused_for_new_files() {
    let weak = Passwords { pw1: b"short", pw2: P2, pw3: P3 };
    assert!(ops::check_new_passwords(&weak, true).is_err());
    let same = Passwords { pw1: b"same-password-x", pw2: b"same-password-x", pw3: P3 };
    assert!(ops::check_new_passwords(&same, true).is_err());
    assert!(ops::check_new_passwords(&Passwords { pw1: P1, pw2: P2, pw3: P3 }, true).is_ok());
}

#[test]
fn vault_dir_inside_source_refused() {
    let r = tmp("inside");
    tree(&r);
    let e = ops::encrypt_tree(&r.join("Practice"), &r.join("Practice/vault"), None, &creds(), &opts(Depth::Sub, TempCfg::memory()), &mut noop());
    assert!(e.is_err());
    fs::remove_dir_all(r).ok();
}

fn check_restored(orig: &Path, out: &Path) {
    let mut n = 0;
    for e in walk(orig) {
        let rel = e.strip_prefix(orig).unwrap();
        assert_eq!(fs::read(&e).unwrap(), fs::read(out.join("src").join(rel)).unwrap(), "{}", rel.display());
        n += 1;
    }
    assert_eq!(n, 7);
}

/// Real files from Linux 0.4.0 (format v1). Must NEVER fail.
#[test]
fn real_linux_040_files_still_open() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data/linux-0.4.0");
    let out = tmp("real040");
    let files = ops::list_vaults(&base.join("vault")).unwrap();
    assert_eq!(files.len(), 5);
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    let rep = ops::decrypt_files(&files, &out, &c, &ops::v1_order(None), None, &TempCfg::default(), None, &mut noop()).unwrap();
    assert!(rep.failed.is_empty(), "{:?}", rep.failed);
    check_restored(&base.join("original"), &out);
    let ix = Index::open(&base.join("index.db"), &c, &ops::v1_order(None)).unwrap();
    assert_eq!(ix.loaded_format, IndexFormat::V1);
    assert!(ix.dossiers().unwrap().iter().any(|d| d.name == "Jaap Jansen" && d.category.as_deref() == Some("2020")));
    fs::remove_dir_all(out).ok();
}

/// Real files from Vault 0.5.1 (format v2, first index schema). Must NEVER fail.
#[test]
fn real_vault_051_files_still_open() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data");
    let out = tmp("real051");
    let files = ops::list_vaults(&base.join("vault-0.5.1/vault")).unwrap();
    assert_eq!(files.len(), 5);
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    let rep = ops::decrypt_files(&files, &out, &c, &[], None, &TempCfg::memory(), None, &mut noop()).unwrap();
    assert!(rep.failed.is_empty(), "{:?}", rep.failed);
    check_restored(&base.join("linux-0.4.0/original"), &out);
    let ix = Index::open(&base.join("vault-0.5.1/vault/index.db"), &c, &[]).unwrap();
    assert_eq!(ix.loaded_format, IndexFormat::V2);
    assert!(ix.dirty, "old schema should be upgraded");
    let ds = ix.dossiers().unwrap();
    assert!(ds.iter().any(|d| d.name == "Jaap Jansen" && d.category.as_deref() == Some("2020")));
    assert!(ds.iter().any(|d| d.kind == "loose" && d.name.ends_with("(loose files)")), "{:?}", ds.iter().map(|d| (&d.name, &d.kind)).collect::<Vec<_>>());
    fs::remove_dir_all(out).ok();
}

/// Real files from Vault 0.6.1 (format v3). Must NEVER fail in later versions.
#[test]
fn real_vault_06_files_still_open() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data");
    let out = tmp("real06");
    let files = ops::list_vaults(&base.join("vault-0.6/vault")).unwrap();
    assert_eq!(files.len(), 5);
    assert!(files.iter().all(|f| ops::file_format(f) == 3));
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    let rep = ops::decrypt_files(&files, &out, &c, &[], None, &TempCfg::memory(), None, &mut noop()).unwrap();
    assert!(rep.failed.is_empty(), "{:?}", rep.failed);
    check_restored(&base.join("linux-0.4.0/original"), &out);
    let ix = Index::open(&base.join("vault-0.6/vault/index.db"), &c, &[]).unwrap();
    assert_eq!(ix.loaded_format, IndexFormat::V3);
    assert!(ix.dossiers().unwrap().iter().any(|d| d.name == "Jaap Jansen" && d.category.as_deref() == Some("2020")));
    fs::remove_dir_all(out).ok();
}

/// Copy of the real 0.4.0 and 0.5.1 vaults converted to v3, index saved as v3.
#[test]
fn convert_real_old_vaults_to_v3() {
    for (dir, ix_name) in [("linux-0.4.0/vault", "../index.db"), ("vault-0.5.1/vault", "index.db")] {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data").join(dir);
        let r = tmp("convert");
        let vault = r.join("vault");
        fs::create_dir_all(&vault).unwrap();
        for f in ops::list_vaults(&base).unwrap() {
            fs::copy(&f, vault.join(f.file_name().unwrap())).unwrap();
        }
        fs::copy(base.join(ix_name), vault.join("index.db")).unwrap();
        let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
        let mut ix = Index::open(&vault.join("index.db"), &c, &ops::v1_order(None)).unwrap();
        let rep = ops::convert_old(&vault, Some(&mut ix), &c, &ops::v1_order(None), FAST, &TempCfg::memory(), None, &mut noop()).unwrap();
        assert_eq!(rep.converted, 5, "{:?}", rep.failed);
        assert!(vault.join("index.db.bak").exists());
        assert!(vault.join("index.db.v1-backup").exists() || vault.join("index.db.v2-backup").exists());
        let ix2 = Index::open(&vault.join("index.db"), &Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333"), &[]).unwrap();
        assert_eq!(ix2.loaded_format, IndexFormat::V3);
        assert!(ix2.dossiers().unwrap().iter().flat_map(|d| d.files.clone()).all(|f| f.format == 3));
        let out = r.join("out");
        let rep = ops::decrypt_files(&ops::list_vaults(&vault).unwrap(), &out, &c, &[], None, &TempCfg::memory(), None, &mut noop()).unwrap();
        assert!(rep.failed.is_empty());
        check_restored(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data/linux-0.4.0/original"), &out);
        // Old weak copies are found, wiped, and the vault still opens afterwards.
        let ixp = vault.join("index.db");
        let old = ops::old_backups(&vault, Some(&ixp));
        assert!(old.iter().filter(|p| p.starts_with(vault.join("_old_format"))).count() == 5, "{old:?}");
        assert!(old.iter().any(|p| p.to_string_lossy().ends_with("-backup")), "{old:?}");
        assert!(old.iter().all(|p| p != &vault.join("index.db.bak") || ops::file_format(p) < 3));
        let (n, bad) = ops::wipe_files(&old, &mut noop());
        assert_eq!(n, old.len(), "{bad:?}");
        assert!(ops::old_backups(&vault, Some(&ixp)).is_empty());
        assert!(!vault.join("_old_format").exists());
        assert!(Index::open(&ixp, &c, &[]).is_ok());
        assert_eq!(ops::verify_files(&ops::list_vaults(&vault).unwrap(), &c, &[], None, &mut noop()).ok, 5);
        fs::remove_dir_all(r).ok();
    }
}

#[test]
fn links_are_not_followed_when_reading() {
    let r = tmp("nofollow");
    fs::write(r.join("secret.txt"), b"outside").unwrap();
    std::os::unix::fs::symlink(r.join("secret.txt"), r.join("link.txt")).unwrap();
    assert!(pack::open_nofollow(&r.join("link.txt")).is_err());
    assert!(pack::open_nofollow(&r.join("secret.txt")).is_ok());
    fs::remove_dir_all(r).ok();
}

#[test]
fn thumbnail_prefers_same_name() {
    let r = tmp("thumb");
    let d = r.join("John Doe");
    fs::create_dir_all(&d).unwrap();
    let img = |p: &Path, c: [u8; 3]| image::RgbImage::from_pixel(50, 40, image::Rgb(c)).save(p).unwrap();
    img(&d.join("aaa_first.png"), [255, 0, 0]);
    img(&d.join("john_doe.jpg"), [0, 0, 255]);
    let job = pack::plan(&d, Depth::Whole).unwrap().remove(0);
    assert_eq!(crate::thumbs::pick(&job).unwrap().name, "john_doe.jpg");
    let small = crate::thumbs::first_thumbnail(&job, crate::thumbs::ThumbCfg { px: 64, quality: 70 }).unwrap();
    let big = crate::thumbs::first_thumbnail(&job, crate::thumbs::ThumbCfg { px: 192, quality: 70 }).unwrap();
    assert!(small.len() < big.len());
    assert!(crate::thumbs::first_thumbnail(&job, crate::thumbs::ThumbCfg { px: 0, quality: 70 }).is_none());
    fs::remove_dir_all(r).ok();
}

#[test]
fn manual_edits_and_small_index() {
    let r = tmp("manual");
    tree(&r);
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    let ixp = vault.join("index.db");
    let c = creds();
    let mem = TempCfg::memory();
    let mut ix = Index::create(&ixp).unwrap();
    let did = ix.new_dossier(Some("2025"), "New Patient Zoë").unwrap();
    let th = crate::thumbs::ThumbCfg::DEFAULT;
    let (tok, n) = ops::add_to_dossier(&r.join("Practice/2020/John Doe"), &did, &vault, &mut ix, &c, FAST, th, &mem).unwrap();
    assert_eq!(n, 2);
    let (_, n2) = ops::add_to_dossier(&r.join("Practice/list.txt"), &did, &vault, &mut ix, &c, FAST, th, &mem).unwrap();
    assert_eq!(n2, 1);
    ix.rename_dossier(&did, "Other Name").unwrap();
    let other = ix.new_dossier(None, "Second").unwrap();
    ix.move_file(&tok, &other).unwrap();
    ix.save(&c, FAST).unwrap();
    let ix2 = Index::open(&ixp, &c, &[]).unwrap();
    let ds = ix2.dossiers().unwrap();
    let a = ds.iter().find(|d| d.id == did).unwrap();
    assert_eq!(a.name, "Other Name");
    assert_eq!(a.files.len(), 1);
    assert_eq!(ds.iter().find(|d| d.id == other).unwrap().files[0].token, tok);
    // Restoring lands under the dossier path.
    let out = r.join("out");
    ops::decrypt_files(&ops::list_vaults(&vault).unwrap(), &out, &c, &[], None, &mem, None, &mut noop()).unwrap();
    assert!(out.join("2025/New Patient Zoë/John Doe/intake.txt").exists());
    assert!(out.join("2025/New Patient Zoë/list.txt").exists());
    // Deleting only removes the index entry.
    let mut ix3 = ix2;
    let toks = ix3.delete_dossier(&other).unwrap();
    assert_eq!(toks, vec![tok.clone()]);
    assert!(ops::vault_path(&vault, &tok).exists());
    // Small index: an empty database after cleanup + compression is well below 10 KB.
    let empty = vault.join("empty.db");
    let mut e = Index::create(&empty).unwrap();
    e.save(&c, FAST).unwrap();
    assert!(fs::metadata(&empty).unwrap().len() < 10_000, "{}", fs::metadata(&empty).unwrap().len());
    fs::remove_dir_all(r).ok();
}

/// Writes seed inputs for the fuzzers (fuzz/corpus/<target>/) from the real
/// test vaults: raw vault files, the 7z archives inside them, and the
/// decrypted index databases of every schema version.
/// Run: cargo test --release dump_fuzz_seeds -- --ignored
#[test]
#[ignore]
fn dump_fuzz_seeds() {
    use std::io::Read;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus = root.join("fuzz/corpus");
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    let put = |t: &str, name: &str, b: &[u8]| {
        let d = corpus.join(t);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(name), b).unwrap();
    };
    for (tag, dir, ix) in [("v1", "tests_data/linux-0.4.0/vault", "tests_data/linux-0.4.0/index.db"),
                           ("v2", "tests_data/vault-0.5.1/vault", "tests_data/vault-0.5.1/vault/index.db"),
                           ("v3", "tests_data/vault-0.6/vault", "tests_data/vault-0.6/vault/index.db")] {
        for (i, f) in ops::list_vaults(&root.join(dir)).unwrap().iter().enumerate() {
            let raw = fs::read(f).unwrap();
            put(if tag == "v3" { "v3_reader" } else { "legacy_reader" }, &format!("{tag}-file-{i}"), &raw);
            let mut o = ops::open_vault(f, &c, &ops::v1_order(None), &TempCfg::memory()).unwrap();
            let mut a = Vec::new();
            o.archive.read_to_end(&mut a).unwrap();
            put("archive", &format!("{tag}-archive-{i}"), &a);
        }
        let blob = fs::read(root.join(ix)).unwrap();
        put(if tag == "v3" { "v3_reader" } else { "legacy_reader" }, &format!("{tag}-index"), &blob);
        let (plain, _) = crate::index::decrypt_index(&blob, &c, &ops::v1_order(None)).unwrap();
        put("index_db", &format!("{tag}-index.sqlite"), &plain);
    }
    put("tamper", "small", &[20, 0, b'h', b'e', b'l', b'l', b'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]);
    put("tamper", "multi", &[3, 0, 1, 7, 9, 5, 0, 0, 16, 0]);
    eprintln!("seeds written to {}", corpus.display());
}

/// Inputs that crashed a fuzzer once. They must be handled gracefully forever.
#[test]
fn fuzz_regressions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data/fuzz-regressions");
    for e in fs::read_dir(&dir).unwrap().flatten() {
        let data = fs::read(e.path()).unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("archive") {
            let _ = pack::list(std::io::Cursor::new(&data));
            let _ = pack::unpack_single(&data);
            let d = tmp("fuzzreg");
            let _ = pack::unpack(std::io::Cursor::new(&data), &d, "x/");
            fs::remove_dir_all(d).ok();
        }
    }
}

/// Archives must be readable by any 7z tool: no separate folder entries
/// (they lacked the folder attribute and looked like empty files to other
/// readers; found with the independent Python reader in tools/).
#[test]
fn archives_have_no_folder_entries() {
    let r = tmp("nodirs");
    let d = r.join("Person/xrays/2024");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("pano.png"), b"png").unwrap();
    fs::write(r.join("Person/notes.txt"), b"n").unwrap();
    let job = pack::plan(&r.join("Person"), Depth::Whole).unwrap().remove(0);
    let mut a = std::io::Cursor::new(Vec::new());
    pack::pack(&job, &mut a, None).unwrap();
    a.set_position(0);
    let mut names: Vec<String> = pack::list(&mut a).unwrap().into_iter().map(|e| e.0).collect();
    names.sort();
    assert_eq!(names, vec!["notes.txt".to_string(), "xrays/2024/pano.png".to_string()]);
    a.set_position(0);
    let out = r.join("out");
    pack::unpack(&mut a, &out, "Person/").unwrap();
    assert_eq!(fs::read(out.join("Person/xrays/2024/pano.png")).unwrap(), b"png");
    fs::remove_dir_all(r).ok();
}

/// An old database opened ON ITS OWN (no .vault files anywhere near it) is
/// converted once to v3, keeping names, vault file names, contents lists and
/// preview images; the original stays byte-for-byte as a backup.
#[test]
fn old_database_alone_is_converted_once() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data");
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    for (src, ver) in [("linux-0.4.0/index.db", 1u8), ("vault-0.5.1/vault/index.db", 2u8)] {
        let dir = tmp("dbalone");
        let db = dir.join("my old database.db");
        let original = fs::read(base.join(src)).unwrap();
        fs::write(&db, &original).unwrap();
        // No vault files: the password probe must succeed without checking anything.
        let probe = ops::probe_passwords(&dir, &c, &ops::v1_order(None)).unwrap();
        assert!(!probe.verified);

        let mut before = Index::open(&db, &c, &ops::v1_order(None)).unwrap();
        let ds_before = before.dossiers().unwrap();
        let thumbs_before = before.thumb_stats().unwrap();
        let contents_before: Vec<_> = ds_before.iter().flat_map(|d| d.files.iter())
            .map(|f| (f.token.clone(), f.stored_path.clone(), before.contents(&f.token).unwrap())).collect();
        assert!(thumbs_before.0 > 0, "fixture should have a preview image");

        let up = ops::upgrade_index(&mut before, &c, FAST).unwrap();
        assert_eq!(up.from, Some(ver));
        let bak = up.backup.clone().unwrap();
        assert_eq!(fs::read(&bak).unwrap(), original, "original must be kept unchanged");
        assert!(up.message().contains("preview"));

        let after = Index::open(&db, &c, &[]).unwrap();
        assert_eq!(after.loaded_format, IndexFormat::V3);
        let ds_after = after.dossiers().unwrap();
        let names = |v: &Vec<crate::index::Dossier>| {
            let mut n: Vec<_> = v.iter().map(|d| (d.category.clone(), d.name.clone(), d.has_thumb)).collect();
            n.sort();
            n
        };
        assert_eq!(names(&ds_before), names(&ds_after));
        assert_eq!(after.thumb_stats().unwrap(), thumbs_before);
        for (tok, sp, cont) in &contents_before {
            assert_eq!(after.stored_path(tok).as_deref(), Some(sp.as_str()));
            assert_eq!(&after.contents(tok).unwrap(), cont);
        }
        // Second time: already current, nothing happens.
        let mut again = Index::open(&db, &c, &[]).unwrap();
        assert!(ops::upgrade_index(&mut again, &c, FAST).unwrap().from.is_none());
        fs::remove_dir_all(dir).ok();
    }
}
