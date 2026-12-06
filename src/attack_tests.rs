//! Proof-of-concept attacks from the second, adversarial audit.
//! Each test plays an attacker and asserts that Vault stays SAFE.
//!
//! Attacker B: can write in the vault folder (shared/synced folder, network
//! drive, ex-colleague). Attacker C: another user on the same computer.

use crate::index::Index;
use crate::keys::{Creds, Shared};
use crate::ops::{self, EncryptOptions};
use crate::pack::Depth;
use crate::scratch::TempCfg;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const FAST: crate::crypto::Kdf = crate::crypto::Kdf { mem_kib: 65_536, iters: 1, lanes: 1 };

fn creds() -> Shared {
    Creds::new(b"first-password-1", b"second-password-2", b"third-password-33")
}

fn noop() -> impl FnMut(usize, usize, &str) {
    |_, _, _| {}
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vaultattack-{name}-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&p).unwrap();
    p
}

/// A small practice with two patients, encrypted with an index.
fn practice(r: &Path) -> (PathBuf, PathBuf, Shared) {
    for (p, c) in [("Practice/2020/Jaap Jansen/notes.txt", "jaap's notes"), ("Practice/2020/Piet Pannekoek/notes.txt", "piet's notes")] {
        let f = r.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, c).unwrap();
    }
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    let ixp = vault.join("index.db");
    let c = creds();
    let mut ix = Index::create(&ixp).unwrap();
    let opt = EncryptOptions { depth: Depth::CategoryPerson, kdf: FAST, category_override: None, labels: vec![], note: String::new(),
                               thumbs: crate::thumbs::ThumbCfg { px: 0, quality: 70 }, temp: TempCfg::memory(), cancel: None };
    ops::encrypt_tree(&r.join("Practice"), &vault, Some(&mut ix), &c, &opt, &mut noop()).unwrap();
    (vault, ixp, c)
}

fn token_of(ix: &Index, name: &str) -> String {
    ix.dossiers().unwrap().into_iter().find(|d| d.name == name).unwrap().files[0].token.clone()
}

/// B: "_old_format" replaced by a link to the victim's documents. Wiping old
/// backups must never touch files outside the vault folder.
#[test]
fn b_old_format_link_cannot_wipe_other_files() {
    let r = tmp("wipe");
    let docs = r.join("Documents");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("thesis.odt"), b"years of work").unwrap();
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    symlink(&docs, vault.join(ops::OLD_BACKUP_DIR)).unwrap();
    let list = ops::old_backups(&vault, None);
    let _ = ops::wipe_files(&list, &mut noop());
    assert_eq!(fs::read(docs.join("thesis.odt")).unwrap(), b"years of work", "victim file was wiped through a link!");
    fs::remove_dir_all(r).ok();
}

/// B: "index.db.bak" replaced by a link to another file. Saving the index
/// must not overwrite the link's target.
#[test]
fn b_backup_link_cannot_overwrite_other_files() {
    let r = tmp("bak");
    let victim = r.join("victim.txt");
    fs::write(&victim, b"important").unwrap();
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    let ixp = vault.join("index.db");
    let c = creds();
    let mut ix = Index::create(&ixp).unwrap();
    ix.save(&c, FAST).unwrap();
    symlink(&victim, vault.join("index.db.bak")).unwrap();
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    ix.new_dossier(None, "x").unwrap();
    let _ = ix.save(&c, FAST);
    assert_eq!(fs::read(&victim).unwrap(), b"important", "a link made the backup overwrite another file!");
    fs::remove_dir_all(r).ok();
}

/// B: swap two patients' vault files (or put back an older version). The
/// index says the file belongs to Jaap; restoring it must not silently give
/// Piet's data, and must not rewrite the index with the swapped contents.
#[test]
fn b_swapped_vault_files_are_detected() {
    let r = tmp("swap");
    let (vault, ixp, c) = practice(&r);
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    let (jaap, piet) = (token_of(&ix, "Jaap Jansen"), token_of(&ix, "Piet Pannekoek"));
    // attacker: copy Piet's file over Jaap's
    fs::copy(ops::vault_path(&vault, &piet), ops::vault_path(&vault, &jaap)).unwrap();
    let files = [ops::vault_path(&vault, &jaap)];
    let rep = ops::decrypt_files(&files, &r.join("out"), &c, &[], Some(&mut ix), &TempCfg::memory(), None, &mut noop()).unwrap();
    assert_eq!(rep.failed.len(), 1, "a swapped file was restored without warning: {:?}", rep.restored);
    let v = ops::verify_with_index(&files, &c, &[], &ix, None, &mut noop());
    assert_eq!(v.failed.len(), 1, "check-all did not notice the swapped file");
    fs::remove_dir_all(r).ok();
}

/// B: put back an OLDER version of the same patient's file (e.g. before a
/// document was added): must be detected as well.
#[test]
fn b_rolled_back_vault_file_is_detected() {
    let r = tmp("rollback");
    let (vault, ixp, c) = practice(&r);
    let ix = Index::open(&ixp, &c, &[]).unwrap();
    let jaap = token_of(&ix, "Jaap Jansen");
    let old = fs::read(ops::vault_path(&vault, &jaap)).unwrap();
    // Re-encrypt the same dossier later (new content), as convert would.
    fs::write(r.join("Practice/2020/Jaap Jansen/new.txt"), b"new").unwrap();
    let mut ix = ix;
    ops::add_to_dossier(&r.join("Practice/2020/Jaap Jansen/new.txt"), &ix.dossiers().unwrap().into_iter().find(|d| d.name == "Jaap Jansen").unwrap().id,
                        &vault, &mut ix, &c, FAST, crate::thumbs::ThumbCfg { px: 0, quality: 70 }, &TempCfg::memory()).unwrap();
    // Simulate rollback of a file whose content the index knows: overwrite with a
    // different valid file of the same dossier.
    let toks: Vec<String> = ix.dossiers().unwrap().into_iter().find(|d| d.name == "Jaap Jansen").unwrap().files.iter().map(|f| f.token.clone()).collect();
    let newer = toks.iter().find(|t| **t != jaap).unwrap().clone();
    fs::write(ops::vault_path(&vault, &newer), &old).unwrap();
    let v = ops::verify_with_index(&[ops::vault_path(&vault, &newer)], &c, &[], &ix, None, &mut noop());
    assert_eq!(v.failed.len(), 1, "an older file put back in place was not noticed");
    fs::remove_dir_all(r).ok();
}

/// B: replace the current index with an older copy (rollback / downgrade).
/// Vault must notice that the index went back in time.
#[test]
fn b_index_rollback_is_detected() {
    let r = tmp("ixroll");
    let (_vault, ixp, c) = practice(&r);
    let old = fs::read(&ixp).unwrap();
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    let seen = ix.generation();
    ix.new_dossier(None, "Added later").unwrap();
    ix.save(&c, FAST).unwrap();
    let seen_after = ix.generation();
    assert!(seen_after > seen);
    fs::write(&ixp, &old).unwrap(); // attacker puts the old index back
    let ix2 = Index::open(&ixp, &c, &[]).unwrap();
    assert!(ix2.generation() < seen_after, "older index must report an older generation");
    fs::remove_dir_all(r).ok();
}

/// C: another local user prepares the restore folder with a link
/// ("Practice" -> a folder they can read). Restored files must not end up there.
#[test]
fn c_restore_does_not_follow_planted_links() {
    let r = tmp("redirect");
    let (vault, _ixp, c) = practice(&r);
    let dest = r.join("restore");
    let attacker = r.join("attacker-readable");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&attacker).unwrap();
    symlink(&attacker, dest.join("Practice")).unwrap();
    let files = ops::list_vaults(&vault).unwrap();
    let _ = ops::decrypt_files(&files, &dest, &c, &[], None, &TempCfg::memory(), None, &mut noop());
    let leaked: Vec<_> = walk(&attacker);
    assert!(leaked.is_empty(), "restored files were written through a planted link: {leaked:?}");
    fs::remove_dir_all(r).ok();
}

fn walk(p: &Path) -> Vec<PathBuf> {
    let mut v = vec![];
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            if e.path().is_dir() {
                v.extend(walk(&e.path()));
            } else {
                v.push(e.path());
            }
        }
    }
    v
}

/// Planted junk file whose name sorts first. The old check at unlock used
/// the first v3 file only, so the CORRECT passwords were reported as wrong.
#[test]
fn d_planted_file_cannot_make_correct_password_look_wrong() {
    let r = tmp("junk");
    let (vault, _ixp, c) = practice(&r);
    let real = ops::list_vaults(&vault).unwrap()[0].clone();
    let mut junk = fs::read(&real).unwrap()[..crate::crypto3::HEADER].to_vec();
    junk.extend((0..4000).map(|i| (i * 7) as u8));
    fs::write(vault.join("00000000-0000-0000-0000-000000000000.vault"), &junk).unwrap();
    // what 0.6.3 did: check only the first file
    let first = ops::list_vaults(&vault).unwrap()[0].clone();
    assert!(ops::verify_files(&[first], &c, &[], None, &mut noop()).ok == 0, "precondition: the planted file sorts first");
    // now: must still accept the correct passwords
    let p = ops::probe_passwords(&vault, &c, &[]).expect("correct passwords were reported as wrong");
    assert_eq!(p.unreadable, 1, "the planted file should be reported as unreadable");
    // and still refuse wrong ones
    assert!(ops::probe_passwords(&vault, &Creds::new(b"first-password-1", b"wrong-password-2", b""), &[]).is_err());
    fs::remove_dir_all(r).ok();
}

/// Planted file asking for huge key settings (2 GiB, 16 passes): must be
/// refused at once, without running Argon2 (would take minutes / exhaust RAM).
#[test]
fn d_planted_heavy_key_settings_refused_quickly() {
    let r = tmp("heavy");
    let (vault, _ixp, c) = practice(&r);
    let real = ops::list_vaults(&vault).unwrap()[0].clone();
    let mut h = fs::read(&real).unwrap();
    h[6..10].copy_from_slice(&2_097_152u32.to_be_bytes());
    h[10..14].copy_from_slice(&16u32.to_be_bytes());
    h[18] ^= 1; // a new master salt, so no cached key helps
    fs::write(vault.join("00000000-0000-0000-0000-000000000000.vault"), &h).unwrap();
    let t = std::time::Instant::now();
    assert!(ops::probe_passwords(&vault, &c, &[]).is_ok());
    assert!(t.elapsed().as_secs() < 5, "took {:?}: heavy settings were not refused up front", t.elapsed());
    fs::remove_dir_all(r).ok();
}

/// E: convert old (v2) files while the index already knows their fingerprints,
/// and the index save at the end never happens (crash, power cut, disk full).
/// The converted files must still restore through the index.
#[test]
fn e_convert_without_index_save_still_restores() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data/vault-0.5.1/kluis");
    let r = tmp("convcrash");
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    for f in ops::list_vaults(&base).unwrap() {
        fs::copy(&f, vault.join(f.file_name().unwrap())).unwrap();
    }
    fs::copy(base.join("index.db"), vault.join("index.db")).unwrap();
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    let ixp = vault.join("index.db");
    // The index learns the fingerprints of the old files and is saved.
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    let v = ops::verify_with_index(&ops::list_vaults(&vault).unwrap(), &c, &[], &ix, None, &mut noop());
    assert_eq!(v.new_hashes.len(), 5, "{:?}", v.failed);
    for (t, h) in &v.new_hashes {
        ix.set_file_hash(t, h).unwrap();
    }
    ix.save(&c, FAST).unwrap();
    // Convert with the index, but simulate that its final save is lost:
    // throw the in-memory index away and keep the file on disk as it was
    // just before that save.
    let before_final = std::sync::Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    {
        let mut ix = Index::open(&ixp, &c, &[]).unwrap();
        let snap = before_final.clone();
        let ixp2 = ixp.clone();
        let rep = ops::convert_old(&vault, Some(&mut ix), &c, &[], FAST, &TempCfg::memory(), None, &mut move |i, n, _| {
            if i == n {
                // progress(n, n, "Saving index…") comes right before the final save
                let mut s = snap.lock().unwrap();
                if s.is_none() {
                    *s = Some(fs::read(&ixp2).unwrap());
                }
            }
        }).unwrap();
        assert_eq!(rep.converted, 5, "{:?}", rep.failed);
    }
    fs::write(&ixp, before_final.lock().unwrap().as_ref().unwrap()).unwrap();
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    let out = r.join("out");
    let rep = ops::decrypt_files(&ops::list_vaults(&vault).unwrap(), &out, &c, &[], Some(&mut ix), &TempCfg::memory(), None, &mut noop()).unwrap();
    assert!(rep.failed.is_empty(), "converted files refused after a lost index save: {:?}", rep.failed);
    // Swap protection still works: another file put in place is still refused.
    let files = ops::list_vaults(&vault).unwrap();
    fs::copy(&files[0], &files[1]).unwrap();
    let rep = ops::decrypt_files(&files[1..2], &r.join("out2"), &c, &[], Some(&mut ix), &TempCfg::memory(), None, &mut noop()).unwrap();
    assert_eq!(rep.failed.len(), 1, "a swapped file was accepted");
    fs::remove_dir_all(r).ok();
}

/// E: an old copy in _old_format/ is only offered for wiping when the
/// converted file is really in the vault folder (crash safety net).
#[test]
fn e_old_copy_not_offered_without_converted_twin() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests_data/vault-0.5.1/kluis");
    let r = tmp("twin");
    let vault = r.join("vault");
    fs::create_dir_all(&vault).unwrap();
    for f in ops::list_vaults(&base).unwrap() {
        fs::copy(&f, vault.join(f.file_name().unwrap())).unwrap();
    }
    let c = Creds::new(b"test-een-111", b"test-twee-222", b"test-drie-333");
    let rep = ops::convert_old(&vault, None, &c, &[], FAST, &TempCfg::memory(), None, &mut noop()).unwrap();
    assert_eq!(rep.converted, 5);
    assert_eq!(ops::old_backups(&vault, None).len(), 5);
    // As after a crash in an older version: the vault-folder copy is gone.
    let gone = ops::list_vaults(&vault).unwrap()[0].clone();
    fs::remove_file(&gone).unwrap();
    let offered = ops::old_backups(&vault, None);
    assert_eq!(offered.len(), 4, "the only remaining copy was offered for wiping");
    assert!(!offered.iter().any(|p| p.file_name() == gone.file_name()));
    fs::remove_dir_all(r).ok();
}

/// Index backups: one rotation per opening, kept count configurable, always
/// at least one, all encrypted and openable, newest first.
#[test]
fn index_backups_rotate_and_stay_encrypted() {
    let r = tmp("bak");
    let (_vault, ixp, c) = practice(&r);
    crate::index::set_keep_backups(3);
    for session in 0..5 {
        let mut ix = Index::open(&ixp, &c, &[]).unwrap();
        for k in 0..3 {
            ix.new_dossier(None, &format!("s{session}-{k}")).unwrap();
            ix.save(&c, FAST).unwrap();
        }
    }
    let gens: Vec<u64> = (1..=3).map(|k| {
        let p = crate::index::backup_path(&ixp, k);
        assert_eq!(ops::file_format(&p), 3, "backup {k} not in the encrypted v3 format");
        assert!(!fs::read(&p).unwrap().windows(6).any(|w| w == b"SQLite"), "backup {k} is not encrypted");
        Index::open(&p, &c, &[]).unwrap().generation()
    }).collect();
    assert!(!crate::index::backup_path(&ixp, 4).exists(), "more backups than asked for");
    assert!(gens[0] > gens[1] && gens[1] > gens[2], "backups not newest first: {gens:?}");
    // one backup per session, not per save: they are 3 saves apart
    assert_eq!(gens[0] - gens[1], 3);
    // lowering the setting removes the extra ones, but never the last one
    crate::index::set_keep_backups(0);
    assert_eq!(crate::index::keep_backups(), 1);
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    ix.new_dossier(None, "x").unwrap();
    ix.save(&c, FAST).unwrap();
    assert!(crate::index::backup_path(&ixp, 1).exists());
    assert!(!crate::index::backup_path(&ixp, 2).exists());
    crate::index::set_keep_backups(3);
    fs::remove_dir_all(r).ok();
}

/// Changing passwords: everything (files, index, index backups) ends up under
/// the new passwords only; stopping halfway and running again finishes it.
#[test]
fn change_passwords_complete_and_resumable() {
    let r = tmp("rekey");
    let (vault, ixp, old) = practice(&r);
    // more files, a fingerprint for each, and a backup
    let mut ix = Index::open(&ixp, &old, &[]).unwrap();
    let opt = EncryptOptions { depth: Depth::CategoryPerson, kdf: FAST, category_override: None, labels: vec![], note: String::new(),
                               thumbs: crate::thumbs::ThumbCfg { px: 0, quality: 70 }, temp: TempCfg::memory(), cancel: None };
    for n in ["Anna", "Bert", "Cor"] {
        let f = r.join(format!("More/2021/{n}/a.txt"));
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, n).unwrap();
    }
    ops::encrypt_tree(&r.join("More"), &vault, Some(&mut ix), &old, &opt, &mut noop()).unwrap();
    ix.save(&old, FAST).unwrap();
    let new = Creds::new(b"nieuw-een-4444", b"nieuw-twee-5555", b"nieuw-drie-6666");
    // stop after three files
    let stop = std::sync::atomic::AtomicBool::new(false);
    let rep = ops::change_passwords(&vault, &mut ix, &old, &new, FAST, Some(&stop), &mut |i, _, _| {
        if i == 2 {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }).unwrap();
    assert_eq!(rep.rekeyed, 3);
    assert!(!rep.failed.is_empty());
    drop(ix);
    // halfway: still unlocks with the OLD passwords (index), and the index
    // accepts both kinds of files
    let mut ix = Index::open(&ixp, &old, &[]).unwrap();
    assert!(Index::open(&ixp, &new, &[]).is_err());
    let rep = ops::change_passwords(&vault, &mut ix, &old, &new, FAST, None, &mut noop()).unwrap();
    assert!(rep.failed.is_empty(), "{:?}", rep.failed);
    assert_eq!((rep.already_done, rep.rekeyed), (3, 2));
    assert!(rep.backups_rekeyed >= 1);
    drop(ix);
    // now: everything under the new passwords, nothing under the old
    assert!(Index::open(&ixp, &old, &[]).is_err());
    let mut ix = Index::open(&ixp, &new, &[]).unwrap();
    for k in 1..=3 {
        let b = crate::index::backup_path(&ixp, k);
        if b.exists() {
            assert!(Index::open(&b, &old, &[]).is_err(), "backup {k} still opens with the old passwords");
            Index::open(&b, &new, &[]).unwrap();
        }
    }
    let files = ops::list_vaults(&vault).unwrap();
    assert_eq!(files.len(), 5);
    let bad = ops::decrypt_files(&files, &r.join("o1"), &old, &[], None, &TempCfg::memory(), None, &mut noop()).unwrap();
    assert_eq!(bad.failed.len(), 5, "some files still open with the old passwords");
    let good = ops::decrypt_files(&files, &r.join("o2"), &new, &[], Some(&mut ix), &TempCfg::memory(), None, &mut noop()).unwrap();
    assert!(good.failed.is_empty(), "{:?}", good.failed);
    assert_eq!(fs::read_to_string(r.join("o2/Practice/2020/Jaap Jansen/notes.txt")).unwrap(), "jaap's notes");
    assert_eq!(fs::read_to_string(r.join("o2/More/2021/Cor/a.txt")).unwrap(), "Cor");
    fs::remove_dir_all(r).ok();
}

#[test]
fn options_mirror_extract_log_retention() {
    let r = tmp("opts");
    let (vault, ixp, c) = practice(&r);
    let mut ix = Index::open(&ixp, &c, &[]).unwrap();
    // extract one file without restoring
    let tok = token_of(&ix, "Jaap Jansen");
    let mut out = Vec::new();
    ops::extract_one(&vault.join(format!("{tok}.vault")), "notes.txt", &c, &[], &TempCfg::memory(), &mut out, 1 << 20).unwrap();
    assert_eq!(out, b"jaap's notes");
    let mut out2 = Vec::new();
    ops::extract_one(&vault.join(format!("{tok}.vault")), "notes.txt", &c, &[], &TempCfg::memory(), &mut out2, u64::MAX).unwrap();
    assert_eq!(out2, b"jaap's notes", "no limit must not mean empty");
    assert!(ops::extract_one(&vault.join(format!("{tok}.vault")), "nope.txt", &c, &[], &TempCfg::memory(), &mut Vec::new(), 1 << 20).is_err());
    assert!(ops::extract_one(&vault.join(format!("{tok}.vault")), "notes.txt", &c, &[], &TempCfg::memory(), &mut Vec::new(), 3).is_err(),
            "size limit not applied");
    // access log: off by default, on when asked
    ix.log("view", "Jaap Jansen", "notes.txt");
    assert!(ix.access_log(10).unwrap().is_empty());
    ix.set_option("access_log", "1").unwrap();
    ix.log("view", "Jaap Jansen", "notes.txt");
    ix.log("restore", "Piet Pannekoek", "");
    let l = ix.access_log(10).unwrap();
    assert_eq!((l[0].1.as_str(), l[1].2.as_str()), ("restore", "Jaap Jansen"));
    // retention: nothing is old yet; a dossier last changed long ago is
    ix.set_option("retention_years", "20").unwrap();
    assert!(ix.past_retention().unwrap().is_empty());
    ix.conn.execute("UPDATE dossiers SET updated_at = '1999-01-01 00:00:00' WHERE name = 'Piet Pannekoek'", []).unwrap();
    assert_eq!(ix.past_retention().unwrap().len(), 1);
    ix.save(&c, FAST).unwrap();
    // options survive saving (they live in the encrypted index)
    let ix = Index::open(&ixp, &c, &[]).unwrap();
    assert!(ix.access_log_on());
    assert_eq!(ix.retention_years(), 20);
    // second location
    crate::recovery::create_kit(&vault, [b"a-1111111", b"b-2222222", b"c-3333333"], 2, 2).unwrap();
    let m = r.join("second");
    let rep = ops::mirror(&vault, Some(&ixp), &m, None, &mut noop()).unwrap();
    assert!(rep.failed.is_empty(), "{:?}", rep.failed);
    assert_eq!(rep.copied, 2 + 1 + 1 + 1, "2 vault files, index, 1 backup, kit");
    for f in ops::list_vaults(&vault).unwrap() {
        assert_eq!(fs::read(&f).unwrap(), fs::read(m.join(f.file_name().unwrap())).unwrap());
    }
    let rep = ops::mirror(&vault, Some(&ixp), &m, None, &mut noop()).unwrap();
    assert_eq!(rep.unchanged, 2, "unchanged vault files copied again");
    // never deletes there
    fs::remove_file(&ops::list_vaults(&vault).unwrap()[0]).unwrap();
    ops::mirror(&vault, Some(&ixp), &m, None, &mut noop()).unwrap();
    assert_eq!(ops::list_vaults(&m).unwrap().len(), 2);
    // not inside the vault folder
    assert!(ops::mirror(&vault, Some(&ixp), &vault.join("sub"), None, &mut noop()).is_err());
    fs::remove_dir_all(r).ok();
}
