//! The actual work: encrypting folders, restoring files, converting old
//! files and checking files. Used by both the window and the command line.

use crate::crypto::{self, Kdf};
use crate::crypto3::{self, Writer};
use crate::index::{Index, Passwords};
use crate::keys::Creds;
use crate::pack::{self, Depth, Job};
use crate::scratch::{Scratch, TempCfg};
use anyhow::{anyhow, bail, Context, Result};
use sha3::{Digest, Sha3_256};
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

pub const MIN_PW_LEN: usize = 12;
pub const OLD_BACKUP_DIR: &str = "_old_format";

/// Progress: (done, total, text).
pub type Progress<'a> = &'a mut dyn FnMut(usize, usize, &str);

fn stopped(c: Option<&AtomicBool>) -> bool {
    c.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false)
}

/// Order in which old (v1) files are tried.
pub fn v1_order(choice: Option<Kdf>) -> Vec<Kdf> {
    match choice {
        Some(k) => vec![k],
        None => vec![Kdf::STANDARD, Kdf::PARANOID],
    }
}

/// Rules for NEW passwords. Opening old files always works.
pub fn check_new_passwords(pw: &Passwords, need_pw3: bool) -> Result<()> {
    let mut list = vec![("1", pw.pw1), ("2", pw.pw2)];
    if need_pw3 {
        list.push(("3", pw.pw3));
    }
    for (n, p) in &list {
        if String::from_utf8_lossy(p).chars().count() < MIN_PW_LEN {
            bail!("password {n} is too short: at least {MIN_PW_LEN} characters (5 or 6 random words is easiest)");
        }
    }
    if pw.pw1 == pw.pw2 || (need_pw3 && (pw.pw1 == pw.pw3 || pw.pw2 == pw.pw3)) {
        bail!("all passwords must be different");
    }
    Ok(())
}

pub fn vault_path(dir: &Path, token: &str) -> PathBuf {
    dir.join(format!("{token}.vault"))
}

pub fn list_vaults(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("cannot read vault folder: {}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().map(|e| e.eq_ignore_ascii_case("vault")).unwrap_or(false))
        .collect();
    v.sort();
    Ok(v)
}

/// 3 = current, 2 = Vault 0.5, 1 = Android 0.1 / Linux 0.4 (no header).
pub fn file_format(p: &Path) -> u8 {
    let mut b = [0u8; 4];
    match fs::File::open(p).and_then(|mut f| f.read_exact(&mut b)) {
        Ok(_) if &b == crypto3::MAGIC => 3,
        Ok(_) if &b == crypto::MAGIC => 2,
        _ => 1,
    }
}

/// Opens an old v1/v2 file fully in memory (their format is not chunked).
fn open_legacy(blob: &[u8], pw1: &[u8], pw2: &[u8], v1: &[Kdf]) -> Result<(String, Zeroizing<Vec<u8>>, i64)> {
    if blob.starts_with(crypto::MAGIC) {
        let (r, d) = crypto::decrypt_container(blob, pw1, pw2, Kdf::STANDARD)?;
        return Ok((r, d, 2));
    }
    let mut last = anyhow!("no setting tried");
    for k in v1 {
        match crypto::decrypt_container(blob, pw1, pw2, *k) {
            Ok((r, d)) => return Ok((r, d, 1)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub struct Opened {
    pub rel: String,
    pub archive: Scratch,
    pub format: i64,
}

/// Opens one .vault of any version. The 7z archive ends up in working
/// storage (memory or temp folder), never anywhere else.
pub fn open_vault(path: &Path, creds: &Creds, v1: &[Kdf], temp: &TempCfg) -> Result<Opened> {
    let total = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?.len();
    if file_format(path) == 3 {
        // Read straight from the encrypted file, one checked chunk at a time:
        // no copy in memory or in the temp folder, whatever the size.
        let f = BufReader::with_capacity(1 << 16, fs::File::open(path)?);
        let r = crypto3::SeekReader::open(f, total, &creds.files)?;
        let rel = r.rel.clone();
        return Ok(Opened { rel, archive: Scratch::Vault(Box::new(r)), format: 3 });
    }
    let blob = Zeroizing::new(fs::read(path)?);
    let pw = creds.passwords();
    let (rel, mut data, format) = open_legacy(&blob, pw.pw1, pw.pw2, v1)?;
    drop(blob);
    let s = if temp.uses_memory(data.len() as u64) {
        Scratch::from_vec(std::mem::take(&mut *data))
    } else {
        let mut s = temp.scratch(data.len() as u64)?;
        s.write_all(&data)?;
        s.rewind_to_start()?;
        s
    };
    Ok(Opened { rel, archive: s, format })
}

/// SHA3-256 of a whole .vault file (the encrypted bytes), as hex. Stored in
/// the index so a swapped, replaced or older file is noticed.
pub fn file_sha3(path: &Path) -> Result<String> {
    let mut h = HashSink(Sha3_256::new());
    io::copy(&mut crate::pack::open_nofollow(path)?, &mut h)?;
    Ok(h.0.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Checks a vault file against what the (authenticated) index recorded.
/// Files without a recorded fingerprint (made before 0.6.3) are accepted.
/// Returns `Some(fingerprint)` when the file is the converted replacement the
/// index was told about (a conversion whose last step was interrupted): the
/// caller should record it as the file's fingerprint.
pub fn check_against_index(path: &Path, ix: &Index) -> Result<Option<String>> {
    let tok = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    if let Some(want) = ix.file_hash(&tok) {
        let got = file_sha3(path)?;
        if got == want {
            return Ok(None);
        }
        if ix.pending_hash(&tok).as_deref() == Some(got.as_str()) {
            return Ok(Some(got));
        }
        bail!("this file is not the one the index recorded for it: it was swapped with another file, replaced by an \
               older version, or damaged. Nothing was restored from it");
    }
    Ok(None)
}

struct HashSink(Sha3_256);
impl Write for HashSink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes `rel` + `src` as a new v3 file. Returns the plaintext hash.
fn write_v3(path: &Path, rel: &str, src: &mut dyn Read, creds: &Creds, kdf: Kdf) -> Result<[u8; 32]> {
    let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
        .with_context(|| format!("cannot write: {}", path.display()))?;
    let mut w = Writer::new(BufWriter::with_capacity(1 << 20, f), &creds.files, kdf)?;
    crypto3::write_path(&mut w, rel)?;
    io::copy(src, &mut w)?;
    let (bw, hash) = w.finish()?;
    let f = bw.into_inner().map_err(|e| anyhow!("{e}"))?;
    f.sync_all()?;
    Ok(hash)
}

const CHUNK_EST: u64 = 1 << 20;

/// Is `dir` on a FAT (vfat/msdos) file system?
pub fn is_fat(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid C string and a zeroed out-struct.
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == 0x4d44 }
}

/// Packs `job` straight into a new v3 file: source files -> 7z -> encryption
/// -> disk, with no temporary copy and only a few MiB of memory, whatever the
/// size. Returns the plaintext hash.
fn write_v3_streamed(path: &Path, job: &Job, creds: &Creds, kdf: Kdf, cancel: Option<&AtomicBool>) -> Result<[u8; 32]> {
    let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
        .with_context(|| format!("cannot write: {}", path.display()))?;
    let mut w = Writer::new(BufWriter::with_capacity(1 << 20, f), &creds.files, kdf)?;
    let mut prefix = Vec::new();
    crypto3::write_path(&mut prefix, &job.rel)?;
    w.write_all(&prefix)?;
    pack::pack(job, crypto3::HeadPatch::new(&mut w, prefix.len()), cancel)?;
    let (bw, hash) = w.finish_patched()?;
    let f = bw.into_inner().map_err(|e| anyhow!("{e}"))?;
    f.sync_all()?;
    Ok(hash)
}

/// Reads a v3 file back completely and compares it with what was written.
/// Uses the cached master key, so it does not cost another Argon2 run.
/// Returns the file's fingerprint (SHA3-256 of the encrypted bytes), computed
/// in the same pass.
fn verify_v3(path: &Path, expect: &[u8; 32], creds: &Creds) -> Result<String> {
    struct Tee<R: Read>(R, Sha3_256);
    impl<R: Read> Read for Tee<R> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(b)?;
            self.1.update(&b[..n]);
            Ok(n)
        }
    }
    let total = fs::metadata(path)?.len();
    let mut tee = Tee(BufReader::with_capacity(1 << 20, crate::pack::open_nofollow(path)?), Sha3_256::new());
    let mut r = crypto3::Reader::open(&mut tee, total, &creds.files)?;
    let mut h = crypto3::PlainHash::default();
    io::copy(&mut r, &mut h).map_err(|e| anyhow!("{e}"))?;
    drop(r);
    if &h.finalize() != expect {
        bail!("check after writing failed");
    }
    // Anything left (there should be nothing) still counts for the fingerprint.
    io::copy(&mut tee, &mut io::sink())?;
    Ok(tee.1.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn sync_dir(d: &Path) {
    if let Ok(f) = fs::File::open(d) {
        let _ = f.sync_all();
    }
}

#[derive(Default, Debug)]
pub struct EncryptReport {
    pub written: Vec<(String, String)>, // (token, rel)
    pub skipped: Vec<String>,
    pub failed: Vec<String>,
}

pub struct EncryptOptions<'a> {
    pub depth: Depth,
    pub kdf: Kdf,
    /// Overrides the category taken from the folder layout (optional).
    pub category_override: Option<String>,
    pub labels: Vec<String>,
    pub note: String,
    pub thumbs: crate::thumbs::ThumbCfg,
    pub temp: TempCfg,
    pub cancel: Option<&'a AtomicBool>,
}

/// Encrypts `source` into `vault_dir` using the chosen layout. Every new
/// file is read back and checked. Originals are NEVER deleted.
pub fn encrypt_tree(source: &Path, vault_dir: &Path, mut index: Option<&mut Index>, creds: &Creds, opt: &EncryptOptions,
                    progress: Progress) -> Result<EncryptReport> {
    check_new_passwords(&creds.passwords(), index.is_some())?;
    pack::mkdirs_private(vault_dir)?;
    let src = source.canonicalize()?;
    let vd = vault_dir.canonicalize()?;
    if vd.starts_with(&src) {
        bail!("the vault folder may not be inside the folder you are encrypting; choose a separate folder");
    }
    if opt.temp.dir.starts_with(&src) && !opt.temp.uses_memory(0) {
        bail!("the temp folder may not be inside the folder you are encrypting");
    }
    progress(0, 1, "Reading folders…");
    let jobs = pack::plan(&src, opt.depth)?;
    if jobs.iter().all(|j| j.items.is_empty()) && jobs.iter().all(|j| j.skipped.is_empty()) {
        bail!("no files found in {}", src.display());
    }
    let mut rep = EncryptReport::default();
    let total = jobs.len();
    if !creds.files.is_warm(opt.kdf) {
        progress(0, total, "Deriving keys (Argon2, once per session)…");
    }
    for (i, job) in jobs.iter().enumerate() {
        if stopped(opt.cancel) {
            rep.failed.push("stopped by user".into());
            break;
        }
        progress(i, total, &format!("Encrypting: {}", job.rel.trim_end_matches('/')));
        rep.skipped.extend(job.skipped.iter().map(|s| format!("{}{s}", job.rel)));
        if job.items.is_empty() {
            continue;
        }
        match encrypt_job(job, &vd, index.as_deref_mut(), creds, opt) {
            Ok(tok) => rep.written.push((tok, job.rel.clone())),
            Err(e) => rep.failed.push(format!("{}: {e:#}", job.rel)),
        }
        if let Some(ix) = index.as_deref_mut() {
            // Save in between, so a crash loses little.
            if (i + 1) % 25 == 0 {
                progress(i + 1, total, "Saving index…");
                ix.save(creds, opt.kdf)?;
            }
        }
    }
    if let Some(ix) = index {
        progress(total, total, "Saving index…");
        ix.save(creds, opt.kdf)?;
    }
    progress(total, total, "Done");
    Ok(rep)
}

/// Writes one .vault (v3) and checks it. Returns (token, contents).
fn write_vault(job: &Job, vault_dir: &Path, creds: &Creds, kdf: Kdf, temp: &TempCfg, cancel: Option<&AtomicBool>)
               -> Result<(String, Vec<(String, u64)>, String)> {
    let _ = temp; // streamed: no working storage needed any more
    // FAT32 (common on USB sticks) cannot hold files of 4 GiB or more: say so
    // before spending minutes on it.
    let estimate = job.bytes() + job.bytes() / CHUNK_EST * 80 + 64 * 1024;
    if estimate >= (4u64 << 30) - (1 << 20) && is_fat(vault_dir) {
        bail!("this dossier is about {} GB, but the vault folder is on a FAT32 drive, which cannot hold files of 4 GB or \
               more. Use a drive formatted as exFAT, ext4 or NTFS for the vault folder", estimate >> 30);
    }
    let token = uuid::Uuid::new_v4().to_string();
    let path = vault_path(vault_dir, &token);
    let part = vault_dir.join(format!(".{token}.vault.part"));
    let r = write_v3_streamed(&part, job, creds, kdf, cancel).and_then(|h| {
        let sha = verify_v3(&part, &h, creds)?;
        // What is really inside, read back from the encrypted file itself.
        let total = fs::metadata(&part)?.len();
        let mut sr = crypto3::SeekReader::open(BufReader::with_capacity(1 << 16, fs::File::open(&part)?), total, &creds.files)?;
        Ok((pack::list(&mut sr)?, sha))
    });
    let (contents, sha) = match r {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&part);
            return Err(e);
        }
    };
    fs::rename(&part, &path)?;
    sync_dir(vault_dir);
    Ok((token, contents, sha))
}

/// Adds a file or folder to an EXISTING dossier (manually, from the index).
/// A new .vault is made; on restore its content lands in the dossier folder.
pub fn add_to_dossier(src: &Path, dossier_id: &str, vault_dir: &Path, index: &mut Index, creds: &Creds, kdf: Kdf,
                      thumbs: crate::thumbs::ThumbCfg, temp: &TempCfg) -> Result<(String, usize)> {
    let d = index.dossiers()?.into_iter().find(|d| d.id == dossier_id).ok_or_else(|| anyhow!("dossier not found"))?;
    let src = src.canonicalize()?;
    if src.starts_with(vault_dir.canonicalize()?) {
        bail!("choose something outside the vault folder");
    }
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    if src.is_file() {
        let n = src.file_name().unwrap().to_string_lossy().into_owned();
        items.push(pack::Item { size: fs::metadata(&src)?.len(), abs: src.clone(), name: n });
    } else {
        let one = pack::plan(&src, Depth::Whole)?;
        let top = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "folder".into());
        for j in one {
            skipped.extend(j.skipped);
            for mut it in j.items {
                it.name = format!("{top}/{}", it.name);
                items.push(it);
            }
        }
    }
    if items.is_empty() {
        bail!("no files found");
    }
    let job = Job { rel: format!("{}/", d.source_path.trim_end_matches('/')), category: d.category.clone(), name: d.name.clone(),
                    loose: false, items, skipped };
    let (token, contents, sha) = write_vault(&job, vault_dir, creds, kdf, temp, None)?;
    index.add_vault_file(dossier_id, &token, &job.rel, 3, &contents)?;
    index.set_file_hash(&token, &sha)?;
    if !d.has_thumb {
        if let Some(t) = crate::thumbs::first_thumbnail(&job, thumbs) {
            index.set_thumbnail(dossier_id, &t)?;
        }
    }
    index.save(creds, kdf)?;
    Ok((token, contents.len()))
}

fn encrypt_job(job: &Job, vault_dir: &Path, index: Option<&mut Index>, creds: &Creds, opt: &EncryptOptions) -> Result<String> {
    let (token, contents, sha) = write_vault(job, vault_dir, creds, opt.kdf, &opt.temp, opt.cancel)?;
    if let Some(ix) = index {
        let cat = opt.category_override.as_deref().filter(|c| !c.trim().is_empty()).or(job.category.as_deref());
        let kind = if job.loose { crate::index::KIND_LOOSE } else { crate::index::KIND_DOSSIER };
        let did = ix.upsert_dossier(cat, &job.name, job.rel.trim_end_matches('/'), kind)?;
        ix.add_vault_file(&did, &token, &job.rel, 3, &contents)?;
        ix.set_file_hash(&token, &sha)?;
        if !opt.labels.is_empty() {
            let mut all = ix.dossiers()?.into_iter().find(|d| d.id == did).map(|d| d.labels).unwrap_or_default();
            all.extend(opt.labels.iter().cloned());
            all.sort();
            all.dedup();
            ix.set_labels(&did, &all)?;
        }
        if !opt.note.trim().is_empty() {
            ix.set_note(&did, opt.note.trim())?;
        }
        if ix.thumbnail(&did)?.is_none() {
            if let Some(t) = crate::thumbs::first_thumbnail(job, opt.thumbs) {
                ix.set_thumbnail(&did, &t)?;
            }
        }
    }
    Ok(token)
}

#[derive(Default, Debug)]
pub struct DecryptReport {
    pub restored: Vec<PathBuf>,
    pub failed: Vec<String>,
    /// Names that had to be changed to restore safely (nothing was lost).
    pub notes: Vec<String>,
}

/// Restores .vault files into `dest`. The folder structure stored in the
/// file (e.g. `Practice/2020/John Doe/`) comes back under `dest`.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_files(files: &[PathBuf], dest: &Path, creds: &Creds, v1: &[Kdf], mut index: Option<&mut Index>,
                     temp: &TempCfg, cancel: Option<&AtomicBool>, progress: Progress) -> Result<DecryptReport> {
    pack::mkdirs_private(dest)?;
    let mut rep = DecryptReport::default();
    for (i, f) in files.iter().enumerate() {
        if stopped(cancel) {
            rep.failed.push("stopped by user".into());
            break;
        }
        let short = f.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        progress(i, files.len(), &format!("Decrypting: {short}"));
        let r = (|| -> Result<Vec<PathBuf>> {
            let heal = match index.as_deref() {
                Some(ix) => check_against_index(f, ix)?,
                None => None,
            };
            let mut o = open_vault(f, creds, v1, temp)?;
            if let Some(ix) = index.as_deref_mut() {
                let tok = f.file_stem().unwrap().to_string_lossy();
                if let Some(want) = ix.stored_path(&tok) {
                    if want != o.rel {
                        bail!("this file contains '{}' but the index expects '{want}': it was swapped or replaced; nothing \
                               was restored from it", o.rel);
                    }
                }
                if let Ok(c) = pack::list(&mut o.archive) {
                    let _ = ix.update_file_info(&tok, o.format, &c);
                }
                if let Some(h) = &heal {
                    let _ = ix.set_file_hash(&tok, h);
                }
                o.archive.rewind_to_start()?;
            }
            let (p, notes) = pack::unpack_noted(&mut o.archive, dest, &o.rel)?;
            rep.notes.extend(notes.into_iter().map(|n| format!("{short}: {n}")));
            Ok(p)
        })();
        match r {
            Ok(mut p) => rep.restored.append(&mut p),
            Err(e) => rep.failed.push(format!("{short}: {e:#}")),
        }
    }
    progress(files.len(), files.len(), "Done");
    Ok(rep)
}

/// Shows the contents of one file without extracting it.
pub fn inspect(file: &Path, creds: &Creds, v1: &[Kdf], temp: &TempCfg) -> Result<(String, i64, Vec<(String, u64)>)> {
    let mut o = open_vault(file, creds, v1, temp)?;
    Ok((o.rel.clone(), o.format, pack::list(&mut o.archive)?))
}

#[derive(Default, Debug)]
pub struct VerifyReport {
    pub ok: usize,
    pub failed: Vec<String>,
    /// (token, sha3) for files that had no fingerprint yet.
    pub new_hashes: Vec<(String, String)>,
}

/// Checks that every file opens and is undamaged. Nothing is written.
pub fn verify_files(files: &[PathBuf], creds: &Creds, v1: &[Kdf], cancel: Option<&AtomicBool>, progress: Progress) -> VerifyReport {
    let mut rep = VerifyReport::default();
    for (i, f) in files.iter().enumerate() {
        if stopped(cancel) {
            rep.failed.push("stopped by user".into());
            break;
        }
        let short = f.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        progress(i, files.len(), &format!("Checking: {short}"));
        let r = (|| -> Result<()> {
            if file_format(f) == 3 {
                let total = fs::metadata(f)?.len();
                let mut r = crypto3::Reader::open(BufReader::with_capacity(1 << 20, fs::File::open(f)?), total, &creds.files)?;
                io::copy(&mut r, &mut io::sink()).map_err(|e| anyhow!("{e}"))?;
            } else {
                let blob = fs::read(f)?;
                let pw = creds.passwords();
                open_legacy(&blob, pw.pw1, pw.pw2, v1)?;
            }
            Ok(())
        })();
        match r {
            Ok(_) => rep.ok += 1,
            Err(e) => rep.failed.push(format!("{short}: {e:#}")),
        }
    }
    progress(files.len(), files.len(), "Done");
    rep
}

/// Like `verify_files`, plus: each file must match the fingerprint the index
/// recorded. Files without a fingerprint that pass the check get one
/// (returned in `new_hashes`, to be stored in the index).
pub fn verify_with_index(files: &[PathBuf], creds: &Creds, v1: &[Kdf], ix: &Index, cancel: Option<&AtomicBool>,
                         progress: Progress) -> VerifyReport {
    let mut rep = VerifyReport::default();
    let mut good = Vec::new();
    let mut healed = Vec::new();
    for f in files {
        let short = f.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        match check_against_index(f, ix) {
            Ok(heal) => {
                if let Some(h) = heal {
                    healed.push((f.clone(), h));
                }
                good.push(f.clone())
            }
            Err(e) => rep.failed.push(format!("{short}: {e:#}")),
        }
    }
    let r = verify_files(&good, creds, v1, cancel, progress);
    rep.ok = r.ok;
    let bad: std::collections::HashSet<String> = r.failed.iter().filter_map(|l| l.split(':').next().map(String::from)).collect();
    rep.failed.extend(r.failed);
    for f in &good {
        let tok = f.file_stem().unwrap().to_string_lossy().into_owned();
        let short = f.file_name().unwrap().to_string_lossy().into_owned();
        if let Some((_, h)) = healed.iter().find(|(p, _)| p == f) {
            if !bad.contains(&short) {
                rep.new_hashes.push((tok, h.clone()));
            }
            continue;
        }
        if ix.file_hash(&tok).is_none() && !bad.contains(&short) && ix.stored_path(&tok).is_some() {
            if let Ok(h) = file_sha3(f) {
                rep.new_hashes.push((tok, h));
            }
        }
    }
    rep
}

#[derive(Default, Debug)]
pub struct ConvertReport {
    pub converted: usize,
    pub failed: Vec<String>,
    pub backup_dir: Option<PathBuf>,
}

/// Converts old (v1 and v2) files to v3. Per file: open, encrypt again,
/// read back and compare, and only then move the old file to
/// `_old_format/`. The file name (token) stays the same. Nothing is deleted.
#[allow(clippy::too_many_arguments)]
pub fn convert_old(vault_dir: &Path, mut index: Option<&mut Index>, creds: &Creds, v1: &[Kdf], kdf: Kdf, temp: &TempCfg,
                   cancel: Option<&AtomicBool>, progress: Progress) -> Result<ConvertReport> {
    let files: Vec<PathBuf> = list_vaults(vault_dir)?.into_iter().filter(|p| file_format(p) < 3).collect();
    let mut rep = ConvertReport::default();
    if files.is_empty() {
        return Ok(rep);
    }
    let backup = vault_dir.join(OLD_BACKUP_DIR);
    pack::mkdirs_private(&backup)?;
    if !real_dir(&backup) {
        bail!("{} is a link or not a folder; refusing to move files there", backup.display());
    }
    rep.backup_dir = Some(backup.clone());
    sync_dir(vault_dir); // the _old_format folder itself must survive a power cut
    for (i, f) in files.iter().enumerate() {
        if stopped(cancel) {
            rep.failed.push("stopped by user".into());
            break;
        }
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        progress(i, files.len(), &format!("Converting: {name}"));
        let part = f.with_file_name(format!(".{name}.part"));
        let r = (|| -> Result<Vec<(String, u64)>> {
            let mut o = open_vault(f, creds, v1, temp)?;
            let contents = pack::list(&mut o.archive)?;
            o.archive.rewind_to_start()?;
            let h = write_v3(&part, &o.rel, &mut o.archive, creds, kdf)?;
            let part_sha = verify_v3(&part, &h, creds)?;
            // If the index has a fingerprint for the old file, tell it (and
            // save) about the new one BEFORE swapping, so whatever moment a
            // crash happens, the file in place is one the index accepts.
            let tok = f.file_stem().unwrap().to_string_lossy().into_owned();
            if let Some(ix) = index.as_deref_mut() {
                if ix.file_hash(&tok).is_some() {
                    ix.set_pending_hash(&tok, &part_sha)?;
                    ix.save(creds, kdf).context("could not save the index before replacing the file")?;
                }
            }
            // Keep the old file in _old_format/ WITHOUT ever removing its name
            // here: first a second name (hard link) or a full copy, made
            // durable, then the new file atomically replaces the old name.
            // A crash or power cut at any moment leaves `name` readable.
            let target_backup = pack::free_path(&backup.join(&name));
            keep_copy(f, &target_backup)?;
            sync_dir(&backup);
            fs::rename(&part, f)?;
            sync_dir(vault_dir);
            Ok(contents)
        })();
        match r {
            Ok(contents) => {
                rep.converted += 1;
                if let Some(ix) = index.as_deref_mut() {
                    let tok = f.file_stem().unwrap().to_string_lossy();
                    let _ = ix.update_file_info(&tok, 3, &contents);
                    if let Ok(h) = file_sha3(f) {
                        let _ = ix.set_file_hash(&tok, &h);
                    }
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&part);
                rep.failed.push(format!("{name}: {e:#}"));
            }
        }
    }
    sync_dir(vault_dir);
    if let Some(ix) = index {
        progress(files.len(), files.len(), "Saving index…");
        ix.save(creds, kdf)?;
    }
    progress(files.len(), files.len(), "Done");
    Ok(rep)
}

/// Puts the contents of `from` also at `to` (new name, must not exist):
/// a hard link if the file system allows it, otherwise a copy. Durable on return.
fn keep_copy(from: &Path, to: &Path) -> Result<()> {
    if fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    let mut src = fs::File::open(from)?;
    let mut dst = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)
        .with_context(|| format!("cannot write: {}", to.display()))?;
    let r = io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all());
    if let Err(e) = r {
        drop(dst);
        let _ = fs::remove_file(to);
        return Err(e.into());
    }
    Ok(())
}

#[derive(Default, Debug)]
pub struct RekeyReport {
    pub rekeyed: usize,
    pub already_done: usize,
    pub failed: Vec<String>,
    pub backups_rekeyed: usize,
    pub kit_removed: bool,
    /// Files still under the old passwords that could not be changed.
    pub left_under_old: Vec<PathBuf>,
}

/// Changes the passwords of a whole vault: every file in the vault folder
/// (and in `_deleted/`) is decrypted with `old` and encrypted again with
/// `new`, read back and checked, then atomically replaces the old file. Then
/// the index and all its backups are encrypted again under `new`.
///
/// Safe to stop or crash at any moment, and to run again: files that already
/// open with the new passwords are skipped. Until it has finished, unlock with
/// the OLD passwords and run it again.
pub fn change_passwords(vault_dir: &Path, index: &mut Index, old: &Creds, new: &Creds, kdf: Kdf,
                        cancel: Option<&AtomicBool>, progress: Progress) -> Result<RekeyReport> {
    check_new_passwords(&new.passwords(), true)?;
    if !new.has_pw3() || !old.has_pw3() {
        bail!("all three passwords (old and new) are needed to change passwords");
    }
    let mut files = list_vaults(vault_dir)?;
    let bin = vault_dir.join("_deleted");
    if real_dir(&bin) {
        files.extend(list_vaults(&bin)?);
    }
    if let Some(f) = files.iter().find(|f| file_format(f) < 3) {
        bail!("{} is in an old format. Convert old files first (Maintenance), then change passwords",
              f.file_name().unwrap_or_default().to_string_lossy());
    }
    let mut rep = RekeyReport::default();
    for (i, f) in files.iter().enumerate() {
        if stopped(cancel) {
            rep.failed.push("stopped by user".into());
            break;
        }
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        progress(i, files.len(), &format!("New passwords: {name}"));
        let total = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        let opens_with = |c: &Creds| fs::File::open(f).ok()
            .and_then(|h| crypto3::SeekReader::open(BufReader::new(h), total, &c.files).ok()).is_some();
        if opens_with(new) {
            rep.already_done += 1;
            continue;
        }
        let part = f.with_file_name(format!(".{name}.part"));
        let tok = f.file_stem().unwrap().to_string_lossy().into_owned();
        let in_index = f.parent() == Some(vault_dir);
        let r = (|| -> Result<String> {
            let mut o = open_vault(f, old, &[], &TempCfg::memory())?;
            let h = write_v3(&part, &o.rel, &mut o.archive, new, kdf)?;
            let sha = verify_v3(&part, &h, new)?;
            if in_index && index.file_hash(&tok).is_some() {
                index.set_pending_hash(&tok, &sha)?;
                index.save(old, kdf).context("could not save the index before replacing the file")?;
            }
            fs::rename(&part, f)?;
            sync_dir(f.parent().unwrap_or(vault_dir));
            Ok(sha)
        })();
        match r {
            Ok(sha) => {
                rep.rekeyed += 1;
                if in_index {
                    let _ = index.set_file_hash(&tok, &sha);
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&part);
                rep.failed.push(format!("{name}: {e:#}"));
                rep.left_under_old.push(f.clone());
            }
        }
    }
    if !rep.failed.is_empty() {
        // Keep the index under the old passwords, so unlocking with them and
        // running this again finishes the job.
        index.save(old, kdf)?;
        return Ok(rep);
    }
    progress(files.len(), files.len(), "Saving index under the new passwords…");
    index.save_rekeyed(new, kdf)?;
    // Backups of the index were made under the old passwords: encrypt them
    // again too, so nothing is left that the old passwords can open.
    for k in 1..=crate::index::MAX_BACKUPS + 1 {
        let b = crate::index::backup_path(&index.path, k);
        if !regular_file(&b) {
            continue;
        }
        match crate::index::reencrypt_file(&b, old, new, kdf) {
            Ok(()) => rep.backups_rekeyed += 1,
            Err(_) => rep.left_under_old.push(b),
        }
    }
    // The recovery kit holds the old passwords: it no longer opens anything,
    // so remove it (make a new one with the new passwords).
    let kit = crate::recovery::kit_path(vault_dir);
    if regular_file(&kit) {
        let _ = wipe_files(&[kit], &mut |_, _, _| {});
        rep.kit_removed = true;
    }
    // Old copies (from converting) still use the old passwords: report them.
    let olds = vault_dir.join(OLD_BACKUP_DIR);
    if real_dir(&olds) {
        rep.left_under_old.extend(list_vaults(&olds)?);
    }
    for tag in ["v1-backup", "v2-backup"] {
        let n = index.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let b = index.path.with_file_name(format!("{n}.{tag}"));
        if regular_file(&b) {
            rep.left_under_old.push(b);
        }
    }
    Ok(rep)
}

/// Takes one file out of a vault file without restoring the dossier: into
/// `out` (memory, or a private file for opening in another app).
pub fn extract_one(vault_file: &Path, entry: &str, creds: &Creds, v1: &[Kdf], temp: &TempCfg,
                   out: &mut dyn Write, max: u64) -> Result<()> {
    let mut o = open_vault(vault_file, creds, v1, temp)?;
    if !pack::extract_entry(&mut o.archive, entry, out, max)? {
        bail!("'{entry}' is not in this vault file");
    }
    Ok(())
}

#[derive(Default, Debug)]
pub struct MirrorReport {
    pub copied: usize,
    pub unchanged: usize,
    pub failed: Vec<String>,
}

/// Second location: copies the vault folder's vault files, index, index
/// backups and recovery kit to `dest` (another disk, a USB stick, a cloud
/// folder). Everything is already encrypted. One way only: nothing is ever
/// deleted in `dest`, so a mistake here cannot remove the copy there.
/// New files are written under a hidden name, synced, compared, then renamed.
pub fn mirror(vault_dir: &Path, index_path: Option<&Path>, dest: &Path, cancel: Option<&AtomicBool>,
              progress: Progress) -> Result<MirrorReport> {
    let (a, b) = (fs::canonicalize(vault_dir)?, fs::canonicalize(dest).unwrap_or_else(|_| dest.to_path_buf()));
    if b.starts_with(&a) || a.starts_with(&b) {
        bail!("the second location must be outside the vault folder (and not contain it)");
    }
    pack::mkdirs_private(dest)?;
    if !real_dir(dest) {
        bail!("{} is a link or not a folder", dest.display());
    }
    let mut src: Vec<PathBuf> = list_vaults(vault_dir)?;
    if let Some(ix) = index_path {
        src.push(ix.to_path_buf());
        for k in 1..=crate::index::MAX_BACKUPS {
            src.push(crate::index::backup_path(ix, k));
        }
    }
    src.push(crate::recovery::kit_path(vault_dir));
    src.retain(|p| regular_file(p));
    let mut rep = MirrorReport::default();
    for (i, f) in src.iter().enumerate() {
        if stopped(cancel) {
            rep.failed.push("stopped by user".into());
            break;
        }
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        progress(i, src.len(), &format!("Second location: {name}"));
        let target = dest.join(&name);
        let vault_file = name.ends_with(".vault");
        // Vault files never change once written (same name = same content,
        // except when converted or re-keyed: then the size or hash differs).
        if regular_file(&target) {
            let same = fs::metadata(f)?.len() == fs::metadata(&target)?.len()
                && (vault_file && file_sha3(f).ok() == file_sha3(&target).ok());
            if same {
                rep.unchanged += 1;
                continue;
            }
        }
        let r = (|| -> Result<()> {
            let tmp = dest.join(format!(".{name}.mirror-part"));
            let _ = fs::remove_file(&tmp);
            {
                let mut from = pack::open_nofollow(f)?;
                let mut to = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
                io::copy(&mut from, &mut to)?;
                to.sync_all()?;
            }
            if file_sha3(&tmp)? != file_sha3(f)? {
                let _ = fs::remove_file(&tmp);
                bail!("copy differs from the original");
            }
            fs::rename(&tmp, &target)?;
            Ok(())
        })();
        match r {
            Ok(()) => rep.copied += 1,
            Err(e) => rep.failed.push(format!("{name}: {e:#}")),
        }
    }
    sync_dir(dest);
    Ok(rep)
}

/// Looks for the index file in a vault folder (same names as the Android app).
pub fn find_index(dir: &Path) -> Option<PathBuf> {
    for n in ["index.db", "vault.db", "index.enc", "vault.index", "db.enc"] {
        let p = dir.join(n);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut c: Vec<PathBuf> = fs::read_dir(dir).ok()?.filter_map(|e| e.ok()).map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().map(|e| e == "db").unwrap_or(false)).collect();
    c.sort();
    c.into_iter().next()
}

/// What `upgrade_index` did.
#[derive(Debug, Default)]
pub struct IndexUpgrade {
    /// Old format version (1 or 2), or None if the index was already current.
    pub from: Option<u8>,
    pub dossiers: usize,
    pub files: usize,
    pub thumbnails: i64,
    /// Where the untouched original was kept.
    pub backup: Option<PathBuf>,
}

impl IndexUpgrade {
    pub fn message(&self) -> String {
        match (self.from, &self.backup) {
            (Some(v), Some(b)) => format!(
                "Old database (format v{v}) converted once to the new format: {} dossier(s), {} vault file name(s) and {} preview \
                 image(s) kept. The original is kept unchanged as {}.",
                self.dossiers, self.files, self.thumbnails,
                b.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
            _ => String::new(),
        }
    }
}

/// Converts an index that was opened in an old format (v1 / v2) to the
/// current format on disk, once. Names, categories, notes, labels, vault file
/// names, contents lists and preview images are all carried over (the
/// conversion itself happens in memory in `Index::from_plain`). The original
/// file is kept next to it as `<name>.v1-backup` / `<name>.v2-backup` and is
/// never changed. Does nothing for an index that is already current.
pub fn upgrade_index(ix: &mut Index, creds: &Creds, kdf: Kdf) -> Result<IndexUpgrade> {
    use crate::index::IndexFormat;
    let from = match ix.loaded_format {
        IndexFormat::V1 => 1u8,
        IndexFormat::V2 => 2u8,
        _ => return Ok(IndexUpgrade::default()),
    };
    let ds = ix.dossiers()?;
    let files = ds.iter().map(|d| d.files.len()).sum();
    let (thumbnails, _) = ix.thumb_stats()?;
    ix.save(creds, kdf).context("could not save the database in the new format (the original is unchanged)")?;
    let n = ix.path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "index".into());
    let backup = ix.path.with_file_name(format!("{n}.v{from}-backup"));
    // Prove the new file opens again with these passwords before reporting success.
    Index::open(&ix.path, creds, &[]).context("the converted database could not be read back; the original is kept as a backup")?;
    Ok(IndexUpgrade { from: Some(from), dossiers: ds.len(), files, thumbnails, backup: Some(backup) })
}

/// Removes half-written files (`.xxx.vault.part`) left by a crash.
/// They are encrypted, but useless. Returns how many were removed.
pub fn cleanup_parts(vault_dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(vault_dir) else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && name.ends_with(".vault.part") && fs::remove_file(e.path()).is_ok() {
            n += 1;
        }
    }
    n
}

/// Old, weaker copies that stay behind after converting: files in
/// `_old_format/`, and index backups that are not in the current format.
/// They can be attacked one password at a time, so remove them once you have
/// checked that everything opens in the new format.
pub fn old_backups(vault_dir: &Path, index_path: Option<&Path>) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let dir = vault_dir.join(OLD_BACKUP_DIR);
    // Never follow a link: "_old_format" could point at someone's documents.
    if real_dir(&dir) {
        if let Ok(rd) = fs::read_dir(&dir) {
            // Only offer an old copy when the converted file is really there:
            // the same name in the vault folder, in the new format.
            v.extend(rd.flatten().map(|e| e.path()).filter(|p| {
                regular_file(p) && p.extension().map(|e| e.eq_ignore_ascii_case("vault")).unwrap_or(false)
                    && converted_twin(vault_dir, p)
            }));
        }
    }
    if let Some(ix) = index_path {
        let name = ix.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        for tag in ["v1-backup", "v2-backup"] {
            let b = ix.with_file_name(format!("{name}.{tag}"));
            if regular_file(&b) {
                v.push(b);
            }
        }
        // A .bak in the current format is kept; one in an old format is not.
        for k in 1..=crate::index::MAX_BACKUPS + 1 {
            let b = crate::index::backup_path(ix, k);
            if regular_file(&b) && file_format(&b) < 3 {
                v.push(b);
            }
        }
    }
    v.sort();
    v
}

/// `_old_format/<token>.vault` or `<token> (n).vault` -> is `<token>.vault` in the
/// vault folder a real v3 file?
fn converted_twin(vault_dir: &Path, old: &Path) -> bool {
    let stem = old.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let token = stem.split(" (").next().unwrap_or("");
    let twin = vault_dir.join(format!("{token}.vault"));
    !token.is_empty() && regular_file(&twin) && file_format(&twin) == 3
}

/// Overwrites each file once with random data, then deletes it.
/// (On SSDs the old blocks may survive in the drive's spare area; this is
/// still much better than a plain delete, and nothing else can be done
/// from software.)
pub fn wipe_files(files: &[PathBuf], progress: Progress) -> (usize, Vec<String>) {
    use rand::RngCore;
    let mut ok = 0;
    let mut bad = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    for (i, f) in files.iter().enumerate() {
        progress(i, files.len(), &format!("Wiping: {}", f.file_name().unwrap_or_default().to_string_lossy()));
        let r = (|| -> Result<()> {
            let m = fs::symlink_metadata(f)?;
            if !m.is_file() {
                bail!("not a regular file");
            }
            if !f.parent().map(real_dir).unwrap_or(false) {
                bail!("its folder is a link; refusing");
            }
            let mut h = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(f)?;
            let mut left = m.len();
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                rand::rngs::OsRng.fill_bytes(&mut buf[..n]);
                h.write_all(&buf[..n])?;
                left -= n as u64;
            }
            h.sync_all()?;
            drop(h);
            fs::remove_file(f)?;
            Ok(())
        })();
        match r {
            Ok(_) => ok += 1,
            Err(e) => bad.push(format!("{}: {e:#}", f.display())),
        }
    }
    if let Some(d) = files.first().and_then(|f| f.parent()) {
        if d.ends_with(OLD_BACKUP_DIR) {
            let _ = fs::remove_dir(d); // only if now empty
        }
    }
    progress(files.len(), files.len(), "Done");
    (ok, bad)
}


/// A real folder, not a link to one.
pub fn real_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).map(|m| m.file_type().is_dir()).unwrap_or(false)
}

/// A regular file, not a link to one.
pub fn regular_file(p: &Path) -> bool {
    fs::symlink_metadata(p).map(|m| m.file_type().is_file()).unwrap_or(false)
}

pub struct Probe {
    /// Files that could not be opened with these passwords while checking.
    pub unreadable: usize,
    /// True if at least one vault file opened, so password 1 + 2 are known to be right.
    pub verified: bool,
}

/// Checks password 1 + 2 when unlocking. Does not trust one single file: a
/// file planted in the vault folder (named to sort first, or asking for huge
/// key settings) must not make correct passwords look wrong. Passwords are
/// accepted as soon as ANY file opens. Only the first chunk of a v3 file is
/// read, so this is quick even for big dossiers.
pub fn probe_passwords(vault_dir: &Path, creds: &Creds, v1: &[Kdf]) -> Result<Probe> {
    let mut files = list_vaults(vault_dir)?;
    if files.is_empty() {
        return Ok(Probe { unreadable: 0, verified: false });
    }
    // v3 first (fast, and warms the key cache), then old formats.
    files.sort_by_key(|f| std::cmp::Reverse(file_format(f)));
    let mut unreadable = 0;
    let mut new_salts = std::collections::HashSet::new();
    let mut legacy_tries = 0;
    for f in &files {
        match file_format(f) {
            3 => {
                let mut h = [0u8; crypto3::HEADER];
                let Ok(_) = fs::File::open(f).and_then(|mut x| x.read_exact(&mut h)) else {
                    unreadable += 1;
                    continue;
                };
                // Each new master salt costs one Argon2 run: try at most a few.
                if !new_salts.contains(&h[18..50]) && new_salts.len() >= 6 {
                    continue;
                }
                new_salts.insert(h[18..50].to_vec());
                let total = fs::metadata(f)?.len();
                match crypto3::Reader::open(BufReader::new(fs::File::open(f)?), total, &creds.files) {
                    Ok(_) => return Ok(Probe { unreadable, verified: true }),
                    Err(_) => unreadable += 1,
                }
            }
            _ if legacy_tries < 3 => {
                legacy_tries += 1;
                let blob = fs::read(f)?;
                let pw = creds.passwords();
                match open_legacy(&blob, pw.pw1, pw.pw2, v1) {
                    Ok(_) => return Ok(Probe { unreadable, verified: true }),
                    Err(_) => unreadable += 1,
                }
            }
            _ => {}
        }
    }
    if unreadable == 1 && files.len() == 1 {
        bail!("password 1 or 2 is wrong (or the only vault file is damaged)");
    }
    bail!("none of the {unreadable} vault file(s) tried could be opened: password 1 or 2 is wrong, or these files are damaged \
           or were placed in the folder by someone else")
}
