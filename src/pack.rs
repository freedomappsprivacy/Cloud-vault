//! Reading folders, packing them into 7z archives and unpacking safely.

use anyhow::{anyhow, bail, Context, Result};
use sevenz_rust2::{ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password};
use sevenz_rust2::encoder_options::Lzma2Options;
use std::fs;
use std::io::{self, Cursor, Read, Seek, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

/// One file that goes into a dossier.
#[derive(Clone, Debug)]
pub struct Item {
    pub abs: PathBuf,
    /// Name inside the archive, with `/`, relative to the dossier folder.
    pub name: String,
    pub size: u64,
}

/// One future .vault file.
#[derive(Clone, Debug)]
pub struct Job {
    /// Path stored inside the .vault, e.g. `Practice/2020/Jaap Jansen/`.
    /// Restoring puts the content back exactly there.
    pub rel: String,
    pub category: Option<String>,
    /// Dossier name (usually the person).
    pub name: String,
    pub loose: bool,
    pub items: Vec<Item>,
    pub skipped: Vec<String>,
}

impl Job {
    pub fn bytes(&self) -> u64 {
        self.items.iter().map(|i| i.size).sum()
    }
}

/// How the chosen main folder is split up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// 1: the whole folder becomes one file.
    Whole,
    /// 2: every subfolder is a dossier.
    Sub,
    /// 3: subfolders are categories (e.g. a year), folders inside them are dossiers.
    CategoryPerson,
}

impl Depth {
    pub fn from_num(n: u8) -> Option<Depth> {
        match n {
            1 => Some(Depth::Whole),
            2 => Some(Depth::Sub),
            3 => Some(Depth::CategoryPerson),
            _ => None,
        }
    }
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "folder".into())
}

fn sorted_entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("cannot read folder: {}", dir.display()))?
        .collect::<std::io::Result<_>>()?;
    v.sort_by_key(|e| e.file_name());
    Ok(v)
}

/// All files under `dir` (recursive). Symlinks are skipped so nothing from
/// outside the chosen folder is ever included.
fn collect(dir: &Path, prefix: &str, out: &mut Vec<Item>, skipped: &mut Vec<String>) -> Result<()> {
    for e in sorted_entries(dir)? {
        let ft = e.file_type()?;
        let n = e.file_name().to_string_lossy().into_owned();
        let name = if prefix.is_empty() { n.clone() } else { format!("{prefix}/{n}") };
        if !ft.is_symlink() {
            if let Some(note) = name_note(&e.file_name(), &name) {
                skipped.push(note);
            }
        }
        if ft.is_symlink() {
            skipped.push(format!("{name} (link, skipped)"));
        } else if ft.is_dir() {
            // One unreadable folder (no permission, path too long) must not
            // stop the whole job: skip it and say so.
            if let Err(err) = collect(&e.path(), &name, out, skipped) {
                skipped.push(format!("{name}/ (folder could not be read, skipped: {})", err.root_cause()));
            }
        } else if ft.is_file() {
            out.push(Item { abs: e.path(), name, size: e.metadata()?.len() });
        } else {
            skipped.push(format!("{name} (not a regular file)"));
        }
    }
    Ok(())
}

/// Only the loose files directly in `dir`.
fn loose_files(dir: &Path, skipped: &mut Vec<String>) -> Result<Vec<Item>> {
    let mut v = Vec::new();
    for e in sorted_entries(dir)? {
        let ft = e.file_type()?;
        let n = e.file_name().to_string_lossy().into_owned();
        if ft.is_file() {
            if let Some(note) = name_note(&e.file_name(), &n) {
                skipped.push(note);
            }
            v.push(Item { abs: e.path(), name: n, size: e.metadata()?.len() });
        } else if ft.is_symlink() {
            skipped.push(format!("{n} (link, skipped)"));
        }
    }
    Ok(v)
}

fn subdirs(dir: &Path) -> Result<Vec<PathBuf>> {
    Ok(sorted_entries(dir)?
        .into_iter()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .collect())
}

/// Works out which .vault files will be made from `root`.
/// Empty folders produce no file.
pub fn plan(root: &Path, depth: Depth) -> Result<Vec<Job>> {
    let root = root.canonicalize().with_context(|| format!("folder does not exist: {}", root.display()))?;
    if !root.is_dir() {
        bail!("not a folder: {}", root.display());
    }
    let rn = name_of(&root);
    let mut jobs = Vec::new();
    let mut push = |rel: String, category: Option<String>, name: String, loose: bool, items: Vec<Item>, skipped: Vec<String>| {
        // A folder with nothing to encrypt but something skipped is kept as an
        // empty job, so what was skipped is still reported (not silently lost).
        if !items.is_empty() || !skipped.is_empty() {
            jobs.push(Job { rel, category, name, loose, items, skipped });
        }
    };
    match depth {
        Depth::Whole => {
            let (mut it, mut sk) = (vec![], vec![]);
            collect(&root, "", &mut it, &mut sk)?;
            push(format!("{rn}/"), None, rn.clone(), false, it, sk);
        }
        Depth::Sub => {
            let mut sk = vec![];
            let loose = loose_files(&root, &mut sk)?;
            push(format!("{rn}/"), None, format!("{rn} (loose files)"), true, loose, sk);
            for d in subdirs(&root)? {
                let dn = name_of(&d);
                let (mut it, mut sk) = (vec![], vec![]);
                if let Some(n) = d.file_name().and_then(|f| name_note(f, "(this folder)")) {
                    sk.push(n);
                }
                if let Err(e) = collect(&d, "", &mut it, &mut sk) {
                    sk.push(format!("(folder could not be read, skipped: {})", e.root_cause()));
                }
                push(format!("{rn}/{dn}/"), None, dn, false, it, sk);
            }
        }
        Depth::CategoryPerson => {
            let mut sk = vec![];
            let loose = loose_files(&root, &mut sk)?;
            push(format!("{rn}/"), None, format!("{rn} (loose files)"), true, loose, sk);
            for cat in subdirs(&root)? {
                let cn = name_of(&cat);
                let mut sk = vec![];
                if let Some(n) = cat.file_name().and_then(|f| name_note(f, "(this folder)")) {
                    sk.push(n);
                }
                let loose = loose_files(&cat, &mut sk)?;
                push(format!("{rn}/{cn}/"), Some(cn.clone()), format!("{cn} (loose files)"), true, loose, sk);
                for person in subdirs(&cat)? {
                    let pn = name_of(&person);
                    let (mut it, mut sk) = (vec![], vec![]);
                    if let Some(n) = person.file_name().and_then(|f| name_note(f, "(this folder)")) {
                        sk.push(n);
                    }
                    if let Err(e) = collect(&person, "", &mut it, &mut sk) {
                        sk.push(format!("(folder could not be read, skipped: {})", e.root_cause()));
                    }
                    push(format!("{rn}/{cn}/{pn}/"), Some(cn.clone()), pn, false, it, sk);
                }
            }
        }
    }
    Ok(jobs)
}

/// File types that are already compressed: stored as-is (much faster, and
/// re-compressing them saves almost nothing).
const STORED: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "jxl", "pdf", "zip", "7z", "rar", "gz", "xz", "bz2",
    "zst", "mp3", "m4a", "aac", "ogg", "opus", "flac", "mp4", "m4v", "mov", "mkv", "webm", "avi", "docx", "xlsx",
    "pptx", "odt", "ods", "odp", "epub", "dcm", "jp2",
];

fn stored(name: &str) -> bool {
    name.rsplit_once('.').map(|(_, e)| STORED.contains(&e.to_ascii_lowercase().as_str())).unwrap_or(false)
}

/// Packs a dossier into a 7z archive written to `out` (memory or temp file).
/// Already-compressed files are stored; others use fast LZMA2 (level 3).
pub fn pack<W: Write + Seek>(job: &Job, out: W, cancel: Option<&std::sync::atomic::AtomicBool>) -> Result<()> {
    let mut w = ArchiveWriter::new(out).map_err(|e| anyhow!("7z: {e}"))?;
    let copy = vec![EncoderConfiguration::new(EncoderMethod::COPY)];
    let lzma = vec![EncoderConfiguration::from(Lzma2Options::from_level(3))];
    for it in &job.items {
        if cancel.map(|c| c.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(false) {
            bail!("stopped by user");
        }
        // No separate folder entries: every file carries its full path
        // ("rontgen/foto.png"), which every 7z reader turns into folders. (The
        // library wrote folder entries without the standard folder attribute,
        // which other 7z readers took for empty files; found by an independent
        // implementation in the third audit.)
        let f = open_nofollow(&it.abs)?;
        w.set_content_methods(if stored(&it.name) { copy.clone() } else { lzma.clone() });
        let entry = ArchiveEntry::from_path(&it.abs, it.name.clone());
        w.push_archive_entry(entry, Some(io::BufReader::with_capacity(256 * 1024, f))).map_err(|e| anyhow!("7z at {}: {e}", it.name))?;
    }
    w.finish().map_err(|e| anyhow!("7z: {e}"))?;
    Ok(())
}

/// Archive contents without extracting: (name, size).
pub fn list<R: Read + Seek>(archive: R) -> Result<Vec<(String, u64)>> {
    let r = ArchiveReader::new(archive, Password::empty()).map_err(|e| anyhow!("7z: {e}"))?;
    Ok(r.archive()
        .files
        .iter()
        .filter(|e| !e.is_directory())
        .map(|e| (e.name().to_string(), e.size))
        .collect())
}

/// Turns a name from an archive or .vault into a safe relative path.
/// Refuses `..`, absolute paths and other tricks (zip-slip).
pub fn safe_rel(name: &str) -> Result<PathBuf> {
    let clean = name.replace('\\', "/");
    let mut out = PathBuf::new();
    for c in Path::new(&clean).components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            _ => bail!("unsafe path in file refused: {name}"),
        }
    }
    Ok(out)
}

/// Like [`safe_rel`], but never fails: a path that would leave the restore
/// folder is turned into a safe one inside it (`..` becomes `__`, leading
/// slashes are dropped, `\` counts as a folder separator). Returns the path
/// and whether it had to be changed. Used when restoring, so one strange name
/// can never make a whole dossier unrestorable.
pub fn sanitize_rel(name: &str) -> (PathBuf, bool) {
    if let Ok(p) = safe_rel(name) {
        if !p.as_os_str().is_empty() || name.is_empty() || name == "/" {
            return (p, false);
        }
    }
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => out.push("__"),
            p => out.push(p.replace('\0', "_")),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("unnamed");
    }
    (out, true)
}

/// Will this file name come back exactly as it is? Not when it contains a
/// backslash (stored names use it as a folder separator for compatibility
/// with archives made on Windows) or bytes that are not valid text.
pub fn name_note(name: &std::ffi::OsStr, shown: &str) -> Option<String> {
    let lossy = name.to_string_lossy();
    if name.to_str().is_none() || lossy.contains('\\') {
        Some(format!("{shown} (included, but its name contains characters that cannot be stored exactly; \
                      it will be restored as '{}')", lossy.replace('\\', "/")))
    } else {
        None
    }
}

/// Finds a free name: `x.txt`, `x (2).txt`, ... Never overwrites.
pub fn free_path(p: &Path) -> PathBuf {
    if !p.exists() {
        return p.to_path_buf();
    }
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
    for i in 2.. {
        let c = p.with_file_name(format!("{stem} ({i}){ext}"));
        if !c.exists() {
            return c;
        }
    }
    unreachable!()
}

/// Opens a file for reading without following a link at the last step, and
/// checks it is a regular file. Protects against a file being swapped for a
/// link between listing the folder and reading it.
pub fn open_nofollow(p: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(p)
        .with_context(|| format!("cannot read (or it is a link): {}", p.display()))?;
    if !f.metadata()?.is_file() {
        bail!("not a regular file: {}", p.display());
    }
    Ok(f)
}

pub fn mkdirs_private(p: &Path) -> Result<()> {
    if !p.exists() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(p)
            .with_context(|| format!("cannot create folder: {}", p.display()))?;
    }
    Ok(())
}

/// Unpacks an archive under `dest`. Returns the written paths.
/// A `rel` without trailing `/` is an old single-file Android vault.
/// Files are streamed to disk, never loaded whole into memory.
// ------------------------------------------------------------------
// Creating files under the restore folder without ever following a link.
//
// Every step goes through a directory handle opened with O_NOFOLLOW, and the
// final file is created with O_CREAT|O_EXCL|O_NOFOLLOW. A link planted by
// someone else (e.g. "Practice" -> a folder they can read) makes the restore
// stop with an error instead of writing patient files there. Because each
// step works on an already opened handle, there is no window in which a
// folder can be swapped for a link between checking and writing.

use std::ffi::{CString, OsStr, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

fn cpath(s: &OsStr) -> Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| anyhow!("name contains a NUL byte"))
}

/// Opens the restore folder itself (creating it if needed) and checks that it
/// belongs to the current user.
fn open_root(dest: &Path) -> Result<OwnedFd> {
    mkdirs_private(dest)?;
    let c = cpath(dest.as_os_str())?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        bail!("cannot open {}: {}", dest.display(), io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        bail!("cannot check {}", dest.display());
    }
    if st.st_uid != unsafe { libc::geteuid() } {
        bail!("the restore folder {} belongs to another user; choose a folder of your own", dest.display());
    }
    Ok(fd)
}

/// Goes one folder down (creating it 0700 if missing). Refuses links.
fn step_dir(parent: &OwnedFd, name: &OsStr, shown: &Path) -> Result<OwnedFd> {
    let c = cpath(name)?;
    unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) };
    let fd = unsafe {
        libc::openat(parent.as_raw_fd(), c.as_ptr(), libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_RDONLY | libc::O_CLOEXEC)
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            bail!("refusing to restore into {}: it is a link or not a folder (someone may have placed it there)", shown.display());
        }
        bail!("cannot open folder {}: {e}", shown.display());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn numbered(name: &OsStr, n: u32) -> OsString {
    if n == 1 {
        return name.to_os_string();
    }
    let p = Path::new(name);
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
    OsString::from(format!("{stem} ({n}){ext}"))
}

fn walk_down(dest: &Path, dirs: &[&OsStr]) -> Result<(OwnedFd, PathBuf)> {
    let mut fd = open_root(dest)?;
    let mut shown = dest.to_path_buf();
    for d in dirs {
        shown.push(d);
        fd = step_dir(&fd, d, &shown)?;
    }
    Ok((fd, shown))
}

/// Creates the folders of `rel` under `dest`, never following links.
pub fn mkdirs_beneath(dest: &Path, rel: &Path) -> Result<()> {
    let parts: Vec<&OsStr> = rel.iter().collect();
    walk_down(dest, &parts).map(|_| ())
}

/// Creates a new private file at `dest/rel` (0600), never following links and
/// never overwriting: an existing name gets " (2)", " (3)", ... added.
pub fn create_beneath(dest: &Path, rel: &Path) -> Result<(fs::File, PathBuf)> {
    let parts: Vec<&OsStr> = rel.iter().collect();
    let (name, dirs) = parts.split_last().ok_or_else(|| anyhow!("empty file name"))?;
    let (dir, shown) = walk_down(dest, dirs)?;
    for n in 1..100_000 {
        let cand = numbered(name, n);
        let c = cpath(&cand)?;
        let fd = unsafe {
            libc::openat(dir.as_raw_fd(), c.as_ptr(),
                         libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600 as libc::c_uint)
        };
        if fd >= 0 {
            return Ok((unsafe { fs::File::from_raw_fd(fd) }, shown.join(&cand)));
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            bail!("cannot create {}: {e}", shown.join(&cand).display());
        }
    }
    bail!("no free file name for {}", shown.join(name).display())
}

pub fn unpack<R: Read + Seek>(archive: R, dest: &Path, rel: &str) -> Result<Vec<PathBuf>> {
    unpack_noted(archive, dest, rel).map(|(w, _)| w)
}

/// [`unpack`], also returning notes about names that had to be changed to
/// stay inside `dest`. Such a name never stops the rest from being restored.
pub fn unpack_noted<R: Read + Seek>(archive: R, dest: &Path, rel: &str) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let mut notes = Vec::new();
    let (base_rel, changed) = sanitize_rel(rel);
    if changed {
        notes.push(format!("folder '{rel}' is not a safe path; restored as '{}'", base_rel.display()));
    }
    let folder_mode = rel.ends_with('/') || rel.is_empty();
    let mut r = ArchiveReader::new(archive, Password::empty()).map_err(|e| anyhow!("7z: {e}"))?;
    let files = r.archive().files.iter().filter(|e| !e.is_directory()).count();
    if !folder_mode && files != 1 {
        bail!("expected exactly 1 file in this old Android vault, found {files}");
    }
    let mut written = Vec::new();
    let mut err: Option<anyhow::Error> = None;
    r.for_each_entries(|entry, reader| {
        if entry.is_directory() {
            if folder_mode {
                let (rp, _) = sanitize_rel(entry.name());
                if let Err(e) = mkdirs_beneath(dest, &base_rel.join(rp)) {
                    err = Some(e);
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let target = if folder_mode {
            let (rp, changed) = sanitize_rel(entry.name());
            if changed {
                notes.push(format!("'{}' is not a safe name; restored as '{}'", entry.name(), base_rel.join(&rp).display()));
            }
            base_rel.join(rp)
        } else {
            base_rel.clone()
        };
        match create_beneath(dest, &target) {
            Ok((mut f, p)) => {
                let mut w = io::BufWriter::with_capacity(256 * 1024, &mut f);
                if let Err(e) = io::copy(reader, &mut w).and_then(|_| w.flush()) {
                    drop(w);
                    let _ = fs::remove_file(&p);
                    err = Some(anyhow!("writing {}: {e}", p.display()));
                    return Ok(false);
                }
                drop(w);
                let _ = f.sync_all();
                written.push(p);
            }
            Err(e) => {
                err = Some(e);
                return Ok(false);
            }
        }
        Ok(true)
    })
    .map_err(|e| anyhow!("7z extract failed: {e}"))?;
    if let Some(e) = err {
        return Err(e);
    }
    if folder_mode {
        mkdirs_beneath(dest, &base_rel)?;
    }
    Ok((written, notes))
}

/// Compresses one block of data (LZMA2) into a 7z archive in memory.
pub fn pack_bytes(name: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut w = ArchiveWriter::new(Cursor::new(Vec::with_capacity(data.len() / 2 + 1024))).map_err(|e| anyhow!("7z: {e}"))?;
    w.push_archive_entry(ArchiveEntry::new_file(name), Some(data)).map_err(|e| anyhow!("7z: {e}"))?;
    Ok(w.finish().map_err(|e| anyhow!("7z: {e}"))?.into_inner())
}

/// Counterpart of `pack_bytes`.
/// Largest index database accepted (a real one is a few MB at most).
pub const MAX_SINGLE: u64 = 1 << 30;

/// Streams one named entry of an archive into `out` (at most `max` bytes).
/// Returns false if there is no such entry.
pub fn extract_entry<R: Read + Seek>(archive: R, name: &str, out: &mut dyn Write, max: u64) -> Result<bool> {
    let mut r = ArchiveReader::new(archive, Password::empty()).map_err(|e| anyhow!("7z: {e}"))?;
    let mut found = false;
    let mut err = None;
    r.for_each_entries(|e, rd| {
        if e.is_directory() || e.name() != name {
            return Ok(true);
        }
        found = true;
        match io::copy(&mut rd.take(max.saturating_add(1)), out) {
            Ok(n) if n > max => err = Some(anyhow!("file is larger than {} MB", max >> 20)),
            Ok(_) => {}
            Err(x) => err = Some(x.into()),
        }
        Ok(false)
    })
    .map_err(|e| anyhow!("7z: {e}"))?;
    match err {
        Some(e) => Err(e),
        None => Ok(found),
    }
}

pub fn unpack_single(archive: &[u8]) -> Result<Vec<u8>> {
    let mut r = ArchiveReader::new(Cursor::new(archive), Password::empty()).map_err(|e| anyhow!("7z: {e}"))?;
    let mut out: Option<Vec<u8>> = None;
    r.for_each_entries(|e, rd| {
        if !e.is_directory() && out.is_none() {
            // The size in the archive header is only a hint: never trust it for
            // an allocation (found by fuzzing: a forged size aborted the program).
            let mut b = Vec::with_capacity(e.size.min(16 << 20) as usize);
            rd.take(MAX_SINGLE + 1).read_to_end(&mut b)?;
            if b.len() as u64 > MAX_SINGLE {
                return Err(std::io::Error::other("index too large").into());
            }
            out = Some(b);
        }
        Ok(true)
    })
    .map_err(|e| anyhow!("7z: {e}"))?;
    out.ok_or_else(|| anyhow!("empty archive"))
}
