//! Working storage for unencrypted data while packing or restoring.
//!
//! * **Memory**: nothing unencrypted ever touches the disk. Fastest, but a big
//!   dossier needs that much free RAM.
//! * **Temp folder**: a visible folder you choose (default `~/Vault-temp`),
//!   only readable by you (0700/0600). Each temporary file is deleted as soon
//!   as it is no longer needed, and leftovers (after a crash or power cut)
//!   are removed at the next start.
//! * **Auto** (default): memory when there is plenty free, otherwise the
//!   temp folder.
//!
//! Temp files are encrypted with ChaCha20 under a random key that exists only
//! in this process's memory (one key per temp file). So even a temp file left
//! behind by a crash or power cut, or recovered from an SSD after deletion, is
//! unreadable: the key is gone with the process.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempMode {
    Auto,
    Memory,
    Folder,
}

impl TempMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TempMode::Auto => "auto",
            TempMode::Memory => "memory",
            TempMode::Folder => "folder",
        }
    }
    pub fn parse(s: &str) -> TempMode {
        match s {
            "memory" => TempMode::Memory,
            "folder" => TempMode::Folder,
            _ => TempMode::Auto,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TempCfg {
    pub mode: TempMode,
    pub dir: PathBuf,
}

const PREFIX: &str = "vault-work-";
const SUFFIX: &str = ".part";

/// `~/Vault-temp`. Without a home folder there is no safe default: then the
/// path stays empty and folder mode refuses to run (memory still works).
pub fn default_dir() -> PathBuf {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(|h| PathBuf::from(h).join("Vault-temp")).unwrap_or_default()
}

/// Free memory the kernel says is available, in bytes.
pub fn mem_available() -> Option<u64> {
    let t = fs::read_to_string("/proc/meminfo").ok()?;
    let l = t.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: u64 = l.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

impl Default for TempCfg {
    fn default() -> Self {
        TempCfg { mode: TempMode::Auto, dir: default_dir() }
    }
}

impl TempCfg {
    pub fn memory() -> TempCfg {
        TempCfg { mode: TempMode::Memory, dir: default_dir() }
    }

    /// Would a job of this size use memory?
    pub fn uses_memory(&self, size: u64) -> bool {
        match self.mode {
            TempMode::Memory => true,
            TempMode::Folder => false,
            // Archive + copy + compressor: keep well below half of free RAM.
            TempMode::Auto => mem_available().map(|a| size.saturating_mul(2) + (96 << 20) < a / 2).unwrap_or(size < (64 << 20)),
        }
    }

    pub fn scratch(&self, size_hint: u64) -> Result<Scratch> {
        if self.uses_memory(size_hint) {
            if self.mode == TempMode::Memory {
                if let Some(a) = mem_available() {
                    if size_hint.saturating_mul(2) > a {
                        bail!("not enough free memory for this dossier ({} MB); switch Working storage to Auto or Temp folder in Settings",
                              size_hint >> 20);
                    }
                }
            }
            return Ok(Scratch::Mem(Cursor::new(Vec::with_capacity(size_hint.min(1 << 30) as usize + 4096))));
        }
        self.ensure_dir()?;
        let path = self.dir.join(format!("{PREFIX}{}{SUFFIX}", uuid::Uuid::new_v4().simple()));
        let f = fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path)
            .with_context(|| format!("cannot create a file in the temp folder {}", self.dir.display()))?;
        Ok(Scratch::File(EncFile::new(f), path))
    }

    /// Creates the temp folder if needed and checks it is really ours: a real
    /// folder (not a link), owned by this user, not accessible to others.
    pub fn ensure_dir(&self) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if self.dir.as_os_str().is_empty() || !self.dir.is_absolute() {
            bail!("no temp folder set (choose one in Settings, or use Memory)");
        }
        crate::pack::mkdirs_private(&self.dir)?;
        let m = fs::symlink_metadata(&self.dir)?;
        if !m.file_type().is_dir() {
            bail!("the temp folder {} is a link or not a folder; refusing to use it", self.dir.display());
        }
        if m.uid() != unsafe { libc::geteuid() } {
            bail!("the temp folder {} belongs to another user; refusing to use it", self.dir.display());
        }
        if m.mode() & 0o077 != 0 {
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// Removes leftovers from an earlier crash. Returns how many were removed.
    pub fn cleanup_leftovers(&self) -> usize {
        if self.dir.as_os_str().is_empty() || fs::symlink_metadata(&self.dir).map(|m| !m.is_dir()).unwrap_or(true) {
            return 0;
        }
        let Ok(rd) = fs::read_dir(&self.dir) else { return 0 };
        let mut n = 0;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(PREFIX) && name.ends_with(SUFFIX) && e.path().is_file() {
                wipe_and_remove(&e.path());
                n += 1;
            }
        }
        n
    }
}

fn wipe_and_remove(p: &Path) {
    // Truncate first: on many file systems that releases the blocks at once.
    if let Ok(f) = fs::OpenOptions::new().write(true).open(p) {
        let _ = f.set_len(0);
        let _ = f.sync_all();
    }
    let _ = fs::remove_file(p);
}

/// A temp file whose contents are encrypted with a key that never leaves RAM.
pub struct EncFile {
    f: fs::File,
    c: chacha20::ChaCha20,
    pos: u64,
    buf: Box<[u8]>,
}

const EBUF: usize = 64 << 10;

impl EncFile {
    fn new(f: fs::File) -> EncFile {
        use chacha20::cipher::KeyIvInit;
        use rand::RngCore;
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut key[..]);
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let c = chacha20::ChaCha20::new((&*key).into(), (&nonce).into());
        EncFile { f, c, pos: 0, buf: vec![0u8; EBUF].into_boxed_slice() }
    }

    fn xor_at(&mut self, pos: u64, data: &mut [u8]) -> io::Result<()> {
        use chacha20::cipher::{StreamCipher, StreamCipherSeek};
        let bad = |_| io::Error::new(io::ErrorKind::Other, "temp file too large (over 256 GiB)");
        self.c.try_seek(pos).map_err(bad)?;
        self.c.try_apply_keystream(data).map_err(|_| io::Error::new(io::ErrorKind::Other, "temp file too large (over 256 GiB)"))
    }
}

impl Drop for EncFile {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl Read for EncFile {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.f.read(b)?;
        let pos = self.pos;
        self.xor_at(pos, &mut b[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for EncFile {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len().min(EBUF);
        let mut tmp = std::mem::take(&mut self.buf);
        tmp[..n].copy_from_slice(&b[..n]);
        let pos = self.pos;
        let r = self.xor_at(pos, &mut tmp[..n]).and_then(|_| self.f.write_all(&tmp[..n]));
        tmp[..n].zeroize();
        self.buf = tmp;
        r?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

impl Seek for EncFile {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        self.pos = self.f.seek(p)?;
        Ok(self.pos)
    }
}

/// A seekable buffer in memory or in the temp folder. Wiped on drop.
pub enum Scratch {
    Mem(Cursor<Vec<u8>>),
    File(EncFile, PathBuf),
    /// Read-only view straight into an encrypted v3 file.
    Vault(Box<crate::crypto3::SeekReader<io::BufReader<fs::File>>>),
}

impl Scratch {
    pub fn rewind_to_start(&mut self) -> io::Result<()> {
        self.seek(SeekFrom::Start(0)).map(|_| ())
    }

    pub fn from_vec(v: Vec<u8>) -> Scratch {
        Scratch::Mem(Cursor::new(v))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        match self {
            Scratch::Mem(c) => c.get_mut().zeroize(),
            Scratch::File(_, p) => wipe_and_remove(p),
            Scratch::Vault(_) => {}
        }
    }
}

impl Read for Scratch {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Scratch::Mem(c) => c.read(b),
            Scratch::File(f, _) => f.read(b),
            Scratch::Vault(r) => r.read(b),
        }
    }
}

impl Write for Scratch {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Scratch::Mem(c) => {
                // Grow without leaving unwiped copies of old buffers behind.
                let v = c.get_mut();
                if v.len() + b.len() > v.capacity() {
                    let mut nv = Vec::with_capacity((v.capacity() * 2).max(v.len() + b.len()));
                    nv.extend_from_slice(v);
                    v.zeroize();
                    let pos = c.position();
                    *c = Cursor::new(nv);
                    c.set_position(pos);
                }
                c.write(b)
            }
            Scratch::File(f, _) => f.write(b),
            Scratch::Vault(_) => Err(io::Error::other("read-only")),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Scratch::Mem(_) => Ok(()),
            Scratch::File(f, _) => f.flush(),
            Scratch::Vault(_) => Ok(()),
        }
    }
}

impl Seek for Scratch {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        match self {
            Scratch::Mem(c) => c.seek(p),
            Scratch::File(f, _) => f.seek(p),
            Scratch::Vault(r) => r.seek(p),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_files_are_removed() {
        let dir = std::env::temp_dir().join(format!("vault-scratch-test-{}", uuid::Uuid::new_v4().simple()));
        let cfg = TempCfg { mode: TempMode::Folder, dir: dir.clone() };
        let path;
        {
            let mut s = cfg.scratch(10).unwrap();
            s.write_all(b"hello").unwrap();
            s.rewind_to_start().unwrap();
            let mut b = String::new();
            s.read_to_string(&mut b).unwrap();
            assert_eq!(b, "hello");
            path = match &s { Scratch::File(_, p) => p.clone(), _ => panic!("expected file") };
            assert!(path.exists());
            // On disk the contents are encrypted.
            let mut big = vec![7u8; 300_000];
            big[..5].copy_from_slice(b"hello");
            s.rewind_to_start().unwrap();
            s.write_all(&big).unwrap();
            let raw = fs::read(&path).unwrap();
            assert_eq!(raw.len(), big.len());
            assert!(!raw.windows(5).any(|w| w == b"hello") && raw.iter().filter(|&&x| x == 7).count() < 5000,
                    "temp file must not hold plain text");
            // Random access reads give the plain data back.
            s.seek(SeekFrom::Start(3)).unwrap();
            let mut two = [0u8; 4];
            s.read_exact(&mut two).unwrap();
            assert_eq!(&two, b"lo\x07\x07");
            s.seek(SeekFrom::End(-10)).unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, vec![7u8; 10]);
        }
        assert!(!path.exists(), "temp file must be gone after use");
        // leftover from a "crash"
        fs::write(dir.join(format!("{PREFIX}x{SUFFIX}")), b"x").unwrap();
        fs::write(dir.join("keep-me.txt"), b"x").unwrap();
        assert_eq!(cfg.cleanup_leftovers(), 1);
        assert!(dir.join("keep-me.txt").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unsafe_temp_folders_refused() {
        let base = std::env::temp_dir().join(format!("vault-scratch-link-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let link = TempCfg { mode: TempMode::Folder, dir: base.join("link") };
        assert!(link.scratch(1).is_err(), "a link as temp folder must be refused");
        let empty = TempCfg { mode: TempMode::Folder, dir: PathBuf::new() };
        assert!(empty.scratch(1).is_err(), "no temp folder set must be refused");
        // Memory mode still works without any folder.
        assert!(TempCfg { mode: TempMode::Memory, dir: PathBuf::new() }.scratch(1).is_ok());
        fs::remove_dir_all(&base).unwrap();
    }
}
