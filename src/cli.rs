//! Command line. Same basic commands as 0.4.0, plus convert, verify and info.

use crate::crypto::{self, Kdf};
use crate::crypto3;
use crate::index::Index;
use crate::keys::Creds;
use crate::ops::{self, EncryptOptions};
use crate::pack::Depth;
use crate::scratch::{TempCfg, TempMode};
use crate::secure::prompt_password;
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const HELP: &str = concat!("Vault ", env!("CARGO_PKG_VERSION"), " - offline encrypted vault for dossiers (Linux)

Without arguments: open the window.

  vault encrypt <source> <vault-folder> [index.db] [1|2|3]
  vault decrypt <vault-folder|file.vault> <destination> [index.db]
  vault verify  <vault-folder|file.vault>  check that every file opens and is undamaged
  vault convert <vault-folder> [index.db]  convert old (v1/v2) files to v3
  vault list    <index.db>                 show the index
  vault convert-index <index.db>           convert an old (v1/v2) database once to the
                                           new format; the original is kept as a backup
  vault info    <file.vault|index.db>      show format version (no password needed)

Layout (counted from the folder you pick, which is level 1):
  1  whole       one .vault for the whole folder
  2  subfolders  one .vault per subfolder                    (Practice/John Doe)
  3  category    subfolders are categories, one .vault per person inside
                 (Practice/2020/John Doe)  <- default
Loose files above that level go together into an extra .vault for that folder.
Originals are never deleted.

Passwords: VAULT_PW1 VAULT_PW2 VAULT_PW3, otherwise you are asked.
  New files (v3): one key from password 1 + 2 together; the index uses 1 + 2 + 3.
  Old files still open: v1 (Android 0.1 / Linux 0.4) and v2 (Vault 0.5).
Key settings for new files: VAULT_KDF=standard|paranoid (standard)
Settings to try for old v1 files: VAULT_V1=auto|standard|paranoid (auto)
Preview photo: VAULT_THUMB=0 (off) or 64..256 pixels (default 96)
Working storage (only for old v1/v2 files): VAULT_TEMP=auto|memory|<folder> (auto, folder ~/Vault-temp)
Encrypted index backups to keep: VAULT_INDEX_BACKUPS=1..20 (3)
Worker threads: VAULT_THREADS=1..16 (one per CPU core)
");

fn thumb_env() -> crate::thumbs::ThumbCfg {
    match std::env::var("VAULT_THUMB").ok().and_then(|v| v.parse::<u32>().ok()) {
        Some(px) => crate::thumbs::ThumbCfg { px: px.min(256), quality: 70 },
        None => crate::thumbs::ThumbCfg::DEFAULT,
    }
}

fn temp_env() -> TempCfg {
    match std::env::var("VAULT_TEMP").unwrap_or_default().as_str() {
        "" | "auto" => TempCfg::default(),
        "memory" => TempCfg::memory(),
        dir => TempCfg { mode: TempMode::Folder, dir: PathBuf::from(dir) },
    }
}

fn kdf_from_env(var: &str) -> Result<Option<Kdf>> {
    Ok(match std::env::var(var).unwrap_or_default().to_lowercase().as_str() {
        "" | "auto" => None,
        "lite" | "licht" | "live" => Some(Kdf::LITE),
        "standard" | "standaard" => Some(Kdf::STANDARD),
        "paranoid" | "paranoide" => Some(Kdf::PARANOID),
        o => bail!("unknown value {var}={o}"),
    })
}

fn pw(var: &str, label: &str) -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var(var) {
        return Ok(Zeroizing::new(v));
    }
    Ok(prompt_password(label)?)
}

fn report_lines(title: &str, v: &[String]) {
    if !v.is_empty() {
        eprintln!("{title}:");
        for l in v {
            eprintln!("  - {l}");
        }
    }
}

fn progress() -> impl FnMut(usize, usize, &str) {
    let mut last = String::new();
    move |d, t, s| {
        if s != last {
            eprintln!("[{d}/{t}] {s}");
            last = s.to_string();
        }
    }
}

fn files_of(p: &Path) -> Result<Vec<PathBuf>> {
    let files = if p.is_file() { vec![p.to_path_buf()] } else { ops::list_vaults(p)? };
    if files.is_empty() {
        bail!("no .vault files found in {}", p.display());
    }
    Ok(files)
}

pub fn run(args: &[String]) -> Result<i32> {
    let kdf = kdf_from_env("VAULT_KDF")?.unwrap_or(Kdf::LITE);
    let v1 = ops::v1_order(kdf_from_env("VAULT_V1")?);
    let temp = temp_env();
    if let Some(n) = std::env::var("VAULT_INDEX_BACKUPS").ok().and_then(|v| v.parse::<usize>().ok()) {
        crate::index::set_keep_backups(n);
    }
    let removed = temp.cleanup_leftovers();
    if removed > 0 {
        eprintln!("Removed {removed} leftover temporary file(s) from {}", temp.dir.display());
    }
    match args.first().map(|s| s.as_str()) {
        Some("-h") | Some("--help") | Some("help") => {
            print!("{HELP}");
            Ok(0)
        }
        Some("--version") => {
            println!("Vault {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Some("encrypt") => {
            if args.len() < 3 {
                bail!("usage: vault encrypt <source> <vault-folder> [index.db] [1|2|3]");
            }
            let (src, dst) = (PathBuf::from(&args[1]), PathBuf::from(&args[2]));
            let mut idx_path = None;
            let mut depth = Depth::CategoryPerson;
            for a in &args[3..] {
                match a.as_str() {
                    "1" | "2" | "3" => depth = Depth::from_num(a.parse().unwrap()).unwrap(),
                    _ => idx_path = Some(PathBuf::from(a)),
                }
            }
            let p1 = pw("VAULT_PW1", "Password 1")?;
            let p2 = pw("VAULT_PW2", "Password 2")?;
            let p3 = if idx_path.is_some() { pw("VAULT_PW3", "Password 3 (index)")? } else { Zeroizing::new(String::new()) };
            let creds = Creds::new(p1.as_bytes(), p2.as_bytes(), p3.as_bytes());
            let mut index = match &idx_path {
                Some(p) if p.exists() => Some(Index::open(p, &creds, &v1)?),
                Some(p) => Some(Index::create(p)?),
                None => None,
            };
            let opt = EncryptOptions { depth, kdf, category_override: None, labels: vec![], note: String::new(), thumbs: thumb_env(),
                                       temp, cancel: None };
            let rep = ops::encrypt_tree(&src, &dst, index.as_mut(), &creds, &opt, &mut progress())?;
            for (t, r) in &rep.written {
                println!("{t}.vault  <-  {r}");
            }
            report_lines("Skipped", &rep.skipped);
            report_lines("Failed", &rep.failed);
            println!("Done: {} file(s) written to {}", rep.written.len(), dst.display());
            Ok(if rep.failed.is_empty() { 0 } else { 2 })
        }
        Some("decrypt") => {
            if args.len() < 3 {
                bail!("usage: vault decrypt <vault-folder|file.vault> <destination> [index.db]");
            }
            let (src, dst) = (PathBuf::from(&args[1]), PathBuf::from(&args[2]));
            let files = files_of(&src)?;
            let p1 = pw("VAULT_PW1", "Password 1")?;
            let p2 = pw("VAULT_PW2", "Password 2")?;
            let creds = Creds::new(p1.as_bytes(), p2.as_bytes(), b"");
            let rep = ops::decrypt_files(&files, &dst, &creds, &v1, None, &temp, None, &mut progress())?;
            report_lines("Failed", &rep.failed);
            report_lines("Note", &rep.notes);
            println!("Done: {} file(s) restored to {}", rep.restored.len(), dst.display());
            Ok(if rep.failed.is_empty() { 0 } else { 2 })
        }
        Some("verify") => {
            if args.len() < 2 {
                bail!("usage: vault verify <vault-folder|file.vault>");
            }
            let files = files_of(Path::new(&args[1]))?;
            let p1 = pw("VAULT_PW1", "Password 1")?;
            let p2 = pw("VAULT_PW2", "Password 2")?;
            let creds = Creds::new(p1.as_bytes(), p2.as_bytes(), b"");
            let rep = ops::verify_files(&files, &creds, &v1, None, &mut progress());
            report_lines("Failed", &rep.failed);
            println!("{} of {} file(s) OK", rep.ok, files.len());
            Ok(if rep.failed.is_empty() { 0 } else { 2 })
        }
        Some("convert") => {
            if args.len() < 2 {
                bail!("usage: vault convert <vault-folder> [index.db]");
            }
            let dir = PathBuf::from(&args[1]);
            let idx_path = args.get(2).map(PathBuf::from).or_else(|| ops::find_index(&dir));
            let p1 = pw("VAULT_PW1", "Password 1")?;
            let p2 = pw("VAULT_PW2", "Password 2")?;
            let p3 = if idx_path.is_some() { pw("VAULT_PW3", "Password 3 (index)")? } else { Zeroizing::new(String::new()) };
            let creds = Creds::new(p1.as_bytes(), p2.as_bytes(), p3.as_bytes());
            let mut index = match &idx_path {
                Some(p) => Some(Index::open(p, &creds, &v1)?),
                None => None,
            };
            let rep = ops::convert_old(&dir, index.as_mut(), &creds, &v1, kdf, &temp, None, &mut progress())?;
            report_lines("Failed", &rep.failed);
            println!("Done: {} file(s) converted.", rep.converted);
            if let Some(b) = rep.backup_dir {
                println!("The old files are still in {}", b.display());
            }
            Ok(if rep.failed.is_empty() { 0 } else { 2 })
        }
        Some("convert-index") => {
            let Some(p) = args.get(1).map(PathBuf::from) else {
                bail!("usage: vault convert-index <index.db>");
            };
            let p1 = pw("VAULT_PW1", "Password 1")?;
            let p2 = pw("VAULT_PW2", "Password 2")?;
            let p3 = pw("VAULT_PW3", "Password 3 (index)")?;
            let creds = Creds::new(p1.as_bytes(), p2.as_bytes(), p3.as_bytes());
            let mut ix = Index::open(&p, &creds, &v1)?;
            let up = ops::upgrade_index(&mut ix, &creds, kdf)?;
            if up.from.is_none() {
                println!("This database already uses the current format; nothing to do.");
            } else {
                println!("{}", up.message());
            }
            Ok(0)
        }
        Some("list") => {
            let p = Path::new(args.get(1).map(|s| s.as_str()).unwrap_or("index.db"));
            let p1 = pw("VAULT_PW1", "Password 1")?;
            let p2 = pw("VAULT_PW2", "Password 2")?;
            let p3 = pw("VAULT_PW3", "Password 3 (index)")?;
            let creds = Creds::new(p1.as_bytes(), p2.as_bytes(), p3.as_bytes());
            let ix = Index::open(p, &creds, &v1)?;
            let (tn, tb) = ix.thumb_stats()?;
            println!("Index format: {:?}, database {} KB, preview photos: {tn} ({} KB)", ix.loaded_format, ix.plain_size()? / 1024, tb / 1024);
            let mut cur: Option<Option<String>> = None;
            for d in ix.dossiers()? {
                if cur.as_ref() != Some(&d.category) {
                    println!("\n[{}]", d.category.clone().unwrap_or_else(|| "no category".into()));
                    cur = Some(d.category.clone());
                }
                println!("  {}  ({})", d.name, d.source_path);
                for f in &d.files {
                    println!("      {}.vault  v{}  {} file(s)", f.token, f.format,
                        f.file_count.map(|n| n.to_string()).unwrap_or_else(|| "?".into()));
                }
            }
            Ok(0)
        }
        Some("info") => {
            for a in &args[1..] {
                let b = std::fs::read(a)?;
                let kind = |k: u8, idx: u8| if k == idx { "index" } else { "vault file" };
                if let Some(i) = crypto3::info(&b) {
                    println!("{a}: v3 ({}), Argon2id {} MiB / {} passes / {} lanes, {} bytes", kind(i.kind, crypto3::KIND_INDEX),
                        i.kdf.mem_kib / 1024, i.kdf.iters, i.kdf.lanes, b.len());
                } else if let Some(i) = crypto::v2_info(&b) {
                    println!("{a}: v2 ({}), Argon2id {} MiB / {} passes / {} lanes", kind(i.kind, crypto::KIND_INDEX),
                        i.kdf.mem_kib / 1024, i.kdf.iters, i.kdf.lanes);
                } else {
                    println!("{a}: old format (v1, no header), {} bytes", b.len());
                }
            }
            Ok(0)
        }
        Some(o) => bail!("unknown command '{o}'. See: vault --help"),
        None => Ok(0),
    }
}
