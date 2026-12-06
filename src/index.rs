//! The index: an encrypted SQLite database with who/what/where.
//!
//! The database only lives in memory. An unencrypted copy is never written
//! to disk.
//!
//! Index file formats:
//! * v1 (Android 0.1 / Linux 0.4): password 3 only. Read-only.
//! * v2 (Vault 0.5): password 3 around password 1 + 2 layers. Read-only.
//! * v3 (now): one key from passwords 1 + 2 + 3 together, see `crypto3.rs`.

use crate::crypto::{self, Kdf};
use crate::crypto3;
use crate::keys::Creds;
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, MAIN_DB};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const SCHEMA_VERSION: i64 = 4;
pub const KIND_DOSSIER: &str = "dossier";
pub const KIND_LOOSE: &str = "loose";
const INDEX_REL: &str = "__vault_index__";
/// Same, but the database is LZMA2-compressed first (0.5.1 and later).
const INDEX_REL_7Z: &str = "__vault_index_7z__";

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS categories (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
-- One dossier = one person or subject (e.g. a patient).
CREATE TABLE IF NOT EXISTS dossiers (
    id          TEXT PRIMARY KEY,
    category_id INTEGER REFERENCES categories(id),
    name        TEXT NOT NULL,
    source_path TEXT NOT NULL,           -- relative path, e.g. Practice/2020/John Doe
    kind        TEXT NOT NULL DEFAULT 'dossier',   -- 'dossier' or 'loose'
    note        TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
-- One row per .vault file in the vault folder.
CREATE TABLE IF NOT EXISTS vault_files (
    token       TEXT PRIMARY KEY,        -- file name without .vault
    dossier_id  TEXT NOT NULL REFERENCES dossiers(id) ON DELETE CASCADE,
    stored_path TEXT NOT NULL,           -- path stored inside the file
    sha3        TEXT,                    -- SHA3-256 of the whole .vault file (detects swapped or older files)
    sha3_next   TEXT,                    -- fingerprint of a converted file about to replace this one
    format      INTEGER NOT NULL,        -- file format version: 1, 2 or 3
    file_count  INTEGER,
    total_bytes INTEGER,
    created_at  TEXT NOT NULL
);
-- Which files are inside each .vault (visible without decrypting it).
CREATE TABLE IF NOT EXISTS contents (
    token TEXT NOT NULL REFERENCES vault_files(token) ON DELETE CASCADE,
    path  TEXT NOT NULL,
    size  INTEGER NOT NULL,
    PRIMARY KEY (token, path)
);
CREATE TABLE IF NOT EXISTS labels (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS dossier_labels (
    dossier_id TEXT NOT NULL REFERENCES dossiers(id) ON DELETE CASCADE,
    label_id   INTEGER NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
    PRIMARY KEY (dossier_id, label_id)
);
CREATE TABLE IF NOT EXISTS thumbnails (
    dossier_id TEXT PRIMARY KEY REFERENCES dossiers(id) ON DELETE CASCADE,
    jpeg       BLOB NOT NULL
);
-- Optional access log (Settings > Options): what was opened or changed, when.
CREATE TABLE IF NOT EXISTS access_log (
    id      INTEGER PRIMARY KEY,
    at      TEXT NOT NULL,
    action  TEXT NOT NULL,
    dossier TEXT NOT NULL DEFAULT '',
    detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_dossiers_cat ON dossiers(category_id);
CREATE INDEX IF NOT EXISTS idx_files_dossier ON vault_files(dossier_id);
-- Readable overview for anyone opening the database in an SQLite tool.
CREATE VIEW IF NOT EXISTS overview AS
SELECT COALESCE(c.name, '(no category)') AS category,
       d.name AS dossier,
       d.kind AS kind,
       v.token || '.vault' AS file,
       v.format AS format,
       v.file_count AS files,
       v.total_bytes AS bytes,
       d.source_path AS original_path,
       v.created_at AS encrypted_at,
       d.note AS note
FROM dossiers d
LEFT JOIN categories c ON c.id = d.category_id
LEFT JOIN vault_files v ON v.dossier_id = d.id
ORDER BY category, dossier, v.created_at;
"#;

pub fn now() -> String {
    // UTC, same notation as the old versions.
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (d, s) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let (y, m, dd) = civil(d);
    format!("{y:04}-{m:02}-{dd:02} {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

/// File format the index was loaded from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexFormat {
    /// Password 3 only, old table layout.
    V1,
    V2,
    V3,
    New,
}

pub struct Index {
    pub conn: Connection,
    pub path: PathBuf,
    pub loaded_format: IndexFormat,
    pub dirty: bool,
    /// Backups are rotated once per opening (the first save), so they keep
    /// the state at the start of each session instead of many near-copies.
    rotated: bool,
}

static KEEP_BACKUPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(3);

/// How many encrypted backups of the index to keep (1..=20; always at least 1).
pub fn set_keep_backups(n: usize) {
    KEEP_BACKUPS.store(n.clamp(1, MAX_BACKUPS), std::sync::atomic::Ordering::Relaxed);
}

pub fn keep_backups() -> usize {
    KEEP_BACKUPS.load(std::sync::atomic::Ordering::Relaxed)
}

pub const MAX_BACKUPS: usize = 20;

/// Name of backup number `k` (1 = newest): `index.db.bak`, `index.db.bak2`, ...
pub fn backup_path(index: &Path, k: usize) -> PathBuf {
    backup_name(index, &if k <= 1 { "bak".to_string() } else { format!("bak{k}") })
}

#[derive(Clone, Debug, Default)]
pub struct Dossier {
    pub id: String,
    pub category: Option<String>,
    pub name: String,
    pub source_path: String,
    pub kind: String,
    pub note: String,
    pub created_at: String,
    pub updated_at: String,
    pub labels: Vec<String>,
    pub files: Vec<VaultFile>,
    pub has_thumb: bool,
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct VaultFile {
    pub token: String,
    pub stored_path: String,
    pub format: i64,
    pub file_count: Option<i64>,
    pub total_bytes: Option<i64>,
    pub created_at: String,
}

fn load_bytes(bytes: &[u8]) -> Result<Connection> {
    let mut conn = Connection::open_in_memory()?;
    if bytes.is_empty() {
        return Ok(conn);
    }
    conn.deserialize_read_exact(MAIN_DB, bytes, bytes.len(), false).context("index is not a valid database")?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .context("index is not a valid database")?;
    Ok(conn)
}

fn has_table(c: &Connection, t: &str) -> Result<bool> {
    Ok(c.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [t], |r| r.get::<_, i64>(0))? > 0)
}

pub struct Passwords<'a> {
    pub pw1: &'a [u8],
    pub pw2: &'a [u8],
    pub pw3: &'a [u8],
}

impl Index {
    pub fn create(path: &Path) -> Result<Index> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        conn.execute("INSERT INTO meta(key,value) VALUES('schema_version', ?1)", [SCHEMA_VERSION.to_string()])?;
        conn.execute("INSERT INTO meta(key,value) VALUES('created_at', ?1)", [now()])?;
        conn.execute("INSERT INTO meta(key,value) VALUES('app', ?1)", [format!("Vault {}", env!("CARGO_PKG_VERSION"))])?;
        Ok(Index { conn, path: path.to_path_buf(), loaded_format: IndexFormat::New, dirty: true, rotated: false })
    }

    /// Opens an existing index file (any version). An old index is converted
    /// to the new layout in memory; the file on disk is left alone until you
    /// save (and then a backup copy is made first).
    pub fn open(path: &Path, creds: &Creds, v1_kdfs: &[Kdf]) -> Result<Index> {
        let blob = fs::read(path).with_context(|| format!("cannot read index: {}", path.display()))?;
        let (plain, fmt) = decrypt_index(&blob, creds, v1_kdfs)?;
        Index::from_plain(path, &plain, fmt)
    }

    /// Builds the index from a decrypted database (any schema version).
    pub fn from_plain(path: &Path, plain: &[u8], fmt: IndexFormat) -> Result<Index> {
        let conn = load_bytes(plain)?;
        let mut idx = Index { conn, path: path.to_path_buf(), loaded_format: fmt, dirty: false, rotated: false };
        if has_table(&idx.conn, "records")? && !has_table(&idx.conn, "dossiers")? {
            idx.migrate_v1_schema()?;
            idx.dirty = true;
        } else if !has_table(&idx.conn, "dossiers")? {
            bail!("this file is not a Vault index");
        }
        idx.conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if idx.upgrade_schema()? {
            idx.dirty = true;
        }
        Ok(idx)
    }

    /// Schema 2 (original names) -> 3 (current names) -> 4 (file fingerprints).
    /// Returns true if anything changed.
    fn upgrade_schema(&mut self) -> Result<bool> {
        let has_sha3: bool = self.conn
            .prepare("SELECT 1 FROM pragma_table_info('vault_files') WHERE name = 'sha3'")?
            .exists([])?;
        if !has_sha3 {
            self.conn.execute_batch("ALTER TABLE vault_files ADD COLUMN sha3 TEXT;")?;
        }
        // Fingerprint of a converted file that is about to replace the old one
        // (two-step commit, so a crash in between is never mistaken for a swap).
        let has_next: bool = self.conn
            .prepare("SELECT 1 FROM pragma_table_info('vault_files') WHERE name = 'sha3_next'")?
            .exists([])?;
        if !has_next {
            self.conn.execute_batch("ALTER TABLE vault_files ADD COLUMN sha3_next TEXT;")?;
        }
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS access_log (id INTEGER PRIMARY KEY, at TEXT NOT NULL, action TEXT NOT NULL,
                                                    dossier TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '');")?;
        let v: i64 = self.conn
            .query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| r.get::<_, String>(0))
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(2);
        if v >= SCHEMA_VERSION {
            return Ok(false);
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute_batch(
            "UPDATE dossiers SET kind = 'loose' WHERE kind = 'losse bestanden';
             UPDATE dossiers SET name = substr(name, 1, length(name) - 18) || ' (loose files)'
                 WHERE name LIKE '% (losse bestanden)';
             DROP VIEW IF EXISTS overzicht;",
        )?;
        tx.execute_batch(SCHEMA)?;
        tx.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version', ?1)", [SCHEMA_VERSION.to_string()])?;
        tx.commit()?;
        Ok(true)
    }

    /// Converts the old tables (records/files/...) to the new layout.
    fn migrate_v1_schema(&mut self) -> Result<()> {
        let old = std::mem::replace(&mut self.conn, Connection::open_in_memory()?);
        let new = &self.conn;
        new.execute_batch(SCHEMA)?;
        let tx = new.unchecked_transaction()?;
        tx.execute("INSERT INTO meta(key,value) VALUES('schema_version', ?1)", [SCHEMA_VERSION.to_string()])?;
        tx.execute("INSERT INTO meta(key,value) VALUES('migrated_from', 'v1')", [])?;
        tx.execute("INSERT INTO meta(key,value) VALUES('migrated_at', ?1)", [now()])?;
        let mut st = old.prepare("SELECT id, mode, category, original_path, created_at, COALESCE(note,'') FROM records")?;
        let recs: Vec<(String, String, Option<String>, Option<String>, String, String)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, _mode, cat, opath, created, note) in recs {
            let opath = opath.unwrap_or_default();
            let parts: Vec<&str> = opath.split('/').filter(|s| !s.is_empty()).collect();
            // The old Linux index left the category empty; for Folder/Category/Person take it from the path.
            let category = cat.filter(|c| !c.trim().is_empty()).or_else(|| {
                if parts.len() >= 3 { Some(parts[parts.len() - 2].to_string()) } else { None }
            });
            let name = parts.last().map(|s| s.to_string()).unwrap_or_else(|| "(no name)".into());
            let cat_id = match &category {
                Some(c) => Some(category_id(&tx, c)?),
                None => None,
            };
            tx.execute(
                "INSERT INTO dossiers(id, category_id, name, source_path, kind, note, created_at, updated_at)
                 VALUES(?1, ?2, ?3, ?4, 'dossier', ?5, ?6, ?6)",
                params![id, cat_id, name, opath, note, created],
            )?;
        }
        let mut st = old.prepare("SELECT f.id, f.record_id, f.original_filename, r.created_at FROM files f JOIN records r ON r.id = f.record_id")?;
        let files: Vec<(String, String, String, String)> =
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
        for (tok, rid, name, created) in files {
            tx.execute(
                "INSERT OR IGNORE INTO vault_files(token, dossier_id, stored_path, format, created_at) VALUES(?1, ?2, ?3, 1, ?4)",
                params![tok, rid, name, created],
            )?;
        }
        if has_table(&old, "record_labels")? {
            let mut st = old.prepare("SELECT rl.record_id, l.name FROM record_labels rl JOIN labels l ON l.id = rl.label_id")?;
            let ls: Vec<(String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            for (rid, l) in ls {
                let lid = label_id(&tx, &l)?;
                tx.execute("INSERT OR IGNORE INTO dossier_labels(dossier_id, label_id) VALUES(?1, ?2)", params![rid, lid])?;
            }
        }
        if has_table(&old, "thumbnails")? {
            let mut st = old.prepare("SELECT record_id, image_blob FROM thumbnails")?;
            let ts: Vec<(String, Vec<u8>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            for (rid, b) in ts {
                tx.execute("INSERT OR IGNORE INTO thumbnails(dossier_id, jpeg) VALUES(?1, ?2)", params![rid, b])?;
            }
        }
        drop(st);
        // Recognise old 'loose files' dossiers: a dossier without category that
        // other dossiers live under (e.g. Practice/2021 with Practice/2021/Jan).
        let rows: Vec<(String, String, String)> = {
            let mut s = tx.prepare("SELECT id, name, source_path FROM dossiers WHERE category_id IS NULL")?;
            let v = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
            v
        };
        for (id, name, sp) in rows {
            let children: i64 = tx.query_row(
                "SELECT count(*) FROM dossiers WHERE id != ?1 AND substr(source_path, 1, length(?2) + 1) = ?2 || '/'",
                params![id, sp],
                |r| r.get(0),
            )?;
            if children > 0 {
                let is_cat: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM categories WHERE name = ?1)", [&name], |r| r.get(0))?;
                let cat_id = if is_cat { Some(category_id(&tx, &name)?) } else { None };
                tx.execute(
                    "UPDATE dossiers SET kind = 'loose', name = ?2, category_id = ?3 WHERE id = ?1",
                    params![id, format!("{name} (loose files)"), cat_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn serialize(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        // Remove free space so the file stays as small as possible.
        self.conn.execute_batch("PRAGMA optimize; PRAGMA page_size = 1024; VACUUM;")?;
        let data = self.conn.serialize(MAIN_DB)?;
        Ok(Zeroizing::new(data.to_vec()))
    }

    /// Saves encrypted (always v3, all three passwords together).
    /// Atomic: write a temp file next to the index, then rename. An existing
    /// index is kept as `.bak` first (and an old v1/v2 index once as
    /// `.v1-backup` / `.v2-backup`).
    /// Encrypts the current database and checks it can be opened again.
    fn encrypted_blob(&mut self, creds: &Creds, kdf: Kdf) -> Result<Vec<u8>> {
        let plain = self.serialize()?;
        let packed = Zeroizing::new(crate::pack::pack_bytes("index.sqlite", &plain)?);
        let mut payload = Zeroizing::new(Vec::with_capacity(packed.len() + 32));
        crypto3::write_path(&mut *payload, INDEX_REL_7Z)?;
        payload.extend_from_slice(&packed);
        let blob = crypto3::encrypt_bytes(&creds.index, kdf, &payload)?;
        // First check that we can open it again ourselves.
        let (check, _) = decrypt_index(&blob, creds, &[])?;
        if check.as_slice() != plain.as_slice() {
            bail!("index check after encrypting failed; nothing was saved");
        }
        Ok(blob)
    }

    /// Saves under NEW passwords without keeping the old file as a backup
    /// (used when changing passwords: nothing is left under the old ones).
    pub fn save_rekeyed(&mut self, new: &Creds, kdf: Kdf) -> Result<()> {
        check_passwords_distinct(&new.passwords())?;
        let next = self.generation() + 1;
        self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('generation', ?1)", [next.to_string()])?;
        let blob = self.encrypted_blob(new, kdf)?;
        atomic_write(&self.path, &blob)?;
        self.loaded_format = IndexFormat::V3;
        self.dirty = false;
        Ok(())
    }

    pub fn save(&mut self, creds: &Creds, kdf: Kdf) -> Result<()> {
        check_passwords_distinct(&creds.passwords())?;
        let next = self.generation() + 1;
        self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('generation', ?1)", [next.to_string()])?;
        let blob = self.encrypted_blob(creds, kdf)?;
        if self.path.exists() {
            // Backups are written as new files and renamed into place, so a link
            // planted under a backup name can never redirect the write.
            let current = fs::read(&self.path).context("could not read the current index for a backup")?;
            let tag = match self.loaded_format {
                IndexFormat::V1 => Some("v1-backup"),
                IndexFormat::V2 => Some("v2-backup"),
                _ => None,
            };
            if let Some(tag) = tag {
                let b = backup_name(&self.path, tag);
                if fs::symlink_metadata(&b).is_err() {
                    atomic_write(&b, &current).context("could not back up the old index")?;
                }
            }
            if !self.rotated {
                rotate_backups(&self.path, keep_backups());
                atomic_write(&backup_path(&self.path, 1), &current).context("could not back up the index")?;
                self.rotated = true;
            } else if fs::symlink_metadata(backup_path(&self.path, 1)).is_err() {
                // The backup went missing during the session: there is always at least one.
                atomic_write(&backup_path(&self.path, 1), &current).context("could not back up the index")?;
            }
        }
        atomic_write(&self.path, &blob)?;
        self.loaded_format = IndexFormat::V3;
        self.dirty = false;
        Ok(())
    }

    /// Save counter: goes up by one on every save. Vault remembers the highest
    /// value it has seen for each index (outside the vault folder), so an older
    /// copy put back by someone else is noticed.
    pub fn generation(&self) -> u64 {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = 'generation'", [], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    /// Recorded fingerprint of a vault file, if any.
    pub fn file_hash(&self, token: &str) -> Option<String> {
        self.conn.query_row("SELECT sha3 FROM vault_files WHERE token = ?1", [token], |r| r.get::<_, Option<String>>(0))
            .optional().ok().flatten().flatten()
    }

    /// Path recorded inside a vault file, as the index knows it.
    pub fn stored_path(&self, token: &str) -> Option<String> {
        self.conn.query_row("SELECT stored_path FROM vault_files WHERE token = ?1", [token], |r| r.get(0)).optional().ok().flatten()
    }

    /// A per-vault option stored (encrypted) in the index, e.g. "access_log".
    pub fn option(&self, key: &str) -> Option<String> {
        self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [format!("opt.{key}")], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn set_option(&mut self, key: &str, value: &str) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)", params![format!("opt.{key}"), value])?;
        self.dirty = true;
        Ok(())
    }

    pub fn access_log_on(&self) -> bool {
        self.option("access_log").as_deref() == Some("1")
    }

    /// Adds a line to the access log, if it is switched on for this vault.
    pub fn log(&mut self, action: &str, dossier: &str, detail: &str) {
        if self.access_log_on() {
            let _ = self.conn.execute("INSERT INTO access_log(at, action, dossier, detail) VALUES(?1, ?2, ?3, ?4)",
                                      params![now(), action, dossier, detail]);
            self.dirty = true;
        }
    }

    /// Newest first.
    pub fn access_log(&self, limit: usize) -> Result<Vec<(String, String, String, String)>> {
        let mut st = self.conn.prepare("SELECT at, action, dossier, detail FROM access_log ORDER BY id DESC LIMIT ?1")?;
        let v = st.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    pub fn clear_access_log(&mut self) -> Result<()> {
        self.conn.execute("DELETE FROM access_log", [])?;
        self.dirty = true;
        Ok(())
    }

    /// Retention period in years for this vault (0 = off).
    pub fn retention_years(&self) -> u32 {
        self.option("retention_years").and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    /// Dossiers not changed for longer than the retention period.
    pub fn past_retention(&self) -> Result<std::collections::HashSet<String>> {
        let y = self.retention_years();
        if y == 0 {
            return Ok(Default::default());
        }
        let n = now();
        let year: i64 = n[..4].parse().unwrap_or(0);
        let cutoff = format!("{:04}{}", year - y as i64, &n[4..]);
        let mut st = self.conn.prepare("SELECT id FROM dossiers WHERE updated_at < ?1")?;
        let v = st.query_map([cutoff], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// The fingerprint that is about to replace the recorded one (see sha3_next).
    pub fn pending_hash(&self, token: &str) -> Option<String> {
        self.conn.query_row("SELECT sha3_next FROM vault_files WHERE token = ?1", [token], |r| r.get::<_, Option<String>>(0))
            .optional().ok().flatten().flatten()
    }

    /// Step 1 of replacing a file under the same name: remember the new
    /// file's fingerprint next to the old one. Save the index before the swap.
    pub fn set_pending_hash(&mut self, token: &str, sha3: &str) -> Result<()> {
        let n = self.conn.execute("UPDATE vault_files SET sha3_next = ?2 WHERE token = ?1", params![token, sha3])?;
        if n > 0 {
            self.dirty = true;
        }
        Ok(())
    }

    /// Records the fingerprint of a file (and ends a pending replacement).
    pub fn set_file_hash(&mut self, token: &str, sha3: &str) -> Result<()> {
        let n = self.conn.execute("UPDATE vault_files SET sha3 = ?2, sha3_next = NULL WHERE token = ?1", params![token, sha3])?;
        if n > 0 {
            self.dirty = true;
        }
        Ok(())
    }

    // ------------------------------------------------------------ writing

    /// Finds a dossier by category + source path, or creates it.
    pub fn upsert_dossier(&mut self, category: Option<&str>, name: &str, source_path: &str, kind: &str) -> Result<String> {
        let cat_id = match category {
            Some(c) if !c.trim().is_empty() => Some(category_id(&self.conn, c.trim())?),
            _ => None,
        };
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM dossiers WHERE category_id IS ?1 AND source_path = ?2 LIMIT 1",
                params![cat_id, source_path],
                |r| r.get(0),
            )
            .optional()?;
        self.dirty = true;
        if let Some(id) = existing {
            self.conn.execute("UPDATE dossiers SET updated_at = ?2 WHERE id = ?1", params![id, now()])?;
            return Ok(id);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let t = now();
        self.conn.execute(
            "INSERT INTO dossiers(id, category_id, name, source_path, kind, note, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, '', ?6, ?6)",
            params![id, cat_id, name, source_path, kind, t],
        )?;
        Ok(id)
    }

    pub fn add_vault_file(&mut self, dossier: &str, token: &str, stored_path: &str, format: i64, contents: &[(String, u64)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let total: u64 = contents.iter().map(|c| c.1).sum();
        tx.execute(
            "INSERT OR REPLACE INTO vault_files(token, dossier_id, stored_path, format, file_count, total_bytes, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![token, dossier, stored_path, format, contents.len() as i64, total as i64, now()],
        )?;
        tx.execute("DELETE FROM contents WHERE token = ?1", [token])?;
        for (p, s) in contents {
            tx.execute("INSERT OR REPLACE INTO contents(token, path, size) VALUES(?1, ?2, ?3)", params![token, p, *s as i64])?;
        }
        tx.commit()?;
        self.dirty = true;
        Ok(())
    }

    /// Updates contents and format of an existing file (after inspecting/converting).
    pub fn update_file_info(&mut self, token: &str, format: i64, contents: &[(String, u64)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let total: u64 = contents.iter().map(|c| c.1).sum();
        tx.execute(
            "UPDATE vault_files SET format = ?2, file_count = ?3, total_bytes = ?4 WHERE token = ?1",
            params![token, format, contents.len() as i64, total as i64],
        )?;
        tx.execute("DELETE FROM contents WHERE token = ?1", [token])?;
        for (p, s) in contents {
            tx.execute("INSERT OR REPLACE INTO contents(token, path, size) VALUES(?1, ?2, ?3)", params![token, p, *s as i64])?;
        }
        tx.commit()?;
        self.dirty = true;
        Ok(())
    }

    pub fn set_note(&mut self, dossier: &str, note: &str) -> Result<()> {
        self.conn.execute("UPDATE dossiers SET note = ?2, updated_at = ?3 WHERE id = ?1", params![dossier, note, now()])?;
        self.dirty = true;
        Ok(())
    }

    pub fn set_labels(&mut self, dossier: &str, labels: &[String]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM dossier_labels WHERE dossier_id = ?1", [dossier])?;
        for l in labels.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
            let lid = label_id(&tx, l)?;
            tx.execute("INSERT OR IGNORE INTO dossier_labels(dossier_id, label_id) VALUES(?1, ?2)", params![dossier, lid])?;
        }
        tx.execute("DELETE FROM labels WHERE id NOT IN (SELECT label_id FROM dossier_labels)", [])?;
        tx.commit()?;
        self.dirty = true;
        Ok(())
    }

    pub fn set_category(&mut self, dossier: &str, category: Option<&str>) -> Result<()> {
        let cat_id = match category {
            Some(c) if !c.trim().is_empty() => Some(category_id(&self.conn, c.trim())?),
            _ => None,
        };
        self.conn.execute("UPDATE dossiers SET category_id = ?2, updated_at = ?3 WHERE id = ?1", params![dossier, cat_id, now()])?;
        self.conn.execute("DELETE FROM categories WHERE id NOT IN (SELECT category_id FROM dossiers WHERE category_id IS NOT NULL)", [])?;
        self.dirty = true;
        Ok(())
    }

    pub fn set_thumbnail(&mut self, dossier: &str, jpeg: &[u8]) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO thumbnails(dossier_id, jpeg) VALUES(?1, ?2)", params![dossier, jpeg])?;
        self.dirty = true;
        Ok(())
    }

    pub fn rename_dossier(&mut self, dossier: &str, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            bail!("name may not be empty");
        }
        self.conn.execute("UPDATE dossiers SET name = ?2, updated_at = ?3 WHERE id = ?1", params![dossier, name, now()])?;
        self.dirty = true;
        Ok(())
    }

    /// Creates an (empty) dossier by hand. Add files to it afterwards.
    pub fn new_dossier(&mut self, category: Option<&str>, name: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() {
            bail!("name may not be empty");
        }
        let path = match category.map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => format!("{c}/{name}"),
            None => name.to_string(),
        };
        let exists: bool = self.conn.query_row("SELECT EXISTS(SELECT 1 FROM dossiers WHERE source_path = ?1)", [&path], |r| r.get(0))?;
        if exists {
            bail!("a dossier with path {path} already exists");
        }
        self.upsert_dossier(category, name, &path, "dossier")
    }

    /// Removes a dossier from the index. The .vault files themselves stay
    /// (they then show up under Maintenance as "not in the index").
    pub fn delete_dossier(&mut self, dossier: &str) -> Result<Vec<String>> {
        let tokens: Vec<String> = {
            let mut st = self.conn.prepare("SELECT token FROM vault_files WHERE dossier_id = ?1")?;
            let v = st.query_map([dossier], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            v
        };
        self.conn.execute("DELETE FROM dossiers WHERE id = ?1", [dossier])?;
        self.cleanup()?;
        self.dirty = true;
        Ok(tokens)
    }

    /// Links one vault file to another dossier.
    pub fn move_file(&mut self, token: &str, to_dossier: &str) -> Result<()> {
        self.conn.execute("UPDATE vault_files SET dossier_id = ?2 WHERE token = ?1", params![token, to_dossier])?;
        self.conn.execute("UPDATE dossiers SET updated_at = ?2 WHERE id = ?1", params![to_dossier, now()])?;
        self.dirty = true;
        Ok(())
    }

    /// Removes one vault file from the index (the file itself stays).
    pub fn unlink_file(&mut self, token: &str) -> Result<()> {
        self.conn.execute("DELETE FROM vault_files WHERE token = ?1", [token])?;
        self.dirty = true;
        Ok(())
    }

    pub fn clear_thumbnails(&mut self) -> Result<usize> {
        let n = self.conn.execute("DELETE FROM thumbnails", [])?;
        self.dirty = true;
        Ok(n)
    }

    pub fn delete_thumbnail(&mut self, dossier: &str) -> Result<()> {
        self.conn.execute("DELETE FROM thumbnails WHERE dossier_id = ?1", [dossier])?;
        self.dirty = true;
        Ok(())
    }

    fn cleanup(&self) -> Result<()> {
        self.conn.execute("DELETE FROM labels WHERE id NOT IN (SELECT label_id FROM dossier_labels)", [])?;
        self.conn.execute("DELETE FROM categories WHERE id NOT IN (SELECT category_id FROM dossiers WHERE category_id IS NOT NULL)", [])?;
        Ok(())
    }

    /// Size of the unencrypted database after cleanup, in bytes.
    pub fn plain_size(&self) -> Result<usize> {
        let n: i64 = self.conn.query_row(
            "SELECT (p.page_count - f.freelist_count) * s.page_size FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() s",
            [], |r| r.get(0))?;
        Ok(n.max(0) as usize)
    }

    pub fn thumb_stats(&self) -> Result<(i64, i64)> {
        Ok(self.conn.query_row("SELECT count(*), COALESCE(sum(length(jpeg)),0) FROM thumbnails", [], |r| Ok((r.get(0)?, r.get(1)?)))?)
    }

    // ------------------------------------------------------------ reading

    pub fn categories(&self) -> Result<Vec<(Option<String>, i64)>> {
        let mut st = self.conn.prepare(
            "SELECT c.name, count(d.id) FROM dossiers d LEFT JOIN categories c ON c.id = d.category_id
             GROUP BY c.name ORDER BY c.name IS NULL, c.name COLLATE NOCASE",
        )?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    pub fn dossiers(&self) -> Result<Vec<Dossier>> {
        let mut st = self.conn.prepare(
            "SELECT d.id, c.name, d.name, d.source_path, d.kind, d.note, d.created_at, d.updated_at,
                    EXISTS(SELECT 1 FROM thumbnails t WHERE t.dossier_id = d.id)
             FROM dossiers d LEFT JOIN categories c ON c.id = d.category_id
             ORDER BY c.name IS NULL, c.name COLLATE NOCASE, d.kind = 'loose', d.name COLLATE NOCASE",
        )?;
        let mut v: Vec<Dossier> = st
            .query_map([], |r| {
                Ok(Dossier {
                    id: r.get(0)?,
                    category: r.get(1)?,
                    name: r.get(2)?,
                    source_path: r.get(3)?,
                    kind: r.get(4)?,
                    note: r.get(5)?,
                    created_at: r.get(6)?,
                    updated_at: r.get(7)?,
                    has_thumb: r.get(8)?,
                    ..Default::default()
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut lst = self.conn.prepare(
            "SELECT l.name FROM dossier_labels dl JOIN labels l ON l.id = dl.label_id WHERE dl.dossier_id = ?1 ORDER BY l.name",
        )?;
        let mut fst = self.conn.prepare(
            "SELECT token, stored_path, format, file_count, total_bytes, created_at FROM vault_files
             WHERE dossier_id = ?1 ORDER BY created_at",
        )?;
        for d in &mut v {
            d.labels = lst.query_map([&d.id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            d.files = fst
                .query_map([&d.id], |r| {
                    Ok(VaultFile {
                        token: r.get(0)?,
                        stored_path: r.get(1)?,
                        format: r.get(2)?,
                        file_count: r.get(3)?,
                        total_bytes: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
        }
        Ok(v)
    }

    pub fn contents(&self, token: &str) -> Result<Vec<(String, i64)>> {
        let mut st = self.conn.prepare("SELECT path, size FROM contents WHERE token = ?1 ORDER BY path")?;
        let v = st.query_map([token], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    pub fn thumbnail(&self, dossier: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.conn.query_row("SELECT jpeg FROM thumbnails WHERE dossier_id = ?1", [dossier], |r| r.get(0)).optional()?)
    }

    pub fn known_tokens(&self) -> Result<std::collections::HashSet<String>> {
        let mut st = self.conn.prepare("SELECT token FROM vault_files")?;
        let v = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

}

fn category_id(c: &Connection, name: &str) -> Result<i64> {
    c.execute("INSERT OR IGNORE INTO categories(name) VALUES(?1)", [name])?;
    Ok(c.query_row("SELECT id FROM categories WHERE name = ?1", [name], |r| r.get(0))?)
}

fn label_id(c: &Connection, name: &str) -> Result<i64> {
    c.execute("INSERT OR IGNORE INTO labels(name) VALUES(?1)", [name])?;
    Ok(c.query_row("SELECT id FROM labels WHERE name = ?1", [name], |r| r.get(0))?)
}

pub fn check_passwords_distinct(pw: &Passwords) -> Result<()> {
    if pw.pw1.is_empty() || pw.pw2.is_empty() || pw.pw3.is_empty() {
        bail!("all three passwords are needed for the index");
    }
    if pw.pw1 == pw.pw2 || pw.pw1 == pw.pw3 || pw.pw2 == pw.pw3 {
        bail!("the three passwords must all be different");
    }
    Ok(())
}

/// Decrypts an index file of any version.
pub fn decrypt_index(blob: &[u8], creds: &Creds, v1_kdfs: &[Kdf]) -> Result<(Zeroizing<Vec<u8>>, IndexFormat)> {
    if let Some(info) = crypto3::info(blob) {
        if info.kind != crypto3::KIND_INDEX {
            bail!("this is a .vault file, not an index");
        }
        let payload = crypto3::decrypt_bytes(&creds.index, blob)
            .map_err(|_| anyhow!("index: one of the three passwords is wrong (or the file is damaged)"))?;
        let mut r = &payload[..];
        let rel = crypto3::read_path(&mut r)?;
        if rel != INDEX_REL_7Z {
            bail!("this is not an index");
        }
        return Ok((Zeroizing::new(crate::pack::unpack_single(r)?), IndexFormat::V3));
    }
    let pw = creds.passwords();
    if let Some(info) = crypto::v2_info(blob) {
        if info.kind != crypto::KIND_INDEX {
            bail!("this is a .vault file, not an index");
        }
        let inner = crypto::cascade_decrypt(pw.pw3, blob, Kdf::STANDARD)
            .map_err(|_| anyhow!("index: password 3 is wrong (or the file is damaged)"))?;
        let (rel, plain) = crypto::decrypt_container(&inner, pw.pw1, pw.pw2, Kdf::STANDARD)
            .map_err(|_| anyhow!("index: password 1 or 2 is wrong"))?;
        return match rel.as_str() {
            INDEX_REL => Ok((plain, IndexFormat::V2)),
            INDEX_REL_7Z => Ok((Zeroizing::new(crate::pack::unpack_single(&plain)?), IndexFormat::V2)),
            _ => bail!("this is not an index"),
        };
    }
    let mut last = anyhow!("index: password 3 is wrong (or the file is damaged)");
    for k in v1_kdfs {
        match crypto::cascade_decrypt(pw.pw3, blob, *k) {
            Ok(p) => return Ok((p, IndexFormat::V1)),
            Err(e) => last = e.context("index: password 3 is wrong (or the file is damaged)"),
        }
    }
    Err(last)
}

/// Re-encrypts an index file (for example a backup) from old to new
/// passwords, in place (atomic). Its contents and save counter stay the same.
pub fn reencrypt_file(path: &Path, old: &Creds, new: &Creds, kdf: Kdf) -> Result<()> {
    let mut ix = Index::open(path, old, &[])?;
    let blob = ix.encrypted_blob(new, kdf)?;
    atomic_write(path, &blob)
}

/// Shifts `bak` -> `bak2` -> ... so a new `bak` can be written, keeping at
/// most `keep` backups. Renames never follow links; extra old ones are removed.
fn rotate_backups(index: &Path, keep: usize) {
    for k in (keep..=MAX_BACKUPS + 1).rev() {
        let p = backup_path(index, k);
        if fs::symlink_metadata(&p).map(|m| m.is_file() || m.file_type().is_symlink()).unwrap_or(false) {
            let _ = fs::remove_file(&p);
        }
    }
    for k in (1..keep).rev() {
        let from = backup_path(index, k);
        if fs::symlink_metadata(&from).is_ok() {
            let _ = fs::rename(&from, backup_path(index, k + 1));
        }
    }
}

fn backup_name(p: &Path, tag: &str) -> PathBuf {
    let n = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "index".into());
    p.with_file_name(format!("{n}.{tag}"))
}

/// Writes to `.<name>.tmp-<random>` first, then renames. A crash halfway
/// always leaves a complete file behind.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
        uuid::Uuid::new_v4().simple()
    ));
    {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)
            .with_context(|| format!("cannot write in {}", dir.display()))?;
        // On failure (for example a full disk) leave no half-written file behind.
        if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}
