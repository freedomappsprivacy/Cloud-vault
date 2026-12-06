//! Android bridge: the same Vault core as the desktop program, called from the
//! Kotlin app through JNI. One open vault at a time, kept in `SESSION`.
//!
//! Passwords arrive as byte arrays that the Kotlin side wipes right after the
//! call; the copies made here are wiped too.

use anyhow::{anyhow, bail, Result};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring};
use jni::JNIEnv;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use vault::crypto::Kdf;
use vault::index::Index;
use vault::keys::{Creds, Shared};
use vault::ops;
use vault::pack::Depth;
use vault::scratch::TempCfg;
use zeroize::Zeroize;

#[global_allocator]
static ALLOC: vault::secure::ZeroOnFree = vault::secure::ZeroOnFree;

struct Session {
    dir: PathBuf,
    creds: Shared,
    index: Option<Index>,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

fn set_err(e: &anyhow::Error) {
    *LAST_ERROR.lock().unwrap() = format!("{e:#}");
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(|s| s.into()).unwrap_or_default()
}

fn out_str(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn out_bytes(env: &mut JNIEnv, b: &[u8]) -> jbyteArray {
    env.byte_array_from_slice(b).map(|a| a.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn bytes(env: &mut JNIEnv, a: &JByteArray) -> Vec<u8> {
    env.convert_byte_array(a).unwrap_or_default()
}

/// Runs `f`; on error remembers the message and returns `fallback`.
fn guard<T>(fallback: T, f: impl FnOnce() -> Result<T>) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            set_err(&e);
            fallback
        }
        Err(_) => {
            *LAST_ERROR.lock().unwrap() = "internal error".into();
            fallback
        }
    }
}

fn with_session<T>(f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
    let mut g = SESSION.lock().unwrap();
    let s = g.as_mut().ok_or_else(|| anyhow!("the vault is locked"))?;
    f(s)
}

fn index_path(dir: &Path) -> PathBuf {
    ops::find_index(dir).unwrap_or_else(|| dir.join("index.db"))
}

#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_lastError(mut env: JNIEnv, _: JClass) -> jstring {
    let e = LAST_ERROR.lock().unwrap().clone();
    out_str(&mut env, &e)
}

/// Opens (or, with `create`, starts) a vault. Returns true on success.
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_open(
    mut env: JNIEnv, _: JClass, dir: JString, p1: JByteArray, p2: JByteArray, p3: JByteArray, create: jboolean,
) -> jboolean {
    let dir = PathBuf::from(jstr(&mut env, &dir));
    let (mut a, mut b, mut c) = (bytes(&mut env, &p1), bytes(&mut env, &p2), bytes(&mut env, &p3));
    let creds = Creds::new(&a, &b, &c);
    a.zeroize();
    b.zeroize();
    c.zeroize();
    let ok = guard(false, || {
        let ixp = index_path(&dir);
        let index = if ixp.is_file() {
            Some(Index::open(&ixp, &creds, &[])?)
        } else if create != 0 {
            ops::check_new_passwords(&creds.passwords(), true)?;
            vault::pack::mkdirs_private(&dir)?;
            let mut ix = Index::create(&ixp)?;
            ix.save(&creds, Kdf::STANDARD)?;
            Some(ix)
        } else {
            // No index: files can still be restored with passwords 1 and 2.
            ops::probe_passwords(&dir, &creds, &[])?;
            None
        };
        *SESSION.lock().unwrap() = Some(Session { dir, creds, index });
        Ok(true)
    });
    ok as jboolean
}

#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_lock(_: JNIEnv, _: JClass) {
    let mut g = SESSION.lock().unwrap();
    if let Some(s) = g.as_mut() {
        if let Some(ix) = s.index.as_mut() {
            if ix.dirty {
                let _ = ix.save(&s.creds, Kdf::STANDARD);
            }
        }
    }
    *g = None;
}

/// All dossiers as JSON.
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_dossiers(mut env: JNIEnv, _: JClass) -> jstring {
    let s = guard(String::new(), || {
        with_session(|s| {
            let Some(ix) = s.index.as_ref() else {
                // Without index: one entry per vault file.
                let files = ops::list_vaults(&s.dir)?;
                let v: Vec<_> = files.iter().map(|f| {
                    let t = f.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                    json!({"id": t, "name": t, "category": null, "note": "", "labels": [], "thumb": false,
                           "files": [{"token": t, "count": null, "bytes": std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)}]})
                }).collect();
                return Ok(serde_json::to_string(&v)?);
            };
            let v: Vec<_> = ix.dossiers()?.into_iter().map(|d| {
                let files: Vec<_> = d.files.iter().map(|f| json!({"token": f.token, "count": f.file_count, "bytes": f.total_bytes})).collect();
                json!({"id": d.id, "name": d.name, "category": d.category, "note": d.note, "labels": d.labels,
                       "thumb": d.has_thumb, "updated": d.updated_at, "files": files})
            }).collect();
            Ok(serde_json::to_string(&v)?)
        })
    });
    out_str(&mut env, &s)
}

#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_thumbnail(mut env: JNIEnv, _: JClass, id: JString) -> jbyteArray {
    let id = jstr(&mut env, &id);
    let b = guard(None, || with_session(|s| Ok(s.index.as_ref().and_then(|ix| ix.thumbnail(&id).ok().flatten()))));
    match b {
        Some(b) => out_bytes(&mut env, &b),
        None => std::ptr::null_mut(),
    }
}

/// Files inside one vault file, as JSON [[path, size], ...]. Uses the index
/// when it knows them, otherwise opens the vault file.
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_contents(mut env: JNIEnv, _: JClass, token: JString) -> jstring {
    let token = jstr(&mut env, &token);
    let s = guard(String::new(), || {
        with_session(|s| {
            if let Some(ix) = s.index.as_ref() {
                let c = ix.contents(&token)?;
                if !c.is_empty() {
                    return Ok(serde_json::to_string(&c)?);
                }
            }
            let mut o = ops::open_vault(&ops::vault_path(&s.dir, &token), &s.creds, &[], &TempCfg::memory())?;
            let c = vault::pack::list(&mut o.archive)?;
            Ok(serde_json::to_string(&c)?)
        })
    });
    out_str(&mut env, &s)
}

/// One file from a vault file, into memory (for viewing), at most `max` bytes.
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_extract(
    mut env: JNIEnv, _: JClass, token: JString, entry: JString, max: jlong,
) -> jbyteArray {
    let (token, entry) = (jstr(&mut env, &token), jstr(&mut env, &entry));
    let b = guard(None, || {
        with_session(|s| {
            let mut out = Vec::new();
            ops::extract_one(&ops::vault_path(&s.dir, &token), &entry, &s.creds, &[], &TempCfg::memory(), &mut out, max as u64)?;
            if let Some(ix) = s.index.as_mut() {
                ix.log("view", "", &entry);
            }
            Ok(Some(out))
        })
    });
    match b {
        Some(mut v) => {
            let r = out_bytes(&mut env, &v);
            v.zeroize();
            r
        }
        None => std::ptr::null_mut(),
    }
}

/// One file from a vault file, straight to a file (for opening in another app).
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_extractTo(
    mut env: JNIEnv, _: JClass, token: JString, entry: JString, dest: JString,
) -> jboolean {
    let (token, entry, dest) = (jstr(&mut env, &token), jstr(&mut env, &entry), jstr(&mut env, &dest));
    guard(false, || {
        with_session(|s| {
            let mut f = std::fs::File::create(&dest)?;
            ops::extract_one(&ops::vault_path(&s.dir, &token), &entry, &s.creds, &[], &TempCfg::memory(), &mut f, u64::MAX)?;
            Ok(true)
        })
    }) as jboolean
}

/// Restores the given vault files (JSON list of tokens) into `dest`.
/// Returns a short report.
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_restore(mut env: JNIEnv, _: JClass, tokens: JString, dest: JString) -> jstring {
    let (tokens, dest) = (jstr(&mut env, &tokens), PathBuf::from(jstr(&mut env, &dest)));
    let s = guard(String::new(), || {
        let toks: Vec<String> = serde_json::from_str(&tokens)?;
        with_session(|s| {
            let files: Vec<PathBuf> = toks.iter().map(|t| ops::vault_path(&s.dir, t)).collect();
            let rep = ops::decrypt_files(&files, &dest, &s.creds, &[], s.index.as_mut(), &TempCfg::memory(), None, &mut |_, _, _| {})?;
            if let Some(ix) = s.index.as_mut() {
                ix.log("restore", "", &format!("{} file(s) to {}", rep.restored.len(), dest.display()));
                if ix.dirty {
                    let _ = ix.save(&s.creds, Kdf::STANDARD);
                }
            }
            let mut msg = format!("{} file(s) restored to {}", rep.restored.len(), dest.display());
            for f in rep.failed.iter().chain(rep.notes.iter()) {
                msg.push('\n');
                msg.push_str(f);
            }
            Ok(msg)
        })
    });
    out_str(&mut env, &s)
}

/// Encrypts a folder into the open vault. `mode`: 1 = the folder is one
/// dossier, 2 = every subfolder is a dossier, 3 = subfolders are categories.
#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_encrypt(mut env: JNIEnv, _: JClass, src: JString, mode: jint) -> jstring {
    let src = PathBuf::from(jstr(&mut env, &src));
    let s = guard(String::new(), || {
        with_session(|s| {
            if s.index.is_none() {
                bail!("open the vault with all three passwords to add files");
            }
            let opt = ops::EncryptOptions {
                depth: match mode { 2 => Depth::Sub, 3 => Depth::CategoryPerson, _ => Depth::Whole },
                kdf: Kdf::STANDARD,
                category_override: None,
                labels: vec![],
                note: String::new(),
                thumbs: vault::thumbs::ThumbCfg { px: 160, quality: 70 },
                temp: TempCfg::memory(),
                cancel: None,
            };
            let rep = ops::encrypt_tree(&src, &s.dir, s.index.as_mut(), &s.creds, &opt, &mut |_, _, _| {})?;
            if let Some(ix) = s.index.as_mut() {
                ix.save(&s.creds, Kdf::STANDARD)?;
            }
            let mut msg = format!("{} vault file(s) written", rep.written.len());
            for f in rep.failed.iter().chain(rep.skipped.iter()) {
                msg.push('\n');
                msg.push_str(f);
            }
            Ok(msg)
        })
    });
    out_str(&mut env, &s)
}

#[no_mangle]
pub extern "system" fn Java_org_freedomapps_cloudvault_Native_version(mut env: JNIEnv, _: JClass) -> jstring {
    out_str(&mut env, env!("CARGO_PKG_VERSION"))
}
