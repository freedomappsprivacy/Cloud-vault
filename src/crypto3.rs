//! Format v3: one key from ALL passwords, streamed in 1 MiB chunks.
//!
//! Why v3:
//! * v1/v2 check each password with its own tag, so an attacker can guess
//!   them one at a time (cost adds up). v3 feeds all passwords into one
//!   Argon2id call, so every guess must get all of them right at once
//!   (cost multiplies).
//! * The original file name only becomes visible with the full key.
//! * Passwords are Unicode-normalised (NFC), so "é" typed on Android and on
//!   Linux gives the same key.
//! * Chunked streaming: big dossiers never need to fit in memory.
//! * The master key is cached per (salt, settings) for the session, so a
//!   batch of files costs one Argon2 run instead of four per file.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//! header  "VLT3" | 3 | kind | mem_kib u32 | iters u32 | lanes u32
//!         | master_salt[32] | file_salt[32]                       = 82 bytes
//! chunk*  ct (plain + 16) | hmac[64]
//! ```
//!
//! Keys: master = Argon2id(secret, master_salt); per file
//! HKDF-SHA3-256(salt = file_salt, ikm = master, info = label) gives
//! AES-256, XChaCha20, Serpent-256 and HMAC keys.
//!
//! Per chunk i (last = 1 on the final chunk, 0 otherwise):
//! `aad = header | i u64 | last u8`,
//! `ct = Serpent-CTR(XChaCha20(AES-256-GCM(plain, aad)))`,
//! `tag = HMAC-SHA3-512(aad | ct)`. Each chunk is checked before any of its
//! plaintext is released; reordering, cutting off or editing is detected.

use crate::crypto::{argon2id, random, Kdf, WRONG};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::XChaCha20;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha3::{Digest, Sha3_256, Sha3_512};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8; 4] = b"VLT3";
pub const VERSION: u8 = 3;
pub const KIND_FILE: u8 = b'F';
pub const KIND_INDEX: u8 = b'I';
pub const CHUNK: usize = 1 << 20;
pub const HEADER: usize = 4 + 1 + 1 + 12 + 32 + 32;
const OVERHEAD: usize = 16 + 64;

type HmacSha3 = Hmac<Sha3_512>;

fn nfc(pw: &[u8]) -> Zeroizing<Vec<u8>> {
    // Unicode normalisation branches on the characters of the password (found
    // with Valgrind in the third audit). Plain ASCII never changes under NFC, so
    // check for non-ASCII bytes without branching and skip it then. The only
    // thing that can leak is this one bit: "contains a non-ASCII character".
    let high = pw.iter().fold(0u8, |a, &b| a | b) & 0x80;
    if std::hint::black_box(high) == 0 {
        return Zeroizing::new(pw.to_vec());
    }
    match std::str::from_utf8(pw) {
        Ok(s) => Zeroizing::new(s.nfc().collect::<String>().into_bytes()),
        Err(_) => Zeroizing::new(pw.to_vec()),
    }
}

/// Holds the combined secret for one purpose (files or index) and caches
/// master keys for this session. Dropped (and wiped) when the vault locks.
pub struct Keyring {
    kind: u8,
    secret: Zeroizing<Vec<u8>>,
    cache: Mutex<HashMap<(Kdf, [u8; 32]), Zeroizing<[u8; 32]>>>,
    current: Mutex<HashMap<Kdf, [u8; 32]>>,
}

impl Keyring {
    /// Files: password 1 + 2. Index: password 1 + 2 + 3.
    pub fn new(kind: u8, passwords: &[&[u8]]) -> Keyring {
        let mut s = Zeroizing::new(Vec::with_capacity(64));
        s.extend_from_slice(b"vault-v3/secret");
        s.push(kind);
        s.push(passwords.len() as u8);
        for p in passwords {
            let n = nfc(p);
            s.extend_from_slice(&(n.len() as u32).to_be_bytes());
            s.extend_from_slice(&n);
        }
        Keyring { kind, secret: s, cache: Mutex::new(HashMap::new()), current: Mutex::new(HashMap::new()) }
    }

    pub fn kind(&self) -> u8 {
        self.kind
    }

    /// Master key for an existing file (cached).
    fn master(&self, salt: &[u8; 32], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>> {
        if let Some(k) = self.cache.lock().unwrap().get(&(kdf, *salt)) {
            return Ok(k.clone());
        }
        kdf.check()?;
        let k = argon2id(&self.secret, salt, kdf)?;
        self.cache.lock().unwrap().insert((kdf, *salt), k.clone());
        Ok(k)
    }

    /// Lets new files reuse this master salt (no extra Argon2 run). Only
    /// called for our own new salt, or after a file has PASSED the check, so a
    /// file planted in the vault folder cannot choose the salt of new files.
    fn adopt(&self, salt: &[u8; 32], kdf: Kdf) {
        self.current.lock().unwrap().entry(kdf).or_insert(*salt);
    }

    /// Master salt + key for writing a new file.
    fn for_writing(&self, kdf: Kdf) -> Result<([u8; 32], Zeroizing<[u8; 32]>)> {
        let cur = self.current.lock().unwrap().get(&kdf).copied();
        let salt = match cur {
            Some(s) => s,
            None => random(),
        };
        let k = self.master(&salt, kdf)?;
        self.adopt(&salt, kdf);
        Ok((salt, k))
    }

    /// True if a file with these settings can be opened without a new Argon2 run.
    pub fn is_warm(&self, kdf: Kdf) -> bool {
        self.current.lock().unwrap().contains_key(&kdf)
    }
}

struct FileKeys {
    aes: Aes256Gcm,
    xchacha: Zeroizing<[u8; 32]>,
    serpent: crate::serpent::Serpent,
    mac: Zeroizing<[u8; 64]>,
}

fn file_keys(master: &[u8; 32], file_salt: &[u8]) -> FileKeys {
    let h = Hkdf::<Sha3_256>::new(Some(file_salt), master);
    let mut aes = Zeroizing::new([0u8; 32]);
    let mut xchacha = Zeroizing::new([0u8; 32]);
    let mut serpent = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 64]);
    h.expand(b"vault-v3/aes256gcm", aes.as_mut()).unwrap();
    h.expand(b"vault-v3/xchacha20", xchacha.as_mut()).unwrap();
    h.expand(b"vault-v3/serpent256", serpent.as_mut()).unwrap();
    h.expand(b"vault-v3/hmac-sha3-512", mac.as_mut()).unwrap();
    FileKeys { aes: Aes256Gcm::new(aes.as_ref().into()), xchacha, serpent: crate::serpent::Serpent::new(serpent.as_ref()), mac }
}

impl FileKeys {
    fn stream(&self, idx: u64, data: &mut [u8]) {
        let mut xn = [0u8; 24];
        xn[16..].copy_from_slice(&idx.to_be_bytes());
        XChaCha20::new(self.xchacha.as_ref().into(), (&xn).into()).apply_keystream(data);
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&idx.to_be_bytes());
        self.serpent.ctr_xor(&iv, data);
    }

    fn tag(&self, aad: &[u8], ct: &[u8]) -> [u8; 64] {
        let mut m = <HmacSha3 as Mac>::new_from_slice(self.mac.as_ref()).expect("hmac");
        m.update(aad);
        m.update(ct);
        m.finalize().into_bytes().into()
    }
}

impl FileKeys {
    /// Encrypts one chunk: ciphertext + GCM tag + HMAC.
    fn seal_chunk(&self, header: &[u8], idx: u64, plain: &[u8], last: bool) -> io::Result<Zeroizing<Vec<u8>>> {
        let a = aad(header, idx, last);
        let mut chunk = Zeroizing::new(Vec::with_capacity(plain.len() + OVERHEAD));
        chunk.extend_from_slice(plain);
        let tag = self.aes.encrypt_in_place_detached(Nonce::from_slice(&gcm_nonce(idx)), &a, &mut *chunk)
            .map_err(|_| io::Error::other("AES-GCM error"))?;
        chunk.extend_from_slice(&tag);
        self.stream(idx, &mut chunk);
        let mac = self.tag(&a, &chunk);
        chunk.extend_from_slice(&mac);
        Ok(chunk)
    }

    /// Checks and decrypts one chunk in place; returns its plaintext length.
    fn open_chunk(&self, header: &[u8], idx: u64, last: bool, chunk: &mut [u8]) -> Result<usize> {
        let n = chunk.len();
        if n < OVERHEAD {
            bail!("file is cut off or damaged");
        }
        let a = aad(header, idx, last);
        let (ct, tag) = chunk.split_at_mut(n - 64);
        if !bool::from(self.tag(&a, ct).ct_eq(tag)) {
            bail!(WRONG);
        }
        self.stream(idx, ct);
        let (body, gtag) = ct.split_at_mut(ct.len() - 16);
        self.aes.decrypt_in_place_detached(Nonce::from_slice(&gcm_nonce(idx)), &a, body, (&*gtag).into())
            .map_err(|_| anyhow!(WRONG))?;
        if !last && body.len() != CHUNK {
            bail!("file is damaged (bad chunk size)");
        }
        Ok(body.len())
    }
}

/// How many chunks are processed at the same time (one per CPU core, at
/// most 16; `VAULT_THREADS` overrides it). Memory: about 2 MiB per chunk.
pub fn threads() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("VAULT_THREADS").ok().and_then(|v| v.parse().ok())
            .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
            .clamp(1, 16)
    })
}

/// Runs `f` on every item, spread over [`threads`] threads, keeping order.
fn par_map<T: Send, R: Send>(items: Vec<T>, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    let n = threads().min(items.len());
    if n <= 1 {
        return items.into_iter().map(f).collect();
    }
    let per = items.len().div_ceil(n);
    let mut groups: Vec<Vec<T>> = Vec::with_capacity(n);
    let mut it = items.into_iter();
    loop {
        let g: Vec<T> = it.by_ref().take(per).collect();
        if g.is_empty() {
            break;
        }
        groups.push(g);
    }
    let f = &f;
    std::thread::scope(|sc| {
        let hs: Vec<_> = groups.into_iter().map(|g| sc.spawn(move || g.into_iter().map(f).collect::<Vec<R>>())).collect();
        hs.into_iter().flat_map(|h| h.join().expect("worker thread")).collect()
    })
}

fn aad(header: &[u8], idx: u64, last: bool) -> Vec<u8> {
    let mut a = Vec::with_capacity(HEADER + 9);
    a.extend_from_slice(header);
    a.extend_from_slice(&idx.to_be_bytes());
    a.push(last as u8);
    a
}

fn gcm_nonce(idx: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&idx.to_be_bytes());
    n
}

/// Header info without needing a password.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub kind: u8,
    pub kdf: Kdf,
}

pub fn info(header: &[u8]) -> Option<Info> {
    if header.len() < HEADER || &header[..4] != MAGIC || header[4] != VERSION {
        return None;
    }
    let u = |i: usize| u32::from_be_bytes(header[i..i + 4].try_into().unwrap());
    Some(Info { kind: header[5], kdf: Kdf { mem_kib: u(6), iters: u(10), lanes: u(14) } })
}

// ------------------------------------------------------------------ writer

/// Hash of a plaintext stream as used for checking after writing:
/// SHA3-256 over the SHA3-256 digests of each 1 MiB chunk, in order. Hashing
/// per chunk lets the chunks be hashed on several cores at once, and lets the
/// writer keep chunk 0 open until the end (for the 7z start header).
#[derive(Default)]
pub struct PlainHash {
    cur: Sha3_256,
    n: usize,
    digests: Vec<[u8; 32]>,
}

impl PlainHash {
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let k = data.len().min(CHUNK - self.n);
            self.cur.update(&data[..k]);
            self.n += k;
            data = &data[k..];
            if self.n == CHUNK {
                self.digests.push(std::mem::take(&mut self.cur).finalize().into());
                self.n = 0;
            }
        }
    }
    pub fn finalize(mut self) -> [u8; 32] {
        if self.n > 0 || self.digests.is_empty() {
            self.digests.push(self.cur.finalize().into());
        }
        combine(&self.digests)
    }
}

fn combine(digests: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for d in digests {
        h.update(d);
    }
    h.finalize().into()
}

impl Write for PlainHash {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encrypts everything written to it. Call `finish` at the end; it returns
/// the inner writer and the [`PlainHash`] of all plaintext (for verification).
pub struct Writer<W: Write> {
    out: W,
    keys: FileKeys,
    header: [u8; HEADER],
    buf: Zeroizing<Vec<u8>>,
    idx: u64,
    digests: Vec<[u8; 32]>,
    defer: bool,
    head: Option<Zeroizing<Vec<u8>>>,
    /// Full chunks waiting to be encrypted together on several cores.
    pending: Vec<(u64, Zeroizing<Vec<u8>>)>,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W, ring: &Keyring, kdf: Kdf) -> Result<Writer<W>> {
        kdf.check()?;
        let (msalt, master) = ring.for_writing(kdf)?;
        Self::with_keys(out, ring.kind, kdf, msalt, &master, random())
    }

    fn with_keys(mut out: W, kind: u8, kdf: Kdf, msalt: [u8; 32], master: &[u8; 32], fsalt: [u8; 32]) -> Result<Writer<W>> {
        let mut header = [0u8; HEADER];
        header[..4].copy_from_slice(MAGIC);
        header[4] = VERSION;
        header[5] = kind;
        header[6..10].copy_from_slice(&kdf.mem_kib.to_be_bytes());
        header[10..14].copy_from_slice(&kdf.iters.to_be_bytes());
        header[14..18].copy_from_slice(&kdf.lanes.to_be_bytes());
        header[18..50].copy_from_slice(&msalt);
        header[50..82].copy_from_slice(&fsalt);
        out.write_all(&header)?;
        Ok(Writer { out, keys: file_keys(master, &fsalt), header, buf: Zeroizing::new(Vec::with_capacity(CHUNK + OVERHEAD)),
                    idx: 0, digests: Vec::new(), defer: false, head: None, pending: Vec::new() })
    }

    /// Keep the first chunk open until `finish_patched`, so bytes in it can
    /// still be changed with [`Writer::patch`]. Its place in the output is
    /// reserved with zeros and filled in at the end (needs a seekable output).
    pub fn defer_first_chunk(&mut self) {
        self.defer = true;
    }

    /// Overwrites already written plaintext inside the first chunk.
    pub fn patch(&mut self, offset: usize, data: &[u8]) -> io::Result<()> {
        let end = offset.checked_add(data.len()).filter(|&e| e <= CHUNK)
            .ok_or_else(|| io::Error::other("patch outside the first chunk"))?;
        let target: &mut Vec<u8> = match (&mut self.head, self.idx) {
            (Some(h), _) => h,
            (None, 0) => &mut self.buf,
            _ => return Err(io::Error::other("first chunk already sealed")),
        };
        if end > target.len() {
            return Err(io::Error::other("patch beyond written data"));
        }
        target[offset..end].copy_from_slice(data);
        Ok(())
    }

    /// Encrypts and writes all pending full chunks, on several cores.
    fn flush_pending(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(&mut self.pending);
        let (keys, header) = (&self.keys, &self.header);
        let done = par_map(batch, |(i, plain)| {
            let d: [u8; 32] = Sha3_256::digest(&plain[..]).into();
            keys.seal_chunk(header, i, &plain, false).map(|c| (i, d, c))
        });
        for r in done {
            let (i, d, c) = r?;
            self.digests[i as usize] = d;
            self.out.write_all(&c)?;
        }
        Ok(())
    }

    fn seal(&mut self, len: usize, last: bool) -> io::Result<()> {
        let idx = self.idx;
        self.digests.push([0; 32]);
        self.idx += 1;
        if idx == 0 && self.defer && !last {
            // Keep chunk 0 for later; reserve its exact place in the output.
            let mut h = Zeroizing::new(Vec::with_capacity(CHUNK));
            h.extend_from_slice(&self.buf[..len]);
            self.buf.drain(..len);
            self.head = Some(h);
            self.out.write_all(&vec![0u8; CHUNK + OVERHEAD])?;
            return Ok(());
        }
        if !last {
            let mut p = Zeroizing::new(Vec::with_capacity(CHUNK));
            p.extend_from_slice(&self.buf[..len]);
            self.buf.drain(..len);
            self.pending.push((idx, p));
            if self.pending.len() >= 2 * threads() {
                self.flush_pending()?;
            }
            return Ok(());
        }
        self.flush_pending()?;
        self.digests[idx as usize] = Sha3_256::digest(&self.buf[..len]).into();
        let chunk = self.keys.seal_chunk(&self.header, idx, &self.buf[..len], true)?;
        self.buf.drain(..len);
        self.out.write_all(&chunk)?;
        Ok(())
    }

    fn seal_last(&mut self) -> io::Result<()> {
        let n = self.buf.len();
        self.seal(n, true)
    }

    fn hash(&self) -> [u8; 32] {
        let mut d = self.digests.clone();
        if let Some(h) = &self.head {
            d[0] = Sha3_256::digest(&h[..]).into();
        }
        combine(&d)
    }

    pub fn finish(mut self) -> Result<(W, [u8; 32])> {
        if self.defer {
            bail!("internal: use finish_patched for a writer with a deferred first chunk");
        }
        self.seal_last()?;
        self.out.flush()?;
        let h = self.hash();
        Ok((self.out, h))
    }
}

impl<W: Write + Seek> Writer<W> {
    /// Like `finish`, and also encrypts the deferred first chunk into the
    /// place reserved for it.
    pub fn finish_patched(mut self) -> Result<(W, [u8; 32])> {
        self.seal_last()?;
        let h = self.hash();
        if let Some(head) = self.head.take() {
            let chunk = self.keys.seal_chunk(&self.header, 0, &head, false)?;
            self.out.seek(SeekFrom::Start(HEADER as u64))?;
            self.out.write_all(&chunk)?;
            self.out.seek(SeekFrom::End(0))?;
        }
        self.out.flush()?;
        Ok((self.out, h))
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Fill the buffer piece by piece so it never grows past its capacity:
        // a reallocation would leave an unwiped copy of plaintext behind.
        let mut rest = data;
        while !rest.is_empty() {
            let room = CHUNK + 1 - self.buf.len();
            let (now, later) = rest.split_at(rest.len().min(room));
            self.buf.extend_from_slice(now);
            rest = later;
            // Keep at least one byte back, so the final chunk is never empty
            // unless the whole stream is empty.
            while self.buf.len() > CHUNK {
                self.seal(CHUNK, false)?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Lets a 7z writer (which writes its 32-byte start header last, at offset 0)
/// write straight into a v3 [`Writer`]: everything is streamed, only the first
/// chunk is held back until the end. `base` is where the archive starts in
/// the payload (after the path prefix).
pub struct HeadPatch<'a, W: Write + Seek> {
    w: &'a mut Writer<W>,
    base: usize,
    pos: u64,
    end: u64,
}

impl<'a, W: Write + Seek> HeadPatch<'a, W> {
    pub fn new(w: &'a mut Writer<W>, base: usize) -> HeadPatch<'a, W> {
        w.defer_first_chunk();
        HeadPatch { w, base, pos: 0, end: 0 }
    }
}

impl<W: Write + Seek> Write for HeadPatch<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.pos == self.end {
            self.w.write_all(data)?;
            self.pos += data.len() as u64;
            self.end = self.pos;
        } else if self.pos + data.len() as u64 <= self.end {
            self.w.patch(self.base + self.pos as usize, data)?;
            self.pos += data.len() as u64;
        } else {
            return Err(io::Error::other("archive writer wrote across the end"));
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: Write + Seek> Seek for HeadPatch<'_, W> {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        let to = match p {
            SeekFrom::Start(x) => x,
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).ok_or_else(|| io::Error::other("bad seek"))?,
            SeekFrom::End(d) => self.end.checked_add_signed(d).ok_or_else(|| io::Error::other("bad seek"))?,
        };
        if to > self.end {
            // Moving past the end (the 7z writer skips its start header at
            // the beginning): fill with zeros, patched later.
            let gap = (to - self.end) as usize;
            self.pos = self.end;
            self.write_all(&vec![0u8; gap])?;
        }
        self.pos = to;
        Ok(to)
    }
}

// ------------------------------------------------------------------ reader

/// Decrypts and checks a v3 stream. `total` is the full size of the file.
/// Wrong passwords are detected in `open` (the first chunk is checked there).
/// Chunks are read ahead and decrypted on several cores.
pub struct Reader<R: Read> {
    inner: R,
    keys: FileKeys,
    header: [u8; HEADER],
    remaining: u64,
    idx: u64,
    ready: std::collections::VecDeque<Zeroizing<Vec<u8>>>,
    out: Zeroizing<Vec<u8>>,
    pos: usize,
    done: bool,
    #[allow(dead_code)]
    pub info: Info,
}

impl<R: Read> Reader<R> {
    pub fn open(mut inner: R, total: u64, ring: &Keyring) -> Result<Reader<R>> {
        let mut header = [0u8; HEADER];
        inner.read_exact(&mut header).map_err(|_| anyhow!("file is too short to be valid"))?;
        let info = info(&header).ok_or_else(|| anyhow!("not a v3 Vault file"))?;
        if info.kind != ring.kind() {
            bail!(if info.kind == KIND_INDEX { "this is an index file, not a vault file" } else { "this is a vault file, not an index" });
        }
        info.kdf.check()?;
        let msalt: [u8; 32] = header[18..50].try_into().unwrap();
        let master = ring.master(&msalt, info.kdf)?;
        let keys = file_keys(&master, &header[50..82]);
        let mut r = Reader { inner, keys, header, remaining: total.saturating_sub(HEADER as u64), idx: 0,
                             ready: Default::default(), out: Zeroizing::new(Vec::new()), pos: 0, done: false, info };
        // Only the first chunk here: enough to prove the passwords.
        r.fill(1)?;
        r.next_chunk()?;
        ring.adopt(&msalt, info.kdf);
        Ok(r)
    }

    /// Reads up to `n` chunks and decrypts them together.
    fn fill(&mut self, n: usize) -> Result<()> {
        let full = (CHUNK + OVERHEAD) as u64;
        let mut batch = Vec::new();
        while batch.len() < n && !self.done_reading() {
            if self.remaining < OVERHEAD as u64 {
                bail!("file is cut off or damaged");
            }
            let len = self.remaining.min(full) as usize;
            let last = self.remaining == len as u64;
            let mut c = Zeroizing::new(vec![0u8; len]);
            self.inner.read_exact(&mut c).map_err(|_| anyhow!("file is cut off or damaged"))?;
            self.remaining -= len as u64;
            batch.push((self.idx, last, c));
            self.idx += 1;
        }
        let (keys, header) = (&self.keys, &self.header);
        for r in par_map(batch, |(i, last, mut c)| keys.open_chunk(header, i, last, &mut c).map(|n| {
            c.truncate(n);
            (last, c)
        })) {
            let (last, c) = r?;
            self.ready.push_back(c);
            if last {
                self.remaining = 0;
            }
        }
        Ok(())
    }

    fn done_reading(&self) -> bool {
        self.remaining == 0 && self.idx > 0
    }

    fn next_chunk(&mut self) -> Result<()> {
        if self.ready.is_empty() {
            if self.done_reading() {
                self.out.zeroize();
                self.pos = 0;
                self.done = true;
                return Ok(());
            }
            self.fill(2 * threads())?;
        }
        let c = self.ready.pop_front().ok_or_else(|| anyhow!("file is cut off or damaged"))?;
        self.out.zeroize();
        self.out = c;
        self.pos = 0;
        if self.ready.is_empty() && self.done_reading() {
            self.done = true;
        }
        Ok(())
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:#}")))?;
        }
        let n = dst.len().min(self.out.len() - self.pos);
        dst[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: Read> Drop for Reader<R> {
    fn drop(&mut self) {
        self.out.zeroize();
        for c in self.ready.iter_mut() {
            c.zeroize();
        }
    }
}

/// Random-access reader over a v3 file: decrypts and checks only the chunk
/// that is needed, one at a time. Restoring reads the 7z archive straight from
/// the vault file through this, without any temporary copy. Positions are
/// counted from the start of the archive (after the path prefix).
pub struct SeekReader<R: Read + Seek> {
    inner: R,
    keys: FileKeys,
    header: [u8; HEADER],
    body: u64,
    chunks: u64,
    plain_len: u64,
    base: u64,
    pos: u64,
    cur: Option<u64>,
    out: Zeroizing<Vec<u8>>,
    ahead: std::collections::VecDeque<(u64, Zeroizing<Vec<u8>>)>,
    pub rel: String,
}

impl<R: Read + Seek> SeekReader<R> {
    pub fn open(mut inner: R, total: u64, ring: &Keyring) -> Result<SeekReader<R>> {
        let mut header = [0u8; HEADER];
        inner.seek(SeekFrom::Start(0))?;
        inner.read_exact(&mut header).map_err(|_| anyhow!("file is too short to be valid"))?;
        let info = info(&header).ok_or_else(|| anyhow!("not a v3 Vault file"))?;
        if info.kind != ring.kind() {
            bail!(if info.kind == KIND_INDEX { "this is an index file, not a vault file" } else { "this is a vault file, not an index" });
        }
        info.kdf.check()?;
        let body = total.saturating_sub(HEADER as u64);
        let full = (CHUNK + OVERHEAD) as u64;
        let tail = body % full;
        if body < OVERHEAD as u64 || (tail != 0 && tail < OVERHEAD as u64) {
            bail!("file is cut off or damaged");
        }
        let chunks = body.div_ceil(full);
        let msalt: [u8; 32] = header[18..50].try_into().unwrap();
        let master = ring.master(&msalt, info.kdf)?;
        let keys = file_keys(&master, &header[50..82]);
        let mut r = SeekReader { inner, keys, header, body, chunks, plain_len: body - chunks * OVERHEAD as u64, base: 0, pos: 0,
                                 cur: None, out: Zeroizing::new(Vec::with_capacity(CHUNK + OVERHEAD)),
                                 ahead: Default::default(), rel: String::new() };
        // The first chunk proves the passwords; the last one proves the file
        // was neither cut off nor extended.
        r.load(chunks - 1)?;
        r.load(0)?;
        ring.adopt(&msalt, info.kdf);
        r.rel = read_path(&mut r)?;
        r.base = r.pos;
        r.pos = 0;
        Ok(r)
    }

    fn load(&mut self, i: u64) -> Result<()> {
        if self.cur == Some(i) {
            return Ok(());
        }
        let sequential = self.cur.map(|c| c + 1 == i).unwrap_or(false);
        self.out.zeroize();
        self.cur = None;
        while let Some((j, mut c)) = self.ahead.pop_front() {
            if j == i {
                self.out = c;
                self.cur = Some(i);
                return Ok(());
            }
            c.zeroize();
        }
        // Reading front to back (as when restoring): read ahead and decrypt
        // several chunks at once on all cores. Jumping around: just this one.
        let n = if sequential { (2 * threads() as u64).min(self.chunks - i) } else { 1 };
        let full = (CHUNK + OVERHEAD) as u64;
        self.inner.seek(SeekFrom::Start(HEADER as u64 + i * full))?;
        let mut batch = Vec::with_capacity(n as usize);
        for j in i..i + n {
            let last = j + 1 == self.chunks;
            let len = if last { self.body - j * full } else { full } as usize;
            let mut c = Zeroizing::new(vec![0u8; len]);
            self.inner.read_exact(&mut c).map_err(|_| anyhow!("file is cut off or damaged"))?;
            batch.push((j, last, c));
        }
        let (keys, header) = (&self.keys, &self.header);
        let mut first_err = None;
        for r in par_map(batch, |(j, last, mut c)| match keys.open_chunk(header, j, last, &mut c) {
            Ok(n) => {
                c.truncate(n);
                Ok((j, c))
            }
            Err(e) => {
                c.zeroize();
                Err(e)
            }
        }) {
            match r {
                Ok((j, c)) if j == i => {
                    self.out = c;
                    self.cur = Some(i);
                }
                Ok(x) => self.ahead.push_back(x),
                // A bad chunk further ahead is reported when it is reached.
                Err(e) => {
                    if first_err.is_none() && self.cur.is_none() {
                        first_err = Some(e);
                    }
                    break;
                }
            }
        }
        match (self.cur, first_err) {
            (Some(_), _) => Ok(()),
            (None, Some(e)) => Err(e),
            (None, None) => bail!("file is cut off or damaged"),
        }
    }

    /// Size of the archive (plaintext after the path prefix).
    pub fn len(&self) -> u64 {
        self.plain_len - self.base
    }
}

impl<R: Read + Seek> Read for SeekReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let abs = self.base + self.pos;
        if abs >= self.plain_len || dst.is_empty() {
            return Ok(0);
        }
        let i = abs / CHUNK as u64;
        self.load(i).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:#}")))?;
        let off = (abs - i * CHUNK as u64) as usize;
        let n = dst.len().min(self.out.len() - off);
        dst[..n].copy_from_slice(&self.out[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SeekReader<R> {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        let len = self.plain_len - self.base;
        let to = match p {
            SeekFrom::Start(x) => Some(x),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => len.checked_add_signed(d),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        self.pos = to;
        Ok(to)
    }
}

impl<R: Read + Seek> Drop for SeekReader<R> {
    fn drop(&mut self) {
        self.out.zeroize();
        for (_, c) in self.ahead.iter_mut() {
            c.zeroize();
        }
    }
}

// ------------------------------------------------------------------ helpers

pub fn encrypt_bytes(ring: &Keyring, kdf: Kdf, data: &[u8]) -> Result<Vec<u8>> {
    let mut w = Writer::new(Vec::with_capacity(data.len() + 256), ring, kdf)?;
    w.write_all(data)?;
    Ok(w.finish()?.0)
}

pub fn decrypt_bytes(ring: &Keyring, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut r = Reader::open(blob, blob.len() as u64, ring)?;
    let mut out = Zeroizing::new(Vec::with_capacity(blob.len()));
    r.read_to_end(&mut out).map_err(|e| anyhow!("{e}"))?;
    Ok(out)
}

/// Payload prefix: [u32 path length][path]. Same layout as v1/v2.
pub fn write_path<W: Write>(w: &mut W, rel: &str) -> Result<()> {
    let p = rel.replace('\\', "/");
    if p.len() > 4096 {
        bail!("path too long");
    }
    w.write_all(&(p.len() as u32).to_be_bytes())?;
    w.write_all(p.as_bytes())?;
    Ok(())
}

pub fn read_path<R: Read>(r: &mut R) -> Result<String> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n).map_err(|e| anyhow!("{e}"))?;
    let n = u32::from_be_bytes(n) as usize;
    if n > 4096 {
        bail!("invalid path length in payload");
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).map_err(|e| anyhow!("{e}"))?;
    String::from_utf8(b).map_err(|_| anyhow!("path is not valid text"))
}

#[cfg(test)]
mod tests {
    use super::*;
    pub const FAST: Kdf = Kdf { mem_kib: 65_536, iters: 1, lanes: 1 };

    fn ring(a: &str, b: &str) -> Keyring {
        Keyring::new(KIND_FILE, &[a.as_bytes(), b.as_bytes()])
    }

    #[test]
    fn roundtrip_sizes_and_tamper() {
        let r = ring("one-password", "two-password");
        for size in [0usize, 1, 100, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 7] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
            let blob = encrypt_bytes(&r, FAST, &data).unwrap();
            assert_eq!(&decrypt_bytes(&r, &blob).unwrap()[..], &data[..], "size {size}");
            if size == CHUNK + 1 {
                // flip bytes everywhere: header, first chunk, tags, last chunk
                for i in [0usize, 5, 7, 20, 60, 90, HEADER + 5, HEADER + CHUNK + 20, blob.len() - 70, blob.len() - 1] {
                    let mut b = blob.clone();
                    b[i] ^= 1;
                    assert!(decrypt_bytes(&r, &b).is_err(), "flip {i}");
                }
                // cut off the last chunk
                assert!(decrypt_bytes(&r, &blob[..HEADER + CHUNK + OVERHEAD]).is_err());
                // cut off a few bytes
                assert!(decrypt_bytes(&r, &blob[..blob.len() - 3]).is_err());
            }
        }
    }

    /// Streaming write with a patched start (as the 7z writer does) must give
    /// exactly what a plain write of the final bytes gives when read back,
    /// at every size around the chunk borders; random-access reading must
    /// match sequential reading.
    #[test]
    fn headpatch_and_seekreader_match_plain() {
        use std::io::Cursor;
        let r = ring("one-password", "two-password");
        for size in [32usize, 33, 100, CHUNK - 40, CHUNK - 32, CHUNK, CHUNK + 1, 2 * CHUNK - 3, 2 * CHUNK + 50, 3 * CHUNK] {
            let body: Vec<u8> = (0..size).map(|i| (i * 7 % 253) as u8).collect();
            let mut w = Writer::new(Cursor::new(Vec::new()), &r, FAST).unwrap();
            let mut prefix = Vec::new();
            write_path(&mut prefix, "P/2020/Jan/").unwrap();
            w.write_all(&prefix).unwrap();
            {
                let mut hp = HeadPatch::new(&mut w, prefix.len());
                hp.seek(SeekFrom::Start(32)).unwrap();
                hp.write_all(&body[32..]).unwrap();
                assert_eq!(hp.stream_position().unwrap(), size as u64);
                hp.seek(SeekFrom::Start(0)).unwrap();
                hp.write_all(&body[..32]).unwrap();
            }
            let (out, h) = w.finish_patched().unwrap();
            let blob = out.into_inner();
            // sequential reader sees prefix + final body, and the hash matches
            let plain = decrypt_bytes(&r, &blob).unwrap();
            let mut want = prefix.clone();
            want.extend_from_slice(&body);
            assert_eq!(&plain[..], &want[..], "size {size}");
            let mut ph = PlainHash::default();
            ph.update(&want);
            assert_eq!(ph.finalize(), h, "hash size {size}");
            assert_eq!(blob.len(), HEADER + want.len() + want.len().div_ceil(CHUNK) * OVERHEAD);
            // random access
            let mut sr = SeekReader::open(Cursor::new(&blob), blob.len() as u64, &r).unwrap();
            assert_eq!(sr.rel, "P/2020/Jan/");
            assert_eq!(sr.len(), size as u64);
            let mut all = Vec::new();
            sr.read_to_end(&mut all).unwrap();
            assert_eq!(all, body);
            for &(at, n) in &[(0usize, 10usize), (size - 1, 5), (size / 2, 3000), (CHUNK.min(size - 1), 64)] {
                sr.seek(SeekFrom::Start(at as u64)).unwrap();
                let mut b = vec![0u8; n.min(size - at)];
                sr.read_exact(&mut b).unwrap();
                assert_eq!(&b[..], &body[at..at + b.len()]);
            }
            sr.seek(SeekFrom::End(-1)).unwrap();
            let mut one = [0u8; 1];
            sr.read_exact(&mut one).unwrap();
            assert_eq!(one[0], body[size - 1]);
        }
    }

    #[test]
    fn seekreader_refuses_cut_extended_tampered_and_wrong() {
        use std::io::Cursor;
        let r = ring("one-password", "two-password");
        let mut payload = Vec::new();
        write_path(&mut payload, "x/").unwrap();
        payload.extend((0..2 * CHUNK + 999).map(|i| i as u8));
        let blob = encrypt_bytes(&r, FAST, &payload).unwrap();
        let open = |b: &[u8], ring: &Keyring| SeekReader::open(Cursor::new(b.to_vec()), b.len() as u64, ring).map(|_| ());
        assert!(open(&blob, &r).is_ok());
        let full = CHUNK + OVERHEAD;
        assert!(open(&blob[..HEADER + 2 * full], &r).is_err(), "whole last chunk cut off");
        assert!(open(&blob[..blob.len() - 1], &r).is_err(), "one byte cut off");
        let mut ext = blob.clone();
        ext.extend_from_slice(&blob[HEADER..HEADER + full]);
        assert!(open(&ext, &r).is_err(), "extended with a copied chunk");
        assert!(open(&blob, &ring("one-password", "wrong-password")).is_err());
        // a flipped byte in a middle chunk is found when that chunk is read
        let mut t = blob.clone();
        t[HEADER + full + 500] ^= 1;
        let mut sr = SeekReader::open(Cursor::new(t.clone()), t.len() as u64, &r).unwrap();
        let mut sink = Vec::new();
        assert!(sr.read_to_end(&mut sink).is_err());
        // swapped middle chunks
        let mut s2 = blob.clone();
        let (a, b) = s2[HEADER..].split_at_mut(full);
        a.swap_with_slice(&mut b[..full]);
        assert!(open(&s2, &r).is_err());
    }

    /// Found by mutation testing: the exact layout (how many chunks for a
    /// given size, never an empty last chunk) was not pinned down, so a
    /// writer that drifts from SPEC.md would go unnoticed by our own reader.
    #[test]
    fn chunk_layout_matches_spec() {
        let r = ring("one-password", "two-password");
        let chunks = |n: usize| if n == 0 { 1 } else { n.div_ceil(CHUNK) };
        for size in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 1] {
            let data = vec![1u8; size];
            // one write, and many small writes, must give the same layout
            let a = encrypt_bytes(&r, FAST, &data).unwrap();
            let mut w = Writer::new(Vec::new(), &r, FAST).unwrap();
            for c in data.chunks(4093) {
                w.write_all(c).unwrap();
            }
            let (b, _) = w.finish().unwrap();
            for blob in [&a, &b] {
                assert_eq!(blob.len(), HEADER + size + chunks(size) * OVERHEAD, "size {size}");
            }
        }
    }

    /// Found by mutation testing: the payload path prefix was only tested
    /// indirectly. Pin its exact bytes and both length limits.
    #[test]
    fn path_prefix_exact_and_limited() {
        let mut v = Vec::new();
        write_path(&mut v, "Practice/2020/Jan Jansen/").unwrap();
        assert_eq!(&v[..4], &25u32.to_be_bytes());
        assert_eq!(&v[4..], b"Practice/2020/Jan Jansen/");
        assert_eq!(read_path(&mut &v[..]).unwrap(), "Practice/2020/Jan Jansen/");
        let mut v = Vec::new();
        write_path(&mut v, "a\\b").unwrap();
        assert_eq!(read_path(&mut &v[..]).unwrap(), "a/b");
        let edge = "x".repeat(4096);
        let mut v = Vec::new();
        write_path(&mut v, &edge).unwrap();
        assert_eq!(read_path(&mut &v[..]).unwrap(), edge);
        assert!(write_path(&mut Vec::new(), &"x".repeat(4097)).is_err());
        let mut long = 4097u32.to_be_bytes().to_vec();
        long.extend(std::iter::repeat_n(b'x', 4097));
        assert!(read_path(&mut &long[..]).is_err());
        assert!(read_path(&mut &[0u8, 0, 0, 2, 0xff, 0xfe][..]).is_err(), "invalid UTF-8 accepted");
        assert!(read_path(&mut &[0u8, 0, 0, 9, b'a'][..]).is_err(), "short path accepted");
        let mut empty = Vec::new();
        write_path(&mut empty, "").unwrap();
        assert_eq!(empty, [0, 0, 0, 0]);
        assert_eq!(read_path(&mut &empty[..]).unwrap(), "");
    }

    /// Found by mutation testing: nothing checked that `info` rejects
    /// short, foreign or other-version headers.
    #[test]
    fn info_rejects_bad_headers() {
        let blob = encrypt_bytes(&ring("one-password", "two-password"), FAST, b"x").unwrap();
        let i = info(&blob).unwrap();
        assert_eq!((i.kind, i.kdf), (KIND_FILE, FAST));
        assert!(info(&blob[..HEADER - 1]).is_none(), "short header accepted");
        assert!(info(&[]).is_none());
        let mut b = blob.clone();
        b[0] ^= 1;
        assert!(info(&b).is_none(), "wrong magic accepted");
        let mut b = blob.clone();
        b[4] = 2;
        assert!(info(&b).is_none(), "other version accepted");
        let mut b = blob.clone();
        b[..4].copy_from_slice(b"VLT2");
        b[4] = 2;
        assert!(info(&b[..10]).is_none());
    }

    /// Found by mutation testing: the promise "the plaintext buffer never
    /// reallocates" (a reallocation leaves an unwiped copy behind) had no test,
    /// because a broken version still produces correct files.
    #[test]
    fn writer_buffer_never_reallocates() {
        let r = ring("one-password", "two-password");
        let mut w = Writer::new(Vec::new(), &r, FAST).unwrap();
        let cap = w.buf.capacity();
        let ptr = w.buf.as_ptr();
        let big = vec![0x5au8; 3 * CHUNK + 5];
        w.write_all(&big).unwrap();
        for n in [1usize, 7, 4096, CHUNK - 3, CHUNK, CHUNK + 1, 2 * CHUNK + 9] {
            w.write_all(&big[..n]).unwrap();
            assert!(w.buf.len() <= CHUNK, "buffer holds more than one chunk");
            assert_eq!(w.buf.capacity(), cap, "buffer grew");
            assert_eq!(w.buf.as_ptr(), ptr, "buffer moved");
        }
        let (out, _) = w.finish().unwrap();
        assert!(decrypt_bytes(&r, &out).is_ok());
    }

    #[test]
    fn all_passwords_needed_together() {
        let blob = encrypt_bytes(&ring("one-password", "two-password"), FAST, b"secret").unwrap();
        assert!(decrypt_bytes(&ring("one-password", "wrong"), &blob).is_err());
        assert!(decrypt_bytes(&ring("wrong", "two-password"), &blob).is_err());
        assert!(decrypt_bytes(&ring("two-password", "one-password"), &blob).is_err(), "order matters");
        // index keyring with the same first two passwords cannot open a file
        let ix = Keyring::new(KIND_INDEX, &[b"one-password", b"two-password"]);
        assert!(decrypt_bytes(&ix, &blob).is_err());
    }

    #[test]
    fn planted_file_cannot_choose_salt_of_new_files() {
        let r = ring("one-password", "two-password");
        // A file someone else made (other passwords), with a salt they chose.
        let evil = encrypt_bytes(&ring("attacker-pass-1", "attacker-pass-2"), FAST, b"x").unwrap();
        assert!(decrypt_bytes(&r, &evil).is_err());
        let mine = encrypt_bytes(&r, FAST, b"y").unwrap();
        assert_ne!(&mine[18..50], &evil[18..50], "new file must not reuse the planted salt");
        // A file that passes the check may be reused.
        let mine2 = encrypt_bytes(&r, FAST, b"z").unwrap();
        assert_eq!(&mine[18..50], &mine2[18..50]);
    }

    #[test]
    fn huge_key_settings_refused() {
        let mut blob = encrypt_bytes(&ring("one-password", "two-password"), FAST, b"x").unwrap();
        blob[6..10].copy_from_slice(&4_194_304u32.to_be_bytes()); // 4 GiB
        let t = std::time::Instant::now();
        assert!(decrypt_bytes(&ring("one-password", "two-password"), &blob).is_err());
        assert!(t.elapsed().as_secs() < 2, "must refuse before running Argon2");
    }

    /// Fixed salts -> fixed output. Pins the exact v3 format, so an accidental
    /// change (or a second implementation, e.g. Android) is caught at once.
    /// The same vector is listed in SPEC.md.
    fn kat_blob(data: &[u8]) -> Vec<u8> {
        let r = ring("kat-password-one", "kat-password-two");
        let msalt = [0x11u8; 32];
        let master = r.master(&msalt, FAST).unwrap();
        let mut w = Writer::with_keys(Vec::new(), KIND_FILE, FAST, msalt, &master, [0x22u8; 32]).unwrap();
        w.write_all(data).unwrap();
        let blob = w.finish().unwrap().0;
        assert_eq!(&decrypt_bytes(&r, &blob).unwrap()[..], data);
        blob
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn known_answer_v3() {
        let small = kat_blob(b"Vault v3 known-answer test");
        let big: Vec<u8> = (0..CHUNK + 5).map(|i| (i % 251) as u8).collect();
        let big = kat_blob(&big);
        let h = |b: &[u8]| hex(&Sha3_256::digest(b));
        eprintln!("KAT small blob: {}", hex(&small));
        eprintln!("KAT big sha3-256: {}", h(&big));
        assert_eq!(h(&small), KAT_SMALL_SHA3);
        assert_eq!(h(&big), KAT_BIG_SHA3);
    }

    const KAT_SMALL_SHA3: &str = "10d821f5c63c3f5fc09e435f8833fe5046dc27fe17c8a02896ec3c93924d3dc8";
    const KAT_BIG_SHA3: &str = "3f65d851242d5c96311116ac81be50f6fc2f6e0544d200590a5d24a5cb384bad";

    /// Random tampering at scale (complements the `tamper` fuzzer, which is slow
    /// under coverage instrumentation). Every change must be refused.
    /// Run: cargo test --release tamper_at_scale -- --ignored --nocapture
    #[test]
    #[ignore]
    fn tamper_at_scale() {
        use rand::{Rng, RngCore};
        let r = ring("one-password", "two-password");
        let mut rng = rand::thread_rng();
        let t = std::time::Instant::now();
        let (mut tried, mut multi) = (0u64, 0u64);
        while t.elapsed().as_secs() < 240 {
            let big = rng.gen_range(0..64) == 0;
            let n = if big { CHUNK * 2 + rng.gen_range(0..5000) } else { rng.gen_range(0..3000) };
            let mut plain = vec![0u8; n];
            rng.fill_bytes(&mut plain);
            let blob = encrypt_bytes(&r, FAST, &plain).unwrap();
            for _ in 0..(if big { 20 } else { 200 }) {
                let mut m = blob.clone();
                for _ in 0..rng.gen_range(1..4) {
                    if m.is_empty() { break; }
                    let pos = rng.gen_range(0..m.len());
                    match rng.gen_range(0..6) {
                        0 => m[pos] ^= 1 << rng.gen_range(0..8),
                        1 => m[pos] = rng.r#gen(),
                        2 => m.truncate(pos),
                        3 => m.insert(pos, rng.r#gen()),
                        4 => { m.remove(pos); }
                        _ => if big && m.len() >= HEADER + 2 * (CHUNK + OVERHEAD) {
                            let full = CHUNK + OVERHEAD;
                            let tmp = m[HEADER..HEADER + full].to_vec();
                            m.copy_within(HEADER + full..HEADER + 2 * full, HEADER);
                            m[HEADER + full..HEADER + 2 * full].copy_from_slice(&tmp);
                        },
                    }
                }
                match decrypt_bytes(&r, &m) {
                    Ok(p) => assert!(m == blob && p[..] == plain[..], "a changed file was accepted"),
                    Err(_) => assert!(m != blob),
                }
                tried += 1;
                multi += big as u64;
            }
        }
        eprintln!("tampered files tried: {tried} ({multi} multi-chunk), all changes refused");
    }

    #[test]
    fn unicode_normalised() {
        // "é" as one code point vs "e" + combining accent
        let a = Keyring::new(KIND_FILE, &["caf\u{e9}-wachtwoord".as_bytes(), b"two-password"]);
        let b = Keyring::new(KIND_FILE, &["cafe\u{301}-wachtwoord".as_bytes(), b"two-password"]);
        let blob = encrypt_bytes(&a, FAST, b"x").unwrap();
        assert_eq!(&decrypt_bytes(&b, &blob).unwrap()[..], b"x");
    }

    #[test]
    fn master_key_reused_in_session() {
        let r = ring("one-password", "two-password");
        let t = std::time::Instant::now();
        let a = encrypt_bytes(&r, Kdf::STANDARD, b"a").unwrap();
        let first = t.elapsed();
        let t = std::time::Instant::now();
        for _ in 0..5 {
            let b = encrypt_bytes(&r, Kdf::STANDARD, b"b").unwrap();
            decrypt_bytes(&r, &b).unwrap();
        }
        assert!(t.elapsed() < first, "cached key should make later files much faster");
        // different file salts, so different ciphertext for same data
        assert_ne!(encrypt_bytes(&r, Kdf::STANDARD, b"a").unwrap(), a);
    }
}

