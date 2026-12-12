# Vault file formats and security design

This document is meant for reviewers. Please open an issue for anything that looks wrong.

## Goals and threat model

Protect files **at rest** (lost laptop, stolen backup disk, cloud provider, someone copying the vault
folder) against an attacker who has the vault files, the index file and this source code, including a
future attacker with a large quantum computer.

Out of scope: malware or a keylogger on the computer while the vault is unlocked; restored files left
on disk; a weak password; physical access to RAM of a running, unlocked session.

## Primitives

| Purpose | Primitive |
|---|---|
| Password hashing | Argon2id v1.3. Lite (default): 64 MiB, 3 passes, 4 lanes. Standard: 256 MiB, 3 passes, 4 lanes. Paranoid: 1 GiB, 4 passes, 4 lanes |
| Key derivation | HKDF with SHA3-256 |
| Ciphers (cascade) | AES-256-GCM, then XChaCha20, then Serpent-256 in CTR mode |
| Authentication | HMAC-SHA3-512, encrypt-then-MAC, constant-time compare |
| Randomness | OS RNG (`getrandom`) |

Only symmetric primitives are used, so Shor's algorithm does not apply. Grover's algorithm at best
halves the effective key length (256 -> 128 bits). In practice the password is the weakest point;
Argon2id makes every guess cost the memory listed above.

Serpent: a constant-time bitsliced implementation in `src/serpent.rs`, evaluating each S-box as its
algebraic normal form (derived at compile time from the official tables), 4 blocks at a time. Tests
compare it with RustCrypto's `serpent` + `ctr::Ctr128BE` for random 128/192/256-bit keys, IVs
(including counter wrap-around) and lengths. That crate is used as a test reference only; it uses
data-dependent table lookups and is about 20x slower.

## Format v3 (current)

All integers big-endian.

```
header  "VLT3" | version=3 | kind ('F' file, 'I' index)
        | mem_kib u32 | iters u32 | lanes u32
        | master_salt[32] | file_salt[32]                         = 82 bytes
chunk*  ciphertext (plaintext + 16) | tag[64]
```

### Keys

```
secret  = "vault-v3/secret" | kind | n | (u32 len | NFC(password_i)) for i in 1..n
          files: n = 2 (password 1, password 2); index: n = 3 (1, 2, 3)
master  = Argon2id(secret, master_salt, mem_kib, iters, lanes) -> 32 bytes
h       = HKDF-SHA3-256(salt = file_salt, ikm = master)
k_aes   = h.expand("vault-v3/aes256gcm", 32)
k_xch   = h.expand("vault-v3/xchacha20", 32)
k_srp   = h.expand("vault-v3/serpent256", 32)
k_mac   = h.expand("vault-v3/hmac-sha3-512", 64)
```

Passwords are Unicode NFC-normalised so the same password typed on different systems gives the same
key. Because all passwords go into one Argon2id call and there is a single authentication tag, an
attacker cannot test one password at a time.

The master salt is shared by files written in the same session with the same settings; the master key
is cached in memory for that session so a batch needs one Argon2id run. Every file has its own random
`file_salt`, so every file has unique keys. A cached master key gives an attacker nothing extra: the
cost per password guess is still one Argon2id run per master salt.

### Chunks

Plaintext is split into 1 MiB chunks; the last chunk may be shorter (and is empty only for an empty
stream). For chunk number `i` (u64, from 0) with `last` = 1 on the final chunk:

```
aad = header | i u64 | last u8
c1  = AES-256-GCM(k_aes, nonce = 0u32 | i u64, aad).encrypt(plain)    (plain + 16-byte tag)
c2  = XChaCha20(k_xch, nonce = 0[16] | i u64)(c1)
c3  = Serpent-256-CTR(k_srp, iv = i u64 | 0u64)(c2)
tag = HMAC-SHA3-512(k_mac, aad | c3)
```

Byte-level details (needed to re-implement; checked by the independent reader in
`tools/vault3_decrypt.py`):

- **Serpent** block = 16 bytes read as four little-endian 32-bit words (the NESSIE convention). CTR:
  the 16-byte IV is a 128-bit **big-endian** counter, incremented by 1 per 16-byte block; the
  counter value, written big-endian, is the block that is encrypted.
- **XChaCha20**: standard (HChaCha20 on the first 16 nonce bytes, then ChaCha20 with a 32-bit block
  counter starting at 0 and nonce `0u32 | last 8 nonce bytes`).
- **HKDF**: RFC 5869 with HMAC-SHA3-256, salt = `file_salt`, IKM = master key.
- **Argon2id** v1.3, output 32 bytes, no secret key or associated data. Only three settings are valid:
  Lite (65536 KiB, 3, 4; the default), Standard (262144 KiB, 3, 4) and Paranoid (1048576 KiB, 4, 4).
  Anything else is refused before Argon2 runs (a planted file cannot make unlocking slow or exhaust
  memory). Lite is light enough for live systems that run entirely from RAM with no swap (Tails and
  similar); the setting is recorded in each file's header, so files always reopen with their own.
- **Passwords**: NFC normalisation is only applied when a password contains a non-ASCII byte (ASCII is
  unchanged by NFC; this avoids secret-dependent branching for ASCII passwords).

Nonces are counters; this is safe because the keys are unique per file. Serpent's 128-bit counter
starts at `i << 64` and a chunk uses 65,536 blocks, so counter ranges never overlap.

Decryption checks the HMAC first, then removes the stream layers, then checks the GCM tag, and only
then releases the chunk. The header is in every tag, so editing settings or salts is detected.
Reordering, dropping, duplicating or truncating chunks is detected through `i` and `last`.

### Payload

```
u32 path_len | path (UTF-8, max 4096) | data
```

For a vault file, `path` is the original relative folder (e.g. `Practice/2023/Mary Clark/`) and
`data` is a 7z archive (already-compressed types stored, others LZMA2 level 3). Entries are files
only, with `/`-separated paths relative to the dossier folder; folders are implied by the paths.
Vault 0.5 to 0.6.3 also wrote folder entries without the folder attribute; readers should treat an
empty entry whose name is a parent of other names as a folder. A path without a
trailing `/` is an old single-file Android vault. On restore, paths are checked: no `..`, no
absolute paths, no symlinks.

For the index, `path` is `__vault_index_7z__` and `data` is a 7z archive containing the SQLite
database (vacuumed, page size 1024).

### Streaming and random access (implementation notes, no format change)

- Writing: the 7z writer writes its 32-byte start header last, at archive offset 0. Vault keeps
  plaintext chunk 0 unsealed until the end (its place in the file is reserved with zeros), applies
  that patch, then encrypts chunk 0 into its place. Every chunk is still sealed exactly once with its
  own index, so nonces are never reused.
- Reading: chunk i of a file of length T is at offset 82 + i*(2^20+80); the last chunk is the one
  that ends at T. Opening authenticates chunk 0 (passwords) and the last chunk (no truncation or
  extension); every other chunk is authenticated when it is read. Restoring reads the archive
  through this random-access view, with read-ahead.
- Chunks are independent, so they are encrypted and decrypted on several threads; output order is
  unchanged.
- The check after writing compares SHA3-256 over the per-chunk SHA3-256 digests of the plaintext;
  the file fingerprint (SHA3-256 of the encrypted file) is computed in the same read pass.

### Recovery kit (optional, `recovery.kit` in the vault folder)

`"VLTR1" | kit_id[8] | t u8 | n u8 | nonce[12] | AES-256-GCM ciphertext | tag[16]`, with
key = HKDF-SHA3-256(ikm = R, salt = kit_id, info = "vault-recovery/v1") and the 27 header bytes as
AAD. Plaintext: the three passwords, each as `u32 BE length | bytes`. R is a random 256-bit key that
is never stored; it is split with Shamir's secret sharing over GF(2^8) (AES polynomial 0x11B), one
random polynomial of degree t-1 per byte, evaluated at x = 1..n. A share is one line:
`VAULT-SHARE-1 <kit_id hex> <t> <n> <x> <y: 64 hex> <check: 8 hex>`, where check = the first 4
bytes of SHA3-256("vault-share/v1" | kit_id | t | n | x | y). Recovery: Lagrange interpolation at 0
from any t shares. Changing the passwords removes the kit (it holds the old ones).

### Options stored in the index

`meta` keys `opt.access_log` ("1" = on) and `opt.retention_years` (0 = off). Table
`access_log(id, at, action, dossier, detail)`. All inside the encrypted index.

### Known-answer vector

For checking another implementation (e.g. the Android app). Kind `F`, Argon2id 64 MiB / 1 pass /
1 lane, password 1 `kat-password-one`, password 2 `kat-password-two`, master salt 32 x `0x11`,
file salt 32 x `0x22`, plaintext the 26 ASCII bytes `Vault v3 known-answer test` (no payload
prefix). Output (188 bytes = 82 header + 26 + 16 GCM tag + 64 HMAC, hex):

```
564c5433034600010000000000010000000111111111111111111111111111111111111111111111111111111111111111
112222222222222222222222222222222222222222222222222222222222222222d0190b96dd6bdd1da3ba2bbb93d53d
f275ec8b8e1948adbd3f8239ea3493c1c12a74104d6232ac356aed393a67c474e8cedd3c7b4c46f177c361ff9e7a72e3
5f765473d25cbe4a73e05a5acbc6deca356ffc7428be85cf318520a0f77c874fa3ff985d4f7bcc3f10ebdc
```

SHA3-256 of that output: `10d821f5c63c3f5fc09e435f8833fe5046dc27fe17c8a02896ec3c93924d3dc8`.
Same settings with plaintext byte `i` = `i mod 251` for `i` in `0..1048581` (two chunks): SHA3-256 of
the output is `3f65d851242d5c96311116ac81be50f6fc2f6e0544d200590a5d24a5cb384bad`.
Serpent is checked against the 1,734 NESSIE vectors in `tests_data/serpent-nessie/`.

## Old formats (read-only)

### v2 (Vault 0.5)

```
"VLT2" | 2 | kind | mem u32 | iters u32 | lanes u32 | salt[32] | nonce1[24] | nonce2[16]
| Serpent-CTR(XChaCha20(payload)) | HMAC-SHA3-512(everything before)[64]
keys: Argon2id(password 2, salt) -> HKDF-SHA3-256 "vault-v2/xchacha20", "vault-v2/serpent256",
      "vault-v2/hmac-sha3-512"
payload: path | inner
inner:  "VLT2" | 2 | '1' | mem | iters | lanes | salt[32] | nonce[12]
        | AES-256-GCM(Argon2id(password 1, salt), aad = inner header | path)(7z)
index:  same outer layer with password 3 around a complete vault-file container (1 + 2)
```

### v1 (Android 0.1, Linux 0.4)

```
salt[16] | nonce1[24] | nonce2[16] | data | HMAC-SHA3-512[64]
Serpent-128, HKDF labels "xchacha20-layer", "serpent-layer", "auth-layer"
inner: salt[16] | nonce[12] | AES-256-GCM
settings are not stored: Standard and Paranoid are both tried
index: outer layer with password 3 only
```

Weakness of v1/v2: each layer has its own check (HMAC, GCM tag), so each password can be attacked on
its own and the costs add up instead of multiplying; the original path is visible to anyone with
password 2. Conversion to v3 is offered; originals are moved to `_old_format/`, never deleted.

## Other safeguards

- Process: no core dumps, `PR_SET_DUMPABLE=0`, umask 077.
- Passwords and keys are wiped from memory (`zeroize`) when the vault locks; auto-lock after
  inactivity (default 10 minutes).
- Every new vault file is written as a hidden `.part` file, read back completely and compared
  (SHA3-256 of the plaintext) before it gets its final name. The index is written atomically with a
  `.bak` copy.
- Unencrypted data while working: memory (wiped on drop) or a private temp folder (0700 / 0600),
  removed after use and at the next start. Temp files are encrypted with ChaCha20 (random 256-bit
  key and 96-bit nonce per file, from the OS, kept only in memory); position-based keystream, so
  random access works. No integrity tag: the folder is the user's own.
- New passwords: at least 12 characters, all different.
- Argon2id settings read from a header must be exactly one of the presets (Standard, Paranoid);
  anything else is refused before any Argon2 run (a planted file cannot exhaust memory or stall
  unlocking).
- A master salt is only reused for new files after a file with that salt has passed authentication,
  so a file planted in the vault folder cannot choose the salt of new files.
- Argon2's working memory, AES key schedules and stream-cipher states are wiped after use
  (`zeroize` features). The encryption buffer never reallocates, so no stray plaintext copies.
- Password fields: egui's undo history (which would hold copies of typed text) is cleared every frame
  and the field state is removed when the vault opens or locks.
- If saving the index fails while locking, the vault locks anyway (only the latest index edits are
  lost) instead of staying open.
- Encrypting reads files with `O_NOFOLLOW` and checks they are regular files, so a file swapped for
  a link after the folder was listed is refused.
- The temp folder must be an absolute path, a real folder (not a link), owned by the user; it is set
  to 0700. Without `HOME` there is no default and only memory mode works.
- After conversion the old copies can be overwritten with random data and deleted from the app
  (after "Check all files" passed). Only real folders and regular `.vault` files are touched.
- Index schema 4 stores the SHA3-256 of every `.vault` file (the encrypted bytes). Restoring and
  checking refuse a file that does not match, and refuse a file whose inner path differs from the
  index. This stops swapping files between patients and putting back older versions.
- Index schema 4 also has `vault_files.sha3_next`. Converting a file under the same name is a two-step
  commit: the new file is written as `.part` and verified, its SHA3-256 is stored in `sha3_next` and
  the index is saved; then the old file gets a second name in `_old_format/` (hard link, or a synced
  copy where links are not supported), and the new file atomically replaces the old name. A file
  matching `sha3_next` is accepted and its fingerprint promoted to `sha3`. At every crash point the
  file in place is one the index accepts. `sha3_next` only ever holds a fingerprint Vault itself has
  just written and verified.
- Old copies in `_old_format/` are only offered for wiping when the same name exists in the vault
  folder in format v3.
- Restoring sanitises names instead of refusing: `\` counts as a separator, empty and `.` parts are
  dropped, `..` becomes `__`, NUL becomes `_`. The result is always inside the restore folder, and
  one bad name never stops the rest of the dossier. Changed names are reported.
- Index backups: on the first save after opening, `index.db.bak` .. `index.db.bak{N-1}` shift up by
  one (renames, never following links; extras beyond N removed) and the previous index is written as
  `index.db.bak`. N is 1..20 (default 3); at least one always exists.
- The index has a save counter (`meta.generation`). The program keeps the highest value seen per
  index file in `~/.config/vault/settings.txt`; opening an older index shows a warning and blocks
  automatic saving until the user decides.
- Restoring never follows links: each folder is entered through a directory handle opened with
  `O_NOFOLLOW`, files are created with `O_CREAT | O_EXCL | O_NOFOLLOW`, and the restore folder must
  belong to the user. Backups of the index are written as new files and renamed into place.

## Known limitations

- No independent audit yet.
- Unlocked sessions keep keys in RAM; swap is not disabled by the program (use encrypted swap).
- Freed memory is wiped by a zeroing global allocator and a zeroing SQLite allocator. Memory owned
  by the graphics stack (GPU buffers, X11 shared-memory images of the window) is outside the
  program's control.
- Overwriting before deleting does not reliably erase data on SSDs (wear levelling).
- `O_NOFOLLOW` only covers the last path component; a local attacker who can rename folders inside
  the source folder during encryption is out of scope.
- Names with a backslash or with bytes that are not valid UTF-8 cannot be stored exactly in 7z; they
  are reported at encryption time.
- Anyone with the vault folder sees how many vault files there are and their sizes; names are
  random UUIDs and reveal nothing else.
