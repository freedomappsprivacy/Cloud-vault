# Vault

Offline encrypted vault for files at rest. It packs each folder (a patient, a client, a year of
family photos) into one encrypted `.vault` file and keeps an encrypted index of what is where, with a
small photo per dossier. Because every dossier is its own file with a random name, you can keep the
vault folder in any cloud and download only the dossier you need: the index tells you which file it
is. A free alternative to tools like Cryptomator, with an index on top.
No internet, no account, no root. Free and open source (GPL-3.0).

> **Status: beta.** Not yet reviewed by an independent cryptographer. Keep a backup of your
> originals until you trust it. Reviews and issues are very welcome, see [SPEC.md](SPEC.md) and
> what was already checked in [AUDIT.md](AUDIT.md).

## What you can use it for

Anything you want to keep private for a long time, offline or in someone else's cloud:

- **Healthcare and care**: dental, medical and physiotherapy practices, therapists, home care:
  patient files, X-rays, scans, letters. Optional access log and retention reminder.
- **Client files**: lawyers, accountants, notaries, bookkeepers, coaches, HR (personnel files).
- **Businesses that have to keep ID copies or customer records**: keep them encrypted per customer.
  Store only what the law allows. In the Netherlands, for example, only a few kinds of organisation
  (banks, employers, notaries, government) may keep a full copy; others, such as telecom companies,
  must mask the photo and the citizen service number (BSN), and often noting the document type and
  number is enough. The government's KopieID app makes a masked copy.
- **Photographers, studios, video makers**: client shoots and raw footage, also very large files.
- **Journalists, researchers, NGOs**: interview recordings, source material, research data.
- **Family archives**: photos, videos and scans in the cloud, encrypted before they leave your PC.
  Download one album when you need it, not everything.
- **Personal papers**: passports, insurance, wills, medical history, tax files.
- **Long-term archives**: symmetric encryption only (no known quantum attack breaks it), and a
  written spec plus an independent reader, so the files stay readable for decades.

## Features

- **Folder layout aware.** Pick a main folder: first-level subfolders (e.g. `2023`, `2024`) become
  categories, the folders inside them (e.g. `Jaap Jansen`) become dossiers. Restoring brings back the
  exact structure. Originals are never deleted, existing files are never overwritten.
- **Three ciphers in a cascade**: AES-256-GCM, XChaCha20 and Serpent-256, plus HMAC-SHA3-512.
  Symmetric only, so no known quantum attack breaks it (Grover's algorithm halves the strength:
  256-bit keys stay at 128 bits).
- **All passwords together.** Files use one key derived from password 1 + 2 with Argon2id
  (256 MB or 1 GB of memory per guess). The index uses passwords 1 + 2 + 3. An attacker has to guess
  them all at the same time.
- **Encrypted index** (SQLite, compressed, only ever in memory): categories, dossiers, labels, notes,
  contents of each vault file, preview photo. Table and card views, search, zoom, its own window.
- **Full file names with a copy button**, to find a vault file on your PC or in the cloud.
- **Fast and smooth.** Streaming in 1 MiB chunks, all heavy work in the background, master key cached
  per session. About 40x faster than 0.5.x.
- **Streams everything**: a 6 GB video needs a few MiB of memory and no temp files; works on live
  systems running from RAM (Tails, Kali, Whonix, any live USB). Uses all processor cores.
- **Portable mode** for a live USB stick, and **encrypted index backups** (1 to 20, default 3).
- **View without restoring**: pictures and text shown from memory only. Optional: open a file in its
  normal app from a private folder in memory, wiped when you lock.
- **Change passwords**: every file, the index and its backups are encrypted again and checked; safe
  to stop and resume.
- **Optional features** (Settings > Optional features, all off by default):
  - **Recovery kit**: split a recovery key over trusted people (Shamir's secret sharing, for example
    any 2 of 3); together they can recover the passwords, fewer learn nothing.
  - **Access log**: when a dossier was restored, viewed or removed, kept encrypted in the index.
  - **Retention reminder**: marks dossiers not changed for N years. Nothing is deleted automatically.
  - **Second location**: copies the (already encrypted) vault folder and index to another disk, a USB
    stick or a cloud folder after every change. One way only, never deletes there.
- **Old files keep opening**: Android 0.1 / Linux 0.4 (v1) and Vault 0.5 (v2). Optional conversion
  to the current format, with the old files kept as backup. Regression tests use real files made by
  those versions.
- **Check all files**: verifies every vault file without writing anything.
- Portable: one AppImage or one binary, glibc 2.17+, X11 or Wayland, no root, works on hardened
  systems (`--appimage-extract-and-run` if FUSE is blocked).

## Start

- `Vault-0.7.0-x86_64.AppImage`: double-click, or `./Vault-0.7.0-x86_64.AppImage`.
  If FUSE is not allowed: `./Vault-0.7.0-x86_64.AppImage --appimage-extract-and-run`.
- `vault-0.7.0-linux-x86_64`: the same program as a single file; `chmod +x` and run.
- `vault --help` shows the command line (encrypt, decrypt, verify, convert, list, info).

## Folder layout

With "Category > person" (default):

    Practice/
      2023/                 <- category
        Kees de Vries/      <- one .vault per person (everything inside, including subfolders)
        Anna Bakker/
        overview.xlsx       <- loose files: together one extra .vault "2023 (loose files)"
      2024/
        Mo Haddad/

The preview photo is an image with the same name as the dossier (e.g. `Kees de Vries.jpg`),
otherwise the first image. Size is configurable (off, 64 to 192 px, about 2 to 10 KB each).

## Passwords

Use 5 to 6 random words, or 18+ random characters, per password, all different. Prefer plain
letters, digits and symbols without accents (é, ü): accented characters need Unicode processing
that is not constant-time. There is no
recovery: write them down and store that copy safely. Password 3 only unlocks the index; without it
you can still restore files.

## Big files, little memory, live systems

Encrypting and restoring are fully streamed: source files go through 7z and the encryption straight
into the vault file, and restoring reads the 7z archive straight out of the vault file, checking and
decrypting one 1 MiB block at a time. Nothing unencrypted is ever written to a temp file, and memory
use stays at a few MiB for the data whatever the size (a 6 GB video is fine), plus the one-off key
derivation (256 MiB, or 1 GiB with Paranoid, wiped right after). Blocks are processed on all
processor cores at once.

That makes Vault work the same on live systems that run from memory (Tails, Kali, Parrot, Kicksecure,
Whonix, Qubes disposables, any live USB), where the home folder is in RAM:

- Use the single-file program (`vault-0.7.0-linux-x86_64`) or the AppImage. If the AppImage does not
  start (no FUSE), use `--appimage-extract-and-run` or the single file.
- **Portable mode**: Settings > *Make portable*, or put an empty file `vault-settings.txt` next to
  the program. Settings are then kept there instead of in the home folder (which a live system
  forgets at shutdown), and folders on the same stick are stored as relative paths, so they still
  work when the stick is mounted elsewhere.
- **FAT32 sticks cannot hold files of 4 GB or more.** Vault checks this before starting a big
  dossier. Format the stick as exFAT or ext4 for the vault folder.
- The vault folder, not the live system, holds everything that matters: vault files, index and its
  backups.

**Working storage** (Settings) is now only used to open old v1/v2 files (made by Android 0.1, Linux
0.4 or Vault 0.5): memory, or a temp folder whose files are encrypted with a throw-away key that
exists only in memory.

## Index backups

Every time the vault is opened and the index changes, the index as it was before is kept as an
encrypted backup next to it: `index.db.bak` (newest), `index.db.bak2`, ... Settings > *Index backups*
sets how many (1 to 20, default 3); there is always at least one. They are encrypted exactly like
the index. Keep a copy of the whole vault folder on a second disk as well.

## Crashes, power cuts and full disks

Every change is made so that a crash, power cut or full disk at any moment leaves your data
readable: new files are written under a hidden name, read back and checked, synced to disk, and
only then given their final name. Converting old files keeps the old file under its name until the
new one atomically replaces it, and the index learns the new file's fingerprint before the swap.
This was tested by killing Vault at every single rename, link, delete and sync step.

## File names

Restoring never fails because of a strange file name. A name that would end up outside the restore
folder (for example `..\..\x`) is restored safely inside it and reported. Two kinds of names
cannot be stored exactly and are reported when you encrypt: names with a backslash (it becomes a
folder separator) and names with bytes that are not valid text (old Latin-1 names from very old
drives; they come back with `�`). The contents are always kept.

## Security tips

- **Use encrypted swap** (or none). While the vault is unlocked, keys and file contents are in memory,
  and the system may move memory to swap.
- **After converting old files**, run *Check all files*, then *Wipe old backups* in Maintenance. The
  kept copies (`_old_format/`, `index.db.v1-backup`) use the old format, which can be attacked one
  password at a time.
- **Command line passwords**: `VAULT_PW1`/`2`/`3` are convenient for scripts, but other programs of
  the same user can read a process's environment, and shells may keep them in history. Without them
  Vault asks for each password without showing it.
- Keep the vault folder and temp folder separate; never put the temp folder in a cloud-synced folder.

## Building

    cargo test --release          # includes real v1 and v2 files that must always open
    cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17
    ./build-appimage.sh           # needs mksquashfs and an AppImage type-2 runtime

## Getting your data back without Vault

`tools/vault3_decrypt.py` is an independent reader for v3 files, written only from SPEC.md (pure
Python, slow for big dossiers). It proves the format is documented completely, and it is a way to
recover files if the program is ever unavailable:

    pip install argon2-cffi cryptography py7zr
    python3 tools/vault3_decrypt.py <file.vault|index.db> --out restored

## Settings file

`~/.config/vault/settings.txt`: folders, theme, zoom, working storage. Never passwords.

## Verify a download

Every release comes with `SHA256SUMS` and, when signed, `SHA256SUMS.minisig`. Check before you trust
an encryption tool you downloaded:

```
sha256sum -c SHA256SUMS --ignore-missing
minisign -Vm SHA256SUMS -p vault.pub     # vault.pub: the public key published in this repository
```

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). You may use, study, share and change Vault; if you
distribute a changed version, you must share its source under the same license.
