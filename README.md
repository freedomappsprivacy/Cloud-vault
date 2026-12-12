<div align="center">

<img src="assets/vault.png" width="96" alt="Cloud Vault logo">

# Cloud Vault

**Free, offline file encryption with an encrypted index. Keep your files private on your PC, on a
USB stick or in any cloud, and find any file in seconds.**

Quantum-resistant · Open source · No account · No internet · Works on any Linux, even live USB

<br>

[![Download AppImage](https://img.shields.io/badge/Download-Linux%20AppImage-2ea44f?style=for-the-badge&logo=linux&logoColor=white)](https://github.com/freedomappsprivacy/Cloud-vault/releases/latest/download/Vault-x86_64.AppImage)
&nbsp;
[![Download single file](https://img.shields.io/badge/Download-Single%20file%20(no%20install)-0969da?style=for-the-badge&logo=linux&logoColor=white)](https://github.com/freedomappsprivacy/Cloud-vault/releases/latest/download/vault-linux-x86_64)

[![Download Android preview](https://img.shields.io/badge/Android-Preview%20(in%20development)-d9be7c?style=for-the-badge&logo=android&logoColor=white)](https://github.com/freedomappsprivacy/Cloud-vault/releases/latest/download/CloudVault-android-preview.apk)

[All downloads and checksums](https://github.com/freedomappsprivacy/Cloud-vault/releases/latest) ·
Windows and macOS: coming later

[![CI](https://github.com/freedomappsprivacy/Cloud-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/freedomappsprivacy/Cloud-vault/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

<img src="docs/screenshots/detail.png" width="820" alt="Cloud Vault: encrypted index with dossiers, photos and details">

</div>

## How it works, in 30 seconds

1. Pick a folder, for example `Clients`, `Patients` or `Family photos`.
2. Cloud Vault turns every subfolder (a person, a client, an album) into **one encrypted file**
   with a random name. Your originals are never touched.
3. An **encrypted index** remembers what is where, with names, notes, labels and a small preview.
4. Put the vault folder anywhere: your PC, a USB stick, Google Drive, Dropbox, OneDrive,
   Nextcloud. The cloud only sees random file names and encrypted data.
5. Need one client's files? Search the index, download that one `.vault` file, restore it.

It is a free alternative to tools like Cryptomator and VeraCrypt containers, with a searchable
index on top and strong, quantum-resistant encryption.

## Install (no technical knowledge needed)

1. Click the green **Download Linux AppImage** button above.
2. Right-click the downloaded file > **Properties** > **Permissions** > tick
   **Allow executing file as program**. (Or in a terminal: `chmod +x Vault-x86_64.AppImage`)
3. Double-click it. Choose **Create new vault**, pick a folder, choose three passwords. Done.

If the AppImage does not start (some live systems lack FUSE), use the blue **single file** download
the same way. Nothing is installed, no root needed. Settings > *Make portable* keeps everything on
your USB stick.

> **Status: beta.** Carefully tested (see [AUDIT.md](AUDIT.md)), not yet reviewed by an independent
> cryptographer. Keep a backup of your originals until you trust it.

## Android (preview, under development)

The Android app opens the same vault folders as the desktop program, with the same encryption
core: browse and search the index, view pictures and text, restore a dossier to Download, and
encrypt a folder from your phone. It has no internet permission.

> **Early preview.** It has had far less testing than the desktop program. Keep backups of your
> originals and of your vault folder. Install it by opening the downloaded `.apk` (allow "install
> unknown apps" for your browser). The app asks for "All files access" so it can read vault folders
> anywhere on the phone. Until releases are signed with a fixed key, an update may require
> uninstalling the previous preview first (your vault folder is not affected).

## Disclaimer

Cloud Vault is free software, provided "as is", without warranty of any kind (see [LICENSE](LICENSE)).
It is beta software that has not yet been reviewed by an independent cryptographer. You are
responsible for keeping backups and for complying with the laws that apply to the data you store.
If you lose your passwords, your files cannot be recovered by anyone.

<details>
<summary><b>Screenshots</b></summary>

<img src="docs/screenshots/table.png" width="820" alt="Table view of the encrypted index">
<img src="docs/screenshots/unlock.png" width="820" alt="Unlock screen with three passwords">

</details>

## What you can use it for

Anything you want to keep private for a long time, offline or in someone else's cloud:

- **Healthcare and care**: dental, medical and physiotherapy practices, therapists, home care:
  patient files, X-rays, scans, letters. Optional access log and retention reminder.
- **Client files**: lawyers, accountants, notaries, bookkeepers, coaches, HR (personnel files).
- **Businesses that have to keep ID copies or customer records**: keep them encrypted per customer.
  Store only what the law where you work allows: in many countries only a few kinds of organisation
  (banks, employers, notaries, government) may keep a full copy of an ID document, others must mask
  the photo and the national identification number, and often noting the document type and number
  is enough.
- **Photographers, studios, video makers**: client shoots and raw footage, also very large files.
- **Journalists, researchers, NGOs**: interview recordings, source material, research data.
- **Family archives**: photos, videos and scans in the cloud, encrypted before they leave your PC.
  Download one album when you need it, not everything.
- **Personal papers**: passports, insurance, wills, medical history, tax files.
- **Long-term archives**: symmetric encryption only (no known quantum attack breaks it), and a
  written spec plus an independent reader, so the files stay readable for decades.

## Features

- **Folder layout aware.** Pick a main folder: first-level subfolders (e.g. `2023`, `2024`) become
  categories, the folders inside them (e.g. `John Doe`) become dossiers. Restoring brings back the
  exact structure. Originals are never deleted, existing files are never overwritten.
- **Three ciphers in a cascade**: AES-256-GCM, XChaCha20 and Serpent-256, plus HMAC-SHA3-512.
  Symmetric only, so no known quantum attack breaks it (Grover's algorithm halves the strength:
  256-bit keys stay at 128 bits).
- **All passwords together.** Files use one key derived from password 1 + 2 with Argon2id
  (64 MB of memory per guess by default, or 256 MB / 1 GB if you pick a heavier setting). The index
  uses passwords 1 + 2 + 3. An attacker has to guess them all at the same time.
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
- **Open a database on its own**: on the unlock screen, pick just a database file (no vault folder,
  no .vault files needed). An old database is converted once to the current format, keeping names,
  categories, notes, labels, vault file names and preview images; the original stays next to it as
  `<name>.v1-backup` or `<name>.v2-backup`. Command line: `vault convert-index <index.db>`.
- **Check all files**: verifies every vault file without writing anything.
- Portable: one AppImage or one binary, glibc 2.17+, X11 or Wayland, no root, works on hardened
  systems (`--appimage-extract-and-run` if FUSE is blocked).

## Start

- `Vault-0.7.1-x86_64.AppImage`: double-click, or `./Vault-0.7.1-x86_64.AppImage`.
  If FUSE is not allowed: `./Vault-0.7.1-x86_64.AppImage --appimage-extract-and-run`.
- `vault-0.7.1-linux-x86_64`: the same program as a single file; `chmod +x` and run.
- `vault --help` shows the command line (encrypt, decrypt, verify, convert, list, info).

## Folder layout

With "Category > person" (default):

    Practice/
      2023/                 <- category
        Mary Clark/      <- one .vault per person (everything inside, including subfolders)
        Paul Lewis/
        overview.xlsx       <- loose files: together one extra .vault "2023 (loose files)"
      2024/
        Lisa Moore/

The preview photo is an image with the same name as the dossier (e.g. `Mary Clark.jpg`),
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
derivation (64 MiB by default, up to 256 MiB or 1 GiB on the heavier settings, wiped right after).
Blocks are processed on all processor cores at once.

That makes Vault work the same on live systems that run from memory (Tails, Kali, Parrot, Kicksecure,
Whonix, Qubes disposables, any live USB), where the home folder is in RAM:

- Use the single-file program (`vault-0.7.1-linux-x86_64`) or the AppImage. If the AppImage does not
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

Every release is built by GitHub from the published source code, not on someone's PC, and comes
with `SHA256SUMS`. GitHub also signs each file with a build-provenance attestation that proves which
source and which build produced it. To check a download:

```
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify Vault-x86_64.AppImage --repo freedomappsprivacy/Cloud-vault
```

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). You may use, study, share and change Vault; if you
distribute a changed version, you must share its source under the same license.
