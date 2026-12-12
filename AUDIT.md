# Self-audit results

Done by the author with AI assistance (Claude, Anthropic), 4 and 5 December 2026, on Vault 0.6.2 to 0.7.0.
**This is not an independent audit.** It records what was checked and how, so a reviewer can
repeat it and look for what was missed. Design: see [SPEC.md](SPEC.md).

## 1. Known-answer tests

- **Serpent**: the program's own constant-time implementation matches all **1,734 official NESSIE
  test vectors** (128/192/256-bit keys), and matches RustCrypto's `serpent` + `ctr` for random keys,
  IVs and lengths. (`serpent::tests`)
- **Format v3**: a fixed known-answer vector (in SPEC.md) pins the exact output, so any accidental
  format change, or a second implementation that differs, fails at once. (`known_answer_v3`)
- **Real files of every version** must open in every release: Android 0.1 / Linux 0.4 (v1),
  Vault 0.5.1 (v2), Vault 0.6.1 (v3), in `tests_data/`.

## 2. Timing measurements

dudect-style: 1,000,000 timings per operation, fixed vs random secret, Welch's t-test with
cropping. |t| < 4.5 means no leak detected; > 10 means a leak. Run:
`cargo test --release timing -- --ignored --nocapture --test-threads=1`.

| Operation | max \|t\| | Result |
|---|---|---|
| Serpent (own): key schedule + encrypt, secret key | 2.27 | no leak detected |
| Serpent (own): encrypt, secret data | 2.15 | no leak detected |
| AES-256-GCM: key setup + encrypt, secret key | 1.42 | no leak detected |
| XChaCha20: encrypt, secret key | 1.36 | no leak detected |
| HMAC tag check: early vs late mismatch | 2.54 | no leak detected |
| Method check: deliberately leaky compare | 1077 | leak (as it must be) |

Limits: one machine (x86_64, in a VM), measured in-process with `rdtscp`. Cache-timing attacks by a
co-located attacker are not covered by this test.

## 3. Fuzzing

libFuzzer with coverage, 5 to 7 minutes per target, 2 cores.

| Target | Inputs tried | Result |
|---|---|---|
| `v3_reader` | 7.8 million | no crash |
| `legacy_reader` | 4.9 million | no crash |
| `archive` | 467,000 | **1 crash found and fixed** (below), then none |
| `index_db` | 792,000 | no crash |
| `tamper` | 13,700 (+ 131,740 uninstrumented) | every change refused |

**Found**: the size of a file inside a 7z archive was trusted to reserve memory. A forged size
(937 PB) made the program abort. Only reachable after authentication (needs all passwords), so
low severity; fixed in 0.6.2 by capping the reservation and the size of the index. The input is
kept as a permanent regression test.

## 4. Code review fixes (0.6.1)

Old weaker backups can now be wiped after a successful check; locking no longer stays open when
saving fails; password-field undo history is cleared; a planted file cannot choose the salt of new
files; key settings are capped (2 GiB); temp folder ownership/symlink checks; Argon2 memory and
cipher key schedules are wiped; links are not followed when encrypting.

## 5. Second round: adversarial review (0.6.3)

Approach: instead of checking that the code does what was intended, define attackers and try to
break the vault with working proof-of-concept attacks (`src/attack_tests.rs`, run on every
`cargo test`). Attackers: **A** has a copy of the vault folder; **B** can also write in it (shared or
synced folder, network drive, former colleague); **C** is another user on the same computer;
**D** is the supply chain.

None of the findings break the encryption itself. All six attacks below worked against 0.6.2 and are
blocked in 0.6.3.

| # | Attacker | Attack | Severity | Fix |
|---|---|---|---|---|
| 1 | B | Replace `_old_format` with a link to the victim's documents; "Wipe old backups" then overwrites and deletes **the victim's own files** | High | Only real folders and regular `.vault` files are listed; folder re-checked right before wiping |
| 2 | B | Plant a link named `index.db.bak`; saving the index overwrites the link's target | Medium | Backups are written as new files and renamed into place (a rename replaces the link, never its target) |
| 3 | B | Copy patient P's vault file over patient J's; restoring "J" silently gives P's data | Medium | The index stores a SHA3-256 fingerprint of every vault file and the path inside it; restore and "Check all files" refuse mismatches |
| 4 | B | Put back an older version of a vault file | Medium | Same fingerprint check |
| 5 | B | Put back an older (or old-format) index: added dossiers vanish, deleted ones return | Medium | The index has a save counter; the highest value seen is kept outside the vault folder; an older index triggers a warning and is never saved over automatically |
| 6 | C | Pre-create a link inside the restore folder pointing to a folder the attacker can read; restored patient files land there unencrypted | High (shared computers) | Restoring walks down with directory handles and `O_NOFOLLOW`, creates files with `O_EXCL`; the restore folder must belong to the user |
| 7 | D | Bundled SQLite had CVE-2026-119375 (RUSTSEC-2026-0459) | Not exploitable here (needs a WAL file; Vault's index only lives in memory) | Updated: rusqlite 0.43 / SQLite 3.54 |
| 8 | D | `webbrowser` 0.8 (RUSTSEC-2026-0257), via the GUI library | Not exploitable (Vault never opens links) | Documented in `.cargo/audit.toml`; goes away with a newer egui |
| 9 | D | AppImage runtime was copied from an older build of unknown origin | Medium (it runs first) | Official runtime from AppImage/type2-runtime, pinned SHA-256, checked by `build-appimage.sh` |
| 10 | A | Image decoding for previews had a 512 MB limit | Low | 12,000 px / 160 MB limit |
| 11 | A | File sizes are not padded: the size of a vault file reveals the exact size of its contents (e.g. a known standard form) | Low to medium | **Open**: needs a format decision (padding costs up to ~12% space) |
| 12 | A | File modification times show when each dossier last changed | Low | Open, documented |

After the fixes the archive and index fuzzers ran again (181,000 and 539,000 inputs, no crash).
`cargo audit`: no remaining reachable advisories.

Limits of the fixes: fingerprints only protect files the index knows (made or checked with 0.6.3
or later; older entries get one at the first successful "Check all files", trusting the files at
that moment). The save counter is kept per computer: a rollback is noticed on a computer that
already saw the newer index, not on a fresh one.

## 6. Third round: look at what really runs (0.6.4)

Approach: not the source code, but the running program, the compiled machine code and a second,
independent implementation.

**Memory forensics.** Vault was unlocked in the GUI, a dossier viewed, all files restored, then
locked; the whole process memory was read (`/proc/<pid>/mem`) and searched for the passwords, the
master keys (computed independently in Python), patient names, folder paths and file contents.

| | while unlocked | after lock (0.6.3) | after lock (0.6.4) |
|---|---|---|---|
| passwords | 2-3 copies each (exactly the key rings) | none | none |
| master keys | 1 each | none | none |
| patient names | ~48 copies each | **~44-49 copies each** | none |
| folder paths | ~84 copies | **~78 copies** | none |
| restored file contents | none | none | none |

Fix: a global allocator that zeroes every block when it is freed (large blocks are mapped directly
from the kernel; only pages that are actually in memory are zeroed, found with `mincore`, so the
cost is small), and the same for SQLite through `SQLITE_CONFIG_MALLOC`. Encrypting 20 dossiers:
2.17 s without, 2.23 s with zeroing.

**Constant-time at machine-code level** (`examples/ct_check.rs`, the TIMECOP/ctgrind method:
secrets marked undefined for Valgrind memcheck; any branch or memory address depending on them is
reported). The first control test was *not* reported: the compiler had turned the deliberately
leaky code into branch-free vector code. With a control that cannot be optimised away, 32 reports;
the method works.

| Code | Secret-dependent branches / addresses |
|---|---|
| Serpent (own), key and data | 0 |
| AES-256-GCM, XChaCha20, HMAC-SHA3-512, HKDF, tag compare | 0 |
| Argon2id | 6 (by design: the second half uses data-dependent addressing, RFC 9106) |
| Password normalisation (NFC) before | 17 |
| after (ASCII passwords) | 1 (the deliberate "contains non-ASCII" bit) |

**Serpent, deeper.** All 8 S-boxes checked for all 16 inputs against the official tables; the 4
blocks computed side by side checked independently (the NESSIE test uses equal blocks, so it could
not see lanes mixing); key lengths 16..32 bytes against the reference crate. All pass.

**Deception and denial of service** (attacker can write in the vault folder).

| Attack | Before | Fix |
|---|---|---|
| Plant a junk `.vault` whose name sorts first: unlocking said "password 1 or 2 is wrong" although it was correct | worked | Unlock accepts the passwords as soon as any file opens; unreadable files are reported separately |
| Plant a file asking for 2 GiB / 16 passes of Argon2: unlocking takes minutes or runs out of memory | allowed up to that limit | Only Lite, Standard and Paranoid are accepted; anything else is refused before Argon2 runs |

**Independent implementation.** `tools/vault3_decrypt.py` was written from SPEC.md only (own
Serpent from the original paper's description, Python's Argon2, AES-GCM, ChaCha20). It decrypts the
real v3 test files and index byte-identical, and rejects tampered files. It found:

- SPEC.md did not state the Serpent byte order and counter convention, or the XChaCha20 nonce
  layout: now written down.
- **The 7z archives inside the vault files had folder entries without the folder attribute.** Vault
  reads them, but other 7z readers saw empty files and failed to extract dossiers with subfolders
  (relevant for the Android port and for recovery without Vault). New archives no longer contain
  folder entries; the reader handles the old ones.

## 7. Fourth round: failure, footprint and the tests themselves (0.6.5)

Approach: not "can an attacker break it", but "what happens when things go wrong", "what does it
leave behind", and "would the tests even notice a bug".

**Crash at every step (fault injection).** Vault was run under `strace` with
`inject=…:signal=KILL:when=N`, killing it at the N-th rename, link, delete, fsync or truncate, for
every N until the operation finished. After each crash: clean up as the app does at the next start,
restore everything, run the operation again, restore again.

| Operation | Before | After |
|---|---|---|
| Convert old files (v1 vault + index) | **Crash between two renames: the dossier vanished from the vault folder. The verified new copy was then removed as a leftover at the next start, and the only remaining copy sat in `_old_format/`, which the app offers to wipe.** Data loss at every 2nd crash point | Old file gets a second name (hard link, or a synced copy) first, then the new file atomically replaces the name: 23 crash points, all OK. `_old_format/` copies are only offered for wiping when the converted file is really there in v3 |
| Encrypt into an existing vault with index | OK | OK (7 crash points) |

**Lost index save after converting.** If the files were converted but the index save at the end
was lost (crash, power cut, full disk), the index still held the fingerprints of the *old* files,
so restoring said "this file was swapped" and **refused every converted dossier** (5 of 5 in the
test). Fix: two-step commit. The new file's fingerprint is stored in the index (`sha3_next`) and the
index is saved *before* the swap; a file matching it is accepted and its fingerprint promoted.
`sha3_next` only ever holds a fingerprint Vault itself just wrote and verified, so swap and
rollback detection stay intact (tested).

**Full disk** (6 MiB tmpfs filled to 2 KB..2 MB of free space): encrypting, converting and restoring
fail with a clear message; existing files and the index stay intact and readable; no `.part` or
temp files are left behind.

**Footprint.** All file system calls of the command line and the GUI (full session under Xvfb,
driven with xdotool) were traced. Outside the chosen folders Vault writes only its settings file
and Mesa's shader cache (compiled shaders, no data). Nothing in `~/.local`, no recent-files list,
no clipboard use except the explicit "Copy name" button (it copies the random file name, not a
patient name). Window titles are fixed ("Vault", "Vault · Index").
Found: in temp-folder mode the temp files held **plain dossier data** on disk (deleted after use,
but recoverable from SSDs, or left behind by a crash). Fix: each temp file is now encrypted with
ChaCha20 under a random key that exists only in memory.

**Hostile and odd file names** (NFC/NFD look-alikes, invalid UTF-8, newline, tab, backslash,
leading dash, trailing space, 250-byte names, paths over 4096 bytes, FIFO, socket, symlink):

| Case | Before | After |
|---|---|---|
| A name like `..\..\x` or `\tmp\x` inside a dossier | escape correctly refused, but **the whole dossier could not be restored** | the name is made safe inside the restore folder and reported; the rest of the dossier is restored |
| A folder deeper than the Linux path limit | the whole encryption run stopped | that folder is skipped and reported |
| Backslash, invalid UTF-8 in names | silently restored under another name | reported at encryption time (contents always kept) |
| FIFO, socket, symlink | skipped (no hang) | unchanged |

**Mutation testing** (`cargo mutants`, 276 deliberate bugs in `serpent.rs` and `crypto3.rs`, run
against only the crypto modules' own tests): 201 caught, 8 caught by hanging, 46 do not compile,
21 survived. Of the survivors:

- equivalent (no change in behaviour possible): 2 in Serpent's compile-time S-box table builder,
  2 in the ASCII shortcut of password normalisation (they only change timing, which the Valgrind
  constant-time check does catch), 2 in a progress-message helper;
- covered by the wider test suite: Reader and payload-path mutants;
- **real gaps in the tests, now closed**: header check in `info()` (short, foreign, other-version
  headers), "the plaintext buffer never reallocates" (a reallocation leaves an unwiped copy of
  plaintext; a broken version still writes correct files, so nothing noticed), exact chunk layout
  at sizes that are a multiple of 1 MiB, the payload path prefix and its limits, and wiping of the
  Serpent key schedule on drop. Each new test was checked to fail with the bug put back in.

## 8. Live systems and big files (0.6.6)

Simulated a live system: home folder on a 64 MiB RAM disk, one dossier with a 3 GiB video and a
150 MiB text file.

| | 0.6.5 | 0.6.6 |
|---|---|---|
| Encrypt | **failed**: no room in the temp folder (RAM) | OK, 146 s on 2 cores (was 224 s single-threaded in a first streaming build) |
| Restore | (nothing to restore) | OK, 54 s; byte-identical |
| Peak memory | | ~270 MiB, almost all of it the Argon2 key derivation (256 MiB, wiped after); the data itself a few MiB |

How: streamed 7z writing into the v3 writer (chunk 0 held back for the 7z start header), a
random-access reader for restoring (authenticates the first and last chunk on open, each other chunk
when read), and chunk encryption/decryption on all cores. The file format is unchanged: the KAT, the
real old files and the independent Python reader all still pass, and the Python reader decrypts
files written by the new streaming code. New tests cover every size around the 1 MiB borders,
random seeks, truncation, extension, chunk swapping and tampering for the random-access reader;
the suite runs with 1 and with 7 worker threads. Crash injection (section 7) was repeated on the new
code: all crash points OK.

Also: encrypted index backups (configurable 1..20, one rotation per session), portable settings for
live USB sticks (relative paths), and a check that refuses a dossier of 4 GB or more on FAT32 before
starting (FAT32 could not be tested here: the test machine's kernel has no FAT driver). An 8-blocks
AVX2 variant of Serpent was tried and dropped: no measurable gain here, and the existing code is the
one verified constant-time with Valgrind.

## 9. New features in 0.7.0

- **Change passwords**: every file is re-encrypted to a hidden file, read back and checked, then
  atomically replaces the old one; the index learns the new fingerprint first (same two-step commit
  as converting). Resumable: files that already open with the new passwords are skipped, and the
  index stays under the old passwords until every file is done. Afterwards the index backups are
  re-encrypted too, and the recovery kit (holding the old passwords) is removed. Test: stopped after
  3 of 5 files, resumed, then nothing opens with the old passwords and everything with the new ones.
- **Recovery kit**: Shamir over GF(2^8) with branch-free arithmetic; tested: every t-of-n subset
  recovers, t-1 shares do not, one share of a 2-of-n split is uniformly distributed, typing errors and
  shares of an older kit are rejected, the kit file does not contain the passwords.
- **View without restoring**: pictures and text are decoded from memory. "Open in another app"
  (off by default) writes to a private folder in RAM (`$XDG_RUNTIME_DIR` or `/dev/shm`, 0700) and
  wipes it on lock and exit (checked in the GUI under Xvfb). Found while testing: a missing size
  limit wrapped `u64::MAX + 1` to 0 and produced an empty file; fixed and tested.
- **Second location**: one-way copy of vault files, index, backups and kit; compares each copy with
  its original before renaming it into place; refuses a destination inside the vault folder; never
  deletes anything there.

## Not done (needs someone else)

- Independent review of the design and of `src/serpent.rs`.
- Longer fuzzing campaigns (days), with AddressSanitizer for the bundled C code (SQLite).
- Timing measurements on other CPUs (ARM, Android), and formal constant-time checking.
