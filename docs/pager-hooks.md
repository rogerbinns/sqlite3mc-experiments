# Page encryption at the SQLite pager ("pager hooks")

This branch moves the encryption and decryption of database pages from the
VFS shim back to the places in SQLite's pager and WAL code where SQLite up to
version 3.31 called its codec (`SQLITE_HAS_CODEC`, the `CODEC1`/`CODEC2`
macros). The edits are still delivered by `scripts/patchsqlite3.sh`, now as one
unified diff that must apply exactly. The VFS keeps what it is good at:
encrypting temporary files, which have no codec, and being the switch that
tells whether a connection may be keyed.

Database and WAL files do not change: existing encrypted databases open, and
databases written by this branch open with the current release. The format of
a rollback journal of an encrypted database changes (its checksums cover the
encrypted page); hot journals left by older versions are still rolled back
when the database is opened with its key (section 6).

Contents

1. [Architecture before and after](#1-architecture-before-and-after)
2. [The hook interface](#2-the-hook-interface)
3. [Every edit to SQLite](#3-every-edit-to-sqlite)
4. [What stays in the VFS, and why](#4-what-stays-in-the-vfs-and-why)
5. [How much SQLite is disrupted](#5-how-much-sqlite-is-disrupted)
6. [Formats and compatibility](#6-formats-and-compatibility)
7. [Upgrading](#7-upgrading)
8. [Bringing the patch to a new SQLite version](#8-bringing-the-patch-to-a-new-sqlite-version)
9. [Verification](#9-verification)
10. [Known limitations and open items](#10-known-limitations-and-open-items)
11. [The commits](#11-the-commits)

---

## 1. Architecture before and after

**Before** (main @ e7c32ac): SQLite hands plaintext pages to the VFS. The VFS
shim works out from file offsets and write sizes which page a read or write
belongs to, and encrypts or decrypts it there. Only WAL frame writes were
already encrypted by a patch in the pager (`sqlite3mcPagerCodec`).

```
            page cache (plaintext)
                  |
   pager / WAL    |  plaintext pages, journal records, WAL frames
                  |  (WAL frame writes: encrypted by a patch)
   ---------------+--------------------------------------------------
   VFS shim       |  main db:  page number = offset / page size,
   (sqlite3mc_    |            partial reads, all-zero and EOF rules,
    vfs.c)        |            database size read from page 1
                  |  journal:  4-byte write = page number, next write =
                  |            the page, 4-byte write after it = checksum;
                  |            hot-journal key check and guards that
                  |            decrypt or probe page-1 records
                  |  WAL:      frame recognized from offset and size,
                  |            page number read from the frame header,
                  |            checkpoint: decrypt (read key), encrypt
                  |            (write key)
                  |  codec:    in the main-db file object, found by file
                  |            name (list of main files) or file control
                  v
               OS files (encrypted)
```

**After** (this branch): the pager encrypts every page before it writes it to
the database file, the rollback journal or a WAL frame, and decrypts every page
it reads, at the 3.31 codec sites. The page number comes from the pager. The
VFS passes these files through unchanged.

```
            page cache (plaintext)
                  |
   pager / WAL    |  readDbPage .............. decrypt   (3.31 CODEC1 mode 3)
   + hooks        |  pager_write_pagelist .... encrypt   (CODEC2 mode 6)
   (sqlite3mc_    |  journal record .......... encrypt with the read key,
    pager.c)      |                            checksum over it (CODEC2 mode 7)
                  |  rollback ................ write the record AS STORED,
                  |                            decrypt only the cached copy
                  |  WAL frame ............... encrypt   (sqlite3PagerCodec)
                  |  checkpoint .............. copies frames AS STORED
                  |  codec:    Pager.mcCodec (3.31: Pager.pCodec)
   ---------------+--------------------------------------------------
   VFS shim       |  databases, journals, WAL: pass-through
                  |  temporary files: encrypted with their own random key
                  v
               OS files (encrypted, same format as before)
```

Every page is encrypted with its page number in the database, also inside the
journal and the WAL. A page can therefore be copied between these files as it
is. That is what makes the two operations that matter most for durability
independent of the key:

- **rollback**: a hot journal is rolled back by writing its records back as
  stored. No key is needed, and a wrong key cannot turn a record into garbage
  or make SQLite take it for the end of the journal;
- **checkpoint**: WAL frames are copied into the database file as stored. A
  connection with a wrong or stale key cannot damage the database.

## 2. The hook interface

`src/sqlite3mc_hooks.h` declares every function that the patched SQLite calls.
The patched `sqlite3.c` includes it right after `sqliteInt.h`, so it can use
`Pager`, `PgHdr` and `Pgno`. It replaces the block of prototypes that the
patch used to insert behind `sqlite3.h`.

The page hooks are implemented in `src/sqlite3mc_pager.c`:

| Function | Called from | Does |
|---|---|---|
| `sqlite3mcPagerDecrypt(pPg)` | `readDbPage` | decrypts a page read from the database file or a WAL frame; leaves a never-written page as zeros |
| `sqlite3mcPagerBegin(pPager)` | `sqlite3PagerBegin` | remembers the database size (header of page 1) at the start of a write transaction, for the never-written-page rule |
| `sqlite3mcPagerEncrypt(pPager, pData, pgno, eTarget, &rc)` | `pager_write_pagelist`, journal write, direct write of page 1, zero pages, WAL frames | returns an encrypted copy of the page (or the page itself if not encrypted); `SQLITE3MC_ENCRYPT_DB` = write cipher (3.31 mode 6), `SQLITE3MC_ENCRYPT_JOURNAL` = read cipher (mode 7) |
| `sqlite3mcPagerOldJournalChecksum(...)` | `pager_playback_one_page` | accepts a record of a hot journal written by an older version (checksum over the plaintext; needs the key) |
| `sqlite3mcPagerPlaybackDecrypt(...)` | `pager_playback_one_page` | decrypts the record for the cache and the other uses of its plaintext, keeps the stored bytes |
| `sqlite3mcPagerPlaybackWrite(...)` | `pager_playback_one_page` | writes the record to the database file as stored (a statement-journal record, which is plaintext, encrypted) |
| `sqlite3mcPagerChangeCounter(pPg)` | `pager_write_changecounter` | the plaintext change counter to increment (see section 3) |
| `sqlite3mcPagerClose(pPager)` | `sqlite3PagerClose` | frees the codec (3.31: `xCodecFree`) |
| `sqlite3mcPagerHasCodec(pPager)` | `setGetterMethod`, `sqlite3PagerDirectReadOk` | no memory mapping and no direct overflow reads for an encrypted database |

`sqlite3mcSetCodec` / `sqlite3mcGetCodec` (also in `sqlite3mc_pager.c`) store
and find the codec in the pager of a database (`db->aDb[i].pBt`'s pager). With
shared cache all connections that use a file share its pager and therefore its
codec, as before. Setting a codec discards the page cache and chooses the page
getter again, as 3.31's `sqlite3PagerSetCodec` did.

Errors: a page that does not decrypt makes `readDbPage` fail with the cipher's
error code (`SQLITE_NOTADB` for page 1, `SQLITE_CORRUPT` otherwise), like any
read error; the page is dropped from the cache. The hooks never set the pager's
error state from below (the VFS-era `mcReportCodecError` did, and a new key then
had to overwrite `Pager.errCode`).

## 3. Every edit to SQLite

All edits are in `scripts/patchsqlite3.patch`. Line numbers are those of the
pristine SQLite 3.54.1 amalgamation (`src/sqlite3.c`). Each edit in the page
encryption group carries a comment that starts with `sqlite3mc:` and names its
3.31 equivalent.

### Page encryption (this branch)

| # | Line | Function | Edit | Purpose | SQLite 3.31 |
|---|---|---|---|---|---|
| P1 | 23201 | after `sqliteInt.h` | `#include "sqlite3mc_hooks.h"` | declarations of all hooks | none |
| P2 | 59664 | `struct Pager` | `void *mcCodec;` | the codec of the database | `void *pCodec` (+ `xCodec`, `xCodecFree`, ...) |
| P3 | 61355 | `pager_playback_one_page` | checksum mismatch: `&& !sqlite3mcPagerOldJournalChecksum(...)` | roll back hot journals of older versions (section 6) | none (transition only) |
| P4 | 61359 | `pager_playback_one_page` | `sqlite3mcPagerPlaybackDecrypt(...)` | plaintext for cache, backup and `nReserve`; the stored record is kept | `CODEC1(...,3,...)` on the cached copy and around `sqlite3BackupUpdate` |
| P5 | 61438 | `pager_playback_one_page` | `sqlite3OsWrite` replaced by `sqlite3mcPagerPlaybackWrite(...)` | write the record back as stored; encrypt a statement-journal record | write as stored; `CODEC2(...,7,...)` for an in-memory sub-journal |
| P6 | 61710 | `pager_truncate` | encrypt the zero page that extends the file | the page reads back as a valid empty page | none (plain zeros) |
| P7 | 62079 | `readDbPage` | `if( rc==SQLITE_OK ) rc = sqlite3mcPagerDecrypt(pPg);` after `dbFileVers` was taken | decrypt every page read | `CODEC1(pPager, pPg->pData, pPg->pgno, 3, ...)` at the same place |
| P8 | 62102 | `pager_write_changecounter` | base value from `sqlite3mcPagerChangeCounter(pPg)` instead of `dbFileVers` | a change counter that steps by one also for ciphers without a nonce | none: counted on from the ciphertext |
| P9 | 63240 | `sqlite3PagerClose` | `sqlite3mcPagerClose(pPager);` | free the codec | `if( pPager->xCodecFree ) pPager->xCodecFree(pPager->pCodec);` |
| P10 | 63491 | `pager_write_pagelist` | `pData = sqlite3mcPagerEncrypt(..., SQLITE3MC_ENCRYPT_DB, &rc)` | write encrypted pages | `CODEC2(pPager, pList->pData, pgno, 6, ..., pData)` |
| P11 | 64997 | `sqlite3PagerBegin` | `sqlite3mcPagerBegin(pPager);` | database size at the start of the write transaction | none |
| P12 | 65025 | `pagerAddPageToRollbackJournal` | `pData2 = sqlite3mcPagerEncrypt(..., SQLITE3MC_ENCRYPT_JOURNAL, &rc)` before `pager_cksum` | journal the page encrypted, checksum over it | `CODEC2(pPager, pData, pPg->pgno, 7, ..., pData2)`; SQLite still has the variable `pData2` and the line `pData2 = pPg->pData;` |
| P13 | 65390 | `pager_incr_changecounter` | `zBuf = sqlite3mcPagerEncrypt(...)` | direct write of page 1 (`SQLITE_ENABLE_ATOMIC_WRITE`) | `CODEC2(pPager, pPgHdr->pData, 1, 6, ..., zBuf)` |
| P14 | 65646 | `sqlite3PagerCommitPhaseOne` | encrypt the zero page of the batch-atomic commit | as P6 | none |
| P15 | 70930 | `walWriteOneFrame` | `pData = sqlite3mcPagerEncrypt(...)` | write encrypted frames | `if( (pData = sqlite3PagerCodec(pPage))==0 ) return SQLITE_NOMEM_BKPT;` |
| P16 | 71115 | `walFrames` (rewrite of a frame) | as P15 | as P15 | `sqlite3PagerCodec(p)` |
| G1 | 59768 | `sqlite3PagerDirectReadOk` | `if( sqlite3mcPagerHasCodec(pPager) != 0 ) return 0;` | no direct overflow reads (they bypass the decryption) | `if( pPager->xCodec!=0 ) return 0;` |
| G2 | 60008 | `setGetterMethod` | `USEFETCH(pPager) && sqlite3mcPagerHasCodec(pPager) == 0` | no memory-mapped reads | `USEFETCH(pPager) && pPager->xCodec==0` |

P15, P16, G1 and G2 existed on main in the same places (P15/P16 called
`sqlite3mcPagerCodec`, G1/G2 asked the VFS for the codec through a file
control).

Notes on the choices:

- **P7, `dbFileVers` before decryption.** `sqlite3PagerSharedLock` compares
  `Pager.dbFileVers` with bytes 24..39 that it reads *raw* from the file to see
  whether another connection changed the database. So `dbFileVers` must hold
  the file's bytes, as in 3.31. On main the VFS decrypted all of page 1 for that
  16-byte read; now nothing is decrypted there.
- **P8, the change counter.** `pager_write_changecounter` increments the value
  in `dbFileVers`. With P7 that is ciphertext, and 3.31 counted on from the
  ciphertext. For a cipher without a nonce (aes128cbc, aes256cbc, rc4) the
  ciphertext is a function of the plaintext, so "ciphertext + 1" iterates a
  pseudo-random function that can run into a cycle; a connection that sleeps
  through a whole cycle of commits would see the bytes it cached and keep a
  stale cache. The hook remembers the plaintext counter together with the file
  bytes it belongs to (when page 1 is decrypted after a read and when it is
  encrypted for the database file) and returns it while `dbFileVers` still holds
  those bytes, otherwise `dbFileVers` as SQLite does. Unencrypted databases are
  unchanged. (A first version took the counter from the page itself; that is not
  idempotent, the counter went up by two per commit; `pagerhooktest` caught it.)
- **P4/P5, the playback split.** `pager_playback_one_page` uses the record's
  plaintext for the page cache, for `sqlite3BackupUpdate` and for `nReserve` of
  page 1, so P4 decrypts the record in place after its checksum was verified,
  and keeps the stored bytes in the codec's page buffer for P5
  (`Codec.m_storedPgno` says which record it holds). In a hot-journal rollback
  (pager state `PAGER_OPEN`, cache empty) a record that does not decrypt is left
  as stored instead of failing: the database file gets the stored record anyway.
- **The statement journal** is not encrypted by the pager. SQLite keeps it in
  memory or spills it to a temporary file that the VFS encrypts with a random
  key of its own, as every temporary file. 3.31 encrypted spilled statement
  journals with the codec; P5 encrypts a statement-journal record when it is
  written back to the database file. (3.31 used the read cipher there, this
  branch the write cipher, like every page written to the database file; the
  two differ only during a rekey, which uses no statement journal.)
- **P6/P14.** These write free pages; 3.31 wrote plain zeros. Encrypting them
  keeps what the VFS did: such a page reads back as a valid empty page, for
  example through the `sqlite_dbpage` table, while an all-zero page inside the
  database stays an error (tamper detection, finding M1).
- **P11.** `sqlite3mcPagerDecrypt` leaves a page as zeros only if it is all zero,
  the pager is in a write transaction and the page lies above the size of the
  database when that transaction started. That size is the one in the header of
  page 1, not `Pager.dbOrigSize`, because a file extended in chunks
  (`SQLITE_FCNTL_CHUNK_SIZE`) is longer than the database. The VFS read and
  decrypted page 1 from the file at the RESERVED lock to learn it; the pager
  has page 1 in its cache at `sqlite3PagerBegin`.
- **The WAL page size.** `sqlite3WalReadFrame` reads at most the WAL's page size.
  While the page size of a database that encrypts all of page 1 (rc4, legacy
  aes-cbc) is not known yet, the pager's page size can be larger; P7 decrypts
  only the bytes read (`walPagesize`). The VFS cached the WAL header's page size
  for the same purpose.

### Other edits (unchanged from main)

| Line | Function | Edit |
|---|---|---|
| 19007 | `struct sqlite3` | `void* mcConfig;` (cipher configuration of the connection) |
| 31997 | `sqlite3MallocInit` | `sqlite3mcInitMemoryMethods()` |
| 40833 | (os_unix) | `MAX_PATHNAME` from `SQLITE3MC_MAX_PATHNAME` |
| 59664 | `struct Pager` | `sqlite3* mcDb;` (connection, for temporary files) |
| 62711, 63543, 64894 | `pagerOpentemp`, `openSubJournal`, `pager_open_journal` | `sqlite3mcOpenTempFile(...)`: encrypt temporary files? |
| 72448, 72486, 72692, 72700 | `lockBtreeMutex`, `sqlite3BtreeEnter` (2), `sqlite3BtreeEnterAll` | maintain `Pager.mcDb` |
| 84554 | `sqlite3_backup_init` | refuse a backup between incompatible encrypted databases |
| 107875, 109868, 109941 | `vdbeSorterOpenTempFile`, `struct MemJournal`, `memjrnlCreateFile` | temporary files of the sorter and of spilled journals |
| 126104 | `attachFunc` | `ATTACH ... KEY` |
| 145811 | `sqlite3Pragma` | cipher pragmas (`sqlite3mcFileControlPragma`) |
| 162405 | `sqlite3RunVacuum` | VACUUM keeps the page size of an encrypted database |
| 188436 | `sqlite3BuiltinExtensions[]` | `sqlite3mc_builtin_extensions` |
| 188650-188654, 188752 | `sqlite3_initialize`, `sqlite3_shutdown` | initialize / shut down SQLite3 Multiple Ciphers |
| 191701 | `sqlite3ParseUri` | create `multipleciphers-<vfs>` on demand |
| 192095 | `openDatabase` | keys and cipher parameters from the URI |

### Plaintext write hook (auto-encrypt-wrapper branch, merged on `combined`)

| # | Line | Function | Edit | Purpose |
|---|---|---|---|---|
| W1 | 94234 | `sqlite3_step` | `if( (rc = sqlite3mcBeforeStep(pStmt))!=SQLITE_OK ){ ... return rc; }` after the connection mutex is taken (6 lines of code, 2 of comment) | the plaintext write hook (`src/codechooks.c`, `docs/auto-encrypt-wrapper.md` section 3.2): before a statement that writes to an unencrypted database file starts, a hook may encrypt that database; its error ends the step |

On the auto-encrypt-wrapper branch this edit was a sed stage of
`scripts/patchsqlite3.sh` (`before-step-call`) plus a second one that inserted
the prototype behind `sqlite3.h`. On `combined` it is one hunk of
`scripts/patchsqlite3.patch`, and the prototype is in `sqlite3mc_hooks.h`
(`docs/combined.md`). The key hook of the same branch needs no edit to
SQLite: it is called from `sqlite3mcHandleMainKey` and
`sqlite3mcHandleAttachKey`, which the existing edits already call.

`scripts/rekeyvacuum.sh` and `scripts/btreecopyfile.sh` (copies of
`sqlite3RunVacuum` and `sqlite3BtreeCopyFile` for rekeying) are unchanged by
this branch.

## 4. What stays in the VFS, and why

`sqlite3mc_vfs.c` shrinks from 2745 to 1366 lines. Removed: page number from
file offsets, partial-page reads and the refusal of partial writes, the
all-zero-page and end-of-file rules with the database size read from page 1,
the journal record tracking (page number, page, checksum), the hot-journal key
check and the hot-journal guards with their page-1 probes, the WAL frame
recognition and page-size cache, the codec in the file object and the list of
main database files that was searched by file name, and the file control that
asked a file for its codec.

What remains, and why it cannot move to the pager:

- **Temporary files** (temporary and transient databases, temporary journals,
  spilled statement journals, sorter files). They have no codec, and the sorter
  files hold records, not pages. Each such file is encrypted with its own random
  key (unchanged code). This is also why a key is accepted only for a database
  opened through a `multipleciphers-*` VFS (`sqlite3mcIsEncryptionSupported`, via
  `SQLITE3MC_FCNTL_PVFS`): without it, the temporary files of an encrypted
  database would be plaintext. The pager hooks themselves would work on any VFS.
- **`multipleciphers-<vfs>`**: creating and registering VFS instances on top of
  other VFSes (unchanged).
- **Device characteristics**: the ATOMIC capabilities are still masked. The
  reason they were masked (the VFS could not encrypt a journal written in
  atomic-write mode) is gone, but the atomic-write builds are still refused by
  `sqlite3mc.c` and have not been tested with the hooks (section 10).

PRAGMA handling never was in the VFS: the patch routes `SQLITE_FCNTL_PRAGMA` to
`sqlite3mcFileControlPragma` before the VFS sees it (unchanged).

## 5. How much SQLite is disrupted

Measured against the pristine SQLite 3.54.1 amalgamation. "Regions" are the
blocks of a `diff -U0` between `sqlite3.c` and the patched amalgamation (before
the patch script strips trailing blanks); lines are counted as code, comment
and blank lines.

| | regions | lines added (code / comment / blank) | lines removed |
|---|---|---|---|
| main @ e7c32ac (29 sed edits) | 31 | 87 (72 / 7 / 8) | 4 |
| this branch (`patchsqlite3.patch`, 39 hunks with 3 lines of context) | 43 | 114 (80 / 25 / 9) | 11 |
| of which page encryption (P1-P16) | 15 (+1 line in `struct Pager`) | 47 (26 / 19 / 2) | 9 |
| `combined` (this branch + the plaintext write hook W1; 40 hunks) | 44 | 121 (85 / 27 / 9) | 11 |
| SQLCipher 4.20 vs SQLite 3.54.1 (13 core files; git diff hunks) | 51 hunks | about 570 lines | |

Main already had 4 page-related regions (P15, P16, G1, G2). The branch adds 12
regions and 8 lines of code net: the prototypes that main inserted behind
`sqlite3.h` (15 lines) now live in `sqlite3mc_hooks.h`. The SQLCipher figure
comes from a different count (git hunks over the separate source files, made
for `CODEC_VS_VFS.md`), so it compares in order of magnitude only.

Code outside SQLite:

| file | main | branch |
|---|---|---|
| `src/sqlite3mc_vfs.c` | 2745 | 1366 |
| `src/sqlite3mc_pager.c` (new) | - | 454 |
| `src/sqlite3mc_hooks.h` (new) | - | 104 (113 on `combined`, with `sqlite3mcBeforeStep`) |
| `src/codecext.c` | 1125 | 1033 |

## 6. Formats and compatibility

- **Database files: unchanged.** Every page is encrypted by the same cipher
  functions with the same page number and the same keys as before.
- **WAL files: unchanged.** WAL frames were already encrypted in the pager.
- **Rollback journals of encrypted databases: changed.** A journal record still
  holds the page encrypted with the read key, exactly as the VFS stored it, but
  its checksum now covers the encrypted bytes (as in 3.31) instead of the
  plaintext. Journals of unencrypted databases are SQLite's.
- **Hot journals left by an older version** (crash, then upgrade):
  - opened **with the key**: rolled back correctly.
    `sqlite3mcPagerOldJournalChecksum` accepts a record in a hot-journal
    rollback if the checksum matches its plaintext. Tested with crash images
    made by main @ e7c32ac for 14 cipher configurations
    (section 9.6) and in CI (`test/pagerhooktest.c`, fixtures
    `test/oldjournal-*.db3`).
  - opened **without a key first** (some statement runs before `PRAGMA key`):
    the old checksums cannot be verified, SQLite takes the first record for the
    end of the journal and deletes it, and the database is left half-updated.
    The old version refused such a journal (its hot-journal guard). Therefore:
    see the upgrade procedure below.
- **Hot journals left by this branch, opened by an older version**: the older
  version refuses them with `SQLITE_NOTADB` and keeps the journal (its key check
  fails on the checksums), with or without a key; this branch then rolls them
  back. No data loss, but the old version cannot open the database until a newer
  one has done so. Tested for 14 configurations.
- **Temporary files** do not survive the process; no format question.

## 7. Upgrading

From a release before the pager hooks:

1. Make sure no database has a hot journal: close the application normally, or
   open each database once with the old version and its key (any statement that
   reads it rolls a hot journal back).
2. If that is not possible, open each database with the new version **with its
   key before anything else reads it** (`sqlite3_key` right after
   `sqlite3_open`, the `key` URI parameter, or `PRAGMA key` as the first
   statement). Old hot journals are then rolled back correctly.

The same rule as for the removed `mc_legacy_wal` applies: finish crash recovery
before switching versions. WAL files need nothing: their format did not change.

Downgrading: a hot journal written by this branch makes an older version refuse
the database (`SQLITE_NOTADB`, journal kept); open it once with this branch.

## 8. Bringing the patch to a new SQLite version

`scripts/patchsqlite3.sh` applies `scripts/patchsqlite3.patch` with
`scripts/apply_patch_once.py`: every hunk is located by its complete text
(context and removed lines), which must occur exactly once; otherwise the
script lists every failing hunk and writes nothing. The line numbers in the hunk
headers are informational. The patch also applies with `patch --fuzz=0`.

For a new SQLite version:

1. `python3 scripts/apply_patch_once.py scripts/patchsqlite3.patch sqlite3.c work.c`
2. For each failing hunk, make the edit by hand in `work.c`.
3. `diff -u --label a/sqlite3.c --label b/sqlite3.c sqlite3.c work.c`, keep the
   description at the top of `scripts/patchsqlite3.patch` and replace the rest.
4. `scripts/patchsqlite3.sh sqlite3.c > src/sqlite3patched.c`, and review
   `git diff src/sqlite3patched.c`.
5. Run the CI tests and SQLite's Tcl test suite (section 9).

The page-encryption hunks sit at the places SQLCipher has kept its `CODEC1` and
`CODEC2` calls through 94 SQLite releases. SQLite itself still carries
leftovers of the 3.31 codec calls there: the variable `pData2` in
`pagerAddPageToRollbackJournal` (P12) and in `subjournalPage`, and the comment in
`pager_playback_one_page` that describes the playback split (P5).

## 9. Verification

Everything below was run on this branch and, for comparison, on main @ e7c32ac.
Main was measured the same way, so every difference below is between the two.
Raw outputs, the scripts and their README are in the review bundle
(`review-artifacts/pager-hooks/`).

### 9.1 CI test programs

The CI programs (cryptotest, tempfiletest in 4 modes, oomtest, rekeytest,
threadtest, aestest, crashtest, vfsstacktest, zeropagetest, the new
pagerhooktest, and the shell scripts test1-4 and sqlciphertest):

| variant | result |
|---|---|
| gcc, native | all pass |
| clang | all pass |
| ASan + UBSan (`-fno-sanitize-recover=undefined`) | all pass, no sanitizer report |
| `SQLITE_DEBUG` + `SQLITE_ENABLE_API_ARMOR` (SQLite's asserts) | all pass |
| TSan (threadtest, rekeytest, vfsstacktest, pagerhooktest) | all pass except threadtest (exit 66): the TSan reports are all in SQLite (the multi-threaded sorter, `vdbeSorterGetCompare`/`sqlite3VdbeSorterWrite`, and the shared-cache schema hash, `sqlite3HashInit`, `sqlite3SchemaGet`, ...), none in SQLite3 Multiple Ciphers code; main reports the same functions |
| s390x (big-endian, qemu-user) | all pass |
| win64, win32 (mingw-w64, wine) | all pass (win32 without cryptotest, whose i686 build needs a test patch, as on main) |

The old-journal fixtures were written on x86-64 by main and are rolled back by
the branch on s390x as well.

Every commit of the series builds and passes crashtest, vfsstacktest,
rekeytest, zeropagetest, the shell scripts test1-4 and sqlciphertest (and
pagerhooktest from the commit that adds it): checked for all 20 code commits.

### 9.2 SQLite's Tcl test suite

`testfixture` built from the patched amalgamation with SQLite's own test
flags, every connection keyed (chacha20, a fixed salt; scripts that declare
themselves incompatible with codecs run unkeyed), permutation `full`, 1526 test
files, a watchdog that stops a file after 15 minutes.

| | main @ e7c32ac | this branch |
|---|---|---|
| failing test files | 103 (crash, crash9 and savepoint4 hung and were stopped) | 90 (no hang) |
| failing on main only | crash, crash9, savepoint4, fkey_malloc, fts3cov, incrblob_err, ioerr2, malloc3, mallocA, mallocD, mallocF, mallocI, savepointfault, shared_err, triggerA, vtab_err | |
| failing on the branch only | | crash6, crash7, recoverfault2 |
| more failing cases in a file failing on both | | recover1 (37 to 41), recoverfault (40 to 58) |

The failures on both sides are the ones the 2026-11 re-check explained (tests
that read raw bytes, sizes or page counts, fixtures that are plaintext,
sqlcipher's page sizes, forced secure_delete, run as root, ...). The
differences:

- **Fixed on the branch.** crash, crash9 and savepoint4 hung on main and were
  stopped by the watchdog; on the branch they pass. In the fault tests
  (fkey_malloc, malloc*, ioerr2, savepointfault, shared_err, ...) main
  swallowed injected faults (the statement succeeded although the fault fired);
  the VFS made allocations and reads whose failure it ignored (for example the
  page buffer of `mcDbPagesFromFileHeader`), and those are gone.
- **crash6, crash7: not new.** These tests did not really run on main: the
  crash VFS sits above the MC VFS in this setup, and on main the child process
  that should crash could not even open its database ("file is not a
  database").
  On the branch the encryption no longer depends on the VFS stack, the crash
  workloads run, and the cases that fail are finding C67: the crash garbles the
  first sector of page 1, and the salt and page size are read from it before
  the hot journal is played back. With the crash VFS below the MC VFS
  (`MC_OVER_CRASH=1`), main fails exactly the same cases (crash6: 5 of 141,
  crash7: 13 of 294, same test numbers). See 9.4 for what the branch changes
  about C67.
- **recover1, recoverfault, recoverfault2: SQLite's recover extension.**
  `sqlite3_recover` first reads the raw pages through a VFS wrapper to check the
  header; with the pages encrypted below the pager that attempt fails with
  `SQLITE_NOTADB` and it retries without the wrapper ("required for encrypted
  databases", sqlite3recover.c). Two consequences, both in SQLite's code:
  it then keeps 0 reserved bytes per page, so values on overflow pages are
  recovered empty (recover1-*.4); and an out-of-memory error injected exactly
  at the retry leaves the first attempt's `SQLITE_NOTADB` as the result
  (recoverfault*). The shell's copy of the extension is fixed by a stage in
  `patchshell.sh` (commit "Shell: .recover needs the reserved bytes"); the Tcl
  tests use SQLite's unpatched `ext/recover`.

The crash, fault and WAL subset (savepoint*, wal*, crash*, pager1, journal*,
incrvacuum*, thread*, shared*, attach*, malloc*, *fault*, ioerr*; 232 files)
with the crash VFS **below** the MC VFS: main 43 failing files, branch 36.
Fixed: fkey_malloc, ioerr2, malloc3, mallocA, mallocD, mallocF, mallocI,
savepointfault, shared_err. New: recoverfault2 (above) and thread001, which
also fails on main in the full run: with shared cache the auto-keying of the
test harness hits another thread's open transaction ("The key can not be set
while a transaction is active"), depending on timing. crash4 differs in the
number of failing cases between runs (main 120 and 142, branch 126 and 136):
it draws a random crash seed per case, and all its failures are the C67
"file is not a database" after a garbled page-1 sector.

### 9.3 Crash, power-loss and fault injection

| harness | main | branch |
|---|---|---|
| crashtest (CI; crash, torn write, power loss, I/O error at every call; 14320 runs) | 0 failures | 0 failures |
| crashtest2 (2026-11 follow-up) | H2-nohmac 14, M9 4, M9-journal 2, H4 9 of 14 scenarios failed | H2-nohmac 0, M9 0, M9-journal 0, H4 9 of 14 |
| crashtest_salt (salt-changing rekeys under crashes, 215540 runs) | 16243 failing runs (WAL salt-changing rekeys = H4; sqlcipher v1 update) | 16216, same scenarios |
| rekeyabort (rekey aborted part-way, ASan+UBSan) | 776 runs, 0 failures | 776 runs, 0 failures |
| fault sweep `fa io` / `fa alloc` (every I/O call / every allocation site fails once, 18 scenarios x 12 cipher configurations, ASan+UBSan) | io: 20677 runs, 9 failures; alloc: 1246 sites, 0 failures | io: 19611 runs, 0 failures; alloc: 1244 sites, 0 failures |
| oomattach / oomcrash13 / ioswallow (failures swallowed without an error) | 6 / 5 / 1 | 3 / 3 / 0 |
| Tcl crash tests | see 9.2 | see 9.2 |

The 9 fault-sweep failures on main are one case for each of the 9 ciphers with
a per-page nonce: an I/O error injected at the same call (number 107) of
`PRAGMA rekey=''`, the rekey that removes the encryption, leaves a database
that opens neither with the old key nor without a key ("file is not a
database"). The cause on main was not analysed further; the branch passes the
same case.

### 9.4 Every earlier finding

PASS: the repro shows the finding fixed. FAIL: still present. "By
construction" marks the findings that cannot occur with page encryption at
the pager, because they were about inferring page context from file I/O, or
about a key being needed for rollback or checkpoint.

| ID | finding (short) | repro | main | branch | |
|---|---|---|---|---|---|
| H1 | key change inside a transaction | `key-in-txn.sh` | PASS | PASS | |
| H1a | key from an update hook hangs COMMIT/ROLLBACK | `keyhook` | PASS | PASS | |
| H1b | shared cache: key during another connection's write transaction | `scseq` | PASS | PASS | |
| H2 | wrong key + WAL checkpoint destroys an aes-cbc database | `walcrash` | PASS | PASS | by construction |
| H2 (hmac_check=0) | wrong or stale key + checkpoint, AEAD ciphers with `hmac_check=0` | `h2gate`, crashtest2 H2-nohmac | **FAIL** (14 databases destroyed; 14 of 20 scenarios) | PASS (0; 0 of 20) | by construction |
| H2a | second key on an open WAL connection | shell script | PASS | PASS | by construction |
| H2b | stale-key connection after a rekey | `ckptstale` | PASS | PASS | by construction |
| H3 | crash recovery, rc4/legacy aes-cbc, page size != 4096 | `hotjournal-fullpage1` | PASS | PASS | by construction |
| H3b | hot journal and mismatched page size (crash4) | `repro_hotjournal_crash4.sh`, crashtest2 H3* | PASS | PASS | by construction |
| H4 | plaintext -> encrypted rekey in WAL mode (salt only in the WAL) | shell script, `walsalt2`, crashtest2 H4* | **FAIL** | **FAIL** (walsalt2: 28 -> 14 failures; the crash cases are fixed, the second-connection cases remain) | page-1 salt |
| M1 | truncated database in WAL mode not detected | `zerotamper` | PASS | PASS | |
| M2 | aes256gcm page-1 header not authenticated | `hdrtamper.sh` | PASS | PASS | |
| M2b | aegis/ascon128 page-1 header not authenticated | `hdrtamper.sh` | FAIL (by design until a format bump) | FAIL (same) | |
| M3, M3b | failed key leaves the connection writing plaintext; empty `key=` | `m3repro`, shell | PASS | PASS | |
| M6 | savepoint6: spurious SQLITE_CORRUPT | `repro_savepoint6.sh` | PASS | PASS | |
| M7 | shared-cache ATTACH use-after-free (ASan) | `repro_sharedcache_uaf` | PASS | PASS | |
| M8 | WAL read at offset -24 | `repro_walread_negoffset` | PASS | PASS | by construction (code removed) |
| M9 | partial-page writes from a shim above stored as plaintext | `splitwrite`, crashtest2 M9 | PASS (writes refused); crashtest2 M9: 4 of 4 failed | PASS (writes encrypted and accepted); 0 of 4 | by construction |
| N1 | VLE values of 2.6.x without scope | `vletest` | PASS | PASS | |
| N2 | wrong-key open destroys a hot journal | crashtest2 H3-wrongkey | PASS | PASS | by construction |
| N3 | journal records split by a shim stored as plaintext | crashtest2 M9-journal | **FAIL** (2 of 2) | PASS | by construction |
| N3b | torn page + splitting shim; plaintext through shims | crashtest2 full M9*, `n3repro` (32 modes) | **FAIL** (48 plaintext writes) | PASS (0) | by construction |
| WC | crash in a checkpoint garbles page 1: unopenable | `repro_walcrash_page1` x 8 ciphers | **FAIL** (AEAD 9, aes-cbc 4 of 15) | **FAIL** (AEAD 7, aes-cbc 0 of 15) | page-1 salt |
| C67 | hot journal, page-1 sector garbled before playback | `repro_journal_page1` x 8 ciphers | **FAIL** (AEAD 9 of 15; journal kept; random salt: unopenable for good) | **FAIL** (AEAD 9 of 15 on the first open; the journal is rolled back and the second open recovers every case) | page-1 salt |
| LW / C67b | rc4 / legacy aes-cbc in WAL mode, page size != 4096 | `repro_wal_legacy_pgsz` | PASS (21 residual states are SQLCipher legacy modes with a page size other than `legacy_page_size`, which also fail in rollback mode) | PASS (identical) | |
| WCA | caching shim above MC, encrypted WAL | `repro_mirrorshim_wal` | **FAIL** | PASS | by construction |
| HJ | shim enlarging the 1-byte hot-journal probe skips the guards | `hjshim` (72 cases) | **FAIL** (41) | PASS (0) | by construction |
| WK | wrong key passes the hot-journal key check, playback destroys | `hjfalse` (3000 wrong keys x 9 configurations), `hjwrong1k-modes` | PASS (databases damaged: 0) | PASS (0: every wrong key rolls the journal back as stored) | by construction |
| SC | shared-cache ATTACH replaces the codec | `repro_sc_attach` (35 scenarios, also ASan) | PASS | PASS | |
| super-journal | multi-database commit (regression of an earlier N3 patch) | `repro_superjournal` | PASS | PASS | |
| RH | rekey plays a hot journal back with the new key | `rekeyhot`, `rekeyhot partial`, `rekeyhot2` | PASS | PASS | by construction |
| BK | rekey of a backup source between steps | `bkprekey`, `bkpsame` | PASS | PASS | |
| L14 | salt of a connection keyed while the file is empty | `l14-edge`, `repro_twoconn_*`, `twoconn_pgsz`, `l14-oom` | FAIL | FAIL (identical counts) | page-1 salt |
| L1 | `sqlite3mc_vfs_destroy` vs an open in flight (ASan) | `vfsdestroy*` | FAIL | FAIL | unrelated |
| L2, CC | data races in the AES backend name / ChaCha20 selection (TSan) | `l2static`, `chachainit` | FAIL | FAIL (same) | unrelated |
| L5-L8, L11 | low items (raw-key syntax, URI asserts, ...) | scripts | as before | identical output | unrelated |
| L6 | 64 KiB page hot journal | `hj64` | PASS | PASS | |
| S1 | vpaes on big-endian aarch64 | `vpbe` (qemu) | PASS | PASS | unrelated |
| WK (WAL half) | SQLCipher v1 (no HMAC) in WAL mode: a wrong-key close-time checkpoint | `v1wal` (300 wrong keys) | **FAIL** (300 of 300 databases destroyed) | PASS (0) | by construction |
| (swallowed faults) | allocation / I/O failures without an error | `oomattach`, `oomcrash13`, `ioswallow` | 6 / 5 / 1 | 3 / 3 / 0 | |

### 9.5 Formal checks

- **TLA+** (`RekeyRollback.tla`, `WalKeys.tla` of the 2026-11 formal strand,
  extended with a constant `PagerHooks`: playback writes the journal record as
  stored; the checkpoint copies the frame as stored). TLC, every configuration
  of the old strand once with the old design and once with the new one (68
  runs).
  - Old design: the same violations as in the 2026-11 report (RH, H1 without
    guard, salt residuals, WK, H2 with `hmac_check=0`, H4), plus the new
    invariant `RolledBackOld` ("a rekey that did not commit leaves the database
    readable with the old passphrase").
  - New design, **without** the VFS-era fixes (no RH fix ordering, no H2
    "key verified" gate): no violation in the RH, WK, torn-write and wrong-key
    configurations, nor in the H2 configurations. Still violated: H1 without
    its guard (unrelated to page I/O) and H4 (salt in the WAL).
    `Recoverable` here means a later connection reads the committed data; the
    first connection after a crash can still have derived its key from a salt
    the crash damaged (C67, 9.4).
  - Planted bugs, all caught: playback re-encrypting with the reader's key
    (2 configurations), the rekey journaling with the write key instead of the
    read key (2), the checkpoint re-encrypting (2).
- **CBMC** on the hooks of `sqlite3mc_pager.c`, extracted verbatim, with the
  ciphers stubbed (they assert the buffer and length they get): memory safety,
  no undefined behaviour, and the properties "encryption never changes the page
  in the cache", "a page that fails to decrypt is left all zero", "a
  rollback-journal record is written to the database file exactly as stored,
  whatever the codec state and whether its decryption succeeded", "a hot-journal
  rollback never fails on decryption".
  With the page buffer reduced to the page size of each run (a sound
  reduction: the code only depends on the page size through lengths), CBMC
  proves all properties for page sizes 512 and 1024 (`VERIFICATION
  SUCCESSFUL`, 213 s and 1469 s). Page sizes 2048 and 4096 had run for more
  than 75 minutes without a result when this was written; 8192-65536 were not
  attempted (the bit-precise solver time grows with the buffer).
  Planted bugs, all caught (6): no restore after a failed decryption, using the
  codec buffer without checking `m_storedPgno`, encrypting in place, keeping a
  partly decrypted page, failing a hot rollback on decryption, clamping to the
  larger page size.
- **Lean** (the page-layout proofs of the 2026-11 strand, 56 theorems, still
  build without `sorry`; their references to `sqlite3mcCodec` now point to the
  hooks). 10 new theorems in `Mc/PagerHooks.lean`: the length the hooks pass to
  the ciphers is always a valid page size no larger than the buffer (so the
  layout proofs apply), the playback writes the stored record for every codec
  state and decryption outcome, a hot rollback never fails on decryption, and
  the change counter steps by exactly one per commit for any encryption
  function; two planted-bug theorems show the statements are not vacuous.
  The strand's end-to-end C check of the page layouts (584 cipher
  configurations x page sizes, ASan+UBSan) passes on the branch.

### 9.6 Compatibility across versions

`xver.sh`, 14 cipher configurations (chacha20, its sqleet legacy mode with
1 KiB pages, aes128cbc, aes256cbc, legacy aes128cbc, rc4 with 1 KiB and 8 KiB
pages, sqlcipher in its default and its v4, v3 and v1 legacy modes, ascon128,
aegis, aes256gcm), both directions between main @ e7c32ac and this branch:

| scenario | main to branch | branch to main |
|---|---|---|
| plain database, rollback journal | 14 of 14 read correctly | 14 of 14 |
| WAL database (with an uncheckpointed WAL) | 14 of 14 | 14 of 14 |
| WAL image copied while open | 14 of 14 | 14 of 14 |
| hot journal, opened with the key | 14 of 14 rolled back | 14 of 14 refused (`SQLITE_NOTADB`), journal kept; the branch then rolls it back |
| hot journal, first opened without a key | 14 of 14 damaged (the limitation of section 6) | 14 of 14 refused, journal kept |

Each version against itself passes all five scenarios (main to main shows that
the harness's expectations are those of the old version).

### 9.7 Platforms

See 9.1: x86-64 (gcc, clang, sanitizers, `SQLITE_DEBUG`), s390x (big-endian,
qemu-user), and Windows (win64 and win32 with mingw-w64 under wine). WASI (wasm32-wasi with wasmtime; `SQLITE_OMIT_WAL`, `SQLITE_THREADSAFE=0`):
cryptotest, aestest, crashtest, oomtest, tempfiletest and the shell scripts
pass; vfsstacktest fails its 5 WAL checks because the build has no WAL, as on
main. Not run: macOS, iOS, Android,
Emscripten.


## 10. Known limitations and open items

Confirmed limitations of this branch:

1. **Old hot journals opened without a key** (section 6): the database is left
   half-updated. Follow the upgrade procedure (section 7). (On `combined`,
   `sqlite3mc-run` recognizes such a journal by its checksums and never opens
   the database without the right key while it exists; see
   `docs/auto-encrypt-wrapper.md`, section 5.) Detecting such a
   journal without a key would need the page-1 probes this branch removes; a
   marker in the journal header would need two more edits to SQLite and still
   could not tell an old journal of an encrypted database from a journal of a
   plaintext one.
2. **A hot journal written by this branch makes an older version refuse the
   database** (`SQLITE_NOTADB`, journal kept) until this branch has opened it.
3. **Torn last record of a journal written without sync** (`synchronous=OFF`,
   or a device with `SQLITE_IOCAP_SAFE_APPEND`): during a hot-journal rollback,
   a record whose checksum over the stored bytes fails is also tried as an old
   record (checksum over the plaintext). For the ciphers without a MAC that
   adds a second chance of the weak checksum (a sum of every 200th byte)
   matching a torn record by accident; SQLite's own chance is the same size.
   For the AEAD ciphers the decryption of a torn record fails.
4. **The page-1 salt design is unchanged** (findings H4, WC, C67, L14). The
   salt and, for the ciphers that encrypt all of page 1, the page size are
   still read from the database file when the key is set. Two things improve:
   a hot journal is rolled back even when that salt is damaged, so the next
   open works (main kept the journal and stayed unopenable with a random salt);
   and in WAL mode a connection with a wrong or stale key cannot damage the
   database at checkpoint. The first open after such a crash still fails with
   `SQLITE_NOTADB`.
5. **`.recover`**: fixed in the shell (section 9.2). The recover extension as a
   library (`ext/recover`, not part of SQLite3 Multiple Ciphers) has the same
   limitation with any page encryption at the pager; this is worth reporting to
   SQLite, since it affects SEE in the same way.
6. **Atomic-write builds** (`SQLITE_ENABLE_ATOMIC_WRITE`,
   `SQLITE_ENABLE_BATCH_ATOMIC_WRITE`) are still refused by `sqlite3mc.c`, and the
   VFS still masks the ATOMIC device capabilities. The reason for both (the
   VFS could not encrypt an in-memory journal spilled to disk) is gone, and
   the hooks P13 and P14 exist for these builds and compile, but they have not
   been tested; lifting the refusal is a separate step.
7. **The statement journal** is not encrypted by the codec but by the VFS's
   temporary-file encryption (as every temporary file on main). With
   `SQLITE3MC_ENCRYPT_TEMP_FILES=0` it is plaintext when it spills to disk, as on
   main; 3.31 encrypted it with the codec.

Found during this work:

- **Fixed in this branch (own code)**: the first version of the change-counter
  hook was not idempotent (two increments per commit; caught by pagerhooktest);
  the first version of the never-written-page rule used `Pager.dbOrigSize` and
  failed with `SQLITE_FCNTL_CHUNK_SIZE` (caught by crashtest's autovacuum-chunk
  scenarios; fixed by `sqlite3mcPagerBegin`); the shell's `.recover` lost the
  values on overflow pages (caught by SQLite's recover1 tests; fixed by the
  shell stage, item 5).
- **Upstream (SQLite), exposed by this branch**: the recover extension does not
  learn the reserved bytes when its wrapper attempt fails (item 5).
- **Upstream (SQLite3 Multiple Ciphers), unrelated, unchanged**: the
  `remove-nres-local` stage of `scripts/rekeyvacuum.sh` (`grep -v "nRes = "`)
  also deletes SQLite's line `if( nNew>=0 && nNew<=255 ) nRes = nNew;` from the
  copy of `sqlite3RunVacuum` (known since the 2026-11 report; harmless for
  rekey, which never takes that path). The race between `sqlite3mc_vfs_destroy`
  and an open in flight (L1) remains.
- **On main, not on this branch**: an I/O error at one particular call of
  `PRAGMA rekey=''` (removing the encryption) leaves a database that opens
  neither with nor without the key, for every cipher with a per-page nonce
  (fault sweep, 9.3). Not analysed further; the VFS code involved is removed by
  this branch.

## 11. The commits

The series reads in this order (`git log --reverse e7c32ac..pager-hooks`).
Until the switch the hooks find no codec in the pager and do nothing, so every
commit builds and passes the tests (9.1).

**Delivery and interface**

1. Patch script: keep the edits to sqlite3.c as one unified diff
1. Declare the functions called from patched SQLite in sqlite3mc_hooks.h
1. Give the pager a slot for the codec (3.31: Pager.pCodec)

**Hook sites (inert until the switch)**

1. Pager hook: decrypt pages in readDbPage() (3.31: CODEC1 mode 3)
1. Pager hook: encrypt pages in pager_write_pagelist() (3.31: CODEC2 mode 6)
1. Pager hook: journal encrypted pages, checksum over them (3.31: CODEC2 mode 7)
1. Pager hook: roll back by writing journal records as stored (3.31 playback)
1. Pager hooks: change counter and direct write of page 1
1. Pager hooks: write the empty pages that extend the file encrypted
1. Pager hook: remember the database size when a write transaction starts

**The switch**

1. Move the codec from the VFS to the pager: the pager hooks take over
1. Pager hooks: WAL frame writes use sqlite3mcPagerEncrypt() as well

**Removing what the VFS no longer needs**

1. VFS: remove the page encryption of the main database file
1. VFS: remove the journal and WAL framing and the hot-journal guards
1. VFS: no codec and no list of main database files
1. Remove the old codec callback sqlite3mcCodec()

**Tests**

1. Tests: pagerhooktest for what page encryption at the pager guarantees

**Follow-ups**

1. sqlite3mc_hooks.h: list sqlite3mcPagerHasCodec with the guards it serves
1. VFS: say why the ATOMIC capabilities are still masked
1. Shell: .recover needs the reserved bytes of an encrypted database

**Documentation**

1. docs/pager-hooks.md (this file)
