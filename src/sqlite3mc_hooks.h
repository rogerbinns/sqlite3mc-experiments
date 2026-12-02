/*
** Name:        sqlite3mc_hooks.h
** Purpose:     Functions of SQLite3 Multiple Ciphers called from the patched SQLite
** Created:     2026-12-02
** License:     MIT
**
** scripts/patchsqlite3.patch edits the SQLite amalgamation in a few places so
** that it calls into SQLite3 Multiple Ciphers. This header declares every
** function called from those edits; nothing else in SQLite refers to SQLite3
** Multiple Ciphers.
**
** The patched sqlite3.c includes this header directly after sqliteInt.h, so
** SQLite's internal types (Pager, PgHdr, Pgno, ...) can be used here. The
** functions are implemented in the SQLite3 Multiple Ciphers sources, which are
** compiled in the same translation unit as SQLite (see sqlite3mc.c).
*/

#ifndef SQLITE3MC_HOOKS_H_
#define SQLITE3MC_HOOKS_H_

/*
** Opening a database and attaching one: keys and cipher configuration given as
** URI parameters or in ATTACH ... KEY, and the check that the requested VFS
** can encrypt (it creates "multipleciphers-<vfs>" on demand).
*/
SQLITE_PRIVATE int sqlite3mcCheckVfs(const char*);
SQLITE_PRIVATE int sqlite3mcHandleMainKey(sqlite3*, const char*);
SQLITE_PRIVATE int sqlite3mcHandleAttachKey(sqlite3*, const char*, const char*, sqlite3_value*, char**);

/*
** PRAGMA statements: the cipher configuration pragmas (key, rekey, cipher, ...)
** are handled before SQLITE_FCNTL_PRAGMA reaches the VFS.
*/
SQLITE_PRIVATE int sqlite3mcFileControlPragma(sqlite3*, const char*, int, void*);

/*
** Page encryption (sqlite3mc_pager.c).
**
** Pager.mcCodec holds the codec of an encrypted database (3.31: Pager.pCodec);
** sqlite3mcPagerClose() frees it when the pager is closed.
*/
SQLITE_PRIVATE void sqlite3mcPagerClose(Pager* pPager);

/*
** Reading a page: readDbPage() decrypts the page it read from the database
** file or from a WAL frame.
*/
SQLITE_PRIVATE int sqlite3mcPagerDecrypt(PgHdr* pPg);

/*
** sqlite3PagerBegin() calls sqlite3mcPagerBegin() when a write transaction
** starts, to remember the size of the database for sqlite3mcPagerDecrypt().
*/
SQLITE_PRIVATE void sqlite3mcPagerBegin(Pager* pPager);

/*
** Writing a page: the pager and the WAL write the encrypted copy that
** sqlite3mcPagerEncrypt() returns, instead of the page in the cache.
*/
#define SQLITE3MC_ENCRYPT_DB      6   /* database file or WAL frame (3.31: mode 6) */
#define SQLITE3MC_ENCRYPT_JOURNAL 7   /* rollback journal record (3.31: mode 7) */
SQLITE_PRIVATE void* sqlite3mcPagerEncrypt(Pager* pPager, void* pData, Pgno pgno, int eTarget, int* pRc);

/*
** The file change counter of page 1 counts on from the plaintext value, not
** from the encrypted bytes that Pager.dbFileVers holds.
*/
SQLITE_PRIVATE u32 sqlite3mcPagerChangeCounter(PgHdr* pPg);

/*
** Rolling back: pager_playback_one_page() writes a rollback-journal record back
** to the database file as it is stored, and decrypts it for the page cache.
** sqlite3mcPagerOldJournalChecksum() recognizes the records of a hot journal
** left by a version before the pager hooks.
*/
SQLITE_PRIVATE int sqlite3mcPagerOldJournalChecksum(Pager* pPager, Pgno pgno, const void* aData, u32 cksum);
SQLITE_PRIVATE int sqlite3mcPagerPlaybackDecrypt(Pager* pPager, Pgno pgno, void* aData, int isMainJrnl);
SQLITE_PRIVATE int sqlite3mcPagerPlaybackWrite(Pager* pPager, Pgno pgno, void* aData, int isMainJrnl, i64 ofst);

/*
** Temporary files have no codec: the VFS encrypts them with a key of their own
** if any database of the connection is encrypted (or encrypt_temp_db is set).
*/
SQLITE_PRIVATE int sqlite3mcOpenTempFile(Pager* pPager, sqlite3_file* pFile);
SQLITE_PRIVATE int sqlite3mcOpenTempJournal(sqlite3* pDb, sqlite3_file* pFile);

/*
** Guards: memory-mapped I/O and direct overflow reads, which would bypass the
** decryption, are not used for an encrypted database (setGetterMethod,
** sqlite3PagerDirectReadOk); a backup between databases with different page
** layouts is refused; VACUUM does not change the page size of an encrypted
** database.
*/
SQLITE_PRIVATE int sqlite3mcPagerHasCodec(Pager* pPager);
SQLITE_PRIVATE int sqlite3mcIsBackupSupported(sqlite3*, const char*, sqlite3*, const char*);
SQLITE_PRIVATE void sqlite3mcCodecGetKey(sqlite3* db, int nDb, void** zKey, int* nKey);

/*
** Plaintext write hook (codechooks.c): sqlite3_step() calls
** sqlite3mcBeforeStep() before it runs a statement. If the statement will
** write to a database file without encryption and a hook is installed with
** sqlite3mc_plaintext_write_hook(), the hook may encrypt that database first;
** an error from it is returned by sqlite3_step() without running the statement.
*/
SQLITE_PRIVATE int sqlite3mcBeforeStep(sqlite3_stmt* pStmt);

/*
** Library initialization and the built-in extensions of every connection.
*/
SQLITE_PRIVATE void sqlite3mcInitMemoryMethods();
SQLITE_PRIVATE int sqlite3mc_builtin_extensions(sqlite3* db);

#endif /* SQLITE3MC_HOOKS_H_ */
