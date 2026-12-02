/*
** Name:        sqlite3mc_pager.c
** Purpose:     Page encryption at the SQLite pager
** Created:     2026-12-02
** License:     MIT
**
** The pager hooks declared in sqlite3mc_hooks.h. They are called from the
** places in pager.c and wal.c where SQLite up to version 3.31 called its codec
** (the CODEC1 and CODEC2 macros); docs/pager-hooks.md lists every call site.
**
** The codec of a database belongs to its pager (Pager.mcCodec, 3.31: the
** pager's pCodec), as the page cache does. With shared cache, all connections
** that use the database file share the pager, and therefore the codec.
*/

/*
** Free the codec when the pager is closed.
**
** Called from sqlite3PagerClose() after the pager has rolled back an open
** transaction and closed its files: nothing reads or writes a page anymore.
** (3.31: "if( pPager->xCodecFree ) pPager->xCodecFree(pPager->pCodec);")
*/
SQLITE_PRIVATE void sqlite3mcPagerClose(Pager* pPager)
{
  if (pPager->mcCodec != NULL)
  {
    sqlite3mcCodecFree(pPager->mcCodec);
    pPager->mcCodec = NULL;
  }
}

/*
** The codec of the database of a pager, or NULL if the database is not
** encrypted.
*/
static Codec* mcPagerCodec(Pager* pPager)
{
  Codec* codec = (Codec*) pPager->mcCodec;
  return (codec != NULL && sqlite3mcIsEncrypted(codec)) ? codec : NULL;
}

SQLITE_PRIVATE int sqlite3mcPagerHasCodec(Pager* pPager)
{
  return mcPagerCodec(pPager) != NULL;
}

/*
** sqlite3_backup_init(): a backup copies plaintext pages from the source's
** cache into the destination's, where they are encrypted again; this works only
** if both databases have the same page size and reserved bytes. Returns 1 if
** the backup is possible: both databases are plain, or both are encrypted with
** the same page layout. (3.31: the codec checks in backup.c)
*/
SQLITE_PRIVATE int sqlite3mcIsBackupSupported(sqlite3* pSrc, const char* zSrc, sqlite3* pDest, const char* zDest)
{
  int ok = 1;
  if (pSrc != pDest)
  {
    Codec* codecSrc = sqlite3mcGetCodec(pSrc, zSrc);
    Codec* codecDest = sqlite3mcGetCodec(pDest, zDest);
    if (codecSrc && codecDest)
    {
      /* Both databases have a codec, are encrypted, and have the same page size */
      ok = sqlite3mcIsEncrypted(codecSrc) && sqlite3mcIsEncrypted(codecDest) &&
           (sqlite3mcGetPageSizeReadCipher(codecSrc) == sqlite3mcGetPageSizeWriteCipher(codecDest)) &&
           (sqlite3mcGetReservedReadCipher(codecSrc) == sqlite3mcGetReservedWriteCipher(codecDest));
    }
    else
    {
      /* At least one database has no codec */
      /* Backup supported if both databases are plain databases */
      ok = !codecSrc && !codecDest;
    }
  }
  return ok;
}

/*
** The pager of database zDbName (NULL: "main") of a connection, or NULL.
*/
static Pager* mcDbPager(sqlite3* db, const char* zDbName)
{
  int iDb = (zDbName != NULL) ? sqlite3FindDbName(db, zDbName) : 0;
  Btree* pBt = (iDb >= 0 && iDb < db->nDb) ? db->aDb[iDb].pBt : NULL;
  return (pBt != NULL) ? sqlite3BtreePager(pBt) : NULL;
}

/*
** The codec of database zDbName of a connection, or NULL.
*/
SQLITE_PRIVATE Codec* sqlite3mcGetCodec(sqlite3* db, const char* zDbName)
{
  Pager* pPager = mcDbPager(db, zDbName);
  return (pPager != NULL) ? (Codec*) pPager->mcCodec : NULL;
}

SQLITE_PRIVATE Codec* sqlite3mcGetMainCodec(sqlite3* db)
{
  return sqlite3mcGetCodec(db, "main");
}

/*
** Give database zDbName of a connection a new codec, or none (codec NULL). The
** previous codec is freed. If the database does not exist, the codec is freed.
** (3.31: sqlite3PagerSetCodec)
**
** The pages in the cache were decrypted with the previous codec and are
** discarded. Memory-mapped reads would bypass the decryption: the page getter
** is chosen again (see the edits in setGetterMethod).
**
** The caller holds the mutexes of the connection and of its b-trees. With
** shared cache, the codec is shared by all connections that use the file; a
** new key of another connection must not replace it (sqlite3mcAttachShared).
*/
SQLITE_PRIVATE void sqlite3mcSetCodec(sqlite3* db, const char* zDbName, Codec* codec)
{
  Pager* pPager = mcDbPager(db, zDbName);
  Codec* prevCodec;
  if (pPager == NULL)
  {
    sqlite3mcCodecFree(codec);
    return;
  }
  prevCodec = (Codec*) pPager->mcCodec;
  pPager->mcCodec = codec;
  sqlite3PagerClearCache(pPager);
  setGetterMethod(pPager);
  if (prevCodec != NULL && prevCodec != codec)
  {
    sqlite3mcCodecFree(prevCodec);
  }
}

/*
** Remember the plaintext change counter of page 1 with the bytes 24..39 of the
** encrypted page 1 (see sqlite3mcPagerChangeCounter).
*/
static void mcRememberFileCounter(Codec* codec, const u8* fileVers, const u8* plainPage1)
{
  memcpy(codec->m_fileVers, fileVers, sizeof(codec->m_fileVers));
  codec->m_fileCounter = sqlite3Get4byte(plainPage1 + 24);
  codec->m_hasFileCounter = 1;
}

static int mcIsAllZero(const unsigned char* data, int n)
{
  return n > 0 && data[0] == 0 && memcmp(data, data + 1, n - 1) == 0;
}

/*
** sqlite3PagerBegin(): a write transaction starts. Remember the size of the
** database, for the never-written pages that sqlite3mcPagerDecrypt() accepts.
**
** Pager.dbOrigSize, the size of the database file, is not that size: a file
** extended in chunks (SQLITE_FCNTL_CHUNK_SIZE) or after a size hint is longer
** than the database, and the pages behind the database are zeros. The size
** SQLite uses is the one in the header of page 1 (bytes 28..31), if it is
** valid, as in lockBtree(): the b-tree has just read page 1 to start the
** transaction, so it is in the cache.
*/
SQLITE_PRIVATE void sqlite3mcPagerBegin(Pager* pPager)
{
  Codec* codec = mcPagerCodec(pPager);
  Pgno nPages = pPager->dbOrigSize;
  PgHdr* pPage1;

  if (codec == NULL)
  {
    return;
  }
  pPage1 = (nPages > 0) ? sqlite3PagerLookup(pPager, 1) : NULL;
  if (pPage1 != NULL)
  {
    const u8* header = (const u8*) pPage1->pData;
    Pgno nHeader = sqlite3Get4byte(header + 28);
    if (memcmp(header + 24, header + 92, 4) == 0 && nHeader > 0 && nHeader < nPages)
    {
      nPages = nHeader;
    }
    sqlite3PagerUnrefNotNull(pPage1);
  }
  codec->m_nPagesTxnStart = nPages;
}

/*
** readDbPage(): decrypt a page that was just read from the database file or
** from a WAL frame.
** (3.31: "CODEC1(pPager, pPg->pData, pPg->pgno, 3, rc = SQLITE_NOMEM_BKPT);",
** at the same place: after Pager.dbFileVers took bytes 24..39 of page 1 as
** they are in the file, which is what sqlite3PagerSharedLock() compares them
** with.)
**
** A page that was never written is all zero and is not decrypted. Every
** written page has a nonce or a MAC and is never all zero in its encrypted
** form, but SQLite reads pages that it allocated in the current write
** transaction and has not written yet (for example after moving pages in
** auto-vacuum mode, or always with secure_delete, which SQLite3 Multiple
** Ciphers sets); they are holes in the file, lie behind its end, or are the
** zeros of a file extended in chunks (SQLITE_FCNTL_CHUNK_SIZE), and SQLite
** expects zeros. Such a page can only lie above the size the database had
** when the write transaction started (see sqlite3mcPagerBegin). Any other
** all-zero page is damage, and decrypting it fails for the ciphers with a MAC.
**
** A WAL frame holds a page of the WAL's page size. sqlite3WalReadFrame() reads
** at most that many bytes, which is less than the pager's page size while the
** real page size of a database that encrypts all of page 1 is not known yet:
** only those bytes are decrypted.
*/
SQLITE_PRIVATE int sqlite3mcPagerDecrypt(PgHdr* pPg)
{
  Pager* pPager = pPg->pPager;
  Codec* codec = mcPagerCodec(pPager);
  unsigned char* data = (unsigned char*) pPg->pData;
  int nData = (int) pPager->pageSize;
  int rc;

  if (codec == NULL || !sqlite3mcHasReadCipher(codec))
  {
    return SQLITE_OK;
  }
  if (pPager->eState >= PAGER_WRITER_LOCKED && pPg->pgno > codec->m_nPagesTxnStart && mcIsAllZero(data, nData))
  {
    return SQLITE_OK;
  }
#ifndef SQLITE_OMIT_WAL
  if (pagerUseWal(pPager))
  {
    int walPageSize = walPagesize(pPager->pWal);
    if (walPageSize > 0 && walPageSize < nData) nData = walPageSize;
  }
#endif
  rc = sqlite3mcDecrypt(codec, (int) pPg->pgno, data, nData);
  if (rc != SQLITE_OK)
  {
    /* Never leave a partly decrypted page behind */
    memset(data, 0, pPager->pageSize);
  }
  else if (pPg->pgno == 1)
  {
    /* readDbPage() has just copied the file's bytes 24..39 to Pager.dbFileVers */
    mcRememberFileCounter(codec, (const u8*) pPager->dbFileVers, data);
  }
  return rc;
}

/*
** Encrypt a page image for writing it (3.31: CODEC2, which also returned an
** encrypted copy).
**
**   SQLITE3MC_ENCRYPT_DB       for the database file or a WAL frame: encrypted
**                              with the write cipher (3.31: mode 6)
**   SQLITE3MC_ENCRYPT_JOURNAL  for the rollback journal: encrypted with the read
**                              cipher (3.31: mode 7). The journal keeps the
**                              content of the database file, which is encrypted
**                              with the read cipher; the two ciphers differ only
**                              while the database is rekeyed.
**
** The page is encrypted with its page number in the database, also in the
** journal and the WAL. Pages are therefore copied between these files as they
** are: a checkpoint and a rollback need neither the key nor the plaintext.
**
** Returns the image to write: pData itself if the database is not encrypted
** (or the cipher in question is not set, as when encrypting a plaintext or
** decrypting an encrypted database), otherwise an encrypted copy in the codec's
** page buffer, valid until the next call for this database. pData, the page in
** the cache, is not changed. On failure returns NULL and sets *pRc.
*/
SQLITE_PRIVATE void* sqlite3mcPagerEncrypt(Pager* pPager, void* pData, Pgno pgno, int eTarget, int* pRc)
{
  Codec* codec = mcPagerCodec(pPager);
  int useWriteCipher = (eTarget == SQLITE3MC_ENCRYPT_DB);
  unsigned char* buffer;
  int rc;

  assert(eTarget == SQLITE3MC_ENCRYPT_DB || eTarget == SQLITE3MC_ENCRYPT_JOURNAL);
  if (codec == NULL)
  {
    return pData;
  }
  if (useWriteCipher ? !sqlite3mcHasWriteCipher(codec) : !sqlite3mcHasReadCipher(codec))
  {
    return pData;
  }
  buffer = sqlite3mcGetPageBuffer(codec);
  codec->m_storedPgno = 0;   /* the buffer no longer holds a journal record */
  memcpy(buffer, pData, pPager->pageSize);
  rc = sqlite3mcEncrypt(codec, (int) pgno, buffer, (int) pPager->pageSize, useWriteCipher);
  if (rc != SQLITE_OK)
  {
    *pRc = rc;
    return NULL;
  }
  if (pgno == 1 && useWriteCipher && !pagerUseWal(pPager))
  {
    /* Page 1 goes to the database file, and Pager.dbFileVers will take its bytes 24..39 */
    mcRememberFileCounter(codec, buffer + 24, (const u8*) pData);
  }
  return buffer;
}

/*
** Journal playback, pager_playback_one_page()
**
** A record of the rollback journal holds the page encrypted with the read
** cipher, as the database file had it (sqlite3mcPagerEncrypt). A record of the
** statement journal holds the plaintext: SQLite keeps that journal in memory
** or in a temporary file, which the VFS encrypts with a key of its own.
**
** As in 3.31, a rollback-journal record is written back to the database file
** as it is stored ("This is usually safe even for an encrypted database - as
** the data was encrypted before it was written to the journal file", pager.c),
** and only the copies of it that SQLite uses otherwise (page cache, backup,
** the reserved-bytes value of page 1) are decrypted. A hot-journal rollback
** therefore needs no key, and a wrong key cannot damage the database.
*/

/*
** The checksum of a rollback-journal record does not match. Accept the record
** if it was written by a version before the pager hooks.
**
** Those versions encrypted the page in the VFS, after SQLite had computed the
** checksum over the plaintext; the encrypted page itself is the same as now.
** Such a journal can only be found as a hot journal (pager state OPEN), left
** by a crash before an upgrade. With the key, the checksum of the plaintext
** identifies the record; without the key it cannot be verified, and SQLite
** takes the record for the end of the journal, as for any record whose
** checksum does not match (see docs/pager-hooks.md, "Upgrading").
*/
SQLITE_PRIVATE int sqlite3mcPagerOldJournalChecksum(Pager* pPager, Pgno pgno, const void* aData, u32 cksum)
{
  Codec* codec = mcPagerCodec(pPager);
  unsigned char* page;
  int ok;

  if (pPager->eState != PAGER_OPEN || codec == NULL || !sqlite3mcHasReadCipher(codec))
  {
    return 0;
  }
  page = sqlite3mcGetPageBuffer(codec);
  codec->m_storedPgno = 0;
  memcpy(page, aData, pPager->pageSize);
  ok = sqlite3mcDecrypt(codec, (int) pgno, page, (int) pPager->pageSize) == SQLITE_OK &&
       pager_cksum(pPager, page) == cksum;
  sqlite3mcSecureZeroMemory(page, pPager->pageSize);
  return ok;
}

/*
** Decrypt a rollback-journal record in place, after its checksum was verified,
** so that the rest of pager_playback_one_page() sees the plaintext, as it
** expects. The record as stored is kept in the codec's page buffer for
** sqlite3mcPagerPlaybackWrite().
**
** If the record cannot be decrypted during a hot-journal rollback (wrong key),
** it is left as stored: the page cache is empty then, and the database file
** gets the stored record in any case. Otherwise a failure is an error.
*/
SQLITE_PRIVATE int sqlite3mcPagerPlaybackDecrypt(Pager* pPager, Pgno pgno, void* aData, int isMainJrnl)
{
  Codec* codec = mcPagerCodec(pPager);
  unsigned char* stored;
  int rc;

  if (codec == NULL)
  {
    return SQLITE_OK;
  }
  codec->m_storedPgno = 0;
  if (!isMainJrnl || !sqlite3mcHasReadCipher(codec))
  {
    /* Statement journal, or a journal written while a plaintext database was being encrypted */
    return SQLITE_OK;
  }
  stored = sqlite3mcGetPageBuffer(codec);
  memcpy(stored, aData, pPager->pageSize);
  rc = sqlite3mcDecrypt(codec, (int) pgno, (unsigned char*) aData, (int) pPager->pageSize);
  if (rc == SQLITE_OK)
  {
    codec->m_storedPgno = pgno;
  }
  else
  {
    memcpy(aData, stored, pPager->pageSize);
    if (pPager->eState == PAGER_OPEN) rc = SQLITE_OK;
  }
  return rc;
}

/*
** Write a journal record back to the database file (replaces the call
** "sqlite3OsWrite(pPager->fd, aData, pPager->pageSize, ofst)"):
** - a rollback-journal record as it is stored in the journal;
** - a statement-journal record encrypted with the write cipher, like every page
**   that goes to the database file. (3.31 encrypted a record of a statement
**   journal kept in memory with mode 7, the read cipher. The two ciphers
**   differ only while a database is rekeyed, which uses no statement journal.)
*/
SQLITE_PRIVATE int sqlite3mcPagerPlaybackWrite(Pager* pPager, Pgno pgno, void* aData, int isMainJrnl, i64 ofst)
{
  Codec* codec = mcPagerCodec(pPager);
  void* pImage = aData;
  int rc = SQLITE_OK;

  if (codec != NULL)
  {
    if (isMainJrnl)
    {
      if (codec->m_storedPgno == pgno)
      {
        pImage = sqlite3mcGetPageBuffer(codec);   /* kept by sqlite3mcPagerPlaybackDecrypt */
      }
    }
    else
    {
      pImage = sqlite3mcPagerEncrypt(pPager, aData, pgno, SQLITE3MC_ENCRYPT_DB, &rc);
      if (pImage == NULL) return rc;
    }
    codec->m_storedPgno = 0;
  }
  return sqlite3OsWrite(pPager->fd, pImage, pPager->pageSize, ofst);
}

/*
** pager_write_changecounter(): the value of the file change counter (bytes
** 24..27 of page 1) to increment.
**
** SQLite takes it from Pager.dbFileVers, its copy of bytes 24..39 of page 1 as
** they are in the file, so that calling pager_write_changecounter() more than
** once in a transaction writes the same value. For an encrypted database these
** bytes are encrypted, and SQLite up to 3.31 counted on from the ciphertext.
** For a cipher without a nonce (aes128cbc, aes256cbc, rc4) the ciphertext is a
** function of the plaintext, so "ciphertext + 1" can run into a cycle and give
** the file bytes of an earlier version again; another connection would then
** miss a change and use its stale cache.
**
** Whenever page 1 is decrypted after it was read, or encrypted to be written to
** the database file, the codec remembers its plaintext counter together with
** its encrypted bytes 24..39 (mcRememberFileCounter). If Pager.dbFileVers
** still holds those bytes, the plaintext counter belongs to it and is returned:
** the same value an unencrypted database would count on from. Otherwise
** Pager.dbFileVers is used as it is (after a rollback it holds the plaintext,
** after a failed read 0xff bytes).
*/
SQLITE_PRIVATE u32 sqlite3mcPagerChangeCounter(PgHdr* pPg)
{
  Pager* pPager = pPg->pPager;
  Codec* codec = mcPagerCodec(pPager);
  if (codec != NULL && codec->m_hasFileCounter &&
      memcmp(codec->m_fileVers, pPager->dbFileVers, sizeof(codec->m_fileVers)) == 0)
  {
    return codec->m_fileCounter;
  }
  return sqlite3Get4byte((u8*) pPager->dbFileVers);
}
