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

static int mcIsAllZero(const unsigned char* data, int n)
{
  return n > 0 && data[0] == 0 && memcmp(data, data + 1, n - 1) == 0;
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
** auto-vacuum mode); they are holes in the file or lie behind its end, and
** SQLite expects zeros. Such a page can only lie above the size the database
** had when the write transaction started (Pager.dbOrigSize). Any other all-zero
** page is damage, and decrypting it fails for the ciphers with a MAC.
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
  if (pPager->eState >= PAGER_WRITER_LOCKED && pPg->pgno > pPager->dbOrigSize && mcIsAllZero(data, nData))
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
  memcpy(buffer, pData, pPager->pageSize);
  rc = sqlite3mcEncrypt(codec, (int) pgno, buffer, (int) pPager->pageSize, useWriteCipher);
  if (rc != SQLITE_OK)
  {
    *pRc = rc;
    return NULL;
  }
  return buffer;
}
