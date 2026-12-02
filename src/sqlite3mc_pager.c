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
