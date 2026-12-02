/*
** Smoke test of an installed SQLite3 Multiple Ciphers package: build it with
** the flags of the pkg-config file and run it (see smoketest.sh).
**
**   cc smoketest.c $(pkg-config --cflags --libs sqlite3mc) -o smoketest
**   ./smoketest /tmp/test.db
**
** It creates an encrypted database, checks that the file is not plain
** SQLite, reopens it with the right key, with a wrong key and with no key,
** and rekeys it. Exit status 0 means success.
*/
#include <sqlite3mc.h>   /* from -I<includedir>/sqlite3mc; includes sqlite3.h */
#include <stdio.h>
#include <string.h>

static int fail(const char* what, sqlite3* db)
{
  fprintf(stderr, "FAIL: %s: %s\n", what, db ? sqlite3_errmsg(db) : "");
  return 1;
}

static int openKeyed(const char* path, const char* key, sqlite3** pDb)
{
  int rc = sqlite3_open(path, pDb);
  if (rc == SQLITE_OK && key != NULL)
    rc = sqlite3_key(*pDb, key, (int) strlen(key));
  return rc;
}

static int countRows(sqlite3* db, int* pCount)
{
  sqlite3_stmt* stmt = NULL;
  int rc = sqlite3_prepare_v2(db, "SELECT count(*) FROM t WHERE x = 'secret data'", -1, &stmt, NULL);
  if (rc == SQLITE_OK && (rc = sqlite3_step(stmt)) == SQLITE_ROW)
  {
    *pCount = sqlite3_column_int(stmt, 0);
    rc = SQLITE_OK;
  }
  sqlite3_finalize(stmt);
  return rc;
}

static void printPragma(sqlite3* db, const char* sql)
{
  sqlite3_stmt* stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW)
    printf("%s -> %s\n", sql, (const char*) sqlite3_column_text(stmt, 0));
  sqlite3_finalize(stmt);
}

int main(int argc, char** argv)
{
  const char* path = argc > 1 ? argv[1] : "smoketest.db";
  sqlite3* db = NULL;
  int count = 0;
  char header[16] = { 0 };
  FILE* f;

  printf("SQLite %s, %s\n", sqlite3_libversion(), sqlite3mc_version());
  remove(path);

  /* Create an encrypted database (default cipher scheme) */
  if (openKeyed(path, "correct horse", &db) != SQLITE_OK) return fail("open/key", db);
  printPragma(db, "PRAGMA cipher");
  printPragma(db, "PRAGMA mc_crypto_info");
  if (sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES ('secret data');", NULL, NULL, NULL) != SQLITE_OK)
    return fail("create", db);
  sqlite3_close(db);

  /* The file must not be a plain SQLite database */
  f = fopen(path, "rb");
  if (f == NULL || fread(header, 1, 16, f) != 16) return fail("read header", NULL);
  fclose(f);
  if (memcmp(header, "SQLite format 3", 16) == 0) return fail("database is not encrypted", NULL);

  /* Right key */
  if (openKeyed(path, "correct horse", &db) != SQLITE_OK || countRows(db, &count) != SQLITE_OK || count != 1)
    return fail("reopen with the key", db);
  sqlite3_close(db);

  /* Wrong key and no key: SQLITE_NOTADB */
  if (openKeyed(path, "wrong horse", &db) != SQLITE_OK || countRows(db, &count) != SQLITE_NOTADB)
    return fail("a wrong key was accepted", db);
  sqlite3_close(db);
  if (openKeyed(path, NULL, &db) != SQLITE_OK || countRows(db, &count) != SQLITE_NOTADB)
    return fail("opened without the key", db);
  sqlite3_close(db);

  /* Rekey, then the new key works and the old one does not */
  if (openKeyed(path, "correct horse", &db) != SQLITE_OK || sqlite3_rekey(db, "battery staple", 14) != SQLITE_OK)
    return fail("rekey", db);
  sqlite3_close(db);
  if (openKeyed(path, "battery staple", &db) != SQLITE_OK || countRows(db, &count) != SQLITE_OK || count != 1)
    return fail("reopen with the new key", db);
  sqlite3_close(db);
  if (openKeyed(path, "correct horse", &db) != SQLITE_OK || countRows(db, &count) != SQLITE_NOTADB)
    return fail("the old key still works", db);
  sqlite3_close(db);

  printf("smoketest: OK\n");
  return 0;
}
