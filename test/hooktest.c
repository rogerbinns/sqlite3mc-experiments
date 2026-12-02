/*
** Test: key hook and plaintext write hook (src/codechooks.c)
**
** Checks the documented behaviour of sqlite3mc_key_hook and
** sqlite3mc_plaintext_write_hook:
**   - the key hook supplies the key at open and at ATTACH, is not called
**     when the URI has a key, can refuse a database with its own message,
**     and SQLITE_OK / SQLITE_NOTFOUND decide whether ATTACH falls back to
**     the key of the main database;
**   - the write hook is called before the first write to a plaintext
**     database (autocommit, deferred BEGIN, BEGIN IMMEDIATE), may encrypt
**     it with sqlite3_rekey_v2 when idle, gets no IDLE flag while another
**     statement runs, can make the statement fail, and is not called for
**     reads, encrypted databases or temporary tables.
**
** Usage: ./hooktest [directory for the test databases]
*/

#include "sqlite3mc.c"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int nFail = 0;
static int nPass = 0;
static char zDir[512] = ".";

#define CHECK(cond, ...) do { \
    if (cond) { ++nPass; } \
    else { ++nFail; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
  } while (0)

static char* dbPath(const char* name)
{
  static char buf[4][600];
  static int i = 0;
  char* p = buf[i++ & 3];
  snprintf(p, 600, "%s/%s", zDir, name);
  return p;
}

static void removeDb(const char* path)
{
  char buf[700];
  remove(path);
  snprintf(buf, sizeof(buf), "%s-journal", path); remove(buf);
  snprintf(buf, sizeof(buf), "%s-wal", path); remove(buf);
  snprintf(buf, sizeof(buf), "%s-shm", path); remove(buf);
}

static int runSql(sqlite3* db, const char* sql)
{
  char* err = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
  if (rc != SQLITE_OK) printf("  (sql '%s': %s)\n", sql, err ? err : "?");
  sqlite3_free(err);
  return rc;
}

static int countRows(sqlite3* db, const char* table)
{
  sqlite3_stmt* st;
  char sql[200];
  int n = -1;
  snprintf(sql, sizeof(sql), "SELECT count(*) FROM %s", table);
  if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
    n = sqlite3_column_int(st, 0);
  sqlite3_finalize(st);
  return n;
}

/* Open without hooks (key may be NULL) and count the rows of t; -1 if unreadable */
static int rowsWithKey(const char* path, const char* key)
{
  sqlite3* db;
  int n = -1;
  if (sqlite3_open(path, &db) == SQLITE_OK)
  {
    if (key == NULL || sqlite3_key(db, key, (int) strlen(key)) == SQLITE_OK)
      n = countRows(db, "t");
  }
  sqlite3_close(db);
  return n;
}

/* The write hook currently installed (makeDb removes it while it creates a database) */
static sqlite3mc_plaintext_write_hook_fn curWriteHook = NULL;
static void* curWriteArg = NULL;

static void makeDb(const char* path, const char* key, int nRows, int wal)
{
  sqlite3* db;
  char sql[200];
  int i;
  sqlite3mc_plaintext_write_hook(NULL, NULL);
  removeDb(path);
  sqlite3_open(path, &db);
  if (key) sqlite3_key(db, key, (int) strlen(key));
  if (wal) runSql(db, "PRAGMA journal_mode=WAL");
  runSql(db, "CREATE TABLE t(x)");
  for (i = 0; i < nRows; ++i)
  {
    snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d)", i);
    runSql(db, sql);
  }
  sqlite3_close(db);
  sqlite3mc_plaintext_write_hook(curWriteHook, curWriteArg);
}

/* ---------------------------------------------------------------- key hook */

typedef struct KeyHookState
{
  int nCalls;
  char zSchema[64];
  char zFile[600];
  const char* zKey;      /* key to set, NULL: none */
  int rcReturn;          /* value to return */
  const char* zErr;      /* error message to return, or NULL */
} KeyHookState;

static int keyHook(void* pArg, sqlite3* db, const char* zSchema, const char* zFilename, char** pzErrMsg)
{
  KeyHookState* s = (KeyHookState*) pArg;
  s->nCalls++;
  snprintf(s->zSchema, sizeof(s->zSchema), "%s", zSchema);
  snprintf(s->zFile, sizeof(s->zFile), "%s", zFilename);
  if (s->zKey != NULL)
  {
    int rc = sqlite3_key_v2(db, zSchema, s->zKey, (int) strlen(s->zKey));
    if (rc != SQLITE_OK) return rc;
  }
  if (s->zErr != NULL) *pzErrMsg = sqlite3_mprintf("%s", s->zErr);
  return s->rcReturn;
}

static void testKeyHook(void)
{
  KeyHookState s;
  sqlite3* db;
  int rc;
  char uri[700];
  const char* p1 = dbPath("hook-k1.db");
  const char* p2 = dbPath("hook-k2.db");
  const char* p3 = dbPath("hook-plain.db");
  const char* p4 = dbPath("hook-k1b.db");

  makeDb(p1, "secret1", 3, 0);
  makeDb(p2, "secret2", 4, 0);
  makeDb(p3, NULL, 5, 0);

  printf("key hook: open\n");
  memset(&s, 0, sizeof(s));
  s.zKey = "secret1";
  sqlite3mc_key_hook(keyHook, &s);
  rc = sqlite3_open(p1, &db);
  CHECK(rc == SQLITE_OK, "open with key hook: rc=%d", rc);
  CHECK(s.nCalls == 1 && strcmp(s.zSchema, "main") == 0, "hook called once for main (%d, %s)", s.nCalls, s.zSchema);
  CHECK(strstr(s.zFile, "hook-k1.db") != NULL, "hook got file name (%s)", s.zFile);
  CHECK(countRows(db, "t") == 3, "rows readable with the key from the hook");

  printf("key hook: ATTACH, hook supplies a different key\n");
  s.zKey = "secret2"; s.nCalls = 0;
  snprintf(uri, sizeof(uri), "ATTACH '%s' AS aux", p2);
  rc = runSql(db, uri);
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && strcmp(s.zSchema, "aux") == 0, "attach: rc=%d calls=%d schema=%s", rc, s.nCalls, s.zSchema);
  CHECK(countRows(db, "aux.t") == 4, "attached rows readable");
  runSql(db, "DETACH aux");

  printf("key hook: ATTACH, hook returns SQLITE_NOTFOUND (the codec of main is used)\n");
  /* Without KEY clause ATTACH copies the codec of the main database (derived key and salt),
  ** so this only works for a new database; this is the behaviour without the hook. */
  removeDb(p4);
  s.zKey = NULL; s.rcReturn = SQLITE_NOTFOUND; s.nCalls = 0;
  snprintf(uri, sizeof(uri), "ATTACH '%s' AS aux", p4);
  rc = runSql(db, uri);
  CHECK(rc == SQLITE_OK && s.nCalls == 1, "attach: rc=%d calls=%d", rc, s.nCalls);
  rc = runSql(db, "CREATE TABLE aux.t(x); INSERT INTO aux.t VALUES(1)");
  CHECK(rc == SQLITE_OK, "write to attached database");
  runSql(db, "DETACH aux");
  CHECK(rowsWithKey(p4, NULL) == -1 && rowsWithKey(p4, "secret1") == 1, "new attached database encrypted with the main key");

  printf("key hook: ATTACH, hook returns SQLITE_OK without key (plaintext database)\n");
  s.zKey = NULL; s.rcReturn = SQLITE_OK; s.nCalls = 0;
  snprintf(uri, sizeof(uri), "ATTACH '%s' AS aux", p3);
  rc = runSql(db, uri);
  CHECK(rc == SQLITE_OK && countRows(db, "aux.t") == 5, "plaintext attach with encrypted main: rc=%d", rc);
  runSql(db, "DETACH aux");

  printf("key hook: ATTACH refused with message\n");
  s.rcReturn = SQLITE_AUTH; s.zErr = "no password for aux"; s.nCalls = 0;
  snprintf(uri, sizeof(uri), "ATTACH '%s' AS aux", p2);
  rc = sqlite3_exec(db, uri, NULL, NULL, NULL);
  CHECK(rc != SQLITE_OK && strstr(sqlite3_errmsg(db), "no password for aux") != NULL,
        "attach refused: rc=%d msg=%s", rc, sqlite3_errmsg(db));
  CHECK(countRows(db, "t") == 3, "main still usable after refused attach");
  sqlite3_close(db);

  printf("key hook: open refused with message\n");
  rc = sqlite3_open(p1, &db);
  CHECK(rc == SQLITE_AUTH && strstr(sqlite3_errmsg(db), "no password for aux") != NULL,
        "open refused: rc=%d msg=%s", rc, sqlite3_errmsg(db));
  CHECK(countRows(db, "t") == -1, "refused connection can't read");
  sqlite3_close(db);

  printf("key hook: not called with URI key, nor for :memory: and temp databases\n");
  s.rcReturn = SQLITE_OK; s.zErr = NULL; s.zKey = NULL; s.nCalls = 0;
  snprintf(uri, sizeof(uri), "file:%s?key=secret1", p1);
  rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI, NULL);
  CHECK(rc == SQLITE_OK && s.nCalls == 0 && countRows(db, "t") == 3, "URI key: rc=%d calls=%d", rc, s.nCalls);
  sqlite3_close(db);
  sqlite3_open(":memory:", &db);
  sqlite3_close(db);
  sqlite3_open("", &db);
  sqlite3_close(db);
  CHECK(s.nCalls == 0, "no hook call for memory/temp (%d)", s.nCalls);

  sqlite3mc_key_hook(NULL, NULL);
  rc = sqlite3_open(p1, &db);
  CHECK(rc == SQLITE_OK && s.nCalls == 0 && countRows(db, "t") == -1, "hook removed");
  sqlite3_close(db);
}

/* --------------------------------------------------------- write hook */

typedef struct WriteHookState
{
  int nCalls;
  int lastFlags;
  char zSchema[64];
  const char* zKey;      /* rekey with this key if idle */
  int switchWal;         /* leave WAL mode for the rekey */
  int rcReturn;
  const char* zErr;
  int rcRekey;
} WriteHookState;

static int writeHook(void* pArg, sqlite3* db, const char* zSchema, const char* zFilename, int flags, char** pzErrMsg)
{
  WriteHookState* s = (WriteHookState*) pArg;
  (void) zFilename;
  s->nCalls++;
  s->lastFlags = flags;
  snprintf(s->zSchema, sizeof(s->zSchema), "%s", zSchema);
  if (s->zKey != NULL && (flags & SQLITE3MC_HOOK_IDLE))
  {
    char sql[100];
    if (s->switchWal)
    {
      snprintf(sql, sizeof(sql), "PRAGMA \"%s\".journal_mode=DELETE", zSchema);
      s->rcRekey = sqlite3_exec(db, sql, NULL, NULL, NULL);
    }
    s->rcRekey = sqlite3_rekey_v2(db, zSchema, s->zKey, (int) strlen(s->zKey));
    if (s->switchWal)
    {
      snprintf(sql, sizeof(sql), "PRAGMA \"%s\".journal_mode=WAL", zSchema);
      sqlite3_exec(db, sql, NULL, NULL, NULL);
    }
    if (s->rcRekey != SQLITE_OK) return s->rcRekey;
  }
  if (s->zErr != NULL) *pzErrMsg = sqlite3_mprintf("%s", s->zErr);
  return s->rcReturn;
}

static void testWriteHook(void)
{
  WriteHookState s;
  sqlite3* db;
  sqlite3_stmt* st;
  sqlite3_stmt* st2;
  int rc;
  const char* p = dbPath("hook-w.db");

  curWriteHook = writeHook;
  curWriteArg = &s;
  sqlite3mc_plaintext_write_hook(writeHook, &s);

  printf("write hook: reads don't call it, the first write does (autocommit)\n");
  makeDb(p, NULL, 10, 0);
  memset(&s, 0, sizeof(s));
  s.zKey = "wkey";
  sqlite3_open(p, &db);
  CHECK(countRows(db, "t") == 10 && s.nCalls == 0, "read: calls=%d", s.nCalls);
  runSql(db, "CREATE TEMP TABLE tt(x); INSERT INTO tt VALUES(1)");
  CHECK(s.nCalls == 0, "temp table write: calls=%d", s.nCalls);
  rc = runSql(db, "INSERT INTO t VALUES(100)");
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && (s.lastFlags & SQLITE3MC_HOOK_IDLE) && s.rcRekey == SQLITE_OK,
        "insert: rc=%d calls=%d flags=%d rekey=%d", rc, s.nCalls, s.lastFlags, s.rcRekey);
  rc = runSql(db, "INSERT INTO t VALUES(101)");
  CHECK(rc == SQLITE_OK && s.nCalls == 1, "encrypted now: no further call (calls=%d)", s.nCalls);
  CHECK(countRows(db, "t") == 12, "rows after encryption");
  sqlite3_close(db);
  CHECK(rowsWithKey(p, NULL) == -1 && rowsWithKey(p, "wkey") == 12, "file encrypted with the hook's key");

  printf("write hook: deferred BEGIN, then INSERT (idle, autocommit restored)\n");
  makeDb(p, NULL, 10, 0);
  memset(&s, 0, sizeof(s));
  s.zKey = "wkey2";
  sqlite3_open(p, &db);
  runSql(db, "BEGIN");
  rc = runSql(db, "INSERT INTO t VALUES(100)");
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && (s.lastFlags & SQLITE3MC_HOOK_IDLE) && s.rcRekey == SQLITE_OK,
        "insert in BEGIN: rc=%d calls=%d flags=%d rekey=%d", rc, s.nCalls, s.lastFlags, s.rcRekey);
  CHECK(sqlite3_get_autocommit(db) == 0, "still inside the transaction");
  runSql(db, "INSERT INTO t VALUES(101)");
  runSql(db, "ROLLBACK");
  CHECK(countRows(db, "t") == 10, "rollback of the application's transaction keeps the encryption, drops its rows");
  sqlite3_close(db);
  CHECK(rowsWithKey(p, NULL) == -1 && rowsWithKey(p, "wkey2") == 10, "file encrypted (BEGIN case)");

  printf("write hook: BEGIN IMMEDIATE calls it\n");
  makeDb(p, NULL, 10, 0);
  memset(&s, 0, sizeof(s));
  s.zKey = "wkey3";
  sqlite3_open(p, &db);
  rc = runSql(db, "BEGIN IMMEDIATE");
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && s.rcRekey == SQLITE_OK, "BEGIN IMMEDIATE: calls=%d", s.nCalls);
  runSql(db, "INSERT INTO t VALUES(100); COMMIT");
  sqlite3_close(db);
  CHECK(rowsWithKey(p, "wkey3") == 11, "file encrypted (BEGIN IMMEDIATE case)");

  printf("write hook: not idle while another statement runs\n");
  makeDb(p, NULL, 10, 0);
  memset(&s, 0, sizeof(s));
  sqlite3_open(p, &db);
  sqlite3_prepare_v2(db, "SELECT x FROM t", -1, &st, NULL);
  CHECK(sqlite3_step(st) == SQLITE_ROW, "select row");
  rc = runSql(db, "INSERT INTO t VALUES(100)");
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && (s.lastFlags & SQLITE3MC_HOOK_IDLE) == 0, "flags=%d", s.lastFlags);
  sqlite3_finalize(st);
  sqlite3_close(db);

  printf("write hook: not idle after a read inside BEGIN\n");
  memset(&s, 0, sizeof(s));
  sqlite3_open(p, &db);
  runSql(db, "BEGIN");
  countRows(db, "t");
  rc = runSql(db, "INSERT INTO t VALUES(100)");
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && (s.lastFlags & SQLITE3MC_HOOK_IDLE) == 0, "flags=%d", s.lastFlags);
  runSql(db, "COMMIT");
  sqlite3_close(db);

  printf("write hook: error makes the statement fail\n");
  memset(&s, 0, sizeof(s));
  s.rcReturn = SQLITE_AUTH; s.zErr = "encryption cancelled";
  sqlite3_open(p, &db);
  rc = sqlite3_exec(db, "INSERT INTO t VALUES(999)", NULL, NULL, NULL);
  CHECK(rc == SQLITE_AUTH && strstr(sqlite3_errmsg(db), "encryption cancelled") != NULL, "rc=%d msg=%s", rc, sqlite3_errmsg(db));
  s.rcReturn = SQLITE_OK; s.zErr = NULL;
  sqlite3_prepare_v2(db, "SELECT count(*) FROM t WHERE x=999", -1, &st2, NULL);
  sqlite3_step(st2);
  CHECK(sqlite3_column_int(st2, 0) == 0, "row not inserted");
  sqlite3_finalize(st2);
  sqlite3_close(db);

  printf("write hook: legacy sqlite3_prepare() sees SQLITE_SCHEMA after the rekey\n");
  makeDb(p, NULL, 10, 0);
  memset(&s, 0, sizeof(s));
  s.zKey = "wkey4";
  sqlite3_open(p, &db);
  sqlite3_prepare(db, "INSERT INTO t VALUES(5)", -1, &st, NULL);
  rc = sqlite3_step(st);
  printf("  legacy prepare: step rc=%d (%s)\n", rc, sqlite3_errmsg(db));
  sqlite3_finalize(st);
  sqlite3_close(db);
  CHECK(rowsWithKey(p, "wkey4") >= 10, "file encrypted (legacy prepare)");

  printf("write hook: WAL database, hook leaves WAL mode for the rekey\n");
  makeDb(p, NULL, 10, 1);
  memset(&s, 0, sizeof(s));
  s.zKey = "wkey5"; s.switchWal = 1;
  sqlite3_open(p, &db);
  rc = runSql(db, "INSERT INTO t VALUES(100)");
  CHECK(rc == SQLITE_OK && s.nCalls == 1 && s.rcRekey == SQLITE_OK, "WAL: rc=%d rekey=%d", rc, s.rcRekey);
  sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &st, NULL);
  sqlite3_step(st);
  CHECK(sqlite3_column_text(st, 0) != NULL && strcmp((const char*) sqlite3_column_text(st, 0), "wal") == 0, "back in WAL mode (%s)", sqlite3_errmsg(db));
  sqlite3_finalize(st);
  sqlite3_close(db);
  CHECK(rowsWithKey(p, NULL) == -1 && rowsWithKey(p, "wkey5") == 11, "WAL file encrypted");

  curWriteHook = NULL;
  curWriteArg = NULL;
  sqlite3mc_plaintext_write_hook(NULL, NULL);
}

int main(int argc, char** argv)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 1) snprintf(zDir, sizeof(zDir), "%s", argv[1]);
  testKeyHook();
  testWriteHook();
  printf("%d passed, %d failed\n", nPass, nFail);
  return nFail ? 1 : 0;
}
