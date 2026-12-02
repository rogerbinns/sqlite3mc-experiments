/*
** Tests for page encryption at the pager (sqlite3mc_pager.c).
**
** Pages are encrypted with their page number before they reach the database
** file, the rollback journal or the WAL, so they can be copied between these
** files as they are. This test checks what follows from that:
**
**   hot        a hot journal is rolled back without a key, and with a wrong
**              key, and the database is intact for the right key afterwards
**   checkpoint a connection without a key, or with a wrong key, checkpoints a
**              WAL, and the database is intact for the right key afterwards
**   oldjournal a hot journal left by a version before the pager hooks (its
**              records have checksums over the plaintext) is rolled back by
**              a connection with the key (fixtures test/oldjournal-*.db3)
**   counter    the file change counter of page 1 counts up by one for every
**              write transaction, also for a cipher without a nonce
**   plaintext  no file ever contains the plaintext of the rows
**
** Usage: pagerhooktest [fixture-directory]   (default: test)
*/

#include "sqlite3mc.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MARKER "PAGERHOOKMARKER"

static int failures;
static int checks;

#define CHECK(cond, ...) do { \
  checks++; \
  if (!(cond)) { failures++; printf("    [FAIL] "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

typedef struct Cipher Cipher;
struct Cipher
{
  const char* name;
  const char* config;     /* SQL that selects the cipher */
};

static const Cipher ciphers[] =
{
  { "chacha20",  "PRAGMA cipher='chacha20';" },
  { "aes256cbc", "PRAGMA cipher='aes256cbc';" },
  { "aes128cbc", "PRAGMA cipher='aes128cbc';" },
  { "rc4",       "PRAGMA cipher='rc4'; PRAGMA legacy_page_size=1024;" },
  { "sqlcipher", "PRAGMA cipher='sqlcipher';" },
  { "aegis",     "PRAGMA cipher='aegis';" },
  { "ascon128",  "PRAGMA cipher='ascon128';" },
  { "aes256gcm", "PRAGMA cipher='aes256gcm'; PRAGMA tcost=1; PRAGMA mcost=8;" },
};

static const char* stateSql =
  "SELECT count(*) || ':' || sum(length(b)) || ':' || sum(a * unicode(substr(b, 1 + a % 17, 1))) FROM t";

static void removeFiles(const char* zFile)
{
  char buf[300];
  remove(zFile);
  snprintf(buf, sizeof(buf), "%s-journal", zFile); remove(buf);
  snprintf(buf, sizeof(buf), "%s-wal", zFile); remove(buf);
  snprintf(buf, sizeof(buf), "%s-shm", zFile); remove(buf);
}

static int copyFile(const char* from, const char* to)
{
  FILE* in = fopen(from, "rb");
  FILE* out;
  char buf[8192];
  size_t n;
  if (in == NULL) return 0;
  out = fopen(to, "wb");
  if (out == NULL) { fclose(in); return 0; }
  while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
  fclose(in);
  fclose(out);
  return 1;
}

/* Copy a database with its journal and WAL (if present): a crash image */
static void copyDb(const char* from, const char* to)
{
  static const char* sfx[] = { "", "-journal", "-wal" };
  char a[300], b[300];
  int i;
  removeFiles(to);
  for (i = 0; i < 3; i++)
  {
    snprintf(a, sizeof(a), "%s%s", from, sfx[i]);
    snprintf(b, sizeof(b), "%s%s", to, sfx[i]);
    copyFile(a, b);
  }
}

static int fileExists(const char* zFile)
{
  FILE* f = fopen(zFile, "rb");
  if (f != NULL) fclose(f);
  return f != NULL;
}

/* Returns 1 if a file contains the text */
static int fileContains(const char* zFile, const char* text)
{
  FILE* f = fopen(zFile, "rb");
  size_t len = strlen(text), n, i;
  char* buf;
  long size;
  int found = 0;
  if (f == NULL) return 0;
  fseek(f, 0, SEEK_END);
  size = ftell(f);
  fseek(f, 0, SEEK_SET);
  buf = (char*) malloc((size_t) size + 1);
  n = fread(buf, 1, (size_t) size, f);
  fclose(f);
  for (i = 0; i + len <= n && !found; i++) found = (memcmp(buf + i, text, len) == 0);
  free(buf);
  return found;
}

static int anyFileContains(const char* zFile, const char* text)
{
  char buf[300];
  snprintf(buf, sizeof(buf), "%s-journal", zFile);
  if (fileContains(buf, text)) return 1;
  snprintf(buf, sizeof(buf), "%s-wal", zFile);
  if (fileContains(buf, text)) return 1;
  return fileContains(zFile, text);
}

static sqlite3* openKeyed(const char* zFile, const Cipher* c, const char* key)
{
  sqlite3* db = NULL;
  char sql[300];
  if (sqlite3_open(zFile, &db) != SQLITE_OK) return db;
  if (key != NULL)
  {
    sqlite3_snprintf(sizeof(sql), sql, "%s PRAGMA key=%Q;", c->config, key);
    sqlite3_exec(db, sql, NULL, NULL, NULL);
  }
  return db;
}

/* State and integrity of a database; the result is sqlite3_malloc'ed or NULL */
static char* readState(const char* zFile, const Cipher* c, const char* key)
{
  sqlite3* db = openKeyed(zFile, c, key);
  sqlite3_stmt* st = NULL;
  char* state = NULL;
  int ok = 0;
  if (sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
  {
    ok = strcmp((const char*) sqlite3_column_text(st, 0), "ok") == 0;
  }
  sqlite3_finalize(st);
  st = NULL;
  if (ok && sqlite3_prepare_v2(db, stateSql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
  {
    state = sqlite3_mprintf("%s", sqlite3_column_text(st, 0));
  }
  sqlite3_finalize(st);
  sqlite3_close(db);
  return state;
}

static int sameState(const char* a, const char* b)
{
  return a != NULL && b != NULL && strcmp(a, b) == 0;
}

static int createDb(const char* zFile, const Cipher* c, const char* journalMode)
{
  sqlite3* db;
  char sql[200];
  int rc;
  removeFiles(zFile);
  db = openKeyed(zFile, c, "right-key");
  sqlite3_snprintf(sizeof(sql), sql, "PRAGMA page_size=1024; PRAGMA journal_mode=%s;", journalMode);
  rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_exec(db,
      "CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT);"
      "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<200)"
      " INSERT INTO t SELECT n, printf('" MARKER "-%d-%s', n, hex(randomblob(40))) FROM c;", NULL, NULL, NULL);
  }
  sqlite3_close(db);
  return rc;
}

/*
** hot: leave a hot journal (the transaction spills pages into the database file
** after the journal was synced; the files are copied while it is open)
*/
static void testHotJournal(const Cipher* c)
{
  static const char* keys[] = { NULL, "wrong-key", "right-key" };
  const char* fn = "pagerhooktest-hot.db";
  const char* img = "pagerhooktest-hot-img.db";
  char* before;
  sqlite3* db;
  int k, before_failures = failures;

  CHECK(createDb(fn, c, "delete") == SQLITE_OK, "%s hot: create", c->name);
  before = readState(fn, c, "right-key");
  db = openKeyed(fn, c, "right-key");
  CHECK(sqlite3_exec(db, "PRAGMA cache_size=2; BEGIN; UPDATE t SET b = b || 'x'; DELETE FROM t WHERE a % 3 = 0;", NULL, NULL, NULL) == SQLITE_OK,
        "%s hot: update", c->name);
  for (k = 0; k < 3; k++)
  {
    char* after;
    copyDb(fn, img);
    CHECK(fileExists("pagerhooktest-hot-img.db-journal"), "%s hot: no journal in the crash image", c->name);
    if (keys[k] != NULL && strcmp(keys[k], "right-key") != 0)
    {
      /* The connection with the wrong key rolls the journal back, then cannot read */
      char* wrong = readState(img, c, keys[k]);
      CHECK(wrong == NULL, "%s hot: database readable with a wrong key", c->name);
      sqlite3_free(wrong);
    }
    else if (keys[k] == NULL)
    {
      char* none = readState(img, c, NULL);
      CHECK(none == NULL, "%s hot: encrypted database readable without key", c->name);
      sqlite3_free(none);
    }
    after = readState(img, c, "right-key");
    CHECK(sameState(before, after), "%s hot: rollback %s: state %s, expected %s", c->name,
          keys[k] ? keys[k] : "without key", after ? after : "(unreadable)", before ? before : "-");
    CHECK(!fileExists("pagerhooktest-hot-img.db-journal"), "%s hot: journal left after the rollback", c->name);
    CHECK(!anyFileContains(img, MARKER), "%s hot: plaintext in the files", c->name);
    sqlite3_free(after);
  }
  sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  sqlite3_close(db);
  sqlite3_free(before);
  removeFiles(fn);
  removeFiles(img);
  printf("  %-10s %-10s %s\n", "hot", c->name, failures == before_failures ? "ok" : "FAILED");
}

/*
** checkpoint: a WAL with committed frames is checkpointed by a connection
** without the key or with a wrong key
*/
static void testCheckpoint(const Cipher* c)
{
  static const char* keys[] = { NULL, "wrong-key" };
  const char* fn = "pagerhooktest-wal.db";
  const char* img = "pagerhooktest-wal-img.db";
  char* committed;
  sqlite3* db;
  int k, before_failures = failures;

  CHECK(createDb(fn, c, "wal") == SQLITE_OK, "%s checkpoint: create", c->name);
  db = openKeyed(fn, c, "right-key");
  CHECK(sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0;"
                         "UPDATE t SET b = b || 'w'; DELETE FROM t WHERE a % 5 = 0;", NULL, NULL, NULL) == SQLITE_OK,
        "%s checkpoint: update", c->name);
  for (k = 0; k < 2; k++)
  {
    sqlite3* db2;
    int nLog = -1, nCkpt = -1, rc;
    char* after;
    copyDb(fn, img);
    committed = readState(img, c, "right-key");
    copyDb(fn, img);
    db2 = openKeyed(img, c, keys[k]);
    rc = sqlite3_wal_checkpoint_v2(db2, "main", SQLITE_CHECKPOINT_TRUNCATE, &nLog, &nCkpt);
    sqlite3_close(db2);
    after = readState(img, c, "right-key");
    CHECK(sameState(committed, after), "%s checkpoint %s (rc=%d, %d of %d frames): state %s, expected %s", c->name,
          keys[k] ? keys[k] : "without key", rc, nCkpt, nLog, after ? after : "(unreadable)", committed ? committed : "-");
    CHECK(!anyFileContains(img, MARKER), "%s checkpoint: plaintext in the files", c->name);
    sqlite3_free(after);
    sqlite3_free(committed);
  }
  sqlite3_close(db);
  removeFiles(fn);
  removeFiles(img);
  printf("  %-10s %-10s %s\n", "checkpoint", c->name, failures == before_failures ? "ok" : "FAILED");
}

/*
** oldjournal: crash images made by a version before the pager hooks (the sources
** of commit e7c32ac) with test/mkoldjournal.c. State before the transaction:
** 40:6711:50358.
*/
static void testOldJournal(const char* dir, const char* cipher)
{
  const char* img = "pagerhooktest-old.db";
  char from[400], to[400];
  sqlite3* db;
  sqlite3_stmt* st = NULL;
  char state[100] = "(unreadable)";
  int before_failures = failures;

  removeFiles(img);
  snprintf(from, sizeof(from), "%s/oldjournal-%s.db3", dir, cipher);
  if (!copyFile(from, img))
  {
    CHECK(0, "oldjournal %s: fixture %s not found", cipher, from);
    return;
  }
  snprintf(from, sizeof(from), "%s/oldjournal-%s.db3-journal", dir, cipher);
  snprintf(to, sizeof(to), "%s-journal", img);
  CHECK(copyFile(from, to), "oldjournal %s: fixture %s not found", cipher, from);

  sqlite3_open(img, &db);
  sqlite3mc_config(db, "cipher", sqlite3mc_cipher_index(cipher));
  if (strcmp(cipher, "rc4") == 0) sqlite3mc_config_cipher(db, "rc4", "legacy_page_size", 1024);
  sqlite3_key(db, "oldjournal-key", 14);
  if (sqlite3_prepare_v2(db, stateSql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
  {
    snprintf(state, sizeof(state), "%s", sqlite3_column_text(st, 0));
  }
  sqlite3_finalize(st);
  sqlite3_close(db);
  CHECK(strcmp(state, "40:6711:50358") == 0, "oldjournal %s: state %s after the rollback, expected 40:6711:50358", cipher, state);
  CHECK(!fileExists("pagerhooktest-old.db-journal"), "oldjournal %s: journal left after the rollback", cipher);
  removeFiles(img);
  printf("  %-10s %-10s %s\n", "oldjournal", cipher, failures == before_failures ? "ok" : "FAILED");
}

/* The plaintext file change counter of page 1, read through the pager */
static int changeCounter(sqlite3* db, u32* pValue)
{
  Btree* pBt = db->aDb[0].pBt;
  DbPage* pPage = NULL;
  int rc;
  sqlite3_mutex_enter(db->mutex);
  sqlite3BtreeEnter(pBt);
  rc = sqlite3BtreeBeginTrans(pBt, 0, 0);
  if (rc == SQLITE_OK)
  {
    rc = sqlite3PagerGet(sqlite3BtreePager(pBt), 1, &pPage, 0);
    if (rc == SQLITE_OK)
    {
      *pValue = sqlite3Get4byte(((u8*) sqlite3PagerGetData(pPage)) + 24);
      sqlite3PagerUnref(pPage);
    }
    sqlite3BtreeCommit(pBt);
  }
  sqlite3BtreeLeave(pBt);
  sqlite3_mutex_leave(db->mutex);
  return rc;
}

/*
** counter: in rollback mode every write transaction increments the change
** counter by one (the plaintext value, not the encrypted bytes)
*/
static void testChangeCounter(const Cipher* c)
{
  const char* fn = "pagerhooktest-counter.db";
  sqlite3* db;
  u32 first = 0, prev = 0, now = 0;
  int i, steps = 0, before_failures = failures;

  CHECK(createDb(fn, c, "delete") == SQLITE_OK, "%s counter: create", c->name);
  db = openKeyed(fn, c, "right-key");
  CHECK(changeCounter(db, &first) == SQLITE_OK, "%s counter: read page 1", c->name);
  prev = first;
  for (i = 0; i < 300; i++)
  {
    sqlite3_exec(db, "UPDATE t SET b = substr(b, 1, 60) || hex(randomblob(4)) WHERE a = 1;", NULL, NULL, NULL);
    if (changeCounter(db, &now) != SQLITE_OK) break;
    if (now == prev + 1) steps++;
    prev = now;
  }
  CHECK(steps == 300, "%s counter: %d of 300 transactions incremented the counter by one (from %u to %u)", c->name, steps, first, now);
  sqlite3_close(db);
  removeFiles(fn);
  printf("  %-10s %-10s %s\n", "counter", c->name, failures == before_failures ? "ok" : "FAILED");
}

int main(int argc, char** argv)
{
  static const char* oldCiphers[] = { "chacha20", "aes256cbc", "rc4", "sqlcipher", "aegis" };
  const char* dir = (argc > 1) ? argv[1] : "test";
  size_t i;

  sqlite3_initialize();
  for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); ++i)
  {
    testHotJournal(&ciphers[i]);
    testCheckpoint(&ciphers[i]);
    testChangeCounter(&ciphers[i]);
  }
  for (i = 0; i < sizeof(oldCiphers) / sizeof(oldCiphers[0]); ++i)
  {
    testOldJournal(dir, oldCiphers[i]);
  }
  printf("%d checks, %d failures\n", checks, failures);
  sqlite3_shutdown();
  return failures ? 1 : 0;
}
