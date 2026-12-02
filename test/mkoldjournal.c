/*
** mkoldjournal.c -- make the fixtures test/oldjournal-*.db3 for test/pagerhooktest.c: small
** crash images (database + hot rollback journal) written by a version BEFORE the pager hooks
** (they were made with the sources of commit e7c32ac). Not built by default.
**
**   mkoldjournal <dir> <cipher>   writes <dir>/oldjournal-<cipher>.db3 and ...db3-journal and
**                                 prints the state of the database before the transaction
**
** The database has 40 rows on 1 KiB pages; the transaction updates every row with a cache of 2
** pages, so SQLite syncs the journal and writes changed pages into the database file. The files
** are copied while the transaction is open, which is the state a crash leaves behind.
** Key: 'oldjournal-key'. Build against the OLD sources, for example:
**   gcc -I <old>/src -I <old>/src/aegis/include -I <old>/src/argon2/include -DSQLITE_CORE=1 \
**       test/mkoldjournal.c <old>/src/sqlite3mc.c -o mkoldjournal -lpthread -lm -ldl
**   for c in chacha20 aes256cbc rc4 sqlcipher aegis; do ./mkoldjournal test $c; done
*/
#include "sqlite3mc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void copyFile(const char* from, const char* to)
{
  FILE* in = fopen(from, "rb"); FILE* out = fopen(to, "wb"); char buf[4096]; size_t n;
  if (!in || !out) { perror(from); exit(2); }
  while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
  fclose(in); fclose(out);
}

int main(int argc, char** argv)
{
  sqlite3* db; sqlite3_stmt* st; char src[512], dst[512], sql[256];
  const char* dir = argv[1]; const char* cipher = argv[2];
  snprintf(src, sizeof(src), "%s/work-%s.db", dir, cipher);
  remove(src);
  if (sqlite3_open(src, &db) != SQLITE_OK) return 2;
  sqlite3mc_config(db, "cipher", sqlite3mc_cipher_index(cipher));
  if (strcmp(cipher, "rc4") == 0) sqlite3mc_config_cipher(db, "rc4", "legacy_page_size", 1024);
  sqlite3_key(db, "oldjournal-key", 14);
  if (sqlite3_exec(db, "PRAGMA page_size=1024; PRAGMA journal_mode=delete;"
                       "CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT);"
                       "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<40)"
                       " INSERT INTO t SELECT n, printf('row-%d-%s', n, hex(zeroblob(60+n))) FROM c;", 0, 0, 0)) return 3;
  sqlite3_prepare_v2(db, "SELECT count(*) || ':' || sum(length(b)) || ':' || sum(a * unicode(substr(b, 1 + a % 17, 1))) FROM t", -1, &st, 0);
  sqlite3_step(st); printf("%s state-before %s\n", cipher, sqlite3_column_text(st, 0)); sqlite3_finalize(st);
  if (sqlite3_exec(db, "PRAGMA cache_size=2; BEGIN; UPDATE t SET b = b || 'changed';", 0, 0, 0)) return 4;
  snprintf(dst, sizeof(dst), "%s/oldjournal-%s.db3", dir, cipher); copyFile(src, dst);
  strcat(src, "-journal"); snprintf(dst, sizeof(dst), "%s/oldjournal-%s.db3-journal", dir, cipher); copyFile(src, dst);
  fflush(stdout);
  _exit(0);
}
