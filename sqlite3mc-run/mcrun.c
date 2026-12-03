/*
** Name:        mcrun.c
** Purpose:     sqlite3mc-run: the part that runs inside the application
** License:     MIT
**
** This file is linked into the drop-in SQLite library (libsqlite3.so.0,
** libsqlite3.dylib, sqlite3.dll) built from the SQLite3 Multiple Ciphers
** amalgamation. It uses only the public API, including the two hooks
** sqlite3mc_key_hook and sqlite3mc_plaintext_write_hook (src/codechooks.c).
**
** It is activated by SQLITE3MC_RUN=1 in the environment, which the launcher
** sets (see mcOsRunRequested). Without it the library behaves like plain
** SQLite3 Multiple Ciphers.
**
** - Key hook: when the application opens or attaches a database file whose
**   header is not the plaintext SQLite header, ask for the password, find
**   the cipher scheme and its parameters by trying the known formats, and
**   set the key. Passwords are kept in locked memory for the lifetime of the
**   process, by file identity, so the same file is not asked for again.
** - Plaintext write hook: before the first write to a plaintext database,
**   ask whether to encrypt it (and for a new password), then encrypt it with
**   sqlite3_rekey_v2 while holding the write lock (see mcEncryptDatabase).
**
** The design, the security model and the limits are described in
** docs/auto-encrypt-wrapper.md.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>

#include "sqlite3mc.h"
#include "mcrun.h"

#if defined(_MSC_VER)
#define MC_THREAD_LOCAL __declspec(thread)
#else
#define MC_THREAD_LOCAL __thread
#endif

#ifdef _WIN32
#define MC_PATH_LIST_SEP ';'
#else
#define MC_PATH_LIST_SEP ':'
#endif

/* ------------------------------------------------------------ settings */

enum { MC_ENC_ASK = 0, MC_ENC_ALWAYS, MC_ENC_NEVER };

static struct
{
  int active;            /* SQLITE3MC_RUN is set: hooks installed */
  int verbose;           /* SQLITE3MC_RUN_VERBOSE */
  int uiMode;            /* SQLITE3MC_RUN_UI */
  char* zAskpass;        /* SQLITE3MC_ASKPASS */
  char* zGui;            /* SQLITE3MC_RUN_GUI */
  int encryptMode;       /* SQLITE3MC_RUN_ENCRYPT: ask, always, never */
  char* zNewCipher;      /* SQLITE3MC_RUN_CIPHER: cipher spec for new encryption, or NULL */
  char* zTry;            /* SQLITE3MC_RUN_TRY: cipher specs tried first (';' separated) */
  char* zExclude;        /* SQLITE3MC_RUN_EXCLUDE: path prefixes never encrypted */
  char* zInclude;        /* SQLITE3MC_RUN_INCLUDE: if set, only these prefixes are encrypted */
  char* zDecisions;      /* SQLITE3MC_RUN_DECISIONS: file with "never encrypt" decisions */
  int maxTries;          /* SQLITE3MC_RUN_TRIES: password attempts per open */
  int backup;            /* SQLITE3MC_RUN_BACKUP: plaintext copy before encrypting */
  int guiErrors;         /* SQLITE3MC_RUN_GUI_ERRORS: no terminal, show warnings in dialogs */
} cfg;

/* Paths below these prefixes are never encrypted (system and application data) */
#ifdef _WIN32
static const char* const mcDefaultExclude = "C:\\Windows;C:\\Program Files;C:\\Program Files (x86);C:\\ProgramData";
#else
static const char* const mcDefaultExclude =
  "/usr:/lib:/lib32:/lib64:/bin:/sbin:/etc:/opt:/boot:/snap:/nix/store:/var/lib:/var/cache:/var/db"
  ":/System:/Library:/private/var/db";
#endif

static char* mcStrDup(const char* z)
{
  char* p;
  if (z == NULL) return NULL;
  p = (char*) malloc(strlen(z) + 1);
  if (p != NULL) strcpy(p, z);
  return p;
}

static void mcLog(const char* zFormat, ...)
{
  if (cfg.verbose)
  {
    char* zMsg;
    va_list ap;
    va_start(ap, zFormat);
    zMsg = sqlite3_vmprintf(zFormat, ap);
    va_end(ap);
    if (zMsg != NULL) mcOsMessage(zMsg);
    sqlite3_free(zMsg);
  }
}

/*
** Messages the user must see even without SQLITE3MC_RUN_VERBOSE. Without a
** terminal (the launchers set SQLITE3MC_RUN_GUI_ERRORS=1 then), they are also
** shown in a dialog and written to a log file: standard error goes nowhere.
*/
static void mcWarnV(int bDialog, const char* zFormat, va_list ap)
{
  char* zMsg = sqlite3_vmprintf(zFormat, ap);
  if (zMsg != NULL)
  {
    mcOsMessage(zMsg);
    if (cfg.guiErrors) mcOsNotify(zMsg, bDialog);
  }
  sqlite3_free(zMsg);
}

static void mcWarn(const char* zFormat, ...)
{
  va_list ap;
  va_start(ap, zFormat);
  mcWarnV(1, zFormat, ap);
  va_end(ap);
}

/* As mcWarn, but never a dialog: for the result of the user's own Cancel */
static void mcWarnNoDialog(const char* zFormat, ...)
{
  va_list ap;
  va_start(ap, zFormat);
  mcWarnV(0, zFormat, ap);
  va_end(ap);
}

/* ------------------------------------------------------------ cipher specs */

/*
** A cipher spec names a cipher scheme and parameter values, as
** "name[:param=value]...", for example "sqlcipher:legacy=4" or
** "aes256gcm:preset=2:kdf=2". Values are integers (see the parameter
** tables in docs/ciphers or the sqlite3mc documentation).
*/
#define MC_SPEC_MAX_PARAMS 8

typedef struct McSpec
{
  char zCipher[32];
  int nParam;
  char azParam[MC_SPEC_MAX_PARAMS][32];
  int aiValue[MC_SPEC_MAX_PARAMS];
} McSpec;

/* Parse a spec of nLen bytes; returns 0 on success */
static int mcParseSpec(const char* z, int nLen, McSpec* spec)
{
  int i = 0, j;
  memset(spec, 0, sizeof(*spec));
  while (i < nLen && isspace((unsigned char) z[i])) ++i;
  for (j = 0; i < nLen && z[i] != ':' && !isspace((unsigned char) z[i]); ++i)
  {
    if (j >= (int) sizeof(spec->zCipher) - 1) return -1;
    spec->zCipher[j++] = z[i];
  }
  if (j == 0) return -1;
  while (i < nLen && z[i] == ':')
  {
    char* zParam;
    char zNum[24];
    int k;
    ++i;
    if (spec->nParam >= MC_SPEC_MAX_PARAMS) return -1;
    zParam = spec->azParam[spec->nParam];
    for (k = 0; i < nLen && z[i] != '=' && z[i] != ':'; ++i)
    {
      if (k >= 31) return -1;
      zParam[k++] = z[i];
    }
    if (k == 0 || i >= nLen || z[i] != '=') return -1;
    ++i;
    for (k = 0; i < nLen && z[i] != ':' && !isspace((unsigned char) z[i]); ++i)
    {
      if (k >= 23) return -1;
      zNum[k++] = z[i];
    }
    zNum[k] = 0;
    if (k == 0) return -1;
    spec->aiValue[spec->nParam] = (int) strtol(zNum, NULL, 0);
    spec->nParam++;
  }
  while (i < nLen && isspace((unsigned char) z[i])) ++i;
  return (i == nLen) ? 0 : -1;
}

static void mcSpecString(const McSpec* spec, char* zOut, int nOut)
{
  int i, n;
  n = snprintf(zOut, nOut, "%s", spec->zCipher);
  for (i = 0; i < spec->nParam && n < nOut; ++i)
  {
    n += snprintf(zOut + n, nOut - n, ":%s=%d", spec->azParam[i], spec->aiValue[i]);
  }
}

/*
** Configure the connection for the cipher spec: select the cipher and set
** its parameters. "legacy" and "preset" set other parameters, so they come
** first in the spec. Returns SQLITE_OK or SQLITE_ERROR.
*/
static int mcApplySpec(sqlite3* db, const McSpec* spec)
{
  int i;
  int idx = sqlite3mc_cipher_index(spec->zCipher);
  if (idx <= 0) return SQLITE_ERROR;
  if (sqlite3mc_config(db, "cipher", idx) != idx) return SQLITE_ERROR;
  for (i = 0; i < spec->nParam; ++i)
  {
    if (sqlite3mc_config_cipher(db, spec->zCipher, spec->azParam[i], spec->aiValue[i]) != spec->aiValue[i])
      return SQLITE_ERROR;
  }
  return SQLITE_OK;
}

/*
** The formats tried to open an encrypted database.
**
** Page 1 of a database encrypted by SQLite3 Multiple Ciphers in its own
** (non-legacy) format keeps bytes 16..23 of the SQLite header in plaintext:
** page size, file format versions, number of reserved bytes per page and
** the payload fractions 64/32/32. The number of reserved bytes depends on
** the cipher (nonce/IV and tag/HMAC sizes), which narrows the candidates.
** In the legacy formats (SQLCipher, sqleet, wxSQLite3, System.Data.SQLite)
** the whole page 1 except the salt is encrypted.
**
** Within a group the cheapest and most common format comes first. Each try
** runs the key derivation of the format; the argon2 formats cost tens of
** milliseconds each with the default parameters, the aes256gcm preset 3 about
** a second. Formats with non-default KDF parameters or page sizes can't be
** found this way; SQLITE3MC_RUN_TRY names them.
*/
typedef struct McCandidate
{
  int reserved;          /* reserved bytes in the plaintext header, -1: legacy format */
  const char* zSpec;
} McCandidate;

static const McCandidate mcCandidates[] =
{
  {   0, "aes256cbc" },
  {   0, "aes128cbc" },
  {  28, "aes256gcm" },
  {  28, "aes256gcm:kdf=2" },
  {  28, "aes256gcm:preset=2" },
  {  28, "aes256gcm:preset=2:kdf=2" },
  {  28, "aes256gcm:preset=3:kdf=2" },
  {  28, "aes256gcm:preset=3" },
  {  40, "aes256gcm:algorithm=2" },
  {  40, "aes256gcm:algorithm=2:kdf=2" },
  {  40, "aes256gcm:preset=2:algorithm=2" },
  {  40, "aes256gcm:preset=2:algorithm=2:kdf=2" },
  {  40, "aes256gcm:preset=3:algorithm=2:kdf=2" },
  {  40, "aes256gcm:preset=3:algorithm=2" },
  {  32, "chacha20" },
  {  32, "ascon128" },
  {  48, "aegis:algorithm=1" },
  {  48, "aegis:algorithm=2" },
  {  48, "aegis:algorithm=3" },
  {  64, "aegis:algorithm=4" },
  {  64, "aegis:algorithm=5" },
  {  64, "aegis:algorithm=6" },
  {  80, "sqlcipher" },
  {  -1, "sqlcipher:legacy=4" },
  {  -1, "sqlcipher:legacy=3" },
  {  -1, "chacha20:legacy=1" },
  {  -1, "aes256cbc:legacy=1" },
  {  -1, "aes128cbc:legacy=1" },
  {  -1, "rc4" },
  {  -1, "sqlcipher:legacy=2" },
  {  -1, "sqlcipher:legacy=1" }
};
#define MC_NCANDIDATES ((int) (sizeof(mcCandidates) / sizeof(mcCandidates[0])))

/*
** Classify page 1: returns the number of reserved bytes if bytes 16..23 are
** the plaintext header fields of the SQLite3 Multiple Ciphers format, else -1.
*/
static int mcHeaderReserved(const unsigned char* h)
{
  unsigned int pageSize = ((unsigned int) h[16] << 8) | h[17];
  if (pageSize == 1) pageSize = 65536;
  if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0) return -1;
  if ((h[18] != 1 && h[18] != 2) || (h[19] != 1 && h[19] != 2)) return -1;
  if (h[21] != 64 || h[22] != 32 || h[23] != 32) return -1;
  return h[20];
}

/* ------------------------------------------------------------ the store */

/*
** Passwords live in one block of secure memory (locked, not dumped, zeroed
** at exit). The table of files only holds file identities, the index of the
** password and the cipher spec that opened the file; it is not secret.
*/
#define MC_MAX_SECRETS 32

typedef struct McSecret
{
  int nLen;
  unsigned char aPw[MCRUN_MAX_PASSWORD];
} McSecret;

enum { MC_DECIDE_NONE = 0, MC_DECIDE_LATER, MC_DECIDE_NEVER };

typedef struct McFile
{
  McFileId id;
  int iSecret;           /* password slot, -1 if none */
  McSpec spec;           /* cipher spec that opened (or encrypted) the file */
  int decision;          /* MC_DECIDE_*: answer to the question whether to encrypt */
  int warnedBusy;        /* told the user that encryption has to wait */
} McFile;

static McSecret* mcSecrets = NULL;   /* MC_MAX_SECRETS slots of secure memory */
static int mcNSecret = 0;
static McFile* mcFiles = NULL;
static int mcNFile = 0;
static int mcNFileAlloc = 0;

static MC_THREAD_LOCAL int mcInProbe = 0;  /* connections opened by us: no hooks */

static sqlite3_mutex* mcStoreMutex(void) { return sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_APP1); }
static sqlite3_mutex* mcPromptMutex(void) { return sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_APP2); }

static McFile* mcFindFile(const McFileId* id)
{
  int i;
  for (i = 0; i < mcNFile; ++i)
  {
    if (mcFiles[i].id.a == id->a && mcFiles[i].id.b == id->b) return &mcFiles[i];
  }
  return NULL;
}

/* Find or add the entry of a file (store mutex held) */
static McFile* mcGetFile(const McFileId* id)
{
  McFile* f = mcFindFile(id);
  if (f != NULL) return f;
  if (mcNFile == mcNFileAlloc)
  {
    int n = mcNFileAlloc ? 2 * mcNFileAlloc : 16;
    McFile* p = (McFile*) realloc(mcFiles, n * sizeof(McFile));
    if (p == NULL) return NULL;
    mcFiles = p;
    mcNFileAlloc = n;
  }
  f = &mcFiles[mcNFile++];
  memset(f, 0, sizeof(*f));
  f->id = *id;
  f->iSecret = -1;
  return f;
}

/* Slot of the password, added if new; -1 if the store is full (store mutex held) */
static int mcAddSecret(const unsigned char* pw, int n)
{
  int i;
  if (mcSecrets == NULL)
  {
    mcSecrets = (McSecret*) mcOsSecureAlloc(MC_MAX_SECRETS * sizeof(McSecret));
    if (mcSecrets == NULL) return -1;
  }
  for (i = 0; i < mcNSecret; ++i)
  {
    if (mcSecrets[i].nLen == n && memcmp(mcSecrets[i].aPw, pw, n) == 0) return i;
  }
  if (mcNSecret >= MC_MAX_SECRETS) return -1;
  memcpy(mcSecrets[mcNSecret].aPw, pw, n);
  mcSecrets[mcNSecret].nLen = n;
  return mcNSecret++;
}

static void mcClearStore(void)
{
  if (mcSecrets != NULL)
  {
    mcOsSecureFree(mcSecrets, MC_MAX_SECRETS * sizeof(McSecret));
    mcSecrets = NULL;
  }
  mcNSecret = 0;
  free(mcFiles);
  mcFiles = NULL;
  mcNFile = mcNFileAlloc = 0;
}

/* ------------------------------------------------------------ policy */

/* Does zPath lie below one of the prefixes in the list? */
static int mcPathInList(const char* zPath, const char* zList)
{
  const char* p = zList;
  while (p != NULL && *p)
  {
    const char* e = strchr(p, MC_PATH_LIST_SEP);
    size_t n = e ? (size_t) (e - p) : strlen(p);
    while (n > 1 && (p[n - 1] == '/' || p[n - 1] == '\\')) --n;
    if (n > 0)
    {
#ifdef _WIN32
      int match = _strnicmp(zPath, p, n) == 0;
#else
      int match = strncmp(zPath, p, n) == 0;
#endif
      if (match && (zPath[n] == 0 || zPath[n] == '/' || zPath[n] == '\\')) return 1;
    }
    p = e ? e + 1 : NULL;
  }
  return 0;
}

/* Is zPath (canonical) recorded as "never encrypt" in the decisions file? */
static int mcDecidedNever(const char* zPath)
{
  FILE* f;
  char line[4200];
  int found = 0;
  if (cfg.zDecisions == NULL) return 0;
  f = fopen(cfg.zDecisions, "r");
  if (f == NULL) return 0;
  while (!found && fgets(line, sizeof(line), f) != NULL)
  {
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
    if (strncmp(line, "never ", 6) == 0 && strcmp(line + 6, zPath) == 0) found = 1;
  }
  fclose(f);
  return found;
}

static void mcRecordNever(const char* zPath)
{
  FILE* f;
  if (cfg.zDecisions == NULL) return;
  f = fopen(cfg.zDecisions, "a");
  if (f == NULL)
  {
    mcWarn("sqlite3mc-run: can't record the decision in '%s'", cfg.zDecisions);
    return;
  }
  fprintf(f, "never %s\n", zPath);
  fclose(f);
}

/*
** May the plaintext database zFile be encrypted?
** Returns NULL if yes, else the reason (static string).
*/
static const char* mcPolicyRefuses(const char* zFile)
{
  char zReal[4096];
  if (cfg.encryptMode == MC_ENC_NEVER) return "SQLITE3MC_RUN_ENCRYPT=never";
  if (mcOsRealPath(zFile, zReal, sizeof(zReal)) != 0) return "path can't be resolved";
  if (cfg.zInclude != NULL && !mcPathInList(zReal, cfg.zInclude)) return "not below SQLITE3MC_RUN_INCLUDE";
  if (mcPathInList(zReal, cfg.zExclude)) return "below an excluded directory (SQLITE3MC_RUN_EXCLUDE)";
  if (mcDecidedNever(zReal)) return "\"never\" recorded in the decisions file";
  return NULL;
}

/* ------------------------------------------------------------ probing */

/*
** State of the rollback journal of zFile.
**
** SQLite3 Multiple Ciphers encrypts pages in the pager (docs/pager-hooks.md):
** a journal record holds the page as it is stored in the database file, its
** checksum covers those stored bytes, and a hot journal is rolled back by
** writing the records back as stored. That needs no key, and a wrong key
** can't change what is written back. A connection without key or with a
** wrong key may therefore open a database with a hot journal: the journal is
** rolled back correctly.
**
** A hot journal left by a version before the pager hooks is different: the
** checksums of its records cover the plaintext of the page. Only a
** connection with the right key and format rolls it back; with no key or a
** wrong one, SQLite takes the first record for the end of the journal,
** deletes the journal, and the database is left half-updated. The VFS of
** those versions refused such a playback; the pager hooks don't.
**
**   MC_JOURNAL_NONE      no journal, or not hot (header zeroed)
**   MC_JOURNAL_ASSTORED  hot, and the first records' checksums match their
**                        stored bytes (or there is no complete record): it
**                        is rolled back correctly with any key or none.
**                        A journal of a plaintext database, or of an
**                        interrupted encryption, is always of this kind.
**   MC_JOURNAL_KEYED     hot, and a record's checksum does not match its
**                        stored bytes: a journal of an older version (or a
**                        torn record, or one being written right now). It
**                        must not be opened until the right key and format
**                        are known, so the probes don't touch it (mcProbe).
*/
enum { MC_JOURNAL_NONE = 0, MC_JOURNAL_ASSTORED, MC_JOURNAL_KEYED };

#define MC_JOURNAL_CHECK_RECORDS 8   /* records whose checksums are checked */

static unsigned int mcGet4(const unsigned char* p)
{
  return ((unsigned int) p[0] << 24) | ((unsigned int) p[1] << 16) | ((unsigned int) p[2] << 8) | p[3];
}

static int mcJournalState(const char* zFile)
{
  static const unsigned char magic[8] = { 0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7 };
  unsigned char h[28];
  unsigned char* buf;
  char* zJournal = sqlite3_mprintf("%s-journal", zFile);
  unsigned int nRec, cksumInit, sectorSize, pageSize, rec;
  int n, nBuf, state;
  if (zJournal == NULL) return MC_JOURNAL_KEYED;
  n = mcOsReadHead(zJournal, h, sizeof(h));
  if (n < 1 || h[0] == 0)
  {
    sqlite3_free(zJournal);
    return MC_JOURNAL_NONE;
  }
  /* The journal header (see readJournalHdr in sqlite3.c); anything unexpected: keyed */
  if (n < (int) sizeof(h) || memcmp(h, magic, 8) != 0)
  {
    sqlite3_free(zJournal);
    return MC_JOURNAL_KEYED;
  }
  nRec = mcGet4(h + 8);
  cksumInit = mcGet4(h + 12);
  sectorSize = mcGet4(h + 20);
  pageSize = mcGet4(h + 24);
  if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0 ||
      sectorSize < 32 || sectorSize > 0x10000 || (sectorSize & (sectorSize - 1)) != 0)
  {
    sqlite3_free(zJournal);
    return MC_JOURNAL_KEYED;
  }
  /* nRec == 0: no record was synced, nothing is played back */
  if (nRec == 0)
  {
    sqlite3_free(zJournal);
    return MC_JOURNAL_ASSTORED;
  }

  /* The first records follow the header, which fills a sector */
  nBuf = (int) (sectorSize + MC_JOURNAL_CHECK_RECORDS * (pageSize + 8));
  buf = (unsigned char*) sqlite3_malloc(nBuf);
  if (buf == NULL)
  {
    sqlite3_free(zJournal);
    return MC_JOURNAL_KEYED;
  }
  n = mcOsReadHead(zJournal, buf, nBuf);
  sqlite3_free(zJournal);
  state = MC_JOURNAL_ASSTORED;
  /* nRec == 0xffffffff (written without sync): every complete record counts */
  for (rec = 0; rec < MC_JOURNAL_CHECK_RECORDS && (nRec == 0xffffffff || rec < nRec); ++rec)
  {
    /* record: page number (4 bytes), the page as stored, checksum (4 bytes) */
    const unsigned char* r = buf + sectorSize + rec * (pageSize + 8);
    unsigned int cksum = cksumInit;
    int i;
    if ((long long) (r - buf) + pageSize + 8 > (long long) n)
    {
      /* An incomplete synced record can't be told from damage */
      if (nRec != 0xffffffff) state = MC_JOURNAL_KEYED;
      break;
    }
    for (i = (int) pageSize - 200; i > 0; i -= 200) cksum += r[4 + i];   /* pager_cksum */
    if (cksum != mcGet4(r + 4 + pageSize))
    {
      state = MC_JOURNAL_KEYED;
      break;
    }
  }
  sqlite3_free(buf);
  return state;
}

/*
** "file:" URI of zFile with immutable=1, for sqlite3_open_v2 with
** SQLITE_OPEN_URI: SQLite then neither locks the file nor looks at its
** journal. The characters that are special in a URI are %-escaped, and so is
** a leading '/' (which would start an authority).
*/
static char* mcImmutableUri(const char* zFile)
{
  static const char hex[] = "0123456789ABCDEF";
  size_t n = strlen(zFile);
  char* z = (char*) sqlite3_malloc64(5 + 3 * n + 12 + 1);
  char* o = z;
  size_t i;
  if (z == NULL) return NULL;
  memcpy(o, "file:", 5);
  o += 5;
  for (i = 0; i < n; ++i)
  {
    unsigned char c = (unsigned char) zFile[i];
    if (c == '%' || c == '?' || c == '#' || c < 0x20 || (i == 0 && c == '/'))
    {
      *o++ = '%';
      *o++ = hex[c >> 4];
      *o++ = hex[c & 15];
    }
    else
    {
      *o++ = (char) c;
    }
  }
  memcpy(o, "?immutable=1", 13);
  return z;
}

/*
** Try to read the schema of zFile with the cipher spec and password.
** spec == NULL: without key.
**
** Normally the probe connection is read-only. If a rollback journal exists,
** a read-only connection can't read the database (SQLITE_READONLY_ROLLBACK):
** - MC_JOURNAL_ASSTORED: the probe opens it read-write and SQLite rolls the
**   journal back, correctly whatever the key (see mcJournalState);
** - MC_JOURNAL_KEYED: the probe opens the database file alone, immutable
**   (no lock, the journal is not looked at). The key is checked against the
**   pages as they are in the file, before the rollback; a page that the crash
**   left torn makes the probe fail, never the journal. The application's own
**   connection rolls the journal back once it has the right key and format.
*/
static int mcProbe(const char* zFile, const McSpec* spec, const unsigned char* pw, int n, int journal)
{
  sqlite3* p = NULL;
  int flags = (journal == MC_JOURNAL_ASSTORED) ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
  char* zUri = NULL;
  int rc;
  if (journal == MC_JOURNAL_KEYED)
  {
    zUri = mcImmutableUri(zFile);
    if (zUri == NULL) return SQLITE_NOMEM;
    flags |= SQLITE_OPEN_URI;
  }
  mcInProbe++;
  rc = sqlite3_open_v2(zUri != NULL ? zUri : zFile, &p, flags, NULL);
  if (rc == SQLITE_OK && spec != NULL) rc = mcApplySpec(p, spec);
  if (rc == SQLITE_OK && spec != NULL) rc = sqlite3_key_v2(p, "main", pw, n);
  if (rc == SQLITE_OK) rc = sqlite3_exec(p, "SELECT count(*) FROM sqlite_schema", NULL, NULL, NULL);
  sqlite3_close(p);
  mcInProbe--;
  sqlite3_free(zUri);
  return rc;
}

/*
** Find the format of the encrypted database zFile for the password.
** Fills *pSpec and returns SQLITE_OK, or SQLITE_NOTFOUND if no format fits.
*/
static int mcDetect(const char* zFile, const unsigned char* head, const unsigned char* pw, int n, McSpec* pSpec)
{
  int reserved = mcHeaderReserved(head);
  int journal = mcJournalState(zFile);
  int pass, i;

  /* User supplied specs first */
  if (cfg.zTry != NULL)
  {
    const char* p = cfg.zTry;
    while (*p)
    {
      const char* e = strchr(p, ';');
      int len = e ? (int) (e - p) : (int) strlen(p);
      McSpec spec;
      if (mcParseSpec(p, len, &spec) == 0)
      {
        if (mcProbe(zFile, &spec, pw, n, journal) == SQLITE_OK)
        {
          *pSpec = spec;
          return SQLITE_OK;
        }
      }
      p = e ? e + 1 : p + len;
    }
  }

  /*
  ** Pass 0: the formats matching the header. Pass 1: if the header has the
  ** plaintext fields but an unexpected number of reserved bytes, all
  ** non-legacy formats.
  */
  for (pass = 0; pass < 2; ++pass)
  {
    int any = 0;
    for (i = 0; i < MC_NCANDIDATES; ++i)
    {
      const McCandidate* c = &mcCandidates[i];
      McSpec spec;
      if (pass == 0 && c->reserved != reserved) continue;
      if (pass == 1 && (reserved < 0 || c->reserved < 0)) continue;
      any = 1;
      if (mcParseSpec(c->zSpec, (int) strlen(c->zSpec), &spec) != 0) continue;
      if (mcProbe(zFile, &spec, pw, n, journal) == SQLITE_OK)
      {
        *pSpec = spec;
        return SQLITE_OK;
      }
    }
    if (pass == 0 && any) break;
  }
  return SQLITE_NOTFOUND;
}

/* ------------------------------------------------------------ key hook */

static char* mcPromptText(const char* zWhat, const char* zFile, const char* zNote)
{
  return sqlite3_mprintf("%s%s\n\n  %s\n\nRequested by %s (process %ld).",
                         zNote ? zNote : "", zWhat, zFile, mcOsProgramName(), mcOsPid());
}

int mcParseChoice(const unsigned char* z, int n)
{
  static const struct { const char* zWord; int choice; } aWord[] =
  {
    { "encrypt", MC_CHOICE_ENCRYPT }, { "e", MC_CHOICE_ENCRYPT },
    { "yes", MC_CHOICE_ENCRYPT }, { "y", MC_CHOICE_ENCRYPT },
    { "later", MC_CHOICE_LATER }, { "l", MC_CHOICE_LATER }, { "not now", MC_CHOICE_LATER },
    { "no", MC_CHOICE_LATER }, { "n", MC_CHOICE_LATER },
    { "never", MC_CHOICE_NEVER }, { "v", MC_CHOICE_NEVER }
  };
  size_t i;
  /*
  ** Whole words only. The answer used to be judged by its first letters,
  ** with everything unknown taken as "not now"; an askpass program written
  ** for passwords only then answered the question with a password, and the
  ** database silently stayed unencrypted.
  */
  while (n > 0 && isspace(z[0])) { ++z; --n; }
  while (n > 0 && isspace(z[n - 1])) --n;
  for (i = 0; i < sizeof(aWord) / sizeof(aWord[0]); ++i)
  {
    if ((int) strlen(aWord[i].zWord) == n && sqlite3_strnicmp((const char*) z, aWord[i].zWord, n) == 0)
      return aWord[i].choice;
  }
  return MC_CHOICE_UNKNOWN;
}

static void mcInitRequest(McUiRequest* req)
{
  memset(req, 0, sizeof(*req));
  req->uiMode = cfg.uiMode;
  req->zAskpass = cfg.zAskpass;
  req->zGui = cfg.zGui;
  req->zTitle = "SQLite3 Multiple Ciphers";
  req->zPrompt = "Password:";
}

/* Key the schema of the application's connection; store mutex not held */
static int mcKeyConnection(sqlite3* db, const char* zSchema, const McSpec* spec, const unsigned char* pw, int n)
{
  int rc = mcApplySpec(db, spec);
  if (rc == SQLITE_OK) rc = sqlite3_key_v2(db, zSchema, pw, n);
  return rc;
}

static int mcKeyHook(void* pArg, sqlite3* db, const char* zSchema, const char* zFile, char** pzErrMsg)
{
  unsigned char head[100];
  McFileId id;
  McFile* f;
  McSpec spec;
  int nHead, rc, attempt, journal;
  int cancelled = 0;   /* the user pressed Cancel at the password prompt */
  long long size;
  unsigned char* pw = NULL;
  int nPw = 0;
  int haveKey = 0;
  (void) pArg;

  if (mcInProbe) return SQLITE_NOTFOUND;

  nHead = mcOsReadHead(zFile, head, sizeof(head));
  if (nHead <= 0) return SQLITE_NOTFOUND;                 /* new or empty database */
  if (nHead >= 16 && memcmp(head, "SQLite format 3", 16) == 0)
  {
    /* Plaintext: handled (ATTACH must not fall back to the key of main) */
    return SQLITE_OK;
  }
  size = mcOsFileSize(zFile);
  if (nHead < (int) sizeof(head) || size < 512 || (size % 512) != 0)
  {
    /* Not a database SQLite3 Multiple Ciphers could have written: let SQLite report it */
    return SQLITE_NOTFOUND;
  }
  if (mcOsFileId(zFile, &id) != 0) return SQLITE_NOTFOUND;

  journal = mcJournalState(zFile);
  if (journal == MC_JOURNAL_ASSTORED)
  {
    /*
    ** A hot journal with plaintext records is left by a crash while a plaintext
    ** database was being encrypted. Opening it without key plays it back and
    ** restores the plaintext database. Any other journal of this kind is rolled
    ** back as stored, which needs no key either (see mcJournalState). A journal
    ** of an older version (MC_JOURNAL_KEYED) is left alone here.
    */
    if (mcProbe(zFile, NULL, NULL, 0, journal) == SQLITE_OK)
    {
      nHead = mcOsReadHead(zFile, head, sizeof(head));
      if (nHead >= 16 && memcmp(head, "SQLite format 3", 16) == 0)
      {
        mcWarn("sqlite3mc-run: '%s': an interrupted encryption was rolled back; the database is not encrypted", zFile);
        return SQLITE_OK;
      }
    }
  }

  /* Known file: use the remembered password and format */
  sqlite3_mutex_enter(mcPromptMutex());
  sqlite3_mutex_enter(mcStoreMutex());
  f = mcFindFile(&id);
  if (f != NULL && f->iSecret >= 0)
  {
    spec = f->spec;
    pw = mcSecrets[f->iSecret].aPw;
    nPw = mcSecrets[f->iSecret].nLen;
    haveKey = 1;
  }
  sqlite3_mutex_leave(mcStoreMutex());
  if (haveKey)
  {
    sqlite3_mutex_leave(mcPromptMutex());
    mcLog("sqlite3mc-run: '%s': using the remembered password", zFile);
    return mcKeyConnection(db, zSchema, &spec, pw, nPw);
  }

  /* Passwords entered for other files of this process are tried silently */
  for (attempt = 0; !haveKey && attempt < mcNSecret && attempt < 4; ++attempt)
  {
    if (mcDetect(zFile, head, mcSecrets[attempt].aPw, mcSecrets[attempt].nLen, &spec) == SQLITE_OK)
    {
      pw = mcSecrets[attempt].aPw;
      nPw = mcSecrets[attempt].nLen;
      haveKey = 1;
      sqlite3_mutex_enter(mcStoreMutex());
      f = mcGetFile(&id);
      if (f != NULL) { f->iSecret = attempt; f->spec = spec; }
      sqlite3_mutex_leave(mcStoreMutex());
      mcLog("sqlite3mc-run: '%s': opened with a password entered earlier", zFile);
    }
  }

  rc = SQLITE_OK;
  if (!haveKey)
  {
    unsigned char* buf = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
    const char* zNote = NULL;
    if (buf == NULL)
    {
      sqlite3_mutex_leave(mcPromptMutex());
      *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: out of secure memory");
      return SQLITE_NOMEM;
    }
    for (attempt = 1; attempt <= cfg.maxTries && !haveKey; ++attempt)
    {
      McUiRequest req;
      char* zText = mcPromptText("Enter the password of the encrypted database", zFile, zNote);
      int ui;
      mcInitRequest(&req);
      req.zText = zText;
      ui = mcUiAskPassword(&req, buf, &nPw);
      sqlite3_free(zText);
      if (ui == MC_UI_UNAVAILABLE)
      {
        *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: '%s' is encrypted, but there is no way to ask for the password "
                                    "(no terminal, no GUI; see SQLITE3MC_ASKPASS)", zFile);
        rc = SQLITE_NOTADB;
        break;
      }
      if (ui == MC_UI_CANCEL)
      {
        cancelled = 1;
        *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: password entry for '%s' cancelled", zFile);
        rc = SQLITE_NOTADB;
        break;
      }
      if (mcDetect(zFile, head, buf, nPw, &spec) == SQLITE_OK)
      {
        char zSpec[200];
        mcSpecString(&spec, zSpec, sizeof(zSpec));
        mcLog("sqlite3mc-run: '%s': detected format %s", zFile, zSpec);
        sqlite3_mutex_enter(mcStoreMutex());
        f = mcGetFile(&id);
        if (f != NULL)
        {
          f->iSecret = mcAddSecret(buf, nPw);
          f->spec = spec;
          if (f->iSecret < 0) mcWarn("sqlite3mc-run: password store full; the password will be asked again");
        }
        sqlite3_mutex_leave(mcStoreMutex());
        rc = mcKeyConnection(db, zSchema, &spec, buf, nPw);
        haveKey = 1;
      }
      else
      {
        zNote = "Wrong password, or a format that can't be detected (see SQLITE3MC_RUN_TRY).\n\n";
        mcLog("sqlite3mc-run: '%s': wrong password (attempt %d of %d)", zFile, attempt, cfg.maxTries);
        if (attempt == cfg.maxTries)
        {
          *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: wrong password for '%s' (%d attempts), or a format "
                                      "that can't be detected (see SQLITE3MC_RUN_TRY)", zFile, attempt);
          rc = SQLITE_NOTADB;
        }
      }
    }
    mcOsSecureFree(buf, MCRUN_MAX_PASSWORD);
  }
  else
  {
    rc = mcKeyConnection(db, zSchema, &spec, pw, nPw);
  }
  sqlite3_mutex_leave(mcPromptMutex());
  if (rc != SQLITE_OK && *pzErrMsg != NULL)
  {
    /* After the user pressed Cancel, a dialog saying so only repeats what they
    ** just did (and outlives the program on macOS): standard error is enough */
    if (cancelled) mcWarnNoDialog("%s", *pzErrMsg);
    else mcWarn("%s", *pzErrMsg);
  }
  return rc;
}

/* ------------------------------------------------------------ encrypt on first write */

/* Result of a single-value query, as text (sqlite3_malloc'ed) or NULL */
static char* mcQueryText(sqlite3* db, const char* zSql)
{
  sqlite3_stmt* st = NULL;
  char* z = NULL;
  if (sqlite3_prepare_v2(db, zSql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
  {
    const unsigned char* t = sqlite3_column_text(st, 0);
    if (t != NULL) z = sqlite3_mprintf("%s", t);
  }
  sqlite3_finalize(st);
  return z;
}

static int mcExecf(sqlite3* db, char** pzErr, const char* zFormat, ...)
{
  char* zSql;
  int rc;
  va_list ap;
  va_start(ap, zFormat);
  zSql = sqlite3_vmprintf(zFormat, ap);
  va_end(ap);
  if (zSql == NULL) return SQLITE_NOMEM;
  rc = sqlite3_exec(db, zSql, NULL, NULL, NULL);
  if (rc != SQLITE_OK && pzErr != NULL && *pzErr == NULL)
  {
    *pzErr = sqlite3_mprintf("%s: %s", zSql, sqlite3_errmsg(db));
  }
  sqlite3_free(zSql);
  return rc;
}

/*
** Encrypt the plaintext database zSchema of the (idle) connection.
**
** Data safety:
** - sqlite3_rekey_v2 rewrites the database in one write transaction with a
**   rollback journal (VACUUM if the number of reserved bytes changes), so a
**   crash leaves either the plaintext or the encrypted database; a hot
**   journal of plaintext records is played back without key at the next open.
** - It needs a rollback journal: WAL mode is left for the time of the rekey
**   (this fails while other connections use the database; then encryption is
**   tried again at a later write), journal_mode OFF and MEMORY are replaced by
**   DELETE, and synchronous is raised to FULL.
** - The write lock is taken first (BEGIN IMMEDIATE with locking_mode
**   EXCLUSIVE, which keeps the lock after COMMIT) and held until the rekey is
**   done. Taking it plays back any hot journal while no key is set, and while
**   it is held no other process can start a write. This was written against
**   finding RH of the formal review (a rekey playing a hot journal back with
**   the new key). With page encryption in the pager a hot journal is rolled
**   back as stored, whatever the key, so RH can't happen any more; the lock
**   is kept because it costs nothing and the rekey needs it anyway.
** - With SQLITE3MC_RUN_BACKUP=1 a plaintext copy is written first
**   (VACUUM INTO "<file>.sqlite3mc-backup"). It is not deleted.
*/
static int mcEncryptDatabase(sqlite3* db, const char* zSchema, const char* zFile,
                             const McSpec* spec, const unsigned char* pw, int nPw, char** pzErr)
{
  char* zJournalMode = NULL;
  char* zLockingMode = NULL;
  char* zSync = NULL;
  char* zPageCount = NULL;
  char* zSql;
  int rc = SQLITE_OK;
  int leftWal = 0;
  int changedJournal = 0;

  zSql = sqlite3_mprintf("PRAGMA \"%w\".journal_mode", zSchema);
  zJournalMode = zSql ? mcQueryText(db, zSql) : NULL;
  sqlite3_free(zSql);
  zSql = sqlite3_mprintf("PRAGMA \"%w\".locking_mode", zSchema);
  zLockingMode = zSql ? mcQueryText(db, zSql) : NULL;
  sqlite3_free(zSql);
  zSql = sqlite3_mprintf("PRAGMA \"%w\".synchronous", zSchema);
  zSync = zSql ? mcQueryText(db, zSql) : NULL;
  sqlite3_free(zSql);
  if (zJournalMode == NULL || zLockingMode == NULL || zSync == NULL)
  {
    rc = SQLITE_ERROR;
    *pzErr = sqlite3_mprintf("can't read the journal and locking mode: %s", sqlite3_errmsg(db));
    goto done;
  }

  if (sqlite3_stricmp(zJournalMode, "wal") == 0)
  {
    char* zNew;
    zSql = sqlite3_mprintf("PRAGMA \"%w\".journal_mode=DELETE", zSchema);
    zNew = zSql ? mcQueryText(db, zSql) : NULL;
    sqlite3_free(zSql);
    if (zNew == NULL || sqlite3_stricmp(zNew, "delete") != 0)
    {
      rc = SQLITE_BUSY;
      *pzErr = sqlite3_mprintf("can't leave WAL mode (another connection uses the database)");
      sqlite3_free(zNew);
      goto done;
    }
    sqlite3_free(zNew);
    leftWal = 1;
  }
  else if (sqlite3_stricmp(zJournalMode, "off") == 0 || sqlite3_stricmp(zJournalMode, "memory") == 0)
  {
    rc = mcExecf(db, pzErr, "PRAGMA \"%w\".journal_mode=DELETE", zSchema);
    if (rc != SQLITE_OK) goto done;
    changedJournal = 1;
  }

  /* Write lock, held until the end (see above) */
  rc = mcExecf(db, pzErr, "PRAGMA \"%w\".locking_mode=EXCLUSIVE", zSchema);
  if (rc == SQLITE_OK) rc = mcExecf(db, pzErr, "BEGIN IMMEDIATE");
  if (rc == SQLITE_OK) rc = mcExecf(db, pzErr, "COMMIT");
  if (rc == SQLITE_OK && atoi(zSync) < 2) rc = mcExecf(db, pzErr, "PRAGMA \"%w\".synchronous=FULL", zSchema);

  if (rc == SQLITE_OK && cfg.backup)
  {
    rc = mcExecf(db, pzErr, "VACUUM \"%w\" INTO '%q.sqlite3mc-backup'", zSchema, zFile);
    if (rc == SQLITE_OK) mcWarn("sqlite3mc-run: plaintext backup written to '%s.sqlite3mc-backup'", zFile);
  }

  if (rc == SQLITE_OK && spec != NULL) rc = mcApplySpec(db, spec);
  if (rc == SQLITE_OK)
  {
    zSql = sqlite3_mprintf("PRAGMA \"%w\".page_count", zSchema);
    zPageCount = zSql ? mcQueryText(db, zSql) : NULL;
    sqlite3_free(zSql);
    if (zPageCount != NULL && atoi(zPageCount) == 0)
    {
      /* A new, empty database: setting the key is enough */
      rc = sqlite3_key_v2(db, zSchema, pw, nPw);
    }
    else
    {
      rc = sqlite3_rekey_v2(db, zSchema, pw, nPw);
    }
    if (rc != SQLITE_OK && *pzErr == NULL)
    {
      *pzErr = sqlite3_mprintf("%s", sqlite3_errmsg(db));
    }
  }

  /* Restore the settings of the application */
  if (atoi(zSync) < 2) mcExecf(db, NULL, "PRAGMA \"%w\".synchronous=%s", zSchema, zSync);
  if (sqlite3_stricmp(zLockingMode, "exclusive") != 0)
  {
    /* The lock is released at the next access in NORMAL mode */
    mcExecf(db, NULL, "PRAGMA \"%w\".locking_mode=NORMAL", zSchema);
    mcExecf(db, NULL, "SELECT 1 FROM \"%w\".sqlite_schema LIMIT 1", zSchema);
  }
  if (leftWal || changedJournal)
  {
    char* zErr2 = NULL;
    if (mcExecf(db, &zErr2, "PRAGMA \"%w\".journal_mode=%s", zSchema, zJournalMode) != SQLITE_OK)
    {
      mcWarn("sqlite3mc-run: '%s': could not restore journal_mode %s: %s", zFile, zJournalMode, zErr2);
    }
    sqlite3_free(zErr2);
  }

done:
  sqlite3_free(zJournalMode);
  sqlite3_free(zLockingMode);
  sqlite3_free(zSync);
  sqlite3_free(zPageCount);
  return rc;
}

static int mcWriteHook(void* pArg, sqlite3* db, const char* zSchema, const char* zFile, int flags, char** pzErrMsg)
{
  McFileId id;
  McFile* f;
  McSpec spec;
  McSpec* pSpec = NULL;
  const char* zRefused;
  int decision, choice, ui, nPw = 0, rc;
  unsigned char* buf;
  char* zErr = NULL;
  (void) pArg;

  if (mcInProbe) return SQLITE_OK;
  if (mcOsFileId(zFile, &id) != 0) return SQLITE_OK;  /* not a regular file we can identify */

  /* Fast path: the question was answered for this file already */
  sqlite3_mutex_enter(mcStoreMutex());
  f = mcGetFile(&id);
  decision = f ? f->decision : MC_DECIDE_LATER;
  sqlite3_mutex_leave(mcStoreMutex());
  if (decision != MC_DECIDE_NONE) return SQLITE_OK;

  zRefused = mcPolicyRefuses(zFile);
  if (zRefused != NULL)
  {
    mcLog("sqlite3mc-run: '%s' stays unencrypted: %s", zFile, zRefused);
    sqlite3_mutex_enter(mcStoreMutex());
    f = mcGetFile(&id);
    if (f) f->decision = MC_DECIDE_NEVER;
    sqlite3_mutex_leave(mcStoreMutex());
    return SQLITE_OK;
  }

  if (!(flags & SQLITE3MC_HOOK_IDLE))
  {
    /* Another statement runs or a transaction has read already: rekey impossible now */
    if (cfg.encryptMode == MC_ENC_ALWAYS)
    {
      *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: '%s' is not encrypted and can't be encrypted while a "
                                  "transaction or another statement is active (SQLITE3MC_RUN_ENCRYPT=always)", zFile);
      return SQLITE_AUTH;
    }
    sqlite3_mutex_enter(mcStoreMutex());
    f = mcGetFile(&id);
    if (f != NULL && !f->warnedBusy)
    {
      f->warnedBusy = 1;
      mcLog("sqlite3mc-run: '%s': encryption postponed (the connection is busy); written unencrypted for now", zFile);
    }
    sqlite3_mutex_leave(mcStoreMutex());
    return SQLITE_OK;
  }

  sqlite3_mutex_enter(mcPromptMutex());
  /* Another thread may have asked meanwhile */
  sqlite3_mutex_enter(mcStoreMutex());
  f = mcGetFile(&id);
  decision = f ? f->decision : MC_DECIDE_LATER;
  sqlite3_mutex_leave(mcStoreMutex());
  if (decision != MC_DECIDE_NONE)
  {
    sqlite3_mutex_leave(mcPromptMutex());
    return SQLITE_OK;
  }

  choice = MC_CHOICE_ENCRYPT;
  if (cfg.encryptMode == MC_ENC_ASK)
  {
    McUiRequest req;
    char* zText = mcPromptText("A program is about to write to the unencrypted database", zFile,
                               NULL);
    char* zText2 = sqlite3_mprintf("%s\n\nEncrypt it now?", zText);
    mcInitRequest(&req);
    req.zText = zText2;
    ui = mcUiAskChoice(&req, &choice);
    sqlite3_free(zText);
    sqlite3_free(zText2);
    if (ui != MC_UI_OK) choice = MC_CHOICE_LATER;
    if (ui == MC_UI_UNAVAILABLE)
    {
      mcWarn("sqlite3mc-run: '%s' stays unencrypted: no way to ask the user", zFile);
    }
    if (choice == MC_CHOICE_UNKNOWN)
    {
      /* Not the answer itself: it may be a password */
      mcWarn("sqlite3mc-run: '%s' stays unencrypted for now: the askpass program's answer to the "
             "question whether to encrypt it (SQLITE3MC_ASKPASS_KIND=choice) was not understood; "
             "the answers are encrypt, later or never", zFile);
      choice = MC_CHOICE_LATER;
    }
  }

  if (choice == MC_CHOICE_ENCRYPT)
  {
    McUiRequest req;
    char* zText = mcPromptText("Choose a password to encrypt the database", zFile, NULL);
    buf = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
    mcInitRequest(&req);
    req.zText = zText;
    req.zPrompt = "New password:";
    req.isNew = 1;
    ui = buf ? mcUiAskPassword(&req, buf, &nPw) : MC_UI_UNAVAILABLE;
    sqlite3_free(zText);
    if (ui == MC_UI_OK && nPw == 0)
    {
      mcWarn("sqlite3mc-run: an empty password does not encrypt; '%s' stays unencrypted", zFile);
      ui = MC_UI_CANCEL;
    }
    if (ui != MC_UI_OK)
    {
      if (buf) mcOsSecureFree(buf, MCRUN_MAX_PASSWORD);
      sqlite3_mutex_leave(mcPromptMutex());
      if (cfg.encryptMode == MC_ENC_ALWAYS)
      {
        *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: '%s' is not encrypted and %s (SQLITE3MC_RUN_ENCRYPT=always)",
                                    zFile, ui == MC_UI_CANCEL ? "the password entry was cancelled"
                                                              : "there is no way to ask for a password");
        return SQLITE_AUTH;
      }
      /* no dialog when the user cancelled: they know (as in mcKeyHook) */
      if (ui == MC_UI_CANCEL) mcWarnNoDialog("sqlite3mc-run: '%s' stays unencrypted for now", zFile);
      else mcWarn("sqlite3mc-run: '%s' stays unencrypted for now", zFile);
      sqlite3_mutex_enter(mcStoreMutex());
      f = mcGetFile(&id);
      if (f) f->decision = MC_DECIDE_LATER;
      sqlite3_mutex_leave(mcStoreMutex());
      return SQLITE_OK;
    }

    if (cfg.zNewCipher != NULL)
    {
      if (mcParseSpec(cfg.zNewCipher, (int) strlen(cfg.zNewCipher), &spec) == 0)
        pSpec = &spec;
      else
        mcWarn("sqlite3mc-run: invalid SQLITE3MC_RUN_CIPHER '%s'; using the default cipher", cfg.zNewCipher);
    }
    if (pSpec == NULL)
    {
      /* The default cipher of the connection, with its default parameters */
      char zName[32];
      int idx = sqlite3mc_config(db, "default:cipher", -1);
      if (sqlite3mc_cipher_name_copy(idx, zName, sizeof(zName)) == 1)
      {
        memset(&spec, 0, sizeof(spec));
        snprintf(spec.zCipher, sizeof(spec.zCipher), "%s", zName);
        pSpec = &spec;
      }
    }

    rc = mcEncryptDatabase(db, zSchema, zFile, pSpec, buf, nPw, &zErr);
    if (rc == SQLITE_OK)
    {
      char zSpec[200];
      if (pSpec) mcSpecString(pSpec, zSpec, sizeof(zSpec)); else strcpy(zSpec, "default");
      mcLog("sqlite3mc-run: '%s' encrypted (%s)", zFile, zSpec);
      sqlite3_mutex_enter(mcStoreMutex());
      f = mcGetFile(&id);
      if (f)
      {
        f->iSecret = mcAddSecret(buf, nPw);
        if (pSpec) f->spec = *pSpec;
        f->decision = MC_DECIDE_LATER;  /* encrypted: the hook is not called again anyway */
      }
      sqlite3_mutex_leave(mcStoreMutex());
    }
    mcOsSecureFree(buf, MCRUN_MAX_PASSWORD);
    sqlite3_mutex_leave(mcPromptMutex());
    if (rc != SQLITE_OK)
    {
      if (rc == SQLITE_BUSY && cfg.encryptMode != MC_ENC_ALWAYS)
      {
        /* WAL database used by another connection: try again at a later write */
        mcWarn("sqlite3mc-run: '%s' not encrypted yet: %s; trying again later", zFile, zErr ? zErr : "busy");
        sqlite3_free(zErr);
        return SQLITE_OK;
      }
      mcWarn("sqlite3mc-run: encrypting '%s' failed, it stays unencrypted: %s", zFile, zErr ? zErr : "?");
      sqlite3_mutex_enter(mcStoreMutex());
      f = mcGetFile(&id);
      if (f) f->decision = MC_DECIDE_LATER;
      sqlite3_mutex_leave(mcStoreMutex());
      if (cfg.encryptMode == MC_ENC_ALWAYS)
      {
        *pzErrMsg = sqlite3_mprintf("sqlite3mc-run: encrypting '%s' failed: %s", zFile, zErr ? zErr : "?");
        sqlite3_free(zErr);
        return rc;
      }
    }
    sqlite3_free(zErr);
    return SQLITE_OK;
  }

  /* Not now, or never */
  sqlite3_mutex_enter(mcStoreMutex());
  f = mcGetFile(&id);
  if (f) f->decision = (choice == MC_CHOICE_NEVER) ? MC_DECIDE_NEVER : MC_DECIDE_LATER;
  sqlite3_mutex_leave(mcStoreMutex());
  if (choice == MC_CHOICE_NEVER)
  {
    char zReal[4096];
    if (mcOsRealPath(zFile, zReal, sizeof(zReal)) == 0) mcRecordNever(zReal);
  }
  sqlite3_mutex_leave(mcPromptMutex());
  mcLog("sqlite3mc-run: '%s' stays unencrypted (%s)", zFile, choice == MC_CHOICE_NEVER ? "never" : "not now");
  return SQLITE_OK;
}

/* ------------------------------------------------------------ source id */

/*
** The sqlite3 command line shell refuses to run with a library whose
** sqlite3_sourceid() differs in the first 60 characters from the one it was
** compiled with ("SQLite header and source version mismatch"). The launcher
** can pass the source id of the system library in SQLITE3MC_RUN_SOURCEID
** (option --sourceid-compat, automatic for programs named sqlite3); only
** this string changes, sqlite3_libversion() and sqlite_version() still
** report the real version. The amalgamation's own function is renamed to
** sqlite3mc_run_real_sourceid by the Makefile.
*/
const char* sqlite3mc_run_real_sourceid(void);

SQLITE_API const char* sqlite3_sourceid(void)
{
  static const char* zCompat = NULL;
  static int checked = 0;
  if (!checked)
  {
    const char* z = mcOsRunRequested() ? mcOsGetenv("SQLITE3MC_RUN_SOURCEID") : NULL;
    zCompat = (z != NULL && strlen(z) >= 60) ? z : NULL;
    checked = 1;
  }
  return zCompat ? zCompat : sqlite3mc_run_real_sourceid();
}

/* ------------------------------------------------------------ initialization */

static void mcAtExit(void)
{
  /* Zero the passwords; the process is ending */
  mcClearStore();
}

static int mcEnvInt(const char* zName, int iDefault)
{
  const char* z = mcOsGetenv(zName);
  return (z != NULL && *z) ? atoi(z) : iDefault;
}

/*
** Called at the end of sqlite3_initialize (SQLITE_EXTRA_INIT).
*/
int sqlite3mc_run_init(const char* zArg)
{
  const char* z;
  (void) zArg;
  if (cfg.active) return SQLITE_OK;   /* initialized again after sqlite3_shutdown */
  if (!mcOsRunRequested()) return SQLITE_OK;

  cfg.verbose = mcEnvInt("SQLITE3MC_RUN_VERBOSE", 0);
  cfg.maxTries = mcEnvInt("SQLITE3MC_RUN_TRIES", 3);
  if (cfg.maxTries < 1) cfg.maxTries = 1;
  cfg.backup = mcEnvInt("SQLITE3MC_RUN_BACKUP", 0);
  cfg.guiErrors = mcEnvInt("SQLITE3MC_RUN_GUI_ERRORS", 0);
  cfg.zAskpass = mcStrDup(mcOsGetenv("SQLITE3MC_ASKPASS"));
  if (cfg.zAskpass != NULL && cfg.zAskpass[0] == 0) { free(cfg.zAskpass); cfg.zAskpass = NULL; }
  cfg.zGui = mcStrDup(mcOsGetenv("SQLITE3MC_RUN_GUI"));
  cfg.zNewCipher = mcStrDup(mcOsGetenv("SQLITE3MC_RUN_CIPHER"));
  cfg.zTry = mcStrDup(mcOsGetenv("SQLITE3MC_RUN_TRY"));
  cfg.zInclude = mcStrDup(mcOsGetenv("SQLITE3MC_RUN_INCLUDE"));
  z = mcOsGetenv("SQLITE3MC_RUN_EXCLUDE");
  cfg.zExclude = mcStrDup(z ? z : mcDefaultExclude);
  cfg.zDecisions = mcStrDup(mcOsGetenv("SQLITE3MC_RUN_DECISIONS"));

  z = mcOsGetenv("SQLITE3MC_RUN_UI");
  cfg.uiMode = MC_UIMODE_AUTO;
  if (z != NULL)
  {
    if (strcmp(z, "tty") == 0) cfg.uiMode = MC_UIMODE_TTY;
    else if (strcmp(z, "gui") == 0) cfg.uiMode = MC_UIMODE_GUI;
    else if (strcmp(z, "askpass") == 0) cfg.uiMode = MC_UIMODE_ASKPASS;
    else if (strcmp(z, "none") == 0) cfg.uiMode = MC_UIMODE_NONE;
  }
  z = mcOsGetenv("SQLITE3MC_RUN_ENCRYPT");
  cfg.encryptMode = MC_ENC_ASK;
  if (z != NULL)
  {
    if (strcmp(z, "always") == 0) cfg.encryptMode = MC_ENC_ALWAYS;
    else if (strcmp(z, "never") == 0) cfg.encryptMode = MC_ENC_NEVER;
  }

  mcOsInit(mcAtExit);
  sqlite3mc_key_hook(mcKeyHook, NULL);
  sqlite3mc_plaintext_write_hook(mcWriteHook, NULL);
  cfg.active = 1;
  mcLog("sqlite3mc-run: active in %s (process %ld), SQLite %s, %s",
        mcOsProgramName(), mcOsPid(), sqlite3_libversion(), sqlite3mc_version());
  return SQLITE_OK;
}

/* ------------------------------------------------------------ the check at exit */

/*
** Exit status of a process that used its own SQLite with
** SQLITE3MC_RUN_ENCRYPT=always. 125 is what env, nice and timeout return when
** they, not the program, failed.
*/
#define MC_EXIT_NOT_WRAPPED 125

/*
** A program can look wrappable and still never use this library: its SQLite
** is compiled in (a static library inside the program or one of its
** modules, such as the _sqlite3 module of the python.org Python on macOS).
** Databases then stay plaintext, and without this check nothing would say
** so: no password is asked for, no question is shown, the exit status is 0.
**
** The library knows at exit whether the program called it (cfg.active: the
** hooks were installed at its first SQLite call). If it did not, the
** loaded files are searched for another copy of SQLite:
** - found: a warning, always (also in a dialog without a terminal), and with
**   --encrypt=always the exit status MC_EXIT_NOT_WRAPPED;
** - not found: the program opened no database at all, which is fine (a shell
**   script, a program run with --help, a child process such as a compiler);
**   with -v the launched program itself, not each child, says so.
** "Never called" plus "a copy of SQLite is loaded" is the condition, not a
** copy alone, so that a program that uses this library and happens to have
** another SQLite inside (unused) is not warned about. The search costs
** reading the read-only parts of the loaded files, which is why it is done
** only when this library was not used.
**
** The launcher's own check, before the program starts, catches the common
** cases earlier (a statically linked program, a Python whose _sqlite3 module
** contains SQLite) and refuses to start them with --encrypt=always; this one
** also catches modules loaded later and programs started by the program.
*/
int mcRunExitCheck(void)
{
  char zOther[4096];
  char zMsg[5000];
  const char* zEncrypt;
  int always, verbose, guiErrors;
  if (cfg.active) return 0;

  zEncrypt = mcOsGetenv("SQLITE3MC_RUN_ENCRYPT");
  always = zEncrypt != NULL && strcmp(zEncrypt, "always") == 0;
  verbose = mcEnvInt("SQLITE3MC_RUN_VERBOSE", 0);
  guiErrors = mcEnvInt("SQLITE3MC_RUN_GUI_ERRORS", 0);

  /* snprintf, not sqlite3_mprintf: that would initialize the library now */
  if (mcOsFindOtherSqlite(zOther, sizeof(zOther)))
  {
    snprintf(zMsg, sizeof(zMsg),
             "sqlite3mc-run: %s (process %ld) did not use SQLite3 Multiple Ciphers: it has its own copy of "
             "SQLite in %s. Databases it opened with that copy are NOT encrypted.%s",
             mcOsProgramName(), mcOsPid(), zOther,
             always ? " Exit status 125 (--encrypt=always)." : "");
    mcOsMessage(zMsg);
    if (guiErrors) mcOsNotify(zMsg, 1);
    return always ? MC_EXIT_NOT_WRAPPED : 0;
  }
  if (verbose && mcEnvInt("SQLITE3MC_RUN_PID", -1) == mcOsPid())
  {
    snprintf(zMsg, sizeof(zMsg),
             "sqlite3mc-run: %s (process %ld) opened no database (it did not use SQLite, and it has no "
             "SQLite of its own)", mcOsProgramName(), mcOsPid());
    mcOsMessage(zMsg);
  }
  return 0;
}
