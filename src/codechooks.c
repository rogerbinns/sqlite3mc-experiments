/*
** Name:        codechooks.c
** Purpose:     Application hooks for transparent encryption
** Author:      SQLite3 Multiple Ciphers contributors
** Created:     2026-12-02
** License:     MIT
*/

/*
** Two process wide hooks let a component that the application does not know
** about supply keys and encrypt databases: for example a drop-in replacement of
** the system SQLite library (see sqlite3mc-run and docs/auto-encrypt-wrapper.md).
** An application that manages its keys itself does not need them.
**
** 1. The key hook (sqlite3mc_key_hook) is called when a database file is
**    opened (sqlite3_open*) or attached (ATTACH without KEY clause) and no key
**    was given in the URI (key, hexkey, textkey). It may configure the cipher
**    (sqlite3mc_config, sqlite3mc_config_cipher) and set a key with
**    sqlite3_key_v2 for the schema it is called for.
**
** 2. The plaintext write hook (sqlite3mc_plaintext_write_hook) is called by
**    sqlite3_step before a statement starts that will write to a database file
**    without encryption. If the connection is idle (flag
**    SQLITE3MC_HOOK_IDLE), the hook may encrypt the database with
**    sqlite3_rekey_v2 and execute other SQL on the connection before the
**    statement runs.
**
** Both hooks are global, like sqlite3_auto_extension: the code that installs
** them usually runs at library initialization. They should be installed or
** removed only while no database connection is in use. A hook runs with the
** connection mutex held, in the thread that opened the database or stepped
** the statement.
*/

typedef struct _McHook
{
  void* xHook;   /* sqlite3mc_key_hook_fn or sqlite3mc_plaintext_write_hook_fn */
  void* pArg;
} McHook;

static McHook mcKeyHook = { NULL, NULL };
static McHook mcWriteHook = { NULL, NULL };

/* Name of the client data that marks a connection whose write hook is running */
#define MC_WRITE_HOOK_ACTIVE "sqlite3mc_write_hook_active"

static int
mcSetHook(McHook* hook, void* xHook, void* pArg)
{
  sqlite3_mutex* mutex;
#ifndef SQLITE_OMIT_AUTOINIT
  int rc = sqlite3_initialize();
  if (rc != SQLITE_OK) return rc;
#endif
  mutex = sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN);
  sqlite3_mutex_enter(mutex);
  hook->xHook = xHook;
  hook->pArg = (xHook != NULL) ? pArg : NULL;
  sqlite3_mutex_leave(mutex);
  return SQLITE_OK;
}

/* Take a consistent copy of a hook (function and argument) */
static int
mcGetHook(McHook* hook, McHook* copy)
{
  sqlite3_mutex* mutex;
  if (hook->xHook == NULL) return 0;  /* fast path: no hook installed */
  mutex = sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN);
  sqlite3_mutex_enter(mutex);
  *copy = *hook;
  sqlite3_mutex_leave(mutex);
  return copy->xHook != NULL;
}

SQLITE_API int
sqlite3mc_key_hook(sqlite3mc_key_hook_fn xHook, void* pArg)
{
  return mcSetHook(&mcKeyHook, (void*) xHook, pArg);
}

SQLITE_API int
sqlite3mc_plaintext_write_hook(sqlite3mc_plaintext_write_hook_fn xHook, void* pArg)
{
  return mcSetHook(&mcWriteHook, (void*) xHook, pArg);
}

/*
** Report the error of a hook: its own message, or a generic one.
*/
static void
mcHookError(sqlite3* db, int rc, char* zErrMsg, const char* zWhat, const char* zSchema)
{
  if (zErrMsg != NULL)
  {
    sqlite3ErrorWithMsg(db, rc, "%s", zErrMsg);
    sqlite3_free(zErrMsg);
  }
  else
  {
    sqlite3ErrorWithMsg(db, rc, "%s hook refused database '%s'", zWhat, zSchema);
  }
}

/*
** Called from sqlite3mcHandleMainKey and sqlite3mcHandleAttachKey when no key
** was given for the database zSchema.
**
** Returns SQLITE_NOTFOUND if no hook is installed or the hook does not handle
** the database (the caller goes on as without hook), SQLITE_OK if the hook
** has handled it (keyed it, or decided to leave it unencrypted), or an error.
*/
SQLITE_PRIVATE int
sqlite3mcCallKeyHook(sqlite3* db, const char* zSchema, const char* zFilename)
{
  McHook hook;
  char* zErrMsg = NULL;
  int rc;
  if (!mcGetHook(&mcKeyHook, &hook)) return SQLITE_NOTFOUND;
  /* In-memory and temporary databases can't be encrypted */
  if (zFilename == NULL || zFilename[0] == 0) return SQLITE_NOTFOUND;
  if (!sqlite3mcIsEncryptionSupported(db, zSchema)) return SQLITE_NOTFOUND;

  rc = ((sqlite3mc_key_hook_fn) hook.xHook)(hook.pArg, db, zSchema, zFilename, &zErrMsg);
  if (rc != SQLITE_OK && rc != SQLITE_NOTFOUND)
  {
    mcHookError(db, rc, zErrMsg, "Key", zSchema);
  }
  else
  {
    sqlite3_free(zErrMsg);
  }
  return rc;
}

/*
** Called by sqlite3_step (patched SQLite amalgamation) with the connection
** mutex held, before the statement is executed.
**
** Only a statement that has not started yet is examined. The schemas it will
** write to are those of its OP_Transaction instructions with P2 != 0 (this
** includes BEGIN IMMEDIATE and BEGIN EXCLUSIVE). For each of them that is a
** database file without encryption, the hook is called.
**
** The connection is idle if no other statement is running and no b-tree has
** a transaction open. A deferred BEGIN (or SAVEPOINT) that has not yet
** touched a database does not count: the connection is then in exactly the
** state it would be in without the BEGIN, so for the time of the hook call
** the autocommit flag is set. This lets the hook use sqlite3_rekey_v2, which
** (like VACUUM) refuses to run while the autocommit flag is cleared.
**
** If the hook returns an error, the statement is not executed and
** sqlite3_step returns the error.
*/
SQLITE_PRIVATE int
sqlite3mcBeforeStep(sqlite3_stmt* pStmt)
{
  Vdbe* v = (Vdbe*) pStmt;
  sqlite3* db = v->db;
  McHook hook;
  yDbMask mask;
  int i, iDb, rc = SQLITE_OK;

  if (mcWriteHook.xHook == NULL) return SQLITE_OK;    /* fast path: no hook */
  if (v->eVdbeState != VDBE_READY_STATE) return SQLITE_OK;
  if (db->init.busy || db->nVdbeExec > 0) return SQLITE_OK;  /* nested (e.g. from a function) */

  /* Collect the schemas the statement will write to */
  DbMaskZero(mask);
  for (i = 0; i < v->nOp; ++i)
  {
    if (v->aOp[i].opcode == OP_Transaction && v->aOp[i].p2 != 0 && v->aOp[i].p1 != 1)
    {
      DbMaskSet(mask, v->aOp[i].p1);
    }
  }
  if (DbMaskAllZero(mask)) return SQLITE_OK;

  /* The hook itself may execute SQL on the connection; don't call it again then */
  if (sqlite3_get_clientdata(db, MC_WRITE_HOOK_ACTIVE) != NULL) return SQLITE_OK;
  if (!mcGetHook(&mcWriteHook, &hook)) return SQLITE_OK;

  for (iDb = 0; rc == SQLITE_OK && iDb < db->nDb; ++iDb)
  {
    const char* zSchema;
    const char* zFilename;
    Codec* codec;
    char* zErrMsg = NULL;
    int flags = 0;
    int idle;
    u8 savedAutoCommit;

    if (!DbMaskTest(mask, iDb)) continue;
    if (db->aDb[iDb].pBt == NULL) continue;
    zSchema = db->aDb[iDb].zDbSName;
    zFilename = sqlite3_db_filename(db, zSchema);
    if (zFilename == NULL || zFilename[0] == 0) continue;        /* in-memory or temporary */
    if (sqlite3_db_readonly(db, zSchema) != 0) continue;         /* the write fails anyway */
    if (!sqlite3mcIsEncryptionSupported(db, zSchema)) continue;
    codec = sqlite3mcGetCodec(db, zSchema);
    if (codec != NULL && sqlite3mcIsEncrypted(codec)) continue;   /* already encrypted */

    idle = (db->nVdbeActive == 0);
    for (i = 0; idle && i < db->nDb; ++i)
    {
      Btree* p = db->aDb[i].pBt;
      if (p != NULL && sqlite3BtreeTxnState(p) != SQLITE_TXN_NONE) idle = 0;
    }
    if (idle) flags |= SQLITE3MC_HOOK_IDLE;

    savedAutoCommit = db->autoCommit;
    if (idle) db->autoCommit = 1;
    sqlite3_set_clientdata(db, MC_WRITE_HOOK_ACTIVE, (void*) db, NULL);
    rc = ((sqlite3mc_plaintext_write_hook_fn) hook.xHook)(hook.pArg, db, zSchema, zFilename, flags, &zErrMsg);
    sqlite3_set_clientdata(db, MC_WRITE_HOOK_ACTIVE, NULL, NULL);
    db->autoCommit = savedAutoCommit;

    if (rc != SQLITE_OK)
    {
      mcHookError(db, rc, zErrMsg, "Plaintext write", zSchema);
      /* sqlite3_reset and sqlite3_finalize (and so sqlite3_exec) report the error as well */
      v->rc = rc;
    }
    else
    {
      sqlite3_free(zErrMsg);
    }
  }
  return rc;
}
