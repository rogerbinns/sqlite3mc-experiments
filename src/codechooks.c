/*
** Name:        codechooks.c
** Purpose:     Application hooks for transparent encryption
** Author:      SQLite3 Multiple Ciphers contributors
** Created:     2026-12-02
** License:     MIT
*/

/*
** Process wide hooks let a component that the application does not know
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
** The hooks are global, like sqlite3_auto_extension: the code that installs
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
