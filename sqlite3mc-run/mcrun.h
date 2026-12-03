/*
** Name:        mcrun.h
** Purpose:     sqlite3mc-run: interface between the portable part (mcrun.c)
**              and the platform parts (mcrun_unix.c, mcrun_win.c)
** License:     MIT
**
** sqlite3mc-run makes an unchanged application use SQLite3 Multiple Ciphers
** instead of the system SQLite library, asks for passwords when the
** application opens an encrypted database, and offers to encrypt plaintext
** databases on their first write. See docs/auto-encrypt-wrapper.md.
*/

#ifndef MCRUN_H_
#define MCRUN_H_

#include <stddef.h>

/* Longest password accepted, in bytes (UTF-8) */
#define MCRUN_MAX_PASSWORD 256

/* Identity of a file: (device, inode) or (volume serial, file index) */
typedef struct McFileId
{
  unsigned long long a;
  unsigned long long b;
} McFileId;

/* ------------------------------------------------------------------ OS */

/* Identity of the file, 0 if found, -1 if it does not exist or can't be examined */
int mcOsFileId(const char* zPath, McFileId* pId);

/* Size of the file in bytes, or -1 if it does not exist */
long long mcOsFileSize(const char* zPath);

/* Read up to n bytes from the start of the file; returns the number read, -1 on error */
int mcOsReadHead(const char* zPath, unsigned char* buf, int n);

/* Canonical absolute path (for the policy checks); 0 on success */
int mcOsRealPath(const char* zPath, char* zOut, int nOut);

/*
** Memory for secrets: locked into RAM (mlock/VirtualLock), excluded from
** core dumps where the OS allows it, zeroed by mcOsSecureFree.
** Returns NULL on failure.
*/
void* mcOsSecureAlloc(size_t n);
void mcOsSecureFree(void* p, size_t n);

/* Zero memory in a way the compiler does not remove */
void mcOsZero(void* p, size_t n);

/* Value of an environment variable (UTF-8), or NULL */
const char* mcOsGetenv(const char* zName);

/*
** Was the library loaded with SQLITE3MC_RUN=1 in the environment (set by the
** launcher)? Not the same as mcOsGetenv("SQLITE3MC_RUN"): for --no-children
** the platform part removes the variable from the environment when the
** library is loaded, so that programs the application starts don't see it.
*/
int mcOsRunRequested(void);

/* Short name of the running program, for prompts */
const char* mcOsProgramName(void);

/* Process id */
long mcOsPid(void);

/* Write a message to the user (standard error, or the debug log) */
void mcOsMessage(const char* zMsg);

/*
** Show a warning or error to a user who has no terminal: a dialog that does
** not block the program where possible (zenity, kdialog, yad, osascript; a
** message box on Windows), else a desktop notification; always appended to
** a log file (messages.log in the user's state directory). With bDialog 0,
** only the log file (used after the user pressed Cancel: telling them in a
** dialog only repeats what they just did).
*/
void mcOsNotify(const char* zMsg, int bDialog);

/* Called once at initialization: register exit handler etc. */
void mcOsInit(void (*xAtExit)(void));

/*
** Another copy of SQLite in this process: a loaded program or library other
** than this one that contains SQLite itself. Every build of SQLite carries
** the 16 bytes "SQLite format 3\0" of the database header as a constant,
** which is what is looked for. On success the path of the first such file
** is in zOut and the result is 1; 0 if there is none, or if the platform
** can't tell (Windows).
*/
int mcOsFindOtherSqlite(char* zOut, int nOut);

/*
** The check at the exit of a process that was started with SQLITE3MC_RUN=1
** (mcrun.c): did the program use this library, or a copy of SQLite of its
** own? The platform part calls it at exit() (not when the process is
** killed or ends with _exit). Returns 0, or an exit status the process must
** end with instead of its own (with SQLITE3MC_RUN_ENCRYPT=always).
*/
int mcRunExitCheck(void);

/* ------------------------------------------------------------------ UI */

enum
{
  MC_UI_OK = 0,           /* the user answered */
  MC_UI_CANCEL = 1,       /* the user cancelled */
  MC_UI_UNAVAILABLE = 2   /* no way to ask (no terminal, no GUI, helper missing) */
};

/* How to ask the user (SQLITE3MC_RUN_UI) */
enum
{
  MC_UIMODE_AUTO = 0,     /* askpass program, terminal, or GUI, whatever is available */
  MC_UIMODE_TTY,          /* terminal only */
  MC_UIMODE_GUI,          /* GUI dialog only */
  MC_UIMODE_ASKPASS,      /* SQLITE3MC_ASKPASS program only */
  MC_UIMODE_NONE          /* never ask */
};

/* Answers to the question whether to encrypt a plaintext database */
enum
{
  MC_CHOICE_ENCRYPT = 0,
  MC_CHOICE_LATER = 1,    /* not now (not again in this process) */
  MC_CHOICE_NEVER = 2,    /* never for this file (remembered in the decisions file) */
  MC_CHOICE_UNKNOWN = 3   /* an askpass program's answer was none of these: not now, with a warning */
};

/*
** The answer of an askpass program to the "choice" question (n bytes, not
** terminated): MC_CHOICE_ENCRYPT for "encrypt" (or "e", "yes", "y"),
** MC_CHOICE_LATER for "later" ("l", "not now", "no", "n"), MC_CHOICE_NEVER
** for "never" ("v"), ignoring case and surrounding blanks; anything else,
** including an empty answer, is MC_CHOICE_UNKNOWN.
*/
int mcParseChoice(const unsigned char* z, int n);

typedef struct McUiRequest
{
  int uiMode;             /* MC_UIMODE_* */
  const char* zAskpass;   /* SQLITE3MC_ASKPASS program, or NULL */
  const char* zGui;       /* forced GUI helper (zenity, kdialog, pinentry, osascript), or NULL */
  const char* zTitle;     /* dialog title */
  const char* zText;      /* explanation: which database, which program */
  const char* zPrompt;    /* short prompt ("Password:") */
  int isNew;              /* a new password: ask twice and compare */
} McUiRequest;

/*
** Ask for a password. On MC_UI_OK the password (not terminated) is in
** buf[0..*pLen-1]; buf must hold MCRUN_MAX_PASSWORD bytes and should be
** secure memory. A new password that was not repeated identically is
** asked for again by the platform part.
*/
int mcUiAskPassword(const McUiRequest* req, unsigned char* buf, int* pLen);

/*
** Ask whether to encrypt a plaintext database.
** Returns MC_UI_OK with *pChoice set, MC_UI_CANCEL or MC_UI_UNAVAILABLE.
*/
int mcUiAskChoice(const McUiRequest* req, int* pChoice);

#endif /* MCRUN_H_ */
