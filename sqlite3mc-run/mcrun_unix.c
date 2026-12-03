/*
** Name:        mcrun_unix.c
** Purpose:     sqlite3mc-run: platform part for Linux, the BSDs and macOS
** License:     MIT
**
** - secure memory: mmap + mlock, excluded from core dumps (MADV_DONTDUMP on
**   Linux, MADV_NOCORE on FreeBSD/DragonFly; macOS has no equivalent)
** - file identity: (st_dev, st_ino)
** - asking the user, in this order (SQLITE3MC_RUN_UI=auto):
**   1. the program in SQLITE3MC_ASKPASS (like SSH_ASKPASS),
**   2. the terminal (/dev/tty, echo off) if a standard stream is a terminal,
**   3. a GUI dialog: osascript on macOS; kdialog (KDE), zenity or a GUI
**      pinentry on the others, if DISPLAY or WAYLAND_DISPLAY is set,
**   4. the terminal, if the process has one at all.
**   Helper programs run with SQLITE3MC_RUN removed from their environment
**   and the drop-in library removed from LD_PRELOAD / DYLD_INSERT_LIBRARIES.
*/

#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#else
#include <link.h>
#endif

#include "mcrun.h"

extern char** environ;

/* ------------------------------------------------------------------ OS */

int mcOsFileId(const char* zPath, McFileId* pId)
{
  struct stat st;
  if (stat(zPath, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
  pId->a = (unsigned long long) st.st_dev;
  pId->b = (unsigned long long) st.st_ino;
  return 0;
}

long long mcOsFileSize(const char* zPath)
{
  struct stat st;
  if (stat(zPath, &st) != 0) return -1;
  return (long long) st.st_size;
}

int mcOsReadHead(const char* zPath, unsigned char* buf, int n)
{
  int fd = open(zPath, O_RDONLY | O_CLOEXEC);
  int got = 0;
  if (fd < 0) return -1;
  while (got < n)
  {
    ssize_t r = read(fd, buf + got, (size_t) (n - got));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    got += (int) r;
  }
  close(fd);
  return got;
}

int mcOsRealPath(const char* zPath, char* zOut, int nOut)
{
  char* p = realpath(zPath, NULL);
  if (p == NULL || (int) strlen(p) >= nOut)
  {
    free(p);
    return -1;
  }
  strcpy(zOut, p);
  free(p);
  return 0;
}

void mcOsZero(void* p, size_t n)
{
  volatile unsigned char* v = (volatile unsigned char*) p;
  while (n--) *v++ = 0;
}

static size_t mcPageRound(size_t n)
{
  long pg = sysconf(_SC_PAGESIZE);
  if (pg <= 0) pg = 4096;
  return (n + (size_t) pg - 1) & ~((size_t) pg - 1);
}

void* mcOsSecureAlloc(size_t n)
{
  size_t len = mcPageRound(n);
  void* p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) return NULL;
  /* Not fatal if it fails (RLIMIT_MEMLOCK); the memory is still zeroed on release */
  (void) mlock(p, len);
#if defined(MADV_DONTDUMP)
  (void) madvise(p, len, MADV_DONTDUMP);
#elif defined(MADV_NOCORE)
  (void) madvise(p, len, MADV_NOCORE);
#endif
  return p;
}

void mcOsSecureFree(void* p, size_t n)
{
  size_t len;
  if (p == NULL) return;
  len = mcPageRound(n);
  mcOsZero(p, len);
  (void) munlock(p, len);
  (void) munmap(p, len);
}

const char* mcOsGetenv(const char* zName)
{
  return getenv(zName);
}

const char* mcOsProgramName(void)
{
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
  const char* z = getprogname();
  return z ? z : "program";
#elif defined(__GLIBC__) || defined(__linux__)
  extern char* program_invocation_short_name;
  return program_invocation_short_name ? program_invocation_short_name : "program";
#else
  return "program";
#endif
}

long mcOsPid(void)
{
  return (long) getpid();
}

void mcOsMessage(const char* zMsg)
{
  size_t n = strlen(zMsg);
  /* One write per message, so that messages of threads don't interleave */
  char* buf = (char*) malloc(n + 2);
  if (buf == NULL) return;
  memcpy(buf, zMsg, n);
  buf[n] = '\n';
  (void) !write(2, buf, n + 1);
  free(buf);
}

void mcOsInit(void (*xAtExit)(void))
{
  atexit(xAtExit);
}

/* ------------------------------------------------------------------ other copies of SQLite */

/* Identity of the file this library was loaded from; 0 if found */
static int mcThisLibraryId(struct stat* pSt)
{
  Dl_info info;
  if (dladdr((void*) mcThisLibraryId, &info) == 0 || info.dli_fname == NULL) return -1;
  return stat(info.dli_fname, pSt);
}

/* Is zPath this library (under any name)? */
static int mcIsThisLibrary(const char* zPath)
{
  struct stat self, st;
  return mcThisLibraryId(&self) == 0 && stat(zPath, &st) == 0 && st.st_dev == self.st_dev && st.st_ino == self.st_ino;
}

/* "SQLite format 3" and its terminating zero: the start of every database file */
static const char mcSqliteMagic[16] = "SQLite format 3";

#ifdef __APPLE__

/*
** macOS: the images dyld has loaded, searched in their __TEXT segment
** (code and constants). Libraries in /usr/lib and /System are skipped: they
** live in the dyld shared cache, and Apple's frameworks load Apple's
** libsqlite3 into many programs that never open a database themselves
** (whether DYLD_LIBRARY_PATH replaces it is an open question, see
** docs/auto-encrypt-wrapper.md, section 4.2).
*/
int mcOsFindOtherSqlite(char* zOut, int nOut)
{
  Dl_info self;
  uint32_t i, n = _dyld_image_count();
  if (dladdr((void*) mcOsFindOtherSqlite, &self) == 0) self.dli_fbase = NULL;
  for (i = 0; i < n; ++i)
  {
    const struct mach_header* h = _dyld_get_image_header(i);
    const char* zName = _dyld_get_image_name(i);
    unsigned long size = 0;
    uint8_t* p;
    if (h == NULL || zName == NULL || (const void*) h == self.dli_fbase) continue;
    if (strncmp(zName, "/usr/lib/", 9) == 0 || strncmp(zName, "/System/", 8) == 0) continue;
#ifdef __LP64__
    p = getsegmentdata((const struct mach_header_64*) h, "__TEXT", &size);
#else
    p = getsegmentdata(h, "__TEXT", &size);
#endif
    if (p == NULL || memmem(p, size, mcSqliteMagic, sizeof(mcSqliteMagic)) == NULL) continue;
    if (mcIsThisLibrary(zName)) continue;
    snprintf(zOut, (size_t) nOut, "%s", zName);
    return 1;
  }
  return 0;
}

#else

/*
** Linux and the BSDs: the loaded objects (dl_iterate_phdr), searched in
** their read-only data segments, where constants are. Current linkers keep
** code in a segment of its own (-z separate-code), which is not searched:
** that makes the search of a big program (clang with libLLVM) take a few
** milliseconds instead of 25. An object without a read-only data segment
** has its constants with the code, which is searched then. This library is
** recognized by the address of one of its functions.
*/
typedef struct McScan
{
  char* zOut;
  int nOut;
} McScan;

static int mcScanObject(struct dl_phdr_info* info, size_t size, void* pArg)
{
  McScan* s = (McScan*) pArg;
  /* The element type is ElfW(Phdr) on glibc and Elf_Phdr on the BSDs */
  const __typeof__(info->dlpi_phdr[0])* ph = info->dlpi_phdr;
  uintptr_t self = (uintptr_t) mcScanObject;
  int i, found = 0, skipCode = 0;
  (void) size;
  for (i = 0; i < info->dlpi_phnum; ++i)
  {
    uintptr_t a = (uintptr_t) info->dlpi_addr + ph[i].p_vaddr;
    if (ph[i].p_type != PT_LOAD) continue;
    if (self >= a && self < a + ph[i].p_memsz) return 0;   /* this library */
    if ((ph[i].p_flags & (PF_R | PF_W | PF_X)) == PF_R) skipCode = 1;
  }
  for (i = 0; i < info->dlpi_phnum && !found; ++i)
  {
    const void* a = (const void*) (info->dlpi_addr + ph[i].p_vaddr);
    if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_R) || (ph[i].p_flags & PF_W)) continue;
    if (skipCode && (ph[i].p_flags & PF_X)) continue;
    /* p_filesz: the part backed by the file; the rest of p_memsz is zero-filled */
    found = memmem(a, ph[i].p_filesz, mcSqliteMagic, sizeof(mcSqliteMagic)) != NULL;
  }
  if (!found) return 0;
  if (info->dlpi_name != NULL && info->dlpi_name[0])
  {
    if (mcIsThisLibrary(info->dlpi_name)) return 0;
    snprintf(s->zOut, (size_t) s->nOut, "%s", info->dlpi_name);
  }
  else
  {
    /* The program itself has no name in the list */
    ssize_t n = readlink("/proc/self/exe", s->zOut, (size_t) s->nOut - 1);
    if (n > 0) s->zOut[n] = 0;
    else snprintf(s->zOut, (size_t) s->nOut, "the program %s", mcOsProgramName());
  }
  return 1;   /* stops dl_iterate_phdr */
}

int mcOsFindOtherSqlite(char* zOut, int nOut)
{
  McScan s;
  s.zOut = zOut;
  s.nOut = nOut;
  return dl_iterate_phdr(mcScanObject, &s) != 0;
}

#endif

/* ------------------------------------------------------------------ loading */

/* At exit(): the check of mcrun.c; it may replace the exit status */
static void mcRunExitHandler(void)
{
  int status = mcRunExitCheck();
  if (status != 0)
  {
    /*
    ** exit() must not be called again from an exit handler; _exit() ends the
    ** process at once. Flush stdio first, which exit() would have done after
    ** the handlers. Exit handlers registered before this one (at the loading
    ** of libraries loaded before this library) are skipped.
    */
    fflush(NULL);
    _exit(status);
  }
}

/*
** SQLITE3MC_RUN_CHILDREN=0: programs started by the application are not
** wrapped. Runs when the library is loaded, before main().
**
** The program itself is the process whose id the launcher put in
** SQLITE3MC_RUN_PID (exec keeps the id). It may reach the real program only
** through further execs: Homebrew's python3 is a stub that execs Python.app,
** and /usr/bin/env or a shell script ending in exec do the same. So the
** program keeps the preload variables (removing them here, in the stub,
** left the real program unwrapped: found on a Mac). Its children inherit
** them and load this library, see another process id, and switch themselves
** off: no hooks, so it is a plain SQLite for them (no prompts, nothing
** encrypted), and they remove the variables for their own children. Without
** SQLITE3MC_RUN_PID (a launcher older than this library), the variables are
** removed at once, as before.
*/
static void mcStripPreload(const char* zVar, const char* zLib, char* zOut, size_t nOut);

static int mcRunRequested = 0;   /* SQLITE3MC_RUN=1 when the library was loaded */

int mcOsRunRequested(void)
{
  return mcRunRequested;
}

__attribute__((constructor)) static void mcRunConstructor(void)
{
  const char* zRun = getenv("SQLITE3MC_RUN");
  const char* zChildren = getenv("SQLITE3MC_RUN_CHILDREN");
  const char* zPid = getenv("SQLITE3MC_RUN_PID");
  int noChildren = zChildren != NULL && strcmp(zChildren, "0") == 0;
  int isProgram = zPid != NULL && atol(zPid) == (long) getpid();
  /*
  ** Remember the request before it is removed from the environment below:
  ** sqlite3mc_run_init runs later, at the program's first SQLite call, and
  ** must still activate the hooks in this process.
  */
  mcRunRequested = (zRun != NULL && strcmp(zRun, "1") == 0);
  /* A child of the program under --no-children: not wrapped */
  if (noChildren && zPid != NULL && !isProgram) mcRunRequested = 0;
  /* Registered now, not at the first SQLite call: the point is to notice programs that never make one */
  if (mcRunRequested) atexit(mcRunExitHandler);
  if (noChildren && zRun != NULL && !isProgram)
  {
#ifdef __APPLE__
    static const char* const vars[] = { "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", NULL };
#else
    static const char* const vars[] = { "LD_PRELOAD", NULL };
#endif
    const char* zLib = getenv("SQLITE3MC_RUN_LIB");
    int i;
    for (i = 0; vars[i] != NULL; ++i)
    {
      char buf[8192];
      if (zLib == NULL || getenv(vars[i]) == NULL) continue;
      mcStripPreload(vars[i], zLib, buf, sizeof(buf));
      if (buf[0]) setenv(vars[i], buf, 1); else unsetenv(vars[i]);
    }
    unsetenv("SQLITE3MC_RUN");
  }
}

/* ------------------------------------------------------------------ helpers */

/* Value of zVar with the entry zLib (and its directory, for DYLD_LIBRARY_PATH) removed */
static void mcStripPreload(const char* zVar, const char* zLib, char* zOut, size_t nOut)
{
  const char* zVal = getenv(zVar);
  char zDir[4096];
  const char* p;
  size_t nOutUsed = 0;
  const char* slash = strrchr(zLib, '/');
  snprintf(zDir, sizeof(zDir), "%.*s", slash ? (int) (slash - zLib) : 0, zLib);
  zOut[0] = 0;
  if (zVal == NULL) return;
  p = zVal;
  while (*p)
  {
    /* LD_PRELOAD separates by ':' or blanks, the DYLD variables by ':' */
    size_t n = strcspn(p, ": ");
    if (n > 0 && !(strlen(zLib) == n && strncmp(p, zLib, n) == 0) &&
        !(zDir[0] && strlen(zDir) == n && strncmp(p, zDir, n) == 0))
    {
      if (nOutUsed + n + 2 < nOut)
      {
        if (nOutUsed) zOut[nOutUsed++] = ':';
        memcpy(zOut + nOutUsed, p, n);
        nOutUsed += n;
        zOut[nOutUsed] = 0;
      }
    }
    p += n;
    while (*p == ':' || *p == ' ') ++p;
  }
}

/*
** The environment for helper programs: without SQLITE3MC_RUN (so the
** library, if loaded into the helper, stays inactive) and without the
** library in the preload variables. Returned array and strings are malloc'ed.
*/
static __thread const char* mcExtraEnv = NULL;  /* "NAME=value" added for the next helper */

static char** mcHelperEnv(void)
{
  const char* zLib = getenv("SQLITE3MC_RUN_LIB");
  int n = 0, i, j = 0;
  char** env;
  while (environ[n]) ++n;
  env = (char**) calloc((size_t) n + 2, sizeof(char*));
  if (env == NULL) return NULL;
  for (i = 0; i < n; ++i)
  {
    const char* e = environ[i];
    if (strncmp(e, "SQLITE3MC_RUN=", 14) == 0) continue;
    if (zLib != NULL && (strncmp(e, "LD_PRELOAD=", 11) == 0 || strncmp(e, "DYLD_INSERT_LIBRARIES=", 22) == 0 ||
                         strncmp(e, "DYLD_LIBRARY_PATH=", 18) == 0))
    {
      char zName[32];
      char buf[8192];
      size_t k = strcspn(e, "=");
      snprintf(zName, sizeof(zName), "%.*s", (int) k, e);
      mcStripPreload(zName, zLib, buf, sizeof(buf));
      if (buf[0] == 0) continue;
      env[j] = (char*) malloc(k + strlen(buf) + 2);
      if (env[j]) sprintf(env[j++], "%s=%s", zName, buf);
      continue;
    }
    env[j] = strdup(e);
    if (env[j]) ++j;
  }
  if (mcExtraEnv != NULL)
  {
    env[j] = strdup(mcExtraEnv);
    if (env[j]) ++j;
  }
  return env;
}

static void mcFreeEnv(char** env)
{
  int i;
  if (env == NULL) return;
  for (i = 0; env[i]; ++i) free(env[i]);
  free(env);
}

/* Full path of a program found in PATH (or the name if it contains '/'), 0 if found */
static int mcFindProgram(const char* zName, char* zOut, size_t nOut)
{
  const char* zPath = getenv("PATH");
  const char* p;
  if (strchr(zName, '/') != NULL)
  {
    snprintf(zOut, nOut, "%s", zName);
    return access(zOut, X_OK) == 0 ? 0 : -1;
  }
  if (zPath == NULL) zPath = "/usr/bin:/bin";
  p = zPath;
  while (*p)
  {
    size_t n = strcspn(p, ":");
    snprintf(zOut, nOut, "%.*s/%s", (int) n, p, zName);
    if (n > 0 && access(zOut, X_OK) == 0) return 0;
    p += n;
    if (*p == ':') ++p;
  }
  return -1;
}

typedef struct McChild
{
  pid_t pid;
  int fdIn;              /* write end of the child's stdin, or -1 */
  int fdOut;             /* read end of the child's stdout */
  struct sigaction oldChld;
  int restoreChld;
} McChild;

/*
** Start a helper program with pipes for stdin (if wantInput) and stdout;
** stderr goes to /dev/null. Returns 0 on success.
*/
static int mcSpawn(const char* const* argv, int wantInput, McChild* c)
{
  int pin[2] = { -1, -1 }, pout[2] = { -1, -1 };
  posix_spawn_file_actions_t fa;
  char** env;
  char zProg[4096];
  struct sigaction sa;
  int rc;

  memset(c, 0, sizeof(*c));
  c->fdIn = c->fdOut = -1;
  if (mcFindProgram(argv[0], zProg, sizeof(zProg)) != 0) return -1;
  if (pipe(pout) != 0) return -1;
  if (wantInput && pipe(pin) != 0)
  {
    close(pout[0]); close(pout[1]);
    return -1;
  }
  /*
  ** If the application ignores SIGCHLD, children are reaped automatically and
  ** their exit status (cancel or OK) is lost: use the default for the time of
  ** the helper.
  */
  if (sigaction(SIGCHLD, NULL, &c->oldChld) == 0 && c->oldChld.sa_handler == SIG_IGN)
  {
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigaction(SIGCHLD, &sa, NULL);
    c->restoreChld = 1;
  }
  posix_spawn_file_actions_init(&fa);
  if (wantInput) posix_spawn_file_actions_adddup2(&fa, pin[0], 0);
  else posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&fa, pout[1], 1);
  if (getenv("SQLITE3MC_RUN_HELPER_STDERR") == NULL)
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
  if (wantInput) { posix_spawn_file_actions_addclose(&fa, pin[0]); posix_spawn_file_actions_addclose(&fa, pin[1]); }
  posix_spawn_file_actions_addclose(&fa, pout[0]);
  posix_spawn_file_actions_addclose(&fa, pout[1]);
  env = mcHelperEnv();
  rc = posix_spawn(&c->pid, zProg, &fa, NULL, (char* const*) argv, env ? env : environ);
  mcFreeEnv(env);
  posix_spawn_file_actions_destroy(&fa);
  close(pout[1]);
  if (wantInput) close(pin[0]);
  if (rc != 0)
  {
    close(pout[0]);
    if (wantInput) close(pin[1]);
    if (c->restoreChld) sigaction(SIGCHLD, &c->oldChld, NULL);
    return -1;
  }
  c->fdOut = pout[0];
  c->fdIn = wantInput ? pin[1] : -1;
  return 0;
}

/* Wait for the helper; returns its exit status, or -1 */
static int mcWaitChild(McChild* c)
{
  int status = 0;
  pid_t r;
  if (c->fdIn >= 0) close(c->fdIn);
  if (c->fdOut >= 0) close(c->fdOut);
  c->fdIn = c->fdOut = -1;
  do { r = waitpid(c->pid, &status, 0); } while (r < 0 && errno == EINTR);
  if (c->restoreChld) sigaction(SIGCHLD, &c->oldChld, NULL);
  if (r < 0) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Read the whole output of the helper (up to nBuf bytes, the rest is discarded) */
static int mcReadAll(int fd, unsigned char* buf, int nBuf)
{
  int got = 0;
  unsigned char tmp[256];
  for (;;)
  {
    ssize_t r = read(fd, tmp, sizeof(tmp));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    if (got < nBuf)
    {
      int k = (int) r < nBuf - got ? (int) r : nBuf - got;
      memcpy(buf + got, tmp, (size_t) k);
      got += k;
    }
  }
  mcOsZero(tmp, sizeof(tmp));
  return got;
}

/*
** Run a helper that prints a single line (a password or an answer).
** Returns MC_UI_OK (line in buf/pLen, without the newline), MC_UI_CANCEL
** (exit status != 0, *pExit set) or MC_UI_UNAVAILABLE (can't start it).
*/
static int mcRunLineEx(const char* const* argv, unsigned char* buf, int nBuf, int* pLen, int* pExit, int keepOutput)
{
  McChild c;
  int n, status;
  if (mcSpawn(argv, 0, &c) != 0) return MC_UI_UNAVAILABLE;
  n = mcReadAll(c.fdOut, buf, nBuf);
  status = mcWaitChild(&c);
  if (pExit) *pExit = status;
  /* One line: cut at the first newline */
  {
    int i;
    for (i = 0; i < n; ++i)
    {
      if (buf[i] == '\n' || buf[i] == '\r') break;
    }
    if (i < n) mcOsZero(buf + i, (size_t) (n - i));
    n = i;
  }
  *pLen = n;
  if (status != 0)
  {
    if (!keepOutput)
    {
      mcOsZero(buf, (size_t) nBuf);
      *pLen = 0;
    }
    return MC_UI_CANCEL;
  }
  return MC_UI_OK;
}

static int mcRunLine(const char* const* argv, unsigned char* buf, int nBuf, int* pLen, int* pExit)
{
  return mcRunLineEx(argv, buf, nBuf, pLen, pExit, 0);
}

/* ------------------------------------------------------------------ terminal */

static int mcTtyFd = -1;
static struct termios mcTtySaved;
static volatile sig_atomic_t mcTtyEchoOff = 0;
static struct sigaction mcOldSig[4];
static const int mcTtySignals[4] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };

/* A signal while echo is off: restore the terminal, then let the signal do what it would have done */
static void mcTtySignal(int sig)
{
  int i;
  if (mcTtyEchoOff && mcTtyFd >= 0) tcsetattr(mcTtyFd, TCSAFLUSH, &mcTtySaved);
  mcTtyEchoOff = 0;
  for (i = 0; i < 4; ++i)
  {
    if (mcTtySignals[i] == sig) sigaction(sig, &mcOldSig[i], NULL);
  }
  raise(sig);
}

static int mcTtyOpen(void)
{
  return open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
}

static void mcTtyWrite(int fd, const char* z)
{
  size_t n = strlen(z);
  while (n > 0)
  {
    ssize_t w = write(fd, z, n);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) break;
    z += w;
    n -= (size_t) w;
  }
}

/* Read a line from the terminal, with echo off if hidden; MC_UI_CANCEL on EOF */
static int mcTtyReadLine(int fd, const char* zPrompt, int hidden, unsigned char* buf, int nBuf, int* pLen)
{
  struct termios t;
  int n = 0, rc = MC_UI_OK, i;
  struct sigaction sa;
  mcTtyWrite(fd, zPrompt);
  if (hidden && tcgetattr(fd, &mcTtySaved) == 0)
  {
    mcTtyFd = fd;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = mcTtySignal;
    for (i = 0; i < 4; ++i) sigaction(mcTtySignals[i], &sa, &mcOldSig[i]);
    t = mcTtySaved;
    t.c_lflag &= ~(tcflag_t) (ECHO | ECHONL);
    t.c_lflag |= ICANON;
    mcTtyEchoOff = 1;
    tcsetattr(fd, TCSAFLUSH, &t);
  }
  for (;;)
  {
    unsigned char ch;
    ssize_t r = read(fd, &ch, 1);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) { rc = MC_UI_CANCEL; break; }
    if (ch == '\n' || ch == '\r') break;
    if (n < nBuf) buf[n++] = ch;
  }
  if (mcTtyEchoOff)
  {
    tcsetattr(fd, TCSAFLUSH, &mcTtySaved);
    mcTtyEchoOff = 0;
    for (i = 0; i < 4; ++i) sigaction(mcTtySignals[i], &mcOldSig[i], NULL);
    mcTtyWrite(fd, "\n");
  }
  if (rc != MC_UI_OK)
  {
    mcOsZero(buf, (size_t) nBuf);
    n = 0;
  }
  *pLen = n;
  return rc;
}

static int mcTtyPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  int fd = mcTtyOpen();
  int rc;
  if (fd < 0) return MC_UI_UNAVAILABLE;
  mcTtyWrite(fd, "\n");
  mcTtyWrite(fd, req->zText);
  mcTtyWrite(fd, "\n");
  for (;;)
  {
    rc = mcTtyReadLine(fd, req->zPrompt, 1, buf, MCRUN_MAX_PASSWORD, pLen);
    if (rc != MC_UI_OK || !req->isNew) break;
    {
      unsigned char* again = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
      int n2 = 0, same;
      if (again == NULL) { rc = MC_UI_UNAVAILABLE; break; }
      rc = mcTtyReadLine(fd, "Repeat the password:", 1, again, MCRUN_MAX_PASSWORD, &n2);
      same = (rc == MC_UI_OK && n2 == *pLen && memcmp(again, buf, (size_t) n2) == 0);
      mcOsSecureFree(again, MCRUN_MAX_PASSWORD);
      if (rc != MC_UI_OK || same) break;
      mcTtyWrite(fd, "The passwords differ, try again.\n");
    }
  }
  close(fd);
  return rc;
}

static int mcTtyChoice(const McUiRequest* req, int* pChoice)
{
  int fd = mcTtyOpen();
  int rc = MC_UI_UNAVAILABLE;
  if (fd < 0) return rc;
  mcTtyWrite(fd, "\n");
  mcTtyWrite(fd, req->zText);
  mcTtyWrite(fd, "\n");
  for (;;)
  {
    unsigned char ans[16];
    int n = 0;
    rc = mcTtyReadLine(fd, "[e]ncrypt now, not [n]ow, ne[v]er for this file: ", 0, ans, sizeof(ans), &n);
    if (rc != MC_UI_OK) break;
    if (n >= 1 && (ans[0] == 'e' || ans[0] == 'E' || ans[0] == 'y' || ans[0] == 'Y')) { *pChoice = MC_CHOICE_ENCRYPT; break; }
    if (n >= 2 && (ans[0] == 'n' || ans[0] == 'N') && (ans[1] == 'e' || ans[1] == 'E') && n >= 3 && (ans[2] == 'v' || ans[2] == 'V'))
    {
      *pChoice = MC_CHOICE_NEVER;
      break;
    }
    if (n >= 1 && (ans[0] == 'v' || ans[0] == 'V')) { *pChoice = MC_CHOICE_NEVER; break; }
    if (n == 0 || ans[0] == 'n' || ans[0] == 'N' || ans[0] == 'l' || ans[0] == 'L') { *pChoice = MC_CHOICE_LATER; break; }
  }
  close(fd);
  return rc;
}

/* Is there a terminal the user looks at? */
static int mcHaveTerminal(int strict)
{
  int fd;
  if (strict && !isatty(0) && !isatty(1) && !isatty(2)) return 0;
  fd = mcTtyOpen();
  if (fd < 0) return 0;
  close(fd);
  return 1;
}

/* ------------------------------------------------------------------ askpass */

static int mcAskpass(const McUiRequest* req, const char* zKind, const char* zText, unsigned char* buf, int* pLen)
{
  const char* argv[3];
  int status = 0;
  int rc;
  argv[0] = req->zAskpass;
  argv[1] = zText;
  argv[2] = NULL;
  char zEnv[64];
  snprintf(zEnv, sizeof(zEnv), "SQLITE3MC_ASKPASS_KIND=%s", zKind);
  mcExtraEnv = zEnv;   /* added to the helper's environment by mcHelperEnv */
  rc = mcRunLine(argv, buf, MCRUN_MAX_PASSWORD, pLen, &status);
  mcExtraEnv = NULL;
  return rc;
}

static int mcAskpassPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  char* zText = (char*) malloc(strlen(req->zText) + strlen(req->zPrompt) + 4);
  int rc;
  if (zText == NULL) return MC_UI_UNAVAILABLE;
  sprintf(zText, "%s\n\n%s", req->zText, req->zPrompt);
  for (;;)
  {
    rc = mcAskpass(req, req->isNew ? "newpassword" : "password", zText, buf, pLen);
    if (rc != MC_UI_OK || !req->isNew) break;
    {
      unsigned char* again = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
      int n2 = 0, same;
      if (again == NULL) { rc = MC_UI_UNAVAILABLE; break; }
      rc = mcAskpass(req, "repeat", "Repeat the password:", again, &n2);
      same = (rc == MC_UI_OK && n2 == *pLen && memcmp(again, buf, (size_t) n2) == 0);
      mcOsSecureFree(again, MCRUN_MAX_PASSWORD);
      if (rc != MC_UI_OK || same) break;
    }
  }
  free(zText);
  return rc;
}

static int mcAskpassChoice(const McUiRequest* req, int* pChoice)
{
  unsigned char ans[MCRUN_MAX_PASSWORD];
  int n = 0, rc;
  char* zText = (char*) malloc(strlen(req->zText) + 64);
  if (zText == NULL) return MC_UI_UNAVAILABLE;
  sprintf(zText, "%s\n\nAnswer encrypt, later or never:", req->zText);
  rc = mcAskpass(req, "choice", zText, ans, &n);
  free(zText);
  if (rc != MC_UI_OK) return rc;
  *pChoice = mcParseChoice(ans, n);
  mcOsZero(ans, sizeof(ans));   /* a confused askpass program may have printed a password */
  return MC_UI_OK;
}

/* ------------------------------------------------------------------ GUI */

#ifndef __APPLE__
static int mcHaveDisplay(void)
{
  const char* d = getenv("DISPLAY");
  const char* w = getenv("WAYLAND_DISPLAY");
  return (d != NULL && *d) || (w != NULL && *w);
}
#endif

/* Escape text for Pango markup (zenity --text) */
static char* mcMarkupEscape(const char* z)
{
  size_t n = 0;
  const char* p;
  char* out;
  char* q;
  for (p = z; *p; ++p) n += (*p == '&') ? 5 : (*p == '<' || *p == '>') ? 4 : 1;
  out = (char*) malloc(n + 1);
  if (out == NULL) return NULL;
  for (p = z, q = out; *p; ++p)
  {
    if (*p == '&') { memcpy(q, "&amp;", 5); q += 5; }
    else if (*p == '<') { memcpy(q, "&lt;", 4); q += 4; }
    else if (*p == '>') { memcpy(q, "&gt;", 4); q += 4; }
    else *q++ = *p;
  }
  *q = 0;
  return out;
}

/* Which GUI helper to use: forced by SQLITE3MC_RUN_GUI, or the first one available */
static const char* mcPickGui(const McUiRequest* req)
{
  char zPath[4096];
  if (req->zGui != NULL && *req->zGui)
  {
    return mcFindProgram(req->zGui, zPath, sizeof(zPath)) == 0 ? req->zGui : NULL;
  }
#ifdef __APPLE__
  return mcFindProgram("osascript", zPath, sizeof(zPath)) == 0 ? "osascript" : NULL;
#else
  {
    static const char* const pinentries[] = { "pinentry-gnome3", "pinentry-qt", "pinentry-gtk-2", "pinentry-gtk", NULL };
    const char* zDesktop = getenv("XDG_CURRENT_DESKTOP");
    int i;
    if (!mcHaveDisplay()) return NULL;
    if (zDesktop != NULL && strstr(zDesktop, "KDE") != NULL && mcFindProgram("kdialog", zPath, sizeof(zPath)) == 0)
      return "kdialog";
    if (mcFindProgram("zenity", zPath, sizeof(zPath)) == 0) return "zenity";
    if (mcFindProgram("kdialog", zPath, sizeof(zPath)) == 0) return "kdialog";
    for (i = 0; pinentries[i] != NULL; ++i)
    {
      if (mcFindProgram(pinentries[i], zPath, sizeof(zPath)) == 0) return pinentries[i];
    }
    return NULL;
  }
#endif
}

/* --- pinentry (Assuan protocol on stdin/stdout) --- */

typedef struct McPin
{
  McChild c;
  unsigned char line[1100];   /* one response line; a "D" line holds the escaped PIN */
  int nLine;
} McPin;

static int mcPinReadLine(McPin* p)
{
  p->nLine = 0;
  for (;;)
  {
    unsigned char ch;
    ssize_t r = read(p->c.fdOut, &ch, 1);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    if (ch == '\n') break;
    if (p->nLine < (int) sizeof(p->line) - 1) p->line[p->nLine++] = ch;
  }
  p->line[p->nLine] = 0;
  return 0;
}

/* Send a command with an optional argument (percent-escaped); read up to OK/ERR */
static int mcPinCommand(McPin* p, const char* zCmd, const char* zArg, unsigned char* pData, int* pnData)
{
  char buf[2048];
  int n = snprintf(buf, sizeof(buf), "%s", zCmd);
  if (zArg != NULL)
  {
    const char* a;
    buf[n++] = ' ';
    for (a = zArg; *a && n < (int) sizeof(buf) - 4; ++a)
    {
      if (*a == '%' || *a == '\n' || *a == '\r') n += sprintf(buf + n, "%%%02X", (unsigned char) *a);
      else buf[n++] = *a;
    }
  }
  buf[n++] = '\n';
  if (write(p->c.fdIn, buf, (size_t) n) != n) return -1;
  for (;;)
  {
    if (mcPinReadLine(p) != 0) return -1;
    if (p->nLine >= 2 && p->line[0] == 'O' && p->line[1] == 'K') return 0;
    if (p->nLine >= 3 && memcmp(p->line, "ERR", 3) == 0) return 1;
    if (p->nLine >= 2 && p->line[0] == 'D' && p->line[1] == ' ' && pData != NULL)
    {
      /* Unescape %XX into pData */
      int i, k = 0;
      for (i = 2; i < p->nLine && k < MCRUN_MAX_PASSWORD; ++i)
      {
        if (p->line[i] == '%' && i + 2 < p->nLine)
        {
          char hex[3] = { (char) p->line[i + 1], (char) p->line[i + 2], 0 };
          pData[k++] = (unsigned char) strtol(hex, NULL, 16);
          i += 2;
        }
        else pData[k++] = p->line[i];
      }
      *pnData = k;
    }
    mcOsZero(p->line, sizeof(p->line));
  }
}

static int mcPinStart(McPin* p, const char* zProg, const McUiRequest* req)
{
  const char* argv[2];
  argv[0] = zProg;
  argv[1] = NULL;
  memset(p, 0, sizeof(*p));
  if (mcSpawn(argv, 1, &p->c) != 0) return -1;
  if (mcPinReadLine(p) != 0 || p->nLine < 2 || memcmp(p->line, "OK", 2) != 0)
  {
    mcWaitChild(&p->c);
    return -1;
  }
  mcPinCommand(p, "SETTITLE", req->zTitle, NULL, NULL);
  mcPinCommand(p, "SETDESC", req->zText, NULL, NULL);
  return 0;
}

static void mcPinStop(McPin* p)
{
  (void) !write(p->c.fdIn, "BYE\n", 4);
  mcWaitChild(&p->c);
  mcOsZero(p->line, sizeof(p->line));
}

static int mcPinentryPassword(const char* zProg, const McUiRequest* req, unsigned char* buf, int* pLen)
{
  McPin p;
  int r;
  if (mcPinStart(&p, zProg, req) != 0) return MC_UI_UNAVAILABLE;
  mcPinCommand(&p, "SETPROMPT", req->zPrompt, NULL, NULL);
  if (req->isNew)
  {
    /* pinentry asks twice and compares (pinentry >= 0.8.2) */
    mcPinCommand(&p, "SETREPEAT", "Repeat:", NULL, NULL);
    mcPinCommand(&p, "SETREPEATERROR", "The passwords differ", NULL, NULL);
  }
  *pLen = 0;
  r = mcPinCommand(&p, "GETPIN", NULL, buf, pLen);
  mcPinStop(&p);
  if (r == 0) return MC_UI_OK;
  mcOsZero(buf, MCRUN_MAX_PASSWORD);
  *pLen = 0;
  return r < 0 ? MC_UI_UNAVAILABLE : MC_UI_CANCEL;
}

static int mcPinentryChoice(const char* zProg, const McUiRequest* req, int* pChoice)
{
  McPin p;
  int r;
  if (mcPinStart(&p, zProg, req) != 0) return MC_UI_UNAVAILABLE;
  mcPinCommand(&p, "SETOK", "Encrypt", NULL, NULL);
  mcPinCommand(&p, "SETCANCEL", "Not now", NULL, NULL);
  mcPinCommand(&p, "SETNOTOK", "Never", NULL, NULL);
  r = mcPinCommand(&p, "CONFIRM", NULL, NULL, NULL);
  if (r == 0) *pChoice = MC_CHOICE_ENCRYPT;
  /* GPG_ERR_NOT_CONFIRMED (114 | source 5 << 24 = 83886194): the "not ok" button */
  else if (r == 1 && strstr((const char*) p.line, "83886194") != NULL) *pChoice = MC_CHOICE_NEVER;
  else *pChoice = MC_CHOICE_LATER;
  mcPinStop(&p);
  return r < 0 ? MC_UI_UNAVAILABLE : MC_UI_OK;
}

/* --- zenity, kdialog, osascript --- */

static int mcGuiPasswordOnce(const char* zGui, const McUiRequest* req, const char* zText, int isNew,
                             unsigned char* buf, int* pLen)
{
  const char* argv[16];
  int i = 0, rc, status = 0;
  char* zEsc = NULL;
  if (strcmp(zGui, "zenity") == 0)
  {
    char* zArg;
    zEsc = mcMarkupEscape(zText);
    if (zEsc == NULL) return MC_UI_UNAVAILABLE;
    zArg = (char*) malloc(strlen(zEsc) + 8);
    if (zArg == NULL) { free(zEsc); return MC_UI_UNAVAILABLE; }
    sprintf(zArg, "--text=%s", zEsc);
    argv[i++] = "zenity"; argv[i++] = "--entry"; argv[i++] = "--hide-text";
    argv[i++] = "--title"; argv[i++] = req->zTitle; argv[i++] = zArg; argv[i] = NULL;
    rc = mcRunLine(argv, buf, MCRUN_MAX_PASSWORD, pLen, &status);
    free(zArg);
    free(zEsc);
    return rc;
  }
  if (strcmp(zGui, "kdialog") == 0)
  {
    argv[i++] = "kdialog"; argv[i++] = "--title"; argv[i++] = req->zTitle;
    argv[i++] = isNew ? "--newpassword" : "--password"; argv[i++] = zText; argv[i] = NULL;
    return mcRunLine(argv, buf, MCRUN_MAX_PASSWORD, pLen, &status);
  }
  if (strcmp(zGui, "osascript") == 0)
  {
    /* The text is passed as argument, never inserted into the script */
    argv[i++] = "osascript";
    argv[i++] = "-e"; argv[i++] = "on run argv";
    argv[i++] = "-e"; argv[i++] = "activate";
    argv[i++] = "-e"; argv[i++] = "text returned of (display dialog (item 1 of argv) with title (item 2 of argv) "
                                  "default answer \"\" with hidden answer buttons {\"Cancel\", \"OK\"} "
                                  "default button \"OK\" cancel button \"Cancel\")";
    argv[i++] = "-e"; argv[i++] = "end run";
    argv[i++] = zText; argv[i++] = req->zTitle; argv[i] = NULL;
    return mcRunLine(argv, buf, MCRUN_MAX_PASSWORD, pLen, &status);
  }
  return MC_UI_UNAVAILABLE;
}

static int mcGuiPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  const char* zGui = mcPickGui(req);
  char* zText;
  int rc;
  if (zGui == NULL) return MC_UI_UNAVAILABLE;
  if (strncmp(zGui, "pinentry", 8) == 0 || strstr(zGui, "/pinentry") != NULL)
    return mcPinentryPassword(zGui, req, buf, pLen);
  zText = (char*) malloc(strlen(req->zText) + strlen(req->zPrompt) + 4);
  if (zText == NULL) return MC_UI_UNAVAILABLE;
  sprintf(zText, "%s\n\n%s", req->zText, req->zPrompt);
  for (;;)
  {
    rc = mcGuiPasswordOnce(zGui, req, zText, req->isNew, buf, pLen);
    /* kdialog --newpassword asks twice itself */
    if (rc != MC_UI_OK || !req->isNew || strcmp(zGui, "kdialog") == 0) break;
    {
      unsigned char* again = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
      int n2 = 0, same;
      if (again == NULL) { rc = MC_UI_UNAVAILABLE; break; }
      rc = mcGuiPasswordOnce(zGui, req, "Repeat the password:", 0, again, &n2);
      same = (rc == MC_UI_OK && n2 == *pLen && memcmp(again, buf, (size_t) n2) == 0);
      mcOsSecureFree(again, MCRUN_MAX_PASSWORD);
      if (rc != MC_UI_OK || same) break;
      free(zText);
      zText = (char*) malloc(strlen(req->zText) + strlen(req->zPrompt) + 64);
      if (zText == NULL) return MC_UI_UNAVAILABLE;
      sprintf(zText, "The passwords differ, try again.\n\n%s\n\n%s", req->zText, req->zPrompt);
    }
  }
  free(zText);
  return rc;
}

static int mcGuiChoice(const McUiRequest* req, int* pChoice)
{
  const char* zGui = mcPickGui(req);
  const char* argv[16];
  unsigned char out[64];
  int i = 0, n = 0, status = -1, rc;
  if (zGui == NULL) return MC_UI_UNAVAILABLE;
  if (strncmp(zGui, "pinentry", 8) == 0 || strstr(zGui, "/pinentry") != NULL)
    return mcPinentryChoice(zGui, req, pChoice);
  if (strcmp(zGui, "zenity") == 0)
  {
    char* zEsc = mcMarkupEscape(req->zText);
    char* zArg;
    if (zEsc == NULL) return MC_UI_UNAVAILABLE;
    zArg = (char*) malloc(strlen(zEsc) + 8);
    if (zArg == NULL) { free(zEsc); return MC_UI_UNAVAILABLE; }
    sprintf(zArg, "--text=%s", zEsc);
    argv[i++] = "zenity"; argv[i++] = "--question"; argv[i++] = "--title"; argv[i++] = req->zTitle;
    argv[i++] = zArg; argv[i++] = "--ok-label=Encrypt"; argv[i++] = "--cancel-label=Not now";
    argv[i++] = "--extra-button=Never"; argv[i] = NULL;
    rc = mcRunLineEx(argv, out, sizeof(out), &n, &status, 1);
    free(zArg);
    free(zEsc);
    if (rc == MC_UI_UNAVAILABLE) return rc;
    /* Exit 0: Encrypt. Exit 1 with "Never" on stdout: the extra button. Otherwise: Not now */
    if (status == 0) *pChoice = MC_CHOICE_ENCRYPT;
    else if (n == 5 && memcmp(out, "Never", 5) == 0) *pChoice = MC_CHOICE_NEVER;
    else *pChoice = MC_CHOICE_LATER;
    return MC_UI_OK;
  }
  if (strcmp(zGui, "kdialog") == 0)
  {
    argv[i++] = "kdialog"; argv[i++] = "--title"; argv[i++] = req->zTitle;
    argv[i++] = "--yes-label"; argv[i++] = "Encrypt"; argv[i++] = "--no-label"; argv[i++] = "Never";
    argv[i++] = "--cancel-label"; argv[i++] = "Not now"; argv[i++] = "--yesnocancel"; argv[i++] = req->zText;
    argv[i] = NULL;
    rc = mcRunLine(argv, out, sizeof(out), &n, &status);
    if (rc == MC_UI_UNAVAILABLE) return rc;
    *pChoice = (status == 0) ? MC_CHOICE_ENCRYPT : (status == 1) ? MC_CHOICE_NEVER : MC_CHOICE_LATER;
    return MC_UI_OK;
  }
  if (strcmp(zGui, "osascript") == 0)
  {
    /* With keyboard navigation on, macOS puts the focus ring on the first
    ** button, so Space answers it: make that the harmless "Not now" (asked
    ** again later), not "Never". Return is Encrypt, Escape is Not now. */
    argv[i++] = "osascript";
    argv[i++] = "-e"; argv[i++] = "on run argv";
    argv[i++] = "-e"; argv[i++] = "activate";
    argv[i++] = "-e"; argv[i++] = "button returned of (display dialog (item 1 of argv) with title (item 2 of argv) "
                                  "buttons {\"Not now\", \"Never\", \"Encrypt\"} default button \"Encrypt\" "
                                  "cancel button \"Not now\")";
    argv[i++] = "-e"; argv[i++] = "end run";
    argv[i++] = req->zText; argv[i++] = req->zTitle; argv[i] = NULL;
    rc = mcRunLine(argv, out, sizeof(out), &n, &status);
    if (rc == MC_UI_UNAVAILABLE) return rc;
    if (rc == MC_UI_OK && n == 7 && memcmp(out, "Encrypt", 7) == 0) *pChoice = MC_CHOICE_ENCRYPT;
    else if (rc == MC_UI_OK && n == 5 && memcmp(out, "Never", 5) == 0) *pChoice = MC_CHOICE_NEVER;
    else *pChoice = MC_CHOICE_LATER;
    return MC_UI_OK;
  }
  return MC_UI_UNAVAILABLE;
}

/* ------------------------------------------------------------------ dispatch */

int mcUiAskPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  int rc;
  *pLen = 0;
  switch (req->uiMode)
  {
    case MC_UIMODE_NONE:    return MC_UI_UNAVAILABLE;
    case MC_UIMODE_ASKPASS: return req->zAskpass ? mcAskpassPassword(req, buf, pLen) : MC_UI_UNAVAILABLE;
    case MC_UIMODE_TTY:     return mcTtyPassword(req, buf, pLen);
    case MC_UIMODE_GUI:     return mcGuiPassword(req, buf, pLen);
    default: break;
  }
  if (req->zAskpass != NULL) return mcAskpassPassword(req, buf, pLen);
  if (mcHaveTerminal(1)) return mcTtyPassword(req, buf, pLen);
  rc = mcGuiPassword(req, buf, pLen);
  if (rc != MC_UI_UNAVAILABLE) return rc;
  if (mcHaveTerminal(0)) return mcTtyPassword(req, buf, pLen);
  return MC_UI_UNAVAILABLE;
}

int mcUiAskChoice(const McUiRequest* req, int* pChoice)
{
  int rc;
  *pChoice = MC_CHOICE_LATER;
  switch (req->uiMode)
  {
    case MC_UIMODE_NONE:    return MC_UI_UNAVAILABLE;
    case MC_UIMODE_ASKPASS: return req->zAskpass ? mcAskpassChoice(req, pChoice) : MC_UI_UNAVAILABLE;
    case MC_UIMODE_TTY:     return mcTtyChoice(req, pChoice);
    case MC_UIMODE_GUI:     return mcGuiChoice(req, pChoice);
    default: break;
  }
  if (req->zAskpass != NULL) return mcAskpassChoice(req, pChoice);
  if (mcHaveTerminal(1)) return mcTtyChoice(req, pChoice);
  rc = mcGuiChoice(req, pChoice);
  if (rc != MC_UI_UNAVAILABLE) return rc;
  if (mcHaveTerminal(0)) return mcTtyChoice(req, pChoice);
  return MC_UI_UNAVAILABLE;
}

/* ------------------------------------------------------------------ messages without terminal */

/* Append the message to $XDG_STATE_HOME/sqlite3mc-run/messages.log (~/.local/state/...) */
static void mcLogToFile(const char* zMsg)
{
  const char* zState = getenv("XDG_STATE_HOME");
  const char* zHome = getenv("HOME");
  char zDir[4096], zFile[4200];
  FILE* f;
  time_t now = time(NULL);
  char zTime[32];
  if (zState != NULL && *zState)
  {
    mkdir(zState, 0700);
    snprintf(zDir, sizeof(zDir), "%s/sqlite3mc-run", zState);
  }
  else if (zHome != NULL && *zHome)
  {
    snprintf(zDir, sizeof(zDir), "%s/.local", zHome);
    mkdir(zDir, 0700);
    snprintf(zDir, sizeof(zDir), "%s/.local/state", zHome);
    mkdir(zDir, 0700);
    snprintf(zDir, sizeof(zDir), "%s/.local/state/sqlite3mc-run", zHome);
  }
  else return;
  mkdir(zDir, 0700);
  snprintf(zFile, sizeof(zFile), "%s/messages.log", zDir);
  f = fopen(zFile, "a");
  if (f == NULL) return;
  strftime(zTime, sizeof(zTime), "%Y-%m-%d %H:%M:%S", localtime(&now));
  fprintf(f, "%s %s[%ld]: %s\n", zTime, mcOsProgramName(), (long) getpid(), zMsg);
  fclose(f);
}

/*
** Start a program without waiting for it: "sh -c '"$@" &' sh PROGRAM ARGS..."
** backgrounds it and exits at once, so the dialog stays up after the
** application has exited and no zombie is left behind.
*/
static int mcSpawnDetached(const char* const* argv)
{
  const char* shArgv[24];
  posix_spawn_file_actions_t fa;
  char** env;
  pid_t pid;
  int i, rc, status;
  shArgv[0] = "sh";
  shArgv[1] = "-c";
  shArgv[2] = "\"$@\" </dev/null >/dev/null 2>&1 &";
  shArgv[3] = "sh";
  for (i = 0; argv[i] != NULL && i < 19; ++i) shArgv[4 + i] = argv[i];
  shArgv[4 + i] = NULL;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
  env = mcHelperEnv();
  rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, (char* const*) shArgv, env ? env : environ);
  mcFreeEnv(env);
  posix_spawn_file_actions_destroy(&fa);
  if (rc != 0) return -1;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return 0;
}

void mcOsNotify(const char* zMsg, int bDialog)
{
  static const char* const zTitle = "sqlite3mc-run";
  const char* argv[16];
  int i = 0;
  mcLogToFile(zMsg);
  if (!bDialog) return;
#ifdef __APPLE__
  /* "activate": a program started from Finder (the app, a launcher) is not
  ** frontmost, and without it the dialog gets no keyboard focus. A dialog with
  ** "icon caution", because "display alert" would show osascript's own
  ** icon, a generic folder. */
  argv[i++] = "osascript"; argv[i++] = "-e"; argv[i++] = "on run argv"; argv[i++] = "-e"; argv[i++] = "activate";
  argv[i++] = "-e"; argv[i++] = "display dialog (item 1 of argv) with title (item 2 of argv) "
                                "buttons {\"OK\"} default button \"OK\" with icon caution";
  argv[i++] = "-e"; argv[i++] = "end run"; argv[i++] = zMsg; argv[i++] = zTitle; argv[i] = NULL;
  mcSpawnDetached(argv);
#else
  char zPath[4096];
  if (!mcHaveDisplay()) return;
  if (mcFindProgram("zenity", zPath, sizeof(zPath)) == 0)
  {
    argv[i++] = "zenity"; argv[i++] = "--warning"; argv[i++] = "--no-markup";
    argv[i++] = "--title"; argv[i++] = zTitle; argv[i++] = "--text"; argv[i++] = zMsg;
  }
  else if (mcFindProgram("kdialog", zPath, sizeof(zPath)) == 0)
  {
    argv[i++] = "kdialog"; argv[i++] = "--title"; argv[i++] = zTitle; argv[i++] = "--sorry"; argv[i++] = zMsg;
  }
  else if (mcFindProgram("yad", zPath, sizeof(zPath)) == 0)
  {
    argv[i++] = "yad"; argv[i++] = "--image=dialog-warning"; argv[i++] = "--button=OK:0";
    argv[i++] = "--title"; argv[i++] = zTitle; argv[i++] = "--text"; argv[i++] = zMsg;
  }
  else if (mcFindProgram("notify-send", zPath, sizeof(zPath)) == 0)
  {
    argv[i++] = "notify-send"; argv[i++] = zTitle; argv[i++] = zMsg;
  }
  else return;     /* the log file is all there is */
  argv[i] = NULL;
  mcSpawnDetached(argv);
#endif
}
