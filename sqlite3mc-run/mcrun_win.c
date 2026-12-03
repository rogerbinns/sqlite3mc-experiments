/*
** Name:        mcrun_win.c
** Purpose:     sqlite3mc-run: platform part for Windows (sqlite3.dll)
** License:     MIT
**
** - secure memory: VirtualAlloc + VirtualLock, excluded from Windows Error
**   Reporting dumps (WerRegisterExcludedMemoryBlock, Windows 10 1709+)
** - file identity: volume serial number and file index
** - asking the user (SQLITE3MC_RUN_UI=auto): the SQLITE3MC_ASKPASS program,
**   the console if the process has one, else a dialog box
** - import redirection: when sqlite3mc-run.exe has loaded this DLL into a
**   program that imports its own sqlite3.dll, the import address tables of
**   the modules loaded so far are pointed at this DLL (mcPatchImports).
*/

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcrun.h"

/* ------------------------------------------------------------------ strings */

static WCHAR* mcToWide(const char* z)
{
  int n = MultiByteToWideChar(CP_UTF8, 0, z, -1, NULL, 0);
  WCHAR* w;
  if (n <= 0) return NULL;
  w = (WCHAR*) malloc(n * sizeof(WCHAR));
  if (w != NULL) MultiByteToWideChar(CP_UTF8, 0, z, -1, w, n);
  return w;
}

static char* mcToUtf8(const WCHAR* w)
{
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
  char* z;
  if (n <= 0) return NULL;
  z = (char*) malloc(n);
  if (z != NULL) WideCharToMultiByte(CP_UTF8, 0, w, -1, z, n, NULL, NULL);
  return z;
}

/* ------------------------------------------------------------------ OS */

static HANDLE mcOpenForInfo(const char* zPath)
{
  WCHAR* w = mcToWide(zPath);
  HANDLE h;
  if (w == NULL) return INVALID_HANDLE_VALUE;
  h = CreateFileW(w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                  FILE_FLAG_BACKUP_SEMANTICS, NULL);
  free(w);
  return h;
}

int mcOsFileId(const char* zPath, McFileId* pId)
{
  BY_HANDLE_FILE_INFORMATION info;
  HANDLE h = mcOpenForInfo(zPath);
  int rc = -1;
  if (h == INVALID_HANDLE_VALUE) return -1;
  if (GetFileInformationByHandle(h, &info) && !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
  {
    pId->a = info.dwVolumeSerialNumber;
    pId->b = ((unsigned long long) info.nFileIndexHigh << 32) | info.nFileIndexLow;
    rc = 0;
  }
  CloseHandle(h);
  return rc;
}

long long mcOsFileSize(const char* zPath)
{
  WIN32_FILE_ATTRIBUTE_DATA d;
  WCHAR* w = mcToWide(zPath);
  BOOL ok;
  if (w == NULL) return -1;
  ok = GetFileAttributesExW(w, GetFileExInfoStandard, &d);
  free(w);
  if (!ok) return -1;
  return ((long long) d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

int mcOsReadHead(const char* zPath, unsigned char* buf, int n)
{
  WCHAR* w = mcToWide(zPath);
  HANDLE h;
  DWORD got = 0;
  if (w == NULL) return -1;
  h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  free(w);
  if (h == INVALID_HANDLE_VALUE) return -1;
  if (!ReadFile(h, buf, (DWORD) n, &got, NULL)) got = 0;
  CloseHandle(h);
  return (int) got;
}

int mcOsRealPath(const char* zPath, char* zOut, int nOut)
{
  WCHAR wbuf[4096];
  HANDLE h = mcOpenForInfo(zPath);
  DWORD n;
  char* z;
  const WCHAR* p = wbuf;
  if (h == INVALID_HANDLE_VALUE) return -1;
  n = GetFinalPathNameByHandleW(h, wbuf, 4096, FILE_NAME_NORMALIZED);
  CloseHandle(h);
  if (n == 0 || n >= 4096) return -1;
  if (wcsncmp(p, L"\\\\?\\UNC\\", 8) == 0) { p += 6; wbuf[6] = L'\\'; }
  else if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;
  z = mcToUtf8(p);
  if (z == NULL || (int) strlen(z) >= nOut) { free(z); return -1; }
  strcpy(zOut, z);
  free(z);
  return 0;
}

void mcOsZero(void* p, size_t n)
{
  SecureZeroMemory(p, n);
}

typedef HRESULT (WINAPI *WerExcludeFn)(PVOID, DWORD);

void* mcOsSecureAlloc(size_t n)
{
  void* p = VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  HMODULE hKernel;
  if (p == NULL) return NULL;
  /* Not fatal if it fails (working set quota); the memory is still zeroed on release */
  VirtualLock(p, n);
  hKernel = GetModuleHandleW(L"kernel32.dll");
  if (hKernel != NULL)
  {
    WerExcludeFn xExclude = (WerExcludeFn) (void*) GetProcAddress(hKernel, "WerRegisterExcludedMemoryBlock");
    if (xExclude != NULL) xExclude(p, (DWORD) n);
  }
  return p;
}

void mcOsSecureFree(void* p, size_t n)
{
  HMODULE hKernel;
  if (p == NULL) return;
  SecureZeroMemory(p, n);
  hKernel = GetModuleHandleW(L"kernel32.dll");
  if (hKernel != NULL)
  {
    typedef HRESULT (WINAPI *WerUnexcludeFn)(PVOID);
    WerUnexcludeFn xUnexclude = (WerUnexcludeFn) (void*) GetProcAddress(hKernel, "WerUnregisterExcludedMemoryBlock");
    if (xUnexclude != NULL) xUnexclude(p);
  }
  VirtualUnlock(p, n);
  VirtualFree(p, 0, MEM_RELEASE);
}

/* Environment values converted to UTF-8; kept for the lifetime of the process */
typedef struct McEnvCache { struct McEnvCache* next; char* zName; char* zValue; } McEnvCache;
static McEnvCache* mcEnvCache = NULL;

const char* mcOsGetenv(const char* zName)
{
  McEnvCache* e;
  WCHAR* wName;
  WCHAR wbuf[8192];
  DWORD n;
  for (e = mcEnvCache; e; e = e->next)
  {
    if (strcmp(e->zName, zName) == 0) return e->zValue;
  }
  wName = mcToWide(zName);
  if (wName == NULL) return NULL;
  n = GetEnvironmentVariableW(wName, wbuf, 8192);
  free(wName);
  e = (McEnvCache*) calloc(1, sizeof(*e));
  if (e == NULL) return NULL;
  e->zName = _strdup(zName);
  e->zValue = (n > 0 && n < 8192) ? mcToUtf8(wbuf) : NULL;
  e->next = mcEnvCache;
  mcEnvCache = e;
  return e->zValue;
}

const char* mcOsProgramName(void)
{
  static char* zName = NULL;
  if (zName == NULL)
  {
    WCHAR w[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, w, MAX_PATH);
    WCHAR* base = w;
    WCHAR* p;
    if (n == 0 || n >= MAX_PATH) return "program";
    for (p = w; *p; ++p) if (*p == L'\\' || *p == L'/') base = p + 1;
    zName = mcToUtf8(base);
  }
  return zName ? zName : "program";
}

long mcOsPid(void)
{
  return (long) GetCurrentProcessId();
}

void mcOsMessage(const char* zMsg)
{
  HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
  WCHAR* w = mcToWide(zMsg);
  if (w != NULL) { OutputDebugStringW(w); OutputDebugStringW(L"\n"); }
  if (h != NULL && h != INVALID_HANDLE_VALUE)
  {
    DWORD mode, written;
    if (w != NULL && GetConsoleMode(h, &mode))
    {
      WriteConsoleW(h, w, (DWORD) wcslen(w), &written, NULL);
      WriteConsoleW(h, L"\r\n", 2, &written, NULL);
    }
    else
    {
      WriteFile(h, zMsg, (DWORD) strlen(zMsg), &written, NULL);
      WriteFile(h, "\r\n", 2, &written, NULL);
    }
  }
  free(w);
}

/*
** Without a console (sqlite3mc-runw.exe sets SQLITE3MC_RUN_GUI_ERRORS=1) a
** warning is shown in a message box and appended to
** %LOCALAPPDATA%\sqlite3mc-run\messages.log. The message box is modal: a
** separate thread would die with the program, which often exits right after
** the error.
*/
void mcOsNotify(const char* zMsg, int bDialog)
{
  WCHAR dir[MAX_PATH + 40];
  WCHAR* w = mcToWide(zMsg);
  DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
  if (n > 0 && n < MAX_PATH)
  {
    HANDLE h;
    wcscat(dir, L"\\sqlite3mc-run");
    CreateDirectoryW(dir, NULL);
    wcscat(dir, L"\\messages.log");
    h = CreateFileW(dir, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE)
    {
      char line[400];
      DWORD written;
      SYSTEMTIME t;
      GetLocalTime(&t);
      snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d:%02d %s[%lu]: ", t.wYear, t.wMonth, t.wDay,
               t.wHour, t.wMinute, t.wSecond, mcOsProgramName(), (unsigned long) GetCurrentProcessId());
      WriteFile(h, line, (DWORD) strlen(line), &written, NULL);
      WriteFile(h, zMsg, (DWORD) strlen(zMsg), &written, NULL);
      WriteFile(h, "\r\n", 2, &written, NULL);
      CloseHandle(h);
    }
  }
  if (w != NULL && bDialog)
  {
    MessageBoxW(NULL, w, L"sqlite3mc-run", MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
  }
  free(w);
}

void mcOsInit(void (*xAtExit)(void))
{
  atexit(xAtExit);
}

/*
** Not done on Windows: the launcher patches the imports of sqlite3.dll only,
** so a program with SQLite compiled in is not wrapped and nothing says so
** after the start (docs/auto-encrypt-wrapper.md, section 13).
*/
int mcOsFindOtherSqlite(char* zOut, int nOut)
{
  (void) zOut;
  (void) nOut;
  return 0;
}

/* Windows does not wrap child processes, so the variable is never removed */
int mcOsRunRequested(void)
{
  const char* z = mcOsGetenv("SQLITE3MC_RUN");
  return z != NULL && strcmp(z, "1") == 0;
}

/* ------------------------------------------------------------------ askpass */

/* Append an argument to a command line, quoted as CommandLineToArgvW expects */
static void mcAppendArg(WCHAR* cmd, size_t nCmd, const WCHAR* arg)
{
  size_t n = wcslen(cmd);
  const WCHAR* p;
  if (n + 3 >= nCmd) return;
  if (n > 0) cmd[n++] = L' ';
  cmd[n++] = L'"';
  for (p = arg; *p && n + 4 < nCmd; ++p)
  {
    size_t bs = 0;
    while (*p == L'\\') { ++bs; ++p; }
    if (*p == 0) { while (bs-- && n + 2 < nCmd) { cmd[n++] = L'\\'; cmd[n++] = L'\\'; } break; }
    if (*p == L'"') { while (bs-- && n + 2 < nCmd) { cmd[n++] = L'\\'; cmd[n++] = L'\\'; } cmd[n++] = L'\\'; }
    else { while (bs-- && n + 1 < nCmd) cmd[n++] = L'\\'; }
    cmd[n++] = *p;
  }
  cmd[n++] = L'"';
  cmd[n] = 0;
}

static int mcAskpass(const McUiRequest* req, const char* zKind, const char* zText, unsigned char* buf, int* pLen)
{
  SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
  HANDLE rd = NULL, wr = NULL;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  static WCHAR cmd[32768];
  WCHAR* wProg = mcToWide(req->zAskpass);
  WCHAR* wText = mcToWide(zText);
  WCHAR* wKind = mcToWide(zKind);
  DWORD got = 0, exitCode = 1;
  int n = 0;
  BOOL ok;

  if (wProg == NULL || wText == NULL || wKind == NULL || !CreatePipe(&rd, &wr, &sa, 0))
  {
    free(wProg); free(wText); free(wKind);
    return MC_UI_UNAVAILABLE;
  }
  SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
  cmd[0] = 0;
  mcAppendArg(cmd, 32768, wProg);
  mcAppendArg(cmd, 32768, wText);
  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  si.hStdOutput = wr;
  si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
  /* The helper must not run with the hooks active, and learns what is asked */
  SetEnvironmentVariableW(L"SQLITE3MC_RUN", NULL);
  SetEnvironmentVariableW(L"SQLITE3MC_ASKPASS_KIND", wKind);
  ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
  SetEnvironmentVariableW(L"SQLITE3MC_ASKPASS_KIND", NULL);
  SetEnvironmentVariableW(L"SQLITE3MC_RUN", L"1");
  CloseHandle(wr);
  free(wProg); free(wText); free(wKind);
  if (!ok)
  {
    CloseHandle(rd);
    return MC_UI_UNAVAILABLE;
  }
  for (;;)
  {
    unsigned char tmp[256];
    if (!ReadFile(rd, tmp, sizeof(tmp), &got, NULL) || got == 0) break;
    if (n + (int) got > MCRUN_MAX_PASSWORD) got = (DWORD) (MCRUN_MAX_PASSWORD - n);
    memcpy(buf + n, tmp, got);
    n += (int) got;
    SecureZeroMemory(tmp, sizeof(tmp));
  }
  CloseHandle(rd);
  WaitForSingleObject(pi.hProcess, INFINITE);
  GetExitCodeProcess(pi.hProcess, &exitCode);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  {
    int i;
    for (i = 0; i < n && buf[i] != '\r' && buf[i] != '\n'; ++i) {}
    SecureZeroMemory(buf + i, (size_t) (n - i));
    n = i;
  }
  if (exitCode != 0)
  {
    SecureZeroMemory(buf, MCRUN_MAX_PASSWORD);
    *pLen = 0;
    return MC_UI_CANCEL;
  }
  *pLen = n;
  return MC_UI_OK;
}

static int mcAskpassPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  char* zText = (char*) malloc(strlen(req->zText) + strlen(req->zPrompt) + 4);
  int rc;
  if (zText == NULL) return MC_UI_UNAVAILABLE;
  sprintf(zText, "%s\n\n%s", req->zText, req->zPrompt);
  for (;;)
  {
    unsigned char* again;
    int n2 = 0, same;
    rc = mcAskpass(req, req->isNew ? "newpassword" : "password", zText, buf, pLen);
    if (rc != MC_UI_OK || !req->isNew) break;
    again = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
    if (again == NULL) { rc = MC_UI_UNAVAILABLE; break; }
    rc = mcAskpass(req, "repeat", "Repeat the password:", again, &n2);
    same = (rc == MC_UI_OK && n2 == *pLen && memcmp(again, buf, (size_t) n2) == 0);
    mcOsSecureFree(again, MCRUN_MAX_PASSWORD);
    if (rc != MC_UI_OK || same) break;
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

/* ------------------------------------------------------------------ console */

static int mcHaveConsole(void)
{
  HANDLE h = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  if (h == INVALID_HANDLE_VALUE) return 0;
  CloseHandle(h);
  return GetConsoleWindow() != NULL || GetStdHandle(STD_INPUT_HANDLE) != NULL;
}

static void mcConWrite(HANDLE out, const char* z)
{
  WCHAR* w = mcToWide(z);
  DWORD written;
  if (w == NULL) return;
  WriteConsoleW(out, w, (DWORD) wcslen(w), &written, NULL);
  free(w);
}

/* Read a line from the console (echo off if hidden) as UTF-8 */
static int mcConReadLine(HANDLE in, HANDLE out, const char* zPrompt, int hidden, unsigned char* buf, int nBuf, int* pLen)
{
  DWORD mode = 0, got = 0;
  WCHAR wline[MCRUN_MAX_PASSWORD + 2];
  int n, rc = MC_UI_OK;
  mcConWrite(out, zPrompt);
  GetConsoleMode(in, &mode);
  if (hidden) SetConsoleMode(in, (mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
  if (!ReadConsoleW(in, wline, MCRUN_MAX_PASSWORD, &got, NULL) || got == 0) rc = MC_UI_CANCEL;
  if (hidden) { SetConsoleMode(in, mode); mcConWrite(out, "\r\n"); }
  while (got > 0 && (wline[got - 1] == L'\n' || wline[got - 1] == L'\r')) --got;
  wline[got] = 0;
  n = WideCharToMultiByte(CP_UTF8, 0, wline, (int) got, (char*) buf, nBuf, NULL, NULL);
  SecureZeroMemory(wline, sizeof(wline));
  if (rc != MC_UI_OK || n < 0) { SecureZeroMemory(buf, nBuf); n = 0; }
  *pLen = n;
  return rc;
}

static int mcConsolePassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  HANDLE in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  HANDLE out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  int rc = MC_UI_UNAVAILABLE;
  if (in != INVALID_HANDLE_VALUE && out != INVALID_HANDLE_VALUE)
  {
    mcConWrite(out, "\r\n");
    mcConWrite(out, req->zText);
    mcConWrite(out, "\r\n");
    for (;;)
    {
      unsigned char* again;
      int n2 = 0, same;
      rc = mcConReadLine(in, out, req->zPrompt, 1, buf, MCRUN_MAX_PASSWORD, pLen);
      if (rc != MC_UI_OK || !req->isNew) break;
      again = (unsigned char*) mcOsSecureAlloc(MCRUN_MAX_PASSWORD);
      if (again == NULL) { rc = MC_UI_UNAVAILABLE; break; }
      rc = mcConReadLine(in, out, "Repeat the password:", 1, again, MCRUN_MAX_PASSWORD, &n2);
      same = (rc == MC_UI_OK && n2 == *pLen && memcmp(again, buf, (size_t) n2) == 0);
      mcOsSecureFree(again, MCRUN_MAX_PASSWORD);
      if (rc != MC_UI_OK || same) break;
      mcConWrite(out, "The passwords differ, try again.\r\n");
    }
  }
  if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
  if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
  return rc;
}

static int mcConsoleChoice(const McUiRequest* req, int* pChoice)
{
  HANDLE in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  HANDLE out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  int rc = MC_UI_UNAVAILABLE;
  if (in != INVALID_HANDLE_VALUE && out != INVALID_HANDLE_VALUE)
  {
    unsigned char ans[16];
    int n = 0;
    mcConWrite(out, "\r\n");
    mcConWrite(out, req->zText);
    mcConWrite(out, "\r\n");
    rc = mcConReadLine(in, out, "[e]ncrypt now, not [n]ow, ne[v]er for this file: ", 0, ans, sizeof(ans), &n);
    if (rc == MC_UI_OK)
    {
      if (n >= 1 && (ans[0] == 'e' || ans[0] == 'E' || ans[0] == 'y' || ans[0] == 'Y')) *pChoice = MC_CHOICE_ENCRYPT;
      else if ((n >= 1 && (ans[0] == 'v' || ans[0] == 'V')) || (n >= 3 && (ans[0] == 'n' || ans[0] == 'N') && (ans[1] == 'e' || ans[1] == 'E')))
        *pChoice = MC_CHOICE_NEVER;
      else *pChoice = MC_CHOICE_LATER;
    }
  }
  if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
  if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
  return rc;
}

/* ------------------------------------------------------------------ dialog box */

/*
** A dialog built in memory (no resource script): the explanation, one or two
** password fields, OK and Cancel.
*/
#define MC_ID_TEXT   100
#define MC_ID_PW1    101
#define MC_ID_PW2    102
#define MC_ID_LABEL2 103

typedef struct McDlgState
{
  const McUiRequest* req;
  WCHAR* wText;
  unsigned char* buf;
  int* pLen;
  int mismatch;
} McDlgState;

static WORD* mcDlgAlign(WORD* p)
{
  ULONG_PTR u = (ULONG_PTR) p;
  u = (u + 3) & ~(ULONG_PTR) 3;
  return (WORD*) u;
}

static WORD* mcDlgString(WORD* p, const WCHAR* s)
{
  while ((*p++ = *s++) != 0) {}
  return p;
}

static WORD* mcDlgItem(WORD* p, DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const WCHAR* text)
{
  DLGITEMTEMPLATE* it;
  p = mcDlgAlign(p);
  it = (DLGITEMTEMPLATE*) p;
  it->style = style | WS_CHILD | WS_VISIBLE;
  it->dwExtendedStyle = 0;
  it->x = x; it->y = y; it->cx = cx; it->cy = cy; it->id = id;
  p = (WORD*) (it + 1);
  *p++ = 0xFFFF; *p++ = cls;            /* predefined class: 0x80 button, 0x81 edit, 0x82 static */
  p = mcDlgString(p, text);
  *p++ = 0;                             /* no creation data */
  return p;
}

static INT_PTR CALLBACK mcDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
  McDlgState* st = (McDlgState*) GetWindowLongPtrW(hwnd, DWLP_USER);
  switch (msg)
  {
    case WM_INITDIALOG:
    {
      WCHAR* wTitle;
      st = (McDlgState*) lParam;
      SetWindowLongPtrW(hwnd, DWLP_USER, (LONG_PTR) st);
      wTitle = mcToWide(st->req->zTitle);
      if (wTitle) { SetWindowTextW(hwnd, wTitle); free(wTitle); }
      SetDlgItemTextW(hwnd, MC_ID_TEXT, st->wText);
      SetForegroundWindow(hwnd);
      SetFocus(GetDlgItem(hwnd, MC_ID_PW1));
      return FALSE;
    }
    case WM_COMMAND:
      if (LOWORD(wParam) == IDOK)
      {
        WCHAR w1[MCRUN_MAX_PASSWORD + 1], w2[MCRUN_MAX_PASSWORD + 1];
        int n1 = GetDlgItemTextW(hwnd, MC_ID_PW1, w1, MCRUN_MAX_PASSWORD);
        int n2 = st->req->isNew ? (int) GetDlgItemTextW(hwnd, MC_ID_PW2, w2, MCRUN_MAX_PASSWORD) : n1;
        if (st->req->isNew && (n1 != n2 || wcsncmp(w1, w2, (size_t) n1) != 0))
        {
          SecureZeroMemory(w1, sizeof(w1));
          SecureZeroMemory(w2, sizeof(w2));
          SetDlgItemTextW(hwnd, MC_ID_PW1, L"");
          SetDlgItemTextW(hwnd, MC_ID_PW2, L"");
          MessageBoxW(hwnd, L"The passwords differ, try again.", L"SQLite3 Multiple Ciphers", MB_OK | MB_ICONWARNING);
          SetFocus(GetDlgItem(hwnd, MC_ID_PW1));
          return TRUE;
        }
        *st->pLen = WideCharToMultiByte(CP_UTF8, 0, w1, n1, (char*) st->buf, MCRUN_MAX_PASSWORD, NULL, NULL);
        SecureZeroMemory(w1, sizeof(w1));
        SecureZeroMemory(w2, sizeof(w2));
        SetDlgItemTextW(hwnd, MC_ID_PW1, L"");
        SetDlgItemTextW(hwnd, MC_ID_PW2, L"");
        EndDialog(hwnd, IDOK);
        return TRUE;
      }
      if (LOWORD(wParam) == IDCANCEL)
      {
        EndDialog(hwnd, IDCANCEL);
        return TRUE;
      }
      break;
  }
  return FALSE;
}

static int mcDialogPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  WORD* tpl = (WORD*) calloc(1, 4096);
  DLGTEMPLATE* dt;
  WORD* p;
  McDlgState st;
  INT_PTR r;
  char* zText;
  WCHAR* wPrompt = mcToWide(req->zPrompt);
  short y;
  int nItems = req->isNew ? 7 : 5;   /* text, label, field, [label, field], OK, Cancel */
  if (tpl == NULL || wPrompt == NULL) { free(tpl); free(wPrompt); return MC_UI_UNAVAILABLE; }

  /* The static control needs CR LF line ends */
  zText = (char*) malloc(strlen(req->zText) * 2 + 1);
  if (zText == NULL) { free(tpl); free(wPrompt); return MC_UI_UNAVAILABLE; }
  {
    const char* s; char* d = zText;
    for (s = req->zText; *s; ++s) { if (*s == '\n') *d++ = '\r'; *d++ = *s; }
    *d = 0;
  }
  memset(&st, 0, sizeof(st));
  st.req = req;
  st.wText = mcToWide(zText);
  st.buf = buf;
  st.pLen = pLen;
  free(zText);

  dt = (DLGTEMPLATE*) tpl;
  dt->style = DS_MODALFRAME | DS_CENTER | DS_SETFOREGROUND | WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_SETFONT;
  dt->cdit = (WORD) nItems;
  dt->x = 0; dt->y = 0; dt->cx = 260; dt->cy = req->isNew ? 150 : 128;
  p = (WORD*) (dt + 1);
  *p++ = 0;                   /* no menu */
  *p++ = 0;                   /* default class */
  p = mcDlgString(p, L"");    /* title set in WM_INITDIALOG */
  *p++ = 9;                   /* font size */
  p = mcDlgString(p, L"Segoe UI");

  p = mcDlgItem(p, SS_LEFT, 8, 8, 244, 72, MC_ID_TEXT, 0x82, L"");
  y = 84;
  p = mcDlgItem(p, SS_LEFT, 8, (short) (y + 2), 60, 10, (WORD) -1, 0x82, wPrompt);
  p = mcDlgItem(p, ES_PASSWORD | ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 72, y, 180, 12, MC_ID_PW1, 0x81, L"");
  if (req->isNew)
  {
    y += 18;
    p = mcDlgItem(p, SS_LEFT, 8, (short) (y + 2), 60, 10, MC_ID_LABEL2, 0x82, L"Repeat:");
    p = mcDlgItem(p, ES_PASSWORD | ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 72, y, 180, 12, MC_ID_PW2, 0x81, L"");
  }
  y += 22;
  p = mcDlgItem(p, BS_DEFPUSHBUTTON | WS_TABSTOP, 140, y, 54, 14, IDOK, 0x80, L"OK");
  p = mcDlgItem(p, BS_PUSHBUTTON | WS_TABSTOP, 198, y, 54, 14, IDCANCEL, 0x80, L"Cancel");

  *pLen = 0;
  r = DialogBoxIndirectParamW(GetModuleHandleW(NULL), dt, NULL, mcDlgProc, (LPARAM) &st);
  free(tpl);
  free(wPrompt);
  free(st.wText);
  if (r == IDOK) return MC_UI_OK;
  SecureZeroMemory(buf, MCRUN_MAX_PASSWORD);
  *pLen = 0;
  return (r == -1) ? MC_UI_UNAVAILABLE : MC_UI_CANCEL;
}

static int mcDialogChoice(const McUiRequest* req, int* pChoice)
{
  char* z = (char*) malloc(strlen(req->zText) + 200);
  WCHAR* w;
  WCHAR* wTitle = mcToWide(req->zTitle);
  int r;
  if (z == NULL) { free(wTitle); return MC_UI_UNAVAILABLE; }
  sprintf(z, "%s\n\nYes: encrypt now\nNo: never for this file\nCancel: not now", req->zText);
  w = mcToWide(z);
  free(z);
  r = w ? MessageBoxW(NULL, w, wTitle ? wTitle : L"", MB_YESNOCANCEL | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TASKMODAL) : 0;
  free(w);
  free(wTitle);
  if (r == 0) return MC_UI_UNAVAILABLE;
  *pChoice = (r == IDYES) ? MC_CHOICE_ENCRYPT : (r == IDNO) ? MC_CHOICE_NEVER : MC_CHOICE_LATER;
  return MC_UI_OK;
}

/* A desktop to show a dialog on (not a service session without desktop) */
static int mcHaveDesktop(void)
{
  HWINSTA ws = GetProcessWindowStation();
  USEROBJECTFLAGS f;
  DWORD n;
  if (ws == NULL) return 0;
  if (GetUserObjectInformationW(ws, UOI_FLAGS, &f, sizeof(f), &n) && !(f.dwFlags & WSF_VISIBLE)) return 0;
  return 1;
}

/* ------------------------------------------------------------------ dispatch */

int mcUiAskPassword(const McUiRequest* req, unsigned char* buf, int* pLen)
{
  *pLen = 0;
  switch (req->uiMode)
  {
    case MC_UIMODE_NONE:    return MC_UI_UNAVAILABLE;
    case MC_UIMODE_ASKPASS: return req->zAskpass ? mcAskpassPassword(req, buf, pLen) : MC_UI_UNAVAILABLE;
    case MC_UIMODE_TTY:     return mcConsolePassword(req, buf, pLen);
    case MC_UIMODE_GUI:     return mcDialogPassword(req, buf, pLen);
    default: break;
  }
  if (req->zAskpass != NULL) return mcAskpassPassword(req, buf, pLen);
  if (mcHaveConsole()) return mcConsolePassword(req, buf, pLen);
  if (mcHaveDesktop()) return mcDialogPassword(req, buf, pLen);
  return MC_UI_UNAVAILABLE;
}

int mcUiAskChoice(const McUiRequest* req, int* pChoice)
{
  *pChoice = MC_CHOICE_LATER;
  switch (req->uiMode)
  {
    case MC_UIMODE_NONE:    return MC_UI_UNAVAILABLE;
    case MC_UIMODE_ASKPASS: return req->zAskpass ? mcAskpassChoice(req, pChoice) : MC_UI_UNAVAILABLE;
    case MC_UIMODE_TTY:     return mcConsoleChoice(req, pChoice);
    case MC_UIMODE_GUI:     return mcDialogChoice(req, pChoice);
    default: break;
  }
  if (req->zAskpass != NULL) return mcAskpassChoice(req, pChoice);
  if (mcHaveConsole()) return mcConsoleChoice(req, pChoice);
  if (mcHaveDesktop()) return mcDialogChoice(req, pChoice);
  return MC_UI_UNAVAILABLE;
}

/* ------------------------------------------------------------------ import redirection */

/*
** sqlite3mc-run.exe loads this DLL into the new process before its main
** thread runs, but after the loader has resolved the static imports. A
** program that imports a sqlite3.dll of its own then already has that copy
** in its import address tables. Point every import from a module named
** sqlite3.dll (other than this one) at the function of the same name here.
** Modules that load sqlite3.dll later by name get this DLL from the loader,
** because a DLL of that name is loaded already.
** Not covered: delay-load imports, GetProcAddress on the program's own copy.
*/
static int mcPatchModule(HMODULE hMod, HMODULE hSelf)
{
  BYTE* base = (BYTE*) hMod;
  IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*) base;
  IMAGE_NT_HEADERS* nt;
  IMAGE_DATA_DIRECTORY* dir;
  IMAGE_IMPORT_DESCRIPTOR* imp;
  int nPatched = 0;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
  nt = (IMAGE_NT_HEADERS*) (base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
  dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (dir->VirtualAddress == 0) return 0;
  for (imp = (IMAGE_IMPORT_DESCRIPTOR*) (base + dir->VirtualAddress); imp->Name != 0; ++imp)
  {
    const char* zDll = (const char*) (base + imp->Name);
    IMAGE_THUNK_DATA* names;
    IMAGE_THUNK_DATA* iat;
    HMODULE hOther;
    if (_stricmp(zDll, "sqlite3.dll") != 0) continue;
    hOther = GetModuleHandleA(zDll);
    names = (IMAGE_THUNK_DATA*) (base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
    iat = (IMAGE_THUNK_DATA*) (base + imp->FirstThunk);
    for (; names->u1.AddressOfData != 0; ++names, ++iat)
    {
      FARPROC fn = NULL;
      DWORD old;
      if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal))
      {
        (void) hOther;   /* imports by ordinal: not redirected (the SQLite DLLs export by name) */
        continue;
      }
      fn = GetProcAddress(hSelf, (const char*) ((IMAGE_IMPORT_BY_NAME*) (base + names->u1.AddressOfData))->Name);
      if (fn == NULL || (FARPROC) iat->u1.Function == fn) continue;
      if (VirtualProtect(&iat->u1.Function, sizeof(iat->u1.Function), PAGE_READWRITE, &old))
      {
        iat->u1.Function = (ULONG_PTR) fn;
        VirtualProtect(&iat->u1.Function, sizeof(iat->u1.Function), old, &old);
        ++nPatched;
      }
    }
  }
  return nPatched;
}

static void mcPatchImports(HMODULE hSelf)
{
  HMODULE mods[1024];
  DWORD cb = 0;
  DWORD i;
  int total = 0;
  if (!K32EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &cb)) return;
  for (i = 0; i < cb / sizeof(HMODULE) && i < 1024; ++i)
  {
    if (mods[i] == hSelf) continue;
    total += mcPatchModule(mods[i], hSelf);
  }
  if (total > 0 && GetEnvironmentVariableW(L"SQLITE3MC_RUN_VERBOSE", NULL, 0) > 0)
  {
    char msg[160];
    snprintf(msg, sizeof(msg), "sqlite3mc-run: redirected %d imports of sqlite3.dll to SQLite3 Multiple Ciphers", total);
    mcOsMessage(msg);
  }
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
  (void) reserved;
  if (reason == DLL_PROCESS_ATTACH)
  {
    WCHAR v[4];
    DisableThreadLibraryCalls(hInst);
    if (GetEnvironmentVariableW(L"SQLITE3MC_RUN", v, 4) == 1 && v[0] == L'1')
    {
      mcPatchImports((HMODULE) hInst);
    }
  }
  return TRUE;
}
