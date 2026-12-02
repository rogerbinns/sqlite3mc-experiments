/*
** Name:        sqlite3mc-run-win.c
** Purpose:     sqlite3mc-run.exe: run a Windows program with SQLite3 Multiple Ciphers
** License:     MIT
**
** Usage: sqlite3mc-run.exe [options] [--] program.exe [arguments...]
**
** Windows has no preload variable, and programs usually ship their own
** sqlite3.dll next to the .exe (first in the DLL search order). So the
** launcher starts the program suspended, loads the sqlite3.dll of
** SQLite3 Multiple Ciphers (next to sqlite3mc-run.exe) into it with a remote
** thread, and only then lets the program run:
** - a module that loads "sqlite3.dll" by name later gets this DLL, because a
**   DLL of that name is loaded already;
** - imports of the program's own sqlite3.dll that the loader resolved before
**   are redirected by the DLL (mcPatchImports in mcrun_win.c).
** The options set the same SQLITE3MC_RUN_* environment variables as the
** POSIX launcher. Programs started by the program are not wrapped.
*/

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

static void usage(void)
{
  fwprintf(stderr,
    L"Usage: sqlite3mc-run.exe [options] [--] program.exe [arguments...]\n"
    L"\n"
    L"Runs program with the SQLite3 Multiple Ciphers sqlite3.dll. When it opens an\n"
    L"encrypted database you are asked for the password; when it first writes to an\n"
    L"unencrypted database you are asked whether to encrypt it.\n"
    L"\n"
    L"  --ui=auto|tty|gui|askpass|none  --askpass=PROGRAM  --encrypt=ask|always|never\n"
    L"  --cipher=SPEC  --try=SPEC[;SPEC]  --exclude=DIR[;DIR]  --include=DIR[;DIR]\n"
    L"  --backup  --tries=N  -v|--verbose  -h|--help\n"
    L"\n"
    L"See sqlite3mc-run(1) and docs/auto-encrypt-wrapper.md.\n");
}

static void fail(const wchar_t* what)
{
  wchar_t* msg = NULL;
  DWORD err = GetLastError();
  FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                 NULL, err, 0, (LPWSTR) &msg, 0, NULL);
  fwprintf(stderr, L"sqlite3mc-run: %ls: %ls\n", what, msg ? msg : L"error");
  LocalFree(msg);
}

/* Append an argument, quoted as CommandLineToArgvW and the C runtime expect */
static void appendArg(wchar_t* cmd, size_t nCmd, const wchar_t* arg)
{
  size_t n = wcslen(cmd);
  const wchar_t* p;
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

static int setOpt(const wchar_t* arg, const wchar_t* opt, const wchar_t* var)
{
  size_t n = wcslen(opt);
  if (wcsncmp(arg, opt, n) != 0) return 0;
  SetEnvironmentVariableW(var, arg + n);
  return 1;
}

int wmain(int argc, wchar_t** argv)
{
  static wchar_t cmd[32768];
  wchar_t dll[MAX_PATH];
  wchar_t* slash;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  HANDLE thread;
  void* remote;
  SIZE_T len;
  DWORD exitCode = 0, loaded = 0;
  BOOL wow64Self = FALSE, wow64Child = FALSE;
  int i;

  for (i = 1; i < argc; ++i)
  {
    const wchar_t* a = argv[i];
    if (wcscmp(a, L"--") == 0) { ++i; break; }
    if (a[0] != L'-') break;
    if (setOpt(a, L"--ui=", L"SQLITE3MC_RUN_UI") || setOpt(a, L"--askpass=", L"SQLITE3MC_ASKPASS") ||
        setOpt(a, L"--encrypt=", L"SQLITE3MC_RUN_ENCRYPT") || setOpt(a, L"--cipher=", L"SQLITE3MC_RUN_CIPHER") ||
        setOpt(a, L"--try=", L"SQLITE3MC_RUN_TRY") || setOpt(a, L"--exclude=", L"SQLITE3MC_RUN_EXCLUDE") ||
        setOpt(a, L"--include=", L"SQLITE3MC_RUN_INCLUDE") || setOpt(a, L"--tries=", L"SQLITE3MC_RUN_TRIES"))
      continue;
    if (wcscmp(a, L"--backup") == 0) { SetEnvironmentVariableW(L"SQLITE3MC_RUN_BACKUP", L"1"); continue; }
    if (wcscmp(a, L"-v") == 0 || wcscmp(a, L"--verbose") == 0) { SetEnvironmentVariableW(L"SQLITE3MC_RUN_VERBOSE", L"1"); continue; }
    if (wcscmp(a, L"-h") == 0 || wcscmp(a, L"--help") == 0) { usage(); return 0; }
    fwprintf(stderr, L"sqlite3mc-run: unknown option %ls\n", a);
    usage();
    return 2;
  }
  if (i >= argc) { usage(); return 2; }

  /* The DLL lives next to sqlite3mc-run.exe */
  if (GetModuleFileNameW(NULL, dll, MAX_PATH) == 0) { fail(L"GetModuleFileName"); return 127; }
  slash = wcsrchr(dll, L'\\');
  if (slash == NULL) slash = wcsrchr(dll, L'/');
  if (slash == NULL || (size_t) (slash - dll) + 13 >= MAX_PATH) return 127;
  wcscpy(slash + 1, L"sqlite3.dll");
  if (GetFileAttributesW(dll) == INVALID_FILE_ATTRIBUTES) { fail(dll); return 127; }

  SetEnvironmentVariableW(L"SQLITE3MC_RUN", L"1");
  SetEnvironmentVariableW(L"SQLITE3MC_RUN_LIB", dll);
  if (GetEnvironmentVariableW(L"SQLITE3MC_RUN_DECISIONS", NULL, 0) == 0)
  {
    wchar_t dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"APPDATA", dir, MAX_PATH);
    if (n > 0 && n + 40 < MAX_PATH)
    {
      wcscat(dir, L"\\sqlite3mc-run");
      CreateDirectoryW(dir, NULL);
      wcscat(dir, L"\\decisions.txt");
      SetEnvironmentVariableW(L"SQLITE3MC_RUN_DECISIONS", dir);
    }
  }

  cmd[0] = 0;
  for (; i < argc; ++i) appendArg(cmd, 32768, argv[i]);

  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi))
  {
    fail(L"can't start the program");
    return 127;
  }

  /* The DLL must have the bitness of the program */
  IsWow64Process(GetCurrentProcess(), &wow64Self);
  IsWow64Process(pi.hProcess, &wow64Child);
  if (wow64Self != wow64Child)
  {
    fwprintf(stderr, L"sqlite3mc-run: the program is %ls-bit, this sqlite3mc-run.exe is not; use the matching build\n",
             wow64Child ? L"32" : L"64");
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }

  /* LoadLibraryW(dll) in the suspended process; kernel32 is mapped at the same address in every process */
  len = (wcslen(dll) + 1) * sizeof(wchar_t);
  remote = VirtualAllocEx(pi.hProcess, NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (remote == NULL || !WriteProcessMemory(pi.hProcess, remote, dll, len, NULL))
  {
    fail(L"can't prepare the program");
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }
  thread = CreateRemoteThread(pi.hProcess, NULL, 0,
                              (LPTHREAD_START_ROUTINE) (void*) GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"),
                              remote, 0, NULL);
  if (thread == NULL)
  {
    fail(L"can't load sqlite3.dll into the program");
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }
  WaitForSingleObject(thread, INFINITE);
  GetExitCodeThread(thread, &loaded);   /* low 32 bits of the module handle, 0 on failure */
  CloseHandle(thread);
  VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
  if (loaded == 0)
  {
    fwprintf(stderr, L"sqlite3mc-run: loading %ls into the program failed\n", dll);
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }

  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);
  WaitForSingleObject(pi.hProcess, INFINITE);
  GetExitCodeProcess(pi.hProcess, &exitCode);
  CloseHandle(pi.hProcess);
  return (int) exitCode;
}
