/*
** Name:        sqlite3mc-run-win.c
** Purpose:     sqlite3mc-run.exe and sqlite3mc-runw.exe: run a Windows program
**              with SQLite3 Multiple Ciphers
** License:     MIT
**
** Usage: sqlite3mc-run.exe  [options] [--] program.exe [arguments...]   (console)
**        sqlite3mc-runw.exe [options] [--] program.exe [arguments...]   (no console)
**        sqlite3mc-runw.exe                                             (a window to set it up)
**        sqlite3mc-run[w].exe --install-menu | --remove-menu | --create-shortcut program.exe
**
** Built twice from this file: sqlite3mc-run.exe is a console program for the
** command line; sqlite3mc-runw.exe (MCRUN_GUI defined, GUI subsystem, like
** pythonw.exe) opens no console, which is what Explorer, shortcuts and
** drag-and-drop need. Without a program it shows a small window: choose a
** program, run it, create a desktop shortcut that runs it with encryption,
** and add or remove "Run with encryption" in the right-click menu of .exe
** files (HKCU only, no administrator rights). It reports errors in message
** boxes and makes the library do the same (SQLITE3MC_RUN_GUI_ERRORS=1).
**
** How the program is wrapped: Windows has no preload variable, and programs
** usually ship their own sqlite3.dll next to the .exe (first in the DLL search
** order). So the launcher starts the program suspended, loads the sqlite3.dll
** of SQLite3 Multiple Ciphers (next to the launcher) into it with a remote
** thread, and only then lets the program run:
** - a module that loads "sqlite3.dll" by name later gets this DLL, because a
**   DLL of that name is loaded already;
** - imports of the program's own sqlite3.dll that the loader resolved before
**   are redirected by the DLL (mcPatchImports in mcrun_win.c).
** Programs started by the program are not wrapped.
*/

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <objbase.h>
#include <shellapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>

#ifdef MCRUN_GUI
#define LAUNCHER_NAME L"sqlite3mc-runw.exe"
#else
#define LAUNCHER_NAME L"sqlite3mc-run.exe"
#endif
#define APP_TITLE L"Run with encryption"

/* Registry keys of the right-click menu entry (per user: HKCU\Software\Classes) */
static const wchar_t* const menuKeys[] =
{
  L"Software\\Classes\\SystemFileAssociations\\.exe\\shell\\sqlite3mc-run",
  L"Software\\Classes\\SystemFileAssociations\\.lnk\\shell\\sqlite3mc-run",
  NULL
};

/* ------------------------------------------------------------------ messages */

/* An error or a note for the user: stderr for the console launcher, a message box for the GUI launcher */
static void report(int isError, const wchar_t* zFormat, ...)
{
  wchar_t msg[2048];
  va_list ap;
  va_start(ap, zFormat);
  _vsnwprintf(msg, 2047, zFormat, ap);
  msg[2047] = 0;
  va_end(ap);
#ifdef MCRUN_GUI
  MessageBoxW(NULL, msg, L"sqlite3mc-run",
              MB_OK | MB_SETFOREGROUND | (isError ? MB_ICONERROR : MB_ICONINFORMATION));
#else
  fwprintf(isError ? stderr : stdout, L"sqlite3mc-run: %ls\n", msg);
#endif
}

/* The text of the last Windows error */
static const wchar_t* lastError(void)
{
  static wchar_t buf[512];
  DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, GetLastError(), 0,
                           buf, 512, NULL);
  while (n > 0 && (buf[n - 1] == L'\n' || buf[n - 1] == L'\r' || buf[n - 1] == L' ')) buf[--n] = 0;
  return n ? buf : L"error";
}

static void usage(void)
{
  report(0,
    L"Usage: " LAUNCHER_NAME L" [options] [--] program.exe [arguments...]\n"
    L"\n"
    L"Runs program with the SQLite3 Multiple Ciphers sqlite3.dll. When it opens an "
    L"encrypted database you are asked for the password; when it first writes to an "
    L"unencrypted database you are asked whether to encrypt it.\n"
    L"\n"
    L"  --ui=auto|tty|gui|askpass|none  --askpass=PROGRAM  --encrypt=ask|always|never\n"
    L"  --cipher=SPEC  --try=SPEC[;SPEC]  --exclude=DIR[;DIR]  --include=DIR[;DIR]\n"
    L"  --backup  --tries=N  -v|--verbose  -h|--help\n"
    L"\n"
    L"Setting up (no administrator rights needed):\n"
    L"  --create-shortcut program.exe   desktop shortcut that runs it with encryption\n"
    L"  --install-menu / --remove-menu  \"Run with encryption\" in the right-click menu\n"
    L"\n"
    L"sqlite3mc-runw.exe is the same without console; started without a program\n"
    L"(double-click) it shows a window for all of this.\n"
    L"See sqlite3mc-run(1) and docs/auto-encrypt-wrapper.md.");
}

/* ------------------------------------------------------------------ helpers */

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

/* Full path of a file next to the launcher */
static int besideLauncher(const wchar_t* name, wchar_t* out)
{
  wchar_t* slash;
  if (GetModuleFileNameW(NULL, out, MAX_PATH) == 0) return -1;
  slash = wcsrchr(out, L'\\');
  if (slash == NULL) slash = wcsrchr(out, L'/');
  if (slash == NULL || (size_t) (slash - out) + wcslen(name) + 2 >= MAX_PATH) return -1;
  wcscpy(slash + 1, name);
  return 0;
}

static int endsWithI(const wchar_t* s, const wchar_t* suffix)
{
  size_t n = wcslen(s), m = wcslen(suffix);
  return n >= m && _wcsicmp(s + n - m, suffix) == 0;
}

/* A dropped or right-clicked shortcut: its target and arguments */
static int resolveShortcut(const wchar_t* lnk, wchar_t* target, wchar_t* args, int nArgs)
{
  IShellLinkW* sl = NULL;
  IPersistFile* pf = NULL;
  int rc = -1;
  if (FAILED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void**) &sl))) return -1;
  if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void**) &pf)) &&
      SUCCEEDED(IPersistFile_Load(pf, lnk, STGM_READ)) &&
      SUCCEEDED(IShellLinkW_GetPath(sl, target, MAX_PATH, NULL, 0)) && target[0] != 0)
  {
    args[0] = 0;
    IShellLinkW_GetArguments(sl, args, nArgs);
    rc = 0;
  }
  if (pf) IPersistFile_Release(pf);
  IShellLinkW_Release(sl);
  return rc;
}

/* ------------------------------------------------------------------ running a program */

/*
** Start the program (argv[0..argc-1]) suspended with the DLL loaded, and let
** it run. If wait, wait for it and return its exit code.
*/
static int runWrapped(int argc, wchar_t** argv, int wait)
{
  static wchar_t cmd[32768];
  wchar_t dll[MAX_PATH], target[MAX_PATH], lnkArgs[4096];
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  HANDLE thread;
  void* remote;
  SIZE_T len;
  DWORD exitCode = 0, loaded = 0;
  BOOL wow64Self = FALSE, wow64Child = FALSE;
  int i;

  if (besideLauncher(L"sqlite3.dll", dll) != 0 || GetFileAttributesW(dll) == INVALID_FILE_ATTRIBUTES)
  {
    report(1, L"The SQLite3 Multiple Ciphers sqlite3.dll was not found next to " LAUNCHER_NAME L" (%ls).", dll);
    return 127;
  }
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

  /* A shortcut (dropped on the launcher, or right-clicked): run its target */
  cmd[0] = 0;
  if (endsWithI(argv[0], L".lnk") && resolveShortcut(argv[0], target, lnkArgs, 4096) == 0)
  {
    appendArg(cmd, 32768, target);
    if (lnkArgs[0]) { wcscat(cmd, L" "); wcsncat(cmd, lnkArgs, 32768 - wcslen(cmd) - 1); }
    i = 1;
  }
  else i = 0;
  for (; i < argc; ++i) appendArg(cmd, 32768, argv[i]);

  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi))
  {
    report(1, L"Can't start %ls: %ls", argv[0], lastError());
    return 127;
  }

  /* The DLL must have the bitness of the program */
  IsWow64Process(GetCurrentProcess(), &wow64Self);
  IsWow64Process(pi.hProcess, &wow64Child);
  if (wow64Self != wow64Child)
  {
    report(1, L"%ls is a %ls-bit program; this " LAUNCHER_NAME L" is not. Use the matching build.",
           argv[0], wow64Child ? L"32" : L"64");
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }

  /* LoadLibraryW(dll) in the suspended process; kernel32 is mapped at the same address in every process */
  len = (wcslen(dll) + 1) * sizeof(wchar_t);
  remote = VirtualAllocEx(pi.hProcess, NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (remote == NULL || !WriteProcessMemory(pi.hProcess, remote, dll, len, NULL))
  {
    report(1, L"Can't prepare %ls: %ls", argv[0], lastError());
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }
  thread = CreateRemoteThread(pi.hProcess, NULL, 0,
                              (LPTHREAD_START_ROUTINE) (void*) GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"),
                              remote, 0, NULL);
  if (thread == NULL)
  {
    report(1, L"Can't load sqlite3.dll into %ls: %ls", argv[0], lastError());
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }
  WaitForSingleObject(thread, INFINITE);
  GetExitCodeThread(thread, &loaded);   /* low 32 bits of the module handle, 0 on failure */
  CloseHandle(thread);
  VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
  if (loaded == 0)
  {
    report(1, L"Loading %ls into %ls failed.", dll, argv[0]);
    TerminateProcess(pi.hProcess, 127);
    return 127;
  }

  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);
  if (wait)
  {
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exitCode);
  }
  CloseHandle(pi.hProcess);
  return (int) exitCode;
}

/* ------------------------------------------------------------------ setting up */

/* sqlite3mc-runw.exe (shortcuts and the menu entry start the program without console) */
static int guiLauncher(wchar_t* out)
{
  return besideLauncher(L"sqlite3mc-runw.exe", out);
}

/*
** "Run with encryption" for .exe files and shortcuts:
** HKCU\Software\Classes\SystemFileAssociations\.exe\shell\sqlite3mc-run
**   (default) = Run with encryption, Icon = sqlite3mc-runw.exe
**   command\(default) = "...\sqlite3mc-runw.exe" "%1"
*/
static int installMenu(void)
{
  wchar_t runw[MAX_PATH], command[MAX_PATH + 16], key[300];
  int i;
  if (guiLauncher(runw) != 0) return -1;
  swprintf(command, MAX_PATH + 16, L"\"%ls\" \"%%1\"", runw);
  for (i = 0; menuKeys[i] != NULL; ++i)
  {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, menuKeys[i], 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) return -1;
    RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE*) APP_TITLE, (DWORD) sizeof(APP_TITLE));
    RegSetValueExW(k, L"Icon", 0, REG_SZ, (const BYTE*) runw, (DWORD) ((wcslen(runw) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    swprintf(key, 300, L"%ls\\command", menuKeys[i]);
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) return -1;
    RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE*) command, (DWORD) ((wcslen(command) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
  }
  SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL);
  return 0;
}

static int removeMenu(void)
{
  int i, rc = 0;
  for (i = 0; menuKeys[i] != NULL; ++i)
  {
    wchar_t key[300];
    swprintf(key, 300, L"%ls\\command", menuKeys[i]);
    RegDeleteKeyW(HKEY_CURRENT_USER, key);
    if (RegDeleteKeyW(HKEY_CURRENT_USER, menuKeys[i]) != ERROR_SUCCESS && i == 0) rc = -1;
  }
  SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL);
  return rc;
}

/*
** A desktop shortcut "<name> (encrypted).lnk" that starts sqlite3mc-runw.exe
** "<program>", with the program's icon. Returns 0 and the path in out.
*/
static int createShortcut(const wchar_t* program, wchar_t* out)
{
  wchar_t runw[MAX_PATH], args[MAX_PATH + 4], dir[MAX_PATH], name[MAX_PATH], full[MAX_PATH];
  const wchar_t* base;
  wchar_t* dot;
  IShellLinkW* sl = NULL;
  IPersistFile* pf = NULL;
  HRESULT hr;
  if (guiLauncher(runw) != 0) return -1;
  if (GetFullPathNameW(program, MAX_PATH, full, NULL) == 0) return -1;
  if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) return -2;
  if (FAILED(SHGetFolderPathW(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, dir))) return -1;
  base = wcsrchr(full, L'\\');
  base = base ? base + 1 : full;
  wcsncpy(name, base, MAX_PATH - 1);
  name[MAX_PATH - 1] = 0;
  dot = wcsrchr(name, L'.');
  if (dot) *dot = 0;
  swprintf(out, MAX_PATH, L"%ls\\%ls (encrypted).lnk", dir, name);
  args[0] = 0;
  appendArg(args, MAX_PATH + 4, full);

  hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void**) &sl);
  if (FAILED(hr)) return -1;
  IShellLinkW_SetPath(sl, runw);
  IShellLinkW_SetArguments(sl, args);
  IShellLinkW_SetIconLocation(sl, full, 0);
  {
    wchar_t wd[MAX_PATH];
    wchar_t* slash;
    wcscpy(wd, full);
    slash = wcsrchr(wd, L'\\');
    if (slash) *slash = 0;
    IShellLinkW_SetWorkingDirectory(sl, wd);
  }
  IShellLinkW_SetDescription(sl, L"Runs the program with encrypted SQLite databases (SQLite3 Multiple Ciphers)");
  hr = IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void**) &pf);
  if (SUCCEEDED(hr)) hr = IPersistFile_Save(pf, out, TRUE);
  if (pf) IPersistFile_Release(pf);
  IShellLinkW_Release(sl);
  return SUCCEEDED(hr) ? 0 : -1;
}

static int doCreateShortcut(const wchar_t* program)
{
  wchar_t path[MAX_PATH];
  int rc = createShortcut(program, path);
  if (rc == -2) { report(1, L"%ls does not exist.", program); return 1; }
  if (rc != 0) { report(1, L"Could not create the shortcut for %ls.", program); return 1; }
  report(0, L"Created the shortcut %ls", path);
  return 0;
}

/* ------------------------------------------------------------------ the window (sqlite3mc-runw.exe) */

#ifdef MCRUN_GUI

#define IDC_PATH       201
#define IDC_BROWSE     202
#define IDC_SHORTCUT   203
#define IDC_MENU_ADD   204
#define IDC_MENU_DEL   205
#define IDC_STATUS     206

static wchar_t chosenProgram[MAX_PATH];

static int menuInstalled(void)
{
  HKEY k;
  if (RegOpenKeyExW(HKEY_CURRENT_USER, menuKeys[0], 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
  RegCloseKey(k);
  return 1;
}

static WORD* dlgAlign(WORD* p)
{
  ULONG_PTR u = (ULONG_PTR) p;
  return (WORD*) ((u + 3) & ~(ULONG_PTR) 3);
}

static WORD* dlgString(WORD* p, const wchar_t* s)
{
  while ((*p++ = *s++) != 0) {}
  return p;
}

/* One control of an in-memory dialog template (no resource script needed) */
static WORD* dlgItem(WORD* p, DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const wchar_t* text)
{
  DLGITEMTEMPLATE* it;
  p = dlgAlign(p);
  it = (DLGITEMTEMPLATE*) p;
  it->style = style | WS_CHILD | WS_VISIBLE;
  it->dwExtendedStyle = 0;
  it->x = x; it->y = y; it->cx = cx; it->cy = cy; it->id = id;
  p = (WORD*) (it + 1);
  *p++ = 0xFFFF; *p++ = cls;            /* 0x80 button, 0x81 edit, 0x82 static */
  p = dlgString(p, text);
  *p++ = 0;
  return p;
}

static void updateStatus(HWND hwnd)
{
  SetDlgItemTextW(hwnd, IDC_STATUS, menuInstalled()
                  ? L"\"Run with encryption\" is in the right-click menu of programs and shortcuts."
                  : L"\"Run with encryption\" is not in the right-click menu.");
  EnableWindow(GetDlgItem(hwnd, IDC_MENU_ADD), !menuInstalled());
  EnableWindow(GetDlgItem(hwnd, IDC_MENU_DEL), menuInstalled());
}

/* The chosen program, or a message box if there is none */
static int getProgram(HWND hwnd, wchar_t* out)
{
  GetDlgItemTextW(hwnd, IDC_PATH, out, MAX_PATH);
  if (out[0] == 0)
  {
    MessageBoxW(hwnd, L"Choose a program first (Browse...).", APP_TITLE, MB_OK | MB_ICONINFORMATION);
    return -1;
  }
  return 0;
}

static INT_PTR CALLBACK chooserProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
  wchar_t path[MAX_PATH];
  (void) lParam;
  switch (msg)
  {
    case WM_INITDIALOG:
      SetWindowTextW(hwnd, APP_TITLE);
      updateStatus(hwnd);
      SetFocus(GetDlgItem(hwnd, IDC_PATH));
      return FALSE;
    case WM_COMMAND:
      switch (LOWORD(wParam))
      {
        case IDC_BROWSE:
        {
          OPENFILENAMEW ofn;
          path[0] = 0;
          memset(&ofn, 0, sizeof(ofn));
          ofn.lStructSize = sizeof(ofn);
          ofn.hwndOwner = hwnd;
          ofn.lpstrFilter = L"Programs (*.exe)\0*.exe\0Shortcuts (*.lnk)\0*.lnk\0All files\0*.*\0";
          ofn.lpstrFile = path;
          ofn.nMaxFile = MAX_PATH;
          ofn.lpstrTitle = L"Choose a program to run with encryption";
          ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NODEREFERENCELINKS;
          if (GetOpenFileNameW(&ofn)) SetDlgItemTextW(hwnd, IDC_PATH, path);
          return TRUE;
        }
        case IDOK:   /* Run */
          if (getProgram(hwnd, chosenProgram) == 0) EndDialog(hwnd, IDOK);
          return TRUE;
        case IDC_SHORTCUT:
          if (getProgram(hwnd, path) == 0)
          {
            wchar_t lnk[MAX_PATH];
            int rc = createShortcut(path, lnk);
            if (rc == 0)
            {
              wchar_t m[MAX_PATH + 100];
              swprintf(m, MAX_PATH + 100, L"Created the desktop shortcut\n%ls", lnk);
              MessageBoxW(hwnd, m, APP_TITLE, MB_OK | MB_ICONINFORMATION);
            }
            else MessageBoxW(hwnd, rc == -2 ? L"The program does not exist." : L"Could not create the shortcut.",
                             APP_TITLE, MB_OK | MB_ICONERROR);
          }
          return TRUE;
        case IDC_MENU_ADD:
          if (installMenu() != 0) MessageBoxW(hwnd, L"Could not add the menu entry.", APP_TITLE, MB_OK | MB_ICONERROR);
          updateStatus(hwnd);
          return TRUE;
        case IDC_MENU_DEL:
          removeMenu();
          updateStatus(hwnd);
          return TRUE;
        case IDCANCEL:
          EndDialog(hwnd, IDCANCEL);
          return TRUE;
      }
      break;
  }
  return FALSE;
}

/* The window shown when sqlite3mc-runw.exe is started without a program */
static int chooser(void)
{
  WORD* tpl = (WORD*) calloc(1, 8192);
  DLGTEMPLATE* dt;
  WORD* p;
  INT_PTR r;
  if (tpl == NULL) return 1;
  dt = (DLGTEMPLATE*) tpl;
  dt->style = DS_MODALFRAME | DS_CENTER | DS_SETFOREGROUND | WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_SETFONT;
  dt->cdit = 11;
  dt->cx = 300; dt->cy = 160;
  p = (WORD*) (dt + 1);
  *p++ = 0; *p++ = 0;
  p = dlgString(p, L"");
  *p++ = 9;
  p = dlgString(p, L"Segoe UI");
  p = dlgItem(p, SS_LEFT, 8, 8, 284, 28, (WORD) -1, 0x82,
              L"Choose a program to run with encryption. Its SQLite databases are unlocked with your "
              L"password, and unencrypted ones can be encrypted on their first change.");
  p = dlgItem(p, SS_LEFT, 8, 42, 34, 10, (WORD) -1, 0x82, L"&Program:");   /* Alt+P: the field */
  p = dlgItem(p, ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 44, 40, 190, 13, IDC_PATH, 0x81, L"");
  p = dlgItem(p, BS_PUSHBUTTON | WS_TABSTOP, 238, 39, 54, 15, IDC_BROWSE, 0x80, L"&Browse...");
  p = dlgItem(p, BS_DEFPUSHBUTTON | WS_TABSTOP, 8, 60, 90, 15, IDOK, 0x80, L"&Run");
  p = dlgItem(p, BS_PUSHBUTTON | WS_TABSTOP, 102, 60, 130, 15, IDC_SHORTCUT, 0x80, L"Create desktop &shortcut");
  p = dlgItem(p, SS_LEFT, 8, 88, 284, 18, IDC_STATUS, 0x82, L"");
  p = dlgItem(p, BS_PUSHBUTTON | WS_TABSTOP, 8, 108, 224, 15, IDC_MENU_ADD, 0x80,
              L"&Add \"Run with encryption\" to the right-click menu");
  p = dlgItem(p, BS_PUSHBUTTON | WS_TABSTOP, 236, 108, 56, 15, IDC_MENU_DEL, 0x80, L"Re&move");
  p = dlgItem(p, SS_ETCHEDHORZ, 8, 132, 284, 1, (WORD) -1, 0x82, L"");
  p = dlgItem(p, BS_PUSHBUTTON | WS_TABSTOP, 238, 139, 54, 15, IDCANCEL, 0x80, L"Close");
  r = DialogBoxIndirectParamW(GetModuleHandleW(NULL), dt, NULL, chooserProc, 0);
  free(tpl);
  if (r == IDOK)
  {
    wchar_t* argv[1];
    argv[0] = chosenProgram;
    return runWrapped(1, argv, 0) == 127 ? 127 : 0;
  }
  return 0;
}

#endif /* MCRUN_GUI */

/* ------------------------------------------------------------------ main */

static int realMain(int argc, wchar_t** argv)
{
  int i;
#ifdef MCRUN_GUI
  /* No console: the library reports in message boxes and asks in dialog boxes */
  SetEnvironmentVariableW(L"SQLITE3MC_RUN_GUI_ERRORS", L"1");
#endif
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
    if (wcscmp(a, L"--install-menu") == 0)
    {
      if (installMenu() != 0) { report(1, L"Could not add the right-click menu entry."); return 1; }
      report(0, L"Added \"Run with encryption\" to the right-click menu of programs and shortcuts.");
      return 0;
    }
    if (wcscmp(a, L"--remove-menu") == 0)
    {
      removeMenu();
      report(0, L"Removed \"Run with encryption\" from the right-click menu.");
      return 0;
    }
    if (wcscmp(a, L"--create-shortcut") == 0)
    {
      if (i + 1 >= argc) { report(1, L"--create-shortcut needs a program."); return 2; }
      return doCreateShortcut(argv[i + 1]);
    }
    report(1, L"Unknown option %ls (see --help).", a);
    return 2;
  }
#ifdef MCRUN_GUI
  /* Dialog boxes for passwords, unless the user chose otherwise */
  if (GetEnvironmentVariableW(L"SQLITE3MC_RUN_UI", NULL, 0) == 0 && GetEnvironmentVariableW(L"SQLITE3MC_ASKPASS", NULL, 0) == 0)
    SetEnvironmentVariableW(L"SQLITE3MC_RUN_UI", L"gui");
  if (i >= argc) return chooser();
  /* Explorer (drag and drop, shortcuts, the menu entry): don't wait, nobody reads the exit code */
  return runWrapped(argc - i, argv + i, 0);
#else
  if (i >= argc) { usage(); return 2; }
  return runWrapped(argc - i, argv + i, 1);
#endif
}

#ifdef MCRUN_GUI
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmdLine, int show)
{
  int argc = 0, rc;
  wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  (void) hInst; (void) hPrev; (void) cmdLine; (void) show;
  CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
  rc = argv ? realMain(argc, argv) : 1;
  CoUninitialize();
  return rc;
}
#else
int wmain(int argc, wchar_t** argv)
{
  int rc;
  CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
  rc = realMain(argc, argv);
  CoUninitialize();
  return rc;
}
#endif
