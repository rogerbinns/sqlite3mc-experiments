# sqlite3mc-run: transparent encryption for unchanged programs

`sqlite3mc-run` runs an unchanged program with SQLite3 Multiple Ciphers in
place of the system SQLite library.

- When the program opens an **encrypted** database, the user is asked for the
  password. The cipher scheme and its parameters are found automatically. The
  password is kept, in locked memory, for as long as the program runs, so each
  file is asked for once.
- When the program **first writes to an unencrypted** database, the user is
  asked whether to encrypt it now, not now, or never. If the answer is "now",
  the user enters a new password twice and the database is encrypted before the
  write happens.

```
$ sqlite3mc-run python3 notes.py
A program is about to write to the unencrypted database

  /home/ann/notes.db

Requested by python3 (process 4711).

Encrypt it now?
[e]ncrypt now, not [n]ow, ne[v]er for this file: e
Choose a password to encrypt the database ...
New password:
Repeat the password:
```

This document is for users and for the maintainer. It covers how to use the
wrapper, how it works on each platform, the two small hooks it adds to
SQLite3 Multiple Ciphers, the security model and its limits, the known
incompatibilities, and how it was tested. The last sections list what is
untested and the open questions.

Contents:

1. [Using it](#1-using-it)
2. [Overview of the design](#2-overview-of-the-design)
3. [The two new hooks in SQLite3 Multiple Ciphers](#3-the-two-new-hooks-in-sqlite3-multiple-ciphers)
4. [Getting into the program: per platform](#4-getting-into-the-program-per-platform)
5. [Opening an encrypted database: format detection](#5-opening-an-encrypted-database-format-detection)
6. [Asking the user](#6-asking-the-user)
7. [Remembering passwords](#7-remembering-passwords)
8. [Encrypting on the first write](#8-encrypting-on-the-first-write)
9. [Security model and limits](#9-security-model-and-limits)
10. [Known incompatibilities](#10-known-incompatibilities)
11. [Platform support matrix](#11-platform-support-matrix)
12. [Tests](#12-tests)
13. [Open questions for the maintainer](#13-open-questions-for-the-maintainer)

---

## 1. Using it

### 1.1 Building

```
cd sqlite3mc-run
make                     # Linux, BSD: build/libsqlite3.so.0 and build/sqlite3mc-run
make check-abi           # every API symbol of the system libsqlite3 is exported?
make install PREFIX=/usr/local
make OS=Darwin           # macOS: build/libsqlite3.dylib (built and run on a Mac, section 4.2)
make OS=Darwin app       # macOS: build/SQLite3MC Run.app (built and used on a Mac, section 1.3)
make windows             # mingw-w64: build/win/sqlite3.dll, sqlite3mc-run.exe, sqlite3mc-runw.exe
```

The library is built from the amalgamation (`src/sqlite3mc.c`) plus the
in-process part of the wrapper (`mcrun.c`, `mcrun_unix.c` or `mcrun_win.c`).
`FEATURE_FLAGS` in the Makefile enables the optional APIs that distributions
ship, so that programs find all the symbols they were linked against. It does
not enable options that change how SQL behaves (`SQLITE_DQS`,
`SQLITE_DEFAULT_FOREIGN_KEYS`, ...), because the drop-in library must behave like
the one it replaces. The installed files are:

| file | where |
|---|---|
| `libsqlite3.so.0` / `libsqlite3.dylib` | `$PREFIX/lib/sqlite3mc-run/` (a private directory: it does not replace the system library) |
| `sqlite3mc-run` | `$PREFIX/bin/` |
| `sqlite3mc-run.1` | `$PREFIX/share/man/man1/` |
| Linux/BSD desktop: `sqlite3mc-run-gui`, `sqlite3mc-run.desktop`, `sqlite3mc-run.svg` | `$PREFIX/bin/`, `$PREFIX/share/applications/`, `$PREFIX/share/icons/hicolor/scalable/apps/` |
| Windows: `sqlite3mc-run.exe`, `sqlite3mc-runw.exe` and `sqlite3.dll` | together, in any directory |
| macOS: `SQLite3MC Run.app` | anywhere, e.g. `/Applications` (it carries its own library) |

### 1.2 Running

```
sqlite3mc-run [options] [--] program [arguments...]
sqlite3mc-run.exe [options] [--] program.exe [arguments...]
```

| option | environment variable | meaning |
|---|---|---|
| `--ui=auto\|tty\|gui\|askpass\|none` | `SQLITE3MC_RUN_UI` | how to ask (section 6) |
| `--gui=PROGRAM` | `SQLITE3MC_RUN_GUI` | force a GUI helper: zenity, kdialog, pinentry-gnome3, pinentry-qt, osascript |
| `--askpass=PROGRAM` | `SQLITE3MC_ASKPASS` | a program that asks, like `SSH_ASKPASS` |
| `--encrypt=ask\|always\|never` | `SQLITE3MC_RUN_ENCRYPT` | plaintext databases: ask (default); always encrypt, and refuse writes when that is impossible; never touch them |
| `--cipher=SPEC` | `SQLITE3MC_RUN_CIPHER` | cipher for new encryption, default `chacha20` |
| `--try=SPEC;SPEC` | `SQLITE3MC_RUN_TRY` | formats to try first when opening (section 5) |
| `--exclude=DIR:DIR` | `SQLITE3MC_RUN_EXCLUDE` | never encrypt below these directories. This replaces the default list: `/usr /lib* /bin /sbin /etc /opt /boot /snap /nix/store /var/lib /var/cache /var/db /System /Library /private/var/db` (Windows: `C:\Windows`, `C:\Program Files*`, `C:\ProgramData`) |
| `--include=DIR:DIR` | `SQLITE3MC_RUN_INCLUDE` | encrypt only below these directories |
| `--backup` | `SQLITE3MC_RUN_BACKUP=1` | before encrypting, keep a plaintext copy `<db>.sqlite3mc-backup` |
| `--no-children` | `SQLITE3MC_RUN_CHILDREN=0` | programs started by the program are not wrapped: no prompts, nothing encrypted (they load the library, which stays a plain SQLite for them, and their own children get the system SQLite); the program itself stays wrapped through any exec, e.g. a stub such as Homebrew's `python3` that execs the real interpreter |
| `--tries=N` | `SQLITE3MC_RUN_TRIES` | password attempts per open (3) |
| `--sourceid-compat` | `SQLITE3MC_RUN_SOURCEID` | see section 10 (automatic for the `sqlite3` shell) |
| `-v`, `--verbose` | `SQLITE3MC_RUN_VERBOSE=1` | report formats, decisions and encryptions on stderr |
| `--check` | | only report whether the program can be wrapped |
| | `SQLITE3MC_RUN_GUI_ERRORS` | `1`: report errors in dialogs and the log file; `0`: only on stderr; default: `1` when neither stdin nor stderr is a terminal (section 1.3) |
| | `SQLITE3MC_RUN_DECISIONS` | the file of "never encrypt" answers (default `~/.config/sqlite3mc-run/decisions`; Windows `%APPDATA%\sqlite3mc-run\decisions.txt`) |

A cipher spec is `name[:param=value]...` with integer values, for example
`chacha20`, `aegis`, `ascon128`, `aes256gcm:preset=2`, `sqlcipher:legacy=4`
(SQLCipher 4 compatible), or `sqlcipher:legacy=4:kdf_iter=64000`. Parameters
that set others (`legacy`, `preset`) come first.

Examples:

```
sqlite3mc-run sqlite3 notes.db                       # the distribution's shell, if it links libsqlite3
sqlite3mc-run python3 myapp.py
sqlite3mc-run --gui=zenity --cipher=aegis my-gtk-app
sqlite3mc-run --include=$HOME/Documents some-program
sqlite3mc-run --check firefox                        # firefox: contains its own SQLite, nothing would be encrypted
```

An `--askpass` program gets the prompt text as its only argument and
`SQLITE3MC_ASKPASS_KIND` (`password`, `newpassword`, `repeat` or `choice`) in its
environment. It prints the answer on stdout and exits 0, or exits non-zero to
cancel. For `choice` the answer is `encrypt`, `later` or `never` (also `e`,
`yes`, `y`; `l`, `not now`, `no`, `n`; `v`; in any case). Any other answer,
for example a password from an askpass program that expects only password
questions, counts as `later` and is reported with a warning that names the
accepted answers (not the answer itself, which may be a password).

### 1.3 Using it without a terminal

Most users start programs from a menu, a file manager, the Dock or Explorer,
not from a terminal. Then standard error goes nowhere, and a password prompt
on a terminal can't be answered. For that case:

- **Every launcher notices that there is no terminal.** If neither stdin nor
  stderr is a terminal (`SQLITE3MC_RUN_GUI_ERRORS` overrides this):
  - passwords are asked in dialogs (section 6 already prefers a GUI dialog
    when there is no terminal);
  - fatal errors of the launcher ("command not found", library missing)
    appear in an error dialog;
  - the warnings about programs that can't be wrapped (own SQLite, setuid,
    SIP, hardened runtime) become a question "Run anyway?";
  - the library shows its warnings and errors (wrong password three times,
    "stays unencrypted", encryption failed) in a dialog that does
    not block the program and stays up after it exits (zenity, kdialog or
    yad; `osascript` on macOS; a message box on Windows), or as a
    notification (`notify-send`) without any dialog program. After the user
    pressed Cancel, the result ("cancelled", "stays unencrypted for now") goes
    to the log only: a dialog would just repeat what they did (found on a
    Mac, where it outlived the program);
  - everything is also appended to a log file:
    `$XDG_STATE_HOME/sqlite3mc-run/messages.log` (default
    `~/.local/state/...`, also on macOS), or
    `%LOCALAPPDATA%\sqlite3mc-run\messages.log` on Windows.

  Nothing goes only to a terminal that nobody sees.

#### Linux and the BSDs (freedesktop desktops)

`make install` adds the menu entry **Run with encryption** (Utility/Security),
which starts `sqlite3mc-run-gui`, a small separate shell script that only
calls `sqlite3mc-run`:

1. Open **Run with encryption** from the applications menu. A list shows the
   installed applications, read from the `.desktop` files in
   `XDG_DATA_HOME` and `XDG_DATA_DIRS`. The list also has these entries:
   - **Filter the list...**: only applications whose name contains a text;
   - **Another program (choose a file)...**;
   - **Remove entries created earlier...**;
   - **Add "Run with encryption" to the context menu of the file managers**.
2. Choose an application, then one of:
   - **Run it now with encryption.** The `Exec` line is parsed as the Desktop
     Entry Specification says (string escapes, quoting, field codes; no files
     are passed).
   - **Create a menu entry that always runs it with encryption.** This writes
     `~/.local/share/applications/<id>-encrypted.desktop`:
     - Name (and every `Name[xx]`) + " (encrypted)";
     - Icon, Comment, Categories, MimeType and the other visible keys
       copied;
     - `Exec=sqlite3mc-run <original Exec>`, whose field codes (`%f %F %u
       %U ...`) stay valid, so "Open with" on a document still works;
     - `DBusActivatable` and `Actions` dropped, because they would start the
       program without the wrapper;
     - marked `X-SQLite3MC-Run-Wrapped=true`, so **Remove** finds it.
   - **Create a menu entry and a desktop launcher.** Also copies the entry to
     the desktop directory, executable, and marks it trusted for GNOME
     (`gio set ... metadata::trusted true`) where `gio` exists.
3. From then on, the "(encrypted)" entry in the menu starts the program with
   encryption.

**Open with.** The menu entry declares the MIME types of executables, shell
scripts and `.desktop` files. "Open with → Run with encryption" on such a file
runs it with encryption, as does `sqlite3mc-run-gui FILE...` (a `.desktop`
file or an executable). The file manager entry in the list adds:
- a script "Run with encryption" for Nautilus (Files) and Nemo, under
  Scripts in their context menu;
- a service menu for Dolphin.

Dialogs come from zenity, kdialog (preferred in KDE) or yad
(`SQLITE3MC_RUN_GUI_TOOL` chooses one). Without any of them, the window can't
be shown; the error goes to `notify-send` and the log file.

#### Windows

`sqlite3mc-runw.exe` is the launcher without console: it is linked for the
GUI subsystem, like `pythonw.exe`. `sqlite3mc-run.exe` stays the console
program for the command line.

1. **Double-click `sqlite3mc-runw.exe`.** A small window opens:
   - **Program** field, **Browse...** (file picker for `.exe` and `.lnk`);
   - **Run** runs the program with encryption;
   - **Create desktop shortcut** writes `<Name> (encrypted).lnk` on the
     desktop: it starts `sqlite3mc-runw.exe "<program>"` with the program's
     icon and working directory;
   - **Add "Run with encryption" to the right-click menu** / **Remove**.
     These write `HKCU\Software\Classes\SystemFileAssociations\.exe\shell\sqlite3mc-run`
     (and the same for `.lnk`): per user, no administrator rights. The window
     shows whether the entry is installed.
2. **Drag a program (or a shortcut to one) onto `sqlite3mc-runw.exe`**, or onto
   a shortcut to it. The program runs with encryption, with no console window.
3. **Right-click a program → Run with encryption**, once the entry is
   installed.

Passwords are asked in dialog boxes, and every launcher and library error is
shown in a message box. For scripted set-up, both launchers also take
`--create-shortcut PROGRAM`, `--install-menu` and `--remove-menu`.

#### macOS (built and used on a Mac)

`make OS=Darwin app` builds **SQLite3MC Run.app** on a Mac. It needs no Xcode:
it is an AppleScript applet made with `osacompile`, PlistBuddy and
`codesign`, which are all part of macOS. The app carries `sqlite3mc-run` and
`libsqlite3.dylib` in `Contents/Resources`.

1. **Drop a program** (an `.app` or an executable) on SQLite3MC Run, or on its
   Dock icon. It runs with encryption. For an `.app`, the executable named by
   `CFBundleExecutable` is started directly, because starting it with `open`
   would go through LaunchServices without the `DYLD_*` variables.
2. **Double-click SQLite3MC Run.** A list offers:
   - **Run a program with encryption** (file chooser);
   - **Create a launcher for a program.** This compiles a small applet
     `~/Applications/<Name> (encrypted).app` with the program's icon (signed
     ad hoc), to keep in the Dock. The launcher calls the `sqlite3mc-run`
     inside SQLite3MC Run.app, so that app must stay where it is.
3. Passwords and errors appear in `osascript` dialogs, never in Terminal. A
   program that macOS protects (SIP, hardened runtime) can't be wrapped
   (section 4.2); the "Run anyway?" dialog says so.
4. SQLite3MC Run (or the launcher) **stays open in the Dock until the
   programs it started have ended.** This keeps their dialogs in front: since
   macOS 14 ("cooperative activation") a process in the background can't
   bring its window to the front, not even with `activate`, so a dialog from
   a program started and then left alone by the app opened behind Finder,
   without keyboard focus. While it waits the app does not take new drops
   (macOS queues them) and Force Quit may list it as not responding.

The app was built on a Mac (macOS 27.2.1, arm64) with `make OS=Darwin app`:
`plutil -lint` passes, `codesign --verify --deep --strict` accepts the ad hoc
signature (a universal x86_64 + arm64 applet), and `spctl -a` rejects it, as
expected for an app that is not notarized. That build showed two mistakes,
both fixed since:
- PlistBuddy's `Merge` skips keys that exist already, so osacompile's generic
  `NSAppleEventsUsageDescription` replaced ours. `build-app.sh` now deletes
  every key it merges first, and also the usage texts osacompile writes for
  resources the app never uses (camera, microphone, photos, contacts, ...)
  and `LSRequiresCarbon`;
- the executable is `Contents/MacOS/droplet`, not `applet` (osacompile's name
  for a script with an `on open` handler).

**Used on a Mac** (December 2026, in the `claude` account's GUI session,
driven by keystrokes and checked with screenshots; a small C program
`progsys` linking `/usr/lib/libsqlite3.dylib`, and `progown` with SQLite
compiled in):
- the fixed `build-app.sh`: no "Duplicate Entry", our Apple events text, no
  other usage texts, no `LSRequiresCarbon`; `macos-bundle-test.sh` 21 passed;
- opening the app shows the list; dropping `progsys` on it runs it wrapped
  (password dialog, then its encrypted database opens);
- "Create a launcher": `~/Applications/ProgSys (encrypted).app` with the
  program's icon (Finder shows it), `codesign --verify --strict` passes, and
  it starts the program wrapped;
- `progown` dropped on the app: first the "Run anyway?" question, then at exit
  the warning that its own SQLite was used (section 4.4);
- the password dialog: Cancel ends with "cancelled" in the log and no second
  alert; the encrypt question: Return is Encrypt, Escape and Space are
  "Not now".

Two things found there:
- the dialogs of a program started by the app (the "Run anyway?" question,
  the exit warning) came up without keyboard focus, because Finder stayed in
  front. `activate` at the start of every osascript call was not enough on
  the Mac: Finder stayed frontmost. An experiment there with throwaway
  applets (December 2026) found two ways that work: the applet waits in the
  foreground while the program runs, or the dialog comes from a separate app
  started with `open -a`. Asking the applet through Apple events also failed,
  and it brought up an Automation consent prompt. The app now waits (point 4
  above); `activate` stays, since it helps when started from Terminal. Not
  yet back on the Mac. A dialog that appears long after the start, after
  the user switched to another app, can still open behind it;
- `display alert` showed osascript's own icon, a generic folder: now
  `display dialog ... with icon caution`/`stop` (not yet seen on the Mac).

**Gatekeeper.** The app is signed ad hoc and not notarized. Built locally it
has no quarantine flag and opens without a question. A downloaded copy (with
`com.apple.quarantine`) is refused: "SQLite3MC Run" Not Opened. Apple could
not verify "SQLite3MC Run" is free of malware..., with only Done and Move to
Bin. The user then has to allow it once in System Settings > Privacy &
Security > Open Anyway (or remove the flag with
`xattr -d com.apple.quarantine`). A release for download should be signed
with a Developer ID and notarized; that needs an Apple developer account.

A Finder Quick Action ("Run with encryption" in the context menu) was **not
done**. It needs either an Automator workflow bundle (an undocumented,
archived format) or an Objective-C service provider, and neither can be
written or checked without a Mac. Dropping on the Dock icon covers the same
use.

#### What was tested

| platform | tested | written only |
|---|---|---|
| Linux | `sqlite3mc-run-gui` with zenity and kdialog under Xvfb, driven by xdotool (section 12.9). Created entries checked with `desktop-file-validate` and started through an independent Exec parser. The launcher's "Run anyway?" and error dialogs; the library's log file without display. | yad; real file managers (the Nautilus/Nemo/Dolphin files are only checked for content); `gtk-launch`/`gio launch` (not installed) |
| Windows | `sqlite3mc-runw.exe` under wine 10: the window, file picker, shortcut (read back through `IShellLink`), registry entry, drag and drop as an argument, no console, message boxes, the shortcut started with `start` (section 12.7) | real Windows, Explorer's real right-click menu and drag and drop, SmartScreen |
| macOS | on a Mac (macOS 27.2.1, arm64): `make OS=Darwin app`, `macos-bundle-test.sh` with the real tools, opening the app, dropping programs on it, creating and using a launcher, the osascript dialogs (keys and buttons), the exit warning, Gatekeeper on a quarantined copy (above). On Linux: the bundle with stand-ins (section 12.10) | the keyboard-focus and icon fix (made after that run); Intel Macs; notarization |

---

## 2. Overview of the design

```
 sqlite3mc-run (launcher)                    program process
 ------------------------                    ----------------------------------------------
 sets SQLITE3MC_RUN=1 and options            libsqlite3.so.0 = SQLite3 Multiple Ciphers
 LD_PRELOAD / DYLD_* / Windows: remote       + mcrun.c (activated by SQLITE3MC_RUN=1 at
 LoadLibrary into the suspended process        sqlite3_initialize, via SQLITE_EXTRA_INIT)
 exec / resume the program                      |
                                                |  sqlite3mc_key_hook ---------> mcKeyHook:
                                                |    (open / ATTACH without key)   probe formats,
                                                |                                  ask password
                                                |  sqlite3mc_plaintext_write_hook -> mcWriteHook:
                                                |    (sqlite3_step, before a        ask, rekey
                                                |     write to a plaintext db)
```

The work is split three ways:

1. **Two general hooks in SQLite3 Multiple Ciphers** (`src/codechooks.c`,
   section 3). They are small, documented in `sqlite3mc.h`, and useful without
   the wrapper.
2. **The in-process part** (`sqlite3mc-run/mcrun.c` plus a platform file). It
   is linked into the drop-in library and uses only the public API and the two
   hooks. It is inactive unless `SQLITE3MC_RUN=1` is set, so the library
   behaves like plain SQLite3 Multiple Ciphers otherwise.
3. **The launcher** (`sqlite3mc-run`, a POSIX shell script; `sqlite3mc-run.exe`
   on Windows). It sets the environment, checks that the program can be
   wrapped, and starts it.

---

## 3. The two new hooks in SQLite3 Multiple Ciphers

Both hooks are process-wide, like `sqlite3_auto_extension`. They are installed
with a function call, typically from `SQLITE_EXTRA_INIT`, and are meant to be
installed before connections are opened. A hook runs in the thread that uses
the connection, with the connection mutex held, and returns error messages in
`*pzErrMsg` (allocated with `sqlite3_malloc`).

### 3.1 Key hook

```c
typedef int (*sqlite3mc_key_hook_fn)(void* pArg, sqlite3* db, const char* zSchema,
                                     const char* zFilename, char** pzErrMsg);
SQLITE_API int sqlite3mc_key_hook(sqlite3mc_key_hook_fn xHook, void* pArg);
```

**When it is called.** When a database file is opened (`sqlite3_open*`) or
attached (`ATTACH` without a `KEY` clause), and no key was given as a URI
parameter (`key`, `hexkey`, `textkey`). It is not called for in-memory and
temporary databases, or for a VFS without encryption support. The calls sit in
`sqlite3mcHandleMainKey` and `sqlite3mcHandleAttachKey` (`cipher_config.c`),
where the URI keys are handled today.

**What the hook may do.** It may configure the cipher (`sqlite3mc_config`,
`sqlite3mc_config_cipher`) and call `sqlite3_key_v2(db, zSchema, ...)`. It may
also open other connections. The hook is then called for those too, so it must
protect itself against recursion.

**Return values:**

| value | meaning |
|---|---|
| `SQLITE_OK` | Handled: the hook keyed the database, or decided that it is plaintext. In the second case ATTACH does not fall back to the main database's codec, so a plaintext database can be attached to an encrypted main database, which fails today. |
| `SQLITE_NOTFOUND` | Not handled: everything proceeds as without a hook. |
| any other code | The open or ATTACH fails with this code and the hook's message. For an open, the connection becomes SICK, as with a failing URI key. |

### 3.2 Plaintext write hook

```c
#define SQLITE3MC_HOOK_IDLE 0x01
typedef int (*sqlite3mc_plaintext_write_hook_fn)(void* pArg, sqlite3* db, const char* zSchema,
                                                 const char* zFilename, int flags, char** pzErrMsg);
SQLITE_API int sqlite3mc_plaintext_write_hook(sqlite3mc_plaintext_write_hook_fn xHook, void* pArg);
```

**When it is called.** `sqlite3_step` calls it once per schema, before a
statement starts that will write to a database file without encryption. Such a
statement contains an `OP_Transaction` with P2 != 0 for that schema, which
includes `BEGIN IMMEDIATE` and `BEGIN EXCLUSIVE`. Reads never call the hook,
nor do already encrypted databases, temporary or in-memory databases, or
read-only connections. Once the hook is installed, the only cost for other
statements is a scan of the statement's opcodes when it starts.

**IDLE.** The hook gets the flag `SQLITE3MC_HOOK_IDLE` when no other statement
of the connection is running and no b-tree of the connection has a transaction
open. Only then may it call `sqlite3_key_v2`/`sqlite3_rekey_v2` or execute SQL
on the connection.

**A deferred BEGIN counts as idle.** A `BEGIN` (or `SAVEPOINT`) that has not
touched a database yet leaves the connection in the same state as no BEGIN at
all. For the duration of the call, the autocommit flag is therefore set to 1,
and restored afterwards. Without this, `sqlite3_rekey_v2` and VACUUM refuse to
run ("cannot VACUUM from within a transaction"). Python's `sqlite3` module puts
a `BEGIN` before every INSERT, UPDATE or DELETE by default, so its writes could
otherwise never be encrypted.

**After a rekey.** The rekey changes the schema cookie (VACUUM), so the
statement is prepared again automatically, as after any schema change. The
exception is a statement from the legacy `sqlite3_prepare()`: its
`sqlite3_step` returns `SQLITE_ERROR`, and `sqlite3_reset` then returns
`SQLITE_SCHEMA`. This is the legacy interface's usual behaviour after a schema
change. The program has to retry, as it must after any schema change.

**Errors.** If the hook returns an error, `sqlite3_step` returns it without
executing the statement. `sqlite3_reset`, `sqlite3_finalize` and so
`sqlite3_exec` report it as well.

**The patch.** The call is one edit to `sqlite3_step()` in SQLite. On this
branch it was one new sed stage in `scripts/patchsqlite3.sh`
(`before-step-call`), plus its prototype. On the `combined` branch, where the
pager-hooks branch keeps all edits to SQLite as one unified diff, it is the
hunk W1 of `scripts/patchsqlite3.patch` (`docs/pager-hooks.md`, section 3),
and the prototype of `sqlite3mcBeforeStep` is in `src/sqlite3mc_hooks.h`.
`src/sqlite3patched.c` was regenerated with it.

### 3.3 Why hooks, and why these two

- **Without hooks**, a wrapper would have to interpose `sqlite3_open*`,
  `sqlite3_step` and `sqlite3_exec` at the symbol level and would still miss
  `ATTACH`, which is SQL. With the key hook, every path that attaches a
  database file goes through one point that already handles URI keys.
- **Encryption must happen before the write, and outside any transaction**,
  because a rekey cannot run inside one. The start of a write statement is the
  last moment when this is still possible. Encrypting inside the program's own
  write transaction would be the alternative. That would need the codec to
  switch ciphers within a pager transaction and to undo the switch on
  rollback, which is exactly the kind of code where the review found RH, BK and
  HJ. And for every cipher with a non-zero reserve it would need a VACUUM
  inside the program's transaction, which is impossible.
- **The maintainer may want the hooks without the wrapper.** Examples: a
  password manager integration, an application server that supplies keys per
  tenant file, or a policy that refuses plaintext writes. `test/hooktest.c`
  checks the documented behaviour; it passes under ASan/UBSan.

---

## 4. Getting into the program: per platform

### 4.1 Linux and the BSDs: `LD_PRELOAD` of a library with the soname `libsqlite3.so.0`

The launcher sets `LD_PRELOAD=<libdir>/libsqlite3.so.0` and `exec`s the
program. The drop-in library has the same soname as the system library.

- **Programs linked against `libsqlite3.so.0`.** The dynamic loader sees that
  an object with the soname `libsqlite3.so.0` is already loaded (the
  preloaded one) and does not load the system library at all.
- **Interpreters that load SQLite later** (Python's `_sqlite3`, Perl's
  `DBD::SQLite`, PHP's `sqlite3`/`pdo_sqlite`, Ruby's `sqlite3` gem, Tcl's
  `libsqlite3-tcl`). Their extension modules have `DT_NEEDED libsqlite3.so.0`,
  which also resolves to the preloaded object.
- **`dlopen("libsqlite3.so.0")` by soname** returns the preloaded object.
- **`dlopen` by full path of the system file** loads a second SQLite.
  The program's symbol references still bind to the preloaded library, because
  preloaded objects come first in the global lookup scope. The system copy
  then sits unused, unless the program calls it through `dlsym(handle, ...)`
  on that handle. Not observed with the programs tested.
- **A private library directory with `LD_LIBRARY_PATH`** was the alternative.
  It was rejected: `DT_RPATH` beats it, and it does not cover `dlopen` by
  path.

**Symbol versioning.** The system libraries checked (Debian 12, Debian sid,
Ubuntu 26.04) define no symbol versions; their only version references are
glibc's. The drop-in library defines none either. If a distribution did
version its SQLite symbols, the program's versioned references would still
bind: glibc's loader accepts an unversioned definition when the defining object
has no version information. This was not tested, because no such distribution
was found.

**ABI.** `make check-abi` compares the exported API symbols with the system
library (`sqlite3*_` names). Debian and Ubuntu also export SQLite's internal
functions (`sqlite3BtreeOpen`, ...); those are not API and are not compared.
Against Ubuntu 26.04's 3.46.1 the result is "all 336 API symbols exported" (the
drop-in has 379, including `sqlite3mc_*`). The amalgamation's version is 3.54.1.

**A program that needs a newer SQLite than ours.** SQLite never removes API
functions, so a program built for an older or equal version finds all its
symbols. A program linked against a newer system SQLite may reference a
function that 3.54.1 lacks:
- with lazy binding (the default), the call fails at run time ("symbol lookup
  error"), which kills the program;
- with `-z now` / `BIND_NOW` (common for hardened distribution packages), the
  program fails at start.

`make check-abi` on the target system shows such missing symbols. The remedy is
to rebuild the drop-in library from a newer sqlite3mc release. The launcher does
not try to detect this per program.

### 4.2 macOS: `DYLD_LIBRARY_PATH` and `DYLD_INSERT_LIBRARIES`

The launcher sets:
- `DYLD_LIBRARY_PATH=<libdir>`, which replaces libraries by their leaf name:
  `libsqlite3.dylib` for `/usr/lib/libsqlite3.dylib`, and the symlink
  `libsqlite3.0.dylib` for Homebrew's and MacPorts' `libsqlite3.0.dylib`;
- `DYLD_INSERT_LIBRARIES=<libdir>/libsqlite3.dylib`.

Programs bind their imports to a specific library (two-level namespace), so
inserting a library alone would not redirect anything; the leaf-name
substitution is what does it.

What macOS blocks:
- **System Integrity Protection.** dyld removes all `DYLD_*` variables for
  protected binaries: everything in `/usr/bin`, `/bin`, `/sbin`, `/usr/libexec`
  and `/System`, including Apple's `/usr/bin/sqlite3` and `/usr/bin/python3`.
  The variables are also lost when a protected program, such as `/bin/sh`
  running a script, starts another program. The launcher warns for SIP paths.
- **The hardened runtime.** Since 2019 all notarized apps use it. Without the
  entitlement `com.apple.security.cs.allow-dyld-environment-variables`, dyld
  ignores the `DYLD_*` variables. Library validation would also refuse a
  library that is not signed by Apple or by the app's team. The launcher reads
  the code signature flags with `codesign` and warns.
- **The dyld shared cache.** On macOS 11 and later, `/usr/lib/libsqlite3.dylib`
  exists only in the shared cache. Whether `DYLD_LIBRARY_PATH` still overrides
  a library in the cache for an unprotected program is **not verified**. The
  realistic targets are Homebrew/MacPorts programs, which link an on-disk
  `libsqlite3.0.dylib`.
- **The source id of the sqlite3 shell** (section 10) cannot be read from the
  shared cache. `--sourceid-compat` then does nothing.

The prompts on macOS use `osascript` (`display dialog ... with hidden answer`).
The text is passed as an argument, never spliced into the script. The terminal
prompt is the same code as on Linux. For locked memory, macOS has `mlock` but
no `MADV_DONTDUMP`.

**What ran on a Mac** (macOS 27.2.1, arm64, Apple clang 21; December 2026,
on the state of the branch before the fixes listed below):
- `make OS=Darwin` builds without a warning in `mcrun.c` and `mcrun_unix.c`
  (`-Wall -Wextra`).
- `/usr/bin/python3` is refused with the SIP warning.
- Homebrew's `python3.14` (its `_sqlite3` links Homebrew's
  `libsqlite3.0.dylib`): the database was encrypted with chacha20 on the
  first write (`file` says "data"), reopened through the wrapper with the
  password, and the same Python without the wrapper gets "file is not a
  database". So the leaf-name replacement of an on-disk library works.
- The python.org Python 3.10 (`/Library/Frameworks/Python.framework`): its
  binary has the hardened runtime *with* the entitlement
  `allow-dyld-environment-variables`, so the launcher let it run, correctly;
  but its `_sqlite3` module has SQLite built in (`otool -L` lists only
  libSystem). The database stayed plaintext, the exit status was 0, and the
  only message was "does not link libsqlite3 itself; fine if it loads it at
  run time". Since then the launcher checks Python's `_sqlite3` module before
  the start, and the library reports at exit a program that used its own
  SQLite instead (section 4.4); with `--encrypt=always` such programs are
  not started, or exit with status 125.
- `run-tests.py` and `macos-bundle-test.sh` could not test anything there:
  they set `LD_PRELOAD` and used `libsqlite3.so.0`.

Later runs on the same Mac, with the fixes:
- `run-tests.py` with Homebrew's Python: 95 passed, 0 failed (the one Linux-only
  check is skipped); with the python.org Python it stops with SKIP (77).
  `/usr/bin/python3` does not skip on a Mac with Xcode: it is a shim that
  execs Xcode's `python3`, which SIP does not protect, so the tests run.
- The exit check (`mcOsFindOtherSqlite` with `_dyld_image_count` and
  `getsegmentdata`) compiles without warnings and works: the python.org
  Python gets the warning before the start and at exit, `--check` names its
  `_sqlite3` module, and `--encrypt=always` does not start it.
- A program built on the Mac that links `/usr/lib/libsqlite3.dylib` (a
  library that exists only in the shared cache) is wrapped: it asked for the
  password and opened its encrypted database. So the shared cache does not
  stop the replacement for an unprotected program.
- CMake with system crypto (Homebrew's OpenSSL and argon2,
  `docs/external-crypto.md`) and with the bundled crypto: 18 of 18 tests each.
- Not run: the Homebrew formula.

### 4.3 Windows: a launcher that loads `sqlite3.dll` into the suspended program

Windows has no preload variable. Programs usually ship their own `sqlite3.dll`
next to the `.exe`, which is first in the DLL search order. `sqlite3mc-run.exe`
therefore does the following:
1. Starts the program with `CREATE_SUSPENDED`.
2. Writes the full path of the SQLite3 Multiple Ciphers `sqlite3.dll` (the one
   next to the launcher) into the program's memory.
3. Runs `LoadLibraryW` in it with `CreateRemoteThread`. The first thread of a
   new process initializes it, so the loader first resolves the program's
   static imports, then loads our DLL.
4. The DLL's `DllMain` walks all loaded modules (`K32EnumProcessModules`). It
   points every import-table entry that names a function of a module called
   `sqlite3.dll` at the function of the same name in itself
   (`mcPatchImports`).
5. The launcher resumes the main thread and waits for the program. It returns
   the program's exit code.

Modules that load `sqlite3.dll` by name later, such as interpreter modules,
get our DLL: a DLL with that module name is already loaded, and the loader
uses it.

**Not covered:**
- delay-load imports;
- imports by ordinal (the SQLite DLLs export by name);
- a program that loads its own copy by full path and calls it through
  `GetProcAddress`;
- 32-bit programs with the 64-bit launcher (detected, with an error message;
  build a 32-bit launcher and DLL with `MINGW_CC=i686-w64-mingw32-gcc`);
- child processes, which are not wrapped.

Security products may flag the `CreateRemoteThread` + `LoadLibrary` pattern,
since malware uses the same technique. Tested only under wine 10.0
(section 12).

### 4.4 Which programs work, and how the launcher tells

| kind of program | works? | why |
|---|---|---|
| dynamically linked against the system SQLite: distribution builds of Python, Perl, PHP, Ruby, Tcl, many GTK/KDE programs, Debian 12's `sqlite3` | yes | see 4.1 |
| statically linked SQLite: Firefox (bundles its own), Chrome/Chromium and Electron apps, Debian sid's `sqlite3` CLI, Go programs with `mattn/go-sqlite3` (cgo, static), Android tools, most Windows programs that compile SQLite in | **no** | their SQLite is not the shared library |
| SQLite in a private shared library under another name (`libmozsqlite3.so`, `SQLite.Interop.dll` of System.Data.SQLite) | no (not tested) | different soname or DLL name |
| setuid/setgid programs | no | the dynamic loader ignores `LD_PRELOAD` |
| SIP-protected or hardened-runtime programs on macOS | no | see 4.2 |
| programs that call `sqlite3_key` themselves (SQLCipher-aware) | works, but the user may be asked once for nothing | see 10 |

Before starting the program, the launcher checks it (`--check` does only this):
- setuid or setgid: warns;
- on macOS, a SIP path or the hardened runtime: warns;
- does the program link `libsqlite3`? If not, and the binary contains the
  string `SQLite format 3`, it has its own SQLite: warns. For example:
  `sqlite3mc-run: /usr/bin/sqlite3 contains its own copy of SQLite (statically
  linked); databases it opens with that copy are NOT encrypted`.
- for scripts, the interpreter of the `#!` line is checked as well;
- for Python (a program or interpreter named `python`, `python3`,
  `python3.12`, ...), the module `_sqlite3`, which `import sqlite3` loads
  later: the launcher asks the interpreter where it is (`python3 -I -S -c`
  with `importlib.util.find_spec`, which does not import it) and checks that
  file the same way. The python.org installers for macOS build `_sqlite3`
  with SQLite inside; on the Mac, such a Python ran through the wrapper, wrote
  its database unencrypted, and nothing said so.

The check is a heuristic. It misses SQLite inside other libraries the program
loads, such as Firefox's `libxul.so`, and the "contains `SQLite format 3`"
test can give false positives (a program that only mentions the string).
With `--encrypt=ask` or `never` it only warns (a dialog asks "Run anyway?"
when there is no terminal). With `--encrypt=always`, which promises that
nothing is written unencrypted, the launcher does not start the program
(exit status 1).

**The check at exit.** What the launcher can't see, the library reports when
the program exits. The library is loaded into the program (preloaded, or
inserted on macOS) even when the program never calls it. At `exit()` it
knows whether the program made a single SQLite call into it. If not, it
searches the files loaded in the process for another copy of SQLite (the
same `SQLite format 3` constant, in the read-only data of each loaded
object: `dl_iterate_phdr` on Linux and the BSDs, the `__TEXT` segment of each
dyld image on macOS):

| our library used? | another SQLite loaded? | result |
|---|---|---|
| yes | (not searched) | nothing; the hooks saw every database |
| no | yes | a warning, also without `-v`: `sqlite3mc-run: python3 (process 4711) did not use SQLite3 Multiple Ciphers: it has its own copy of SQLite in /path/_sqlite3.so. Databases it opened with that copy are NOT encrypted.` In a dialog and the log file when there is no terminal. With `--encrypt=always`, the exit status becomes **125** (as `env`, `nice` and `timeout` use it for "the wrapper failed") |
| no | no | the program opened no database, which is fine: no warning. With `-v`, the program started by the launcher (not every program it starts) says `opened no database` |

Why this condition: a warning for "the library was never used" alone would
fire for every program that legitimately opens no database (a script, a
`--help`, every child process of a wrapped shell or `make`). A warning for
"another copy is loaded" alone would fire for programs that use our library
and merely carry an unused SQLite. Both together mean that the program's
databases went past the wrapper.

Limits: the check runs at `exit()` and not when the process is killed by a
signal or ends with `_exit()`, and a program may close standard error before
(coreutils programs do; the dialog and log file still work then). The
exit status can only be replaced, so with `--encrypt=always` the data was
already written unencrypted when the 125 comes; the launcher's check before
the start catches the common cases before anything is written. A program
that uses our library and also another copy is not reported. Static
executables without a dynamic loader don't load the library at all; only the
launcher's check covers them. On macOS, libraries in `/usr/lib` and
`/System` are not searched: Apple's frameworks load Apple's libsqlite3 into
many programs that never open a database. The search reads the read-only
data of every loaded file, about 2 ms at the exit of a Python that loaded
`ssl` and 11 ms for `clang` (libLLVM), measured on Linux; it is done only
when our library was not used. Not done on Windows (section 13).

---

## 5. Opening an encrypted database: format detection

The key hook (`mcKeyHook`) runs when the program opens or attaches a database
file without a key.

1. **Read the first 100 bytes.**
   - The plaintext SQLite header → return `SQLITE_OK` (plaintext).
   - Empty or missing file → `SQLITE_NOTFOUND` (a new database).
   - Size not a multiple of 512 → `SQLITE_NOTFOUND`; SQLite reports "file is
     not a database" as usual.
2. **Recover an interrupted encryption.** If a hot rollback journal exists
   whose records SQLite rolls back as stored (see "Hot journal" below), open a
   probe connection without key; SQLite plays the journal back. If the
   database is plaintext afterwards, it was an interrupted
   encrypt-on-first-write; a message says so.
3. **A known file.** If the file (by identity, section 7) was opened before
   in this process, the remembered password and format are applied without
   probing.
4. **Passwords entered for other files** in this process are tried silently
   (at most 4). One password is often used for several files.
5. **Ask the user.** Each candidate format is probed on a separate read-only
   connection: `sqlite3mc_config` and `sqlite3mc_config_cipher` select the
   format, then `sqlite3_key_v2`, then `SELECT count(*) FROM sqlite_schema`.
   The first format that reads the schema wins, and the program's connection is
   configured the same way and keyed. A wrong password is asked again,
   explaining why ("Wrong password, or a format that can't be detected"), up to
   3 times.

**Header heuristics.** In the SQLite3 Multiple Ciphers format (non-legacy),
page 1 keeps bytes 16..23 of the SQLite header in plaintext: page size, format
versions, the number of reserved bytes per page, and the payload fractions
64/32/32. The number of reserved bytes depends on the cipher (nonce/IV plus
tag/HMAC). The legacy formats encrypt everything after the salt.

| header | reserved | formats tried, in this order |
|---|---|---|
| plaintext fields | 0 | aes256cbc, aes128cbc |
| | 28 | aes256gcm (AES-GCM-SIV): preset 1 argon2id, preset 1 PBKDF2, preset 2 (both KDFs), preset 3 PBKDF2, preset 3 argon2id |
| | 40 | aes256gcm with XAES-256-GCM, same presets |
| | 32 | chacha20, ascon128 |
| | 48 | aegis-128l, aegis-128x2, aegis-128x4 |
| | 64 | aegis-256 (default), aegis-256x2, aegis-256x4 |
| | 80 | sqlcipher (current SQLCipher parameters, sqlite3mc format) |
| | other | all of the above |
| no plaintext fields (legacy) | | sqlcipher legacy=4 (SQLCipher 4), legacy=3, chacha20 legacy=1 (sqleet), aes256cbc legacy=1 and aes128cbc legacy=1 (wxSQLite3), rc4 (System.Data.SQLite), sqlcipher legacy=2, legacy=1 |

`SQLITE3MC_RUN_TRY` specs are tried before the table.

**Cost.** Every probe runs the key derivation of its format. Measured times
(process start to exit, Python opening the file, askpass answering at once;
`run-tests.py`):

| format | time to open |
|---|---|
| aes128cbc, aes256cbc | 0.06 s |
| aegis, aes256gcm (argon2id, 19 MiB), ascon128 | 0.14–0.22 s |
| chacha20 | 0.21 s |
| legacy formats (wxSQLite3, sqleet, rc4, SQLCipher 1–3) | 0.30–0.37 s |
| sqlcipher (256 000 × PBKDF2-SHA512), aes256gcm with PBKDF2 | 0.50–0.56 s |
| one **wrong** password, legacy header (all 8 legacy formats) | 0.8 s |
| one **wrong** password, 28-byte header (all 6 aes256gcm variants, preset 3 uses 256 MiB argon2id) | 2.5 s |

With a wrong password, every candidate of the header's group is tried, hence
the 2.5 s worst case. The expensive formats come last in their group, so the
common case (default parameters, right password) pays for one derivation,
sometimes two.

**What can't be detected.** For these, `--try=SPEC` is needed:
- non-default KDF parameters: `kdf_iter`, argon2 `tcost`/`mcost`/`pcost` other
  than the presets, `fast_kdf_iter`;
- SQLCipher variants with non-default `hmac_algorithm`, `kdf_algorithm`,
  `hmac_pgno` or `hmac_salt_mask` (SQLCipher 4 and 3 defaults are covered);
- legacy formats with a page size other than the legacy default
  (`legacy_page_size`);
- `plaintext_header_size > 0`: the salt is not in the file and has to be
  supplied with `cipher_salt`;
- databases keyed with raw key bytes rather than a passphrase (`hexkey`,
  SQLCipher's `x'...'` raw keys);
- databases whose key no user knows, because the program generates and stores
  it.

**Hot journal of an encrypted database.** A read-only connection can't read a
database with a hot journal. SQLite3 Multiple Ciphers encrypts pages in the
pager (`docs/pager-hooks.md`): a journal record holds the page as stored in
the database file, its checksum covers the stored bytes, and the rollback
writes it back as stored. Such a journal is rolled back correctly with any key
or none. A hot journal left by a version **before the pager hooks** is
different: its checksums cover the plaintext, and a connection without the
right key and format takes the first record for the end of the journal,
deletes the journal, and leaves the database half-updated (the VFS of those
versions refused such a playback; the pager hooks don't). So `mcJournalState`
reads the journal header and checks the checksums of the first 8 records
against their stored bytes:

- they match (or there is no complete record): a journal of this version, or
  of a plaintext database. Probes open the database read-write and SQLite
  rolls the journal back, correctly whatever key the probe uses;
- a checksum does not match: a journal of an older version (or a torn
  record). The probes then open the database file alone, read-only with the
  URI parameter `immutable=1`: SQLite neither locks the file nor looks at the
  journal. The key is checked against the pages as they are in the file. Once
  a format reads the schema, the program's connection is keyed with it and
  rolls the journal back, with the right key. A page that the crash left torn
  can make every probe fail; the database and its journal are then left
  untouched, and the open fails with "wrong password".

`run-tests.py` checks both kinds, with a wrong password typed first.

---

## 6. Asking the user

### Linux, BSD and macOS (`--ui=auto`)

The first method that applies is used:
1. the `SQLITE3MC_ASKPASS` program, if set;
2. the terminal (`/dev/tty`), if stdin, stdout or stderr is a terminal. Echo is
   off. As with `getpass` and `readpassphrase`, switching echo off discards
   anything typed before the prompt appeared (TCSAFLUSH). If SIGINT, SIGTERM,
   SIGHUP or SIGQUIT arrives during the prompt, the terminal settings are
   restored, then the program's own handler runs;
3. a GUI dialog, if `DISPLAY` or `WAYLAND_DISPLAY` is set (always on macOS):
   - kdialog in a KDE session, otherwise zenity, kdialog, or a GUI pinentry
     (`pinentry-gnome3`, `-qt`, `-gtk-2`, `-gtk`). pinentry is driven through
     its Assuan protocol, with `SETREPEAT` for new passwords;
   - `osascript` on macOS;
4. the terminal of the process, if it has one but no standard stream is
   connected to it;
5. otherwise: no UI (see below).

`--ui=tty|gui|askpass|none` forces one method.

On macOS `osascript` is always found, also in an ssh session without a GUI
session; there it fails, and that counts as "cancelled", not as "no UI".
The osascript dialogs were used on a Mac in a GUI session (section 1.3).

An askpass program answers the encrypt question (`SQLITE3MC_ASKPASS_KIND=choice`)
with `encrypt`, `later` or `never` (section 1.2). Other answers count as "not
now", with a warning: on the Mac, an askpass program that printed a password
for every question left the database unencrypted without any message.

### Windows

1. the askpass program;
2. the console (`CONIN$`, echo off), if the process has one;
3. a dialog box with one password field (two for a new password), built in
   memory. The encrypt question is a Yes / No / Cancel message box: Yes
   encrypts now, No means never, Cancel means not now.
4. A process without a visible window station (a service) has no UI.

`CredUIPromptForWindowsCredentials` was considered. A dialog of our own was
chosen because it needs no extra DLL, can show the database path in full, and
runs under wine, so it could be tested.

### What the user sees

- **Every prompt names the database file and the requesting program and PID.**
  A password prompt that appears from nowhere would otherwise train users to
  type passwords into anything.
- **New password:** entered twice. If the two differ, it is asked again. An
  empty password does not encrypt.
- **Cancel:**
  - for an encrypted database: the open fails with `SQLITE_NOTADB` and the
    message `sqlite3mc-run: password entry for '<file>' cancelled`. The program
    sees what it would have seen without the wrapper, "file is not a
    database", with a better message;
  - for the encrypt question: cancel means "not now". The write goes ahead
    unencrypted.
- **Wrong password:** asked again with a note, up to `--tries` times. Then the
  open fails with `SQLITE_NOTADB`: `wrong password for '<file>' (3 attempts),
  or a format that can't be detected (see SQLITE3MC_RUN_TRY)`.
- **No UI at all** (a daemon: no terminal, no display, no askpass; or
  `--ui=none`): fail safe.
  - An encrypted database can't be opened: "is encrypted, but there is no way
    to ask for the password".
  - A plaintext database stays plaintext, and the write goes ahead with a
    warning on stderr. With `--encrypt=always` the write fails instead
    (`SQLITE_AUTH`), so nothing new is written in plaintext.
- **The prompt mutex.** Prompts are serialized per process. Two threads that
  open the same file ask once: the second one finds the password stored.

---

## 7. Remembering passwords

- **Per process, in locked memory.** Passwords live in one block from
  `mmap` + `mlock` (`VirtualAlloc` + `VirtualLock` on Windows).
  - The block is excluded from core dumps where the OS allows it: Linux
    `MADV_DONTDUMP`, FreeBSD/DragonFly `MADV_NOCORE`; on Windows,
    `WerRegisterExcludedMemoryBlock` excludes it from Windows Error Reporting
    dumps (Windows 10 1709+).
  - It is zeroed at exit (`atexit`), as is every temporary password buffer
    (it is allocated the same way and zeroed after use).
  - If `mlock` fails because of `RLIMIT_MEMLOCK`, the passwords are still
    zeroed, but they could be swapped out.
- **By file identity:** (st_dev, st_ino), or on Windows (volume serial number,
  file index). Another path to the same file (a symlink, a hard link, `..`) is
  the same entry; a replaced file is a new one.
- **The table of files is not secret.** It holds the identity, the index of
  the password, the detected format (a spec such as `sqlcipher:legacy=4`) and
  the answer to the encrypt question.
- **Up to 32 different passwords** per process. After that, a warning, and
  passwords beyond the limit are asked again each time.
- **No agent, no sharing between processes.** An agent (like `ssh-agent`) that
  child processes and later runs could ask would need:
  - a socket, and a way to authenticate the processes that use it (a process
    of the same user that is not wrapped must not be able to fetch passwords);
  - a lifetime policy (how long, which programs);
  - a second password store, outside the process, with its own attack surface.

  For a program that the user starts and quits, per process is the safer
  default. The user sees one prompt per program run. A child process wrapped
  through `LD_PRELOAD` inheritance asks for itself (`--no-children` turns the
  wrapping off for children). The optional OS keyrings (libsecret, Keychain,
  Credential Manager) were not implemented; see section 13.
- **The derived keys.** Apart from the password, SQLite3 Multiple Ciphers keeps
  the keys derived from it in its codec for as long as the database is open
  (ordinary heap). The password store does not change that.

---

## 8. Encrypting on the first write

The plaintext write hook (`mcWriteHook`) runs before the first statement that
would write to a plaintext database file.

1. **Fast path.** If the encrypt question was answered for this file in this
   process ("not now", "never", or already encrypted), the hook returns at
   once. The only cost is one `stat` per write statement.
2. **Policy:**
   - `--encrypt=never`;
   - files below an excluded directory (system directories by default; never
     encrypt databases the system or other users need);
   - not below `--include`;
   - a "never" line for the canonical path in the decisions file.

   Each of these leaves the file alone for the rest of the process.
3. **Not idle.** If another statement is running, or the transaction has
   already read, the encryption is **postponed**. The write goes ahead in
   plaintext, and the next write statement on an idle connection tries again.
   With `--encrypt=always` the write fails instead. Programs that keep a read
   cursor open all the time are therefore never encrypted (unless
   `--encrypt=always`); section 10 has more on this.
4. **The question:** encrypt now / not now / never. "Never" is appended to the
   decisions file as `never <canonical path>`.
5. **New password,** twice.
6. **`mcEncryptDatabase`**, on the program's own connection, with the hook's
   IDLE guarantee:
   1. Read `journal_mode`, `locking_mode` and `synchronous` of the schema.
   2. WAL: switch to `journal_mode=DELETE`. If another connection (another
      process) uses the database, this fails, and the encryption is
      postponed, not failed. `journal_mode` OFF or MEMORY becomes DELETE,
      because a rekey without a journal could not be rolled back after a crash.
   3. `PRAGMA locking_mode=EXCLUSIVE`, `BEGIN IMMEDIATE`, `COMMIT`. This takes
      the write lock and **keeps it after COMMIT**. Taking it plays back any
      hot journal *before* a key exists. While it is held, no other process can
      start a write. This was written against finding **RH** of the formal
      review: another process crashes mid-write and leaves a hot journal that
      the rekey's write transaction plays back with the new key. With page
      encryption in the pager (`docs/pager-hooks.md`) a hot journal is written
      back as stored, whatever the key, so RH can't happen any more. The step
      is kept: it costs nothing.
   4. `synchronous=FULL` if it was lower.
   5. With `--backup`: `VACUUM schema INTO '<file>.sqlite3mc-backup'`, a
      plaintext copy, deliberately. It fails, and so does the encryption, if
      the file already exists.
   6. Select the cipher (`--cipher`, default chacha20), then:
      - an empty database (`page_count = 0`, a new file): `sqlite3_key_v2`;
      - otherwise `sqlite3_rekey_v2`. Its rewrite runs in one write
        transaction; if the reserve changes, which it does for every
        authenticated cipher, that is a VACUUM.
   7. Restore `synchronous`, return to `locking_mode=NORMAL` (released by the
      next read), and restore `journal_mode` (WAL, OFF, MEMORY).
7. **Success:** the password is stored for the file. **Failure:** a warning;
   the database stays plaintext (the rekey is atomic). With `--encrypt=always`
   the write fails with the error.

**Data safety.**
- **Crash.** The database is rewritten under a rollback journal of plaintext
  records. A crash at any point leaves either the plaintext database (the hot
  journal is played back at the next open, without key; step 2 of section 5),
  or the encrypted database. `crash-test.py` checks this (section 12).
- **No half-encrypted database.** This was not seen in 300 crashes.
- **`--backup`** trades secrecy for a second safety net. It is off by
  default, because a plaintext copy defeats the purpose of the encryption.
- **WAL after a crash.** A crash between leaving WAL mode and restoring it
  leaves the database in rollback-journal mode. The data are safe, but the
  persistent WAL setting is lost until the program sets it again. Most
  programs that use WAL set it at every open.

---

## 9. Security model and limits

**What it protects:** database files at rest, against someone who gets the
file (a stolen disk or laptop, backups, synced folders, a copy taken by another
user) but not the running process or its memory. The protection is that of the
chosen cipher and KDF (chacha20 + Poly1305, PBKDF2-SHA256 with 64 007
iterations, by default). A weak password stays weak: the user picks it, and no
strength check is enforced.

**What it does not protect:**

1. **The running process.** The password (locked store) and the derived keys
   (SQLite heap) are in the program's memory while it runs. Anyone who can read
   that memory can read them: the same user with a debugger or
   `/proc/<pid>/mem` (unless `ptrace_scope` forbids it), root, the kernel, or
   malware in the session. This holds for every in-process encryption.
2. **Swap and hibernation.**
   - `mlock` keeps the password store out of swap, unless `RLIMIT_MEMLOCK`
     prevented the lock.
   - The derived keys, and the SQLite page cache with decrypted pages, are
     ordinary heap and can be swapped. Use encrypted swap.
   - Hibernation writes all of RAM, locked pages included, to disk. Use
     encrypted hibernation (or none).
3. **Core dumps.**
   - The password store is excluded (Linux, FreeBSD).
   - The page cache, the derived keys and the program's own data are not.
   - Disable core dumps (`ulimit -c 0`, systemd-coredump settings) for
     sensitive work. macOS has no exclusion.
4. **What the program does with the data.** Plaintext copies it writes
   elsewhere, its logs, its other files, and the clipboard are untouched.
   SQLite's own temporary files hold decrypted data, and so do statement
   journals and temp databases. SQLite3 Multiple Ciphers keeps them in memory
   (`SQLITE_TEMP_STORE=2`, the default of the amalgamation build).
5. **Plaintext remnants.**
   - Before encryption, the database was plaintext on disk. The rekey
     overwrites the file in place (VACUUM copies back into the same file), but
     the old plaintext may survive elsewhere: the journal and WAL files that
     were deleted, filesystem snapshots (btrfs, ZFS, APFS, Time Machine,
     Volume Shadow Copies), backups, copy-on-write filesystems, SSD
     wear-levelling.
   - Rows written while encryption was postponed ("not now", busy
     connection, no UI) were plaintext on disk until then.
   - Encrypting a database does not make its past secret.
6. **Metadata.** File size, page count and access times are visible. In the
   sqlite3mc format so are page size and reserved bytes, which reveal the
   cipher family. That the file is an encrypted database is obvious.
7. **The prompt.**
   - Any program of the user's session can draw a lookalike dialog. Ours names
     the program and PID, but nothing authenticates it.
   - On X11, other clients can read keystrokes typed into GUI dialogs. Wayland
     isolates clients better; whether the `osascript` dialog with a hidden
     answer turns on macOS secure input was not verified.
   - The terminal prompt reads from `/dev/tty`, with echo off.
   - The askpass program and the GUI helpers get the prompt text as an
     argument, which shows in `ps`. The text holds the path and program name,
     never the password. The password comes back through a pipe.
8. **Environment and decisions file.** The `SQLITE3MC_RUN_*` variables never
   contain secrets. The decisions file lists paths of databases the user chose
   not to encrypt.
9. **The drop-in library itself** must be trusted: whoever can replace it, or
   set `LD_PRELOAD` for the user, gets the passwords. The same holds for any
   library the program loads.
10. **Windows.** The DLL is loaded with the same technique malware uses; it
    has no privilege beyond the program's own. Process memory is readable by
    the same user (`PROCESS_VM_READ`) unless the program runs at a higher
    integrity level.

---

## 10. Known incompatibilities

- **Statically linked SQLite** (section 4.4): not affected; the launcher warns
  when it can tell.
- **The `sqlite3` shell's version check.** The shell exits with "SQLite header
  and source version mismatch" unless `sqlite3_sourceid()` matches the version
  it was compiled for (first 60 characters). The drop-in library therefore
  provides `sqlite3_sourceid` (the amalgamation's own is renamed). It returns
  the system library's source id when `SQLITE3MC_RUN_SOURCEID` is set, and the
  launcher sets that variable for programs named `sqlite3` (or with
  `--sourceid-compat`) by reading it from the system library. Only that string
  changes: `sqlite3_libversion()` and `sqlite_version()` report the true version.
  Found with Debian 12's sqlite3 3.40.1, which works with this.
- **Programs built for a newer SQLite** than the amalgamation: section 4.1.
- **Programs that manage keys themselves** (SQLCipher-aware programs calling
  `sqlite3_key` or `PRAGMA key` after open): the key hook asks at open,
  *before* the program's own `sqlite3_key`. The user may be asked for a
  password the program then supplies itself; the program's key wins, because
  `sqlite3_key_v2` replaces the codec. Such programs don't need the wrapper.
- **Statements prepared with the legacy `sqlite3_prepare()`** get an error
  after encrypt-on-first-write (section 3.2). Modern bindings use
  `sqlite3_prepare_v2/v3`.
- **Programs that keep a statement running all the time**, or that read first
  and write later in long transactions, are encrypted only at the first idle
  write. Until then they write plaintext, or fail with `--encrypt=always`.
- **WAL databases used by several processes at once** can't leave WAL mode for
  the rekey, so the encryption is postponed until the program writes while
  alone.
- **A program that opens one database from several processes at once**
  (shared WAL) asks in each process.
- **Different behaviour from the system build.** Compile-time defaults are
  those of the amalgamation plus `FEATURE_FLAGS`, not the distribution's. For
  example, Debian builds with `SQLITE_DEFAULT_RECURSIVE_TRIGGERS`,
  `SQLITE_ENABLE_UPDATE_DELETE_LIMIT` (which the amalgamation can't support)
  and `SQLITE_MAX_SCHEMA_RETRY=25`. Programs that depend on such
  distribution-specific defaults may behave differently. `FEATURE_FLAGS` can
  be adjusted.
- **A custom VFS.** Format detection probes through the default VFS. A program
  that opens its databases through a VFS of its own, without encryption
  support, is not affected at all (the hooks are not called for it).
- **OpenBSD** names its libraries `libsqlite3.so.<major>.<minor>`. A preloaded
  library with the soname `libsqlite3.so.0` then does not replace it by soname;
  symbol interposition would still apply, but two SQLites would be loaded.
  Not tested.
- **Tested only under wine (Windows), on one Mac (macOS 27 arm64), not at all
  on NetBSD, OpenBSD and DragonFly:** section 11.

---

## 11. Platform support matrix

| platform | injection | prompts | password store | status |
|---|---|---|---|---|
| Linux x86-64 (Ubuntu 26.04 host; Debian 12 and sid in podman) | LD_PRELOAD, soname `libsqlite3.so.0` | tty, askpass, zenity, kdialog, pinentry-gnome3 | mlock + MADV_DONTDUMP | **tested**: sections 12.1–12.6 |
| Linux, other architectures | same | same | same | written, not run (the amalgamation itself is tested on 7 architectures) |
| FreeBSD 14.5 (KVM VM, clang 21) | LD_PRELOAD | tty, askpass (GUI helpers not run there) | mlock + MADV_NOCORE | **tested** with `bsd-test.sh` (12.8) |
| NetBSD, DragonFly | LD_PRELOAD | tty, askpass, zenity/kdialog/pinentry | mlock (+ MADV_NOCORE on DragonFly) | written, not tested |
| OpenBSD | LD_PRELOAD (soname differs, see 10) | as above | mlock | written, not tested |
| macOS 27 arm64 | DYLD_LIBRARY_PATH + DYLD_INSERT_LIBRARIES | tty, askpass, osascript | mlock | **tested**: `run-tests.py` 95 passed with Homebrew's Python, the exit check, osascript dialogs in a GUI session (4.2, 1.3); SIP and hardened runtime block most programs |
| Windows x64 | suspended start + remote LoadLibrary + import patching | console, askpass, dialog box | VirtualLock + WER exclusion | **tested under wine 10.0** only (12.7) |
| Windows x86 | same, with a 32-bit build | same | same | written; build with `MINGW_CC=i686-w64-mingw32-gcc` |
| Linux/BSD desktop (`sqlite3mc-run-gui`, menu entry) | — | zenity, kdialog, yad | — | **tested** with zenity and kdialog under Xvfb (12.9); yad written only |
| Windows GUI launcher (`sqlite3mc-runw.exe`) | as Windows x64 | dialog box, message boxes | — | **tested under wine 10.0** only (12.7) |
| macOS app (`SQLite3MC Run.app`) | as macOS | osascript | — | **tested on a Mac**: `macos-bundle-test.sh` 21 passed, drop, launcher, dialogs, Gatekeeper (1.3) |

"Tested" means the test scripts of section 12 ran there; nothing was tested
on real Windows; on a Mac the test scripts ran and the GUI was used by hand (sections 1.3 and 4.2).

---

## 12. Tests

All test scripts are in `sqlite3mc-run/test/`. Run them from a build
directory on a tmpfs.

### 12.1 The hooks: `test/hooktest.c`

38 checks of the documented behaviour of both hooks (section 3). It is in
`Makefile.am` and the CI workflow. **Result: 38 passed, 0 failed, under
ASan+UBSan.**

### 12.2 Unchanged Python: `run-tests.py BUILDDIR WORKDIR`

90 checks with `python3` and its `sqlite3` module from the distribution:

| area | checks |
|---|---|
| format detection | 17 formats: chacha20 (+ sqleet legacy), sqlcipher (sqlite3mc format, SQLCipher 4, 3, 1), aes128cbc, aes256cbc (+ wxSQLite3 legacy for both), rc4, ascon128, aegis-256, aegis-128l, aes256gcm with argon2id, PBKDF2 and XAES; each opened with one prompt |
| prompts | asked once per file for repeated opens; a second file with the same password not asked; wrong password asked again, then failure after 3; cancel; askpass answers to the encrypt question (short forms; a password as answer: "not now" with a warning that does not show it) |
| encrypt on first write | rollback journal (Python's implicit BEGIN), WAL (still WAL afterwards), a new database, a new WAL database; not now (one question per process); never (decisions file, not asked next time); password mismatch; exclude/include/never policy; `--encrypt=always` (no question, cancel refuses the write) |
| connection states | busy connection (a SELECT running): postponed, then encrypted at the next idle write; ATTACH of an encrypted database |
| no UI | encrypted: open refused with a reason; plaintext: write done with a warning; with `--encrypt=always`: write refused |
| terminal | the prompt on a pty: echo off, names the file |
| launcher | a statically linked SQLite program: warning, `--check` exits 1; child processes wrapped, `--no-children` (children unwrapped, the program itself still wrapped) |
| own SQLite (section 4.4) | built from plain `src/sqlite3.c`: a shared library with SQLite inside loaded by Python through ctypes (what python.org's `_sqlite3` is): plaintext, warning at exit naming the file (also without `-v`), exit status 125 with `--encrypt=always`; a program linked with SQLite: warned before and at exit, not started with `--encrypt=always`; a stand-in Python whose `_sqlite3` is that library: `--check` exits 1, not started with `--encrypt=always`; a Python that opens no database and starts a child: no warning, exit 0, "opened no database" once with `-v` |
| no terminal | library and launcher errors land in `messages.log` (no display) |

**Result: 90 passed, 0 failed.** The same suite against the ASan+UBSan build
of the library (`TEST_PRELOAD=libasan.so`): **90 passed, 0 failed, no
sanitizer report.**

On macOS the script preloads with `DYLD_INSERT_LIBRARIES` and
`DYLD_LIBRARY_PATH` and uses `libsqlite3.dylib`, as the launcher does. The
Python that runs it is the one tested, so it must be one that loads SQLite as
a library and accepts `DYLD_*`: Homebrew's `python3`, not `/usr/bin/python3`
(SIP) or the python.org Python (SQLite inside `_sqlite3`). The script checks
that first and stops with `SKIP: <reason>` and exit status 77 otherwise.
osascript is replaced by a stand-in that fails, so no dialog appears. On a
Mac (macOS 27.2.1, arm64) with Homebrew's Python: 95 passed, 0 failed.
`/usr/bin/python3` there is not refused when Xcode is installed: it execs
Xcode's `python3`, which SIP does not protect.

### 12.3 GUI dialogs: `gui-tests.py BUILDDIR WORKDIR`

zenity, kdialog and pinentry-gnome3 (through gcr-prompter in a
`dbus-run-session`) run under Xvfb and are driven by xdotool. The program has
no terminal (new session, stdin `/dev/null`) and no askpass. Each helper is
checked for: password → open; encrypt question + new password → encrypted
with the typed password; Escape → open fails with "cancelled". **Result: 12
passed, 0 failed.**

### 12.4 Other unchanged programs: `podman-apps.sh deb12|sid WORKDIR`

In podman containers of Debian 12 (system SQLite 3.40.1) and Debian sid
(3.54.1), with the distribution's packages. The drop-in library is built
inside the container. Programs:
- the `sqlite3` CLI;
- Tcl (`libsqlite3-tcl`);
- PHP (`SQLite3` class for reading, PDO for writing);
- Ruby (`sqlite3` gem);
- Perl (`DBD::SQLite`);
- Python.

Each one reads databases in four formats (chacha20, SQLCipher 4, aegis,
wxSQLite3 aes256 legacy) and encrypts a plaintext database on its first write
(rollback journal and WAL).
- **Debian 12: 36 passed, 0 failed.** The CLI works thanks to the source id
  compatibility; before that fix it failed with "SQLite header and source
  version mismatch".
- **Debian sid: 30 passed, 0 failed.** Debian sid's `/usr/bin/sqlite3` is
  statically linked; the launcher recognizes this and warns, so the CLI is
  reported as "not wrapped".

### 12.5 Crashes during encrypt-on-first-write: `crash-test.py BUILDDIR WORKDIR [rounds]`

A ~25 MB plaintext database (3000 rows of 3 kB, with an index) is encrypted on
the program's first write. The program is killed with SIGKILL at a random time
in [0, 1.1 × the duration of the encryption]; that duration is measured first,
about 0.17–0.19 s. Then the test checks:
1. through sqlite3mc-run, without help: the database opens. A plaintext
   database (hot journal played back without key) opens without a prompt; an
   encrypted one asks once. `integrity_check` is ok;
2. independently: the database is **either** plaintext with the old rows
   (system SQLite), **or** encrypted with the new password with the old rows or
   the old rows + 1 (SQLite3 Multiple Ciphers with the key). It must not be
   both or neither;
3. every fifth round, after recovery to plaintext: the program runs again and
   encrypts the database.

Results of the final run (300 crashes plus 43 re-runs after recovery):

| mode | state after the kill | count |
|---|---|---|
| rollback journal | plaintext, a hot journal played back without key | 57 |
| | plaintext, no journal (killed before the copy-back) | 54 |
| | encrypted (finished, or killed after the commit) | 39 |
| | re-run after recovery: encrypted | 25 |
| WAL | plaintext, hot journal played back | 43 |
| | plaintext, no journal | 52 |
| | encrypted | 55 |
| | re-run after recovery: encrypted | 18 |

**343 consistent, 0 inconsistent.** The same against the ASan+UBSan build of
the library, 30 crashes per mode: **69 consistent, 0 inconsistent**, no
sanitizer report. The re-run after the no-terminal changes: 349 and 71
consistent, 0 inconsistent.

### 12.6 ABI: `make check-abi`

All 336 API symbols of Ubuntu 26.04's libsqlite3 3.46.1 are exported by the
drop-in library (379 API symbols).

### 12.7 Windows under wine: `wine-tests.py BUILDDIR WORKDIR`

The test programs are built with mingw-w64 against a plain `sqlite3.dll` (the
unencrypted amalgamation), which sits next to them as Windows programs ship
it:
- the SQLite shell, which imports `sqlite3.dll` statically;
- a program that calls `LoadLibrary("sqlite3.dll")` and `GetProcAddress`.

Checks:
- askpass: encrypt on first write, plain shell can't read it any more, reopen
  with password, wrong password, cancel;
- static imports redirected ("redirected 151 imports of sqlite3.dll");
- the `LoadLibrary` program gets the drop-in DLL;
- console prompt on a pty, without echo;
- dialog box under Xvfb (password; message box + new-password dialog with
  two fields; Escape).

`sqlite3mc-runw.exe` (section 1.3), with a GUI test program that imports the
plain `sqlite3.dll` and records whether it has a console:
- PE subsystem "Windows GUI";
- drag and drop (the program as argument): the program runs wrapped, has no
  console, and the launcher prints nothing;
- `--install-menu` / `--remove-menu`: the HKCU registry key and its command;
- the window, driven with xdotool: Add and Remove (registry checked), Browse
  (the file picker opens), Create desktop shortcut (the `.lnk` read back
  through `IShellLink`: target `sqlite3mc-runw.exe`, argument the program,
  the program's icon), Run;
- the created shortcut started with `wine start` as Explorer would: the
  program runs wrapped;
- errors: a missing program gives a launcher message box (exit 127); a
  wrong password gives the library's message box and a `messages.log`
  entry; a cancelled password only the log entry (the program ends by
  itself, no box).

**Result: 30 passed, 0 failed** with wine 10.0. In the Escape check, the first
key press can be lost while wine maps the dialog, so the test presses Escape
again after a while. This is a test timing matter. Real Windows was not
available.

### 12.8 FreeBSD: `bsd-test.sh WORKDIR [rounds]`

A FreeBSD 14.5 VM (KVM, base system only: no packages, no Python, no GNU
make). The "unchanged program" is the SQLite shell, built against a plain
`libsqlite3.so.0` from the unencrypted amalgamation and found through its
RUNPATH, as a package would install it. The drop-in library is built with the
Makefile's flags, without GNU make. The test also runs on Linux.

Checks:
- encrypt on first write (rollback journal and WAL); the plain shell can't
  read the result; reopen with the password;
- detection of chacha20, SQLCipher 4, aegis and wxSQLite3 aes256;
- wrong password, cancel;
- the terminal prompt through `script(1)`, without echo;
- 30 kills during the encryption.

**Result: 15 passed, 0 failed; 30 crashes consistent (13 plaintext, 17
encrypted).**

### 12.9 The Linux desktop: `desktop-tests.py BUILDDIR WORKDIR [zenity|kdialog]`

The test uses a private HOME and `XDG_DATA_DIRS` with test applications: a
small Python program that writes to a database named in its arguments or the
environment, one with `NoDisplay`, and a link entry. With zenity and with
kdialog, under Xvfb with xdotool:
- `--list-apps` shows only the two visible applications;
- the chooser: Filter → "Notes" → Test Notes → Run: the program runs wrapped
  and its database is encrypted;
- "Create a menu entry and a desktop launcher":
  - both files are written, the desktop one executable;
  - Name and `Name[de]` get " (encrypted)";
  - Exec is `sqlite3mc-run` + the original line with `%f`;
  - `DBusActivatable`, `Actions` and the action groups are gone;
  - Icon is copied and the mark is set;
  - the entry is started through an independent Python implementation of the
    specification's Exec rules, with a file for `%f`: the program runs
    wrapped and encrypts that file;
- "Open with": `sqlite3mc-run-gui file.desktop` runs it wrapped;
- the file manager entry: the Dolphin service menu and the executable
  Nautilus/Nemo scripts are written;
- Remove: the checked entry is deleted, the other kept;
- error paths: a non-program argument → an error dialog, exit 1, and a log
  entry; the launcher without terminal on a program with its own SQLite →
  "Run anyway?": Cancel does not start it, "Run anyway" does, and at its exit
  the library's warning that it used its own SQLite (section 4.4) appears in
  a dialog and in `messages.log`.

**Result: 34 passed, 0 failed** (17 per tool).

`lint.sh` runs in podman (Debian sid packages):
- `shellcheck -S warning` on all shell scripts: clean. It found one real bug,
  an unquoted assignment of a path with spaces, before the commit;
- `desktop-file-validate` on the menu entry and the created entries: valid,
  with a hint only (Security could be paired with Settings or System);
- `plistutil` and python's `plistlib` on the macOS plist: valid.

### 12.10 The macOS bundle: `macos-bundle-test.sh BUILDDIR WORKDIR`

On Linux, `macos/build-app.sh` runs with stand-ins for osacompile, PlistBuddy
and codesign. They write what the real tools wrote on a Mac (macOS 27.2): the
executable `droplet` for a script with an `on open` handler, osacompile's
Info.plist with its usage texts and `LSRequiresCarbon`, and a `Merge` that
skips existing keys with "Duplicate Entry Was Skipped". On a Mac the test
uses the real tools and a `make OS=Darwin` build. It checks:
- that the Merge skipped no key;
- the bundle layout (`Contents/MacOS/droplet`, script, PkgInfo, launcher,
  library and symlink in Resources);
- the merged Info.plist: every key of `Info-additions.plist` has our value
  (identifier, name, version, document types, the Apple events text); no
  usage text but the Apple events one; no `LSRequiresCarbon`; the applet keys
  are kept;
- on a Mac also `plutil -lint`, `codesign --verify --deep --strict` and that
  the library is Mach-O;
- that the AppleScript handlers are balanced and present.

**Result on Linux: 18 passed, 0 failed**; with the `build-app.sh` of before
the fix it fails as the Mac build did (the two skipped keys). On the Mac, the
first run used the Linux-only version (5 passed, 11 failed: it needed
`libsqlite3.so.0`); the current version with the real tools: 21 passed,
0 failed.

### 12.11 Re-running

`~/sqlite3mc-review/review-artifacts/auto-encrypt-wrapper/rerun-all.sh` (in
the review artifacts, not in the repository) builds the three variants and runs
12.1–12.7, 12.9 and 12.10 in parallel on about 6 cores. It takes about 25
minutes.
`bsd-test.sh` (12.8) runs separately, on the target system.

---

## 13. Open questions for the maintainer

1. **The hooks' API.**
   - Are process-wide hooks acceptable, or should they be per connection, with
     the wrapper installing them through `sqlite3_auto_extension`? Per
     connection would need storage in the connection; the wrapper can't call
     anything per connection otherwise.
   - Is `SQLITE_NOTFOUND` for "not handled" the right convention? It is used
     that way for file controls.
2. **Setting autocommit during the write hook** for a BEGIN that has not
   touched a database (section 3.2). The reasoning is that such a transaction
   is indistinguishable from none. Would you rather have the hook refuse in
   that case, or have `sqlite3_rekey_v2` accept a transaction that holds no
   locks?
3. **Rekey while holding a write lock.** The wrapper closed RH's remaining
   window from outside (`locking_mode=EXCLUSIVE` + `BEGIN IMMEDIATE` before the
   rekey). With the pager hooks RH can't happen (section 8, step 6.3), so this
   question is moot once they are merged; the step stays harmless.
4. **ATTACH without KEY copies the main codec (key *and* salt).** An attached
   database that has its own salt therefore can't be opened with the main
   password; only new attached files work. This is unchanged here, and
   `test/hooktest.c` relies on it. Is that intended?
5. **Should the wrapper live in this repository** (`sqlite3mc-run/`) or in a
   separate one? It needs the amalgamation and the two hooks, nothing else.
6. **OS keyrings** (libsecret, Keychain, Credential Manager) as an opt-in
   second store. These were not implemented: they move the password out of the
   process, into a store that other programs of the user can query, and the
   per-process store already meets "ask once while the program runs". Is it
   worth it?
7. **macOS.** Tested on one Mac (macOS 27 arm64; sections 1.3 and 4.2),
   which found the problems fixed there. Open: Intel Macs; a Developer ID
   signature and notarization for a downloadable app (Gatekeeper refuses
   the ad hoc one); whether the log belongs in `~/Library/Logs` on macOS
   rather than `~/.local/state`.
8. **Without a terminal** (section 1.3):
   - Is a detached dialog per library warning right, or should warnings be
     collected and shown once at exit?
   - Windows shows a modal message box, so that the message is not lost when
     the program exits right after the error.
9. **Windows distribution.** An unsigned `sqlite3mc-runw.exe` that injects a
   DLL will trigger SmartScreen and possibly antivirus heuristics. Signing it
   is outside the scope of this branch.
10. **Finder Quick Action** on macOS: worth an Objective-C service provider,
    or is the Dock icon enough?
11. **Programs with SQLite of their own on Windows.** The check at exit of
    section 4.4 is not done on Windows (`mcOsFindOtherSqlite` returns 0
    there). It could enumerate the modules (`K32EnumProcessModules`) and
    search them the same way at `DLL_PROCESS_DETACH`, but the exit status
    belongs to the launcher, which waits for the program; worth doing?
