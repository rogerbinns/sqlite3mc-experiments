#!/usr/bin/env python3
"""
sqlite3mc-run.exe and the SQLite3 Multiple Ciphers sqlite3.dll under wine.

The "unchanged programs" are built with mingw-w64 against a plain SQLite
sqlite3.dll (the SQLite amalgamation in src/sqlite3.c, no encryption) that
sits next to them, as Windows programs ship it:
- sqlite3.exe: the SQLite shell (src/shell.c), importing sqlite3.dll (static
  import: redirected by the import table patching);
- dynapp.exe: loads "sqlite3.dll" with LoadLibrary at run time and calls it
  through GetProcAddress (like interpreters do).

Checks: askpass prompts (encrypt on first write, reopen with password, wrong
password, cancel), the console prompt (pty), and the dialog box under Xvfb
driven by xdotool.

Usage: wine-tests.py BUILDDIR WORKDIR      (BUILDDIR from "make windows")
Needs wine, mingw-w64, Xvfb and xdotool.
"""

import os
import pty
import select
import shutil
import subprocess
import sys
import time

BUILD = os.path.abspath(sys.argv[1])
WORK = os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.path.join(HERE, "..", "..", "src"))
CC = "x86_64-w64-mingw32-gcc"
passed = failed = 0


def check(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {what}")
    else:
        failed += 1
        print(f"  FAIL {what} {detail}")


def winpath(p):
    return "Z:" + p.replace("/", "\\")


def env0():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("SQLITE3MC_"):
            del env[k]
    env["WINEPREFIX"] = os.path.join(WORK, "wineprefix")
    env["WINEDEBUG"] = "-all"
    env.pop("DISPLAY", None)
    return env


DYNAPP = r"""
#include <windows.h>
#include <stdio.h>
typedef int (*open_fn)(const char*, void**);
typedef int (*exec_fn)(void*, const char*, int (*)(void*, int, char**, char**), void*, char**);
static int cb(void* a, int n, char** v, char** c) { printf("%s\n", v[0]); return 0; }
int main(int argc, char** argv)
{
  HMODULE h = LoadLibraryW(L"sqlite3.dll");
  void* db = 0; char* err = 0;
  if (!h) { printf("no sqlite3.dll\n"); return 2; }
  open_fn xOpen = (open_fn) GetProcAddress(h, "sqlite3_open");
  exec_fn xExec = (exec_fn) GetProcAddress(h, "sqlite3_exec");
  if (xOpen(argv[1], &db) != 0) { printf("open failed\n"); return 1; }
  if (xExec(db, argv[2], cb, 0, &err) != 0) { printf("error: %s\n", err); return 1; }
  return 0;
}
"""


# A GUI program (no console) that imports the plain sqlite3.dll: writes a row
# to the database named in NOTES_DB and records whether it has a console.
NOTES_APP = r"""
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "sqlite3.h"
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int d)
{
  const char* path = getenv("NOTES_DB");
  sqlite3* db; char marker[600]; FILE* f; int rc;
  if (!path) return 2;
  rc = sqlite3_open(path, &db);
  if (rc == SQLITE_OK) rc = sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS t(x); INSERT INTO t VALUES('note')", 0, 0, 0);
  sqlite3_close(db);
  snprintf(marker, sizeof(marker), "%s.ran", path);
  f = fopen(marker, "w");
  if (f) { fprintf(f, "rc=%d console=%d\n", rc, GetConsoleWindow() != NULL); fclose(f); }
  return rc;
}
"""

# Prints target, arguments and icon of a shortcut (to check the created .lnk)
LNKINFO = r"""
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
int wmain(int argc, wchar_t** argv)
{
  IShellLinkW* sl; IPersistFile* pf; wchar_t path[MAX_PATH], args[1024], icon[MAX_PATH]; int idx = 0;
  CoInitialize(NULL);
  if (FAILED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void**) &sl))) return 1;
  IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void**) &pf);
  if (FAILED(IPersistFile_Load(pf, argv[1], STGM_READ))) return 1;
  IShellLinkW_GetPath(sl, path, MAX_PATH, NULL, 0);
  IShellLinkW_GetArguments(sl, args, 1024);
  IShellLinkW_GetIconLocation(sl, icon, MAX_PATH, &idx);
  wprintf(L"path=%ls\nargs=%ls\nicon=%ls\n", path, args, icon);
  return 0;
}
"""


def build():
    app = os.path.join(WORK, "app")
    os.makedirs(app, exist_ok=True)
    steps = [
        [CC, "-O1", "-shared", "-o", f"{app}/sqlite3.dll", f"{SRC}/sqlite3.c", "-DSQLITE_API=__declspec(dllexport)",
         "-static-libgcc", f"-Wl,--out-implib,{app}/libsqlite3.dll.a", "-w"],
        [CC, "-O1", "-o", f"{app}/sqlite3.exe", f"{SRC}/shell.c", "-DSQLITE_API=__declspec(dllimport)",
         "-Dsqlite3mc_version=sqlite3_libversion", f"{app}/libsqlite3.dll.a", "-static-libgcc", "-w"],
        [CC, "-O1", "-o", f"{app}/dynapp.exe", "-x", "c", "-", "-static-libgcc", "-w"],
        [CC, "-O1", "-o", f"{WORK}/askpass-test.exe", f"{HERE}/askpass-test.c", "-static-libgcc"],
    ]
    for s in steps:
        r = subprocess.run(s, input=DYNAPP if "-" in s else None, capture_output=True, text=True)
        if r.returncode != 0:
            print("build failed:", " ".join(s), r.stderr[-500:])
            sys.exit(2)
    for s2, src, flags in (("notes.exe", NOTES_APP, ["-mwindows", f"{app}/libsqlite3.dll.a", f"-I{SRC}"]),
                           ("lnkinfo.exe", LNKINFO, ["-municode", "-lole32", "-luuid"])):
        r = subprocess.run([CC, "-O1", "-o", f"{WORK}/{s2}" if s2 == "lnkinfo.exe" else f"{app}/{s2}", "-x", "c", "-", "-x", "none"]
                           + flags + ["-static-libgcc", "-w"], input=src, capture_output=True, text=True)
        if r.returncode != 0:
            print("build failed:", s2, r.stderr[-500:])
            sys.exit(2)
    for f in ("sqlite3.dll", "sqlite3mc-run.exe", "sqlite3mc-runw.exe"):
        shutil.copy(os.path.join(BUILD, "win", f), WORK)
    subprocess.run(["wineboot", "-i"], env=env0(), capture_output=True)


def wine(args, answers=None, opts=(), env_extra=None, timeout=120):
    env = env0()
    log = os.path.join(WORK, "ask.log")
    for f in (log, log + ".count"):
        if os.path.exists(f):
            os.remove(f)
    cmd = ["wine", os.path.join(WORK, "sqlite3mc-run.exe"), "-v"]
    if answers is not None:
        env["ASKPASS_LOG"] = winpath(log)
        env["ASKPASS_ANSWERS"] = answers
        cmd.append("--askpass=" + winpath(os.path.join(WORK, "askpass-test.exe")))
    if env_extra:
        env.update(env_extra)
    cmd += list(opts) + list(args)
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    n = int(open(log + ".count").read()) if os.path.exists(log + ".count") else 0
    return r, n


def plain_wine(args):
    return subprocess.run(["wine"] + args, env=env0(), capture_output=True, text=True, timeout=120)


def test_askpass():
    print("askpass: shell (static import) and dynamic loader")
    db = os.path.join(WORK, "w.db")
    for s in ("", "-journal"):
        if os.path.exists(db + s):
            os.remove(db + s)
    shell = os.path.join(WORK, "app", "sqlite3.exe")
    r = plain_wine([shell, winpath(db), "create table t(x); insert into t values(1),(2),(3);"])
    check(r.returncode == 0, "plain shell creates a plaintext database")
    r, n = wine([shell, winpath(db), "select count(*) from t; insert into t values(4); select count(*) from t;"],
                answers="encrypt|winpw|winpw")
    check(r.returncode == 0 and r.stdout.split() == ["3", "4"] and n == 3, "encrypt on first write", r.stdout + r.stderr)
    check("redirected" in r.stderr and "imports of sqlite3.dll" in r.stderr, "static imports redirected", r.stderr)
    r = plain_wine([shell, winpath(db), "select count(*) from t"])
    check(r.returncode != 0, "plain shell can't read it any more")
    r, n = wine([shell, winpath(db), "select count(*) from t"], answers="winpw")
    check(r.returncode == 0 and r.stdout.strip() == "4" and n == 1, "reopen with the password", r.stdout + r.stderr)
    r, n = wine([shell, winpath(db), "select count(*) from t"], answers="bad|winpw")
    check(r.returncode == 0 and r.stdout.strip() == "4" and n == 2, "wrong password, asked again")
    r, n = wine([shell, winpath(db), "select count(*) from t"], answers="CANCEL")
    check(r.returncode != 0 and "cancelled" in (r.stdout + r.stderr), "cancel: open fails", r.stdout + r.stderr)
    dyn = os.path.join(WORK, "app", "dynapp.exe")
    r, n = wine([dyn, winpath(db), "select count(*) from t"], answers="winpw")
    check(r.returncode == 0 and r.stdout.strip() == "4" and n == 1, "LoadLibrary(\"sqlite3.dll\") gets the drop-in DLL",
          r.stdout + r.stderr)


def test_console():
    print("console prompt (pty)")
    db = os.path.join(WORK, "w.db")
    shell = os.path.join(WORK, "app", "sqlite3.exe")
    env = env0()
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe("wine", ["wine", os.path.join(WORK, "sqlite3mc-run.exe"), "--ui=tty", shell, winpath(db),
                            "select count(*) from t"], env)
    out = b""
    sent = False
    end = time.time() + 120
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out += data
            if not sent and b"Password:" in out:
                time.sleep(0.3)
                os.write(fd, b"winpw\r")
                sent = True
    _, status = os.waitpid(pid, 0)
    text = out.decode(errors="replace")
    check(sent and os.WEXITSTATUS(status) == 0 and "4" in text.split("Password:")[-1], "password typed on the console",
          repr(text[-400:]))
    check("winpw" not in text, "not echoed")


def xdo(env, *args):
    return subprocess.run(["xdotool"] + list(args), env=env, capture_output=True, text=True)


def wait_window(env, name, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        ids = xdo(env, "search", "--onlyvisible", "--name", name).stdout.split()
        if ids:
            return ids[-1]
        time.sleep(0.5)
    return None


def test_dialog():
    print("dialog box under Xvfb (xdotool)")
    display = ":%d" % (80 + os.getpid() % 9)
    xvfb = subprocess.Popen(["Xvfb", display, "-screen", "0", "1280x1024x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        env = env0()
        env["DISPLAY"] = display
        shell = os.path.join(WORK, "app", "sqlite3.exe")
        db = os.path.join(WORK, "w.db")
        # 1. password of an encrypted database
        pr = subprocess.Popen(["wine", os.path.join(WORK, "sqlite3mc-run.exe"), "--ui=gui", shell, winpath(db),
                               "select count(*) from t"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, text=True)
        wid = wait_window(env, "SQLite3 Multiple Ciphers")
        if wid:
            time.sleep(1.0)
            xdo(env, "windowfocus", "--sync", wid)
            xdo(env, "type", "--delay", "30", "winpw")
            xdo(env, "key", "Return")
        out, err = pr.communicate(timeout=120)
        check(wid is not None and pr.returncode == 0 and out.strip() == "4", "password dialog", (out + err)[-400:])
        # 2. encrypt question (message box, Yes) and new password dialog (two fields)
        db2 = os.path.join(WORK, "w2.db")
        for s in ("", "-journal"):
            if os.path.exists(db2 + s):
                os.remove(db2 + s)
        plain_wine([shell, winpath(db2), "create table t(x); insert into t values(1);"])
        pr = subprocess.Popen(["wine", os.path.join(WORK, "sqlite3mc-run.exe"), "--ui=gui", shell, winpath(db2),
                               "insert into t values(2); select count(*) from t;"], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True)
        ok = True
        wid = wait_window(env, "SQLite3 Multiple Ciphers")
        if wid:
            time.sleep(1.0)
            xdo(env, "windowfocus", "--sync", wid)
            xdo(env, "key", "Return")          # Yes = encrypt now (default button)
            time.sleep(1.0)
        else:
            ok = False
        wid2 = wait_window(env, "SQLite3 Multiple Ciphers")
        if wid2:
            time.sleep(1.0)
            xdo(env, "windowfocus", "--sync", wid2)
            xdo(env, "type", "--delay", "30", "dlgpw")
            xdo(env, "key", "Tab")
            xdo(env, "type", "--delay", "30", "dlgpw")
            xdo(env, "key", "Return")
        else:
            ok = False
        out, err = pr.communicate(timeout=120)
        check(ok and pr.returncode == 0 and out.strip() == "2", "question + new password dialog", (out + err)[-400:])
        r, n = wine([shell, winpath(db2), "select count(*) from t"], answers="dlgpw")
        check(r.returncode == 0 and r.stdout.strip() == "2", "encrypted with the password typed in the dialog")
        # 3. Cancel
        pr = subprocess.Popen(["wine", os.path.join(WORK, "sqlite3mc-run.exe"), "--ui=gui", shell, winpath(db),
                               "select count(*) from t"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, text=True)
        wid = wait_window(env, "SQLite3 Multiple Ciphers")
        out = err = ""
        for attempt in range(5):
            if wid is None:
                break
            time.sleep(1.5)
            xdo(env, "windowfocus", "--sync", wid)
            xdo(env, "key", "Escape")
            try:
                out, err = pr.communicate(timeout=10)
                break
            except subprocess.TimeoutExpired:
                wid = wait_window(env, "SQLite3 Multiple Ciphers", timeout=5)
        if pr.poll() is None:
            pr.kill()
            out, err = pr.communicate()
        check(wid is not None and pr.returncode != 0 and "cancelled" in (out + err), "Escape cancels",
              f"attempts={attempt + 1} " + (out + err)[-400:])
    finally:
        xvfb.terminate()
        xvfb.wait()


def test_gui_launcher():
    print("sqlite3mc-runw.exe (no console)")
    import glob
    r = subprocess.run(["x86_64-w64-mingw32-objdump", "-p", os.path.join(WORK, "sqlite3mc-runw.exe")],
                       capture_output=True, text=True)
    check("(Windows GUI)" in r.stdout, "GUI subsystem: no console is created for it")
    display = ":%d" % (60 + os.getpid() % 9)
    xvfb = subprocess.Popen(["Xvfb", display, "-screen", "0", "1280x1024x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    runw = os.path.join(WORK, "sqlite3mc-runw.exe")
    notes = os.path.join(WORK, "app", "notes.exe")
    log = os.path.join(WORK, "ask.log")
    try:
        time.sleep(1.5)

        def env_g(answers=None, db=None):
            e = env0()
            e["DISPLAY"] = display
            if db:
                e["NOTES_DB"] = winpath(db)
            if answers is not None:
                e["SQLITE3MC_ASKPASS"] = winpath(os.path.join(WORK, "askpass-test.exe"))
                e["ASKPASS_LOG"] = winpath(log)
                e["ASKPASS_ANSWERS"] = answers
                for f in (log, log + ".count"):
                    if os.path.exists(f):
                        os.remove(f)
            return e

        def fresh(db):
            for s in ("", ".ran", "-journal"):
                if os.path.exists(db + s):
                    os.remove(db + s)
            plain_wine([os.path.join(WORK, "app", "sqlite3.exe"), winpath(db), "create table t(x); insert into t values(1);"])

        def wait_file(p, t=60):
            end = time.time() + t
            while time.time() < end:
                if os.path.exists(p) and os.path.getsize(p) > 0:
                    return True
                time.sleep(0.3)
            return False

        def press(name, *ks, text=None):
            wid = wait_window(env_g(), name)
            if wid is None:
                return False
            time.sleep(1.0)
            xdo(env_g(), "windowfocus", "--sync", wid)
            if text is not None:
                xdo(env_g(), "type", "--delay", "30", text)
            for k in ks:
                xdo(env_g(), "key", k)
                time.sleep(0.3)
            time.sleep(0.5)
            return True

        def finish(pr, t=90):
            try:
                return pr.communicate(timeout=t)
            except subprocess.TimeoutExpired:
                pr.kill()
                return pr.communicate()

        def shell_rows(db, key):
            r, n = wine([os.path.join(WORK, "app", "sqlite3.exe"), winpath(db), "select count(*) from t"], answers=key)
            return r.stdout.strip()

        # 1. drag and drop = the program as argument: runs wrapped, no console, nothing on stdout/stderr
        db = os.path.join(WORK, "notes1.db")
        fresh(db)
        pr = subprocess.Popen(["wine", runw, winpath(notes)], env=env_g("encrypt|gpw|gpw", db),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out, err = finish(pr)
        ok = wait_file(db + ".ran")
        ran = open(db + ".ran").read() if ok else ""
        check(ok and "rc=0" in ran and "console=0" in ran, "drag and drop: the program ran, without console", ran)
        check(out == "" and "sqlite3mc-run" not in err, "the launcher printed nothing", (out + err)[-300:])
        check(shell_rows(db, "gpw") == "2", "the database was encrypted by the wrapped program")

        # 2. menu entry from the command line (console launcher), registry
        key = r"HKCU\Software\Classes\SystemFileAssociations\.exe\shell\sqlite3mc-run\command"
        r, _ = wine(["--install-menu"])
        q = subprocess.run(["wine", "reg", "query", key], env=env0(), capture_output=True, text=True)
        check(r.returncode == 0 and "sqlite3mc-runw.exe" in q.stdout and '"%1"' in q.stdout,
              "--install-menu: HKCU ...\\.exe\\shell\\sqlite3mc-run\\command", q.stdout[-300:])
        r, _ = wine(["--remove-menu"])
        q = subprocess.run(["wine", "reg", "query", key], env=env0(), capture_output=True, text=True)
        check(r.returncode == 0 and q.returncode != 0, "--remove-menu: removed")

        # 3. the window: add/remove the menu entry, file picker, shortcut, run
        pr = subprocess.Popen(["wine", runw], env=env_g(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ok = press("Run with encryption", "alt+a")
        q = subprocess.run(["wine", "reg", "query", key], env=env0(), capture_output=True, text=True)
        check(ok and q.returncode == 0, "window: Add to the right-click menu")
        ok = press("Run with encryption", "alt+m")
        q = subprocess.run(["wine", "reg", "query", key], env=env0(), capture_output=True, text=True)
        check(ok and q.returncode != 0, "window: Remove")
        ok = press("Run with encryption", "alt+b")
        picker = wait_window(env_g(), "Choose a program to run with encryption", timeout=20)
        if picker:
            time.sleep(1.0)
            xdo(env_g(), "windowfocus", "--sync", picker)
            xdo(env_g(), "key", "Escape")
            time.sleep(1.0)
        check(ok and picker is not None, "window: Browse opens the file picker")
        for lnk in glob.glob(os.path.join(WORK, "wineprefix", "drive_c", "users", "*", "Desktop", "*.lnk")):
            os.remove(lnk)
        ok = press("Run with encryption", "alt+p") and press("Run with encryption", "alt+s", text=winpath(notes))
        ok = ok and press("Run with encryption", "Return")     # the "Created ..." message box
        lnks = glob.glob(os.path.join(WORK, "wineprefix", "drive_c", "users", "*", "Desktop", "notes (encrypted).lnk"))
        check(ok and len(lnks) == 1, "window: Create desktop shortcut", str(lnks))
        if lnks:
            r = subprocess.run(["wine", os.path.join(WORK, "lnkinfo.exe"), winpath(lnks[0])], env=env0(),
                               capture_output=True, text=True)
            check("sqlite3mc-runw.exe" in r.stdout and "notes.exe" in r.stdout.split("args=")[-1] and
                  "icon=" in r.stdout and "notes.exe" in r.stdout.split("icon=")[-1],
                  "the shortcut runs sqlite3mc-runw.exe \"notes.exe\" with the program's icon", r.stdout)
        db2 = os.path.join(WORK, "notes2.db")
        fresh(db2)
        pr.kill()
        pr.communicate()
        pr = subprocess.Popen(["wine", runw], env=env_g("encrypt|wpw|wpw", db2), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        ok = press("Run with encryption", "Return", text=winpath(notes))
        finish(pr)
        check(ok and wait_file(db2 + ".ran") and shell_rows(db2, "wpw") == "2", "window: Run")

        # 4. the shortcut, started as Explorer does ("start" resolves the .lnk)
        if lnks:
            db3 = os.path.join(WORK, "notes3.db")
            fresh(db3)
            pr = subprocess.Popen(["wine", "start", "/unix", lnks[0]], env=env_g("encrypt|lpw|lpw", db3),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            finish(pr)
            check(wait_file(db3 + ".ran") and (time.sleep(1) or shell_rows(db3, "lpw") == "2"),
                  "the desktop shortcut runs the program wrapped")

        # 5. errors are message boxes, not console text
        pr = subprocess.Popen(["wine", runw, "C:\\no\\such\\program.exe"], env=env_g(), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        ok = press("sqlite3mc-run", "Return")
        out, err = finish(pr)
        check(ok and pr.returncode == 127 and out == "", "launcher error in a message box", (out + err)[-200:])
        e = env_g("wrong-password", db)
        e["SQLITE3MC_RUN_TRIES"] = "1"
        pr = subprocess.Popen(["wine", runw, winpath(notes)], env=e, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        ok = press("sqlite3mc-run", "Return")        # the library's "wrong password"
        finish(pr)
        logs = glob.glob(os.path.join(WORK, "wineprefix", "drive_c", "users", "*", "AppData", "Local", "sqlite3mc-run",
                                      "messages.log"))
        text = open(logs[0]).read() if logs else ""
        check(ok and "wrong password" in text and "notes.exe" in text, "library error in a message box and the log",
              text[-300:])
        # after the user's own Cancel: logged, but no message box (it would only repeat what they did);
        # a box would be modal, so the program would not end by itself
        pr = subprocess.Popen(["wine", runw, winpath(notes)], env=env_g("CANCEL", db), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        try:
            pr.wait(timeout=60)
            ended = True
        except subprocess.TimeoutExpired:
            ended = False
        finish(pr)
        text = open(logs[0]).read() if logs else ""
        check(ended and "cancelled" in text, "cancel: logged, no message box", text[-300:])
    finally:
        xvfb.terminate()
        xvfb.wait()


def main():
    os.makedirs(WORK, exist_ok=True)
    build()
    test_askpass()
    test_console()
    test_dialog()
    test_gui_launcher()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


main()
