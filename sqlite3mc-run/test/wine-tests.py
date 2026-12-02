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
    for f in ("sqlite3.dll", "sqlite3mc-run.exe"):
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


def main():
    os.makedirs(WORK, exist_ok=True)
    build()
    test_askpass()
    test_console()
    test_dialog()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


main()
