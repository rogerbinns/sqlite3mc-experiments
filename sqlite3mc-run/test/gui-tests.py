#!/usr/bin/env python3
"""
GUI prompts of sqlite3mc-run under Xvfb, driven by xdotool: the wrapped
program has no terminal (new session, stdin /dev/null) and no askpass
program, so sqlite3mc-run must use the GUI helper.

Usage: gui-tests.py BUILDDIR WORKDIR [zenity|kdialog|pinentry-gnome3 ...]

Needs Xvfb, xdotool, zenity, kdialog, pinentry-gnome3 (with gcr-prompter and
dbus-run-session). Each helper is tested for: opening an encrypted database
(password typed), the encrypt question + new password (twice) on the first
write, and cancelling (Escape).
"""

import os
import subprocess
import sys
import time

BUILD = os.path.abspath(sys.argv[1])
WORK = os.path.abspath(sys.argv[2])
HELPERS = sys.argv[3:] or ["zenity", "kdialog", "pinentry-gnome3"]
LIB = os.path.join(BUILD, "libsqlite3.so.0")
RUN = os.path.join(BUILD, "sqlite3mc-run")
DISPLAY = ":%d" % (90 + os.getpid() % 9)

passed = failed = 0


def check(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {what}")
    else:
        failed += 1
        print(f"  FAIL {what} {detail}")


def env0():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("SQLITE3MC_") or k in ("LD_PRELOAD", "WAYLAND_DISPLAY"):
            del env[k]
    env["DISPLAY"] = DISPLAY
    env["SQLITE3MC_RUN_DECISIONS"] = os.path.join(WORK, "decisions")
    env["SQLITE3MC_RUN_GUI_ERRORS"] = "0"     # messages on stderr only (the tests read them there)
    if os.environ.get("TEST_PRELOAD"):
        env["LD_PRELOAD"] = os.environ["TEST_PRELOAD"]   # e.g. the ASan runtime for a sanitizer build
    return env


def mc_python(code):
    env = env0()
    env["LD_PRELOAD"] = LIB + (":" + os.environ["TEST_PRELOAD"] if os.environ.get("TEST_PRELOAD") else "")
    subprocess.run([sys.executable, "-c", code], env=env, check=True, cwd=WORK)


def create_db(path, key=None, rows=5):
    for s in ("", "-journal", "-wal"):
        if os.path.exists(path + s):
            os.remove(path + s)
    mc_python(f"""
import sqlite3
c = sqlite3.connect({path!r})
if {key!r}: c.execute("PRAGMA key=" + repr({key!r})).fetchall()
c.execute("CREATE TABLE t(x)")
c.executemany("INSERT INTO t VALUES(?)", [(i,) for i in range({rows})])
c.commit()
""")


def rows_with_key(path, key):
    env = env0()
    env["LD_PRELOAD"] = LIB + (":" + os.environ["TEST_PRELOAD"] if os.environ.get("TEST_PRELOAD") else "")
    r = subprocess.run([sys.executable, "-c", f"""
import sqlite3
c = sqlite3.connect({path!r})
c.execute("PRAGMA key=" + repr({key!r})).fetchall()
print(c.execute('select count(*) from t').fetchone()[0])
"""], env=env, capture_output=True, text=True)
    return r.stdout.strip()


def xdo(*args):
    return subprocess.run(["xdotool"] + list(args), env=env0(), capture_output=True, text=True)


def wait_window(name, timeout=30):
    """Id of a visible window whose name contains name, or None."""
    end = time.time() + timeout
    while time.time() < end:
        r = xdo("search", "--onlyvisible", "--name", name)
        ids = r.stdout.split()
        if ids:
            return ids[-1]
        time.sleep(0.3)
    return None


def answer(name, keys, text=None, settle=0.7):
    """Wait for the dialog, focus it, type text (if any) and press keys."""
    wid = wait_window(name)
    if wid is None:
        return False
    time.sleep(settle)          # let the toolkit finish mapping the dialog
    xdo("windowfocus", "--sync", wid)
    if text is not None:
        xdo("type", "--delay", "20", text)
    for k in keys:
        xdo("key", k)
    time.sleep(0.3)
    return True


def start_wrapped(helper, code, args):
    env = env0()
    cmd = [RUN, "-v", "--gui=" + helper, sys.executable, "-c", code] + args
    if helper.startswith("pinentry"):
        cmd = ["dbus-run-session", "--"] + cmd
    return subprocess.Popen(cmd, env=env, cwd=WORK, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)


READ = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print(c.execute('select count(*) from t').fetchone()[0])
"""
WRITE = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("INSERT INTO t VALUES(99)")
c.commit()
print(c.execute('select count(*) from t').fetchone()[0])
"""


def title_for(helper):
    # pinentry-gnome3 shows its prompt through gcr-prompter; the window title is the SETTITLE text
    return "SQLite3 Multiple Ciphers"


def test_helper(helper):
    print(f"{helper}:")
    t = title_for(helper)
    # 1. encrypted database: password typed into the dialog
    p = os.path.join(WORK, f"gui-{helper}-enc.db")
    create_db(p, key="guipw", rows=7)
    pr = start_wrapped(helper, READ, [p])
    ok = answer(t, ["Return"], text="guipw")
    out, err = pr.communicate(timeout=60)
    check(ok and pr.returncode == 0 and out.strip() == "7", "password dialog opens the database", (out + err)[-400:])

    # 2. plaintext database: question (Encrypt is the default button), then the new password twice
    q = os.path.join(WORK, f"gui-{helper}-plain.db")
    create_db(q, rows=3)
    pr = start_wrapped(helper, WRITE, [q])
    ok1 = answer(t, ["Return"])
    if helper == "kdialog":
        # kdialog --newpassword: one dialog with two fields
        ok2 = answer(t, ["Tab"], text="newgui") and (xdo("type", "--delay", "20", "newgui"), xdo("key", "Return"))
    elif helper.startswith("pinentry"):
        # pinentry SETREPEAT: one dialog with two fields
        ok2 = answer(t, ["Tab"], text="newgui") and (xdo("type", "--delay", "20", "newgui"), xdo("key", "Return"))
    else:
        ok2 = answer(t, ["Return"], text="newgui") and answer(t, ["Return"], text="newgui")
    out, err = pr.communicate(timeout=60)
    check(bool(ok1 and ok2) and pr.returncode == 0 and out.strip() == "4", "question + new password", (out + err)[-400:])
    check(rows_with_key(q, "newgui") == "4", "encrypted with the password typed in the dialog")

    # 3. cancel (Escape) on the password dialog of an encrypted database
    pr = start_wrapped(helper, READ, [p])
    ok = answer(t, ["Escape"])
    out, err = pr.communicate(timeout=60)
    check(ok and pr.returncode != 0 and "cancelled" in err, "Escape cancels, open fails", (out + err)[-400:])


def main():
    os.makedirs(WORK, exist_ok=True)
    xvfb = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", "1280x1024x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        for h in HELPERS:
            test_helper(h)
    finally:
        xvfb.terminate()
        xvfb.wait()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


main()
