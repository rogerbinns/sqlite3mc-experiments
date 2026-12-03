#!/usr/bin/env python3
"""
The desktop side on Linux: sqlite3mc-run-gui and the launcher without a
terminal, under Xvfb with zenity and kdialog, driven by xdotool.

Usage: desktop-tests.py BUILDDIR WORKDIR [zenity|kdialog ...]

A private HOME and XDG_DATA_DIRS hold two test applications (.desktop files
for a small Python program that writes to a database). Checks per dialog tool:
- --list-apps lists the visible applications (NoDisplay, Hidden and
  DBusActivatable-only details handled);
- the chooser: filter, choose the application, "Run it now" -> it runs
  wrapped (the database gets encrypted);
- "Create a menu entry and a desktop launcher" -> valid .desktop files; the
  created entry, started by parsing its Exec line as a desktop launcher would
  (an independent implementation of the Desktop Entry Specification), runs
  the application wrapped;
- "Open with" (a .desktop file or an executable as argument);
- "Remove entries created earlier";
- the file manager integration files;
- error paths: a non-program argument, and the launcher's "Run anyway?"
  question for a program with its own SQLite, both as dialogs.
The password prompts inside the wrapped program use the askpass helper, so
only the desktop dialogs are driven by xdotool.
"""

import os
import re
import shutil
import subprocess
import sys
import time

BUILD = os.path.abspath(sys.argv[1])
WORK = os.path.abspath(sys.argv[2])
TOOLS = sys.argv[3:] or ["zenity", "kdialog"]
HERE = os.path.dirname(os.path.abspath(__file__))
GUI = os.path.join(BUILD, "sqlite3mc-run-gui")
RUN = os.path.join(BUILD, "sqlite3mc-run")
LIB = os.path.join(BUILD, "libsqlite3.so.0")
DISPLAY = ":%d" % (70 + os.getpid() % 9)
passed = failed = 0


def check(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {what}")
    else:
        failed += 1
        print(f"  FAIL {what} {detail}")


HOME = os.path.join(WORK, "home")
SHARE = os.path.join(WORK, "share")
APP = os.path.join(WORK, "notes-app.py")


def env0(tool, answers=""):
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("SQLITE3MC_") or k in ("LD_PRELOAD", "WAYLAND_DISPLAY"):
            del env[k]
    env.update({
        "DISPLAY": DISPLAY, "HOME": HOME, "XDG_DATA_HOME": os.path.join(HOME, ".local", "share"),
        "XDG_DATA_DIRS": SHARE, "XDG_CONFIG_HOME": os.path.join(HOME, ".config"),
        "XDG_STATE_HOME": os.path.join(HOME, ".local", "state"),
        "SQLITE3MC_RUN_GUI_TOOL": tool, "SQLITE3MC_ASKPASS": os.path.join(WORK, "askpass-test"),
        "ASKPASS_LOG": os.path.join(WORK, "ask.log"), "ASKPASS_ANSWERS": answers,
        "XDG_CURRENT_DESKTOP": "KDE" if tool == "kdialog" else "GNOME",
    })
    return env


def setup():
    shutil.rmtree(HOME, ignore_errors=True)
    shutil.rmtree(SHARE, ignore_errors=True)
    apps = os.path.join(SHARE, "applications")
    os.makedirs(apps)
    os.makedirs(os.path.join(HOME, "Desktop"))
    with open(APP, "w") as f:
        f.write("""import sqlite3, sys, os
db = sys.argv[1] if len(sys.argv) > 1 else os.environ["NOTES_DB"]
c = sqlite3.connect(db)
c.execute("CREATE TABLE IF NOT EXISTS t(x)")
c.execute("INSERT INTO t VALUES('note')")
c.commit()
open(db + ".ran", "w").write("ok")
""")
    entries = {
        "test-notes.desktop": f"[Desktop Entry]\nType=Application\nName=Test Notes\nName[de]=Testnotizen\n"
                              f"Comment=Writes a note\nExec={sys.executable} \"{APP}\" %f\nIcon=accessories-text-editor\n"
                              f"Categories=Utility;\nDBusActivatable=false\nActions=new;\n\n"
                              f"[Desktop Action new]\nName=New\nExec={sys.executable} {APP} --new\n",
        "other-tool.desktop": "[Desktop Entry]\nType=Application\nName=Other Tool\nExec=/bin/true\n",
        "hidden-tool.desktop": "[Desktop Entry]\nType=Application\nName=Hidden Tool\nExec=/bin/true\nNoDisplay=true\n",
        "a-link.desktop": "[Desktop Entry]\nType=Link\nName=A Link\nURL=https://example.org/\n",
    }
    for n, t in entries.items():
        with open(os.path.join(apps, n), "w") as f:
            f.write(t)
    subprocess.run(["cc", "-O1", "-o", os.path.join(WORK, "askpass-test"), os.path.join(HERE, "askpass-test.c")], check=True)


def xdo(*args):
    return subprocess.run(["xdotool"] + list(args), env={"DISPLAY": DISPLAY, "PATH": os.environ["PATH"]},
                          capture_output=True, text=True)


def wait_window(name, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        ids = xdo("search", "--onlyvisible", "--name", name).stdout.split()
        if ids:
            return ids[-1]
        time.sleep(0.3)
    return None


def keys(name, *ks, text=None, settle=1.0):
    """Wait for a window, focus it, optionally type text, press keys."""
    wid = wait_window(name)
    if wid is None:
        return False
    time.sleep(settle)
    xdo("windowfocus", "--sync", wid)
    if text is not None:
        xdo("type", "--delay", "20", text)
    for k in ks:
        xdo("key", k)
        time.sleep(0.15)
    time.sleep(0.5)
    return True


def window_gone(wid_name, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if not xdo("search", "--onlyvisible", "--name", wid_name).stdout.split():
            return True
        time.sleep(0.3)
    return False


def mc_rows(db, key):
    env = {"PATH": os.environ["PATH"], "LD_PRELOAD": LIB}
    r = subprocess.run([sys.executable, "-c", f"""
import sqlite3
c = sqlite3.connect({db!r}); c.execute("PRAGMA key='{key}'").fetchall()
print(c.execute('select count(*) from t').fetchone()[0])"""], env=env, capture_output=True, text=True)
    return r.stdout.strip()


def plain_rows(db):
    r = subprocess.run([sys.executable, "-c", f"""
import sqlite3
print(sqlite3.connect({db!r}).execute('select count(*) from t').fetchone()[0])"""],
                       env={"PATH": os.environ["PATH"]}, capture_output=True, text=True)
    return r.stdout.strip() or "ERR"


def make_plain_db(db):
    for s in ("", ".ran", "-journal"):
        if os.path.exists(db + s):
            os.remove(db + s)
    subprocess.run([sys.executable, "-c", f"import sqlite3; c=sqlite3.connect({db!r}); "
                    "c.execute('create table t(x)'); c.execute(\"insert into t values('old')\"); c.commit()"],
                   env={"PATH": os.environ["PATH"]}, check=True)


def wait_file(p, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(p):
            return True
        time.sleep(0.3)
    return False


def start_gui(tool, args=(), answers="", extra=None):
    env = env0(tool, answers)
    if extra:
        env.update(extra)
    for f in (env["ASKPASS_LOG"], env["ASKPASS_LOG"] + ".count"):
        if os.path.exists(f):
            os.remove(f)
    return subprocess.Popen([GUI] + list(args), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)


def finish(pr, timeout=60):
    """Wait for the helper; kill its process group if a dialog is left open."""
    try:
        return pr.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(pr.pid, 9)
        return pr.communicate()


def parse_desktop(path):
    groups, g = {}, None
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.startswith("["):
            g = line.strip("[]")
            groups[g] = {}
        elif "=" in line and g is not None and not line.startswith("#"):
            k, v = line.split("=", 1)
            groups[g][k.strip()] = v.strip()
    return groups


def spec_exec(value, files):
    """Exec value -> argv, as a desktop launcher does (Desktop Entry Specification 1.5)."""
    s = re.sub(r"\\(.)", lambda m: {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}.get(m.group(1), "\\" + m.group(1)), value)
    args, tok, inq, have, i = [], "", False, False, 0
    while i < len(s):
        c = s[i]
        if inq:
            if c == "\\" and i + 1 < len(s) and s[i + 1] in "\"`$\\":
                tok += s[i + 1]; i += 1
            elif c == '"':
                inq = False
            else:
                tok += c
        elif c in " \t":
            if have:
                args.append(tok)
            tok, have = "", False
        elif c == '"':
            inq, have = True, True
        else:
            tok, have = tok + c, True
        i += 1
    if have:
        args.append(tok)
    out = []
    for a in args:
        if a in ("%f", "%u"):
            out += files[:1]
        elif a in ("%F", "%U"):
            out += files
        elif a in ("%i", "%c", "%k"):
            pass
        else:
            out.append(a.replace("%%", "%"))
    return out


def test_tool(tool):
    print(f"{tool}:")
    setup()
    # 1. the list of applications (no dialog)
    r = subprocess.run([GUI, "--list-apps"], env=env0(tool), capture_output=True, text=True)
    names = [l.split("\t")[1] for l in r.stdout.splitlines() if "\t" in l]
    check(names == ["Other Tool", "Test Notes"], f"--list-apps: {names}", r.stderr)

    # 2. chooser: filter "Notes", choose Test Notes, Run it now
    db = os.path.join(WORK, f"notes-{tool}.db")
    make_plain_db(db)
    pr = start_gui(tool, answers="encrypt|pw1|pw1", extra={"NOTES_DB": db})
    # (lists start with the first row current: n x Down selects row n)
    ok = keys("Run with encryption", "Down", "Return")                   # row 1: Filter the list...
    ok = ok and keys("Run with encryption", "Return", text="Notes")      # filter entry
    ok = ok and keys("Run with encryption", *(["Down"] * 4), "Return")   # 4 fixed rows, then Test Notes
    ok = ok and keys("Run with encryption", "Return")                    # action 0: Run it now
    finish(pr)
    ran = wait_file(db + ".ran")
    check(ok and ran, "chooser -> filter -> Test Notes -> Run", pr.returncode)
    time.sleep(0.5)
    check(plain_rows(db) == "ERR" and mc_rows(db, "pw1") == "2", "the application ran wrapped: database encrypted")

    # 3. create a menu entry and a desktop launcher
    pr = start_gui(tool)
    ok = keys("Run with encryption", "Down", "Return")
    ok = ok and keys("Run with encryption", "Return", text="Notes")
    ok = ok and keys("Run with encryption", *(["Down"] * 4), "Return")
    ok = ok and keys("Run with encryption", "Down", "Down", "Return")          # action 2: menu + desktop
    ok = ok and keys("Run with encryption", "Return")                          # the "Created ..." message
    finish(pr)
    menu = os.path.join(HOME, ".local", "share", "applications", "test-notes-encrypted.desktop")
    desk = os.path.join(HOME, "Desktop", "test-notes-encrypted.desktop")
    check(ok and os.path.exists(menu) and os.path.exists(desk) and os.access(desk, os.X_OK),
          "menu entry and executable desktop launcher created", pr.returncode)
    if os.path.exists(menu):
        g = parse_desktop(menu)
        e = g.get("Desktop Entry", {})
        check(e.get("Name") == "Test Notes (encrypted)" and e.get("Name[de]") == "Testnotizen (encrypted)",
              "Name (and localized Name) get ' (encrypted)'")
        check(e.get("Exec", "").startswith(RUN + " ") and e.get("Exec", "").endswith("%f"),
              "Exec = sqlite3mc-run + the original Exec, field code kept", e.get("Exec"))
        check("DBusActivatable" not in e and "Actions" not in e and list(g) == ["Desktop Entry"],
              "DBusActivatable, Actions and action groups dropped")
        check(e.get("Icon") == "accessories-text-editor" and e.get("X-SQLite3MC-Run-Wrapped") == "true",
              "Icon copied, marked as ours")
        # 4. start the created entry the way a desktop launcher does
        db2 = os.path.join(WORK, f"notes2-{tool}.db")
        make_plain_db(db2)
        argv = spec_exec(e["Exec"], [db2])
        env = env0(tool, "encrypt|pw2|pw2")
        for f in (env["ASKPASS_LOG"], env["ASKPASS_LOG"] + ".count"):
            if os.path.exists(f):
                os.remove(f)
        r = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           start_new_session=True, timeout=60)
        check(r.returncode == 0 and argv[0] == RUN and mc_rows(db2, "pw2") == "2",
              "launching the created entry runs the application wrapped", r.stderr[-300:])

    # 5. "Open with": a .desktop file and an executable as arguments
    db3 = os.path.join(WORK, f"notes3-{tool}.db")
    make_plain_db(db3)
    pr = start_gui(tool, [os.path.join(SHARE, "applications", "test-notes.desktop")], answers="encrypt|pw3|pw3",
                   extra={"NOTES_DB": db3})
    finish(pr)
    check(wait_file(db3 + ".ran") and (time.sleep(0.5) or mc_rows(db3, "pw3") == "2"),
          "open with: a .desktop file runs wrapped")

    # 6. file manager integration
    pr = start_gui(tool)
    ok = keys("Run with encryption", "Down", "Down", "Down", "Return") and keys("Run with encryption", "Return")
    ok = ok and keys("Run with encryption", "Escape")                      # back in the list: close it
    finish(pr)
    sm = os.path.join(HOME, ".local", "share", "kio", "servicemenus", "sqlite3mc-run.desktop")
    ns = os.path.join(HOME, ".local", "share", "nautilus", "scripts", "Run with encryption")
    check(ok and os.path.exists(sm) and os.access(ns, os.X_OK) and
          parse_desktop(sm).get("Desktop Action sqlite3mcRun", {}).get("Exec", "").endswith("%F"),
          "file manager integration: Dolphin service menu and Nautilus/Nemo scripts")

    # 7. remove the entries created earlier
    pr = start_gui(tool)
    ok = keys("Run with encryption", "Down", "Down", "Return")           # row 2: Remove entries...
    # checklist: check the first entry, then OK (zenity: Return toggles, Alt+O is OK)
    ok = ok and (keys("Run with encryption", "Return", "alt+o") if tool == "zenity"
                 else keys("Run with encryption", "space", "Return"))
    ok = ok and keys("Run with encryption", "Return")                      # "Removed n entries."
    ok = ok and keys("Run with encryption", "Escape")
    finish(pr)
    left = [p for p in (menu, desk) if os.path.exists(p)]
    check(ok and len(left) == 1, f"remove: one of the two entries removed ({len(left)} left)", pr.returncode)

    # 8. errors are dialogs: a file that is not a program
    junk = os.path.join(WORK, "not-a-program.txt")
    open(junk, "w").write("hello")
    pr = start_gui(tool, [junk])
    ok = keys("Run with encryption", "Return")
    finish(pr)
    check(ok and pr.returncode == 1, "a non-program: error dialog, exit 1")
    log = os.path.join(HOME, ".local", "state", "sqlite3mc-run", "messages.log")
    check(os.path.exists(log) and "not a program" in open(log).read(), "and logged")


def test_launcher_question(tool):
    print(f"{tool}: launcher without terminal, a program with its own SQLite")
    src = os.path.join(WORK, "static.c")
    with open(src, "w") as f:
        f.write('#include "sqlite3.h"\n#include <stdio.h>\nint main(){printf("%s\\n", sqlite3_libversion());return 0;}\n')
    exe = os.path.join(WORK, "static-app")
    if not os.path.exists(exe):
        amalg = os.path.join(HERE, "..", "..", "src")
        subprocess.run(["cc", "-O0", "-w", "-I", amalg, src, os.path.join(amalg, "sqlite3.c"), "-o", exe,
                        "-lpthread", "-lm"], check=True)
    env = env0(tool)
    pr = subprocess.Popen([RUN, exe], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, start_new_session=True)
    ok = keys("sqlite3mc-run", "Escape")      # Cancel on "Run anyway?"
    out, err = pr.communicate(timeout=60)
    check(ok and pr.returncode == 1 and out == "", "'Run anyway?' dialog, Cancel: not started", err[-200:])
    pr = subprocess.Popen([RUN, exe], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, start_new_session=True)
    ok = keys("sqlite3mc-run", "Return") if tool == "zenity" else keys("sqlite3mc-run", "Return")
    out, err = pr.communicate(timeout=60)
    check(ok and pr.returncode == 0 and out.strip().startswith("3."), "'Run anyway': started", err[-200:])
    # At its exit the library reports that the program used its own SQLite: in a dialog of
    # its own (detached; dismissed here, or it would take the next test's keys) and in the log
    log = os.path.join(env["XDG_STATE_HOME"], "sqlite3mc-run", "messages.log")
    ok = keys("sqlite3mc-run", "Return")
    text = open(log).read() if os.path.exists(log) else ""
    check(ok and window_gone("sqlite3mc-run") and "did not use SQLite3 Multiple Ciphers" in text,
          "exit: 'used its own SQLite' dialog and log entry", text[-200:])


def main():
    os.makedirs(WORK, exist_ok=True)
    xvfb = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", "1280x1024x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        for t in TOOLS:
            test_tool(t)
            test_launcher_question(t)
    finally:
        xvfb.terminate()
        xvfb.wait()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


main()
