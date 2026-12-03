#!/usr/bin/env python3
"""
Tests of sqlite3mc-run with real, unchanged programs (python3 here; the
sqlite3 CLI, Tcl, PHP, Ruby and Perl in podman-apps.sh; GUI dialogs in
gui-tests.py; crashes in crash-test.py). Linux, the BSDs and macOS.

Usage: run-tests.py BUILDDIR WORKDIR [test-name-substring...]

BUILDDIR holds libsqlite3.so.0 (macOS: libsqlite3.dylib) and sqlite3mc-run
(make BUILDDIR=...). WORKDIR is created; use a tmpfs. Prints one line per
check and a summary; exit status 1 if a check failed, 77 if the tests can't
run (see preflight).

On macOS the Python running this script is the one tested, so it must accept
the DYLD_* variables and load SQLite as a library: Homebrew's python3 does;
/usr/bin/python3 (System Integrity Protection) and the python.org Python
(SQLite inside its _sqlite3 module) don't, and the run stops with a reason.
No dialog is shown: osascript is replaced by a stand-in that fails, as
without a GUI session.
"""

import os
import pty
import re
import select
import shutil
import sqlite3
import subprocess
import sys
import time

DARWIN = sys.platform == "darwin"
BUILD = os.path.abspath(sys.argv[1])
WORK = os.path.abspath(sys.argv[2])
ONLY = sys.argv[3:]
LIB = os.path.join(BUILD, "libsqlite3.dylib" if DARWIN else "libsqlite3.so.0")
RUN = os.path.join(BUILD, "sqlite3mc-run")
HERE = os.path.dirname(os.path.abspath(__file__))
ASKPASS = os.path.join(WORK, "askpass-test")

passed = 0
failed = 0
timings = []


def check(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {what}")
    else:
        failed += 1
        print(f"  FAIL {what} {detail}")


# The variable that preloads a library (what the launcher sets, see sqlite3mc-run.in)
PRELOAD = "DYLD_INSERT_LIBRARIES" if DARWIN else "LD_PRELOAD"
STUBS = os.path.join(WORK, "stubs")


def base_env():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("SQLITE3MC_") or k in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
                                               "DISPLAY", "WAYLAND_DISPLAY"):
            del env[k]
    env["SQLITE3MC_RUN_DECISIONS"] = os.path.join(WORK, "decisions")
    env["SQLITE3MC_RUN_GUI_ERRORS"] = "0"     # messages on stderr only (the tests read them there)
    if DARWIN:
        # Without DISPLAY a Linux run has no GUI. On macOS osascript is always there: the library
        # gets a GUI helper that does not exist (no GUI to ask with), and osascript in PATH is a
        # stand-in that fails, for the launcher's dialogs and the library's notifications.
        env["SQLITE3MC_RUN_GUI"] = "sqlite3mc-test-no-gui"
        env["PATH"] = STUBS + os.pathsep + env.get("PATH", "")
    if os.environ.get("TEST_PRELOAD"):
        env[PRELOAD] = os.environ["TEST_PRELOAD"]   # e.g. the ASan runtime for a sanitizer build
    return env


def mc_python(code, cwd=None):
    """Run python code with the SQLite3 Multiple Ciphers library, hooks inactive."""
    env = base_env()
    env[PRELOAD] = LIB + (":" + os.environ["TEST_PRELOAD"] if os.environ.get("TEST_PRELOAD") else "")
    if DARWIN:
        env["DYLD_LIBRARY_PATH"] = BUILD   # replaces libsqlite3.dylib / libsqlite3.0.dylib by leaf name
    r = subprocess.run([sys.executable, "-c", code], env=env, cwd=cwd or WORK,
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"mc_python failed: {r.stderr}")
    return r.stdout


def preflight():
    """The tests create and read encrypted databases with this Python and our library (mc_python),
    and run this Python through the launcher. Returns None, or why that can't work here."""
    if not os.path.exists(LIB):
        return f"{LIB} is missing (make BUILDDIR=...{' OS=Darwin' if DARWIN else ''})"
    try:
        out = mc_python("import sqlite3; print(sqlite3.connect(':memory:').execute('select sqlite3mc_version()').fetchone()[0])")
    except RuntimeError:
        out = ""
    if "Multiple Ciphers" not in out:
        why = f"{sys.executable} does not use {LIB} when it is preloaded"
        if DARWIN:
            why += (" (System Integrity Protection or the hardened runtime remove DYLD_* variables, e.g. for"
                    " /usr/bin/python3; or its sqlite3 module contains SQLite, e.g. the python.org Python):"
                    " run this script with Homebrew's python3")
        return why
    return None


def create_db(path, pragmas=(), key=None, rows=50, wal=False, blob=100):
    for suffix in ("", "-journal", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    code = f"""
import sqlite3
c = sqlite3.connect({path!r}, isolation_level=None)
for p in {list(pragmas)!r}:
    c.execute(p).fetchall()
if {key!r} is not None:
    c.execute("PRAGMA key=" + repr({key!r})).fetchall()
if {wal!r}:
    c.execute("PRAGMA journal_mode=WAL").fetchall()
c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, x)")
c.execute("BEGIN")
for i in range({rows}):
    c.execute("INSERT INTO t(x) VALUES(randomblob({blob}))")
c.execute("COMMIT")
c.close()
"""
    mc_python(code)


def read_plain(path):
    """Row count read by the system SQLite (no encryption), or None."""
    env = base_env()
    code = f"""
import sqlite3, sys
try:
    c = sqlite3.connect('file:' + {path!r} + '?mode=ro', uri=True)
    print(c.execute('select count(*) from t').fetchone()[0])
    print(c.execute('pragma integrity_check').fetchone()[0])
except Exception as e:
    print('ERR', e)
"""
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True).stdout.split("\n")
    if out[0].startswith("ERR") or len(out) < 2 or out[1] != "ok":
        return None
    return int(out[0])


def read_key(path, key, pragmas=()):
    """Row count read with SQLite3 Multiple Ciphers and the key, or None."""
    code = f"""
import sqlite3
try:
    c = sqlite3.connect({path!r})
    for p in {list(pragmas)!r}:
        c.execute(p).fetchall()
    c.execute("PRAGMA key=" + repr({key!r})).fetchall()
    n = c.execute('select count(*) from t').fetchone()[0]
    ic = c.execute('pragma integrity_check').fetchone()[0]
    print(n if ic == 'ok' else 'BAD')
except Exception as e:
    print('ERR', e)
"""
    out = mc_python(code).strip()
    return int(out) if out.isdigit() else None


class Wrapped:
    def __init__(self, rc, out, err, asks):
        self.rc, self.out, self.err, self.asks = rc, out, err, asks

    def kinds(self):
        return [a.split("\t")[0] for a in self.asks]


def run_wrapped(argv, answers="", opts=(), env_extra=None, cwd=None, timeout=120, ui_askpass=True, stdin=None,
                verbose=True):
    log = os.path.join(WORK, "ask.log")
    for f in (log, log + ".count"):
        if os.path.exists(f):
            os.remove(f)
    env = base_env()
    env["ASKPASS_LOG"] = log
    env["ASKPASS_ANSWERS"] = answers
    if env_extra:
        env.update(env_extra)
    cmd = [RUN] + (["-v"] if verbose else []) + (["--askpass=" + ASKPASS] if ui_askpass else []) + list(opts) + ["--"] + list(argv)
    r = subprocess.run(cmd, env=env, cwd=cwd or WORK, capture_output=True, text=True, timeout=timeout,
                       stdin=stdin if stdin is not None else subprocess.DEVNULL, start_new_session=True)
    asks = open(log).read().splitlines() if os.path.exists(log) else []
    if "Sanitizer" in r.stderr or "runtime error:" in r.stderr:
        check(False, "sanitizer report", r.stderr[-2000:])
    return Wrapped(r.returncode, r.stdout, r.stderr, asks)


def py_app(code):
    return [sys.executable, "-c", code]


READ_APP = """
import sqlite3, sys
for f in sys.argv[1:]:
    c = sqlite3.connect(f)
    print(c.execute('select count(*) from t').fetchone()[0])
"""

WRITE_APP = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])          # default: implicit BEGIN before the INSERT
c.execute("INSERT INTO t(x) VALUES('written')")
c.commit()
print(c.execute('select count(*) from t').fetchone()[0])
print(c.execute('pragma journal_mode').fetchone()[0])
"""

# Formats to detect: (name, pragmas used to create the database)
FORMATS = [
    ("chacha20", ["PRAGMA cipher='chacha20'"]),
    ("chacha20-legacy(sqleet)", ["PRAGMA cipher='chacha20'", "PRAGMA legacy=1"]),
    ("sqlcipher(v4 mc-format)", ["PRAGMA cipher='sqlcipher'"]),
    ("sqlcipher-legacy4(SQLCipher 4)", ["PRAGMA cipher='sqlcipher'", "PRAGMA legacy=4"]),
    ("sqlcipher-legacy3(SQLCipher 3)", ["PRAGMA cipher='sqlcipher'", "PRAGMA legacy=3"]),
    ("sqlcipher-legacy1", ["PRAGMA cipher='sqlcipher'", "PRAGMA legacy=1"]),
    ("aes128cbc", ["PRAGMA cipher='aes128cbc'"]),
    ("aes256cbc", ["PRAGMA cipher='aes256cbc'"]),
    ("aes256cbc-legacy(wxSQLite3)", ["PRAGMA cipher='aes256cbc'", "PRAGMA legacy=1"]),
    ("aes128cbc-legacy(wxSQLite3)", ["PRAGMA cipher='aes128cbc'", "PRAGMA legacy=1"]),
    ("rc4(System.Data.SQLite)", ["PRAGMA cipher='rc4'"]),
    ("ascon128", ["PRAGMA cipher='ascon128'"]),
    ("aegis(default aegis-256)", ["PRAGMA cipher='aegis'"]),
    ("aegis-128l", ["PRAGMA cipher='aegis'", "PRAGMA algorithm='aegis-128l'"]),
    ("aes256gcm(argon2)", ["PRAGMA cipher='aes256gcm'"]),
    ("aes256gcm(pbkdf2)", ["PRAGMA cipher='aes256gcm'", "PRAGMA kdf='pbkdf2-hmac-sha512'"]),
    ("aes256gcm(xaes)", ["PRAGMA cipher='aes256gcm'", "PRAGMA algorithm='xaes-256-gcm'"]),
]


def test_detect():
    print("detect: open encrypted databases of each format, password asked once")
    for i, (name, pragmas) in enumerate(FORMATS):
        path = os.path.join(WORK, f"fmt{i}.db")
        create_db(path, pragmas, key=f"pw{i}", rows=20)
        t0 = time.time()
        w = run_wrapped(py_app(READ_APP) + [path], answers=f"pw{i}")
        dt = time.time() - t0
        m = re.search(r"detected format (\S+)", w.err)
        timings.append((name, dt, m.group(1) if m else "-"))
        check(w.rc == 0 and w.out.strip() == "20" and len(w.asks) == 1,
              f"{name}: detected as {m.group(1) if m else '?'} in {dt:.2f}s", w.err[-400:])
    # wrong password: the time of a full round of tries for the worst header class
    path = os.path.join(WORK, "fmt-wrong.db")
    create_db(path, ["PRAGMA cipher='aes256gcm'"], key="right", rows=5)
    t0 = time.time()
    w = run_wrapped(py_app(READ_APP) + [path], answers="wrong|right")
    timings.append(("aes256gcm: one wrong password (all 28-byte formats)", time.time() - t0, ""))
    path = os.path.join(WORK, "fmt-wrong2.db")
    create_db(path, ["PRAGMA cipher='sqlcipher'", "PRAGMA legacy=4"], key="right", rows=5)
    t0 = time.time()
    w = run_wrapped(py_app(READ_APP) + [path], answers="wrong|right")
    timings.append(("legacy header: one wrong password (all legacy formats)", time.time() - t0, ""))


def test_once_per_file():
    print("prompt once: same file opened 3 times, a second file with the same password")
    a = os.path.join(WORK, "once-a.db")
    b = os.path.join(WORK, "once-b.db")
    create_db(a, ["PRAGMA cipher='chacha20'"], key="same", rows=7)
    create_db(b, ["PRAGMA cipher='sqlcipher'", "PRAGMA legacy=4"], key="same", rows=8)
    w = run_wrapped(py_app(READ_APP) + [a, a, a, b], answers="same")
    check(w.rc == 0 and w.out.split() == ["7", "7", "7", "8"], "all reads succeed", w.err)
    check(len(w.asks) == 1, f"asked once ({len(w.asks)})")
    check("remembered password" in w.err and "password entered earlier" in w.err, "remembered / reused", w.err)


def test_wrong_password():
    print("wrong password: asked again; three wrong ones fail with a clear error")
    p = os.path.join(WORK, "wrong.db")
    create_db(p, ["PRAGMA cipher='chacha20'"], key="right", rows=3)
    w = run_wrapped(py_app(READ_APP) + [p], answers="bad|right")
    check(w.rc == 0 and w.out.strip() == "3" and len(w.asks) == 2, "second attempt opens", w.err)
    check("Wrong password" in w.asks[1] if len(w.asks) > 1 else False, "second prompt says why")
    w = run_wrapped(py_app(READ_APP) + [p], answers="bad1|bad2|bad3|right")
    check(w.rc != 0 and len(w.asks) == 3, "fails after 3 attempts", f"rc={w.rc} asks={len(w.asks)}")
    check("wrong password for" in w.err, "error message names the reason", w.err[-300:])


def test_cancel():
    print("cancel: encrypted database stays unopened with an error")
    p = os.path.join(WORK, "cancel.db")
    create_db(p, ["PRAGMA cipher='chacha20'"], key="right", rows=3)
    w = run_wrapped(py_app(READ_APP) + [p], answers="CANCEL")
    check(w.rc != 0 and "cancelled" in w.err, "open fails, message says cancelled", w.err[-300:])


def check_encrypted(path, key, rows, what):
    check(read_plain(path) is None, f"{what}: system SQLite can't read it")
    n = read_key(path, key)
    check(n == rows, f"{what}: readable with the new password ({n} rows)")


def test_encrypt_rollback():
    print("encrypt on first write: rollback journal database, Python's implicit BEGIN")
    p = os.path.join(WORK, "enc-rj.db")
    create_db(p, rows=200, blob=500)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="encrypt|newpw|newpw")
    check(w.rc == 0 and w.out.split() == ["201", "delete"], "write succeeded", w.out + w.err)
    check(w.kinds() == ["choice", "newpassword", "repeat"], f"asked: {w.kinds()}")
    check_encrypted(p, "newpw", 201, "rollback")
    check(not os.path.exists(p + "-journal"), "no journal left")
    # The next run asks for the password, not the question
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="newpw")
    check(w.rc == 0 and w.out.split()[0] == "202" and w.kinds() == ["password"], "reopen: password only", w.err)


def test_encrypt_wal():
    print("encrypt on first write: WAL database (WAL left for the rekey, restored)")
    p = os.path.join(WORK, "enc-wal.db")
    create_db(p, rows=200, blob=500, wal=True)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="encrypt|walpw|walpw")
    check(w.rc == 0 and w.out.split() == ["201", "wal"], "write succeeded, still WAL", w.out + w.err)
    check_encrypted(p, "walpw", 201, "WAL")
    with open(p, "rb") as f:
        h = f.read(24)
    check(h[18] == 2 and h[19] == 2, "file header says WAL")


def test_encrypt_new():
    print("encrypt on first write: new database created by the program")
    p = os.path.join(WORK, "enc-new.db")
    for s in ("", "-journal"):
        if os.path.exists(p + s):
            os.remove(p + s)
    app = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, x)")
c.executemany("INSERT INTO t(x) VALUES(?)", [(i,) for i in range(10)])
c.commit()
print(c.execute('select count(*) from t').fetchone()[0])
"""
    w = run_wrapped(py_app(app) + [p], answers="encrypt|newdb|newdb")
    check(w.rc == 0 and w.out.strip() == "10", "program ran", w.err)
    check_encrypted(p, "newdb", 10, "new database")
    print("encrypt on first write: new WAL database (PRAGMA journal_mode=WAL first)")
    p = os.path.join(WORK, "enc-new-wal.db")
    for s in ("", "-journal", "-wal", "-shm"):
        if os.path.exists(p + s):
            os.remove(p + s)
    app2 = app.replace('c = sqlite3.connect(sys.argv[1])', 'c = sqlite3.connect(sys.argv[1])\nc.execute("PRAGMA journal_mode=WAL")')
    w = run_wrapped(py_app(app2) + [p], answers="encrypt|newwal|newwal")
    check(w.rc == 0 and w.out.strip() == "10", "program ran", w.err)
    check_encrypted(p, "newwal", 10, "new WAL database")


def test_later_never():
    print("not now: stays plaintext, asked once per process; never: recorded")
    p = os.path.join(WORK, "later.db")
    create_db(p, rows=5)
    app = WRITE_APP.replace('c.commit()', 'c.commit()\nc.execute("INSERT INTO t(x) VALUES(2)"); c.commit()')
    w = run_wrapped(py_app(app) + [p], answers="later")
    check(w.rc == 0 and w.out.split()[0] == "7" and len(w.asks) == 1, "two writes, one question", w.err)
    check(read_plain(p) == 7, "still plaintext")
    dec = os.path.join(WORK, "decisions")
    if os.path.exists(dec):
        os.remove(dec)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="never")
    check(w.rc == 0 and read_plain(p) == 8, "never: plaintext write")
    check(os.path.exists(dec) and os.path.realpath(p) in open(dec).read(), "recorded in the decisions file")
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="encrypt|x|x")
    check(w.rc == 0 and len(w.asks) == 0 and read_plain(p) == 9, "next run: not asked")


def test_choice_answers():
    print("askpass answers to the choice question: short forms accepted, unknown ones warned about")
    p = os.path.join(WORK, "choice.db")
    for answer, encrypted in (("  Yes ", True), ("N", False)):
        create_db(p, rows=5)
        w = run_wrapped(py_app(WRITE_APP) + [p], answers=f"{answer}|chpw|chpw")
        ok = read_plain(p) is None if encrypted else read_plain(p) == 6
        check(w.rc == 0 and ok and "not understood" not in w.err, f"answer {answer.strip()!r}", w.err[-300:])
    # An askpass program that only knows passwords answers the question with one
    create_db(p, rows=5)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="hunter2")
    check(w.rc == 0 and read_plain(p) == 6 and len(w.asks) == 1, "unknown answer: not now, plaintext write", w.err[-300:])
    check("not understood" in w.err and "encrypt, later or never" in w.err, "unknown answer: warning names the answers",
          w.err[-300:])
    check("hunter2" not in w.err, "the answer (maybe a password) is not shown")


def test_password_mismatch():
    print("new password typed differently twice: asked again")
    p = os.path.join(WORK, "mismatch.db")
    create_db(p, rows=5)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="encrypt|aaa|bbb|ccc|ccc")
    check(w.rc == 0 and w.kinds() == ["choice", "newpassword", "repeat", "newpassword", "repeat"], f"asked: {w.kinds()}")
    check_encrypted(p, "ccc", 6, "mismatch")


def test_policy():
    print("policy: excluded directory, include list")
    d = os.path.join(WORK, "excl")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "x.db")
    create_db(p, rows=5)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="encrypt|x|x", opts=["--exclude=" + d])
    check(w.rc == 0 and len(w.asks) == 0 and read_plain(p) == 6, "excluded: not asked, plaintext", w.err)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="encrypt|x|x", opts=["--include=" + os.path.join(WORK, "other")])
    check(w.rc == 0 and len(w.asks) == 0 and read_plain(p) == 7, "not included: not asked", w.err)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="x", opts=["--encrypt=never"])
    check(w.rc == 0 and len(w.asks) == 0 and read_plain(p) == 8, "--encrypt=never")


def test_no_ui():
    print("no UI at all (no terminal, no display, no askpass): fail safe")
    p = os.path.join(WORK, "noui-enc.db")
    create_db(p, ["PRAGMA cipher='chacha20'"], key="k", rows=3)
    w = run_wrapped(py_app(READ_APP) + [p], ui_askpass=False)
    check(w.rc != 0 and "no way to ask for the password" in w.err, "encrypted: open fails with reason", w.err[-300:])
    q = os.path.join(WORK, "noui-plain.db")
    create_db(q, rows=3)
    w = run_wrapped(py_app(WRITE_APP) + [q], ui_askpass=False)
    check(w.rc == 0 and read_plain(q) == 4 and "stays unencrypted" in w.err, "plaintext: write done, warned", w.err[-300:])
    w = run_wrapped(py_app(WRITE_APP) + [q], ui_askpass=False, opts=["--encrypt=always"])
    check(w.rc != 0 and "SQLITE3MC_RUN_ENCRYPT=always" in w.err and read_plain(q) == 4, "--encrypt=always: write refused",
          w.err[-300:])


def test_always_cancel():
    print("--encrypt=always: no question; cancel makes the write fail")
    p = os.path.join(WORK, "always.db")
    create_db(p, rows=3)
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="CANCEL", opts=["--encrypt=always"])
    check(w.rc != 0 and "cancelled" in w.err and read_plain(p) == 3, "write refused, nothing written", w.err[-300:])
    w = run_wrapped(py_app(WRITE_APP) + [p], answers="al|al", opts=["--encrypt=always"])
    check(w.rc == 0 and w.kinds() == ["newpassword", "repeat"], "no question, encrypted", w.err)
    check_encrypted(p, "al", 4, "always")


def test_busy_connection():
    print("busy connection: a SELECT still running during the first write -> postponed, encrypted later")
    p = os.path.join(WORK, "busy.db")
    create_db(p, rows=10)
    app = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
cur = c.execute('select id from t')
cur.fetchone()                                  # statement still active
c.execute("INSERT INTO t(x) VALUES('during select')")
cur.fetchall()
c.execute("INSERT INTO t(x) VALUES('after')")   # idle now
print(c.execute('select count(*) from t').fetchone()[0])
"""
    w = run_wrapped(py_app(app) + [p], answers="encrypt|busy|busy")
    check(w.rc == 0 and w.out.strip() == "12", "both writes done", w.err)
    check("postponed" in w.err, "postponement reported")
    check_encrypted(p, "busy", 12, "busy")


def test_attach():
    print("ATTACH: an encrypted database attached to a plaintext one")
    a = os.path.join(WORK, "att-main.db")
    b = os.path.join(WORK, "att-aux.db")
    create_db(a, rows=2)
    create_db(b, ["PRAGMA cipher='aegis'"], key="auxpw", rows=4)
    app = f"""
import sqlite3
c = sqlite3.connect({a!r})
c.execute("ATTACH ? AS aux", ({b!r},))
print(c.execute('select count(*) from main.t').fetchone()[0], c.execute('select count(*) from aux.t').fetchone()[0])
"""
    w = run_wrapped(py_app(app), answers="auxpw")
    check(w.rc == 0 and w.out.split() == ["2", "4"] and len(w.asks) == 1, "attached and read", w.err)


STATE_SQL = ("SELECT count(*) || ':' || sum(length(b)) || ':' || sum(a * unicode(substr(b, 1 + a % 17, 1))) "
             "FROM t")


def read_state(path, key, pragmas=()):
    """STATE_SQL read with SQLite3 Multiple Ciphers and the key (rolls a hot journal back), or the error."""
    code = f"""
import sqlite3
try:
    c = sqlite3.connect({path!r})
    for p in {list(pragmas)!r}:
        c.execute(p).fetchall()
    c.execute("PRAGMA key=" + repr({key!r})).fetchall()
    print(c.execute({STATE_SQL!r}).fetchone()[0])
except Exception as e:
    print('ERR', e)
"""
    return mc_python(code).strip()


def test_hot_journal():
    print("hot journal of an encrypted database: a wrong password first never damages it")
    # Journals of this version: rolled back as stored, whatever key the probes use
    # (a writer killed in the middle of a transaction that spilled pages to the file)
    for cipher in ("chacha20", "aes256cbc"):
        p = os.path.join(WORK, f"hot-{cipher}.db")
        for suffix in ("", "-journal"):
            if os.path.exists(p + suffix):
                os.remove(p + suffix)
        code = f"""
import sqlite3, os
c = sqlite3.connect({p!r}, isolation_level=None)
c.execute("PRAGMA cipher={cipher!r}").fetchall()
c.execute("PRAGMA key='right'").fetchall()
c.execute("CREATE TABLE t(a INTEGER PRIMARY KEY, b)")
c.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400) "
          "INSERT INTO t(b) SELECT printf('%.500c', 'x') FROM n")
print(c.execute({STATE_SQL!r}).fetchone()[0], flush=True)
c.execute("PRAGMA cache_size=5")
c.execute("BEGIN")
c.execute("UPDATE t SET b = upper(b) || 'y'")
c.execute("DELETE FROM t WHERE a > 300")
os._exit(0)
"""
        before = mc_python(code).strip()
        hot = os.path.exists(p + "-journal")
        w = run_wrapped(py_app(READ_APP) + [p], answers="wrong|right")
        after = read_state(p, "right", [f"PRAGMA cipher={cipher!r}"])
        check(hot and w.rc == 0 and len(w.asks) == 2 and after == before,
              f"{cipher}: journal of this version, wrong then right password: state {after}, expected {before}",
              f"hot={hot} rc={w.rc} asks={len(w.asks)} {w.err[-300:]}")
    # Journals of a version before the pager hooks: their checksums cover the plaintext,
    # so only the right key rolls them back (fixtures of test/pagerhooktest.c)
    fixtures = os.path.join(HERE, "..", "..", "test")
    for cipher in ("chacha20", "aes256cbc", "rc4"):
        src = os.path.join(fixtures, f"oldjournal-{cipher}.db3")
        if not os.path.exists(src):
            check(False, f"{cipher}: fixture {src} not found")
            continue
        p = os.path.join(WORK, f"oldjournal-{cipher}.db")
        shutil.copyfile(src, p)
        shutil.copyfile(src + "-journal", p + "-journal")
        pragmas = [f"PRAGMA cipher={cipher!r}"] + (["PRAGMA legacy_page_size=1024"] if cipher == "rc4" else [])
        opts = ["--try=rc4:legacy_page_size=1024"] if cipher == "rc4" else []
        w = run_wrapped(py_app(READ_APP) + [p], answers="wrong|oldjournal-key", opts=opts)
        after = read_state(p, "oldjournal-key", pragmas)
        check(w.rc == 0 and w.out.strip() == "40" and len(w.asks) == 2 and after == "40:6711:50358"
              and not os.path.exists(p + "-journal"),
              f"{cipher}: journal of an older version, wrong then right password: state {after}",
              f"rc={w.rc} asks={len(w.asks)} {w.err[-300:]}")


def test_tty():
    print("terminal prompt (pty): echo off, prompt shows the file")
    p = os.path.join(WORK, "tty.db")
    create_db(p, ["PRAGMA cipher='chacha20'"], key="ttypw", rows=6)
    env = base_env()
    env["TERM"] = "dumb"
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(RUN, [RUN, sys.executable, "-c", READ_APP, p], env)
    out = b""
    sent = False
    deadline = time.time() + 60
    while time.time() < deadline:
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
                os.write(fd, b"ttypw\n")
                sent = True
    _, status = os.waitpid(pid, 0)
    text = out.decode(errors="replace")
    check(sent and os.WEXITSTATUS(status) == 0 and text.strip().endswith("6"), "password read from the terminal", text[-300:])
    check("ttypw" not in text, "password not echoed")
    check(p in text, "prompt names the database")


AMALG = os.path.join(HERE, "..", "..", "src")
_own_sqlite = {}


def own_sqlite(kind):
    """Programs with SQLite compiled in (plain SQLite, not ours), built once:
    "exe": a program that prints the SQLite version (opens no database);
    "lib": a shared library with SQLite inside and one exported function
    own_write(path), which creates a table in a database: what the _sqlite3
    module of the python.org Python on macOS is, a module with its own SQLite.
    Returns the path, or None if the build failed."""
    if not _own_sqlite:
        obj = os.path.join(WORK, "own-sqlite3.o")
        r = subprocess.run(["cc", "-O0", "-w", "-fPIC", "-fvisibility=hidden", "-c", os.path.join(AMALG, "sqlite3.c"),
                            "-o", obj], capture_output=True, text=True)
        if r.returncode != 0:
            check(False, "build SQLite for the programs with their own SQLite", r.stderr[-300:])
            _own_sqlite["exe"] = _own_sqlite["lib"] = None
            return None
        src = os.path.join(WORK, "static.c")
        with open(src, "w") as f:
            f.write('#include "sqlite3.h"\n#include <stdio.h>\nint main(){printf("%s\\n", sqlite3_libversion());return 0;}\n')
        exe = os.path.join(WORK, "static-app")
        r = subprocess.run(["cc", "-w", "-I", AMALG, src, obj, "-o", exe, "-lpthread", "-lm"], capture_output=True, text=True)
        _own_sqlite["exe"] = exe if r.returncode == 0 else None
        src = os.path.join(WORK, "ownlib.c")
        with open(src, "w") as f:
            f.write('#include "sqlite3.h"\n__attribute__((visibility("default"))) int own_write(const char* path) {\n'
                    '  sqlite3* db; int rc = sqlite3_open(path, &db);\n'
                    '  if (rc == SQLITE_OK) rc = sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES(1)", 0, 0, 0);\n'
                    '  sqlite3_close(db); return rc;\n}\n')
        lib = os.path.join(WORK, "libownsqlite" + (".dylib" if DARWIN else ".so"))
        r = subprocess.run(["cc", "-w", "-shared", "-fPIC", "-I", AMALG, src, obj, "-o", lib, "-lpthread", "-lm"],
                           capture_output=True, text=True)
        _own_sqlite["lib"] = lib if r.returncode == 0 else None
        if r.returncode != 0:
            check(False, "build a library with its own SQLite", r.stderr[-300:])
    return _own_sqlite[kind]


def test_static_detection():
    print("programs the wrapper can't affect are recognized")
    exe = own_sqlite("exe")
    if exe is None:
        return
    w = run_wrapped([exe])
    check("contains its own copy of SQLite" in w.err, "statically linked SQLite: warning", w.err)
    r = subprocess.run([RUN, "--check", exe], capture_output=True, text=True)
    check(r.returncode == 1, "--check exits 1")
    r = subprocess.run([RUN, "--check", sys.executable], capture_output=True, text=True)
    check(r.returncode == 0, "--check python3 exits 0", r.stderr)


def test_own_sqlite():
    print("a program that uses its own SQLite instead of ours is reported (at the start or at its exit)")
    exe, lib = own_sqlite("exe"), own_sqlite("lib")
    if exe is None or lib is None:
        return
    # A module with SQLite inside, loaded at run time (like python.org's _sqlite3 on macOS):
    # the launcher can't see it before the start, the library reports it at exit
    p = os.path.join(WORK, "own.db")
    app = py_app(f"import ctypes, sys; sys.exit(ctypes.CDLL({lib!r}).own_write(sys.argv[1].encode()))") + [p]
    for f in (p, p + "-journal"):
        if os.path.exists(f):
            os.remove(f)
    w = run_wrapped(app, answers="encrypt|x|x")
    check(w.rc == 0 and len(w.asks) == 0 and read_plain(p) == 1, "module: runs, database plaintext, nothing asked", w.err[-300:])
    # The name only: macOS may report the path with symbolic links resolved (/private/var/...)
    check("did not use SQLite3 Multiple Ciphers" in w.err and os.path.basename(lib) in w.err and "NOT encrypted" in w.err,
          "module: warning at exit names the file", w.err[-400:])
    os.remove(p)
    w = run_wrapped(app, opts=["--encrypt=always"])
    check(w.rc == 125 and "NOT encrypted" in w.err and "125" in w.err, "module, --encrypt=always: exit status 125",
          f"rc={w.rc} {w.err[-300:]}")
    w = run_wrapped(app, verbose=False)
    check("NOT encrypted" in w.err, "module: warned without -v too", w.err[-300:])
    # Statically linked: the launcher warns before the start, and refuses with --encrypt=always
    w = run_wrapped([exe])
    check(w.rc == 0 and "contains its own copy of SQLite" in w.err and "did not use SQLite3 Multiple Ciphers" in w.err,
          "static program: warned before and at exit", w.err[-400:])
    w = run_wrapped([exe], opts=["--encrypt=always"])
    check(w.rc == 1 and "not running" in w.err and w.out == "", "static program, --encrypt=always: not started",
          f"rc={w.rc} {w.err[-300:]}")
    # A Python whose sqlite3 module has SQLite inside: a stand-in interpreter that answers the
    # launcher's question for the module's path with the library above
    # (a program, not a #! script: on macOS the script's /bin/sh would be refused first, for SIP)
    fake = os.path.join(WORK, "fakepy", "python3")
    os.makedirs(os.path.dirname(fake), exist_ok=True)
    with open(fake + ".c", "w") as f:
        f.write('#include <stdio.h>\n#include <string.h>\n'
                f'int main(int argc, char** argv) {{ if (argc > 1 && strcmp(argv[1], "-I") == 0) puts("{lib}"); return 0; }}\n')
    r = subprocess.run(["cc", fake + ".c", "-o", fake], capture_output=True, text=True)
    if r.returncode != 0:
        check(False, "build a stand-in Python", r.stderr[-300:])
        return
    r = subprocess.run([RUN, "--check", fake], capture_output=True, text=True, env=base_env())
    check(r.returncode == 1 and "its sqlite3 module" in r.stderr and "contains its own copy" in r.stderr,
          "Python with a static sqlite3 module: --check warns, exits 1", r.stderr[-300:])
    w = run_wrapped([fake], opts=["--encrypt=always"])
    check(w.rc == 1 and "not running" in w.err, "Python with a static sqlite3 module, --encrypt=always: not started",
          w.err[-300:])
    # Programs that open no database: no warning; -v says so for the launched program only
    w = run_wrapped(py_app("import subprocess, sys; subprocess.run([sys.executable, '-c', 'pass'])"), opts=["--encrypt=always"])
    check(w.rc == 0 and "NOT encrypted" not in w.err, "no database opened: no warning, exit status 0", w.err[-300:])
    check(w.err.count("opened no database") == 1, "-v: 'opened no database', once (not for the child)", w.err[-300:])


def test_children():
    print("child processes: wrapped by default (and ask for themselves), --no-children")
    p = os.path.join(WORK, "child.db")
    create_db(p, ["PRAGMA cipher='chacha20'"], key="childpw", rows=4)
    app = f"""
import subprocess, sys
r = subprocess.run([sys.executable, "-c", {READ_APP!r}, {p!r}], capture_output=True, text=True)
print(r.stdout.strip() or 'ERR')
"""
    w = run_wrapped(py_app(app), answers="childpw")
    check(w.out.strip() == "4" and len(w.asks) == 1, "child wrapped, asked once", w.err)
    w = run_wrapped(py_app(app), answers="childpw", opts=["--no-children"])
    check(w.out.strip() == "ERR" and len(w.asks) == 0, "--no-children: child uses the system SQLite", w.out + w.err)
    # The library removes SQLITE3MC_RUN from the environment for the children:
    # the program itself must stay wrapped
    w = run_wrapped(py_app(READ_APP) + [p], answers="childpw", opts=["--no-children"])
    check(w.out.strip() == "4" and len(w.asks) == 1, "--no-children: the program itself is still wrapped", w.out + w.err)
    # The program may reach the real program through exec, keeping its process id: Homebrew's python3 on macOS
    # is a stub that execs Python.app (the case above there), and /usr/bin/env or a script ending in exec do
    # the same. The real program must still be wrapped. (On macOS /bin/sh is SIP-protected: not tried there.)
    if sys.platform != "darwin":
        w = run_wrapped(["/bin/sh", "-c", 'exec "$0" "$@"'] + py_app(READ_APP) + [p], answers="childpw",
                        opts=["--no-children"])
        check(w.out.strip() == "4" and len(w.asks) == 1, "--no-children: still wrapped after an exec", w.out + w.err)


def test_no_terminal_messages():
    print("no terminal (launched from a desktop): messages go to the log file (no display here)")
    state = os.path.join(WORK, "state")
    shutil.rmtree(state, ignore_errors=True)
    log = os.path.join(state, "sqlite3mc-run", "messages.log")
    p = os.path.join(WORK, "noterm.db")
    create_db(p, ["PRAGMA cipher='chacha20'"], key="k", rows=3)
    extra = {"SQLITE3MC_RUN_GUI_ERRORS": "", "XDG_STATE_HOME": state}
    w = run_wrapped(py_app(READ_APP) + [p], ui_askpass=False, env_extra=extra)
    text = open(log).read() if os.path.exists(log) else ""
    check(w.rc != 0 and "no way to ask for the password" in text and "python" in text.lower(),
          "library error logged to messages.log", text[-300:])
    w = run_wrapped(["no-such-program-xyz"], env_extra=extra)
    text = open(log).read() if os.path.exists(log) else ""
    check(w.rc == 127 and "no-such-program-xyz: command not found" in text, "launcher error logged", text[-300:])


TESTS = [test_detect, test_once_per_file, test_wrong_password, test_cancel, test_encrypt_rollback,
         test_encrypt_wal, test_encrypt_new, test_later_never, test_choice_answers, test_password_mismatch, test_policy,
         test_no_ui, test_always_cancel, test_busy_connection, test_attach, test_hot_journal, test_tty,
         test_static_detection, test_own_sqlite, test_children, test_no_terminal_messages]


def main():
    os.makedirs(WORK, exist_ok=True)
    if DARWIN:
        os.makedirs(STUBS, exist_ok=True)
        with open(os.path.join(STUBS, "osascript"), "w") as f:
            f.write("#!/bin/sh\necho 'osascript stand-in (run-tests.py): no GUI' >&2\nexit 1\n")
        os.chmod(os.path.join(STUBS, "osascript"), 0o755)
    why = preflight()
    if why:
        print(f"SKIP: {why}")
        sys.exit(77)
    r = subprocess.run(["cc", "-O1", "-o", ASKPASS, os.path.join(HERE, "askpass-test.c")], capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr)
        sys.exit(2)
    for t in TESTS:
        if ONLY and not any(o in t.__name__ for o in ONLY):
            continue
        t()
    if timings:
        print("\ntimings (process start to exit, including the prompts):")
        for name, dt, det in timings:
            print(f"  {dt:6.2f}s  {name}  {det}")
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


main()
