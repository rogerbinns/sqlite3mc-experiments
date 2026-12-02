#!/usr/bin/env python3
"""
Crash during encrypt-on-first-write: kill -9 the wrapped program at random
points while sqlite3mc-run encrypts a plaintext database (rollback journal
and WAL), then check that the database is in exactly one consistent state:
either still plaintext with the old rows, or encrypted with the new password
(old rows, or old rows + the program's row), integrity_check ok.

The state is first examined through sqlite3mc-run itself (which must play
back a hot journal of plaintext records without key), then independently
with the system SQLite (plaintext) and SQLite3 Multiple Ciphers with the key.
Every few rounds the program is run again after the crash and must manage to
encrypt the recovered database.

Usage: crash-test.py BUILDDIR WORKDIR [rounds-per-mode]
"""

import os
import random
import shutil
import signal
import subprocess
import sys
import time

BUILD = os.path.abspath(sys.argv[1])
WORK = os.path.abspath(sys.argv[2])
ROUNDS = int(sys.argv[3]) if len(sys.argv) > 3 else 60
LIB = os.path.join(BUILD, "libsqlite3.so.0")
RUN = os.path.join(BUILD, "sqlite3mc-run")
HERE = os.path.dirname(os.path.abspath(__file__))
ASKPASS = os.path.join(WORK, "askpass-test")
NROWS = 3000
KEY = "crashpw"

WRITE = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("INSERT INTO t(x) VALUES('new')")
c.commit()
print("done", flush=True)
"""
READ = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print(c.execute('select count(*) from t').fetchone()[0], c.execute('pragma integrity_check').fetchone()[0])
"""


def env0():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("SQLITE3MC_") or k in ("LD_PRELOAD", "DISPLAY", "WAYLAND_DISPLAY"):
            del env[k]
    env["SQLITE3MC_RUN_DECISIONS"] = os.path.join(WORK, "decisions")
    env["SQLITE3MC_RUN_GUI_ERRORS"] = "0"     # messages on stderr only (the tests read them there)
    if os.environ.get("TEST_PRELOAD"):
        env["LD_PRELOAD"] = os.environ["TEST_PRELOAD"]   # e.g. the ASan runtime for a sanitizer build
    return env


def make_template(path, wal):
    env = env0()
    env["LD_PRELOAD"] = LIB + (":" + os.environ["TEST_PRELOAD"] if os.environ.get("TEST_PRELOAD") else "")
    subprocess.run([sys.executable, "-c", f"""
import sqlite3
c = sqlite3.connect({path!r}, isolation_level=None)
if {wal!r}: c.execute("PRAGMA journal_mode=WAL")
c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, x)")
c.execute("CREATE INDEX tx ON t(x)")
c.execute("BEGIN")
for i in range({NROWS}):
    c.execute("INSERT INTO t(x) VALUES(randomblob(3000))")
c.execute("COMMIT")
if {wal!r}: c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
"""], env=env, check=True)


def wrapped(code, db, answers, log):
    env = env0()
    env["ASKPASS_LOG"] = log
    env["ASKPASS_ANSWERS"] = answers
    for f in (log, log + ".count"):
        if os.path.exists(f):
            os.remove(f)
    return subprocess.Popen([RUN, "--askpass=" + ASKPASS, sys.executable, "-c", code, db], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)


def asked(log):
    try:
        return int(open(log + ".count").read())
    except (OSError, ValueError):
        return 0


def plain_state(db):
    r = subprocess.run([sys.executable, "-c", f"""
import sqlite3
try:
    c = sqlite3.connect('file:' + {db!r} + '?mode=ro', uri=True)
    print(c.execute('select count(*) from t').fetchone()[0], c.execute('pragma integrity_check').fetchone()[0])
except Exception as e:
    print('ERR')
"""], env=env0(), capture_output=True, text=True)
    return r.stdout.split()


def key_state(db):
    env = env0()
    env["LD_PRELOAD"] = LIB + (":" + os.environ["TEST_PRELOAD"] if os.environ.get("TEST_PRELOAD") else "")
    r = subprocess.run([sys.executable, "-c", f"""
import sqlite3
try:
    c = sqlite3.connect('file:' + {db!r} + '?mode=ro', uri=True)
    c.execute("PRAGMA key='{KEY}'").fetchall()
    print(c.execute('select count(*) from t').fetchone()[0], c.execute('pragma integrity_check').fetchone()[0])
except Exception as e:
    print('ERR')
"""], env=env, capture_output=True, text=True)
    return r.stdout.split()


def one_round(mode, template, db, delay, results, retry):
    for s in ("", "-journal", "-wal", "-shm"):
        if os.path.exists(db + s):
            os.remove(db + s)
    shutil.copy(template, db)
    log = os.path.join(WORK, "crash-ask.log")
    pr = wrapped(WRITE, db, f"encrypt|{KEY}|{KEY}", log)
    # Wait until the password has been entered twice: the encryption starts right after
    end = time.time() + 30
    while asked(log) < 3 and time.time() < end and pr.poll() is None:
        time.sleep(0.002)
    time.sleep(delay)
    finished = pr.poll() is not None
    if not finished:
        os.killpg(pr.pid, signal.SIGKILL)
    pr.wait()
    journal = os.path.exists(db + "-journal") and os.path.getsize(db + "-journal") > 0
    with open(db, "rb") as f:
        head_plain = f.read(16) == b"SQLite format 3\x00"

    # 1. Through sqlite3mc-run: recovers a plaintext hot journal without key, else asks for the key
    pr = wrapped(READ, db, KEY, log)
    out, err = pr.communicate(timeout=120)
    via = out.split()
    n_ask = asked(log)
    # 2. Independent view
    ps, ks = plain_state(db), key_state(db)
    ok_plain = ps == [str(NROWS), "ok"]
    ok_key = ks in ([str(NROWS), "ok"], [str(NROWS + 1), "ok"])
    state = "plain" if ok_plain else ("enc" if ok_key else "BROKEN")
    good = (ok_plain != ok_key) and pr.returncode == 0 and via[1:] == ["ok"] and \
           ((state == "plain" and n_ask == 0 and via[0] == str(NROWS)) or (state == "enc" and n_ask == 1))
    results.append((mode, delay, finished, journal, head_plain, state, good))
    if not good:
        print(f"  BAD {mode} delay={delay:.3f} finished={finished} journal={journal} head_plain={head_plain} "
              f"via={via} asked={n_ask} plain={ps} key={ks} err={err[-300:]!r}")
    # 3. Sometimes: run the program again; it must be able to encrypt the recovered database
    if retry and good and state == "plain":
        pr = wrapped(WRITE, db, f"encrypt|{KEY}|{KEY}", log)
        out, err = pr.communicate(timeout=120)
        ks = key_state(db)
        ok = pr.returncode == 0 and ks == [str(NROWS + 1), "ok"]
        results.append((mode + "-retry", delay, True, False, False, "enc" if ok else "BROKEN", ok))
        if not ok:
            print(f"  BAD retry after crash: rc={pr.returncode} key={ks} err={err[-300:]!r}")
    return good


def main():
    os.makedirs(WORK, exist_ok=True)
    subprocess.run(["cc", "-O1", "-o", ASKPASS, os.path.join(HERE, "askpass-test.c")], check=True)
    random.seed(int(os.environ.get("CRASH_SEED", "1")))
    results = []
    for mode in ("rollback", "wal"):
        template = os.path.join(WORK, f"template-{mode}.db")
        db = os.path.join(WORK, f"crash-{mode}.db")
        if not os.path.exists(template):
            make_template(template, mode == "wal")
        # Calibrate: how long does the encryption take without a crash?
        shutil.copy(template, db)
        for s in ("-journal", "-wal", "-shm"):
            if os.path.exists(db + s):
                os.remove(db + s)
        log = os.path.join(WORK, "crash-ask.log")
        t0 = None
        pr = wrapped(WRITE, db, f"encrypt|{KEY}|{KEY}", log)
        while asked(log) < 3 and pr.poll() is None:
            time.sleep(0.002)
        t0 = time.time()
        pr.wait()
        total = time.time() - t0
        print(f"{mode}: encryption of {os.path.getsize(template) // 1024} KiB takes {total:.3f}s; {ROUNDS} crashes in [0, {total * 1.1:.3f}s]")
        for i in range(ROUNDS):
            delay = random.uniform(0, total * 1.1)
            one_round(mode, template, db, delay, results, retry=(i % 5 == 0))
    by = {}
    for mode, delay, finished, journal, head_plain, state, good in results:
        k = (mode, state, "finished" if finished else ("hot journal" if journal else "no journal"))
        by[k] = by.get(k, 0) + 1
    print("\noutcomes (mode, state after recovery, situation at the kill): count")
    for k in sorted(by):
        print(f"  {k}: {by[k]}")
    bad = sum(1 for r in results if not r[-1])
    print(f"\n{len(results) - bad} consistent, {bad} inconsistent")
    sys.exit(1 if bad else 0)


main()
