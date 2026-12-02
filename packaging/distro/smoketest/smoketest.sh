#!/bin/sh
# Smoke test of an installed SQLite3 Multiple Ciphers package, for any
# platform: compiles smoketest.c against the installed library with
# pkg-config, runs it, and checks the shell. If the sqlite3 shell of the
# system is installed too, it checks that it cannot read the encrypted
# database (and that both shells coexist).
#
# Usage: smoketest.sh [<work directory>]     (needs cc and pkg-config)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=${1:-$(mktemp -d)}
mkdir -p "$work"
cd "$work"
CC=${CC:-cc}
PKG_CONFIG=${PKG_CONFIG:-pkg-config}

echo "pkg-config: sqlite3mc $($PKG_CONFIG --modversion sqlite3mc)"
echo "  cflags: $($PKG_CONFIG --cflags sqlite3mc)"
echo "  libs:   $($PKG_CONFIG --libs sqlite3mc)"
# shellcheck disable=SC2046
$CC -o smoketest "$here/smoketest.c" $($PKG_CONFIG --cflags --libs sqlite3mc)
./smoketest "$work/api.db"

# The shell (remove the databases of an earlier run in the same directory)
rm -f "$work/shell.db" "$work/plain.db"
sqlite3mc "$work/shell.db" "PRAGMA key='shell key'" "CREATE TABLE t(x)" "INSERT INTO t VALUES (42)" >/dev/null
out=$(sqlite3mc "$work/shell.db" "PRAGMA key='shell key'" "SELECT x FROM t" | tail -n 1)
[ "$out" = 42 ] || { echo "FAIL: shell read back '$out'"; exit 1; }
if sqlite3mc "$work/shell.db" "SELECT x FROM t" >/dev/null 2>&1; then
  echo "FAIL: the shell read the database without the key"; exit 1
fi
echo "shell: OK ($(sqlite3mc -version | cut -c1-40)...)"

# Coexistence with the sqlite3 shell of the system, if installed
if command -v sqlite3 >/dev/null 2>&1; then
  if sqlite3 "$work/shell.db" "SELECT x FROM t" >/dev/null 2>&1; then
    echo "FAIL: the system sqlite3 read the encrypted database"; exit 1
  fi
  sqlite3 "$work/plain.db" "CREATE TABLE p(y); INSERT INTO p VALUES (7)"
  out=$(sqlite3mc "$work/plain.db" "SELECT y FROM p")
  [ "$out" = 7 ] || { echo "FAIL: sqlite3mc could not read a plain database"; exit 1; }
  echo "system sqlite3 $(sqlite3 -version | cut -d' ' -f1): coexists, cannot read the encrypted database: OK"
fi
echo "smoketest.sh: all OK"
