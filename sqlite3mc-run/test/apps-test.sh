#!/bin/sh
# Unchanged programs of a Linux distribution under sqlite3mc-run: the sqlite3
# CLI, Tcl (libsqlite3-tcl), PHP (SQLite3 and PDO), Ruby (sqlite3 gem), Perl
# (DBD::SQLite) and Python. For each: open an encrypted database (format
# detected, password asked once), and encrypt a plaintext database on the
# first write (rollback journal and WAL).
#
# Usage: apps-test.sh BUILDDIR WORKDIR
# Runs where these programs are installed (see podman-apps.sh). Prints one
# line per check; exit status 1 if a check failed.

B=$(cd "$1" && pwd)
W=$2
mkdir -p "$W" && W=$(cd "$W" && pwd)
LIB=$B/libsqlite3.so.0
RUN=$B/sqlite3mc-run
HERE=$(cd "$(dirname "$0")" && pwd)
cc -O1 -o "$W/askpass-test" "$HERE/askpass-test.c" || exit 2
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }

export SQLITE3MC_RUN_GUI_ERRORS=0 SQLITE3MC_RUN_DECISIONS=$W/decisions
export ASKPASS_LOG=$W/ask.log

# mc SQL...: run SQL with SQLite3 Multiple Ciphers (hooks inactive) via python
mcsql() {
  db=$1; shift
  LD_PRELOAD=$LIB python3 - "$db" "$@" <<'EOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
for s in sys.argv[2:]:
    for r in c.execute(s).fetchall():
        print(*r)
EOF
}
plain_count() { python3 -c "import sqlite3,sys; print(sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True).execute('select count(*) from t').fetchone()[0])" "$1" 2>/dev/null || echo ERR; }
key_count() { mcsql "$1" "PRAGMA key='$2'" "select count(*) from t" 2>/dev/null | tail -1 || echo ERR; }

mkdb() { # mkdb FILE [pragmas...]
  f=$1; shift
  rm -f "$f" "$f-journal" "$f-wal" "$f-shm"
  mcsql "$f" "$@" "CREATE TABLE t(x)" "INSERT INTO t VALUES(1),(2),(3),(4),(5)" > /dev/null
}

# wrapped ANSWERS PROGRAM ARGS...: output in $W/out, asks in $ASKPASS_LOG
wrapped() {
  answers=$1; shift
  rm -f "$ASKPASS_LOG" "$ASKPASS_LOG.count"
  ASKPASS_ANSWERS=$answers setsid "$RUN" -v --askpass="$W/askpass-test" "$@" > "$W/out" 2> "$W/err" < /dev/null
}
asks() { cat "$ASKPASS_LOG.count" 2>/dev/null || echo 0; }

# app NAME READ-CMD WRITE-CMD: the commands get the database file as last argument
app() {
  name=$1; read_cmd=$2; write_cmd=$3
  echo "$name:"
  i=0
  for fmt in "chacha20" "sqlcipher:4" "aegis" "aes256cbc:1"; do
    i=$((i+1))
    f=$W/$name-enc$i.db
    cipher=${fmt%%:*}; legacy=${fmt#*:}
    if [ "$legacy" = "$fmt" ]; then mkdb "$f" "PRAGMA cipher='$cipher'" "PRAGMA key='pw$i'"
    else mkdb "$f" "PRAGMA cipher='$cipher'" "PRAGMA legacy=$legacy" "PRAGMA key='pw$i'"; fi
    if [ "$name" = sqlite3-cli ]; then
      # run the shell itself, so that the launcher sees it is the sqlite3 shell (source id check)
      wrapped "pw$i" sqlite3 "$f" "select count(*) from t"
    else
      wrapped "pw$i" sh -c "$read_cmd \"\$0\"" "$f"
    fi
    if [ "$(tr -d ' \r' < "$W/out")" = "5" ] && [ "$(asks)" = 1 ]; then ok "$fmt: read, asked once ($(sed -n 's/.*detected format //p' "$W/err"))"
    else bad "$fmt: out=$(cat "$W/out") asks=$(asks) err=$(tail -3 "$W/err")"; fi
  done
  for mode in delete wal; do
    f=$W/$name-plain-$mode.db
    mkdb "$f" "PRAGMA journal_mode=$mode"
    if [ "$name" = sqlite3-cli ]; then
      wrapped "encrypt|new$mode|new$mode" sqlite3 "$f" "INSERT INTO t VALUES(6)"
    else
      wrapped "encrypt|new$mode|new$mode" sh -c "$write_cmd \"\$0\"" "$f"
    fi
    if [ "$(plain_count "$f")" = ERR ] && [ "$(key_count "$f" "new$mode")" = 6 ]; then ok "encrypt on first write ($mode)"
    else bad "encrypt on first write ($mode): plain=$(plain_count "$f") key=$(key_count "$f" "new$mode") err=$(tail -3 "$W/err")"; fi
  done
}

echo "system SQLite: $(python3 -c 'import sqlite3; print(sqlite3.sqlite_version)'); drop-in: $(LD_PRELOAD=$LIB python3 -c 'import sqlite3; print(sqlite3.sqlite_version)')"

"$RUN" --check sqlite3 >/dev/null 2>&1 && app sqlite3-cli \
  'f() { sqlite3 "$1" "select count(*) from t"; }; f' \
  'f() { sqlite3 "$1" "INSERT INTO t VALUES(6)"; }; f'
if ! "$RUN" --check sqlite3 > "$W/check" 2>&1; then
  echo "sqlite3-cli: not wrapped: $(cat "$W/check")"
fi

app tcl \
  'f() { echo "package require sqlite3; sqlite3 db [lindex \$argv 0]; puts [db eval {select count(*) from t}]" | tclsh /dev/stdin "$1"; }; f' \
  'f() { echo "package require sqlite3; sqlite3 db [lindex \$argv 0]; db eval {INSERT INTO t VALUES(6)}" | tclsh /dev/stdin "$1"; }; f'

app php \
  'php -r '\''$db = new SQLite3($argv[1]); echo $db->querySingle("select count(*) from t"), "\n";'\''' \
  'php -r '\''$db = new PDO("sqlite:" . $argv[1]); $db->beginTransaction(); $db->exec("INSERT INTO t VALUES(6)"); $db->commit();'\'''

app ruby \
  'ruby -rsqlite3 -e '\''puts SQLite3::Database.new(ARGV[0]).get_first_value("select count(*) from t")'\''' \
  'ruby -rsqlite3 -e '\''db = SQLite3::Database.new(ARGV[0]); db.transaction { db.execute("INSERT INTO t VALUES(6)") }'\'''

app perl \
  'perl -MDBI -e '\''my $d = DBI->connect("dbi:SQLite:dbname=$ARGV[0]"); print $d->selectrow_array("select count(*) from t"), "\n"'\''' \
  'perl -MDBI -e '\''my $d = DBI->connect("dbi:SQLite:dbname=$ARGV[0]", "", "", {AutoCommit => 0}); $d->do("INSERT INTO t VALUES(6)"); $d->commit'\'''

app python3 \
  'python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute(\"select count(*) from t\").fetchone()[0])"' \
  'python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"INSERT INTO t VALUES(6)\"); c.commit()"'

echo
echo "$pass passed, $fail failed"
[ $fail = 0 ]
