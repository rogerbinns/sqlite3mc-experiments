#!/bin/sh
# sqlite3mc-run on a system without Python or distribution SQLite packages
# (written for FreeBSD's base system; also runs on Linux).
#
# The "unchanged program" is the SQLite shell built against a plain
# libsqlite3.so.0 (the SQLite amalgamation src/sqlite3.c, no encryption),
# found through its RUNPATH, as a package would install it. Checks:
# encrypt on first write (rollback and WAL), reopen with the password,
# detection of 4 formats, wrong password, cancel, the terminal prompt (script(1)),
# and kill -9 during the encryption (database plaintext or encrypted, never broken).
#
# Usage: bsd-test.sh WORKDIR [crash-rounds]
# Builds everything in WORKDIR (cc, make or gmake).
set -u
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../../src" && pwd)
W=$1; ROUNDS=${2:-20}
mkdir -p "$W"; W=$(cd "$W" && pwd)
MAKE=; [ -n "${NO_GMAKE:-}" ] || for m in gmake make; do $m --version 2>/dev/null | grep -q 'GNU Make' && { MAKE=$m; break; }; done
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }

echo "building (plain SQLite library + shell, drop-in library, askpass helper)"
mkdir -p "$W/sys" "$W/bin"
cc -O1 -fPIC -shared -Wl,-soname,libsqlite3.so.0 -o "$W/sys/libsqlite3.so.0" "$src/sqlite3.c" -lpthread -lm -w || exit 2
cc -O1 -o "$W/sys/sqlite3" "$src/shell.c" -I"$src" -Dsqlite3mc_version=sqlite3_libversion \
   -L"$W/sys" -l:libsqlite3.so.0 -Wl,-rpath,"$W/sys" -lm -w 2>/dev/null ||
cc -O1 -o "$W/sys/sqlite3" "$src/shell.c" -I"$src" -Dsqlite3mc_version=sqlite3_libversion \
   "$W/sys/libsqlite3.so.0" -Wl,-rpath,"$W/sys" -lm -w || exit 2
cc -O1 -o "$W/bin/askpass-test" "$here/askpass-test.c" || exit 2
if [ -n "$MAKE" ]; then
  (cd "$here/.." && $MAKE -s -j4 BUILDDIR="$W/build" > "$W/build.log" 2>&1) || { tail "$W/build.log"; exit 2; }
else
  # No GNU make (FreeBSD base system): the same steps as the Makefile, with its FEATURE_FLAGS
  mkdir -p "$W/build"
  FF=$(sed -n '/^FEATURE_FLAGS ?=/,/^$/p' "$here/../Makefile" | sed '1s/.*?=//' | tr -d '\\\n')
  API='-DSQLITE_API=__attribute__((visibility("default")))'
  MCF="-I$src -I$src/aegis/include -I$src/argon2/include $FF -DSQLITE_EXTRA_INIT=sqlite3mc_run_init"
  ( cc -O2 -fPIC -fvisibility=hidden "$API" $MCF -Dsqlite3_sourceid=sqlite3mc_run_real_sourceid -w -c "$src/sqlite3mc.c" -o "$W/build/sqlite3mc.o" &&
    cc -O2 -fPIC -fvisibility=hidden "$API" $MCF -c "$here/../mcrun.c" -o "$W/build/mcrun.o" &&
    cc -O2 -fPIC -fvisibility=hidden "$API" -c "$here/../mcrun_unix.c" -o "$W/build/mcrun_unix.o" &&
    cc -shared -Wl,-soname,libsqlite3.so.0 -o "$W/build/libsqlite3.so.0" "$W/build/sqlite3mc.o" "$W/build/mcrun.o" \
       "$W/build/mcrun_unix.o" -lpthread -lm &&
    sed -e 's|@VERSION@|test|' -e 's|@LIBDIR@|'"$W/build"'|' "$here/../sqlite3mc-run.in" > "$W/build/sqlite3mc-run" &&
    chmod +x "$W/build/sqlite3mc-run" ) > "$W/build.log" 2>&1 || { tail "$W/build.log"; exit 2; }
fi
B=$W/build
SH=$W/sys/sqlite3
echo "system library of the shell: $(ldd "$SH" | grep sqlite)"

export SQLITE3MC_RUN_GUI_ERRORS=0 SQLITE3MC_RUN_DECISIONS=$W/decisions ASKPASS_LOG=$W/ask.log
# mc: the shell with the drop-in library, hooks inactive (to create encrypted test databases)
mc() { LD_PRELOAD=$B/libsqlite3.so.0 "$SH" "$@"; }
run() { # run ANSWERS ARGS...: the wrapped shell; output in $W/out, $W/err
  answers=$1; shift
  rm -f "$ASKPASS_LOG" "$ASKPASS_LOG.count"
  ASKPASS_ANSWERS=$answers "$B/sqlite3mc-run" -v --askpass="$W/bin/askpass-test" "$SH" "$@" > "$W/out" 2> "$W/err" < /dev/null
}
asks() { cat "$ASKPASS_LOG.count" 2>/dev/null || echo 0; }
fresh() { rm -f "$1" "$1-journal" "$1-wal" "$1-shm"; }

echo "encrypt on first write"
for mode in delete wal; do
  db=$W/plain-$mode.db; fresh "$db"
  "$SH" "$db" "PRAGMA journal_mode=$mode" "CREATE TABLE t(x)" "INSERT INTO t VALUES(1),(2),(3)" > /dev/null
  run "encrypt|pw-$mode|pw-$mode" "$db" "INSERT INTO t VALUES(4)" "SELECT count(*) FROM t"
  [ "$(cat "$W/out")" = 4 ] && [ "$(asks)" = 3 ] && ok "$mode: write done after encryption" || bad "$mode: $(cat "$W/out" "$W/err")"
  "$SH" "$db" "SELECT count(*) FROM t" > /dev/null 2>&1 && bad "$mode: plain shell still reads it" || ok "$mode: plain shell can't read it"
  run "pw-$mode" "$db" "SELECT count(*) FROM t"
  [ "$(cat "$W/out")" = 4 ] && [ "$(asks)" = 1 ] && ok "$mode: reopened with the password" || bad "$mode: reopen $(cat "$W/err")"
done

echo "format detection"
i=0
for spec in "chacha20" "sqlcipher legacy=4" "aegis" "aes256cbc legacy=1"; do
  i=$((i+1)); db=$W/fmt$i.db; fresh "$db"
  set -- $spec
  if [ $# = 2 ]; then mc "$db" "PRAGMA cipher='$1'" "PRAGMA ${2%=*}=${2#*=}" "PRAGMA key='k$i'" "CREATE TABLE t(x)" "INSERT INTO t VALUES(7)" > /dev/null
  else mc "$db" "PRAGMA cipher='$1'" "PRAGMA key='k$i'" "CREATE TABLE t(x)" "INSERT INTO t VALUES(7)" > /dev/null; fi
  run "k$i" "$db" "SELECT x FROM t"
  [ "$(cat "$W/out")" = 7 ] && [ "$(asks)" = 1 ] && ok "$spec: $(sed -n 's/.*detected format //p' "$W/err")" || bad "$spec: $(cat "$W/err")"
done

echo "wrong password, cancel"
run "bad|k1" "$W/fmt1.db" "SELECT x FROM t"
[ "$(cat "$W/out")" = 7 ] && [ "$(asks)" = 2 ] && ok "wrong password asked again" || bad "wrong: $(cat "$W/err")"
run "CANCEL" "$W/fmt1.db" "SELECT x FROM t"
grep -q cancelled "$W/err" && ok "cancel: open fails with a message" || bad "cancel: $(cat "$W/err")"

echo "terminal prompt (script(1))"
# The password is sent only when the prompt is on the terminal: the prompt turns echo off
# with TCSAFLUSH, which discards input typed before it (as getpass and readpassphrase do).
answer_when_asked() { i=0; until grep -q 'Password:' "$W/tty.out" 2>/dev/null || [ $i -gt 600 ]; do sleep 0.1; i=$((i+1)); done; sleep 0.5; printf 'k1\n'; sleep 2; }
: > "$W/tty.out"
if [ "$(uname -s)" = Linux ]; then
  answer_when_asked | script -q -c "'$B/sqlite3mc-run' '$SH' -list '$W/fmt1.db' 'SELECT x FROM t'" /dev/null > "$W/tty.out" 2>&1
else
  answer_when_asked | script -q /dev/null "$B/sqlite3mc-run" "$SH" -list "$W/fmt1.db" "SELECT x FROM t" > "$W/tty.out" 2>&1
fi
tr -d '\r' < "$W/tty.out" | grep -qx 7 && ok "password typed on the terminal" || bad "tty: $(cat "$W/tty.out")"
tr -d '\r' < "$W/tty.out" | grep -q 'k1' && bad "password echoed" || ok "not echoed"

echo "kill -9 during the encryption ($ROUNDS rounds)"
tmpl=$W/crash-template.db; fresh "$tmpl"
"$SH" "$tmpl" "CREATE TABLE t(x)" "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<4000) INSERT INTO t SELECT randomblob(3000) FROM c" > /dev/null
n=0; plain=0; enc=0
while [ $n -lt "$ROUNDS" ]; do
  n=$((n+1)); db=$W/crash.db; fresh "$db"; cp "$tmpl" "$db"
  rm -f "$ASKPASS_LOG" "$ASKPASS_LOG.count"
  d=$(awk -v s=$n 'BEGIN { srand(s); printf "%.3f", rand() * 0.4 }')
  ASKPASS_ANSWERS="encrypt|cp|cp" "$B/sqlite3mc-run" --askpass="$W/bin/askpass-test" "$SH" "$db" "INSERT INTO t VALUES(1)" > /dev/null 2>&1 &
  pid=$!
  while [ "$(asks)" != 3 ] && kill -0 $pid 2>/dev/null; do sleep 0.01; done
  sleep "$d"; kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
  run "cp" "$db" "SELECT count(*) FROM t" "PRAGMA integrity_check"
  out=$(tr '\n' ' ' < "$W/out")
  if [ "$(asks)" = 0 ] && [ "$out" = "4000 ok " ]; then plain=$((plain+1))
  elif [ "$(asks)" = 1 ] && { [ "$out" = "4000 ok " ] || [ "$out" = "4001 ok " ]; }; then enc=$((enc+1))
  else bad "round $n (delay $d): asks=$(asks) out=$out err=$(tail -2 "$W/err")"; fi
done
[ $((plain + enc)) = "$ROUNDS" ] && ok "all $ROUNDS consistent ($plain plaintext, $enc encrypted)"

echo
echo "$pass passed, $fail failed"
[ $fail = 0 ]
