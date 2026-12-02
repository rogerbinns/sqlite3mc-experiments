#!/bin/sh
# Lint the shell scripts, .desktop files and macOS property lists in podman
# (shellcheck, desktop-file-validate, plistutil and python's plistlib).
#
# Usage: lint.sh [DIR-WITH-GENERATED-FILES...]
# Every *.desktop file below the given directories is validated as well
# (for example the entries desktop-tests.py created).
set -e
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../.." && pwd)
podman build -q -t localhost/sqlite3mc-run-lint -f "$here/Containerfile.lint" "$here" > /dev/null
mounts=; n=0
for d in "$@"; do n=$((n + 1)); mounts="$mounts -v $(cd "$d" && pwd):/extra$n:ro"; done
# shellcheck disable=SC2086
podman run --rm -v "$src:/src:ro" $mounts localhost/sqlite3mc-run-lint sh -c '
  status=0
  cd /src/sqlite3mc-run
  echo "== shellcheck (warnings and errors)"
  for f in sqlite3mc-run.in sqlite3mc-run-gui.in macos/*.sh test/*.sh; do
    [ -f "$f" ] || continue
    shellcheck -s sh -S warning "$f" && echo "clean: $f" || status=1
  done
  echo "== desktop-file-validate"
  for f in $(find desktop /extra* -name "*.desktop" -o -name "*.desktop.in" 2>/dev/null); do
    case $f in */kio/servicemenus/*) echo "skipped (service menu, not a desktop entry): $f"; continue ;; esac
    sed "s|@BINDIR@|/usr/local/bin|" "$f" > /tmp/check.desktop
    desktop-file-validate /tmp/check.desktop && echo "valid: $f" || status=1
  done
  echo "== property lists"
  for f in $(find macos -name "*.plist" 2>/dev/null); do
    plistutil -i "$f" -o /tmp/out.plist -f bin > /dev/null && python3 -c "import plistlib,sys; plistlib.load(open(sys.argv[1],\"rb\"))" "$f" \
      && echo "valid: $f" || { echo "INVALID: $f"; status=1; }
  done
  exit $status'
