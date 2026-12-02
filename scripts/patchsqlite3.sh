#!/bin/sh
# Generate patched sqlite3.c from SQLite3 amalgamation and write it to stdout.
# Usage: ./script/patchsqlite3.sh sqlite3.c >sqlite3patched.c
#
# All edits are in the unified diff scripts/patchsqlite3.patch. Every hunk of it
# must apply exactly once (scripts/apply_patch_once.py); otherwise the upstream
# source has changed, nothing is written, and the patch needs to be reviewed.

INPUT="$([ "$#" -eq 1 ] && echo "$1" || echo "sqlite3.c")"
if ! [ -f "$INPUT" ]; then
  echo "Usage: $0 <SQLITE3_AMALGAMATION>" >&2
  echo " e.g.: $0 sqlite3.c" >&2
  exit 1
fi

die() {
    echo "[-]" "$@" >&2
    exit 2
}

SCRIPTDIR="$(cd "$(dirname "$0")" && pwd)" || die "cannot find the script directory"
PYTHON="$(command -v python3 || command -v python)" || die "python3 is required"
WORKDIR="$(mktemp -d)" || die "cannot create temporary directory"
trap 'rm -rf "$WORKDIR"' EXIT

"$PYTHON" "$SCRIPTDIR/apply_patch_once.py" "$SCRIPTDIR/patchsqlite3.patch" "$INPUT" "$WORKDIR/patched.c" \
  || die "scripts/patchsqlite3.patch does not apply to '$INPUT'; no output written"

# Remove trailing blanks (the SQLite sources contain a number of lines with trailing blanks)
sed 's/[[:blank:]]*$//' "$WORKDIR/patched.c"
