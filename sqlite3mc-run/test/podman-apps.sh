#!/bin/sh
# Run apps-test.sh in a podman container of a Linux distribution with the
# sqlite3 CLI, Tcl, PHP, Ruby, Perl and Python installed from its packages.
# The drop-in library is built inside the container (its glibc).
#
# Usage: podman-apps.sh IMAGE-TAG WORKDIR    (IMAGE-TAG: deb12 or sid)
# The images are built from Containerfile.<tag> next to this script.
set -e
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../.." && pwd)
tag=$1; work=$2
mkdir -p "$work"; work=$(cd "$work" && pwd)
podman build -q -t "localhost/sqlite3mc-run-apps:$tag" -f "$here/Containerfile.$tag" "$here" > /dev/null
podman run --rm -v "$src:/src:ro" -v "$work:/work" "localhost/sqlite3mc-run-apps:$tag" sh -c '
  cd /src/sqlite3mc-run && make -s -j6 BUILDDIR=/work/build > /work/build.log 2>&1 || { tail /work/build.log; exit 2; }
  sh /src/sqlite3mc-run/test/apps-test.sh /work/build /work/apps'
