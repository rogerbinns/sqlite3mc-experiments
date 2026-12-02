#!/bin/sh
# Build "SQLite3MC Run.app" on macOS, without Xcode: osacompile (AppleScript
# applet), PlistBuddy and codesign are part of macOS.
#
# Usage: build-app.sh BUILDDIR
#   BUILDDIR must already hold libsqlite3.dylib and sqlite3mc-run ("make OS=Darwin").
#   Writes BUILDDIR/SQLite3MC Run.app.
#
# The app carries its own copy of the library and the launcher in
# Contents/Resources, so it can be moved anywhere (launchers it creates refer
# to it, though).
#
# NOT TESTED on a Mac. On Linux, test/macos-bundle-test.sh runs this script
# with stand-ins for osacompile, PlistBuddy and codesign to check the layout.
set -e
here=$(cd "$(dirname "$0")" && pwd)
B=$(cd "$1" && pwd)
APP="$B/SQLite3MC Run.app"
PLISTBUDDY=${PLISTBUDDY:-/usr/libexec/PlistBuddy}
VERSION=$(sed -n 's/^VERSION="\(.*\)"/\1/p' "$B/sqlite3mc-run")

for f in libsqlite3.dylib sqlite3mc-run; do
  [ -f "$B/$f" ] || { echo "build-app.sh: $B/$f is missing (make OS=Darwin first)" >&2; exit 1; }
done

rm -rf "$APP"
# 1. The applet: Contents/MacOS/applet, Contents/Resources/Scripts/main.scpt, Info.plist
osacompile -o "$APP" "$here/sqlite3mc-run-app.applescript"

# 2. Our keys (identifier, drop targets) into the Info.plist osacompile wrote
sed "s|@VERSION@|$VERSION|" "$here/Info-additions.plist" > "$B/Info-additions.plist"
"$PLISTBUDDY" -c "Delete :CFBundleDocumentTypes" "$APP/Contents/Info.plist" 2>/dev/null || true
"$PLISTBUDDY" -c "Delete :CFBundleIdentifier" "$APP/Contents/Info.plist" 2>/dev/null || true
"$PLISTBUDDY" -c "Merge $B/Info-additions.plist" "$APP/Contents/Info.plist"

# 3. The library and the launcher
cp "$B/libsqlite3.dylib" "$APP/Contents/Resources/"
ln -sf libsqlite3.dylib "$APP/Contents/Resources/libsqlite3.0.dylib"
cp "$B/sqlite3mc-run" "$APP/Contents/Resources/"
chmod 755 "$APP/Contents/Resources/sqlite3mc-run"

# 4. Sign again (ad hoc) after changing the bundle; Apple Silicon refuses unsigned code
codesign --force --deep --sign - "$APP"
echo "built $APP"
