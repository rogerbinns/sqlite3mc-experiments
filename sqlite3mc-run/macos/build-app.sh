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
# test/macos-bundle-test.sh runs this script and checks the bundle: on a Mac
# with the real osacompile, PlistBuddy and codesign, on Linux with stand-ins.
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
# 1. The applet: Contents/Resources/Scripts/main.scpt, Info.plist, and the
#    executable Contents/MacOS/droplet. osacompile names it "droplet" (and
#    the icon droplet.icns) because the script has an "on open" handler; a
#    script without one gets "applet".
osacompile -o "$APP" "$here/sqlite3mc-run-app.applescript"

# 2. Our keys (identifier, name, version, drop targets, the Apple events
#    usage text) into the Info.plist osacompile wrote.
#    PlistBuddy's Merge skips keys that exist already ("Duplicate Entry Was
#    Skipped"), so each key of Info-additions.plist that osacompile also
#    writes is deleted first; test/macos-bundle-test.sh checks that every key
#    of Info-additions.plist ends up with our value.
#    osacompile also writes a usage text for each protected resource a script
#    might use (camera, microphone, photos, contacts, calendars, reminders,
#    music, HomeKit, Siri, administrator rights). This app uses none of them,
#    and a usage text in the bundle claims a use; they go. LSRequiresCarbon
#    dates from Mac OS 9 and PowerPC and means nothing on current macOS.
sed "s|@VERSION@|$VERSION|" "$here/Info-additions.plist" > "$B/Info-additions.plist"
for key in CFBundleIdentifier CFBundleName CFBundleDisplayName CFBundleShortVersionString \
           CFBundleDocumentTypes NSAppleEventsUsageDescription \
           NSAppleMusicUsageDescription NSCalendarsUsageDescription NSCameraUsageDescription \
           NSContactsUsageDescription NSHomeKitUsageDescription NSMicrophoneUsageDescription \
           NSPhotoLibraryUsageDescription NSRemindersUsageDescription NSSiriUsageDescription \
           NSSystemAdministrationUsageDescription LSRequiresCarbon; do
  "$PLISTBUDDY" -c "Delete :$key" "$APP/Contents/Info.plist" 2>/dev/null || true
done
"$PLISTBUDDY" -c "Merge $B/Info-additions.plist" "$APP/Contents/Info.plist"

# 3. The library and the launcher
cp "$B/libsqlite3.dylib" "$APP/Contents/Resources/"
ln -sf libsqlite3.dylib "$APP/Contents/Resources/libsqlite3.0.dylib"
cp "$B/sqlite3mc-run" "$APP/Contents/Resources/"
chmod 755 "$APP/Contents/Resources/sqlite3mc-run"

# 4. Sign again (ad hoc) after changing the bundle; Apple Silicon refuses unsigned code
codesign --force --deep --sign - "$APP"
echo "built $APP"
