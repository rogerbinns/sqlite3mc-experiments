#!/bin/sh
# Check the macOS app bundle that macos/build-app.sh makes: the bundle
# layout, the merged Info.plist and the AppleScript source.
#
# - On a Mac, build-app.sh runs with the real osacompile, PlistBuddy and
#   codesign; the bundle is also checked with plutil -lint and
#   codesign --verify. BUILDDIR is a "make OS=Darwin" build.
# - On Linux, the three tools are replaced by stand-ins that write what the
#   real ones wrote on a Mac (macOS 27.2: the droplet executable, the
#   Info.plist keys, PlistBuddy's Merge that skips existing keys). This
#   tests our script and files, NOT the behaviour on a Mac. BUILDDIR is a
#   Linux build; its library stands in for the dylib.
#
# Usage: macos-bundle-test.sh BUILDDIR WORKDIR
set -u
here=$(cd "$(dirname "$0")" && pwd)
B=$(cd "$1" && pwd); W=$2
mkdir -p "$W"; W=$(cd "$W" && pwd)
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }

if [ "$(uname -s)" = Darwin ]; then mac=1; else mac=0; fi

# A Darwin build directory: the real one on a Mac, a copy of the Linux build elsewhere
D=$W/darwin-build; rm -rf "$D"; mkdir -p "$D" "$W/stubs"
if [ $mac = 1 ]; then
  [ -f "$B/libsqlite3.dylib" ] || { echo "$B/libsqlite3.dylib is missing (make OS=Darwin BUILDDIR=$B first)"; exit 2; }
  cp "$B/libsqlite3.dylib" "$D/libsqlite3.dylib"
else
  cp "$B/libsqlite3.so.0" "$D/libsqlite3.dylib"
fi
cp "$B/sqlite3mc-run" "$D/sqlite3mc-run"

# osacompile -o APP SOURCE: the bundle osacompile wrote on macOS 27.2. The
# executable and icon are "droplet" for a script with an "on open" handler,
# "applet" without one; the Info.plist has a usage text for every protected
# resource and a generic NSAppleEventsUsageDescription.
cat > "$W/stubs/osacompile" <<'STUB'
#!/bin/sh
[ "$1" = -o ] || exit 2
app=$2; src=$3
if grep -q '^on open' "$src"; then exe=droplet; sig=dplt; else exe=applet; sig=aplt; fi
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/Scripts"
printf 'binary' > "$app/Contents/MacOS/$exe"; chmod 755 "$app/Contents/MacOS/$exe"
printf "APPL$sig" > "$app/Contents/PkgInfo"
printf 'icns' > "$app/Contents/Resources/$exe.icns"
printf 'car' > "$app/Contents/Resources/Assets.car"
printf 'rsrc' > "$app/Contents/Resources/$exe.rsrc"
cp "$src" "$app/Contents/Resources/Scripts/main.scpt"
python3 - "$app/Contents/Info.plist" "$exe" "$sig" "$(basename "$app" .app)" <<'PY'
import plistlib, sys
path, exe, sig, name = sys.argv[1:5]
needs = "This script needs %s to run."
plistlib.dump({"CFBundleAllowMixedLocalizations": True, "CFBundleDevelopmentRegion": "en",
  "CFBundleDocumentTypes": [{"CFBundleTypeExtensions": ["*"], "CFBundleTypeOSTypes": ["****"], "CFBundleTypeRole": "Viewer"}],
  "CFBundleExecutable": exe, "CFBundleIconFile": exe, "CFBundleIconName": exe,
  "CFBundleIdentifier": "com.apple.ScriptEditor.id." + exe,
  "CFBundleInfoDictionaryVersion": "6.0", "CFBundleName": name, "CFBundlePackageType": "APPL",
  "CFBundleSignature": sig, "LSMinimumSystemVersionByArchitecture": {"x86_64": "10.6"}, "LSRequiresCarbon": True,
  "NSAppleEventsUsageDescription": "This script needs to control other applications to run.",
  "NSAppleMusicUsageDescription": needs % "access to your music",
  "NSCalendarsUsageDescription": needs % "access to your calendars",
  "NSCameraUsageDescription": needs % "access to your camera",
  "NSContactsUsageDescription": needs % "access to your contacts",
  "NSHomeKitUsageDescription": needs % "access to your HomeKit Home",
  "NSMicrophoneUsageDescription": needs % "access to your microphone",
  "NSPhotoLibraryUsageDescription": needs % "access to your photos",
  "NSRemindersUsageDescription": needs % "access to your reminders",
  "NSSiriUsageDescription": needs % "access to Siri",
  "NSSystemAdministrationUsageDescription": needs % "access to administer this system",
  "OSAAppletShowStartupScreen": False},
  open(path, "wb"))
PY
STUB
# PlistBuddy -c "Delete :Key" | "Merge FILE" | "Print :Key" PLIST
cat > "$W/stubs/PlistBuddy" <<'STUB'
#!/usr/bin/env python3
import plistlib, sys
cmd, path = sys.argv[2], sys.argv[3]
d = plistlib.load(open(path, "rb"))
verb, _, arg = cmd.partition(" ")
if verb == "Delete":
    if arg.lstrip(":") not in d: sys.exit(1)
    del d[arg.lstrip(":")]
elif verb == "Merge":
    for k, v in plistlib.load(open(arg, "rb")).items():
        if k in d:
            print("Duplicate Entry Was Skipped: " + k)   # what the real one does
        d.setdefault(k, v)
elif verb == "Print":
    print(d[arg.lstrip(":")]); sys.exit(0)
plistlib.dump(d, open(path, "wb"))
STUB
printf '#!/bin/sh\nexit 0\n' > "$W/stubs/codesign"
chmod 755 "$W/stubs/"*

if [ $mac = 1 ]; then
  echo "macOS bundle (on a Mac: the real osacompile, PlistBuddy, codesign)"
  run_build() { sh "$here/../macos/build-app.sh" "$D"; }
else
  echo "macOS bundle (stand-ins for osacompile, PlistBuddy, codesign)"
  run_build() { PATH="$W/stubs:$PATH" PLISTBUDDY="$W/stubs/PlistBuddy" sh "$here/../macos/build-app.sh" "$D"; }
fi
if run_build > "$W/build-app.log" 2>&1; then
  ok "build-app.sh ran"
else
  bad "build-app.sh: $(cat "$W/build-app.log")"
fi
if grep -q "Duplicate Entry" "$W/build-app.log"; then
  bad "PlistBuddy skipped keys: $(grep "Duplicate Entry" "$W/build-app.log" | tr '\n' ' ')"
else
  ok "no key skipped by PlistBuddy's Merge"
fi
APP="$D/SQLite3MC Run.app"
for f in Contents/Info.plist Contents/PkgInfo Contents/MacOS/droplet Contents/Resources/Scripts/main.scpt \
         Contents/Resources/sqlite3mc-run Contents/Resources/libsqlite3.dylib Contents/Resources/libsqlite3.0.dylib; do
  [ -e "$APP/$f" ] && ok "$f" || bad "$f missing"
done
[ -x "$APP/Contents/MacOS/droplet" ] && ok "droplet executable" || bad "droplet not executable"
[ -x "$APP/Contents/Resources/sqlite3mc-run" ] && ok "launcher executable" || bad "launcher not executable"
[ "$(readlink "$APP/Contents/Resources/libsqlite3.0.dylib")" = libsqlite3.dylib ] && ok "libsqlite3.0.dylib -> libsqlite3.dylib" || bad "symlink"
# The real plist may be binary; plistlib reads both
if python3 - "$APP/Contents/Info.plist" "$D/Info-additions.plist" <<'PY'
import plistlib, sys
d = plistlib.load(open(sys.argv[1], "rb"))
ours = plistlib.load(open(sys.argv[2], "rb"))
assert d["CFBundleExecutable"] == "droplet" and d["CFBundlePackageType"] == "APPL", "applet keys"
for k, v in ours.items():
    assert d.get(k) == v, f"{k}: {d.get(k)!r}, expected {v!r}"
types = [t for dt in d["CFBundleDocumentTypes"] for t in dt.get("LSItemContentTypes", [])]
assert "com.apple.application-bundle" in types and "public.unix-executable" in types, types
assert len(d["CFBundleDocumentTypes"]) == 1, "osacompile's catch-all document type replaced"
assert "@" not in d["CFBundleShortVersionString"], "version substituted"
unused = [k for k in d if k.endswith("UsageDescription") and k != "NSAppleEventsUsageDescription"]
assert not unused, f"usage texts of resources the app does not use: {unused}"
assert "LSRequiresCarbon" not in d, "LSRequiresCarbon"
PY
then ok "Info.plist: our keys and values (identifier, name, version, drop types, Apple events text), no unused usage texts"
else bad "Info.plist"; fi

if [ $mac = 1 ]; then
  plutil -lint "$APP/Contents/Info.plist" > /dev/null 2>&1 && ok "plutil -lint" || bad "plutil -lint"
  codesign --verify --deep --strict "$APP" > "$W/codesign.log" 2>&1 && ok "codesign --verify --deep --strict" \
    || bad "codesign: $(cat "$W/codesign.log")"
  file "$APP/Contents/Resources/libsqlite3.dylib" | grep -q "Mach-O" && ok "library is Mach-O" || bad "library is not Mach-O"
fi

# The AppleScript source: handlers balanced, the handlers the applet needs present
if awk '
  /^[ \t]*--/ { next }
  /^on [a-zA-Z]+/ { split($2, a, "("); stack[++n] = a[1]; next }
  /^end [a-zA-Z]+/ { if (n == 0 || stack[n] != $2) { print "unbalanced: " $0 " (open: " stack[n] ")"; bad = 1 } n--; next }
  END { if (n != 0) { print "unclosed handler " stack[n]; bad = 1 } exit bad }' "$here/../macos/sqlite3mc-run-app.applescript"
then ok "AppleScript handlers balanced"; else bad "AppleScript handlers"; fi
for h in "on run" "on open droppedItems" "on createLauncher" "on runProgram"; do
  grep -q "^$h" "$here/../macos/sqlite3mc-run-app.applescript" && ok "handler: $h" || bad "handler $h missing"
done

echo
echo "$pass passed, $fail failed"
[ $fail = 0 ]
