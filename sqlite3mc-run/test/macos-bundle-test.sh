#!/bin/sh
# Check the macOS app bundle build on Linux, as far as that is possible:
# macos/build-app.sh runs with stand-ins for osacompile, PlistBuddy and
# codesign (which exist only on macOS), then the bundle layout, the merged
# Info.plist and the AppleScript source are checked. This tests our script
# and files, NOT the behaviour on a Mac.
#
# Usage: macos-bundle-test.sh BUILDDIR WORKDIR   (BUILDDIR: a Linux build with sqlite3mc-run)
set -u
here=$(cd "$(dirname "$0")" && pwd)
B=$(cd "$1" && pwd); W=$2
mkdir -p "$W"; W=$(cd "$W" && pwd)
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }

# A Darwin-like build directory (the Linux library stands in for the dylib)
D=$W/darwin-build; rm -rf "$D"; mkdir -p "$D" "$W/stubs"
cp "$B/libsqlite3.so.0" "$D/libsqlite3.dylib"
cp "$B/sqlite3mc-run" "$D/sqlite3mc-run"

# osacompile -o APP SOURCE: the skeleton osacompile writes for an applet with an "open" handler
cat > "$W/stubs/osacompile" <<'STUB'
#!/bin/sh
[ "$1" = -o ] || exit 2
app=$2; src=$3
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/Scripts"
printf 'binary' > "$app/Contents/MacOS/applet"; chmod 755 "$app/Contents/MacOS/applet"
printf 'APPLaplt' > "$app/Contents/PkgInfo"
cp "$src" "$app/Contents/Resources/Scripts/main.scpt"
python3 - "$app/Contents/Info.plist" <<'PY'
import plistlib, sys
plistlib.dump({"CFBundleAllowMixedLocalizations": True, "CFBundleDevelopmentRegion": "en",
  "CFBundleDocumentTypes": [{"CFBundleTypeExtensions": ["*"], "CFBundleTypeOSTypes": ["****"], "CFBundleTypeRole": "Viewer"}],
  "CFBundleExecutable": "applet", "CFBundleIconFile": "applet", "CFBundleIdentifier": "com.apple.ScriptEditor.id.applet",
  "CFBundleInfoDictionaryVersion": "6.0", "CFBundleName": "applet", "CFBundlePackageType": "APPL",
  "CFBundleSignature": "aplt", "LSMinimumSystemVersionByArchitecture": {"x86_64": "10.6"}, "LSRequiresCarbon": True},
  open(sys.argv[1], "wb"))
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
        d.setdefault(k, v)       # PlistBuddy Merge does not overwrite existing keys
elif verb == "Print":
    print(d[arg.lstrip(":")]); sys.exit(0)
plistlib.dump(d, open(path, "wb"))
STUB
printf '#!/bin/sh\nexit 0\n' > "$W/stubs/codesign"
chmod 755 "$W/stubs/"*

echo "macOS bundle (stand-ins for osacompile, PlistBuddy, codesign)"
if PATH="$W/stubs:$PATH" PLISTBUDDY="$W/stubs/PlistBuddy" sh "$here/../macos/build-app.sh" "$D" > "$W/build-app.log" 2>&1; then
  ok "build-app.sh ran"
else
  bad "build-app.sh: $(cat "$W/build-app.log")"
fi
APP="$D/SQLite3MC Run.app"
for f in Contents/Info.plist Contents/PkgInfo Contents/MacOS/applet Contents/Resources/Scripts/main.scpt \
         Contents/Resources/sqlite3mc-run Contents/Resources/libsqlite3.dylib Contents/Resources/libsqlite3.0.dylib; do
  [ -e "$APP/$f" ] && ok "$f" || bad "$f missing"
done
[ -x "$APP/Contents/Resources/sqlite3mc-run" ] && ok "launcher executable" || bad "launcher not executable"
[ "$(readlink "$APP/Contents/Resources/libsqlite3.0.dylib")" = libsqlite3.dylib ] && ok "libsqlite3.0.dylib -> libsqlite3.dylib" || bad "symlink"
if python3 - "$APP/Contents/Info.plist" <<'PY'
import plistlib, sys
d = plistlib.load(open(sys.argv[1], "rb"))
types = [t for dt in d["CFBundleDocumentTypes"] for t in dt.get("LSItemContentTypes", [])]
assert d["CFBundleExecutable"] == "applet" and d["CFBundlePackageType"] == "APPL", "applet keys"
assert d["CFBundleIdentifier"] == "org.sqlite3mc.run", d["CFBundleIdentifier"]
assert "com.apple.application-bundle" in types and "public.unix-executable" in types, types
assert len(d["CFBundleDocumentTypes"]) == 1, "osacompile's catch-all document type replaced"
assert "@" not in d["CFBundleShortVersionString"], "version substituted"
PY
then ok "Info.plist: applet keys kept, identifier and drop types merged, version set"; else bad "Info.plist"; fi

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
