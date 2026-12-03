-- SQLite3MC Run: run Mac programs with SQLite3 Multiple Ciphers encryption,
-- without Terminal. Compiled into "SQLite3MC Run.app" by build-app.sh
-- (osacompile, part of macOS: no Xcode needed).
--
-- * Drop a program (.app or executable) on the app or its Dock icon: it runs
--   with encryption (sqlite3mc-run in Contents/Resources).
-- * Double-click: choose a program and run it, or create a launcher app for
--   it ("<Name> (encrypted).app" in ~/Applications) to keep in the Dock.
-- Passwords and errors appear in dialogs (sqlite3mc-run --ui=gui, and
-- SQLITE3MC_RUN_GUI_ERRORS=1 for the library and the launcher).
--
-- The app (and a launcher) stays open, in the Dock, while the programs it
-- started run: macOS gives keyboard focus to a dialog only when it comes from
-- the frontmost app or its children (cooperative activation). Detached, the
-- password and "Run anyway?" dialogs opened behind Finder (found on a Mac).
--
-- Tested on a Mac (macOS 27, see docs/auto-encrypt-wrapper.md, section 1.3).
-- License: MIT

property appTitle : "SQLite3MC Run"

-- sqlite3mc-run inside this bundle
on runnerPath()
	return POSIX path of (path to resource "sqlite3mc-run")
end runnerPath

-- The executable of an application bundle, or the file itself
on executableFor(itemPath)
	if itemPath ends with "/" then set itemPath to text 1 thru -2 of itemPath
	if itemPath ends with ".app" then
		set exeName to do shell script "/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' " & quoted form of (itemPath & "/Contents/Info.plist")
		return itemPath & "/Contents/MacOS/" & exeName
	end if
	return itemPath
end executableFor

-- The name shown for a program: "Notes" for /Applications/Notes.app
on displayName(itemPath)
	if itemPath ends with "/" then set itemPath to text 1 thru -2 of itemPath
	set n to do shell script "basename " & quoted form of itemPath
	if n ends with ".app" then set n to text 1 thru -5 of n
	return n
end displayName

-- The shell command that runs a program with encryption. It ends when the
-- program does (see the top: the applet waits, to keep the dialogs in front);
-- its exit status is ignored, because sqlite3mc-run reports its own errors in
-- dialogs (SQLITE3MC_RUN_GUI_ERRORS=1). Without a terminal sqlite3mc-run asks
-- "Run anyway?" itself if the program can't be wrapped (SIP, hardened
-- runtime, its own SQLite).
on runCommand(exePath)
	return "SQLITE3MC_RUN_GUI_ERRORS=1 " & quoted form of runnerPath() & " --ui=gui -- " & quoted form of exePath & " < /dev/null > /dev/null 2>&1"
end runCommand

-- Run programs (paths of .app bundles or executables) at the same time, and
-- wait until all have ended.
on runPrograms(itemPaths)
	set cmd to ""
	repeat with itemPath in itemPaths
		try
			set exePath to executableFor(itemPath as text)
			set cmd to cmd & "{ " & runCommand(exePath) & "; } & "
		on error errText
			display alert appTitle message "Can't find the program in " & itemPath & ":" & return & errText as critical
		end try
	end repeat
	if cmd is not "" then do shell script cmd & "wait; true"
end runPrograms

on runProgram(itemPath)
	runPrograms({itemPath})
end runProgram

-- Quote a string as an AppleScript string literal
on asLiteral(s)
	set AppleScript's text item delimiters to "\\"
	set parts to text items of s
	set AppleScript's text item delimiters to "\\\\"
	set s to parts as text
	set AppleScript's text item delimiters to "\""
	set parts to text items of s
	set AppleScript's text item delimiters to "\\\""
	set s to parts as text
	set AppleScript's text item delimiters to ""
	return "\"" & s & "\""
end asLiteral

-- A small applet "<Name> (encrypted).app" in ~/Applications that runs the program
-- with encryption, with the program's icon. It calls the sqlite3mc-run of this
-- app: keep "SQLite3MC Run.app" where it is.
on createLauncher(itemPath)
	set exePath to executableFor(itemPath)
	set appName to displayName(itemPath) & " (encrypted)"
	set destDir to (POSIX path of (path to home folder)) & "Applications"
	set dest to destDir & "/" & appName & ".app"
	set src to "-- Created by SQLite3MC Run for " & itemPath & linefeed & ¬
		"do shell script " & asLiteral(runCommand(exePath) & "; true") & linefeed
	set srcFile to do shell script "mktemp -t sqlite3mc-run-launcher"
	do shell script "mkdir -p " & quoted form of destDir & " && printf '%s' " & quoted form of src & " > " & quoted form of srcFile
	do shell script "rm -rf " & quoted form of dest & " && osacompile -o " & quoted form of dest & " " & quoted form of srcFile & " && rm -f " & quoted form of srcFile
	-- The icon of the program, if it has one; then re-sign (ad hoc) after the change.
	-- The launcher's icon file is the one its CFBundleIconFile names (applet.icns, as
	-- osacompile names it for a script without an "on open" handler). Its
	-- CFBundleIconName names the icon in Assets.car, which macOS prefers: deleted, so
	-- that the copied icon is shown.
	if itemPath ends with ".app" or itemPath ends with ".app/" then
		try
			do shell script "a=" & quoted form of itemPath & "; d=" & quoted form of dest & "; pb=/usr/libexec/PlistBuddy; " & ¬
				"i=$($pb -c 'Print :CFBundleIconFile' \"$a/Contents/Info.plist\" 2>/dev/null); " & ¬
				"j=$($pb -c 'Print :CFBundleIconFile' \"$d/Contents/Info.plist\" 2>/dev/null); " & ¬
				"if [ -n \"$i\" ] && [ -n \"$j\" ]; then case $i in *.icns) ;; *) i=$i.icns ;; esac; case $j in *.icns) ;; *) j=$j.icns ;; esac; " & ¬
				"cp \"$a/Contents/Resources/$i\" \"$d/Contents/Resources/$j\" && $pb -c 'Delete :CFBundleIconName' \"$d/Contents/Info.plist\" 2>/dev/null; fi; " & ¬
				"touch \"$d\"; codesign --force --sign - \"$d\" 2>/dev/null; true"
		end try
	end if
	display dialog "Created " & dest & return & return & "Drag it to the Dock to start " & displayName(itemPath) & " with encryption." with title appTitle buttons {"Show in Finder", "OK"} default button "OK"
	if button returned of result is "Show in Finder" then do shell script "open -R " & quoted form of dest
end createLauncher

on chooseProgram(promptText)
	set f to choose file with prompt promptText of type {"com.apple.application-bundle", "public.unix-executable", "public.executable"} default location (path to applications folder)
	return POSIX path of f
end chooseProgram

on run
	set actions to {"Run a program with encryption", "Create a launcher for a program (for the Dock)"}
	set picked to choose from list actions with title appTitle with prompt "Programs started here open their SQLite databases with your password, and offer to encrypt unencrypted ones on their first change." default items {item 1 of actions}
	if picked is false then return
	set picked to item 1 of picked
	try
		if picked is item 1 of actions then
			runProgram(chooseProgram("Choose a program to run with encryption:"))
		else
			createLauncher(chooseProgram("Choose a program to create a launcher for:"))
		end if
	on error errText number errNum
		if errNum is not -128 then display alert appTitle message errText as critical -- -128: Cancel
	end try
end run

-- Programs dropped on the app or its Dock icon (several at once run side by
-- side; drops while they run are queued by macOS until they have ended)
on open droppedItems
	set itemPaths to {}
	repeat with anItem in droppedItems
		set end of itemPaths to POSIX path of anItem
	end repeat
	runPrograms(itemPaths)
end open
