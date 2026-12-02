# sqlite3mc-run: drop-in SQLite library and launcher (GNU make)
#
#   make                      Linux/BSD: libsqlite3.so.0 + sqlite3mc-run
#   make OS=Darwin            macOS:     libsqlite3.dylib + sqlite3mc-run (untested)
#   make windows              mingw-w64: sqlite3.dll + sqlite3mc-run.exe
#   make check-abi            compare the exported symbols with the system libsqlite3
#   make install PREFIX=/usr/local
#
# Variables: CC, CFLAGS (optimization/debug, default -O2 -g), EXTRA_CFLAGS,
# BUILDDIR (default build), FEATURE_FLAGS (see below), MINGW_CC.
#
# The library must behave like the system SQLite library, apart from the
# encryption: FEATURE_FLAGS enables the optional APIs and features distributions
# build with (Debian's set; the symbols of these APIs must exist, or programs
# fail to load), but no option that changes the behaviour of existing SQL
# (SQLITE_DQS, SQLITE_DEFAULT_FOREIGN_KEYS, ... keep the upstream defaults).

SRC        := ../src
BUILDDIR   ?= build
CC         ?= cc
CFLAGS     ?= -O2 -g
MINGW_CC   ?= x86_64-w64-mingw32-gcc
OS         ?= $(shell uname -s)
PREFIX     ?= /usr/local
VERSION    := $(shell sed -n 's/.*define SQLITE3MC_VERSION_STRING *"SQLite3 Multiple Ciphers \(.*\)"/\1/p' $(SRC)/sqlite3mc_version.h)

FEATURE_FLAGS ?= \
  -DSQLITE_THREADSAFE=1 -DSQLITE_USE_URI=1 -DSQLITE_SOUNDEX=1 -DSQLITE_SECURE_DELETE=1 \
  -DSQLITE_ENABLE_COLUMN_METADATA=1 -DSQLITE_ENABLE_UNLOCK_NOTIFY=1 \
  -DSQLITE_ENABLE_PREUPDATE_HOOK=1 -DSQLITE_ENABLE_SESSION=1 -DSQLITE_ENABLE_SNAPSHOT=1 \
  -DSQLITE_ENABLE_FTS3=1 -DSQLITE_ENABLE_FTS3_PARENTHESIS=1 -DSQLITE_ENABLE_FTS4=1 -DSQLITE_ENABLE_FTS5=1 \
  -DSQLITE_ENABLE_RTREE=1 -DSQLITE_ENABLE_MATH_FUNCTIONS=1 -DSQLITE_ENABLE_DBSTAT_VTAB=1 \
  -DSQLITE_ENABLE_DBPAGE_VTAB=1 -DSQLITE_ENABLE_STMTVTAB=1 -DSQLITE_ENABLE_NORMALIZE=1 \
  -DSQLITE_MAX_VARIABLE_NUMBER=250000

MC_CFLAGS := -I$(SRC) -I$(SRC)/aegis/include -I$(SRC)/argon2/include $(FEATURE_FLAGS) \
  -DSQLITE_EXTRA_INIT=sqlite3mc_run_init $(EXTRA_CFLAGS)

# sqlite3_sourceid() is provided by mcrun.c, which can report the source id of the
# system library instead (SQLITE3MC_RUN_SOURCEID, for the sqlite3 shell's version check)
AMALG_CFLAGS := -Dsqlite3_sourceid=sqlite3mc_run_real_sourceid

ifeq ($(OS),Darwin)
LIBNAME   := libsqlite3.dylib
LIB_LDFLAGS := -dynamiclib -install_name @rpath/libsqlite3.dylib -compatibility_version 9.0.0 -current_version 9.6.0
LIBS      := -lpthread -lm
else
LIBNAME   := libsqlite3.so.0
LIB_LDFLAGS := -shared -Wl,-soname,libsqlite3.so.0 -Wl,-z,relro,-z,now
LIBS      := -lpthread -lm -ldl
endif

# Only the SQLite API is exported; the sqlite3mc-run functions stay internal
VIS := -fvisibility=hidden -DSQLITE_API='__attribute__((visibility("default")))'

.PHONY: all windows check-abi install clean

all: $(BUILDDIR)/$(LIBNAME) $(BUILDDIR)/sqlite3mc-run $(if $(filter Darwin,$(OS)),,desktop)

$(BUILDDIR):
	mkdir -p $@

$(BUILDDIR)/sqlite3mc.o: $(SRC)/sqlite3mc.c $(wildcard $(SRC)/*.c $(SRC)/*.h) | $(BUILDDIR)
	$(CC) $(CFLAGS) -fPIC $(VIS) $(MC_CFLAGS) $(AMALG_CFLAGS) -w -c $< -o $@

$(BUILDDIR)/mcrun.o: mcrun.c mcrun.h $(SRC)/sqlite3mc.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -fPIC $(VIS) $(MC_CFLAGS) -Wall -Wextra -c $< -o $@

$(BUILDDIR)/mcrun_unix.o: mcrun_unix.c mcrun.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -fPIC $(VIS) -Wall -Wextra -c $< -o $@

$(BUILDDIR)/$(LIBNAME): $(BUILDDIR)/sqlite3mc.o $(BUILDDIR)/mcrun.o $(BUILDDIR)/mcrun_unix.o
	$(CC) $(CFLAGS) $(LIB_LDFLAGS) -o $@ $^ $(LIBS) $(LDFLAGS)
ifeq ($(OS),Darwin)
	# DYLD_LIBRARY_PATH replaces by leaf name: /usr/lib/libsqlite3.dylib and Homebrew's libsqlite3.0.dylib
	ln -sf $(LIBNAME) $(BUILDDIR)/libsqlite3.0.dylib
endif

$(BUILDDIR)/sqlite3mc-run: sqlite3mc-run.in | $(BUILDDIR)
	sed -e 's|@VERSION@|$(VERSION)|' -e 's|@LIBDIR@|$(PREFIX)/lib/sqlite3mc-run|' $< > $@
	chmod +x $@

# ------------------------------------------------------------------ macOS app bundle
# "SQLite3MC Run.app": drop programs on it, or double-click to choose one (untested)
.PHONY: app
app: $(BUILDDIR)/$(LIBNAME) $(BUILDDIR)/sqlite3mc-run
	sh macos/build-app.sh $(BUILDDIR)

# ------------------------------------------------------------------ freedesktop (Linux, BSD)
# sqlite3mc-run-gui (chooser, menu entries) and its menu entry and icon
.PHONY: desktop
desktop: $(BUILDDIR)/sqlite3mc-run-gui $(BUILDDIR)/sqlite3mc-run.desktop

$(BUILDDIR)/sqlite3mc-run-gui: sqlite3mc-run-gui.in | $(BUILDDIR)
	sed -e 's|@VERSION@|$(VERSION)|' $< > $@
	chmod +x $@

$(BUILDDIR)/sqlite3mc-run.desktop: desktop/sqlite3mc-run.desktop.in | $(BUILDDIR)
	sed -e 's|@BINDIR@|$(PREFIX)/bin|' $< > $@

# ------------------------------------------------------------------ Windows (mingw-w64)
WINDIR := $(BUILDDIR)/win

windows: $(WINDIR)/sqlite3.dll $(WINDIR)/sqlite3mc-run.exe $(WINDIR)/sqlite3mc-runw.exe

$(WINDIR):
	mkdir -p $@

$(WINDIR)/sqlite3mc.o: $(SRC)/sqlite3mc.c $(wildcard $(SRC)/*.c $(SRC)/*.h) | $(WINDIR)
	$(MINGW_CC) $(CFLAGS) $(MC_CFLAGS) $(AMALG_CFLAGS) -DSQLITE_API='__declspec(dllexport)' -w -c $< -o $@

$(WINDIR)/mcrun.o: mcrun.c mcrun.h | $(WINDIR)
	$(MINGW_CC) $(CFLAGS) $(MC_CFLAGS) -DSQLITE_API='__declspec(dllexport)' -Wall -c $< -o $@

$(WINDIR)/mcrun_win.o: mcrun_win.c mcrun.h | $(WINDIR)
	$(MINGW_CC) $(CFLAGS) -Wall -municode -c $< -o $@

$(WINDIR)/sqlite3.dll: $(WINDIR)/sqlite3mc.o $(WINDIR)/mcrun.o $(WINDIR)/mcrun_win.o
	$(MINGW_CC) $(CFLAGS) -shared -o $@ $^ -static-libgcc -lbcrypt -lcomctl32 -luser32 -lgdi32 -ladvapi32

WIN_LAUNCHER_LIBS := -static-libgcc -lole32 -luuid -lshell32 -lcomdlg32 -ladvapi32

# Console launcher, for the command line
$(WINDIR)/sqlite3mc-run.exe: sqlite3mc-run-win.c | $(WINDIR)
	$(MINGW_CC) $(CFLAGS) -Wall -municode -o $@ $< $(WIN_LAUNCHER_LIBS)

# GUI launcher (no console): double-click, shortcuts, drag and drop, the right-click menu
$(WINDIR)/sqlite3mc-runw.exe: sqlite3mc-run-win.c | $(WINDIR)
	$(MINGW_CC) $(CFLAGS) -Wall -DMCRUN_GUI -mwindows -municode -o $@ $< $(WIN_LAUNCHER_LIBS)

# ------------------------------------------------------------------ checks
SYSTEM_LIB ?= $(firstword $(wildcard /usr/lib/x86_64-linux-gnu/libsqlite3.so.0 /usr/lib64/libsqlite3.so.0 /usr/lib/libsqlite3.so.0 /usr/local/lib/libsqlite3.so.0))

# Every API symbol the system library exports must exist in the drop-in library.
# Some distributions (Debian, Ubuntu) also export SQLite's internal functions
# (sqlite3BtreeOpen, ...); they are not part of the API and are not compared.
check-abi: $(BUILDDIR)/$(LIBNAME)
	@test -n "$(SYSTEM_LIB)" || { echo "no system libsqlite3 found (set SYSTEM_LIB)"; exit 1; }
	@nm -D --defined-only $(SYSTEM_LIB) | awk '$$2 ~ /^[TDBRVW]$$/ {print $$3}' | sed 's/@.*//' | grep '^sqlite3[a-z]*_' | sort -u > $(BUILDDIR)/abi-system.txt
	@nm -D --defined-only $(BUILDDIR)/$(LIBNAME) | awk '$$2 ~ /^[TDBRVW]$$/ {print $$3}' | grep '^sqlite3[a-z]*_' | sort -u > $(BUILDDIR)/abi-dropin.txt
	@comm -23 $(BUILDDIR)/abi-system.txt $(BUILDDIR)/abi-dropin.txt > $(BUILDDIR)/abi-missing.txt
	@echo "system:  $(SYSTEM_LIB): $$(wc -l < $(BUILDDIR)/abi-system.txt) API symbols"
	@echo "drop-in: $(BUILDDIR)/$(LIBNAME): $$(wc -l < $(BUILDDIR)/abi-dropin.txt) API symbols"
	@if [ -s $(BUILDDIR)/abi-missing.txt ]; then echo "MISSING in the drop-in library:"; cat $(BUILDDIR)/abi-missing.txt; exit 1; \
	 else echo "OK: all symbols of the system library are exported"; fi

install: all
	install -d $(DESTDIR)$(PREFIX)/lib/sqlite3mc-run $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	install -m 644 $(BUILDDIR)/$(LIBNAME) $(DESTDIR)$(PREFIX)/lib/sqlite3mc-run/
ifeq ($(OS),Darwin)
	ln -sf $(LIBNAME) $(DESTDIR)$(PREFIX)/lib/sqlite3mc-run/libsqlite3.0.dylib
endif
	install -m 755 $(BUILDDIR)/sqlite3mc-run $(DESTDIR)$(PREFIX)/bin/
	install -m 644 sqlite3mc-run.1 $(DESTDIR)$(PREFIX)/share/man/man1/
ifneq ($(OS),Darwin)
	install -d $(DESTDIR)$(PREFIX)/share/applications $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps
	install -m 755 $(BUILDDIR)/sqlite3mc-run-gui $(DESTDIR)$(PREFIX)/bin/
	install -m 644 $(BUILDDIR)/sqlite3mc-run.desktop $(DESTDIR)$(PREFIX)/share/applications/
	install -m 644 desktop/sqlite3mc-run.svg $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/
	-command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database $(DESTDIR)$(PREFIX)/share/applications
endif

clean:
	rm -rf $(BUILDDIR)
