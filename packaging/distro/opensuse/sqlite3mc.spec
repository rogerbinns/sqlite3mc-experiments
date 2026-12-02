#
# spec file for package sqlite3mc
#
# Copyright (c) 2026 Ulrich Telle
#
# All modifications and additions to the file contributed by third parties
# remain the property of their copyright owners, unless otherwise agreed
# upon. The license for this file, and modifications and additions to the
# file, is the same license as for the pristine package itself (unless the
# license for the pristine package is not an Open Source License, in which
# case the license is the MIT License). An "Open Source License" is a
# license that conforms to the Open Source Definition (Version 1.9)
# published by the Open Source Initiative.

# Please submit bugfixes or comments via https://github.com/utelle/SQLite3MultipleCiphers/issues
#
# openSUSE Tumbleweed and Leap 16. The library package is named after the
# soname (shared library packaging policy); see docs/distro-packaging.md of
# the upstream source for the options and what to change at a new release.


%define sover 0
Name:           sqlite3mc
Version:        2.8.0
Release:        0
Summary:        SQLite with encryption, supporting multiple cipher schemes
# The binaries contain the project's code (MIT), SQLite (blessing), the
# bundled AEGIS code (MIT, a copy of libaegis) and the bundled Ascon
# reference code (CC0-1.0); OpenSSL and libargon2 provide the rest.
License:        MIT AND blessing AND CC0-1.0
Group:          Productivity/Databases/Tools
URL:            https://utelle.github.io/SQLite3MultipleCiphers/
Source0:        https://github.com/utelle/SQLite3MultipleCiphers/archive/v%{version}/SQLite3MultipleCiphers-%{version}.tar.gz
BuildRequires:  cmake >= 3.24
BuildRequires:  gcc
# libopenssl-devel, not pkgconfig(libcrypto): libressl-devel provides that
# too, and the OpenSSL backend needs OpenSSL 3 (LibreSSL lacks its APIs)
BuildRequires:  libopenssl-devel >= 3.0
BuildRequires:  pkgconfig
BuildRequires:  readline-devel
BuildRequires:  pkgconfig(libargon2)

%description
SQLite3 Multiple Ciphers is SQLite with an extension that encrypts database
files. It reads and writes the formats of several other encryption
extensions and libraries: ChaCha20-Poly1305, AES-128-CBC and
AES-256-CBC (wxSQLite3), SQLCipher versions 1 to 4, RC4 (System.Data.SQLite),
Ascon-128, AEGIS and AES-256-GCM.

This package contains the command line shell, sqlite3mc.

%package -n libsqlite3mc%{sover}
Summary:        Shared library of SQLite3 Multiple Ciphers
Group:          System/Libraries
# SQLite itself (src/sqlite3.c, SQLITE_VERSION in src/sqlite3.h), and the
# AEGIS (copy of libaegis) and Ascon (ascon-c) code, which are not
# available as system libraries.
Provides:       bundled(sqlite) = 3.54.1
Provides:       bundled(libaegis)
Provides:       bundled(ascon-c) = 1.2.7

%description -n libsqlite3mc%{sover}
SQLite3 Multiple Ciphers is SQLite with an extension that encrypts database
files, compatible with wxSQLite3, SQLCipher 1 to 4 and
System.Data.SQLite, plus Ascon-128, AEGIS and AES-256-GCM. The ciphers,
hash functions and key derivation come from OpenSSL and libargon2.

This package contains the shared library.

%package devel
Summary:        Development files of SQLite3 Multiple Ciphers
Group:          Development/Libraries/C and C++
Requires:       libsqlite3mc%{sover} = %{version}

%description devel
SQLite3 Multiple Ciphers is SQLite with an extension that encrypts database
files.

This package contains the header files (in %{_includedir}/sqlite3mc, apart
from those of sqlite3-devel) and the files with which build systems find
the library.

%prep
%autosetup -n SQLite3MultipleCiphers-%{version}

%build
# SQLITE3MC_CRYPTO=system: OpenSSL and libargon2 for the primitives.
# SESSION and PREUPDATE_HOOK as in openSUSE's sqlite3. threadtest has the
# CTest label "flaky" (it fails now and then) and is excluded in %%check.
%cmake \
    -DSQLITE3MC_CRYPTO=system \
    -DSQLITE_ENABLE_SESSION=ON \
    -DSQLITE_ENABLE_PREUPDATE_HOOK=ON \
    -DSQLITE3MC_SHELL_NAME=sqlite3mc \
    -DSQLITE3MC_SHELL_LINE_EDITING=readline \
    -DSQLITE3MC_BUILD_TESTS=ON
%cmake_build

%install
%cmake_install

%check
%ctest --label-exclude flaky

%ldconfig_scriptlets -n libsqlite3mc%{sover}

%files
%license LICENSE
%{_bindir}/sqlite3mc
%{_mandir}/man1/sqlite3mc.1%{?ext_man}

%files -n libsqlite3mc%{sover}
%license LICENSE licenses/CC0-1.0.txt licenses/MIT-libaegis.txt
%doc readme.md CHANGELOG.md
%{_libdir}/libsqlite3mc.so.%{sover}{,.*}

%files devel
%doc readme.md
%license LICENSE
%{_includedir}/sqlite3mc/
%{_libdir}/libsqlite3mc.so
%{_libdir}/pkgconfig/sqlite3mc.pc
%{_libdir}/cmake/sqlite3mc/

%changelog
