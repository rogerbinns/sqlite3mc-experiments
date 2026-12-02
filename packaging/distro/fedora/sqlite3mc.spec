# Spec file of SQLite3 Multiple Ciphers for Fedora, RHEL/CentOS Stream with
# EPEL, and their rebuilds (AlmaLinux, Rocky Linux). It follows the Fedora
# Packaging Guidelines; see docs/distro-packaging.md of the upstream source
# for the choice of the options and what to change at a new release.

# The tests build each test program from the amalgamation (about a minute
# with several cores); "rpmbuild --without check" skips them.
# (%%bcond_without rather than %%bcond: RHEL 9 has rpm 4.16.)
%bcond_without check

Name:           sqlite3mc
Version:        2.8.0
Release:        1%{?dist}
Summary:        SQLite with encryption, supporting multiple cipher schemes

# The binaries contain the project's code (MIT), SQLite (blessing, i.e.
# public domain with a blessing), the bundled AEGIS code (MIT, a copy of
# libaegis) and the bundled Ascon reference code (CC0-1.0). The other
# third-party code in the source tree is not compiled with
# SQLITE3MC_CRYPTO=system (OpenSSL and libargon2 provide it instead).
License:        MIT AND blessing AND CC0-1.0
URL:            https://utelle.github.io/SQLite3MultipleCiphers/
Source0:        https://github.com/utelle/SQLite3MultipleCiphers/archive/v%{version}/SQLite3MultipleCiphers-%{version}.tar.gz

BuildRequires:  cmake >= 3.24
BuildRequires:  gcc
BuildRequires:  pkgconfig(libargon2)
BuildRequires:  pkgconfig(libcrypto) >= 3.0
BuildRequires:  readline-devel

Requires:       %{name}-libs%{?_isa} = %{version}-%{release}

%global _description %{expand:
SQLite3 Multiple Ciphers is SQLite with an extension that encrypts database
files. It reads and writes the formats of several other encryption
extensions and libraries: ChaCha20-Poly1305, AES-128-CBC and
AES-256-CBC (wxSQLite3), SQLCipher versions 1 to 4, RC4 (System.Data.SQLite),
Ascon-128, AEGIS and AES-256-GCM. The cryptographic primitives come from
OpenSSL and libargon2. It is installed under its own names and does not
replace the SQLite of the system.}

%description %{_description}

This package contains the command line shell, sqlite3mc.

%package        libs
Summary:        Shared library of SQLite3 Multiple Ciphers
# SQLite itself: the amalgamation src/sqlite3.c, with a few changes for the
# encryption (sqlite3patched.c). The version is SQLITE_VERSION in src/sqlite3.h.
Provides:       bundled(sqlite) = 3.54.1
# AEGIS: a copy of libaegis (src/aegis), which no distribution packages yet;
# Ascon-128: the reference implementation ascon-c (src/ascon, CRYPTO_VERSION
# in src/ascon/api.h). Neither is available as a system library.
Provides:       bundled(libaegis)
Provides:       bundled(ascon-c) = 1.2.7

%description    libs %{_description}

This package contains the shared library.

%package        devel
Summary:        Development files of SQLite3 Multiple Ciphers
Requires:       %{name}-libs%{?_isa} = %{version}-%{release}

%description    devel %{_description}

This package contains the header files (in %{_includedir}/sqlite3mc, apart
from those of sqlite-devel), the pkg-config file and the CMake package
configuration.

%prep
%autosetup -n SQLite3MultipleCiphers-%{version}

%build
# SQLITE3MC_CRYPTO=system: OpenSSL and libargon2 for the primitives.
# SESSION and PREUPDATE_HOOK as in Fedora's sqlite. threadtest has the
# CTest label "flaky" (it fails now and then) and is excluded in %%check.
%cmake \
    -DSQLITE3MC_CRYPTO=system \
    -DSQLITE_ENABLE_SESSION=ON \
    -DSQLITE_ENABLE_PREUPDATE_HOOK=ON \
    -DSQLITE3MC_SHELL_NAME=sqlite3mc \
    -DSQLITE3MC_SHELL_LINE_EDITING=readline \
    -DSQLITE3MC_BUILD_TESTS=%{?with_check:ON}%{!?with_check:OFF}
%cmake_build

%install
%cmake_install

%if %{with check}
%check
%ctest --label-exclude flaky
%endif

%files
%{_bindir}/sqlite3mc
%{_mandir}/man1/sqlite3mc.1*

%files libs
%license LICENSE licenses/CC0-1.0.txt licenses/MIT-libaegis.txt
%doc readme.md CHANGELOG.md
%{_libdir}/libsqlite3mc.so.0{,.*}

%files devel
%doc readme.md
%{_includedir}/sqlite3mc/
%{_libdir}/libsqlite3mc.so
%{_libdir}/pkgconfig/sqlite3mc.pc
%{_libdir}/cmake/sqlite3mc/

%changelog
* Wed Dec 02 2026 Ulrich Telle <github@telle-online.de> - 2.8.0-1
- Initial package, as provided by upstream in packaging/distro/fedora
