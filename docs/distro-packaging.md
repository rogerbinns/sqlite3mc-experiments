# Packaging SQLite3 Multiple Ciphers for Linux and BSD distributions

This note is for the maintainer and for the packagers of each platform. The
branch adds `packaging/distro/`, with one directory per platform in the form
that the platform's packagers use (a `debian/` directory, a `.spec`, a
`PKGBUILD`, a port, ...), and the changes to the build system that the
packages need. A packager should be able to copy the directory of their
platform as is, and someone who just wants sqlite3mc on their system can
build the package with the platform's own tools.

It builds on the `external-crypto` branch (`docs/external-crypto.md`): the
packages take the cryptographic primitives from the system's libraries.

Contents:

1. [Where the packaging lives, and why](#1-where-the-packaging-lives-and-why)
2. [What the packages install](#2-what-the-packages-install)
3. [The build options of the packages](#3-the-build-options-of-the-packages)
4. [Soname and ABI policy](#4-soname-and-abi-policy)
5. [What remains bundled, and why](#5-what-remains-bundled-and-why)
6. [Tests in the packages](#6-tests-in-the-packages)
7. [The platforms](#7-the-platforms)
8. [Release checklist](#8-release-checklist)
9. [Test matrix](#9-test-matrix)
10. [Changes to the build system](#10-changes-to-the-build-system)
11. [Adding a `sqlite3mc-run` package later](#11-adding-a-sqlite3mc-run-package-later)
12. [Open questions](#12-open-questions)

## 1. Where the packaging lives, and why

`packaging/distro/<platform>/`, next to the existing `packaging/` content
(the templates of the release archives, Android, WASM) and `conan/`:

* `packaging/` is already where the project keeps what turns its source into
  something that others install; a new top-level `dist/` would be a second
  such place.
* `dist/` is a conventional name for build output (`make dist`, Python's
  `dist/`, many `.gitignore` files), so a directory of that name full of
  source files would surprise people and tools.

The Debian files are in `packaging/distro/debian/`, **not** in a top-level
`debian/`. Debian prefers upstream tarballs without a `debian/` directory:
the Debian maintainer owns `debian/`, and an upstream one gets in the way
of theirs (it is overwritten, and dpkg-source has to handle the conflict).
A packager copies it: `cp -r packaging/distro/debian debian`.

The same applies to the other platforms: their files live in the platform's
own repository (Fedora's dist-git, the ports trees, aports, nixpkgs, ...), so
here they are reference copies that are kept working and tested, not files
that a platform uses from the tarball.

## 2. What the packages install

Every package installs these files, under names that do not clash with
SQLite's own packages; the system `sqlite3` packages can be installed at the
same time (this was tested on each platform, see section 9):

| File | sqlite3mc | SQLite of the system, for comparison |
|---|---|---|
| shared library | `libsqlite3mc.so.0` (→ `libsqlite3mc.so.0.0.0`) | `libsqlite3.so.0` |
| link-time symlink | `libsqlite3mc.so` | `libsqlite3.so` |
| headers | `include/sqlite3mc/{sqlite3.h, sqlite3ext.h, sqlite3mc.h, sqlite3mc_version.h, sqlite3mc_vfs.h}` | `include/sqlite3.h`, `include/sqlite3ext.h` |
| pkg-config | `sqlite3mc.pc` (`Cflags: -I${includedir}/sqlite3mc`, `Libs: -lsqlite3mc`) | `sqlite3.pc` |
| CMake package | `lib/cmake/sqlite3mc/` (`find_package(sqlite3mc)`, target `sqlite3mc::sqlite3mc`) | – |
| shell | `bin/sqlite3mc` | `bin/sqlite3` |
| manual page | `man1/sqlite3mc.1` | `man1/sqlite3.1` |

Because the headers are in their own directory and have the names of
SQLite's, a program is ported from SQLite to sqlite3mc by changing only the
build flags (`pkg-config sqlite3mc` instead of `sqlite3`); `#include
<sqlite3.h>` then gets sqlite3mc's header. `#include <sqlite3mc.h>` adds the
functions for keys and ciphers.

A process should not load both `libsqlite3.so.0` and `libsqlite3mc.so.0`:
both export the `sqlite3_*` functions, without symbol versions, so which
library a call reaches depends on the load order (see open question 3).
This is the same situation as with SQLCipher's `libsqlcipher.so.0`, which
the distributions ship.

On the BSDs, `pkg-config --cflags sqlite3mc` also prints the include
directory of libargon2 (`-I/usr/local/include`, from `Requires.private`),
where the system's `sqlite3.h` can be as well. pkg-config puts
`-I${includedir}/sqlite3mc` first, so `<sqlite3.h>` is sqlite3mc's; a build
system that reorders the flags would get the wrong header.

## 3. The build options of the packages

All packages use CMake with the same options, so that the library has the
same ABI and features everywhere:

| Option | Value | Why |
|---|---|---|
| `SQLITE3MC_CRYPTO` | `system` | OpenSSL 3 for AES, ChaCha20, Poly1305, SHA-1/2, HMAC, PBKDF2, MD5 and random numbers; libargon2 for Argon2 (see `docs/external-crypto.md`). Distributions do not want bundled copies of libraries that they ship, and want security fixes to come from the system library. On OpenBSD the OpenSSL backend runs on LibreSSL. The FreeBSD port (option group `CRYPTO`) and the Gentoo ebuild (USE flags) offer the other backends. |
| `SQLITE_ENABLE_SESSION`, `SQLITE_ENABLE_PREUPDATE_HOOK` | `ON` | As in the SQLite packages of Debian, Fedora, Arch, Alpine, openSUSE and the BSDs, and as in the autoconf build of this project: programs that use the session extension can switch to sqlite3mc. Both only add functions (see the Debian `symbols` file). |
| `SQLITE3MC_SHELL_NAME` | `sqlite3mc` | The shell's file name, next to `sqlite3`. |
| `SQLITE3MC_SHELL_LINE_EDITING` | `readline` (Linux; OpenBSD's base readline; NetBSD's libedit through its `readline.h`), `editline` (FreeBSD, `devel/libedit`) | Command line editing and history, as in the platforms' `sqlite3`. |
| `SQLITE3MC_BUILD_TESTS` | `ON` | Builds the test programs for `ctest` (section 6). |
| all other options | defaults | The defaults of `CMakeLists.txt` (FTS3/4/5, JSON, R*Tree, GEOPOLY, math functions, the extensions of the project: CSV, fileio, regexp, series, SHA-3, UUID, carray, VLE, ...). |

Not enabled: ICU (`SQLITE3MC_WITH_ICU`; the SQLite packages of Debian and
Fedora do not use it either), and the zlib-based extensions
(`SQLITE_ENABLE_COMPRESS`, `SQLITE_ENABLE_SQLAR`, `SQLITE_ENABLE_ZIPFILE`).
If they are enabled, CMake uses the system zlib (`find_package(ZLIB)`);
`src/miniz.c`, the embedded zlib replacement, is only compiled with
`SQLITE3MC_USE_MINIZ=ON`, which a package must not set.

Build type: each platform's own (Debian and Fedora set their flags through
`CFLAGS`, Arch uses `CMAKE_BUILD_TYPE=None`, Alpine `MinSizeRel`, as their
policies say). The hardening flags of the platforms (`-D_FORTIFY_SOURCE`,
stack protector, PIE, RELRO/BIND_NOW, `-fcf-protection`) come in through
`CFLAGS`/`LDFLAGS`, which CMake honours; lintian's hardening checks pass.

## 4. Soname and ABI policy

The shared library is `libsqlite3mc.so.0` (real file `libsqlite3mc.so.0.0.0`),
from both build systems: CMake (`SQLITE3MC_SOVERSION` in `CMakeLists.txt`)
and autoconf (`-version-info 0:0:0` in `Makefile.am`). Before this branch the
CMake build made an unversioned `libsqlite3mc.so` without a soname.

The ABI of `libsqlite3mc.so` is the C API of SQLite 3 plus the `sqlite3_key*`,
`sqlite3_rekey*` and `sqlite3mc_*` functions. SQLite keeps its C API
backwards compatible (its own library has been `libsqlite3.so.0` since 2004),
so the soname follows the same rule as SQLite's:

* **The soname stays `.so.0`** as long as every program built against an
  earlier version still works with the new library: new functions are
  added (new SQLite releases do this; the Debian `symbols` file records the
  version that added each), and behaviour stays compatible.
* **It changes (`.so.1`)** only if that is no longer true: a public function
  is removed or changes its signature or meaning, a public structure changes
  its layout (for example `sqlite3mc_cipher_descriptor`, `sqlite3mc_vfs`
  types, or the parameter tables used by `sqlite3mc_register_cipher()`), or a
  build option that the packages use is turned off and removes functions
  (for example `SQLITE_ENABLE_SESSION` or `SQLITE_ENABLE_COLUMN_METADATA`).
  Then `SQLITE3MC_SOVERSION` and `-version-info` are changed together (to
  `1` and `1:0:0`), and the packages rename the library package (Debian
  `libsqlite3mc1`, openSUSE `libsqlite3mc1`; Gentoo's sub-slot follows).
* The release version (2.8.0) is independent of the soname. Changing the
  default cipher or its parameters is not an ABI change (it is a
  compatibility matter of the database files, which the project handles by
  versioned cipher parameters).

The file name `libsqlite3mc.so.0.0.0` does not encode the release; this is
the same as SQLite (`libsqlite3.so.0.8.6` for every release).

What the packaging checks:

* Debian: `debian/libsqlite3mc0.symbols` lists the 382 exported functions
  with the version that introduced them (all 2.8.0 for now); `dpkg-gensymbols`
  fails the build if a function disappears, and warns about new ones (they
  are then added with the new version).
* Gentoo: `SLOT="0/0"`; the sub-slot is the soname, so that reverse
  dependencies are rebuilt when it changes.
* OpenBSD: `SHARED_LIBS` sets OpenBSD's own library version (major.minor),
  which the port bumps by its own rules.

Exported symbols: only the `SQLITE_API` functions (the C sources make
everything else `static`), plus `RegisterExtensionFunctions` from
`extensionfunctions.c`, which has no `sqlite3` prefix (see open question 4).

## 5. What remains bundled, and why

With `SQLITE3MC_CRYPTO=system`, none of the bundled copies of crypto
libraries is compiled (checked with `nm`: no BearSSL, Rijndael, BLAKE2b,
sodium or sqleet symbols). What is still compiled from the source tree:

| Code | Files | Licence | Why it stays |
|---|---|---|---|
| SQLite 3.54.1 | `src/sqlite3.c` (with `sqlite3patched.c`), `src/shell.c` | blessing (public domain) | sqlite3mc *is* SQLite with an encryption codec: the codec hooks into SQLite's pager, so the library cannot be built on the system's `libsqlite3`. This is like SQLCipher. |
| AEGIS | `src/aegis/` (copy of libaegis by Frank Denis) | MIT | No distribution packages libaegis. libsodium ≥ 1.0.19 has AEGIS-128L and AEGIS-256, but not the x2/x4 variants, the keystream or the unauthenticated decryption that `cipher_aegis.c` needs (`docs/external-crypto.md`, section 1). |
| Ascon-128 | `src/ascon/` (reference implementation ascon-c 1.2.7) | CC0-1.0 | No crypto library implements Ascon-128 v1.2 (the NIST SP 800-232 standard is a different algorithm); no distribution packages ascon-c. |
| RC4 | `src/codec_algos.c` (30 lines) | MIT (project code) | OpenSSL 3 has RC4 only in the legacy provider, which would become a run-time requirement of the rc4 scheme. |
| AES-GCM-SIV / XAES, GHASH/POLYVAL | `src/aes_gcm.c` | MIT (project code) | No library has XAES-256-GCM; the block cipher underneath is OpenSSL's AES. |
| SQLite extensions | `src/csv.c`, `fileio.c`, `regexp.c`, `series.c`, `shathree.c`, `uuid.c`, `extensionfunctions.c`, ... | public domain | Part of SQLite's source distribution (`ext/misc`) or its contributions; built into the library as upstream SQLite builds them into its shell. |

Text a packager can use (for a review request, Fedora's bundling
justification, or a Debian ITP):

> sqlite3mc is SQLite with an encryption codec; it necessarily contains its
> own copy of SQLite (like SQLCipher), installed under its own names
> (libsqlite3mc.so.0, include/sqlite3mc/) so that it does not conflict with
> the system SQLite. All general cryptographic primitives (AES, ChaCha20,
> Poly1305, SHA-1/2, HMAC, PBKDF2, MD5, Argon2, random numbers) come from
> the system's OpenSSL and libargon2; the bundled copies of these are not
> compiled. Two small cipher implementations remain bundled because no
> packaged library provides them: AEGIS (a copy of libaegis, MIT; libsodium
> lacks the variants and functions that are needed) and Ascon-128 (the
> reference implementation, CC0-1.0). They are used only by the cipher
> schemes of the same names. If libaegis or an Ascon library is packaged,
> the project can use it through the same backend mechanism.

A packager who wants no bundled cipher code at all can add
`-DCMAKE_C_FLAGS=-DHAVE_CIPHER_AEGIS=0\ -DHAVE_CIPHER_ASCON128=0`: the
schemes `aegis` and `ascon128` are then unavailable (databases that use them
cannot be opened), and the value-level encryption supports ChaCha20 only.

How the packages declare it:

* Fedora/openSUSE: `Provides: bundled(sqlite) = 3.54.1`,
  `Provides: bundled(libaegis)`, `Provides: bundled(ascon-c) = 1.2.7`.
* Debian: `debian/copyright` lists all third-party code of the source, and
  its header comment says which parts are compiled.
* SPDX licence of the binaries: `MIT AND blessing AND CC0-1.0`.

## 6. Tests in the packages

`-DSQLITE3MC_BUILD_TESTS=ON` builds the test programs of `test/` (the CI set)
and registers them with CTest: `cryptotest` (known-answer tests of every
primitive, which with `SQLITE3MC_CRYPTO=system` test the system's OpenSSL
and libargon2 as they are linked), `aestest`, `rekeytest`, `vfsstacktest`,
`tempfiletest` (four runs), `zeropagetest`, `oomtest`, `crashtest`,
`threadtest`, `pagerhooktest` (page encryption at the pager, with the
old-journal fixtures of `test/`; see `docs/pager-hooks.md`), `hooktest` (the
key hook and the plaintext write hook; see `docs/auto-encrypt-wrapper.md`),
and the five SQL scripts of `test/`, run by the shell. Each
test runs in its own empty directory of the build tree
(`cmake/Sqlite3mcRunTest.cmake`), so the source tree is not written to and
the tests can be repeated.

Every package runs them in its check step: `dh_auto_test` (Debian), `%check`
with `%ctest` (Fedora, openSUSE), `check()` (Arch, Alpine), `src_test`
(Gentoo), `doCheck` (Nix), `do_check` (Void), `do-test` / `TEST_TARGET` (the
BSD ports), always as `ctest --label-exclude flaky`.

**`threadtest` is excluded** (CTest label `flaky`): it fails intermittently
on `main` too (about 1 run in 20 a segfault, and under ASan a leak of schema
memory; `docs/external-crypto.md`, section 5, item 6), and a package build
must not fail at random. It is a problem of the test (an attach race, see
commit 0278fa5), not known to affect the library, but it is not fully
understood either: see open question 1. When it is fixed, remove the label
in `CMakeLists.txt`; the packages need no change.

The test programs compile the amalgamation each, so the check step takes
about one to two minutes of CPU time per program; the slowest test is
`zeropagetest` (35–50 s). Packages build the test programs only when the
tests run, where the platform has a switch for it (Debian `nocheck`,
Fedora/EPEL `--without check`, Alpine `!check`, Nix `doCheck`).

`packaging/distro/smoketest/` is an additional test of an *installed*
package: `smoketest.sh` compiles `smoketest.c` with `pkg-config sqlite3mc`,
creates an encrypted database, checks that the file is not plain SQLite,
reopens it with the right key, a wrong key and none, rekeys it, then checks
the shell and, if the system's `sqlite3` is installed, that it cannot read
the encrypted database and that both coexist. The Debian autopkgtests
(`debian/tests/`) do the same, with a copy of `smoketest.c` (a `debian/`
directory must be usable on its own).

## 7. The platforms

Each subsection says how to build the package from the upstream tarball with
the platform's tools, what the package contains, which crypto backend it
uses and why, and what was tested (details in section 9). The scripts that
did the test builds are in the review artifacts
(`distro-packaging/scripts/`); they are not part of the packaging.

### 7.1 Debian and Ubuntu (`packaging/distro/debian/`)

```sh
tar xf sqlite3mc_2.8.0.orig.tar.gz && cd SQLite3MultipleCiphers-2.8.0
cp -r packaging/distro/debian debian
sudo apt build-dep ./                      # or: mk-build-deps -i debian/control
dpkg-buildpackage -us -uc
lintian -I -E --pedantic ../sqlite3mc_2.8.0-1_*.changes
```

(`uscan` with `debian/watch` downloads the tarball as
`sqlite3mc_<version>.orig.tar.gz`.)

| Binary package | Contents |
|---|---|
| `libsqlite3mc0` (`Multi-Arch: same`) | `/usr/lib/<triplet>/libsqlite3mc.so.0*` |
| `libsqlite3mc-dev` (`Multi-Arch: same`) | `/usr/include/sqlite3mc/`, `libsqlite3mc.so`, `pkgconfig/sqlite3mc.pc`, `cmake/sqlite3mc/` |
| `sqlite3mc` (`Multi-Arch: foreign`) | `/usr/bin/sqlite3mc`, `sqlite3mc.1` |

* debhelper compat 13, `dh $@ --buildsystem=cmake`, `hardening=+all`,
  options of section 3 in `override_dh_auto_configure`; `nocheck` in
  `DEB_BUILD_OPTIONS` also skips building the test programs.
* `Build-Depends`: `cmake (>= 3.24)`, `libssl-dev (>= 3.0)`, `libargon2-dev`,
  `libreadline-dev`, `pkgconf`. Backend: `system` (OpenSSL 3 and libargon2,
  both in main since Debian 12 / Ubuntu 22.04).
* `libsqlite3mc0.symbols` with `Build-Depends-Package: libsqlite3mc-dev`.
* `copyright`: DEP-5, all files of the source tree (the licences of
  `licenses/` and `LICENSE.spdx`, plus those that `licenses/` does not have:
  autotools, autosetup, wxwin.m4, Botan's BSD-2-Clause for `aes_vpaes.c`,
  the public-domain SQLite files).
* `watch`: version 5 with the GitHub template (`uscan` found the newest tag
  v2.7.1 in the test).
* `tests/`: autopkgtests `build-against-library` (builds `smoketest.c` with
  `pkg-config`, encrypted database, rekey) and `shell` (the shell next to
  `sqlite3`).
* No `-doc` package: there is no documentation beyond `readme.md` and the
  manual page.
* Lintian overrides (each with its reason in the file):
  `initial-upload-closes-no-bugs` (the Debian sponsor adds the ITP bug),
  `package-uses-old-debhelper-compat-version 13` (so that the directory
  builds unchanged on Debian 12 and Ubuntu 24.04, which have no compat 14),
  `debian-watch-does-not-check-openpgp-signature` (upstream does not sign),
  `very-long-line-length-in-source-file` (upstream files: generated VS
  projects, test vectors) and a spelling false positive in binary data.
* For an upload to Debian, the maintainer replaces the `Maintainer` field and
  the first changelog entry (with `Closes: #<ITP>`).
  For Ubuntu (a PPA or the archive), the changelog's distribution
  `unstable` becomes the Ubuntu series (`dch -D <series>`); lintian on
  Ubuntu reports `bad-distribution-in-changes-file` until then.
* Lintian on Debian 13 (older than the one in testing) also warns
  `newer-standards-version 4.7.4` and asks for a `Priority` field, which the
  lintian of testing calls redundant: the tree targets unstable, as Debian
  uploads do.

### 7.2 Fedora, EPEL (RHEL, CentOS Stream, AlmaLinux, Rocky) (`packaging/distro/fedora/`)

```sh
cp SQLite3MultipleCiphers-2.8.0.tar.gz ~/rpmbuild/SOURCES/     # or: spectool -g -R sqlite3mc.spec
sudo dnf builddep packaging/distro/fedora/sqlite3mc.spec        # EL: enable EPEL and CRB first
rpmbuild -ba packaging/distro/fedora/sqlite3mc.spec
rpmlint sqlite3mc.spec ~/rpmbuild/RPMS/*/sqlite3mc*.rpm
```

| Package | Contents |
|---|---|
| `sqlite3mc` | `/usr/bin/sqlite3mc`, man page |
| `sqlite3mc-libs` | `libsqlite3mc.so.0*`, licences, `Provides: bundled(...)` |
| `sqlite3mc-devel` | headers, `libsqlite3mc.so`, `sqlite3mc.pc`, CMake files |

The split follows Fedora's own `sqlite`/`sqlite-libs`/`sqlite-devel`.
`%cmake`, `%cmake_build`, `%cmake_install`, `%ctest --label-exclude flaky`
in `%check`; `--without check` skips the tests and does not build the test
programs. SPDX `License: MIT AND blessing AND CC0-1.0` (what is compiled
into the binaries). `Provides: bundled(sqlite) = 3.54.1`,
`bundled(libaegis)`, `bundled(ascon-c) = 1.2.7`. `%bcond_without check`
instead of `%bcond` and an explicit `Release`/`%changelog` (not
`%autorelease`/`%autochangelog`) keep the spec usable on EL 9 (rpm 4.16)
and outside Fedora's dist-git; a Fedora packager can switch to rpmautospec.

Backend: `system`. OpenSSL 3 is in every supported Fedora and in EL 9/10
(AppStream); `libargon2-devel` is in Fedora and, for EL 9/10, in EPEL (the
run-time library `libargon2` is in the EL base system). So on EL the package
belongs in EPEL, which is where it is meant to go.
Fedora 45 already ships OpenSSL 4 (`libcrypto.so.4`); the package builds
and passes the tests with it.

### 7.3 openSUSE (`packaging/distro/opensuse/`)

A spec of its own rather than the Fedora one with conditionals, because the
conventions differ in ways that matter for review: the shared library
package is named after the soname (`libsqlite3mc0`, Shared Library Policy),
`%ldconfig_scriptlets`, the SUSE spec header, `Group:` tags, and the
changelog in `sqlite3mc.changes`. OBS builds it as is (`osc build`); by
hand:

```sh
cp SQLite3MultipleCiphers-2.8.0.tar.gz ~/rpmbuild/SOURCES/
zypper install $(rpmspec -q --buildrequires packaging/distro/opensuse/sqlite3mc.spec)
rpmbuild -ba packaging/distro/opensuse/sqlite3mc.spec
```

Packages: `sqlite3mc` (shell), `libsqlite3mc0`, `sqlite3mc-devel`. Backend:
`system`. The spec requires `libopenssl-devel` by name, not
`pkgconfig(libcrypto)`: openSUSE's `libressl-devel` provides the latter as
well (with version 4.x), and zypper picked it in the test, which the
OpenSSL backend cannot use (the build now stops at configure time with a
clear message in that case, see section 10).

### 7.4 Arch Linux (`packaging/distro/arch/PKGBUILD`)

```sh
cd packaging/distro/arch && makepkg -s && namcap PKGBUILD *.pkg.tar.zst
```

One package (Arch does not split libraries, headers and tools), with
`depends=(glibc openssl argon2 readline)`, `provides=(libsqlite3mc.so)`
(Arch's soname provides), `CMAKE_BUILD_TYPE=None` (Arch's flags from
`makepkg.conf`), `check()` with `ctest --label-exclude flaky`, licences in
`/usr/share/licenses/sqlite3mc/`. Backend: `system`.

### 7.5 Alpine Linux (`packaging/distro/alpine/APKBUILD`)

```sh
cd packaging/distro/alpine && abuild checksum && abuild -r
apkbuild-lint APKBUILD
```

Subpackages `sqlite3mc` (shell), `sqlite3mc-libs`, `sqlite3mc-dev`,
`sqlite3mc-doc` (man page, licences). Ninja (`samurai`) and `MinSizeRel` as
in aports; `!check` skips building the test programs. Backend: `system`
(OpenSSL 3 and `argon2-dev` are in main). Needs the musl fix of this branch
(section 10): with GCC 15 the build failed on `memset_explicit()` before.

### 7.6 Gentoo (`packaging/distro/gentoo/dev-db/sqlite3mc/`)

```sh
cp -r packaging/distro/gentoo/dev-db /var/db/repos/<overlay>/
cd /var/db/repos/<overlay>/dev-db/sqlite3mc && ebuild sqlite3mc-2.8.0.ebuild manifest
FEATURES=test emerge -1 dev-db/sqlite3mc && pkgcheck scan
```

EAPI 8, `inherit cmake`, `SLOT="0/0"` (the sub-slot is the soname, so that
reverse dependencies are rebuilt when it changes). USE flags choose exactly
one crypto library (`REQUIRED_USE="^^ ( gcrypt nettle openssl sodium )"`):
`+openssl` is the `system` preset (OpenSSL and `app-crypt/argon2`; the
recommended one: constant-time AES, the fastest), `gcrypt` (everything from
libgcrypt, Argon2 included), `nettle` and `sodium` (with libargon2 for
Argon2, because libsodium's Argon2 has one lane only). `readline` or
`libedit` for the shell (`?? ( libedit readline )`), and `test`
(`RESTRICT="!test? ( test )"`, `src_test` with `--label-exclude flaky`).
`LICENSE="MIT CC0-1.0 public-domain sodium? ( BSD BSD-2 )"`: with
`sodium`, more bundled code (AES, SHA-2, ...) is compiled in.
`metadata.xml` describes the flags and the upstream.

### 7.7 Nix (`packaging/distro/nix/`)

`package.nix` is in nixpkgs style (`callPackage`; in nixpkgs it would be
`pkgs/by-name/sq/sqlite3mc/package.nix`): `fetchFromGitHub` of the tag,
outputs `out`, `dev`, `man`, the options of section 3, `doCheck` (not when
cross-compiling) with `ctest --label-exclude flaky`, and `openssl` and
`libargon2` in `propagatedBuildInputs` because `sqlite3mc.pc` requires them
(see 7.8). `meta` has the licences, `mainProgram` and `pkgConfigModules`.

```sh
nix-build packaging/distro/nix                          # the GitHub tag
nix-build packaging/distro/nix --arg src ./SQLite3MultipleCiphers-2.8.0.tar.gz
nix-build packaging/distro/nix/smoketest.nix            # program built with pkg-config, next to nixpkgs' sqlite
```

The hash is that of the *unpacked* tag (`fetchFromGitHub`), which only Nix
computes: `bump-version.py` empties it, and the first `nix-build` (or
`nix-prefetch-github utelle SQLite3MultipleCiphers --rev v<version>`) prints
the new one.

### 7.8 Void Linux (`packaging/distro/void/`)

Copy `srcpkgs/sqlite3mc` and the `sqlite3mc-devel` symlink into
void-packages, add the line of `shlibs.add` to `common/shlibs`, then

```sh
./xbps-src -Q pkg sqlite3mc        # -Q runs the tests
xlint srcpkgs/sqlite3mc/template
```

`build_style=cmake`; `sqlite3mc` has the library, shell, manual page and
licence, `sqlite3mc-devel` the headers, `.pc`, CMake files and the `.so`
link, and depends on `openssl-devel` and `libargon2-devel`: `sqlite3mc.pc`
has `Requires.private: libcrypto libargon2`, which pkg-config needs even for
shared linking (the same reason as the Debian `-dev` dependencies). A
`do_check` of its own runs `ctest --label-exclude flaky` (the cmake build
style runs `ninja test`, which takes no ctest options).

### 7.9 Homebrew (`packaging/distro/homebrew/sqlite3mc.rb`), written only

A formula for macOS and Linux: CMake with the options of section 3 against
`openssl@3`, `argon2` and `readline`, and a `test do` block that compiles a
program with `pkgconf --cflags --libs sqlite3mc`, creates an encrypted
database and checks that a wrong key fails. **Not built or audited**: there
is no Mac here, and the Linux `homebrew/brew` image was not run (see
section 9). `brew install --build-from-source ./sqlite3mc.rb` and
`brew audit --strict --new sqlite3mc` are the commands to try it.

### 7.10 FreeBSD (`packaging/distro/freebsd/`, port `databases/sqlite3mc`)

```sh
cp -r packaging/distro/freebsd /usr/ports/databases/sqlite3mc
cd /usr/ports/databases/sqlite3mc
make makesum && make package && make test
portlint -AC && portclippy Makefile
```

`USES=cmake pathfix pkgconfig`, `USE_GITHUB` (`utelle/SQLite3MultipleCiphers`,
`DISTVERSIONPREFIX=v`), `USE_LDCONFIG`. It installs `bin/sqlite3mc`,
`include/sqlite3mc/`, `lib/libsqlite3mc.so.0` (soname `libsqlite3mc.so.0`),
`libdata/pkgconfig/sqlite3mc.pc` (moved there by `pathfix`),
`lib/cmake/sqlite3mc/` and `share/man/man1/sqlite3mc.1.gz`; it coexists with
`databases/sqlite3`.

Options:

* `CRYPTO` (single choice): `OPENSSL` (default) is the `system` preset: the
  OpenSSL of `USES=ssl` (base, or ports OpenSSL with
  `DEFAULT_VERSIONS+=ssl=openssl...`; `ssl=libressl` works as well, LibreSSL
  3.5 or later, tested with 4.3.5) plus
  `security/libargon2`. The base OpenSSL is what FreeBSD keeps patched
  through security advisories, and it has constant-time AES; no bundled
  copy of a library in ports is compiled. `BUNDLED`, `GCRYPT`, `NETTLE`,
  `SODIUM` select the other backends (`docs/external-crypto.md`).
  FreeBSD 14's base OpenSSL 3.0 has no `.pc` file; CMake finds it with
  `FindOpenSSL` (`OPENSSL_ROOT_DIR` is passed).
* `LIBEDIT` (default on): command line editing with `devel/libedit`, as
  `databases/sqlite3` does.

`do-test` reconfigures with `SQLITE3MC_BUILD_TESTS=ON` and runs
`ctest --label-exclude flaky` (the framework's own test target cannot pass
arguments to ctest; the tests are only built for `make test`).

### 7.11 OpenBSD (`packaging/distro/openbsd/`, port `databases/sqlite3mc`)

```sh
cp -r packaging/distro/openbsd /usr/ports/mystuff/databases/sqlite3mc
cd /usr/ports/mystuff/databases/sqlite3mc
make makesum && make test package install
make port-lib-depends-check && /usr/ports/infrastructure/bin/portcheck
```

`MODULES=devel/cmake`, `DIST_TUPLE = github utelle SQLite3MultipleCiphers v${V} .`,
`SHARED_LIBS = sqlite3mc 0.0` (OpenBSD sets its own library version, so the
file is `libsqlite3mc.so.0.0` and the PLIST line
`@lib lib/libsqlite3mc.so.${LIBsqlite3mc_VERSION}`). It installs
`include/sqlite3mc/`, `lib/pkgconfig/sqlite3mc.pc`, `lib/cmake/sqlite3mc/`,
`bin/sqlite3mc`, `man/man1/sqlite3mc.1`; nothing clashes with the sqlite3
port.

Backend: the `system` preset with the base **LibreSSL**. LibreSSL has the
OpenSSL 1.1 interface, not OpenSSL 3's, and the OpenSSL backend did not
build with it (CMake rejected its `libcrypto.pc` version 2.0.0, and
`crypto_openssl.c` needs `openssl/core_names.h`, `EVP_*_fetch`, `EVP_MAC`,
providers). This branch adds a LibreSSL branch to `crypto_openssl.c`
(LibreSSL 3.5 or later; section 10), so the port uses the base LibreSSL for
AES, ChaCha20, Poly1305, SHA, HMAC/PBKDF2, MD5 and random numbers
(`RAND_bytes`, which is `arc4random`), `security/argon2` for Argon2
(LibreSSL has none), and bundled code only for Ascon, AEGIS and RC4. The
shell uses the base readline. `do-test` runs `ctest --label-exclude flaky`.

At a release: bump `V`, `make makesum`, `make update-plist`. OpenBSD bumps
the `SHARED_LIBS` minor when symbols are added (every SQLite update adds
some, as in the sqlite3 port) and the major when symbols are removed.

### 7.12 NetBSD and pkgsrc (`packaging/distro/netbsd/`, package `databases/sqlite3mc`)

```sh
cp -r packaging/distro/netbsd /usr/pkgsrc/databases/sqlite3mc
cd /usr/pkgsrc/databases/sqlite3mc
make makesum && make && make test && make package
pkglint -Wall
```

`devel/cmake/build.mk`, `MASTER_SITES=${MASTER_SITE_GITHUB:=utelle/}`,
`GITHUB_TAG=v${PKGVERSION_NOREV}`. It installs `lib/libsqlite3mc.so.0.0.0`
(soname `.so.0`), `include/sqlite3mc/`, `lib/pkgconfig/sqlite3mc.pc` (with
the run path added by `PKGCONFIG_OVERRIDE`), `lib/cmake/sqlite3mc/`,
`bin/sqlite3mc`, `man/man1/sqlite3mc.1`; it coexists with
`databases/sqlite3` and the base system's `sqlite3`.

Backend: `system`, the builtin OpenSSL (3.5 on NetBSD 11) and
`security/argon2` (OpenSSL's own Argon2 needs 3.2; NetBSD 10 has 3.0, and
other pkgsrc platforms may be older too, so libargon2 keeps the result the
same everywhere). Line editing through `mk/readline.buildlink3.mk` (the
builtin libedit). `buildlink3.mk` adds `include/sqlite3mc` to the include
path of dependent packages. `do-test` runs `ctest --label-exclude flaky`.

At a release: bump `DISTNAME`, `make makesum`, check the PLIST
(`make print-PLIST`), and raise `BUILDLINK_ABI_DEPENDS` in `buildlink3.mk` if
the soname changes.

## 8. Release checklist

What to change in `packaging/distro/` at each release, after the version
in `CMakeLists.txt` and `configure.ac` (which `scripts/update_build_files.py`
already updates) and after the tag `v<version>` exists:

1. **Run the bump script** with GitHub's archive of the tag:

   ```sh
   curl -LO https://github.com/utelle/SQLite3MultipleCiphers/archive/refs/tags/v2.8.1.tar.gz
   packaging/distro/bump-version.py 2.8.1 --tarball v2.8.1.tar.gz   # --dry-run first if wanted
   ```

   It changes, for every platform: the version, the package release
   (reset to 1, or 0/r0 where that is the convention), the version of the
   bundled SQLite in the Fedora and openSUSE `Provides:` (read from
   `src/sqlite3.h`), a new changelog entry (Debian `changelog`, Fedora
   `%changelog`, openSUSE `.changes`), the Gentoo ebuild's file name, and
   all checksums in each platform's format (Arch `sha256sums`, Alpine
   `sha512sums`, Gentoo `Manifest`, Void `checksum`, Nix `hash`, Homebrew
   `sha256`, FreeBSD/OpenBSD/NetBSD `distinfo`). Without `--tarball` it
   changes only the versions.

2. **By hand, when it applies:**

   | Change in the release | What to update |
   |---|---|
   | new exported functions (e.g. a new SQLite version) | `debian/libsqlite3mc0.symbols`: add them with the new version (the build prints them as a `dpkg-gensymbols` diff; nothing else fails) |
   | an incompatible ABI change (section 4) | `SQLITE3MC_SOVERSION` in `CMakeLists.txt` and `-version-info` in `Makefile.am`; Debian: rename `libsqlite3mc0` → `libsqlite3mc1` in `control`, the `.install`, `.symbols` and `.lintian-overrides` file names; openSUSE `%define sover`; Gentoo sub-slot `SLOT="0/1"`; OpenBSD `SHARED_LIBS` major; FreeBSD/NetBSD/Arch/Alpine/Void: the plist/soname entries |
   | a new version of the bundled Ascon or AEGIS code | `Provides: bundled(ascon-c) = ...` in both specs |
   | new or changed third-party code or licences | `debian/copyright`, the `License:` fields (all platforms), `licenses/`, `LICENSE.spdx` |
   | new installed files (headers, programs) | the file lists: Debian `.install`, spec `%files`, BSD `pkg-plist`/`PLIST` |
   | new build dependencies | every platform's dependency list |

3. **Build and test** at least Debian testing and Fedora with the scripts of
   the review artifacts (`distro-packaging/scripts/deb.sh`, `rpm.sh`), or
   the platform tools directly (section 7). Lintian, rpmlint and namcap
   must stay clean.

4. Tell the platform packagers (the Debian, Fedora, ... maintainers once
   the packages exist) that the reference files are updated.

A tarball cannot contain its own checksum, so the checksums in the tree
always belong to the commit that set them, made after the tag. On this
branch they are those of a tarball of the branch (made by the test scripts)
and are placeholders until the first release that contains
`packaging/distro/`.

## 9. Test matrix

All runs used the tarball of this branch (GitHub tag-archive layout, made
by `scripts/mktarball.sh`), the platform's official image, and the
packaging files exactly as committed (only the checksums were redone for
the local tarball). The final Linux runs were made after the last change
to the build system. Logs and re-run scripts:
`~/sqlite3mc-review/review-artifacts/distro-packaging/{logs,scripts}/`.

"Tests" = the package's own check step (`ctest --label-exclude flaky`,
16 tests); "smoke" = `smoketest.sh` after installing the package, with the
system `sqlite3` (and its `-dev` package where it exists) installed too.

| Platform | Crypto libraries | Built | Lint | Tests | Installed next to system sqlite3, smoke test |
|---|---|---|---|---|---|
| Debian testing (forky) | OpenSSL 3.6, libargon2 | yes | lintian 2.144 `--pedantic -I -E`: only the overridden tags | 16/16; autopkgtest 2/2 | yes (sqlite3 3.54.1) |
| Debian 13 (trixie) | OpenSSL 3.5, libargon2 | yes | lintian: 2 W from the older lintian (`newer-standards-version`, `recommended-field Priority`) that newer lintian requires the other way | 16/16; autopkgtest 2/2 | yes (3.46.1) |
| Ubuntu 26.04 LTS | OpenSSL 3.5, libargon2 | yes | lintian: only `bad-distribution-in-changes-file unstable` (an Ubuntu upload names its series) | 16/16; autopkgtest 2/2 | yes |
| Fedora 45 | OpenSSL 4.0, libargon2 | yes | rpmlint 2.9: 0 E, 0 W (spec and packages) | 16/16 | yes (sqlite, -libs, -devel 3.54.1) |
| AlmaLinux 10 + EPEL | OpenSSL 3.5, libargon2 (EPEL) | yes | rpmlint 2.8: 0 E, 0 W | 16/16 | yes (3.46.1) |
| AlmaLinux 9 + EPEL, CRB | OpenSSL 3.5, libargon2 20171227 (EPEL) | yes | rpmlint 1.11: only W that predate Fedora's SPDX switch and the not yet existing v2.8.0 URL | 16/16 | yes (3.34.1) |
| openSUSE Tumbleweed | OpenSSL 3.5, libargon2 | yes | rpmlint 2.10: 0 E, 0 W | 16/16 | yes (3.54.1). Tested with the tree after the PIE and link commits; the final re-run failed before building because download.opensuse.org served incomplete repository metadata (`appdata.xml.gz` not found), and it overwrote the earlier logs |
| openSUSE Leap 16.1 | OpenSSL 3.5, libargon2 | yes | rpmlint 2.7: 0 E, 0 W | 16/16 | yes |
| Arch Linux | OpenSSL 4.1, argon2 | yes (with LTO) | namcap: PKGBUILD clean; package only I:; the `-debug` package has namcap's usual symlink E | 16/16 | yes (sqlite 3.54.1) |
| Alpine 3.24 (musl, GCC 15) | OpenSSL 3.5, argon2 | yes | apkbuild-lint clean, `abuild validate` OK | 16/16 | yes (sqlite 3.53.4) |
| openSUSE Tumbleweed, `libressl-devel` 4.4.1 (build tree, not packaged) | LibreSSL, libargon2 | yes (CMake and autoconf) | – | 16/16, cryptotest 74/0 | – |
| FreeBSD 15.1 (KVM, ports) | base OpenSSL 3.5.9 + libargon2; also ports LibreSSL 4.3.5, ports openssl40, NETTLE | yes (all four) | portlint -AC, portclippy, portfmt clean; check-plist, stage-qa clean | 16/16 for each | yes (sqlite3 3.54.1); smoke OK with base OpenSSL and LibreSSL |
| OpenBSD 8.0 (KVM, ports) | base LibreSSL 4.4.0 + argon2 | yes | portcheck, port-lib-depends-check clean | 16/16; databases exchanged with a bundled build 36/36 | yes (sqlite3 port 3.53.2) |
| NetBSD 11.1 (KVM, pkgsrc-2026Q3) | base OpenSSL 3.5.7 + argon2 | yes | pkglint -Wall clean | 16/16 | yes (pkgsrc sqlite3 3.53.4 and base 3.45.1) |
| Gentoo (stage3 amd64, GCC 16) | USE=openssl: OpenSSL + argon2; also gcrypt, nettle, sodium | yes (4 variants) | pkgcheck: only DeadUrl (the v2.8.0 tag does not exist yet) | 16/16 each (openssl re-run on the final tree) | yes (dev-db/sqlite 3.53.4) |
| Nix (nixos/nix) | OpenSSL 3.5.9, libargon2 | yes (out, dev, man) | nixfmt, statix, deadnix clean | 16/16 | yes, `smoketest.nix` next to nixpkgs sqlite 3.54.0 |
| Void (void-glibc, `xbps-src -Q`) | OpenSSL, libargon2 | yes (+ -devel) | xlint clean | 16/16 | yes (sqlite 3.54.1) |
| Homebrew | – | **no** (written only) | – | – | – |

Fresh installs: the packages of Debian testing, Fedora 45 and Alpine were
also installed into a new container with only them, the system `sqlite3`,
a compiler and pkgconf (no build dependencies), and the smoke test passed
there. This found that Debian's `libsqlite3mc-dev` must depend on
`libssl-dev` and `libargon2-dev` (fixed); Fedora, openSUSE and Alpine
generate those dependencies from the `.pc` file.

Also checked on the way: autoconf (`--with-crypto=system`) builds without a
C++ compiler on Debian 13 and makes the same `libsqlite3mc.so.0`; it works
on OpenBSD with LibreSSL; the CMake package (`find_package(sqlite3mc)`)
works for a consumer; `threadtest` (not run by the packages) passed 10 of
10 runs on FreeBSD.

## 10. Changes to the build system

Each change is a separate commit with the reasons in its message. All are
opt-in or invisible for existing users of the build systems, except the
soname, which only adds a symlink and a `DT_SONAME`.

| Commit | Change | Why |
|---|---|---|
| Build with a C compiler only | `project(... LANGUAGES C)`; `configure.ac`: `AC_PROG_CC`/`AC_LANG(C)` instead of `AC_PROG_CXX`/`AC_LANG(C++)` | Both builds required a C++ compiler although everything is C, and failed in minimal build roots (found by task 2). |
| memory_secure.c: explicit_bzero() on musl | a branch for Linux without glibc, before the C23 one | Alpine (GCC 15, C23 by default) failed: `memset_explicit()` is not in musl. Belongs to the area of task 2's findings; fixed here because Alpine needs it. |
| Soname `libsqlite3mc.so.0` in the CMake build | `SQLITE3MC_SOVERSION`, `VERSION`/`SOVERSION` properties; explicit `-version-info 0:0:0` in `Makefile.am` | Section 4. CMake now makes the same files as libtool always did. |
| CMake: shell name, line editing, manual page | `SQLITE3MC_SHELL_NAME` (default unchanged: `sqlite3mc_shell`), `SQLITE3MC_SHELL_LINE_EDITING` (none/readline/editline), `docs/sqlite3mc.1.in` installed as `man1/<shell>.1` | Packages install the shell as `sqlite3mc`; command line editing as in the autoconf build; distributions require a manual page for each program. |
| CMake: SQLITE3MC_BUILD_TESTS | builds the CI test programs, registers them and the SQL scripts with CTest; `cmake/Sqlite3mcRunTest.cmake` runs each in a fresh directory; label `flaky` for `threadtest` | Section 6: the packages' check steps run `ctest`. |
| OpenSSL backend: support LibreSSL | a LibreSSL branch in `src/crypto_openssl.c` (LibreSSL 3.5+: `EVP_*Init_ex`, static `EVP_aes_*()` objects, `CRYPTO_poly1305_*`, `HMAC_CTX`, `EVP_rc4()`); CMake and configure detect LibreSSL (`LIBRESSL_VERSION_NUMBER`), count its version as 0 (no Argon2), reject other libcrypto < 3.0 | OpenBSD has only LibreSSL; openSUSE's `libressl-devel` and FreeBSD's `ssl=libressl` satisfy `libcrypto >= 3.0` and the build failed in `crypto_openssl.c`. Task 2's area. |
| CMake: PIE for the shell and the tests | `POSITION_INDEPENDENT_CODE` + `check_pie_supported()` | openSUSE's GCC does not default to PIE (rpmlint: `position-independent-executable-suggested`). |
| CMake: link the crypto libraries by name | `-l` names and non-default `-L` from pkg-config instead of the paths CMake resolves | `libargon2.pc` lists `-lrt -ldl`, which CMake resolved to glibc's static `librt.a`/`libdl.a` stubs in every Linux build. Task 2's area. |
| autoconf: libdl only where needed | `AC_SEARCH_LIBS([dlopen], [dl])` → `DL_LIBS` in `Makefile.am` | The autoconf build failed on OpenBSD (no libdl). Older than this branch. |

Checked and **not** changed:

* `GNUInstallDirs` was already used for every install path (`bin`, `lib`
  incl. multiarch `lib/x86_64-linux-gnu`, `include`, now also `man`).
* Headers were already installed in `include/sqlite3mc/`, and
  `sqlite3mc.pc` (from the external-crypto branch) has
  `Cflags: -I${includedir}/sqlite3mc`, so nothing clashes with SQLite.
* System zlib and ICU: CMake uses `find_package(ZLIB)` and `find_package(ICU)`
  when the corresponding options are on; `miniz.c` is compiled only with
  `SQLITE3MC_USE_MINIZ=ON`. Nothing bundles zlib or ICU.
* Exported symbols: only the `SQLITE_API` functions (plus one, open
  question 4); no internal or bundled-library symbols leak, so there is no
  need for `-fvisibility=hidden` or a version script for that purpose.
* The CMake build type: the project sets no optimisation flags of its own
  and honours `CFLAGS`/`LDFLAGS`, as distributions need.


## 11. Adding a `sqlite3mc-run` package later

Task 4 (branch `auto-encrypt-wrapper`, not merged here) adds a wrapper
`sqlite3mc-run` and a drop-in build of the library under the name
`libsqlite3.so.0`, which makes unmodified programs use sqlite3mc. The
packaging is laid out so that this becomes one more binary package, without
changing the existing ones:

* **The drop-in library must not go into the default library path.** It
  would have the same file name and soname as the system SQLite
  (`libsqlite3-0`, `sqlite-libs`, ...) and replace it for every program.
  It belongs in a private directory, e.g. `${libdir}/sqlite3mc-run/libsqlite3.so.0`,
  which only the wrapper puts in front of the search path. The CMake build
  should install it there as its own install component (e.g. option
  `SQLITE3MC_BUILD_RUN`, `install(... COMPONENT run)`), so that the
  packages can pick the files.
* Debian: a new `Package: sqlite3mc-run` stanza in `debian/control`
  (`Multi-Arch: foreign`, `Depends: ${shlibs:Depends}`), a
  `sqlite3mc-run.install` with `usr/bin/sqlite3mc-run` and
  `usr/lib/${DEB_HOST_MULTIARCH}/sqlite3mc-run/`. A library in a private
  directory gets no shlibs/symbols entry and no ldconfig trigger
  automatically; `dh_shlibdeps` needs `-l` for it only if the wrapper
  links to it.
* Fedora/openSUSE: `%package run` (`Requires: %{name}-libs`), and
  `%global __provides_exclude_from ^%{_libdir}/sqlite3mc-run/.*$`, so that the
  package does **not** advertise `libsqlite3.so.0()(64bit)` to the
  dependency resolver (otherwise rpm could pick it to satisfy SQLite
  dependencies of other packages).
* Arch: turn the PKGBUILD into a split package (`pkgname=(sqlite3mc sqlite3mc-run)`,
  `package_sqlite3mc-run()`), or a separate PKGBUILD.
* Alpine: add `$pkgname-run` to `subpackages` with a `run()` function that
  moves the files (`amove`); abuild's shared-library scanner must not turn
  the private `libsqlite3.so.0` into a `so:` provide: set
  `somask="libsqlite3.so.0"` for the subpackage.
* Gentoo: a `run` USE flag; Nix: a separate output `run`; Void: a
  `sqlite3mc-run` subpackage with `shlib_provides` cleared; the BSD ports:
  an option `RUN` that adds the files to the plist, and on FreeBSD/NetBSD the
  private directory needs no ldconfig hint.
* The tests: `test/hooktest.c`, the test of the two hooks in the library,
  is in CTest already (combined branch). The wrapper's own tests
  (`sqlite3mc-run/test/`) would be added with a new label, so the packages'
  `ctest --label-exclude flaky` runs them too.


## 12. Open questions

Confirmed facts are marked as such; the rest are suggestions or questions.

1. **`threadtest`** fails intermittently (pre-existing on `main`; see
   section 6). The packages exclude it with the CTest label `flaky`. Its
   cause should be found: if it is a race in the library rather than in the
   test, the packages ship it. When it is fixed, drop the label.
2. **Soname 0.** The policy of section 4 assumes that the C API of sqlite3mc
   has stayed backwards compatible since the library was first built with
   autoconf as `libsqlite3mc.so.0`. If an earlier release broke the ABI (for
   example a changed `sqlite3mc_*` signature or cipher descriptor layout in
   2.0), that is history, but the maintainer should confirm that 0 is the
   right starting point and that he agrees to the bump rules.
3. **Both SQLite libraries in one process.** `libsqlite3mc.so.0` exports the
   `sqlite3_*` functions under the same names as `libsqlite3.so.0`, without
   symbol versions. A program that links to sqlite3mc and also loads a
   library that links to the system SQLite (directly or through, for
   example, a Python or GDAL module) gets one of the two for each function,
   depending on the load order, and internal calls of either library can
   bind to the other one. SQLCipher has the same property and the
   distributions accept it, but it can corrupt databases in such mixed
   processes. Options: a linker version script that gives all exported
   symbols a version node (e.g. `SQLITE3MC_0`), so that programs linked to
   sqlite3mc bind to its symbols; and `-Wl,-Bsymbolic-functions`, so that
   the library's internal calls stay inside it. Both are compatible changes
   (no soname bump) but need testing on all platforms; not done here.
4. **`RegisterExtensionFunctions`** (from `extensionfunctions.c`) is exported
   without a `sqlite3` prefix (confirmed with `nm -D`; listed in the Debian
   `symbols` file). It could clash with another library's symbol of the
   same name; if it is not part of the API, it should not be exported
   (`SQLITE_PRIVATE`), which is an ABI change, so better before
   distributions ship the library.
5. **Licences.** `LICENSE.spdx` declares only MIT, and `licenses/` lacks some
   texts that the source contains: Botan's BSD-2-Clause for `aes_vpaes.c`
   (only an excerpt in the file header), the SQLite blessing,
   `extensionfunctions.c` (which states no licence at all; Debian lists it
   as public domain per its publication on sqlite.org/contrib, but ftpmasters
   may ask), and the tools of the source tree (autotools, autosetup,
   `wxwin.m4`). The Debian `copyright` file lists all of them. A complete
   `LICENSE.spdx` (one `FileName`/`LicenseConcluded` per third-party
   directory) would make every packager's work easier.
6. **`signpath-logo.svg`** is a third-party logo (SignPath GmbH) without a
   licence statement in the source. Debian's ftpmasters may require it to be
   removed from the orig tarball (a `+ds` repack) unless its terms are
   stated. Moving it out of the source tree (or adding its terms) avoids
   that.
7. **The fileio extension in the library.** `SQLITE_ENABLE_FILEIO` (default
   ON) builds `readfile()`, `writefile()` and `lsdir` into the shared library
   and registers them for every connection. The system SQLite libraries of
   the distributions do not have them (only the `sqlite3` shell has); confirmed:
   a program linked to `libsqlite3mc` can `SELECT readfile('/etc/hostname')`. An
   application with an SQL injection then also gives file system access
   (`writefile()` is marked `SQLITE_DIRECTONLY`, so not from triggers or
   views). The packages keep the project's default so that behaviour is the
   same everywhere; the maintainer may want to make it OFF for the library
   (the shell has its own copy).
8. **The autoconf build** differs from the CMake one: it builds with
   `SESSION`/`PREUPDATE_HOOK`/`DESERIALIZE` (CMake: SESSION off by default),
   does not install the shell, and `Makefile.am` has a typo
   (`-DSQLIT3MC_USE_MINIZ=1` in the no-zlib branch, so it never takes
   effect). The packages use CMake. Should the two be aligned, or autoconf be
   documented as secondary?
9. **Signed release tarballs.** The packages download GitHub's tag archives,
   which are not signed (lintian: `debian-watch-does-not-check-openpgp-signature`,
   overridden). The release workflow already attests the binary artifacts;
   attaching a signed source tarball (and its `.asc`) to each release would
   let `debian/watch` and the BSD ports verify the source.
10. **Who keeps `packaging/distro/` current.** The files are only useful if
    they are updated at each release (section 8) and keep building. A CI job
    that builds the Debian and Fedora packages in containers (the review
    artifacts have scripts) would catch breakage early.
11. **FIPS mode** (from `docs/external-crypto.md`): with OpenSSL in FIPS mode
    (RHEL/Fedora with `fips=1`), `sqlite3_initialize()` is expected to fail
    because the self-test of MD5 (and RC4 if from OpenSSL) fails. For the
    RHEL/EPEL package this matters: either document it, or disable only the
    affected cipher schemes at initialisation.
12. **Excluding `threadtest` without ctest options.** Some frameworks run a
    plain `ctest` or `ninja test` and cannot pass `--label-exclude flaky`
    (FreeBSD's `cmake:testing`, Void's cmake build style); those packages
    have their own test step. A CMake option that leaves the flaky test out
    (e.g. `SQLITE3MC_TEST_FLAKY=OFF`) would let them use the framework's
    default; not added, since fixing `threadtest` is the better way.
13. **Homebrew** is written but neither built nor audited (no Mac here, and
    the Linux image was not run). Someone with a Mac should run
    `brew install --build-from-source` and `brew audit --strict --new`
    before it is offered to homebrew-core.
