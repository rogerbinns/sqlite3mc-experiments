# Packaging SQLite3 Multiple Ciphers for Linux and BSD distributions

One directory per platform, each in the form that the platform's packagers
use, meant to be copied as is into the platform's packaging repository:

| Directory | Platform | What it is |
|---|---|---|
| `debian/` | Debian, Ubuntu and derivatives | the `debian/` directory: copy it to `debian/` of the unpacked upstream tarball |
| `fedora/` | Fedora, RHEL/CentOS Stream with EPEL, AlmaLinux, Rocky Linux | `sqlite3mc.spec` |
| `opensuse/` | openSUSE Tumbleweed and Leap | `sqlite3mc.spec` and `sqlite3mc.changes` |
| `arch/` | Arch Linux | `PKGBUILD` |
| `alpine/` | Alpine Linux | `APKBUILD` |
| `gentoo/` | Gentoo | `dev-db/sqlite3mc` ebuild and `metadata.xml` |
| `void/` | Void Linux | `srcpkgs/` template |
| `nix/` | Nix / NixOS | `package.nix` for nixpkgs |
| `homebrew/` | Homebrew (macOS and Linux) | formula |
| `freebsd/` | FreeBSD | port `databases/sqlite3mc` |
| `openbsd/` | OpenBSD | port `databases/sqlite3mc` |
| `netbsd/` | NetBSD (pkgsrc) | package `databases/sqlite3mc` |
| `smoketest/` | all | a test of an installed package: builds a program with `pkg-config sqlite3mc`, creates and reopens an encrypted database, and checks the coexistence with the `sqlite3` of the system |

All packages build with CMake and the same options, install the same files
under names that do not clash with SQLite's own packages (`libsqlite3mc.so.0`,
`include/sqlite3mc/`, `sqlite3mc.pc`, the shell `sqlite3mc` and its manual
page), take the cryptographic primitives from the system's libraries, and
run the project's tests.

How to build each package, which choices were made and why, the soname
policy, what remains bundled, and what to change at a new release (the
script `bump-version.py` here does most of it): see
[`docs/distro-packaging.md`](../../docs/distro-packaging.md).
