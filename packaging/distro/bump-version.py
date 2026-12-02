#!/usr/bin/env python3
"""Update the distribution packaging in packaging/distro/ for a new release.

Usage (from the top of the source tree, after the release tag exists):

    packaging/distro/bump-version.py 2.8.1 --tarball SQLite3MultipleCiphers-2.8.1.tar.gz

    --tarball   GitHub's archive of the tag v<version>
                (https://github.com/utelle/SQLite3MultipleCiphers/archive/refs/tags/v<version>.tar.gz);
                without it, only the versions are changed and the checksums
                are left for the packager (each platform's tool can redo them).
    --date      the date of the changelog entries (default: today, UTC)
    --dry-run   show what would change

It sets the version, resets the package release numbers, sets the version of
the bundled SQLite (from src/sqlite3.h) where the packages declare it, adds
changelog entries, renames the Gentoo ebuild, and, with --tarball, writes the
checksums in each platform's format. See docs/distro-packaging.md, section 8,
for what is left to do by hand.
"""

import argparse
import base64
import datetime
import hashlib
import os
import re
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
DISTRO = TOP / "packaging" / "distro"
MAINTAINER = "Ulrich Telle <github@telle-online.de>"


def sqlite_version():
    text = (TOP / "src" / "sqlite3.h").read_text(encoding="utf-8")
    return re.search(r'#define SQLITE_VERSION\s+"([0-9.]+)"', text).group(1)


class Editor:
    def __init__(self, dry_run):
        self.dry_run = dry_run
        self.changed = []

    def sub(self, path, pattern, repl, count=1, flags=re.M, required=True):
        """Replace pattern in the file; fail if it is required and absent."""
        if not path.exists():
            if required:
                sys.exit(f"missing file: {path}")
            return
        text = path.read_text(encoding="utf-8")
        new, n = re.subn(pattern, repl, text, count=count, flags=flags)
        if n == 0 and required:
            sys.exit(f"{path.relative_to(TOP)}: no match for {pattern!r}")
        self.write(path, text, new)

    def write(self, path, old, new):
        if new != old:
            if path.relative_to(TOP) not in self.changed:
                self.changed.append(path.relative_to(TOP))
            if not self.dry_run:
                path.write_text(new, encoding="utf-8")

    def prepend(self, path, entry):
        text = path.read_text(encoding="utf-8")
        self.write(path, text, entry + text)


def digests(tarball):
    data = tarball.read_bytes()
    return {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha256_b64": base64.b64encode(hashlib.sha256(data).digest()).decode(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "blake2b": hashlib.blake2b(data).hexdigest(),
        "blake2s": hashlib.blake2s(data).hexdigest(),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("version")
    ap.add_argument("--tarball", type=Path)
    ap.add_argument("--date", help="YYYY-MM-DD")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    v = args.version
    if not re.fullmatch(r"\d+\.\d+\.\d+", v):
        sys.exit("version must be X.Y.Z")
    when = (datetime.datetime.strptime(args.date, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
            if args.date else datetime.datetime.now(datetime.timezone.utc))
    sv = sqlite_version()
    d = digests(args.tarball) if args.tarball else None
    e = Editor(args.dry_run)

    # --- Debian: a new changelog entry (the Debian maintainer may prefer dch)
    ch = DISTRO / "debian" / "changelog"
    if not ch.read_text(encoding="utf-8").startswith(f"sqlite3mc ({v}-"):
        e.prepend(ch, f"sqlite3mc ({v}-1) unstable; urgency=medium\n\n"
                      f"  * New upstream release {v}.\n\n"
                      f" -- {MAINTAINER}  {when.strftime('%a, %d %b %Y %H:%M:%S +0000')}\n\n")

    # --- Fedora / EPEL and openSUSE specs
    for spec, release in ((DISTRO / "fedora" / "sqlite3mc.spec", "1%{?dist}"),
                          (DISTRO / "opensuse" / "sqlite3mc.spec", "0")):
        e.sub(spec, r"^(Version:\s+)\S+", rf"\g<1>{v}")
        e.sub(spec, r"^(Release:\s+)\S+", rf"\g<1>{release}")
        e.sub(spec, r"(Provides:\s+bundled\(sqlite\) = )\S+", rf"\g<1>{sv}")
    fspec = DISTRO / "fedora" / "sqlite3mc.spec"
    if f"- {v}-1\n" not in fspec.read_text(encoding="utf-8"):
        e.sub(fspec, r"^%changelog\n",
              f"%changelog\n* {when.strftime('%a %b %d %Y')} {MAINTAINER} - {v}-1\n"
              f"- Update to {v}\n\n")
    changes = DISTRO / "opensuse" / "sqlite3mc.changes"
    if f"version {v}" not in changes.read_text(encoding="utf-8"):
        e.prepend(changes, "-" * 67 + "\n"
                  f"{when.strftime('%a %b %e %H:%M:%S UTC %Y')} - {MAINTAINER}\n\n"
                  f"- Update to version {v}\n\n")

    # --- Arch
    pkgb = DISTRO / "arch" / "PKGBUILD"
    e.sub(pkgb, r"^pkgver=\S+", f"pkgver={v}")
    e.sub(pkgb, r"^pkgrel=\S+", "pkgrel=1")
    if d:
        e.sub(pkgb, r"^sha256sums=\('[^']*'\)", f"sha256sums=('{d['sha256']}')")

    # --- Alpine
    apkb = DISTRO / "alpine" / "APKBUILD"
    e.sub(apkb, r"^pkgver=\S+", f"pkgver={v}")
    e.sub(apkb, r"^pkgrel=\S+", "pkgrel=0")
    if d:
        e.sub(apkb, r'^sha512sums="\n\S+  sqlite3mc-\S+\.tar\.gz\n"',
              f'sha512sums="\n{d["sha512"]}  sqlite3mc-{v}.tar.gz\n"')

    # --- FreeBSD port
    fmk = DISTRO / "freebsd" / "Makefile"
    e.sub(fmk, r"^(DISTVERSION=\s+)\S+", rf"\g<1>{v}")
    e.sub(fmk, r"^PORTREVISION=.*\n", "", required=False)
    if d:
        name = f"utelle-SQLite3MultipleCiphers-v{v}_GH0.tar.gz"
        fdi = DISTRO / "freebsd" / "distinfo"
        e.write(fdi, fdi.read_text(encoding="utf-8"),
                f"TIMESTAMP = {int(when.timestamp())}\n"
                f"SHA256 ({name}) = {d['sha256']}\n"
                f"SIZE ({name}) = {d['size']}\n")

    # --- OpenBSD port
    omk = DISTRO / "openbsd" / "Makefile"
    e.sub(omk, r"^(V =\s+)\S+", rf"\g<1>{v}")
    e.sub(omk, r"^REVISION\s*=.*\n", "", required=False)
    if d:
        name = f"utelle-SQLite3MultipleCiphers-v{v}.tar.gz"
        odi = DISTRO / "openbsd" / "distinfo"
        e.write(odi, odi.read_text(encoding="utf-8"),
                f"SHA256 ({name}) = {d['sha256_b64']}\n"
                f"SIZE ({name}) = {d['size']}\n")

    # --- NetBSD / pkgsrc
    nmk = DISTRO / "netbsd" / "Makefile"
    e.sub(nmk, r"^(DISTNAME=\s+SQLite3MultipleCiphers-)\S+", rf"\g<1>{v}")
    e.sub(nmk, r"^PKGREVISION=.*\n", "", required=False)
    if d:
        name = f"SQLite3MultipleCiphers-{v}.tar.gz"
        ndi = DISTRO / "netbsd" / "distinfo"
        e.write(ndi, ndi.read_text(encoding="utf-8"),
                "$NetBSD$\n\n"
                f"BLAKE2s ({name}) = {d['blake2s']}\n"
                f"SHA512 ({name}) = {d['sha512']}\n"
                f"Size ({name}) = {d['size']} bytes\n")

    # --- Gentoo: the ebuild's file name carries the version
    gdir = DISTRO / "gentoo" / "dev-db" / "sqlite3mc"
    old = sorted(gdir.glob("sqlite3mc-*.ebuild"))[-1]
    new = gdir / f"sqlite3mc-{v}.ebuild"
    if old != new:
        e.changed.append(old.relative_to(TOP))
        if not args.dry_run:
            old.rename(new)
    if d:
        man = gdir / "Manifest"
        e.write(man, man.read_text(encoding="utf-8"),
                f"DIST sqlite3mc-{v}.tar.gz {d['size']} BLAKE2B {d['blake2b']} SHA512 {d['sha512']}\n")

    # --- Void
    tmpl = DISTRO / "void" / "srcpkgs" / "sqlite3mc" / "template"
    e.sub(tmpl, r"^version=\S+", f"version={v}")
    e.sub(tmpl, r"^revision=\S+", "revision=1")
    if d:
        e.sub(tmpl, r"^checksum=\S+", f"checksum={d['sha256']}")
    e.sub(DISTRO / "void" / "shlibs.add", r"sqlite3mc-\S+_\d+", f"sqlite3mc-{v}_1")

    # --- Nix: the hash is that of the unpacked tag (fetchFromGitHub), which
    # only nix computes; it is set to the empty hash, so that the first
    # nix-build prints the right one (or use nix-prefetch-github)
    nix = DISTRO / "nix" / "package.nix"
    if f'version = "{v}"' not in nix.read_text(encoding="utf-8"):
        e.sub(nix, r'(version = ")[^"]+(")', rf"\g<1>{v}\2")
        e.sub(nix, r'(hash = ")[^"]+(")', r"\g<1>\2")

    # --- Homebrew
    rb = DISTRO / "homebrew" / "sqlite3mc.rb"
    e.sub(rb, r"(/tags/v)[0-9.]+(\.tar\.gz)", rf"\g<1>{v}\2")
    if d:
        e.sub(rb, r'(sha256 ")[0-9a-f]+(")', rf"\g<1>{d['sha256']}\2")

    if not e.changed:
        print("nothing to change")
    for p in e.changed:
        print(("would change " if args.dry_run else "changed ") + str(p))
    if not d:
        print("no --tarball: the checksums were not changed")
    if any("nix" in str(p) for p in e.changed):
        print("nix/package.nix: hash emptied; nix-build prints the new one "
              "(or: nix-prefetch-github utelle SQLite3MultipleCiphers --rev v" + v + ")")


if __name__ == "__main__":
    main()
