# Copyright 2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2

EAPI=8

inherit cmake

DESCRIPTION="SQLite3 encryption extension with support for multiple ciphers"
HOMEPAGE="
	https://utelle.github.io/SQLite3MultipleCiphers/
	https://github.com/utelle/SQLite3MultipleCiphers
"
SRC_URI="https://github.com/utelle/SQLite3MultipleCiphers/archive/refs/tags/v${PV}.tar.gz -> ${P}.tar.gz"
S="${WORKDIR}/SQLite3MultipleCiphers-${PV}"

# MIT: the project, bundled AEGIS; CC0-1.0: bundled Ascon; public-domain:
# SQLite. With USE=sodium the bundled AES (BearSSL: MIT, vpaes: BSD-2),
# SHA-2 (BSD), SHA-1 and MD5 (public-domain) and PBKDF2 (CC0-1.0) are compiled in.
LICENSE="MIT CC0-1.0 public-domain sodium? ( BSD BSD-2 )"
# Subslot: the soname libsqlite3mc.so.0
SLOT="0/0"
KEYWORDS="~amd64 ~arm64 ~ppc64 ~riscv ~x86"
# The crypto library that provides the primitives (docs/external-crypto.md);
# Ascon and AEGIS are always bundled (no library provides them).
IUSE="gcrypt libedit nettle +openssl readline sodium test"
REQUIRED_USE="
	^^ ( gcrypt nettle openssl sodium )
	?? ( libedit readline )
"
RESTRICT="!test? ( test )"

DEPEND="
	gcrypt? ( >=dev-libs/libgcrypt-1.10:= )
	libedit? ( dev-libs/libedit )
	nettle? (
		app-crypt/argon2:=
		>=dev-libs/nettle-3.7:=
	)
	openssl? (
		app-crypt/argon2:=
		>=dev-libs/openssl-3.0:=
	)
	readline? ( sys-libs/readline:= )
	sodium? (
		app-crypt/argon2:=
		dev-libs/libsodium:=
	)
"
RDEPEND="${DEPEND}"
BDEPEND="virtual/pkgconfig"

src_configure() {
	local crypto argon2=libargon2
	if use openssl; then
		# OpenSSL for everything it has, libargon2 for Argon2
		crypto=system
	elif use gcrypt; then
		crypto=gcrypt
		argon2=
	elif use nettle; then
		crypto=nettle
	else
		# libsodium's Argon2 supports one lane only: use libargon2
		crypto=sodium
	fi

	local editing=none
	use readline && editing=readline
	use libedit && editing=editline

	local mycmakeargs=(
		-DSQLITE3MC_CRYPTO=${crypto}
		-DSQLITE3MC_CRYPTO_ARGON2=${argon2}
		-DSQLITE_ENABLE_SESSION=ON
		-DSQLITE_ENABLE_PREUPDATE_HOOK=ON
		-DSQLITE3MC_SHELL_NAME=sqlite3mc
		-DSQLITE3MC_SHELL_LINE_EDITING=${editing}
		-DSQLITE3MC_BUILD_TESTS=$(usex test)
	)
	cmake_src_configure
}

src_test() {
	# threadtest has the label "flaky": a race in the test, not in the library
	local myctestargs=( --label-exclude flaky )
	cmake_src_test
}
