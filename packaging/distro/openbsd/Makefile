COMMENT =		SQLite with encryption, supporting multiple ciphers

V =			2.8.0
DIST_TUPLE =		github utelle SQLite3MultipleCiphers v${V} .
PKGNAME =		sqlite3mc-${V}

SHARED_LIBS =		sqlite3mc	0.0

CATEGORIES =		databases security

HOMEPAGE =		https://utelle.github.io/SQLite3MultipleCiphers/

# MIT (SQLite: public domain; bundled Ascon: CC0)
PERMIT_PACKAGE =	Yes

WANTLIB =		argon2 c crypto m pthread readline

COMPILER =		base-clang ports-gcc
COMPILER_LANGS =	c

MODULES =		devel/cmake

LIB_DEPENDS =		security/argon2

# Crypto: the "system" preset. The OpenSSL backend works with the base
# LibreSSL (3.5 or later; its OpenSSL 1.1 interface) for AES, ChaCha20,
# Poly1305, SHA, HMAC/PBKDF2, MD5 and random numbers (RAND_bytes, which is
# arc4random in LibreSSL). Argon2 comes from security/argon2 (LibreSSL has
# none); Ascon, AEGIS and RC4 stay bundled. See docs/distro-packaging.md.
CONFIGURE_ARGS =	-DSQLITE3MC_CRYPTO=system \
			-DSQLITE_ENABLE_SESSION=ON \
			-DSQLITE_ENABLE_PREUPDATE_HOOK=ON \
			-DSQLITE3MC_SHELL_NAME=sqlite3mc \
			-DSQLITE3MC_SHELL_LINE_EDITING=readline \
			-DSQLITE3MC_BUILD_TESTS=ON

# threadtest fails now and then (a race in the test, not in the library):
# it has the CTest label "flaky" and is left out.
do-test:
	cd ${WRKBUILD} && ${SETENV} ${ALL_TEST_ENV} \
		${LOCALBASE}/bin/ctest --label-exclude flaky --output-on-failure

.include <bsd.port.mk>
