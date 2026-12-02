PORTNAME=	sqlite3mc
DISTVERSIONPREFIX=	v
DISTVERSION=	2.8.0
CATEGORIES=	databases security

MAINTAINER=	github@telle-online.de
COMMENT=	SQLite3 with an encryption extension supporting multiple ciphers
WWW=		https://utelle.github.io/SQLite3MultipleCiphers/

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		cmake pathfix pkgconfig
USE_GITHUB=	yes
GH_ACCOUNT=	utelle
GH_PROJECT=	SQLite3MultipleCiphers
USE_LDCONFIG=	yes

# The distribution option set, see docs/distro-packaging.md of the upstream
# source: SESSION and PREUPDATE_HOOK as in databases/sqlite3, the shell
# installed as sqlite3mc (no conflict with sqlite3), soname libsqlite3mc.so.0.
CMAKE_ARGS=	-DSQLITE3MC_SHELL_NAME=sqlite3mc
CMAKE_ON=	SQLITE_ENABLE_PREUPDATE_HOOK SQLITE_ENABLE_SESSION

# CRYPTO: where the cryptographic primitives come from. OPENSSL (default) is
# the upstream "system" preset: OpenSSL (base, or ports with
# DEFAULT_VERSIONS+=ssl=...) for AES, ChaCha20, Poly1305, SHA, HMAC, PBKDF2,
# MD5 and random numbers, security/libargon2 for Argon2; only RC4, Ascon and
# AEGIS stay bundled. OPENSSL_ROOT_DIR is used only where libcrypto has no
# pkg-config file (base OpenSSL of FreeBSD 14).
OPTIONS_DEFINE=		LIBEDIT
OPTIONS_DEFAULT=	LIBEDIT OPENSSL
OPTIONS_SINGLE=		CRYPTO
OPTIONS_SINGLE_CRYPTO=	BUNDLED GCRYPT NETTLE OPENSSL SODIUM

BUNDLED_DESC=	Bundled code only (no crypto library)
CRYPTO_DESC=	Implementation of the cryptographic primitives
GCRYPT_DESC=	libgcrypt (Argon2 from libgcrypt)
LIBEDIT_DESC=	Command line editing in the shell (libedit)
NETTLE_DESC=	Nettle (Argon2, Poly1305 and RNG bundled/OS)
OPENSSL_DESC=	OpenSSL (base or ports) and libargon2
SODIUM_DESC=	libsodium (AES, SHA, MD5, RC4 bundled)

BUNDLED_CMAKE_ON=	-DSQLITE3MC_CRYPTO=bundled
GCRYPT_LIB_DEPENDS=	libgcrypt.so:security/libgcrypt
GCRYPT_CMAKE_ON=	-DSQLITE3MC_CRYPTO=gcrypt
LIBEDIT_USES=		libedit
LIBEDIT_CMAKE_ON=	-DSQLITE3MC_LINE_EDITING_INCLUDE_DIR=${LOCALBASE}/include \
			-DSQLITE3MC_LINE_EDITING_LIBRARY=${LOCALBASE}/lib/libedit.so \
			-DSQLITE3MC_SHELL_LINE_EDITING=editline
NETTLE_LIB_DEPENDS=	libnettle.so:security/nettle
NETTLE_CMAKE_ON=	-DSQLITE3MC_CRYPTO=nettle
OPENSSL_LIB_DEPENDS=	libargon2.so:security/libargon2
OPENSSL_USES=		ssl
OPENSSL_CMAKE_ON=	-DOPENSSL_ROOT_DIR=${OPENSSLBASE} \
			-DSQLITE3MC_CRYPTO=system
SODIUM_LIB_DEPENDS=	libsodium.so:security/libsodium
SODIUM_CMAKE_ON=	-DSQLITE3MC_CRYPTO=sodium

.include <bsd.port.pre.mk>

# The OpenSSL backend uses OpenSSL 3 interfaces (EVP_CIPHER_fetch, EVP_MAC),
# which LibreSSL does not have; with DEFAULT_VERSIONS+=ssl=libressl choose
# another CRYPTO option.
.if ${PORT_OPTIONS:MOPENSSL} && ${SSL_DEFAULT:Mlibressl*}
BROKEN=		the OPENSSL option requires OpenSSL 3.0 or later, not LibreSSL: choose another CRYPTO option
.endif

# The tests are built only for "make test" (they compile the amalgamation
# nine times). threadtest is excluded: it has the CTest label "flaky" (it
# fails now and then, a race in the test, not in the library). cmake.mk's
# own test target cannot pass arguments to ctest, hence do-test.
do-test:
	@cd ${BUILD_WRKSRC} && \
		${SETENVI} ${WRK_ENV} ${CONFIGURE_ENV} ${CMAKE_BIN} ${CMAKE_ARGS} \
			-DSQLITE3MC_BUILD_TESTS:BOOL=ON ${CMAKE_SOURCE_PATH} && \
		${SETENVI} ${WRK_ENV} ${MAKE_ENV} ${MAKE_CMD} ${MAKE_ARGS} ${ALL_TARGET} && \
		${SETENVI} ${WRK_ENV} ${TEST_ENV} ctest -j ${MAKE_JOBS_NUMBER} \
			--label-exclude flaky --output-on-failure

.include <bsd.port.post.mk>
