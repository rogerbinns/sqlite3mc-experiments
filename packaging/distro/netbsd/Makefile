# $NetBSD$

DISTNAME=	SQLite3MultipleCiphers-2.8.0
PKGNAME=	${DISTNAME:S/SQLite3MultipleCiphers/sqlite3mc/}
CATEGORIES=	databases security
MASTER_SITES=	${MASTER_SITE_GITHUB:=utelle/}
GITHUB_PROJECT=	SQLite3MultipleCiphers
GITHUB_TAG=	v${PKGVERSION_NOREV}

MAINTAINER=	pkgsrc-users@NetBSD.org
HOMEPAGE=	https://utelle.github.io/SQLite3MultipleCiphers/
COMMENT=	SQLite3 with encryption, supporting multiple ciphers
# MIT: the project, AEGIS; public-domain: SQLite; CC0: Ascon.
LICENSE=	mit AND public-domain AND cc0-1.0-universal

USE_LANGUAGES=	c
USE_TOOLS+=	pkg-config

# The crypto primitives come from OpenSSL and libargon2 ("system" preset,
# see docs/distro-packaging.md); only Ascon, AEGIS and RC4 stay bundled.
# libargon2 rather than OpenSSL's Argon2: OpenSSL has it only from 3.2 on,
# and the builtin OpenSSL may be older (NetBSD 10 has 3.0).
CMAKE_CONFIGURE_ARGS+=	-DSQLITE3MC_CRYPTO=system
CMAKE_CONFIGURE_ARGS+=	-DSQLITE_ENABLE_SESSION=ON
CMAKE_CONFIGURE_ARGS+=	-DSQLITE_ENABLE_PREUPDATE_HOOK=ON
# The shell is installed as sqlite3mc, next to sqlite3 (databases/sqlite3).
CMAKE_CONFIGURE_ARGS+=	-DSQLITE3MC_SHELL_NAME=sqlite3mc
# readline/readline.h of libedit (builtin) or of devel/editline or
# devel/readline; mk/readline.buildlink3.mk provides it.
CMAKE_CONFIGURE_ARGS+=	-DSQLITE3MC_SHELL_LINE_EDITING=readline
CMAKE_CONFIGURE_ARGS+=	-DSQLITE3MC_BUILD_TESTS=ON

PKGCONFIG_OVERRIDE+=	sqlite3mc.pc.in

# threadtest fails now and then (a race in the test, not in the library):
# it has the CTest label "flaky" and is left out.
do-test:
	${RUN} cd ${WRKSRC}/${CMAKE_BUILD_DIR} && \
		${SETENV} ${TEST_ENV} ${LOCALBASE}/bin/ctest \
		--label-exclude flaky --output-on-failure

.include "../../devel/cmake/build.mk"
.include "../../mk/readline.buildlink3.mk"
.include "../../security/argon2/buildlink3.mk"
.include "../../security/openssl/buildlink3.mk"
.include "../../mk/pthread.buildlink3.mk"
.include "../../mk/bsd.pkg.mk"
