dnl Process this script with autoconf to create configure for sqlite3mc library
dnl
dnl Copyright (C) 2019-2026 Ulrich Telle <github@telle-online.de>
dnl
dnl This file is covered by the same licence as the entire SQLite3 Multiple Ciphers package.

AC_INIT([sqlite3mc], [2.8.0], [github@telle-online.de])

dnl This is the version tested with, might work with earlier ones.
AC_PREREQ([2.69])

AC_CONFIG_SRCDIR([src/sqlite3.h])
AC_CONFIG_AUX_DIR([admin/build-aux])
AC_CONFIG_MACRO_DIR([admin/m4])

AM_INIT_AUTOMAKE([1.11 foreign subdir-objects])
AM_MAINTAINER_MODE([enable])
AM_SILENT_RULES([yes])

LT_INIT()

dnl All sources are C. (Before, configure required a C++ compiler and ran its
dnl checks in C++ mode, so it failed on systems without one.)
AC_PROG_CC
AC_LANG(C)

dnl dlopen() is in libdl on Linux (glibc before 2.34) and Solaris, in libc on
dnl the BSDs and macOS, where there is no libdl to link with.
DL_LIBS=
mc_save_LIBS=$LIBS
AC_SEARCH_LIBS([dlopen], [dl], [test "x$ac_cv_search_dlopen" = "xnone required" || DL_LIBS=$ac_cv_search_dlopen])
LIBS=$mc_save_LIBS
AC_SUBST([DL_LIBS])

AC_ARG_ENABLE(sqlite-debug,
    [  --enable-sqlite-debug  Enable SQLite Debug assertions
                         This is a debugging feature
                         which should usually not be enabled],
    [
      AC_DEFINE([SQLITE_DEBUG])
    ])

dnl Options for deselecting ciphers

dnl Cipher wxSQLite3 AES-128-CBC

AC_ARG_WITH([aes128cbc],
    [AS_HELP_STRING([--without-aes128cbc],
        [Disable support for AES 128 Bit CBC Encryption])],
    [],
    [with_aes128cbc=yes])

AS_IF([test "x$with_aes128cbc" = xno],
    [AC_DEFINE([HAVE_CIPHER_AES_128_CBC], [0], [Define if you have AES 128 Bit CBC disabled])])

dnl Cipher wxSQLite3 AES-256-CBC

AC_ARG_WITH([aes256cbc],
    [AS_HELP_STRING([--without-aes256cbc],
        [Disable support for AES 256 Bit CBC Encryption])],
    [],
    [with_aes256cbc=yes])

AS_IF([test "x$with_aes256cbc" = xno],
    [AC_DEFINE([HAVE_CIPHER_AES_256_CBC], [0], [Define if you have AES 256 Bit CBC disabled])])

dnl Cipher ChaCha20-Poly1305 / sqleet

AC_ARG_WITH([chacha20],
    [AS_HELP_STRING([--without-chacha20],
        [Disable support for ChaCha20-Poly1305 Encryption])],
    [],
    [with_chacha20=yes])

AS_IF([test "x$with_chacha20" = xno],
    [AC_DEFINE([HAVE_CIPHER_CHACHA20], [0], [Define if you have ChaCha20-Poly1305 disabled])])

dnl Cipher SQLCipher

AC_ARG_WITH([sqlcipher],
    [AS_HELP_STRING([--without-sqlcipher],
        [Disable support for SQLCipher Encryption])],
    [],
    [with_sqlcipher=yes])

AS_IF([test "x$with_sqlcipher" = xno],
    [AC_DEFINE([HAVE_CIPHER_SQLCIPHER], [0], [Define if you have SQLCipher disabled])])

dnl Cipher System.Data.SQLite RC4

AC_ARG_WITH([rc4],
    [AS_HELP_STRING([--without-rc4],
        [Disable support for System.Data.SQLite RC4 Encryption])],
    [],
    [with_rc4=yes])

AS_IF([test "x$with_rc4" = xno],
    [AC_DEFINE([HAVE_CIPHER_RC4], [0], [Define if you have System.Data.SQLite RC4  disabled])])

dnl Cipher Ascon128

AC_ARG_WITH([ascon128],
    [AS_HELP_STRING([--without-ascon128],
        [Disable support for Ascon-128 Encryption])],
    [],
    [with_ascon128=yes])

AS_IF([test "x$with_ascon128" = xno],
    [AC_DEFINE([HAVE_CIPHER_ASCON128], [0], [Define if you have Ascon-128  disabled])])

dnl Cipher Aegis

AC_ARG_WITH([aegis],
    [AS_HELP_STRING([--without-aegis],
        [Disable support for AEGIS Encryption])],
    [],
    [with_aegis=yes])

AS_IF([test "x$with_aegis" = xno],
    [AC_DEFINE([HAVE_CIPHER_AEGIS], [0], [Define if you have AEGIS disabled])])

dnl Cipher Aes256Gcm

AC_ARG_WITH([aes256gcm],
    [AS_HELP_STRING([--without-aes256gcm],
        [Disable support for AES-256-GCM Encryption])],
    [],
    [with_aes256gcm=yes])

AS_IF([test "x$with_aes256gcm" = xno],
    [AC_DEFINE([HAVE_CIPHER_AES256GCM], [0], [Define if you have AES-256-GCM disabled])])

dnl Take all random values directly from the operating system

AC_ARG_ENABLE([os-rng],
    [AS_HELP_STRING([--enable-os-rng],
        [Take all random values directly from the operating system])],
    [],
    [enable_os_rng=no])

AS_IF([test "x$enable_os_rng" = xyes],
    [AC_DEFINE([SQLITE3MC_USE_OS_RNG], [1], [Define to take all random values directly from the operating system])])
AM_CONDITIONAL([USE_OS_RNG], [test "x$enable_os_rng" = xyes])

dnl Crypto libraries of the system instead of the bundled code
dnl (see docs/external-crypto.md and src/crypto_backend.h)

AC_ARG_WITH([crypto],
    [AS_HELP_STRING([--with-crypto=LIB],
        [Crypto library for all primitives: bundled (default), system (OpenSSL and libargon2; for distributions),
         openssl, sodium, nettle or gcrypt. Primitives that LIB does not provide stay bundled.])],
    [], [with_crypto=bundled])

m4_foreach_w([MC_PRIM], [aes chacha20 poly1305 sha md5 rc4 argon2 rng],
  [AC_ARG_WITH([crypto-]MC_PRIM,
    [AS_HELP_STRING([--with-crypto-]MC_PRIM[=LIB], [Implementation of ]MC_PRIM[ (overrides --with-crypto)])],
    [], [with_crypto_]MC_PRIM[=])])

dnl Libraries that provide each primitive (the same table as in src/crypto_backend.h)
mc_support_aes="bundled openssl nettle gcrypt"
mc_support_chacha20="bundled openssl sodium nettle gcrypt"
mc_support_poly1305="bundled openssl sodium gcrypt"
mc_support_sha="bundled openssl nettle gcrypt"
mc_support_md5="bundled openssl nettle gcrypt"
mc_support_rc4="bundled openssl nettle gcrypt"
mc_support_argon2="bundled libargon2 openssl sodium gcrypt"
mc_support_rng="bundled os openssl sodium gcrypt"

AS_CASE([$with_crypto],
  [bundled|openssl|sodium|nettle|gcrypt], [mc_base=$with_crypto],
  [system|yes], [mc_base=openssl],
  [no], [mc_base=bundled],
  [AC_MSG_ERROR([--with-crypto=$with_crypto: use bundled, system, openssl, sodium, nettle or gcrypt])])

mc_used_libs=""
mc_summary=""
for mc_prim in aes chacha20 poly1305 sha md5 rc4 argon2 rng; do
  eval "mc_support=\$mc_support_$mc_prim"
  eval "mc_req=\$with_crypto_$mc_prim"
  if test "x$mc_req" = x; then
    dnl Default: the base library if it provides the primitive (exceptions as in crypto_backend.h)
    mc_req=bundled
    for mc_lib in $mc_support; do
      test "x$mc_lib" = "x$mc_base" && mc_req=$mc_base
    done
    test "x$mc_prim" = xrc4 && test "x$mc_base" = xopenssl && mc_req=bundled
    test "x$mc_prim" = xrng && test "x$mc_base" = xnettle && mc_req=os
    test "x$mc_prim" = xargon2 && test "x$with_crypto" = xsystem && mc_req=libargon2
    eval "mc_explicit_$mc_prim=no"
  else
    eval "mc_explicit_$mc_prim=yes"
  fi
  mc_ok=no
  for mc_lib in $mc_support; do
    test "x$mc_lib" = "x$mc_req" && mc_ok=yes
  done
  test "x$mc_ok" = xyes || AC_MSG_ERROR([--with-crypto-$mc_prim=$mc_req: $mc_prim can come from: $mc_support])
  eval "mc_impl_$mc_prim=$mc_req"
  AS_CASE([$mc_req], [bundled|os], [],
    [AS_CASE([" $mc_used_libs "], [*" $mc_req "*], [], [mc_used_libs="$mc_used_libs $mc_req"])])
done

dnl Find the libraries with pkg-config (OpenSSL also without: the FreeBSD base system has no .pc file)
CRYPTO_CFLAGS=""
CRYPTO_LIBS=""
SQLITE3MC_PC_REQUIRES_PRIVATE=""
SQLITE3MC_PC_LIBS_PRIVATE=""
AS_IF([test "x$mc_used_libs" != x], [PKG_PROG_PKG_CONFIG])
for mc_lib in $mc_used_libs; do
  AS_CASE([$mc_lib],
    [openssl],   [mc_module="libcrypto >= 3.0"],
    [sodium],    [mc_module="libsodium >= 1.0.18"],
    [nettle],    [mc_module="nettle >= 3.7"],
    [gcrypt],    [mc_module="libgcrypt >= 1.10"],
    [libargon2], [mc_module="libargon2"])
  mc_modname=`echo "$mc_module" | sed 's/ .*//'`
  AC_MSG_CHECKING([for $mc_module])
  if test "x$PKG_CONFIG" != x && $PKG_CONFIG --exists "$mc_module"; then
    AC_MSG_RESULT([yes])
    CRYPTO_CFLAGS="$CRYPTO_CFLAGS `$PKG_CONFIG --cflags $mc_modname`"
    CRYPTO_LIBS="$CRYPTO_LIBS `$PKG_CONFIG --libs $mc_modname`"
    SQLITE3MC_PC_REQUIRES_PRIVATE="$SQLITE3MC_PC_REQUIRES_PRIVATE $mc_modname"
    test "x$mc_lib" = xopenssl && mc_openssl_version=`$PKG_CONFIG --modversion libcrypto`
  elif test "x$mc_lib" = xopenssl; then
    AC_MSG_RESULT([no, trying -lcrypto])
    dnl LibreSSL (OpenBSD) has the OpenSSL 1.1 interface: no EVP_CIPHER_fetch
    AC_CHECK_DECL([LIBRESSL_VERSION_NUMBER], [mc_libressl=yes], [mc_libressl=no],
      [[#include <openssl/opensslv.h>]])
    AS_IF([test "x$mc_libressl" = xyes],
      [AC_CHECK_LIB([crypto], [EVP_EncryptInit_ex], [mc_have_crypto=yes], [mc_have_crypto=no])],
      [AC_CHECK_LIB([crypto], [EVP_CIPHER_fetch], [mc_have_crypto=yes], [mc_have_crypto=no])])
    AS_IF([test "x$mc_have_crypto" = xyes],
      [CRYPTO_LIBS="$CRYPTO_LIBS -lcrypto"; SQLITE3MC_PC_LIBS_PRIVATE="$SQLITE3MC_PC_LIBS_PRIVATE -lcrypto"],
      [AC_MSG_ERROR([OpenSSL 3 or LibreSSL (libcrypto) not found])])
    AS_IF([test "x$mc_libressl" = xno],
      [AC_CHECK_DECL([OSSL_KDF_PARAM_ARGON2_LANES], [mc_openssl_version=3.2], [mc_openssl_version=3.0],
        [[#include <openssl/core_names.h>]])])
  else
    AC_MSG_RESULT([no])
    AC_MSG_ERROR([crypto library $mc_module not found (install its development package and pkg-config)])
  fi
  dnl LibreSSL also installs libcrypto.pc (versions 2.x to 4.x). The backend
  dnl supports its OpenSSL 1.1 interface separately (LibreSSL 3.5 or later);
  dnl it has no Argon2, so its version counts as 0 for the Argon2 test below.
  if test "x$mc_lib" = xopenssl; then
    mc_save_CPPFLAGS="$CPPFLAGS"
    CPPFLAGS="$CPPFLAGS $CRYPTO_CFLAGS"
    AC_CHECK_DECL([LIBRESSL_VERSION_NUMBER], [mc_openssl_version=0], [],
      [[#include <openssl/opensslv.h>]])
    CPPFLAGS="$mc_save_CPPFLAGS"
  fi
done

dnl Argon2 is in OpenSSL from version 3.2 on
if test "x$mc_impl_argon2" = xopenssl; then
  AS_VERSION_COMPARE([$mc_openssl_version], [3.2], [
    AS_IF([test "x$mc_explicit_argon2" = xyes],
      [AC_MSG_ERROR([--with-crypto-argon2=openssl requires OpenSSL 3.2 or later])])
    AC_MSG_NOTICE([OpenSSL $mc_openssl_version has no Argon2: Argon2 stays bundled (or use --with-crypto-argon2=libargon2)])
    mc_impl_argon2=bundled], [], [])
fi

for mc_prim in aes chacha20 poly1305 sha md5 rc4 argon2 rng; do
  eval "mc_impl=\$mc_impl_$mc_prim"
  mc_PRIM=`echo $mc_prim | tr a-z A-Z`
  mc_IMPL=`echo $mc_impl | tr a-z A-Z`
  AC_DEFINE_UNQUOTED([SQLITE3MC_CRYPTO_$mc_PRIM], [SQLITE3MC_CRYPTO_LIB_$mc_IMPL])
  mc_summary="$mc_summary $mc_prim=$mc_impl"
done
AC_MSG_NOTICE([sqlite3mc crypto:$mc_summary (Ascon and AEGIS: bundled)])

dnl The bundled argon2.h must not hide the one of libargon2
ARGON2_BUNDLED_CFLAGS=""
AS_IF([test "x$mc_impl_argon2" = xbundled], [ARGON2_BUNDLED_CFLAGS='-I$(top_srcdir)/src/argon2/include'])

dnl Without the leading blanks of the loops above
SQLITE3MC_PC_REQUIRES_PRIVATE=`echo $SQLITE3MC_PC_REQUIRES_PRIVATE`
SQLITE3MC_PC_LIBS_PRIVATE=`echo $SQLITE3MC_PC_LIBS_PRIVATE`

AC_SUBST([CRYPTO_CFLAGS])
AC_SUBST([CRYPTO_LIBS])
AC_SUBST([ARGON2_BUNDLED_CFLAGS])
AC_SUBST([SQLITE3MC_PC_REQUIRES_PRIVATE])
AC_SUBST([SQLITE3MC_PC_LIBS_PRIVATE])

dnl Enable cipher codec

AC_ARG_ENABLE(codec,
    [  --enable-codec[=<codec type>] Specify the codec type:
                              aes128: AES 128 Bit CBC Encryption
                              aes256: AES 256 Bit CBC Encryption
                              chacha20 [default]: ChaCha20-Poly1305 Encryption
                              sqlcipher: SQLCipher Encryption
                              rc4: System.Data.SQLite RC4 Encryption
                              ascon128: Ascon-128 Encryption
                              aegis: AEGIS Encryption
                              aes256gcm: AES-256-GCM Encryption],
      [if   test "x$enableval" = "xaes128" && test "x$with_aes128cbc" = xyes ; then
        codec_type=CODEC_TYPE_AES128
      elif test "x$enableval" = "xaes256" && test "x$with_aes256cbc" = xyes ; then
        codec_type=CODEC_TYPE_AES256
      elif test "x$enableval" = "xchacha20" && test "x$with_chacha20" = xyes ; then
        codec_type=CODEC_TYPE_CHACHA20
      elif test "x$enableval" = "xsqlcipher" && test "x$with_sqlcipher" = xyes ; then
        codec_type=CODEC_TYPE_SQLCIPHER
      elif test "x$enableval" = "xrc4" && test "x$with_rc4" = xyes ; then
        codec_type=CODEC_TYPE_RC4
      elif test "x$enableval" = "xascon128" && test "x$with_ascon128" = xyes ; then
        codec_type=CODEC_TYPE_ASCON128
      elif test "x$enableval" = "xaegis" && test "x$with_aegis" = xyes ; then
        codec_type=CODEC_TYPE_AEGIS
      elif test "x$enableval" = "xaes256gcm" && test "x$with_aes256gcm" = xyes ; then
        codec_type=CODEC_TYPE_AES256GCM
      else
        echo
        echo "Error!"
        echo "Unknown or Unsupported codec type"
        exit -1
     fi
     AC_DEFINE_UNQUOTED([CODEC_TYPE], [$codec_type])
    ])

AS_IF([test "x$with_aes128cbc" = xno &&
       test "x$with_aes256cbc" = xno &&
       test "x$with_chacha20" = xno &&
       test "x$with_sqlcipher" = xno &&
       test "x$with_rc4" = xno &&
       test "x$with_ascon128" = xno &&
       test "x$with_aegis" = xno &&
       test "x$with_aes256gcm" = xno],
       [AC_DEFINE([SQLITE_HAS_CODEC], [0], [All ciphers disabled so encryption is disabled])])

dnl --- Editing/History for SQLite3MC shell ---

AC_ARG_WITH([readline],
  [AS_HELP_STRING([--with-readline],
     [Command line editing via GNU readline @<:@default=check@:>@])],
  [with_readline=$withval], [with_readline=check])

AC_ARG_WITH([editline],
  [AS_HELP_STRING([--with-editline],
     [Command line editing via editline/libedit instead of readline @<:@default=no@:>@])],
  [with_editline=$withval], [with_editline=no])

SHELL_CFLAGS=""
SHELL_LIBS=""
have_editline_lib=no
have_readline_lib=no

dnl --- Check editline first, if explicitly requested ---
AS_IF([test "x$with_editline" != "xno"], [
  AC_CHECK_HEADER([editline/readline.h], [have_editline_header=yes], [have_editline_header=no])
  AS_IF([test "x$have_editline_header" = "xyes"], [
    AC_CHECK_LIB([edit], [readline], [have_editline_lib=yes], [have_editline_lib=no])
  ])
  AS_IF([test "x$have_editline_lib" != "xyes" && test "x$with_editline" = "xyes"], [
    AC_MSG_ERROR([editline (libedit) angefordert, aber nicht gefunden])
  ])
])

AS_IF([test "x$have_editline_lib" = "xyes"], [
  SHELL_CFLAGS="-DHAVE_EDITLINE=1"
  SHELL_LIBS="-ledit"
], [test "x$with_readline" != "xno"], [
  AC_CHECK_HEADER([readline/readline.h], [have_readline_header=yes], [have_readline_header=no])
  AS_IF([test "x$have_readline_header" = "xyes"], [
    dnl -lncurses als Fallback für ältere readline-Builds ohne eigene tgetent()
    AC_CHECK_LIB([readline], [readline], [have_readline_lib=yes], [have_readline_lib=no], [-lncurses])
  ])
  AS_IF([test "x$have_readline_lib" = "xyes"], [
    SHELL_CFLAGS="-DHAVE_READLINE=1"
    SHELL_LIBS="-lreadline -lncurses"
  ], [test "x$with_readline" = "xyes"], [
    AC_MSG_ERROR([readline angefordert, aber nicht gefunden])
  ])
])

AC_SUBST([SHELL_CFLAGS])
AC_SUBST([SHELL_LIBS])

dnl Check for zlib
haveZLib=false
AC_CHECK_HEADERS(zlib.h, [
  AC_SEARCH_LIBS(deflate, z, [haveZLib=true], [haveZLib=false])
], [haveZLib=false])

AC_CANONICAL_HOST
hostX86=false
hostARM=false
AS_CASE([$host_cpu],
  [i?86], [hostX86=true],
  [x86_64], [hostX86=true],
  [arm*|aarch64*], [hostARM=true]
)
AM_CONDITIONAL([HOST_X86], [test x$hostX86 = xtrue])
AM_CONDITIONAL([HOST_ARM], [test x$hostARM = xtrue])
AM_CONDITIONAL([HAVE_ZLIB], [test x$haveZLib = xtrue])

dnl Detect the target system

build_linux=no
build_windows=no
build_mac=no

case "${host_os}" in
    linux*)
        build_linux=yes
        ;;
    cygwin*|mingw*)
        build_windows=yes
        ;;
    darwin*)
        build_mac=yes
        ;;
    *)
        dnl Other Unix systems (the BSDs, Solaris, ...) are built like Linux
        ;;
esac

if [test "$build_windows" = "yes"]; then
    AC_CHECK_TOOL([WINDRES], [windres], no)
fi

dnl Pass the conditionals to automake
AM_CONDITIONAL([HOST_LINUX], [test "$build_linux" = "yes"])
AM_CONDITIONAL([HOST_WINDOWS], [test "$build_windows" = "yes"])
AM_CONDITIONAL([HOST_OSX], [test "$build_mac" = "yes"])

AC_SUBST(SQLITE3MC_LIBNAME, "sqlite3mc")
AC_SUBST( LIBDIR, "lib" )

AC_CONFIG_FILES([Makefile sqlite3mc.pc])
AC_OUTPUT
