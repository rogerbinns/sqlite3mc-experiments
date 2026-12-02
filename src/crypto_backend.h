/*
** Name:        crypto_backend.h
** Purpose:     Selection of the implementation ("backend") of each
**              cryptographic primitive: the bundled code or a crypto
**              library of the system
** Author:      Contribution to SQLite3 Multiple Ciphers (author to be set by the maintainer)
** Created:     2026-12-02
** License:     MIT
*/

/*
** Overview
** --------
**
** By default every cryptographic primitive is implemented by the code that is
** bundled with SQLite3 Multiple Ciphers (nothing changes for existing builds).
** Linux and BSD distributions do not accept embedded copies of libraries that
** they ship themselves, and they want security fixes to come from the system
** library. For them each primitive can instead be taken from a crypto library
** of the system. The primitives and the libraries that can provide them:
**
**   macro                      primitive(s)                     libraries
**   SQLITE3MC_CRYPTO_AES       AES-128/256 block cipher (ECB,    openssl nettle gcrypt
**                              CBC); used by the AES-CBC
**                              schemes, SQLCipher and, through
**                              aes_gcm.c, by AES-256-GCM-SIV
**                              and XAES-256-GCM
**   SQLITE3MC_CRYPTO_CHACHA20  ChaCha20 (RFC 8439 layout:        openssl sodium nettle gcrypt
**                              96-bit nonce, 32-bit counter)
**   SQLITE3MC_CRYPTO_POLY1305  Poly1305 one-time MAC             openssl sodium gcrypt
**   SQLITE3MC_CRYPTO_SHA       SHA-1, SHA-256, SHA-512, HMAC     openssl nettle gcrypt
**                              and PBKDF2 with these hashes
**   SQLITE3MC_CRYPTO_MD5       MD5 (legacy wxSQLite3 schemes)    openssl nettle gcrypt
**   SQLITE3MC_CRYPTO_RC4       RC4 (legacy System.Data.SQLite)   openssl nettle gcrypt
**   SQLITE3MC_CRYPTO_ARGON2    Argon2id                          libargon2 openssl(>= 3.2)
**                                                                sodium(lanes = 1 only)
**                                                                gcrypt(>= 1.10)
**   SQLITE3MC_CRYPTO_RNG       random numbers (key salts,        os openssl sodium gcrypt
**                              nonces)
**
** Each macro takes one of the SQLITE3MC_CRYPTO_LIB_* values below.
** PRAGMA mc_crypto_info shows the implementation of each primitive of a
** build. Ascon and AEGIS are always bundled: no common system library
** provides them (see docs/external-crypto.md).
**
** SQLITE3MC_CRYPTO selects the library for all primitives at once; each
** primitive that the library does not provide stays bundled. The
** per-primitive macros override it. Example (what the build systems do for
** "-DSQLITE3MC_CRYPTO=system" / "--with-crypto=system"):
**
**   -DSQLITE3MC_CRYPTO=SQLITE3MC_CRYPTO_LIB_OPENSSL
**   -DSQLITE3MC_CRYPTO_ARGON2=SQLITE3MC_CRYPTO_LIB_LIBARGON2
**
** The interface that a backend has to implement for each primitive is the one
** of the bundled code, so that the cipher schemes are not changed at all:
**
**   AES       the backend table of aes_core.c (entry "external"): the
**             functions sqlite3mcAesExt*() and the state size
**             SQLITE3MC_AES_EXT_STATE_SIZE, declared in aes_core.c
**   CHACHA20  chacha20_xor()
**   POLY1305  poly1305() (the constant-time tag comparison poly1305_tagcmp()
**             is always the bundled code of chacha20poly1305.c)
**   SHA       sha1_ctx, sha1_init/update/final(), sha256_ctx,
**             sha256_init/update/final(), sha256(), sha512(),
**             fastpbkdf2_hmac_sha1/sha256/sha512(), sqlcipher_hmac()
**   MD5       MD5_CTX, MD5_Init/Update/Final()
**   RC4       sqlite3mcRC4()
**   ARGON2    argon2id_hash_raw() with the return value ARGON2_OK on success
**             and the ARGON2_MIN/MAX_* limits of argon2.h
**   RNG       chacha20_rng()
**
** The functions of the bundled code that return void cannot report an error.
** An external library can fail (out of memory, an algorithm that is disabled
** by the system policy, such as MD5 in FIPS mode). The external backends
** therefore check all primitives once at initialization with known-answer
** tests (sqlite3mcCryptoInit(), called by sqlite3mc_initialize, which fails
** if a primitive does not work), and a later failure of a void function ends
** the process with abort(), as the bundled random number generator already
** does when the operating system does not deliver entropy. No function ever
** continues with an unencrypted or wrongly encrypted buffer.
*/

#ifndef SQLITE3MC_CRYPTO_BACKEND_H_
#define SQLITE3MC_CRYPTO_BACKEND_H_

/* Library identifiers */
#define SQLITE3MC_CRYPTO_LIB_BUNDLED   0
#define SQLITE3MC_CRYPTO_LIB_OPENSSL   1  /* OpenSSL 3.0 or later (libcrypto) */
#define SQLITE3MC_CRYPTO_LIB_SODIUM    2  /* libsodium 1.0.18 or later */
#define SQLITE3MC_CRYPTO_LIB_NETTLE    3  /* nettle 3.6 or later */
#define SQLITE3MC_CRYPTO_LIB_GCRYPT    4  /* libgcrypt 1.10 or later */
#define SQLITE3MC_CRYPTO_LIB_LIBARGON2 5  /* libargon2 (reference implementation), Argon2 only */
#define SQLITE3MC_CRYPTO_LIB_OS        6  /* operating system, random numbers only */

#ifndef SQLITE3MC_CRYPTO
#define SQLITE3MC_CRYPTO SQLITE3MC_CRYPTO_LIB_BUNDLED
#endif

#if SQLITE3MC_CRYPTO < SQLITE3MC_CRYPTO_LIB_BUNDLED || SQLITE3MC_CRYPTO > SQLITE3MC_CRYPTO_LIB_GCRYPT
#error "SQLITE3MC_CRYPTO must be one of SQLITE3MC_CRYPTO_LIB_BUNDLED, _OPENSSL, _SODIUM, _NETTLE or _GCRYPT"
#endif

/*
** OpenSSL provides Argon2 from version 3.2 on: the version is needed to
** choose the default, so the version header is included here
*/
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_OPENSSL || \
    (defined(SQLITE3MC_CRYPTO_ARGON2) && SQLITE3MC_CRYPTO_ARGON2 == SQLITE3MC_CRYPTO_LIB_OPENSSL)
#include <openssl/opensslv.h>
#endif

/*
** Defaults of the primitives: the library of SQLITE3MC_CRYPTO if it provides
** the primitive, the bundled code otherwise
*/

#ifndef SQLITE3MC_CRYPTO_AES
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_SODIUM
#define SQLITE3MC_CRYPTO_AES SQLITE3MC_CRYPTO_LIB_BUNDLED  /* libsodium has no AES-CBC/ECB */
#else
#define SQLITE3MC_CRYPTO_AES SQLITE3MC_CRYPTO
#endif
#endif

#ifndef SQLITE3MC_CRYPTO_CHACHA20
#define SQLITE3MC_CRYPTO_CHACHA20 SQLITE3MC_CRYPTO
#endif

#ifndef SQLITE3MC_CRYPTO_POLY1305
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_NETTLE
#define SQLITE3MC_CRYPTO_POLY1305 SQLITE3MC_CRYPTO_LIB_BUNDLED  /* nettle has no public raw Poly1305 */
#else
#define SQLITE3MC_CRYPTO_POLY1305 SQLITE3MC_CRYPTO
#endif
#endif

#ifndef SQLITE3MC_CRYPTO_SHA
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_SODIUM
#define SQLITE3MC_CRYPTO_SHA SQLITE3MC_CRYPTO_LIB_BUNDLED  /* libsodium has no SHA-1 and no PBKDF2 */
#else
#define SQLITE3MC_CRYPTO_SHA SQLITE3MC_CRYPTO
#endif
#endif

#ifndef SQLITE3MC_CRYPTO_MD5
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_SODIUM
#define SQLITE3MC_CRYPTO_MD5 SQLITE3MC_CRYPTO_LIB_BUNDLED
#else
#define SQLITE3MC_CRYPTO_MD5 SQLITE3MC_CRYPTO
#endif
#endif

#ifndef SQLITE3MC_CRYPTO_RC4
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_NETTLE || SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_GCRYPT
#define SQLITE3MC_CRYPTO_RC4 SQLITE3MC_CRYPTO
#else
/*
** libsodium has no RC4; OpenSSL 3 has it only in the "legacy" provider, which
** has to be installed and loaded: RC4 stays bundled unless explicitly requested
*/
#define SQLITE3MC_CRYPTO_RC4 SQLITE3MC_CRYPTO_LIB_BUNDLED
#endif
#endif

#ifndef SQLITE3MC_CRYPTO_ARGON2
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_SODIUM || SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_GCRYPT
#define SQLITE3MC_CRYPTO_ARGON2 SQLITE3MC_CRYPTO
#elif SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_OPENSSL && OPENSSL_VERSION_NUMBER >= 0x30200000L
#define SQLITE3MC_CRYPTO_ARGON2 SQLITE3MC_CRYPTO
#else
#define SQLITE3MC_CRYPTO_ARGON2 SQLITE3MC_CRYPTO_LIB_BUNDLED
#endif
#endif

#ifndef SQLITE3MC_CRYPTO_RNG
#if SQLITE3MC_CRYPTO == SQLITE3MC_CRYPTO_LIB_NETTLE
#define SQLITE3MC_CRYPTO_RNG SQLITE3MC_CRYPTO_LIB_OS  /* nettle has no system RNG of its own */
#else
#define SQLITE3MC_CRYPTO_RNG SQLITE3MC_CRYPTO
#endif
#endif

/*
** Check that each primitive is provided by the selected library
*/

#define MC_CRYPTO_IS(prim, lib) ((prim) == SQLITE3MC_CRYPTO_LIB_##lib)

#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, OPENSSL) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, NETTLE)  || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, GCRYPT))
#error "SQLITE3MC_CRYPTO_AES: supported are BUNDLED, OPENSSL, NETTLE and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, OPENSSL) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, SODIUM)  || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, NETTLE)  || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, GCRYPT))
#error "SQLITE3MC_CRYPTO_CHACHA20: supported are BUNDLED, OPENSSL, SODIUM, NETTLE and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, OPENSSL) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, SODIUM)  || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, GCRYPT))
#error "SQLITE3MC_CRYPTO_POLY1305: supported are BUNDLED, OPENSSL, SODIUM and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, OPENSSL) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, NETTLE)  || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, GCRYPT))
#error "SQLITE3MC_CRYPTO_SHA: supported are BUNDLED, OPENSSL, NETTLE and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, OPENSSL) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, NETTLE)  || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, GCRYPT))
#error "SQLITE3MC_CRYPTO_MD5: supported are BUNDLED, OPENSSL, NETTLE and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, OPENSSL) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, NETTLE)  || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, GCRYPT))
#error "SQLITE3MC_CRYPTO_RC4: supported are BUNDLED, OPENSSL, NETTLE and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, LIBARGON2) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, OPENSSL) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, SODIUM)    || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, GCRYPT))
#error "SQLITE3MC_CRYPTO_ARGON2: supported are BUNDLED, LIBARGON2, OPENSSL (3.2 or later), SODIUM and GCRYPT"
#endif
#if !(MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, BUNDLED) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, OS)     || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, OPENSSL) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, SODIUM) || \
      MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, GCRYPT))
#error "SQLITE3MC_CRYPTO_RNG: supported are BUNDLED, OS, OPENSSL, SODIUM and GCRYPT"
#endif

/* Is a library used for at least one primitive? */
#define MC_CRYPTO_USES(lib) \
  (MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, lib)    || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, lib) || \
   MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, lib) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, lib)    || \
   MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, lib)    || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, lib)      || \
   MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, lib) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, lib))

#define SQLITE3MC_CRYPTO_USES_OPENSSL   MC_CRYPTO_USES(OPENSSL)
#define SQLITE3MC_CRYPTO_USES_SODIUM    MC_CRYPTO_USES(SODIUM)
#define SQLITE3MC_CRYPTO_USES_NETTLE    MC_CRYPTO_USES(NETTLE)
#define SQLITE3MC_CRYPTO_USES_GCRYPT    MC_CRYPTO_USES(GCRYPT)
#define SQLITE3MC_CRYPTO_USES_LIBARGON2 MC_CRYPTO_USES(LIBARGON2)

/* Is any primitive taken from outside the bundled code? */
#define SQLITE3MC_CRYPTO_USES_EXTERNAL \
  (!MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, BUNDLED)    || !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, BUNDLED) || \
   !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, BUNDLED) || !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, BUNDLED)    || \
   !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, BUNDLED)    || !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, BUNDLED)      || \
   !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, BUNDLED) || !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, BUNDLED))

/*
** Initialization and cleanup of the external libraries (crypto_external.c);
** sqlite3mcCryptoInit() also runs the known-answer tests of all external
** primitives. Both do nothing if all primitives are bundled.
*/
SQLITE_PRIVATE int sqlite3mcCryptoInit(void);
SQLITE_PRIVATE void sqlite3mcCryptoShutdown(void);

/* Name of the implementation of a primitive, for PRAGMA mc_crypto_info */
SQLITE_PRIVATE const char* sqlite3mcCryptoLibName(int lib);

#endif /* SQLITE3MC_CRYPTO_BACKEND_H_ */
