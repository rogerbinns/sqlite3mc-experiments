/*
** Name:        crypto_external.c
** Purpose:     Cryptographic primitives taken from crypto libraries of the
**              system instead of the bundled code (see crypto_backend.h)
** Author:      Contribution to SQLite3 Multiple Ciphers (author to be set by the maintainer)
** Created:     2026-12-02
** License:     MIT
*/

/*
** This file is included by sqlite3mc.c in place of the bundled
** implementations of the primitives that crypto_backend.h assigns to an
** external library. It includes the glue code of each library that is used
** (crypto_openssl.c, crypto_sodium.c, crypto_nettle.c, crypto_gcrypt.c),
** and contains what is shared by them:
**
** - the random number generator of the operating system (SQLITE3MC_CRYPTO_RNG
**   = SQLITE3MC_CRYPTO_LIB_OS);
** - the Argon2 definitions that the cipher schemes take from argon2.h, for
**   the backends other than the bundled code and libargon2;
** - sqlite3mcCryptoInit(), which initializes the libraries and checks every
**   external primitive with a known-answer test.
**
** A glue function that cannot report an error (the interface of the bundled
** code returns void) calls mcCryptoFatal() if the library fails. All
** primitives were checked by sqlite3mcCryptoInit(), so this happens only on
** a sudden failure of the library, such as running out of memory.
*/

#include <stdlib.h>

#if SQLITE3MC_CRYPTO_USES_EXTERNAL
static void
mcCryptoFatal(void)
{
  /* Never continue with data that was not (or wrongly) encrypted or hashed */
  abort();
}
#endif

/*
** Argon2
** ------
** libargon2 is the library of the bundled code: it provides
** argon2id_hash_raw() and argon2.h itself. The other libraries need the
** definitions that the cipher schemes use.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, LIBARGON2)
#include <argon2.h>
#elif !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, BUNDLED)
/* The values of argon2.h (reference implementation, version 20190702) */
#define ARGON2_OK          0
#define ARGON2_MIN_LANES   UINT32_C(1)
#define ARGON2_MAX_LANES   UINT32_C(0xFFFFFF)
#define ARGON2_MIN_MEMORY  (2 * UINT32_C(4))
#define ARGON2_MIN_TIME    UINT32_C(1)
/* Any error: the cipher schemes only compare with ARGON2_OK */
#define MC_ARGON2_ERROR    (-1)
#endif

#if SQLITE3MC_CRYPTO_USES_OPENSSL
#include "crypto_openssl.c"
#endif
#if SQLITE3MC_CRYPTO_USES_SODIUM
#include "crypto_sodium.c"
#endif
#if SQLITE3MC_CRYPTO_USES_NETTLE
#include "crypto_nettle.c"
#endif
#if SQLITE3MC_CRYPTO_USES_GCRYPT
#include "crypto_gcrypt.c"
#endif

/*
** Random numbers from the operating system
** -----------------------------------------
** Every request goes to the kernel (or to the arc4random of the C library on
** the BSDs and macOS, which is seeded by the kernel and safe across fork()):
** there is no generator state in this library that a fork() could duplicate.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, OS)

#if defined(_WIN32)
#error "SQLITE3MC_CRYPTO_RNG=OS is for Unix systems; on Windows use the bundled generator with SQLITE3MC_USE_OS_RNG=1"
#elif defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
      defined(__NetBSD__) || defined(__DragonFly__)
#include <stdlib.h>   /* arc4random_buf */

SQLITE_PRIVATE void
chacha20_rng(void* out, size_t n)
{
  arc4random_buf(out, n);
}

#else
#include <errno.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>  /* getrandom(), glibc 2.25 / musl 1.1.20 or later */
#endif

SQLITE_PRIVATE void
chacha20_rng(void* out, size_t n)
{
  unsigned char* p = (unsigned char*) out;
  while (n > 0)
  {
#if defined(__linux__)
    /* Blocks only until the kernel's pool is initialized after boot */
    ssize_t got = getrandom(p, n, 0);
    if (got < 0)
    {
      if (errno == EINTR) continue;
      mcCryptoFatal();
    }
#else
    /* POSIX.1-2024: at most 256 bytes per call */
    size_t got = (n > 256) ? 256 : n;
    if (getentropy(p, got) != 0)
    {
      if (errno == EINTR) continue;
      mcCryptoFatal();
    }
#endif
    p += got;
    n -= (size_t) got;
  }
}
#endif

#endif /* RNG = OS */

/*
** Names of the implementations
** ----------------------------
*/
SQLITE_PRIVATE const char*
sqlite3mcCryptoLibName(int lib)
{
  switch (lib)
  {
    case SQLITE3MC_CRYPTO_LIB_BUNDLED:   return "bundled";
    case SQLITE3MC_CRYPTO_LIB_OPENSSL:   return "openssl";
    case SQLITE3MC_CRYPTO_LIB_SODIUM:    return "sodium";
    case SQLITE3MC_CRYPTO_LIB_NETTLE:    return "nettle";
    case SQLITE3MC_CRYPTO_LIB_GCRYPT:    return "gcrypt";
    case SQLITE3MC_CRYPTO_LIB_LIBARGON2: return "libargon2";
    case SQLITE3MC_CRYPTO_LIB_OS:        return "os";
    default:                             return "unknown";
  }
}

/*
** Known-answer tests of the external primitives
** ---------------------------------------------
** They detect a library that does not provide an algorithm at run time
** (for example MD5 or RC4 under a restrictive system crypto policy, or a
** missing OpenSSL "legacy" provider) before any database is opened: the
** initialization of SQLite fails instead of a later abort().
*/

#if SQLITE3MC_CRYPTO_USES_EXTERNAL

static int
mcKatHex(const char* hex, unsigned char* out, size_t outLen)
{
  size_t j;
  for (j = 0; j < outLen; ++j)
  {
    int hi = sqlite3HexToInt(hex[2 * j]);
    int lo = sqlite3HexToInt(hex[2 * j + 1]);
    out[j] = (unsigned char) ((hi << 4) | lo);
  }
  return (int) outLen;
}

static int
mcKatCheck(const unsigned char* result, const char* expectedHex, size_t len)
{
  unsigned char expected[64];
  mcKatHex(expectedHex, expected, len);
  return memcmp(result, expected, len) == 0;
}

static int
mcCryptoSelfTest(const char** pFailed)
{
  const char* failed = NULL;
  unsigned char out[128];
  unsigned char key[32];
  int ok = 1;
  int j;
  for (j = 0; j < 32; ++j) key[j] = (unsigned char) j;
  (void) key;

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, BUNDLED)
  {
    /* NIST SP 800-38A F.2.1, first block, and FIPS-197 C.3 */
    unsigned char aesKey[16], iv[16];
    unsigned char state[SQLITE3MC_AES_EXT_STATE_SIZE];
    mcKatHex("2b7e151628aed2a6abf7158809cf4f3c", aesKey, 16);
    mcKatHex("000102030405060708090a0b0c0d0e0f", iv, 16);
    mcKatHex("6bc1bee22e409f96e93d7e117393172a", out, 16);
    ok = ok && sqlite3mcAesExtAvailable() &&
         sqlite3mcAesExtInit(state, aesKey, 16, 3) == 0 &&
         sqlite3mcAesExtCbcEncrypt(state, 16, iv, out, 16) == 0 &&
         mcKatCheck(out, "7649abac8119b246cee98e9b12e9197d", 16) &&
         sqlite3mcAesExtCbcDecrypt(state, 16, iv, out, 16) == 0 &&
         mcKatCheck(out, "6bc1bee22e409f96e93d7e117393172a", 16);
    mcKatHex("00112233445566778899aabbccddeeff", out, 16);
    ok = ok && sqlite3mcAesExtInit(state, key, 32, 1) == 0 &&
         sqlite3mcAesExtEncryptBlocks(state, 32, out, out, 1) == 0 &&
         mcKatCheck(out, "8ea2b7ca516745bfeafc49904b496089", 16);
    sqlite3mcSecureZeroMemory(state, sizeof(state));
  }
  if (!ok && failed == NULL) failed = "AES";
#endif

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, BUNDLED)
  {
    /* RFC 8439 2.3.2: key stream block for counter 1 */
    unsigned char nonce[12];
    mcKatHex("000000090000004a00000000", nonce, 12);
    memset(out, 0, 64);
    chacha20_xor(out, 64, key, nonce, 1);
    ok = ok && mcKatCheck(out,
      "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
      "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", 64);
  }
  if (!ok && failed == NULL) failed = "ChaCha20";
#endif

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, BUNDLED)
  {
    /* RFC 8439 2.5.2 */
    static const char msg[] = "Cryptographic Forum Research Group";
    unsigned char polyKey[32];
    mcKatHex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", polyKey, 32);
    poly1305((const uint8_t*) msg, sizeof(msg) - 1, polyKey, out);
    ok = ok && mcKatCheck(out, "a8061dc1305136c6c22b8baf0c0127a9", 16);
  }
  if (!ok && failed == NULL) failed = "Poly1305";
#endif

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, BUNDLED)
  {
    /* FIPS 180 "abc", RFC 4231 / RFC 2202 test case 2, RFC 6070 */
    static const char what[] = "what do ya want for nothing?";
    sha1_ctx c1;
    sha256_ctx c256;
    sha1_init(&c1);
    sha1_update(&c1, "a", 1);
    sha1_update(&c1, "bc", 2);
    sha1_final(&c1, out);
    ok = ok && mcKatCheck(out, "a9993e364706816aba3e25717850c26c9cd0d89d", 20);
    sha256_init(&c256);
    sha256_update(&c256, (const unsigned char*) "ab", 2);
    sha256_update(&c256, (const unsigned char*) "c", 1);
    sha256_final(&c256, out);
    ok = ok && mcKatCheck(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32);
    sha256((const unsigned char*) "abc", 3, out);
    ok = ok && mcKatCheck(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32);
    sha512((const unsigned char*) "abc", 3, out);
    ok = ok && mcKatCheck(out,
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64);
    sqlcipher_hmac(0, (unsigned char*) "Jefe", 4, (unsigned char*) what, 10, (unsigned char*) what + 10, 18, out);
    ok = ok && mcKatCheck(out, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", 20);
    sqlcipher_hmac(1, (unsigned char*) "Jefe", 4, (unsigned char*) what, 28, NULL, 0, out);
    ok = ok && mcKatCheck(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32);
    sqlcipher_hmac(2, (unsigned char*) "Jefe", 4, (unsigned char*) what, 28, NULL, 0, out);
    ok = ok && mcKatCheck(out,
      "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
      "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737", 64);
    fastpbkdf2_hmac_sha1((const uint8_t*) "password", 8, (const uint8_t*) "salt", 4, 2, out, 20);
    ok = ok && mcKatCheck(out, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957", 20);
    fastpbkdf2_hmac_sha256((const uint8_t*) "password", 8, (const uint8_t*) "salt", 4, 2, out, 32);
    ok = ok && mcKatCheck(out, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43", 32);
    fastpbkdf2_hmac_sha512((const uint8_t*) "password", 8, (const uint8_t*) "salt", 4, 2, out, 64);
    ok = ok && mcKatCheck(out,
      "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c"
      "f76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e", 64);
  }
  if (!ok && failed == NULL) failed = "SHA/HMAC/PBKDF2";
#endif

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, BUNDLED)
  {
    /* RFC 1321 "abc" */
    MD5_CTX c;
    MD5_Init(&c);
    MD5_Update(&c, "a", 1);
    MD5_Update(&c, "bc", 2);
    MD5_Final(out, &c);
    ok = ok && mcKatCheck(out, "900150983cd24fb0d6963f7d28e17f72", 16);
  }
  if (!ok && failed == NULL) failed = "MD5";
#endif

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, BUNDLED)
  {
    /* RFC 6229, 128-bit key 0x0102...10, key stream offset 0 */
    unsigned char rc4Key[16];
    for (j = 0; j < 16; ++j) rc4Key[j] = (unsigned char) (j + 1);
    memset(out, 0, 16);
    sqlite3mcRC4(rc4Key, 16, out, 16, out);
    ok = ok && mcKatCheck(out, "9ac7cc9a609d1ef7b2932899cde41b97", 16);
  }
  if (!ok && failed == NULL) failed = "RC4";
#endif

#if !MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, BUNDLED)
  {
    /*
    ** Argon2id, t=2, m=256 KiB, p=1, 16-byte salt (libsodium accepts only
    ** 16-byte salts); value computed with the reference implementation and
    ** checked with OpenSSL
    */
    ok = ok && argon2id_hash_raw(2, 256, 1, "password", 8, "somesaltsomesalt", 16, out, 32) == ARGON2_OK &&
         mcKatCheck(out, "cab746b4621993fdc91ec50787980b414a90a692f0bc68dfe19f9c25b3cba9ec", 32);
  }
  if (!ok && failed == NULL) failed = "Argon2id";
#endif

  sqlite3mcSecureZeroMemory(out, sizeof(out));
  *pFailed = failed;
  return ok;
}

#endif /* SQLITE3MC_CRYPTO_USES_EXTERNAL */

/*
** Initialization and cleanup
** --------------------------
** sqlite3mcCryptoInit() is called by sqlite3mc_initialize(), under the
** initialization mutex of SQLite; sqlite3mcCryptoShutdown() by
** sqlite3mc_shutdown().
*/
SQLITE_PRIVATE int
sqlite3mcCryptoInit(void)
{
  int rc = SQLITE_OK;
#if SQLITE3MC_CRYPTO_USES_OPENSSL
  if (rc == SQLITE_OK) rc = mcOpensslInit();
#endif
#if SQLITE3MC_CRYPTO_USES_SODIUM
  if (rc == SQLITE_OK) rc = mcSodiumInit();
#endif
#if SQLITE3MC_CRYPTO_USES_GCRYPT
  if (rc == SQLITE_OK) rc = mcGcryptInit();
#endif
#if SQLITE3MC_CRYPTO_USES_EXTERNAL
  if (rc == SQLITE_OK)
  {
    const char* failed = NULL;
    if (!mcCryptoSelfTest(&failed))
    {
      sqlite3_log(SQLITE_ERROR, "sqlite3mc: known-answer test of the external %s implementation failed", failed);
      rc = SQLITE_ERROR;
    }
  }
  if (rc != SQLITE_OK)
  {
    sqlite3mcCryptoShutdown();
  }
#endif
  return rc;
}

SQLITE_PRIVATE void
sqlite3mcCryptoShutdown(void)
{
#if SQLITE3MC_CRYPTO_USES_OPENSSL
  mcOpensslShutdown();
#endif
}
