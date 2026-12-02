/*
** Name:        crypto_openssl.c
** Purpose:     Cryptographic primitives from OpenSSL 3 (libcrypto)
** Author:      Contribution to SQLite3 Multiple Ciphers (author to be set by the maintainer)
** Created:     2026-12-02
** License:     MIT
*/

/*
** Included by crypto_external.c. Uses the EVP interface of OpenSSL 3.0 or
** later, in the default library context, so that the system configuration
** (providers, FIPS mode, crypto policies) applies. The only exception is RC4,
** which OpenSSL 3 provides only in the "legacy" provider: it is loaded into a
** library context of its own, so that the application's default context is
** not changed.
**
** Algorithm objects are fetched once by mcOpensslInit() (an implicit fetch on
** every call is comparatively slow in OpenSSL 3); if a function is called
** before (the test programs call primitives directly), it fetches implicitly.
**
** EVP contexts are allocated per call and freed (OpenSSL erases the key
** schedule on EVP_CIPHER_CTX_free); the AES context of SQLite3MC must be plain
** data that can be copied (cipher_aes256gcm.c clones it with memcpy) and is
** erased with sqlite3mcSecureZeroMemory, so it holds the raw key only.
*/

#include <openssl/opensslv.h>
#if defined(LIBRESSL_VERSION_NUMBER)
/*
** LibreSSL (OpenBSD's libcrypto; also packaged by other systems) has the
** OpenSSL 1.1 interface: no providers, no library contexts, no fetching, no
** EVP_MAC and no Argon2. The functions below use the 1.1 calls instead
** (marked MC_OSSL_LIBRESSL); the algorithms and their results are the same.
** LibreSSL 3.5 or later is needed (opaque contexts, CRYPTO_poly1305_*).
*/
#define MC_OSSL_LIBRESSL 1
#if LIBRESSL_VERSION_NUMBER < 0x3050000fL
#error "The OpenSSL backend of SQLite3 Multiple Ciphers requires LibreSSL 3.5 or later"
#endif
#elif OPENSSL_VERSION_NUMBER < 0x30000000L
#error "The OpenSSL backend of SQLite3 Multiple Ciphers requires OpenSSL 3.0 or later"
#endif
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#if MC_OSSL_LIBRESSL
#include <openssl/hmac.h>
#include <openssl/poly1305.h>
/* No fetching: the algorithms are static objects, which need no freeing */
typedef void EVP_MAC;
#define EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, params) EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc)
#define EVP_EncryptInit_ex2(ctx, cipher, key, iv, params)     EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv)
#define EVP_DigestInit_ex2(ctx, md, params)                   EVP_DigestInit_ex(ctx, md, NULL)
#define EVP_CIPHER_free(cipher) ((void) (cipher))
#define EVP_MAC_free(mac)       ((void) (mac))
#else
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>
#endif
#include <limits.h>

/* Explicitly fetched algorithms (NULL: fetch implicitly) */
static EVP_CIPHER* gMcOsslAes128Cbc = NULL;
static EVP_CIPHER* gMcOsslAes256Cbc = NULL;
static EVP_CIPHER* gMcOsslAes128Ecb = NULL;
static EVP_CIPHER* gMcOsslAes256Ecb = NULL;
static EVP_CIPHER* gMcOsslChaCha20  = NULL;
static EVP_MAC*    gMcOsslPoly1305  = NULL;
static EVP_MAC*    gMcOsslHmac      = NULL;
/* RC4: library context with the legacy provider */
#if !MC_OSSL_LIBRESSL
static OSSL_LIB_CTX*  gMcOsslLegacyCtx = NULL;
static OSSL_PROVIDER* gMcOsslLegacyProv = NULL;
#endif
static const EVP_CIPHER* gMcOsslRc4 = NULL;

/*
** Symmetric cipher in place, in one call; returns 0 on success
*/
static int
mcOsslCipher(const EVP_CIPHER* cipher, int enc, const unsigned char* key, const unsigned char* iv,
             unsigned char* out, const unsigned char* in, size_t len)
{
  int ok = 0;
  int outl = 0;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx != NULL && len <= (size_t) INT_MAX)
  {
    ok = EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL) == 1 &&
         EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
         EVP_CipherUpdate(ctx, out, &outl, in, (int) len) == 1 &&
         (size_t) outl == len;
  }
  EVP_CIPHER_CTX_free(ctx);
  return ok ? 0 : -1;
}

/*
** AES (backend "openssl" of aes_core.c)
** -------------------------------------
** The state is the raw key; key length 16 or 32.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, OPENSSL)

#define SQLITE3MC_AES_EXT_NAME       "openssl"
#define SQLITE3MC_AES_EXT_STATE_SIZE 32

static const EVP_CIPHER*
mcOsslAesCbc(int keyLen)
{
  if (keyLen == 16) return (gMcOsslAes128Cbc != NULL) ? gMcOsslAes128Cbc : EVP_aes_128_cbc();
  return (gMcOsslAes256Cbc != NULL) ? gMcOsslAes256Cbc : EVP_aes_256_cbc();
}

static const EVP_CIPHER*
mcOsslAesEcb(int keyLen)
{
  if (keyLen == 16) return (gMcOsslAes128Ecb != NULL) ? gMcOsslAes128Ecb : EVP_aes_128_ecb();
  return (gMcOsslAes256Ecb != NULL) ? gMcOsslAes256Ecb : EVP_aes_256_ecb();
}

SQLITE_PRIVATE int
sqlite3mcAesExtAvailable(void)
{
  return 1;
}

SQLITE_PRIVATE int
sqlite3mcAesExtInit(void* state, const unsigned char* key, int keyLen, int flags)
{
  (void) flags;
  memcpy(state, key, (size_t) keyLen);
  return 0;
}

SQLITE_PRIVATE int
sqlite3mcAesExtCbcEncrypt(const void* state, int keyLen, const unsigned char iv[16], unsigned char* buf, size_t len)
{
  return mcOsslCipher(mcOsslAesCbc(keyLen), 1, (const unsigned char*) state, iv, buf, buf, len);
}

SQLITE_PRIVATE int
sqlite3mcAesExtCbcDecrypt(const void* state, int keyLen, const unsigned char iv[16], unsigned char* buf, size_t len)
{
  return mcOsslCipher(mcOsslAesCbc(keyLen), 0, (const unsigned char*) state, iv, buf, buf, len);
}

SQLITE_PRIVATE int
sqlite3mcAesExtEncryptBlocks(const void* state, int keyLen, const unsigned char* in, unsigned char* out, size_t nblocks)
{
  return mcOsslCipher(mcOsslAesEcb(keyLen), 1, (const unsigned char*) state, NULL, out, in, nblocks * 16);
}

#endif

/*
** ChaCha20
** --------
** The 16-byte IV of EVP_chacha20() is the 32-bit block counter (little
** endian) followed by the 96-bit nonce, the layout of RFC 8439.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, OPENSSL)

SQLITE_PRIVATE void
chacha20_xor(void* buffer, size_t n, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
  unsigned char iv[16];
  const EVP_CIPHER* cipher = (gMcOsslChaCha20 != NULL) ? gMcOsslChaCha20 : EVP_chacha20();
  iv[0] = (unsigned char) counter;
  iv[1] = (unsigned char) (counter >> 8);
  iv[2] = (unsigned char) (counter >> 16);
  iv[3] = (unsigned char) (counter >> 24);
  memcpy(iv + 4, nonce, 12);
  if (n > 0 && mcOsslCipher(cipher, 1, key, iv, (unsigned char*) buffer, (unsigned char*) buffer, n) != 0)
  {
    mcCryptoFatal();
  }
}

#endif

/*
** Poly1305
** --------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, OPENSSL)

SQLITE_PRIVATE void
poly1305(const uint8_t* msg, size_t n, const uint8_t key[32], uint8_t tag[16])
#if MC_OSSL_LIBRESSL
{
  poly1305_context ctx;
  CRYPTO_poly1305_init(&ctx, key);
  CRYPTO_poly1305_update(&ctx, msg, n);
  CRYPTO_poly1305_finish(&ctx, tag);
  sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
}
#else
{
  int ok = 0;
  size_t outl = 0;
  EVP_MAC* mac = (gMcOsslPoly1305 != NULL) ? gMcOsslPoly1305 : EVP_MAC_fetch(NULL, OSSL_MAC_NAME_POLY1305, NULL);
  EVP_MAC_CTX* ctx = (mac != NULL) ? EVP_MAC_CTX_new(mac) : NULL;
  if (ctx != NULL)
  {
    ok = EVP_MAC_init(ctx, key, 32, NULL) == 1 &&
         EVP_MAC_update(ctx, msg, n) == 1 &&
         EVP_MAC_final(ctx, tag, &outl, 16) == 1 && outl == 16;
  }
  EVP_MAC_CTX_free(ctx);
  if (mac != gMcOsslPoly1305) EVP_MAC_free(mac);
  if (!ok) mcCryptoFatal();
}
#endif

#endif

/*
** SHA-1, SHA-256, SHA-512, HMAC and PBKDF2
** ----------------------------------------
** The incremental hash contexts hold an EVP_MD_CTX, which is allocated by
** the init function and freed by the final function (the callers always call
** both).
*/
#if MC_CRYPTO_USES(OPENSSL) && (MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, OPENSSL) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, OPENSSL))

typedef struct { EVP_MD_CTX* m_md; } McOsslHashCtx;

static void
mcOsslHashInit(McOsslHashCtx* ctx, const EVP_MD* md)
{
  ctx->m_md = EVP_MD_CTX_new();
  if (ctx->m_md == NULL || EVP_DigestInit_ex2(ctx->m_md, md, NULL) != 1) mcCryptoFatal();
}

static void
mcOsslHashUpdate(McOsslHashCtx* ctx, const void* data, size_t len)
{
  if (EVP_DigestUpdate(ctx->m_md, data, len) != 1) mcCryptoFatal();
}

static void
mcOsslHashFinal(McOsslHashCtx* ctx, unsigned char* digest)
{
  if (EVP_DigestFinal_ex(ctx->m_md, digest, NULL) != 1) mcCryptoFatal();
  EVP_MD_CTX_free(ctx->m_md);
  ctx->m_md = NULL;
}

static void
mcOsslHash(const EVP_MD* md, const void* data, size_t len, unsigned char* digest)
{
  if (EVP_Digest(data, len, digest, NULL, md, NULL) != 1) mcCryptoFatal();
}

#endif

#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, OPENSSL)

#define SHA1_DIGEST_SIZE   20
#define SHA256_DIGEST_SIZE 32
#define SHA512_DIGEST_SIZE 64

typedef McOsslHashCtx sha1_ctx;
typedef McOsslHashCtx sha256_ctx;

SQLITE_PRIVATE void sha1_init(sha1_ctx* ctx) { mcOsslHashInit(ctx, EVP_sha1()); }
SQLITE_PRIVATE void sha1_update(sha1_ctx* ctx, const void* p, size_t len) { mcOsslHashUpdate(ctx, p, len); }
SQLITE_PRIVATE void sha1_final(sha1_ctx* ctx, uint8_t digest[SHA1_DIGEST_SIZE]) { mcOsslHashFinal(ctx, digest); }

SQLITE_PRIVATE void sha256_init(sha256_ctx* ctx) { mcOsslHashInit(ctx, EVP_sha256()); }
SQLITE_PRIVATE void sha256_update(sha256_ctx* ctx, const unsigned char* message, unsigned int len) { mcOsslHashUpdate(ctx, message, len); }
SQLITE_PRIVATE void sha256_final(sha256_ctx* ctx, unsigned char* digest) { mcOsslHashFinal(ctx, digest); }

SQLITE_PRIVATE void
sha256(const unsigned char* message, unsigned int len, unsigned char* digest)
{
  mcOsslHash(EVP_sha256(), message, len, digest);
}

SQLITE_PRIVATE void
sha512(const unsigned char* message, unsigned int len, unsigned char* digest)
{
  mcOsslHash(EVP_sha512(), message, len, digest);
}

static const EVP_MD*
mcOsslSqlCipherMd(int algorithm)
{
  /* The algorithm numbers of cipher_sqlcipher.c: 0 SHA-1, 1 SHA-256, 2 SHA-512 */
  switch (algorithm)
  {
    case 0:  return EVP_sha1();
    case 1:  return EVP_sha256();
    default: return EVP_sha512();
  }
}

static void
mcOsslPbkdf2(const EVP_MD* md, const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
             uint32_t iterations, uint8_t* out, size_t nout)
{
  if (npw > (size_t) INT_MAX || nsalt > (size_t) INT_MAX || nout > (size_t) INT_MAX ||
      iterations == 0 || iterations > (uint32_t) INT_MAX ||
      PKCS5_PBKDF2_HMAC((const char*) pw, (int) npw, salt, (int) nsalt, (int) iterations, md, (int) nout, out) != 1)
  {
    mcCryptoFatal();
  }
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha1(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                     uint32_t iterations, uint8_t* out, size_t nout)
{
  mcOsslPbkdf2(EVP_sha1(), pw, npw, salt, nsalt, iterations, out, nout);
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha256(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                       uint32_t iterations, uint8_t* out, size_t nout)
{
  mcOsslPbkdf2(EVP_sha256(), pw, npw, salt, nsalt, iterations, out, nout);
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha512(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                       uint32_t iterations, uint8_t* out, size_t nout)
{
  mcOsslPbkdf2(EVP_sha512(), pw, npw, salt, nsalt, iterations, out, nout);
}

/* HMAC over in || in2 (in2 may be NULL) */
SQLITE_PRIVATE void
sqlcipher_hmac(int algorithm, unsigned char* key, int nkey, unsigned char* in, int in_sz,
               unsigned char* in2, int in2_sz, unsigned char* out)
#if MC_OSSL_LIBRESSL
{
  int ok = 0;
  const EVP_MD* md = mcOsslSqlCipherMd(algorithm);
  HMAC_CTX* ctx = HMAC_CTX_new();
  if (ctx != NULL)
  {
    ok = HMAC_Init_ex(ctx, key, nkey, md, NULL) == 1 &&
         HMAC_Update(ctx, in, (size_t) in_sz) == 1 &&
         (in2 == NULL || HMAC_Update(ctx, in2, (size_t) in2_sz) == 1) &&
         HMAC_Final(ctx, out, NULL) == 1;
  }
  HMAC_CTX_free(ctx);   /* erases the context */
  if (!ok) mcCryptoFatal();
}
#else
{
  int ok = 0;
  size_t outl = 0;
  const EVP_MD* md = mcOsslSqlCipherMd(algorithm);
  EVP_MAC* mac = (gMcOsslHmac != NULL) ? gMcOsslHmac : EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL);
  EVP_MAC_CTX* ctx = (mac != NULL) ? EVP_MAC_CTX_new(mac) : NULL;
  if (ctx != NULL)
  {
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char*) EVP_MD_get0_name(md), 0);
    params[1] = OSSL_PARAM_construct_end();
    ok = EVP_MAC_init(ctx, key, (size_t) nkey, params) == 1 &&
         EVP_MAC_update(ctx, in, (size_t) in_sz) == 1 &&
         (in2 == NULL || EVP_MAC_update(ctx, in2, (size_t) in2_sz) == 1) &&
         EVP_MAC_final(ctx, out, &outl, (size_t) EVP_MD_get_size(md)) == 1;
  }
  EVP_MAC_CTX_free(ctx);
  if (mac != gMcOsslHmac) EVP_MAC_free(mac);
  if (!ok) mcCryptoFatal();
}
#endif

#endif /* SHA */

/*
** MD5
** ---
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, OPENSSL)

#define MD5_HASHBYTES 16

typedef McOsslHashCtx MD5_CTX;

static void MD5_Init(MD5_CTX* ctx) { mcOsslHashInit(ctx, EVP_md5()); }
static void MD5_Update(MD5_CTX* ctx, const void* data, unsigned long size) { mcOsslHashUpdate(ctx, data, size); }
static void MD5_Final(unsigned char* result, MD5_CTX* ctx) { mcOsslHashFinal(ctx, result); }

#endif

/*
** RC4 (legacy provider, in a library context of its own)
** -------------------------------------------------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, OPENSSL)

static int
mcOsslRc4Load(void)
{
  if (gMcOsslRc4 != NULL) return 1;
#if MC_OSSL_LIBRESSL
  gMcOsslRc4 = EVP_rc4();   /* RC4 is part of LibreSSL's libcrypto */
#else
  gMcOsslLegacyCtx = OSSL_LIB_CTX_new();
  if (gMcOsslLegacyCtx != NULL) gMcOsslLegacyProv = OSSL_PROVIDER_load(gMcOsslLegacyCtx, "legacy");
  if (gMcOsslLegacyProv != NULL) gMcOsslRc4 = EVP_CIPHER_fetch(gMcOsslLegacyCtx, "RC4", NULL);
#endif
  return gMcOsslRc4 != NULL;
}

SQLITE_PRIVATE void
sqlite3mcRC4(unsigned char* key, int keylen, unsigned char* textin, int textlen, unsigned char* textout)
{
  int ok = 0;
  int outl = 0;
  EVP_CIPHER_CTX* ctx = NULL;
  /* Loaded by mcOpensslInit(), under the initialization mutex of SQLite */
  if (gMcOsslRc4 != NULL && (ctx = EVP_CIPHER_CTX_new()) != NULL)
  {
    ok = EVP_EncryptInit_ex2(ctx, gMcOsslRc4, NULL, NULL, NULL) == 1 &&
         EVP_CIPHER_CTX_set_key_length(ctx, keylen) == 1 &&
         EVP_EncryptInit_ex2(ctx, NULL, key, NULL, NULL) == 1 &&
         EVP_EncryptUpdate(ctx, textout, &outl, textin, textlen) == 1 && outl == textlen;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) mcCryptoFatal();
}

#endif

/*
** Argon2id (OpenSSL 3.2 or later)
** -------------------------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, OPENSSL)

#if OPENSSL_VERSION_NUMBER < 0x30200000L
#error "Argon2 requires OpenSSL 3.2 or later; use SQLITE3MC_CRYPTO_ARGON2=SQLITE3MC_CRYPTO_LIB_LIBARGON2 or _BUNDLED"
#endif

SQLITE_PRIVATE int
argon2id_hash_raw(const uint32_t t_cost, const uint32_t m_cost, const uint32_t parallelism,
                  const void* pwd, const size_t pwdlen, const void* salt, const size_t saltlen,
                  void* hash, const size_t hashlen)
{
  int ok = 0;
  uint32_t iter = t_cost, memcost = m_cost, lanes = parallelism;
  EVP_KDF* kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
  EVP_KDF_CTX* ctx = (kdf != NULL) ? EVP_KDF_CTX_new(kdf) : NULL;
  if (ctx != NULL)
  {
    OSSL_PARAM params[6];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void*) pwd, pwdlen);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void*) salt, saltlen);
    params[2] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
    params[3] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost);
    params[4] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    params[5] = OSSL_PARAM_construct_end();
    ok = EVP_KDF_derive(ctx, (unsigned char*) hash, hashlen, params) == 1;
  }
  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
  return ok ? ARGON2_OK : MC_ARGON2_ERROR;
}

#endif

/*
** Random numbers (the DRBG of OpenSSL, safe across fork())
** --------------------------------------------------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, OPENSSL)

SQLITE_PRIVATE void
chacha20_rng(void* out, size_t n)
{
  unsigned char* p = (unsigned char*) out;
  while (n > 0)
  {
    int m = (n > (size_t) INT_MAX) ? INT_MAX : (int) n;
    if (RAND_bytes(p, m) != 1) mcCryptoFatal();
    p += m;
    n -= (size_t) m;
  }
}

#endif

/*
** Initialization and cleanup
** --------------------------
*/
static void mcOpensslShutdown(void);

static int
mcOpensslInit(void)
{
  int ok = 1;
#if MC_OSSL_LIBRESSL
  /* Nothing to fetch: the functions use EVP_aes_128_cbc() etc. directly */
#else
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, OPENSSL)
  ok = ok && (gMcOsslAes128Cbc = EVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL)) != NULL;
  ok = ok && (gMcOsslAes256Cbc = EVP_CIPHER_fetch(NULL, "AES-256-CBC", NULL)) != NULL;
  ok = ok && (gMcOsslAes128Ecb = EVP_CIPHER_fetch(NULL, "AES-128-ECB", NULL)) != NULL;
  ok = ok && (gMcOsslAes256Ecb = EVP_CIPHER_fetch(NULL, "AES-256-ECB", NULL)) != NULL;
#endif
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, OPENSSL)
  ok = ok && (gMcOsslChaCha20 = EVP_CIPHER_fetch(NULL, "ChaCha20", NULL)) != NULL;
#endif
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, OPENSSL)
  ok = ok && (gMcOsslPoly1305 = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_POLY1305, NULL)) != NULL;
#endif
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, OPENSSL)
  ok = ok && (gMcOsslHmac = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL)) != NULL;
#endif
#endif /* MC_OSSL_LIBRESSL */
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, OPENSSL)
  ok = ok && mcOsslRc4Load();
#endif
  if (!ok)
  {
    sqlite3_log(SQLITE_ERROR, "sqlite3mc: an algorithm is not available in OpenSSL");
    mcOpensslShutdown();
    return SQLITE_ERROR;
  }
  return SQLITE_OK;
}

static void
mcOpensslShutdown(void)
{
  EVP_CIPHER_free(gMcOsslAes128Cbc); gMcOsslAes128Cbc = NULL;
  EVP_CIPHER_free(gMcOsslAes256Cbc); gMcOsslAes256Cbc = NULL;
  EVP_CIPHER_free(gMcOsslAes128Ecb); gMcOsslAes128Ecb = NULL;
  EVP_CIPHER_free(gMcOsslAes256Ecb); gMcOsslAes256Ecb = NULL;
  EVP_CIPHER_free(gMcOsslChaCha20);  gMcOsslChaCha20 = NULL;
  EVP_MAC_free(gMcOsslPoly1305);     gMcOsslPoly1305 = NULL;
  EVP_MAC_free(gMcOsslHmac);         gMcOsslHmac = NULL;
#if MC_OSSL_LIBRESSL
  gMcOsslRc4 = NULL;
#else
  EVP_CIPHER_free((EVP_CIPHER*) gMcOsslRc4); gMcOsslRc4 = NULL;
  if (gMcOsslLegacyProv != NULL) OSSL_PROVIDER_unload(gMcOsslLegacyProv);
  gMcOsslLegacyProv = NULL;
  OSSL_LIB_CTX_free(gMcOsslLegacyCtx);
  gMcOsslLegacyCtx = NULL;
#endif
}
