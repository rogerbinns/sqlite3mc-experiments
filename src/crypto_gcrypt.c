/*
** Name:        crypto_gcrypt.c
** Purpose:     Cryptographic primitives from libgcrypt
** Author:      Contribution to SQLite3 Multiple Ciphers (author to be set by the maintainer)
** Created:     2026-12-02
** License:     MIT
*/

/*
** Included by crypto_external.c. libgcrypt (1.10 or later) provides every
** primitive except Ascon and AEGIS: AES, ChaCha20, Poly1305, SHA-1/2, HMAC,
** PBKDF2, MD5, RC4 (arcfour), Argon2 and random numbers.
**
** libgcrypt handles are allocated per call and closed again (libgcrypt erases
** the key material when a handle is closed); the AES context of SQLite3MC
** must be plain data that can be copied, so it holds the raw key only.
**
** A library that uses libgcrypt must make sure that gcry_check_version() was
** called before any other function, but should leave the rest of the
** initialization (secure memory, FIPS mode, ...) to the application; see
** "Initializing the library" in the libgcrypt manual. mcGcryptInit() does
** exactly that.
*/

#include <gcrypt.h>

/*
** One call of a symmetric cipher; in == NULL: in place. Returns 0 on success.
*/
static int
mcGcryCipher(int algo, int mode, int enc, const void* key, size_t keyLen,
             const void* iv, size_t ivLen,
             unsigned char* out, const unsigned char* in, size_t len)
{
  gcry_cipher_hd_t hd = NULL;
  gcry_error_t err = gcry_cipher_open(&hd, algo, mode, 0);
  if (!err) err = gcry_cipher_setkey(hd, key, keyLen);
  if (!err && iv != NULL) err = gcry_cipher_setiv(hd, iv, ivLen);
  if (!err)
  {
    if (in == out) in = NULL;
    err = enc ? gcry_cipher_encrypt(hd, out, len, in, (in != NULL) ? len : 0)
              : gcry_cipher_decrypt(hd, out, len, in, (in != NULL) ? len : 0);
  }
  gcry_cipher_close(hd);
  return err ? -1 : 0;
}

/*
** AES (backend "gcrypt" of aes_core.c)
** ------------------------------------
** The state is the raw key; key length 16 or 32.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, GCRYPT)

#define SQLITE3MC_AES_EXT_NAME       "gcrypt"
#define SQLITE3MC_AES_EXT_STATE_SIZE 32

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
  return mcGcryCipher((keyLen == 16) ? GCRY_CIPHER_AES128 : GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CBC, 1,
                      state, (size_t) keyLen, iv, 16, buf, buf, len);
}

SQLITE_PRIVATE int
sqlite3mcAesExtCbcDecrypt(const void* state, int keyLen, const unsigned char iv[16], unsigned char* buf, size_t len)
{
  return mcGcryCipher((keyLen == 16) ? GCRY_CIPHER_AES128 : GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CBC, 0,
                      state, (size_t) keyLen, iv, 16, buf, buf, len);
}

SQLITE_PRIVATE int
sqlite3mcAesExtEncryptBlocks(const void* state, int keyLen, const unsigned char* in, unsigned char* out, size_t nblocks)
{
  return mcGcryCipher((keyLen == 16) ? GCRY_CIPHER_AES128 : GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_ECB, 1,
                      state, (size_t) keyLen, NULL, 0, out, in, nblocks * 16);
}

#endif

/*
** ChaCha20
** --------
** A 16-byte IV of libgcrypt's ChaCha20 is the 32-bit block counter (little
** endian) followed by the 96-bit nonce, the layout of RFC 8439 (a 12-byte IV
** would start with block counter 0). libgcrypt carries an overflow of the
** block counter into the first nonce word; the callers never let the counter
** wrap (see chacha20_counter_wraps()).
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, GCRYPT)

SQLITE_PRIVATE void
chacha20_xor(void* buffer, size_t n, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
  unsigned char ctr[16];
  ctr[0] = (unsigned char) counter;
  ctr[1] = (unsigned char) (counter >> 8);
  ctr[2] = (unsigned char) (counter >> 16);
  ctr[3] = (unsigned char) (counter >> 24);
  memcpy(ctr + 4, nonce, 12);
  if (n > 0 && mcGcryCipher(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, 1, key, 32, ctr, 16,
                            (unsigned char*) buffer, (unsigned char*) buffer, n) != 0)
  {
    mcCryptoFatal();
  }
}

#endif

/*
** Poly1305
** --------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, GCRYPT)

SQLITE_PRIVATE void
poly1305(const uint8_t* msg, size_t n, const uint8_t key[32], uint8_t tag[16])
{
  gcry_mac_hd_t hd = NULL;
  size_t len = 16;
  gcry_error_t err = gcry_mac_open(&hd, GCRY_MAC_POLY1305, 0, NULL);
  if (!err) err = gcry_mac_setkey(hd, key, 32);
  if (!err) err = gcry_mac_write(hd, msg, n);
  if (!err) err = gcry_mac_read(hd, tag, &len);
  gcry_mac_close(hd);
  if (err || len != 16) mcCryptoFatal();
}

#endif

/*
** SHA-1, SHA-256, SHA-512, HMAC and PBKDF2
** ----------------------------------------
** The incremental hash contexts hold a libgcrypt handle, which is opened by
** the init function and closed by the final function (the callers always
** call both).
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, GCRYPT) || MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, GCRYPT)

typedef struct { gcry_md_hd_t m_hd; int m_algo; } McGcryHashCtx;

static void
mcGcryHashInit(McGcryHashCtx* ctx, int algo)
{
  ctx->m_algo = algo;
  if (gcry_md_open(&ctx->m_hd, algo, 0)) mcCryptoFatal();
}

static void
mcGcryHashUpdate(McGcryHashCtx* ctx, const void* data, size_t len)
{
  gcry_md_write(ctx->m_hd, data, len);
}

static void
mcGcryHashFinal(McGcryHashCtx* ctx, unsigned char* digest)
{
  const unsigned char* result = gcry_md_read(ctx->m_hd, ctx->m_algo);
  if (result == NULL) mcCryptoFatal();
  memcpy(digest, result, gcry_md_get_algo_dlen(ctx->m_algo));
  gcry_md_close(ctx->m_hd);
  ctx->m_hd = NULL;
}

#endif

#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, GCRYPT)

#define SHA1_DIGEST_SIZE   20
#define SHA256_DIGEST_SIZE 32
#define SHA512_DIGEST_SIZE 64

typedef McGcryHashCtx sha1_ctx;
typedef McGcryHashCtx sha256_ctx;

SQLITE_PRIVATE void sha1_init(sha1_ctx* ctx) { mcGcryHashInit(ctx, GCRY_MD_SHA1); }
SQLITE_PRIVATE void sha1_update(sha1_ctx* ctx, const void* p, size_t len) { mcGcryHashUpdate(ctx, p, len); }
SQLITE_PRIVATE void sha1_final(sha1_ctx* ctx, uint8_t digest[SHA1_DIGEST_SIZE]) { mcGcryHashFinal(ctx, digest); }

SQLITE_PRIVATE void sha256_init(sha256_ctx* ctx) { mcGcryHashInit(ctx, GCRY_MD_SHA256); }
SQLITE_PRIVATE void sha256_update(sha256_ctx* ctx, const unsigned char* message, unsigned int len) { mcGcryHashUpdate(ctx, message, len); }
SQLITE_PRIVATE void sha256_final(sha256_ctx* ctx, unsigned char* digest) { mcGcryHashFinal(ctx, digest); }

SQLITE_PRIVATE void
sha256(const unsigned char* message, unsigned int len, unsigned char* digest)
{
  gcry_md_hash_buffer(GCRY_MD_SHA256, digest, message, len);
}

SQLITE_PRIVATE void
sha512(const unsigned char* message, unsigned int len, unsigned char* digest)
{
  gcry_md_hash_buffer(GCRY_MD_SHA512, digest, message, len);
}

static void
mcGcryPbkdf2(int md, const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
             uint32_t iterations, uint8_t* out, size_t nout)
{
  if (gcry_kdf_derive(pw, npw, GCRY_KDF_PBKDF2, md, salt, nsalt, iterations, nout, out)) mcCryptoFatal();
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha1(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                     uint32_t iterations, uint8_t* out, size_t nout)
{
  mcGcryPbkdf2(GCRY_MD_SHA1, pw, npw, salt, nsalt, iterations, out, nout);
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha256(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                       uint32_t iterations, uint8_t* out, size_t nout)
{
  mcGcryPbkdf2(GCRY_MD_SHA256, pw, npw, salt, nsalt, iterations, out, nout);
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha512(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                       uint32_t iterations, uint8_t* out, size_t nout)
{
  mcGcryPbkdf2(GCRY_MD_SHA512, pw, npw, salt, nsalt, iterations, out, nout);
}

/* HMAC over in || in2 (in2 may be NULL); 0 SHA-1, 1 SHA-256, 2 SHA-512 */
SQLITE_PRIVATE void
sqlcipher_hmac(int algorithm, unsigned char* key, int nkey, unsigned char* in, int in_sz,
               unsigned char* in2, int in2_sz, unsigned char* out)
{
  int algo = (algorithm == 0) ? GCRY_MAC_HMAC_SHA1 : (algorithm == 1) ? GCRY_MAC_HMAC_SHA256 : GCRY_MAC_HMAC_SHA512;
  size_t len = gcry_mac_get_algo_maclen(algo);
  gcry_mac_hd_t hd = NULL;
  gcry_error_t err = gcry_mac_open(&hd, algo, 0, NULL);
  if (!err) err = gcry_mac_setkey(hd, key, (size_t) nkey);
  if (!err) err = gcry_mac_write(hd, in, (size_t) in_sz);
  if (!err && in2 != NULL) err = gcry_mac_write(hd, in2, (size_t) in2_sz);
  if (!err) err = gcry_mac_read(hd, out, &len);
  gcry_mac_close(hd);
  if (err) mcCryptoFatal();
}

#endif /* SHA */

/*
** MD5
** ---
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, GCRYPT)

#define MD5_HASHBYTES 16

typedef McGcryHashCtx MD5_CTX;

static void MD5_Init(MD5_CTX* ctx) { mcGcryHashInit(ctx, GCRY_MD_MD5); }
static void MD5_Update(MD5_CTX* ctx, const void* data, unsigned long size) { mcGcryHashUpdate(ctx, data, size); }
static void MD5_Final(unsigned char* result, MD5_CTX* ctx) { mcGcryHashFinal(ctx, result); }

#endif

/*
** RC4 (arcfour)
** -------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, GCRYPT)

SQLITE_PRIVATE void
sqlite3mcRC4(unsigned char* key, int keylen, unsigned char* textin, int textlen, unsigned char* textout)
{
  if (mcGcryCipher(GCRY_CIPHER_ARCFOUR, GCRY_CIPHER_MODE_STREAM, 1, key, (size_t) keylen, NULL, 0,
                   textout, textin, (size_t) textlen) != 0)
  {
    mcCryptoFatal();
  }
}

#endif

/*
** Argon2id (libgcrypt 1.10 or later)
** ----------------------------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, GCRYPT)

#if GCRYPT_VERSION_NUMBER < 0x010a00
#error "Argon2 requires libgcrypt 1.10 or later"
#endif

SQLITE_PRIVATE int
argon2id_hash_raw(const uint32_t t_cost, const uint32_t m_cost, const uint32_t parallelism,
                  const void* pwd, const size_t pwdlen, const void* salt, const size_t saltlen,
                  void* hash, const size_t hashlen)
{
  gcry_kdf_hd_t hd = NULL;
  unsigned long param[4];
  gcry_error_t err;
  param[0] = (unsigned long) hashlen;
  param[1] = t_cost;
  param[2] = m_cost;
  param[3] = parallelism;
  err = gcry_kdf_open(&hd, GCRY_KDF_ARGON2, GCRY_KDF_ARGON2ID, param, 4,
                      pwd, pwdlen, salt, saltlen, NULL, 0, NULL, 0);
  if (!err) err = gcry_kdf_compute(hd, NULL);
  if (!err) err = gcry_kdf_final(hd, hashlen, hash);
  if (hd != NULL) gcry_kdf_close(hd);
  return err ? MC_ARGON2_ERROR : ARGON2_OK;
}

#endif

/*
** Random numbers
** --------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, GCRYPT)

SQLITE_PRIVATE void
chacha20_rng(void* out, size_t n)
{
  gcry_randomize(out, n, GCRY_STRONG_RANDOM);
}

#endif

static int
mcGcryptInit(void)
{
  /* Required before any other function; the application may have done it already */
  if (gcry_check_version(GCRYPT_VERSION) == NULL)
  {
    sqlite3_log(SQLITE_ERROR, "sqlite3mc: libgcrypt is older than the version it was compiled with");
    return SQLITE_ERROR;
  }
  return SQLITE_OK;
}
