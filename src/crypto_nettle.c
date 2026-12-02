/*
** Name:        crypto_nettle.c
** Purpose:     Cryptographic primitives from nettle
** Author:      Contribution to SQLite3 Multiple Ciphers (author to be set by the maintainer)
** Created:     2026-12-02
** License:     MIT
*/

/*
** Included by crypto_external.c. nettle provides AES, ChaCha20, SHA-1/2,
** HMAC, PBKDF2, MD5 and RC4 (arcfour). It has no public interface for a raw
** Poly1305 (only Poly1305-AES and the ChaCha20-Poly1305 AEAD), no Argon2 and
** no random number generator that is seeded by the system.
**
** All nettle contexts are plain structures without pointers to allocated
** memory; nettle functions cannot fail. The contexts live in the memory of
** the caller and are erased by it (AES) or here.
**
** nettle defines macros for its function names (sha256_init is
** nettle_sha256_init, ...). Several of them have the same names as the
** functions of the bundled code that the cipher schemes call, so they are
** undefined, and the nettle functions are called by their real names.
**
** nettle 4 removed the length argument of the digest functions; NETTLE_DIGEST
** hides the difference.
*/

#include <nettle/version.h>
#include <nettle/aes.h>
#include <nettle/cbc.h>
#include <nettle/chacha.h>
#include <nettle/sha1.h>
#include <nettle/sha2.h>
#include <nettle/hmac.h>
#include <nettle/pbkdf2.h>
#include <nettle/md5.h>
#include <nettle/arcfour.h>

#if NETTLE_VERSION_MAJOR < 3 || (NETTLE_VERSION_MAJOR == 3 && NETTLE_VERSION_MINOR < 7)
#error "The nettle backend of SQLite3 Multiple Ciphers requires nettle 3.7 or later"
#endif

#if NETTLE_VERSION_MAJOR >= 4
#define NETTLE_DIGEST(fn, ctx, len, out) fn((ctx), (out))
#else
#define NETTLE_DIGEST(fn, ctx, len, out) fn((ctx), (len), (out))
#endif

#undef sha1_init
#undef sha1_update
#undef sha256_init
#undef sha256_update

/*
** AES (backend "nettle" of aes_core.c)
** ------------------------------------
** The state holds the expanded encryption and decryption keys.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_AES, NETTLE)

typedef struct
{
  union { struct aes128_ctx k128; struct aes256_ctx k256; } enc;
  union { struct aes128_ctx k128; struct aes256_ctx k256; } dec;
} McNettleAes;

#define SQLITE3MC_AES_EXT_NAME       "nettle"
#define SQLITE3MC_AES_EXT_STATE_SIZE sizeof(McNettleAes)

SQLITE_PRIVATE int
sqlite3mcAesExtAvailable(void)
{
  return 1;
}

SQLITE_PRIVATE int
sqlite3mcAesExtInit(void* state, const unsigned char* key, int keyLen, int flags)
{
  McNettleAes* s = (McNettleAes*) state;
  if (keyLen == 16)
  {
    if (flags & 1) nettle_aes128_set_encrypt_key(&s->enc.k128, key);
    if (flags & 2) nettle_aes128_set_decrypt_key(&s->dec.k128, key);
  }
  else
  {
    if (flags & 1) nettle_aes256_set_encrypt_key(&s->enc.k256, key);
    if (flags & 2) nettle_aes256_set_decrypt_key(&s->dec.k256, key);
  }
  return 0;
}

SQLITE_PRIVATE int
sqlite3mcAesExtCbcEncrypt(const void* state, int keyLen, const unsigned char iv[16], unsigned char* buf, size_t len)
{
  const McNettleAes* s = (const McNettleAes*) state;
  uint8_t ivec[16];
  memcpy(ivec, iv, 16);
  if (keyLen == 16)
    nettle_cbc_encrypt(&s->enc.k128, (nettle_cipher_func*) nettle_aes128_encrypt, 16, ivec, len, buf, buf);
  else
    nettle_cbc_encrypt(&s->enc.k256, (nettle_cipher_func*) nettle_aes256_encrypt, 16, ivec, len, buf, buf);
  return 0;
}

SQLITE_PRIVATE int
sqlite3mcAesExtCbcDecrypt(const void* state, int keyLen, const unsigned char iv[16], unsigned char* buf, size_t len)
{
  const McNettleAes* s = (const McNettleAes*) state;
  uint8_t ivec[16];
  memcpy(ivec, iv, 16);
  if (keyLen == 16)
    nettle_cbc_decrypt(&s->dec.k128, (nettle_cipher_func*) nettle_aes128_decrypt, 16, ivec, len, buf, buf);
  else
    nettle_cbc_decrypt(&s->dec.k256, (nettle_cipher_func*) nettle_aes256_decrypt, 16, ivec, len, buf, buf);
  return 0;
}

SQLITE_PRIVATE int
sqlite3mcAesExtEncryptBlocks(const void* state, int keyLen, const unsigned char* in, unsigned char* out, size_t nblocks)
{
  const McNettleAes* s = (const McNettleAes*) state;
  if (keyLen == 16)
    nettle_aes128_encrypt(&s->enc.k128, nblocks * 16, out, in);
  else
    nettle_aes256_encrypt(&s->enc.k256, nblocks * 16, out, in);
  return 0;
}

#endif

/*
** ChaCha20 (96-bit nonce, 32-bit block counter: chacha_crypt32)
** -------------------------------------------------------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, NETTLE)

SQLITE_PRIVATE void
chacha20_xor(void* buffer, size_t n, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
  struct chacha_ctx ctx;
  uint8_t ctr[4];
  ctr[0] = (uint8_t) counter;
  ctr[1] = (uint8_t) (counter >> 8);
  ctr[2] = (uint8_t) (counter >> 16);
  ctr[3] = (uint8_t) (counter >> 24);
  nettle_chacha_set_key(&ctx, key);
  nettle_chacha_set_nonce96(&ctx, nonce);
  nettle_chacha_set_counter32(&ctx, ctr);
  nettle_chacha_crypt32(&ctx, n, (uint8_t*) buffer, (const uint8_t*) buffer);
  sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
}

#endif

/*
** SHA-1, SHA-256, SHA-512, HMAC and PBKDF2
** ----------------------------------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_SHA, NETTLE)

#define SHA1_DIGEST_SIZE   20
#define SHA256_DIGEST_SIZE 32
#define SHA512_DIGEST_SIZE 64

typedef struct sha1_ctx   sha1_ctx;
typedef struct sha256_ctx sha256_ctx;

SQLITE_PRIVATE void sha1_init(sha1_ctx* ctx) { nettle_sha1_init(ctx); }
SQLITE_PRIVATE void sha1_update(sha1_ctx* ctx, const void* p, size_t len) { nettle_sha1_update(ctx, len, (const uint8_t*) p); }
SQLITE_PRIVATE void sha1_final(sha1_ctx* ctx, uint8_t digest[SHA1_DIGEST_SIZE])
{
  NETTLE_DIGEST(nettle_sha1_digest, ctx, SHA1_DIGEST_SIZE, digest);
}

SQLITE_PRIVATE void sha256_init(sha256_ctx* ctx) { nettle_sha256_init(ctx); }
SQLITE_PRIVATE void sha256_update(sha256_ctx* ctx, const unsigned char* message, unsigned int len) { nettle_sha256_update(ctx, len, message); }
SQLITE_PRIVATE void sha256_final(sha256_ctx* ctx, unsigned char* digest)
{
  NETTLE_DIGEST(nettle_sha256_digest, ctx, SHA256_DIGEST_SIZE, digest);
}

SQLITE_PRIVATE void
sha256(const unsigned char* message, unsigned int len, unsigned char* digest)
{
  struct sha256_ctx ctx;
  nettle_sha256_init(&ctx);
  nettle_sha256_update(&ctx, len, message);
  NETTLE_DIGEST(nettle_sha256_digest, &ctx, SHA256_DIGEST_SIZE, digest);
  sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
}

SQLITE_PRIVATE void
sha512(const unsigned char* message, unsigned int len, unsigned char* digest)
{
  struct sha512_ctx ctx;
  nettle_sha512_init(&ctx);
  nettle_sha512_update(&ctx, len, message);
  NETTLE_DIGEST(nettle_sha512_digest, &ctx, SHA512_DIGEST_SIZE, digest);
  sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha1(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                     uint32_t iterations, uint8_t* out, size_t nout)
{
  nettle_pbkdf2_hmac_sha1(npw, pw, iterations, nsalt, salt, nout, out);
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha256(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                       uint32_t iterations, uint8_t* out, size_t nout)
{
  nettle_pbkdf2_hmac_sha256(npw, pw, iterations, nsalt, salt, nout, out);
}

SQLITE_PRIVATE void
fastpbkdf2_hmac_sha512(const uint8_t* pw, size_t npw, const uint8_t* salt, size_t nsalt,
                       uint32_t iterations, uint8_t* out, size_t nout)
{
  nettle_pbkdf2_hmac_sha512(npw, pw, iterations, nsalt, salt, nout, out);
}

/* HMAC over in || in2 (in2 may be NULL); 0 SHA-1, 1 SHA-256, 2 SHA-512 */
SQLITE_PRIVATE void
sqlcipher_hmac(int algorithm, unsigned char* key, int nkey, unsigned char* in, int in_sz,
               unsigned char* in2, int in2_sz, unsigned char* out)
{
  switch (algorithm)
  {
    case 0:
    {
      struct hmac_sha1_ctx ctx;
      nettle_hmac_sha1_set_key(&ctx, (size_t) nkey, key);
      nettle_hmac_sha1_update(&ctx, (size_t) in_sz, in);
      if (in2 != NULL) nettle_hmac_sha1_update(&ctx, (size_t) in2_sz, in2);
      NETTLE_DIGEST(nettle_hmac_sha1_digest, &ctx, SHA1_DIGEST_SIZE, out);
      sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
      break;
    }
    case 1:
    {
      struct hmac_sha256_ctx ctx;
      nettle_hmac_sha256_set_key(&ctx, (size_t) nkey, key);
      nettle_hmac_sha256_update(&ctx, (size_t) in_sz, in);
      if (in2 != NULL) nettle_hmac_sha256_update(&ctx, (size_t) in2_sz, in2);
      NETTLE_DIGEST(nettle_hmac_sha256_digest, &ctx, SHA256_DIGEST_SIZE, out);
      sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
      break;
    }
    case 2:
    default:
    {
      struct hmac_sha512_ctx ctx;
      nettle_hmac_sha512_set_key(&ctx, (size_t) nkey, key);
      nettle_hmac_sha512_update(&ctx, (size_t) in_sz, in);
      if (in2 != NULL) nettle_hmac_sha512_update(&ctx, (size_t) in2_sz, in2);
      NETTLE_DIGEST(nettle_hmac_sha512_digest, &ctx, SHA512_DIGEST_SIZE, out);
      sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
      break;
    }
  }
}

#endif /* SHA */

/*
** MD5
** ---
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_MD5, NETTLE)

#define MD5_HASHBYTES 16

typedef struct md5_ctx MD5_CTX;

static void MD5_Init(MD5_CTX* ctx) { nettle_md5_init(ctx); }
static void MD5_Update(MD5_CTX* ctx, const void* data, unsigned long size) { nettle_md5_update(ctx, size, (const uint8_t*) data); }
static void MD5_Final(unsigned char* result, MD5_CTX* ctx)
{
  NETTLE_DIGEST(nettle_md5_digest, ctx, MD5_HASHBYTES, result);
  sqlite3mcSecureZeroMemory(ctx, sizeof(*ctx));
}

#endif

/*
** RC4 (arcfour)
** -------------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RC4, NETTLE)

SQLITE_PRIVATE void
sqlite3mcRC4(unsigned char* key, int keylen, unsigned char* textin, int textlen, unsigned char* textout)
{
  struct arcfour_ctx ctx;
  nettle_arcfour_set_key(&ctx, (size_t) keylen, key);
  nettle_arcfour_crypt(&ctx, (size_t) textlen, textout, textin);
  sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
}

#endif
