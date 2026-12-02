/*
** Name:        crypto_sodium.c
** Purpose:     Cryptographic primitives from libsodium
** Author:      Contribution to SQLite3 Multiple Ciphers (author to be set by the maintainer)
** Created:     2026-12-02
** License:     MIT
*/

/*
** Included by crypto_external.c. libsodium provides ChaCha20, Poly1305,
** Argon2id and random numbers. The bundled ChaCha20/Poly1305 code
** (chacha20/) is itself taken from libsodium, so this backend replaces it by
** the same code in the library of the system.
**
** sodium_init() must have been called before any other function of
** libsodium; mcSodiumInit() does that (it can be called any number of times,
** also by the application).
*/

#include <sodium.h>

/* Not used here; the bundled AEGIS code defines its own */
#undef CRYPTO_ALIGN

/*
** ChaCha20 (IETF variant: 96-bit nonce, 32-bit block counter)
** -----------------------------------------------------------
** libsodium aborts if the block counter would wrap; the callers never let
** that happen (see chacha20_counter_wraps()).
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_CHACHA20, SODIUM)

SQLITE_PRIVATE void
chacha20_xor(void* buffer, size_t n, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
  crypto_stream_chacha20_ietf_xor_ic((unsigned char*) buffer, (const unsigned char*) buffer,
                                     (unsigned long long) n, nonce, counter, key);
}

#endif

/*
** Poly1305
** --------
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_POLY1305, SODIUM)

SQLITE_PRIVATE void
poly1305(const uint8_t* msg, size_t n, const uint8_t key[32], uint8_t tag[16])
{
  crypto_onetimeauth_poly1305(tag, msg, (unsigned long long) n, key);
}

#endif

/*
** Argon2id
** --------
** crypto_pwhash() computes Argon2id version 1.3 with one lane only and
** requires a salt of exactly crypto_pwhash_SALTBYTES (16) bytes, which is the
** salt length of all cipher schemes of SQLite3MC. A database that was created
** with pcost > 1 cannot be opened with this backend (the key derivation
** reports an error); the default is pcost = 1.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_ARGON2, SODIUM)

SQLITE_PRIVATE int
argon2id_hash_raw(const uint32_t t_cost, const uint32_t m_cost, const uint32_t parallelism,
                  const void* pwd, const size_t pwdlen, const void* salt, const size_t saltlen,
                  void* hash, const size_t hashlen)
{
  if (parallelism != 1 || saltlen != crypto_pwhash_SALTBYTES)
  {
    return MC_ARGON2_ERROR;
  }
  return (crypto_pwhash((unsigned char*) hash, (unsigned long long) hashlen,
                        (const char*) pwd, (unsigned long long) pwdlen, (const unsigned char*) salt,
                        (unsigned long long) t_cost, (size_t) m_cost * 1024,
                        crypto_pwhash_ALG_ARGON2ID13) == 0) ? ARGON2_OK : MC_ARGON2_ERROR;
}

#endif

/*
** Random numbers
** --------------
** randombytes_buf() takes the numbers from the kernel (getrandom() on Linux,
** arc4random_buf() on the BSDs and macOS); it never fails.
*/
#if MC_CRYPTO_IS(SQLITE3MC_CRYPTO_RNG, SODIUM)

SQLITE_PRIVATE void
chacha20_rng(void* out, size_t n)
{
  randombytes_buf(out, n);
}

#endif

static int
mcSodiumInit(void)
{
  /* 0: initialized now, 1: was initialized before, -1: failure */
  if (sodium_init() < 0)
  {
    sqlite3_log(SQLITE_ERROR, "sqlite3mc: sodium_init() failed");
    return SQLITE_ERROR;
  }
  return SQLITE_OK;
}
