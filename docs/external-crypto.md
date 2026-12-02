# Building with the crypto libraries of the system

SQLite3 Multiple Ciphers bundles the implementations of all the cryptographic
primitives that its cipher schemes use. Linux and BSD distributions (Debian,
Fedora, Arch, Alpine, the BSD ports trees, ...) do not accept embedded copies
of libraries that they ship themselves, and they want security fixes to come
from the system library. This branch makes it possible to take each primitive
either from the bundled code (the default, unchanged) or from a crypto
library of the system: OpenSSL 3, libsodium, nettle, libgcrypt or libargon2.

This note is for the maintainer: what changed, why, how to build and test it,
and what is open.

## 1. The primitives and the libraries that provide them

Each row is a primitive as the cipher schemes use it, with the exact semantics
that are needed; each column says whether a library provides exactly that.

| Primitive (bundled code) | Used by | OpenSSL 3 | libsodium | nettle | libgcrypt | libargon2 |
|---|---|---|---|---|---|---|
| AES-128/256 block cipher, CBC (`rijndael.c`, BearSSL `ct`/`ct64`, `aes_hardware.c`, `aes_hw_blocks.c`, vpaes) | aes128cbc, aes256cbc, sqlcipher, aes256gcm (via `aes_gcm.c`) | yes (EVP, AES-NI/VAES, vpaes/bsaes) | no (only AES-256-GCM, on AES-NI CPUs) | yes (`aes128/256_*`, `cbc_*`) | yes | – |
| AES-256-GCM-SIV, XAES-256-GCM, GHASH/POLYVAL (`aes_gcm.c`, project code) | aes256gcm | GCM-SIV only (3.2+), no XAES | no | GCM-SIV (`siv_gcm`, 3.9+), no XAES | GCM-SIV (1.10+), no XAES | – |
| ChaCha20, RFC 8439 layout: 96-bit nonce, 32-bit block counter (`chacha20poly1305.c` sqleet code, `chacha20/` = libsodium copy) | chacha20, temporary files, VLE, bundled RNG | yes (`EVP_chacha20`, IV = counter‖nonce) | yes (`crypto_stream_chacha20_ietf_xor_ic`) | yes (`chacha_set_nonce96` + `chacha_set_counter32`, 3.7+) | yes (16-byte IV = counter‖nonce) | – |
| Poly1305, raw one-time MAC (`chacha20poly1305.c`, `chacha20/` donna/SSE2) | chacha20, VLE | yes (`EVP_MAC` "POLY1305") | yes (`crypto_onetimeauth_poly1305`) | **no** public raw Poly1305 (only Poly1305-AES and the AEAD) | yes (`GCRY_MAC_POLY1305`) | – |
| SHA-1, SHA-256, SHA-512 (`sha1.c`, `sha2.c`) | rc4 (SHA-1), aes256cbc, key ids, VLE | yes | SHA-256/512 only, **no SHA-1** | yes | yes | – |
| HMAC-SHA1/256/512 (`fastpbkdf2.c`) | sqlcipher page HMAC | yes (`EVP_MAC` "HMAC") | no SHA-1 | yes | yes | – |
| PBKDF2-HMAC-SHA1/256/512 (`fastpbkdf2.c`) | chacha20, sqlcipher, aes256gcm, VLE | yes (`PKCS5_PBKDF2_HMAC`) | **no** | yes (`pbkdf2_hmac_*`) | yes (`gcry_kdf_derive`) | – |
| MD5 (`md5.c`) | aes128cbc, aes256cbc (IV derivation) | yes (default provider; not in FIPS mode) | no | yes | yes (not in FIPS mode) | – |
| RC4 (`codec_algos.c`, 30 lines of project code) | rc4, aes128cbc key derivation | only in the **legacy provider** | no | yes (`arcfour`) | yes (keys of 5 bytes or more) | – |
| Argon2id (`argon2/` = copy of the reference implementation, i.e. libargon2) | aegis, aes256gcm | yes, 3.2+ (`EVP_KDF` "ARGON2ID") | **one lane only** (`crypto_pwhash`), 16-byte salt only | no | yes, 1.10+ (`GCRY_KDF_ARGON2`) | yes (same code and API) |
| Random numbers (`csprng_entropy.c`: ChaCha20 DRBG seeded from the OS) | salts, nonces | yes (`RAND_bytes`) | yes (`randombytes_buf`) | no (Yarrow/DRBG must be seeded by the caller) | yes (`gcry_randomize`) | – |
| Ascon-128 AEAD, Ascon hash and PBKDF2 (`ascon/`, reference implementation) | ascon128, VLE | no | no | no | no | – |
| AEGIS-128L/256 and the x2/x4 variants (`aegis/` = copy of libaegis) | aegis | no | 128L and 256 only (1.0.19+), no x2/x4, no unauthenticated decryption, no keystream function | no | no | – |

Not in this list because they are not cryptographic code of SQLite3MC:
`shathree.c` (SQLite's own SHA-3 SQL function), and `miniz.c` (a zlib
replacement; see open question 6).

### What has no common system library, and what to do about it

* **Ascon-128** (cipher ascon128 and the ascon128 algorithm of the VLE): none
  of the libraries above implements Ascon, also not the NIST SP 800-232 version
  (which is in any case a different algorithm from the Ascon-128 v1.2 that the
  existing databases use). There is no Ascon library packaged by Debian,
  Fedora, Alpine or Arch (checked, see section 5).
* **AEGIS**: libsodium (1.0.19 or later) has AEGIS-128L and AEGIS-256 with the
  same 256-bit tag, but not the x2/x4 variants, and not the two other functions
  that `cipher_aegis.c` needs: the keystream (`aegisXXX_stream`, used for the
  per-page key) and the decryption without tag check (`hmac_check=0`, recovery
  mode). libaegis itself, the upstream of the bundled copy, is not packaged by
  the four distributions (checked).

**Recommendation: keep both bundled.** A distribution can justify this the
same way it justifies other algorithms that no packaged library provides: the
code is not a copy of a library in the archive (the policies are about
duplicating *packaged* libraries), it is small, self-contained reference code
used only for these two cipher schemes, and the package can document it
(Debian: `debian/copyright` lists `src/ascon/*` and `src/aegis/*` with their
licenses; Fedora: `Provides: bundled(ascon-c)` and `Provides: bundled(libaegis)`).
If libaegis gets packaged later, adding it as a backend is a small change of
the same kind as the others (its API is the one that `cipher_aegis.c` already
calls). A distribution that does not want the bundled code at all can build
with `-DHAVE_CIPHER_ASCON128=0 -DHAVE_CIPHER_AEGIS=0` (the VLE then supports
ChaCha20 only).

* **XAES-256-GCM and the GCM-SIV/XAES modes**: `aes_gcm.c` is project code (no
  copy of a library), so it stays; with an external AES it runs on top of the
  library's AES. Using the library's own AES-GCM-SIV would be possible
  (OpenSSL 3.2+, nettle 3.9+, libgcrypt 1.10+), but it does not cover XAES or
  the recovery mode (`hmac_check=0`), and the GHASH code is not a library copy,
  so it was not done.
* **RC4** stays bundled in the OpenSSL configurations by default, because
  OpenSSL 3 has RC4 only in the "legacy" provider, which has to be installed
  and loaded (it is, on Debian and Fedora, but it is a run-time dependency that
  the RC4 scheme would add). The bundled RC4 is 30 lines of project code in
  `codec_algos.c`, not a library copy. `-DSQLITE3MC_CRYPTO_RC4=openssl` takes it
  from the legacy provider, which is loaded into a library context of its own.
* **Poly1305 with nettle**: nettle has no public interface for a raw Poly1305.
  With `SQLITE3MC_CRYPTO=nettle`, Poly1305 uses the portable sqleet code of
  `chacha20poly1305.c` (public domain, project code), not the libsodium copy.

## 2. Design

### One interface per primitive: the interface of the bundled code

Every primitive keeps the function names and signatures of its bundled code;
an external backend implements exactly these, so **no cipher scheme, VFS or
VLE code changes**:

| Primitive | Interface |
|---|---|
| AES | a new entry "external" in the backend table of `aes_core.c`, like the vpaes interface there: `sqlite3mcAesExt{Available,Init,CbcEncrypt,CbcDecrypt,EncryptBlocks}` and `SQLITE3MC_AES_EXT_STATE_SIZE` |
| ChaCha20 | `chacha20_xor()` |
| Poly1305 | `poly1305()` (the constant-time `poly1305_tagcmp()` is always the bundled one) |
| SHA/HMAC/PBKDF2 | `sha1_ctx`, `sha1_init/update/final`, `sha256_ctx`, `sha256_init/update/final`, `sha256()`, `sha512()`, `fastpbkdf2_hmac_sha1/256/512()`, `sqlcipher_hmac()` |
| MD5 | `MD5_CTX`, `MD5_Init/Update/Final` |
| RC4 | `sqlite3mcRC4()` |
| Argon2 | `argon2id_hash_raw()`, `ARGON2_OK` and the `ARGON2_MIN/MAX_*` limits |
| RNG | `chacha20_rng()` |

Selection is at compile time (`src/crypto_backend.h`): the macro
`SQLITE3MC_CRYPTO` chooses a library for all primitives, and
`SQLITE3MC_CRYPTO_{AES,CHACHA20,POLY1305,SHA,MD5,RC4,ARGON2,RNG}` override
single ones. Each takes a value `SQLITE3MC_CRYPTO_LIB_{BUNDLED,OPENSSL,SODIUM,NETTLE,GCRYPT,LIBARGON2,OS}`.
A primitive that the base library does not provide stays bundled; a
per-primitive choice that the library cannot provide is a compile-time error.
`PRAGMA mc_crypto_info` reports the result, for example
`aes=openssl,chacha20=openssl,poly1305=openssl,sha=openssl,md5=openssl,rc4=bundled,argon2=libargon2,rng=openssl`.

`sqlite3mc.c` includes the bundled file of a primitive only when it is
selected, and `src/crypto_external.c` (which includes
`crypto_{openssl,sodium,nettle,gcrypt}.c` as needed) otherwise. The libsodium
copy in `src/chacha20/` is included only when both ChaCha20 and Poly1305 are
bundled and libsodium is not linked (its function names would clash). In an
OpenSSL or "system" build no bundled code of AES, ChaCha20, Poly1305, SHA,
MD5, PBKDF2, Argon2 or the RNG is compiled (checked with `nm`: no BearSSL,
Rijndael, BLAKE2b, sodium or sqleet symbols in `libsqlite3mc.so`).

Files:

* `src/crypto_backend.h` – macros, defaults, checks; documentation of the interface.
* `src/crypto_external.c` – shared part: OS random numbers, Argon2 constants,
  known-answer self-tests, `sqlite3mcCryptoInit/Shutdown`.
* `src/crypto_openssl.c`, `crypto_sodium.c`, `crypto_nettle.c`, `crypto_gcrypt.c` – glue code.
* Small `#if` guards in `sqlite3mc.c`, `chacha20poly1305.c`, `codec_algos.c`,
  `aes_core.c`; `aes_gcm.c` encrypts 64 instead of 8 counter blocks per call
  when the AES is external (each library call has a fixed set-up cost).
* `cipher_config.c`: `PRAGMA mc_crypto_info`.

### Errors

Most bundled functions return `void`; an external library can fail (out of
memory, or an algorithm disabled by policy, such as MD5 in FIPS mode). So:

1. `sqlite3mc_initialize()` (called by `sqlite3_initialize()`) first runs
   `sqlite3mcCryptoInit()`: it initializes the libraries (`sodium_init()`,
   `gcry_check_version()`, fetching the OpenSSL algorithms, loading the legacy
   provider if RC4 is from OpenSSL) and runs a **known-answer test of every
   external primitive**. If one fails, `sqlite3_initialize()` fails with
   `SQLITE_ERROR` and `sqlite3_log()` names the primitive.
2. After that, a failure inside a `void` primitive calls `abort()`, like the
   bundled RNG already does when the OS gives no entropy. Nothing ever
   continues with unencrypted or wrongly encrypted data. The functions that
   return an error code (AES, Argon2) report it normally.

### Security properties

* **Zeroisation / `SQLITE3MC_SECURE_MEMORY`**: `AesCtx` is plain data (it is
  copied with `memcpy` in `cipher_aes256gcm.c` and erased with
  `sqlite3mcSecureZeroMemory`), so the OpenSSL and libgcrypt backends keep only
  the raw key in it (as sensitive as the key schedule it replaces) and create a
  library context per call; the libraries erase their contexts when they are
  freed (`EVP_CIPHER_CTX_free` cleanses, `gcry_cipher_close` wipes). nettle
  contexts live in our memory and are erased by us. Stack copies of keys in the
  glue (nettle ChaCha20/HMAC/arcfour contexts) are erased. Memory that the
  libraries allocate does not go through SQLite's allocator, so
  `SQLITE3MC_SECURE_MEMORY` does not cover it; the libraries clear their own
  key material, which is the guarantee that matters.
* **Constant time**: OpenSSL uses AES-NI/VAES, ARMv8, s390x CPACF or the
  constant-time vpaes/bsaes code where there is no AES instruction; this is no
  worse than the bundled hardware/BearSSL choice. **nettle and libgcrypt fall
  back to table-based AES** on CPUs without AES instructions (the bundled code
  would use constant-time BearSSL there); that is a property of those
  libraries that a distribution accepts for all its users of them – it is why
  "system" uses OpenSSL. ChaCha20, Poly1305, SHA-2, HMAC are constant-time in
  all libraries. The tag comparison stays the bundled constant-time code.
* **Random numbers**: OpenSSL `RAND_bytes`, libsodium `randombytes_buf`
  (getrandom/arc4random), libgcrypt `gcry_randomize(GCRY_STRONG_RANDOM)`, or for
  `SQLITE3MC_CRYPTO_RNG=OS` (the default with nettle): `getrandom()` on Linux,
  `arc4random_buf()` on the BSDs and macOS, `getentropy()` elsewhere. All are
  safe across `fork()` without the pid check that the bundled DRBG needs.
* **Library context**: OpenSSL is used in the default library context, so the
  system's provider configuration and crypto policy apply; only the RC4 legacy
  provider is loaded into a private context, so the application's default
  context is not changed.

## 3. Build options

### CMake

```
-DSQLITE3MC_CRYPTO=bundled|system|openssl|sodium|nettle|gcrypt   (default: bundled)
-DSQLITE3MC_CRYPTO_AES=...      -DSQLITE3MC_CRYPTO_CHACHA20=...  -DSQLITE3MC_CRYPTO_POLY1305=...
-DSQLITE3MC_CRYPTO_SHA=...      -DSQLITE3MC_CRYPTO_MD5=...       -DSQLITE3MC_CRYPTO_RC4=...
-DSQLITE3MC_CRYPTO_ARGON2=...   -DSQLITE3MC_CRYPTO_RNG=...
   values: bundled openssl sodium nettle gcrypt, libargon2 (Argon2), os (RNG); empty = follow SQLITE3MC_CRYPTO
```

The libraries are found with pkg-config (`libcrypto >= 3.0`, `libsodium >= 1.0.18`,
`nettle >= 3.7`, `libgcrypt >= 1.10`, `libargon2`); OpenSSL also with
`FindOpenSSL` (FreeBSD's base OpenSSL has no `.pc` file). Argon2 from OpenSSL
needs 3.2; with an older OpenSSL it stays bundled (or is an error if requested
explicitly). The logic is in `cmake/Sqlite3mcCrypto.cmake`; configure prints
a summary line `sqlite3mc crypto: aes=... argon2=...`.

LibreSSL 3.5 or later (OpenBSD's libcrypto; also packaged elsewhere) is
accepted as the "openssl" library too: `crypto_openssl.c` has a branch for
its OpenSSL 1.1 interface, and CMake and configure recognise it by
`LIBRESSL_VERSION_NUMBER` (its `libcrypto.pc` reports 2.0.0 on OpenBSD and
4.x elsewhere). Argon2 never comes from LibreSSL (it has none). Added by the
distro-packaging branch; see `docs/distro-packaging.md`, section 10.

CMake now installs `sqlite3mc.pc` as well (from the same `sqlite3mc.pc.in`).

### autoconf

```
./configure --with-crypto=bundled|system|openssl|sodium|nettle|gcrypt
            --with-crypto-aes=LIB --with-crypto-chacha20=LIB ... --with-crypto-rng=LIB
```

Same meaning and same pkg-config modules; OpenSSL also via `AC_CHECK_LIB`.

### Plain compiler (amalgamation)

```
cc -DSQLITE3MC_CRYPTO=SQLITE3MC_CRYPTO_LIB_OPENSSL \
   -DSQLITE3MC_CRYPTO_ARGON2=SQLITE3MC_CRYPTO_LIB_LIBARGON2 \
   -Isrc -Isrc/aegis/include -c src/sqlite3mc.c        # no -Isrc/argon2/include!
cc ... -lcrypto -largon2
```

Note: when Argon2 comes from a library, `src/argon2/include` must not be in
the include path before the system one (the build systems leave it out), or
the bundled `argon2.h` hides the installed one.

### The preset for distributions: `system`

`SQLITE3MC_CRYPTO=system` / `--with-crypto=system` = OpenSSL for AES,
ChaCha20, Poly1305, SHA/HMAC/PBKDF2, MD5 and random numbers, **libargon2** for
Argon2 (the bundled `argon2/` is a copy of exactly that library, and OpenSSL's
Argon2 needs 3.2, newer than Debian 12), bundled for RC4 (see above), Ascon and
AEGIS. Two dependencies that every distribution has, and no bundled copy of a
packaged library is compiled.

### pkg-config

`sqlite3mc.pc` gets `Requires.private: libcrypto libargon2` (the modules found
by pkg-config) and, for libraries found without pkg-config, `Libs.private: -lcrypto`,
so `pkg-config --static --libs sqlite3mc` is complete. Nothing changes for
shared linking.

### premake

Not changed: the premake projects target Visual Studio and MinGW, where the
distribution argument does not apply; adding the options there is possible
(the same `-D` macros and libraries) if wanted.

## 4. What stays bundled, and why

* Ascon-128 and AEGIS (all variants): no packaged library (section 1).
* RC4 in OpenSSL builds: OpenSSL 3 legacy provider; project code (selectable).
* Poly1305 in nettle builds: no public API in nettle; project (sqleet) code.
* The AES modes GCM-SIV/XAES and GHASH/POLYVAL: project code, no library has XAES.
* The constant-time tag comparison: project code, 16 lines.
* Everything, if `SQLITE3MC_CRYPTO` is not set: the default is unchanged.

## 5. Test results

All scripts and raw outputs are in the review artifacts
(`review-artifacts/external-crypto/`, with a README). Configurations:
`bundled`, `openssl`, `system` (OpenSSL + libargon2), `sodium`, `nettle`,
`gcrypt`, and mixed ones: `nettle+sodium` (nettle with Poly1305, Argon2 and
RNG from libsodium), `openssl-rc4` (RC4 from the legacy provider, RNG from the
OS), `libargon2` (only Argon2 external), `chacha-only` (only ChaCha20 from
OpenSSL: bundled portable Poly1305), `poly-only` (only Poly1305 from libgcrypt).

**Confirmed (run):**

1. **Known-answer tests** (`cryptotest`, all configurations, x86-64 and s390x):
   SHA-1/256/512 one-shot and incremental, HMAC (RFC 2202/4231), PBKDF2 (RFC 6070
   and SHA-256/512), MD5 (RFC 1321), RC4 (RFC 6229), Argon2id (reference
   vectors; libsodium correctly refuses 8-byte salts and 2 lanes), AES-CBC
   (SP 800-38A) through `aes_core.c`, ChaCha20 and Poly1305 (RFC 8439), RNG
   sanity. The expected values were cross-checked with Python `hashlib` and
   `openssl kdf`. `aestest` (FIPS-197, SP 800-38A, CTS, XAES-256-GCM C2SP
   vectors, RFC 8452 GCM-SIV vectors) passes with the external AES backend.
2. **CI test programs** (`build-test.sh` set: 8 programs + 5 SQL scripts, 16
   runs) on Ubuntu 26.04 x86-64 (OpenSSL 3.5.5, libsodium 1.0.18, nettle
   3.10.2, libgcrypt 1.12.0, libargon2 20190702): all 16 pass for every
   configuration above. One `nettle` run had a `threadtest` segfault; see 6.
3. **ASan + UBSan** (`-fsanitize=address,undefined -fno-sanitize-recover=undefined`)
   for bundled, openssl, system, sodium, nettle, gcrypt: all pass except one
   `threadtest` leak report in the sodium run; see 6.
4. **Cross-compatibility** (`xcompat`): 32 cipher configurations (aes128cbc and
   aes256cbc with legacy 0/1, chacha20 with legacy 0/1 and plaintext header,
   SQLCipher legacy 1–4, SHA-256 variant, default and plaintext header, rc4,
   ascon128, all six AEGIS variants, AEGIS with pcost=2, aes256gcm GCM-SIV and
   XAES with Argon2id and PBKDF2, plaintext header, and defaults of each
   scheme). For each, a rollback-journal database and a WAL database whose last
   transactions exist only in the -wal file; plus VLE values (chacha20 and
   ascon128, with and without scope). Build A writes; build B verifies every
   row and `integrity_check`, adds rows, **rekeys**, appends WAL frames and VLE
   values; build A verifies. Both directions, bundled ⇄ each of the 10 external
   configurations: **0 failures** (65 + 193 + 65 checks per direction). With
   libsodium Argon2 the pcost=2 database is refused with an error (checked),
   as documented.
5. **Big-endian** (s390x, `qemu-s390x`, static build against the Debian 13
   s390x packages: OpenSSL 3.5, libargon2): CI set passes for bundled, openssl,
   system (16/16 each); `xcompat` x86-64 bundled ⇄ s390x openssl and ⇄ s390x
   system, both directions, 0 failures – databases move between endiannesses
   and libraries.
6. **Pre-existing, not caused by this branch**: `threadtest` fails
   intermittently on `main` (e7c32ac) as well. Under ASan both builds report a
   leak of schema memory in about 1 run in 5 (main 3/20, branch 5/20, run side
   by side); a plain build segfaulted in 1 of 30 runs both for the branch's
   bundled and nettle builds under heavy load (0 of 40 for `main` at lower
   load). Worth a separate look (attach race in the test, see commit 0278fa5).
7. **Distributions** (podman, native packages; CMake `-DSQLITE3MC_CRYPTO=system`
   build, install, `sqlite3mc.pc` and `PRAGMA mc_crypto_info` check, then
   cryptotest, aestest, rekeytest, vfsstacktest and the 5 SQL scripts for each
   of bundled, openssl, system, sodium, nettle, gcrypt):

   | distribution | OpenSSL | libsodium | nettle | libgcrypt | libargon2 | result |
   |---|---|---|---|---|---|---|
   | Fedora 45 | 4.0.3 | 1.0.22 | 4.0 | 1.12.2 | 20190702 | all pass (6 × 9 runs) |
   | Debian 13 (trixie) | 3.5.9 | 1.0.18 | 3.10.1 | 1.11.0 | 20190702 | all pass |
   | Alpine 3.24 (musl) | 3.5.10 | 1.0.22 | 3.10.2 | 1.12.2 | 20190702 | all pass (with `-std=gnu17`, see open question 10) |
   | Arch Linux | 4.1.1 | 1.0.22 | 4.0 | 1.12.4 | 20190702 | all pass |

   In each, the CMake "system" build resolved to `aes=openssl ... argon2=libargon2`,
   installed a `sqlite3mc.pc` with `Requires.private: libcrypto libargon2`, and
   `PRAGMA mc_crypto_info` of the installed shell matched. This covers OpenSSL
   4.x and nettle 4.x, which are newer than anything on the development host.
   None of the four distributions packages libaegis or an Ascon library.
8. **FreeBSD 14.5** (KVM; base system only, as no root for `pkg` was available
   in the image: clang, OpenSSL 3.0.22 without a `.pc` file): bundled, openssl
   (Argon2 then stays bundled, as OpenSSL 3.0 has none) and openssl with RC4
   from the legacy provider and the `arc4random_buf` RNG: cryptotest, aestest,
   rekeytest, vfsstacktest pass; `xcompat` bundled ⇄ openssl and ⇄
   openssl-rc4-os, both directions, 0 failures. The CMake and autoconf builds
   on FreeBSD were not run (no cmake without `pkg`; left for task 3).
9. **Build systems** on Ubuntu: CMake and autoconf (`autoreconf -fi`,
   `configure --with-crypto=system`) build, install and link
   `libsqlite3mc.so` against `libcrypto.so.3` and `libargon2.so.1`; `nm` shows
   no bundled crypto symbols; `sqlite3mc.pc` has `Requires.private: libcrypto
   libargon2`; `pkg-config --static --libs sqlite3mc` resolves the whole chain.

**Speed** (`bench`: 10000 rows of 4000 bytes, write once, read twice with a
256 KiB cache, MB/s of page data; x86-64 with AES-NI/AVX2, machine shared
with other jobs, so ±15 %):

| scheme | bundled w/r | openssl w/r | sodium w/r | nettle w/r | gcrypt w/r |
|---|---|---|---|---|---|
| aes128cbc | 410 / 652 | 298 / 583 | 386 / 606 | 320 / 681 | 388 / 654 |
| aes256cbc | 355 / 545 | 296 / 580 | 352 / 598 | 309 / 632 | 374 / 689 |
| chacha20 | 334 / 387 | 371 / 523 | 382 / 451 | 210 / 257 | 77 / 130 |
| sqlcipher-v4 | 129 / 165 | 155 / 222 | 125 / 157 | 124 / 158 | 53 / 85 |
| rc4 | 152 / 167 | 152 / 168 | 144 / 165 | 214 / 232 | 145 / 154 |
| ascon128 | 169 / 191 | 159 / 188 | 166 / 178 | 153 / 172 | 96 / 193 |
| aegis-256 | 594 / 827 | 508 / 740 | 521 / 715 | 640 / 795 | 156 / 813 |
| aes-256-gcm-siv | 246 / 291 | 194 / 211 | 240 / 283 | 262 / 299 | 38 / 47 |
| xaes-256-gcm | 319 / 393 | 237 / 321 | 292 / 371 | 302 / 397 | 39 / 51 |

(In the sodium column AES is still bundled, so it shows the noise level.)
With OpenSSL, ChaCha20 and SQLCipher are faster than bundled; AES-CBC writes
and GCM-SIV/XAES are about 20–25 % slower (one EVP context per call; see open
question 2). nettle's ChaCha20 is slower because Poly1305 falls back to the
portable code. libgcrypt is 3–8× slower (a handle per call, and an expensive
strong RNG call per page nonce), see open question 9.

## 6. Open questions

1. **FIPS mode** (RHEL, Fedora with `fips=1`; not tested here): the FIPS
   provider is expected to refuse MD5 (aes128cbc, aes256cbc), RC4 and
   probably PBKDF2 with very few iterations (SQLCipher derives its HMAC key
   with 2). The self-test at initialization would then make
   `sqlite3_initialize()` fail for the whole library.
   A refinement would be to disable only the cipher schemes whose primitives
   failed (skip their registration). Not done; the maintainer may prefer it.
2. **Per-call contexts**: OpenSSL and libgcrypt AES contexts are created for
   every call because `AesCtx` must be copyable plain data. A context cache in
   `AesCtx` would need a clone/free hook in the cipher descriptor (or in
   `cipher_aes256gcm.c`'s clone). Speed is in section 5.
3. **libsodium Argon2 with more than one lane**: databases created with
   `pcost > 1` cannot be opened by a libsodium build (clean error, tested).
   Use libargon2 or OpenSSL for Argon2 if that matters.
4. **AEGIS from libsodium**: could cover aegis-128l and aegis-256 if the
   keystream function and the recovery mode are emulated (encrypting zeros
   gives the keystream; unauthenticated decryption has no equivalent). Not done.
5. **nettle 4** removed the length argument of the digest functions; the glue
   handles it with `NETTLE_VERSION_MAJOR` (tested with nettle 4.0 on Fedora 45
   and Arch, and nettle 3.10 on Ubuntu/Debian).
6. `miniz.c` is an embedded zlib replacement; it is only used with
   `SQLITE3MC_USE_MINIZ` (the build systems use the system zlib otherwise), so
   no change was made.
7. `PRAGMA mc_chacha20_hwaccel` has no effect when ChaCha20 or Poly1305 is not
   bundled (the library chooses its own code); it still accepts the options and
   returns the library name.
8. The ChaCha20 block counter: the libraries differ when the 32-bit counter
   overflows within one call (OpenSSL and libgcrypt carry into the nonce,
   libsodium aborts; the bundled code wraps). The callers never let the
   counter wrap (`chacha20_counter_wraps()`), so this does not matter today,
   but a new caller must keep that check.
9. **libgcrypt is slow** in this design (section 5): every call opens and
   closes a cipher/MAC handle, and `gcry_randomize(GCRY_STRONG_RANDOM)` per
   page nonce is expensive. OpenSSL is the recommended backend.
10. Unrelated to this branch, seen while testing: the CMake project and the
    autoconf script need a C++ compiler (`project()` enables CXX,
    `AC_PROG_CXX`), although everything is C; distribution containers without
    g++ fail at the configure step. `threadtest` fails intermittently on
    `main` as well (about 1 run in 20 a segfault, and under ASan about 1 in 2
    a leak of schema memory); see section 5. On Alpine (musl) with GCC 15,
    whose default is C23, `memory_secure.c` calls `memset_explicit()`, which
    musl does not declare, so the CMake build fails on `main` too (the test
    builds there used `-std=gnu17`; musl has `explicit_bzero()`).
