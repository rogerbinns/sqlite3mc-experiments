# Selection of the crypto implementation of each primitive: the bundled code
# (default) or a crypto library of the system. See docs/external-crypto.md and
# src/crypto_backend.h.
#
# Input (cache variables):
#   SQLITE3MC_CRYPTO            bundled | system | openssl | sodium | nettle | gcrypt
#                               "system" is the choice for Linux and BSD
#                               distributions: OpenSSL for everything it provides,
#                               libargon2 for Argon2, the bundled code only for
#                               Ascon, AEGIS and RC4.
#   SQLITE3MC_CRYPTO_<PRIM>     per-primitive override (empty: follow SQLITE3MC_CRYPTO)
#                               PRIM: AES CHACHA20 POLY1305 SHA MD5 RC4 ARGON2 RNG
#                               values: bundled openssl sodium nettle gcrypt
#                                       libargon2 (ARGON2 only) os (RNG only)
#
# Output:
#   SQLITE3MC_CRYPTO_DEFINITIONS   compile definitions (SQLITE3MC_CRYPTO_<PRIM>=...)
#   SQLITE3MC_CRYPTO_INCLUDE_DIRS  include directories of the libraries
#   SQLITE3MC_CRYPTO_LIBRARIES     libraries to link
#   SQLITE3MC_CRYPTO_ARGON2_BUNDLED  ON if the bundled Argon2 headers are needed
#   SQLITE3MC_PC_REQUIRES_PRIVATE  for sqlite3mc.pc (pkg-config modules)
#   SQLITE3MC_PC_LIBS_PRIVATE      for sqlite3mc.pc (libraries without a .pc file)

set(SQLITE3MC_CRYPTO "bundled" CACHE STRING
  "Crypto library for all primitives: bundled, system (OpenSSL + libargon2), openssl, sodium, nettle, gcrypt")
set_property(CACHE SQLITE3MC_CRYPTO PROPERTY STRINGS bundled system openssl sodium nettle gcrypt)

set(_MC_PRIMITIVES AES CHACHA20 POLY1305 SHA MD5 RC4 ARGON2 RNG)
foreach(_prim IN LISTS _MC_PRIMITIVES)
  set(SQLITE3MC_CRYPTO_${_prim} "" CACHE STRING
    "Implementation of ${_prim} (bundled, openssl, sodium, nettle, gcrypt, libargon2, os); empty: as SQLITE3MC_CRYPTO")
endforeach()

# Libraries that provide each primitive (the same table as in src/crypto_backend.h)
set(_MC_SUPPORT_AES      bundled openssl nettle gcrypt)
set(_MC_SUPPORT_CHACHA20 bundled openssl sodium nettle gcrypt)
set(_MC_SUPPORT_POLY1305 bundled openssl sodium gcrypt)
set(_MC_SUPPORT_SHA      bundled openssl nettle gcrypt)
set(_MC_SUPPORT_MD5      bundled openssl nettle gcrypt)
set(_MC_SUPPORT_RC4      bundled openssl nettle gcrypt)
set(_MC_SUPPORT_ARGON2   bundled libargon2 openssl sodium gcrypt)
set(_MC_SUPPORT_RNG      bundled os openssl sodium gcrypt)

string(TOLOWER "${SQLITE3MC_CRYPTO}" _mc_base)
if(NOT _mc_base MATCHES "^(bundled|system|openssl|sodium|nettle|gcrypt)$")
  message(FATAL_ERROR "SQLITE3MC_CRYPTO=${SQLITE3MC_CRYPTO}: use bundled, system, openssl, sodium, nettle or gcrypt")
endif()

# Default of each primitive: the base library if it provides the primitive,
# with the exceptions documented in src/crypto_backend.h
set(_mc_lib_of_base ${_mc_base})
if(_mc_base STREQUAL "system")
  set(_mc_lib_of_base openssl)
endif()
foreach(_prim IN LISTS _MC_PRIMITIVES)
  if(_mc_lib_of_base IN_LIST _MC_SUPPORT_${_prim})
    set(_mc_default_${_prim} ${_mc_lib_of_base})
  else()
    set(_mc_default_${_prim} bundled)
  endif()
endforeach()
if(_mc_lib_of_base STREQUAL "openssl")
  # RC4 is in the OpenSSL "legacy" provider only: bundled unless requested
  set(_mc_default_RC4 bundled)
endif()
if(_mc_lib_of_base STREQUAL "nettle")
  set(_mc_default_RNG os)
endif()
if(_mc_base STREQUAL "system")
  set(_mc_default_ARGON2 libargon2)
endif()

# Resolve the overrides
set(_mc_used_libs)
foreach(_prim IN LISTS _MC_PRIMITIVES)
  string(TOLOWER "${SQLITE3MC_CRYPTO_${_prim}}" _mc_req)
  if(_mc_req STREQUAL "")
    set(_mc_req ${_mc_default_${_prim}})
  endif()
  if(NOT _mc_req IN_LIST _MC_SUPPORT_${_prim})
    string(REPLACE ";" ", " _mc_list "${_MC_SUPPORT_${_prim}}")
    message(FATAL_ERROR "SQLITE3MC_CRYPTO_${_prim}=${_mc_req}: ${_prim} can come from ${_mc_list}")
  endif()
  set(_mc_impl_${_prim} ${_mc_req})
  if(NOT _mc_req MATCHES "^(bundled|os)$")
    list(APPEND _mc_used_libs ${_mc_req})
  endif()
endforeach()
list(REMOVE_DUPLICATES _mc_used_libs)

# Find the libraries: pkg-config first; OpenSSL also with FindOpenSSL (the
# OpenSSL of the FreeBSD base system has no .pc file)
set(SQLITE3MC_CRYPTO_INCLUDE_DIRS)
set(SQLITE3MC_CRYPTO_LIBRARIES)
set(SQLITE3MC_PC_REQUIRES_PRIVATE)
set(SQLITE3MC_PC_LIBS_PRIVATE)
if(_mc_used_libs)
  find_package(PkgConfig)
endif()

macro(_mc_find_pkg _lib _module)
  if(PKG_CONFIG_FOUND)
    pkg_check_modules(_MC_PC_${_lib} QUIET ${_module})
  endif()
  if(_MC_PC_${_lib}_FOUND)
    list(APPEND SQLITE3MC_CRYPTO_INCLUDE_DIRS ${_MC_PC_${_lib}_INCLUDE_DIRS})
    # The library names (-lfoo) and non-default directories, not the
    # resolved paths of _LINK_LIBRARIES: libargon2.pc lists "-lrt -ldl",
    # which CMake resolved to glibc's static librt.a and libdl.a stubs (the
    # development packages have no shared ones); the linker picks the files.
    foreach(_mc_dir IN LISTS _MC_PC_${_lib}_LIBRARY_DIRS)
      if(NOT _mc_dir IN_LIST CMAKE_C_IMPLICIT_LINK_DIRECTORIES)
        list(APPEND SQLITE3MC_CRYPTO_LIBRARIES "-L${_mc_dir}")
      endif()
    endforeach()
    list(APPEND SQLITE3MC_CRYPTO_LIBRARIES ${_MC_PC_${_lib}_LIBRARIES})
    string(REGEX REPLACE "[<>=].*" "" _mc_modname "${_module}")
    string(STRIP "${_mc_modname}" _mc_modname)
    list(APPEND SQLITE3MC_PC_REQUIRES_PRIVATE ${_mc_modname})
    set(_mc_found_${_lib} ON)
    set(_mc_version_${_lib} ${_MC_PC_${_lib}_VERSION})
  endif()
endmacro()

foreach(_lib IN LISTS _mc_used_libs)
  set(_mc_found_${_lib} OFF)
  if(_lib STREQUAL "openssl")
    _mc_find_pkg(openssl "libcrypto>=3.0")
    if(NOT _mc_found_openssl)
      find_package(OpenSSL 3.0 COMPONENTS Crypto)
      if(OpenSSL_FOUND)
        list(APPEND SQLITE3MC_CRYPTO_INCLUDE_DIRS ${OPENSSL_INCLUDE_DIR})
        list(APPEND SQLITE3MC_CRYPTO_LIBRARIES ${OPENSSL_CRYPTO_LIBRARY})
        list(APPEND SQLITE3MC_PC_LIBS_PRIVATE -lcrypto)
        set(_mc_found_openssl ON)
        set(_mc_version_openssl ${OPENSSL_VERSION})
      endif()
    endif()
    if(NOT _mc_found_openssl)
      # LibreSSL of OpenBSD reports the version 2.0.0 (in libcrypto.pc and
      # opensslv.h) for compatibility: accept it below if it is LibreSSL
      find_package(OpenSSL COMPONENTS Crypto)
      if(OpenSSL_FOUND)
        list(APPEND SQLITE3MC_CRYPTO_INCLUDE_DIRS ${OPENSSL_INCLUDE_DIR})
        list(APPEND SQLITE3MC_CRYPTO_LIBRARIES ${OPENSSL_CRYPTO_LIBRARY})
        list(APPEND SQLITE3MC_PC_LIBS_PRIVATE -lcrypto)
        set(_mc_found_openssl ON)
        set(_mc_version_openssl ${OPENSSL_VERSION})
      endif()
    endif()
    # LibreSSL (libcrypto.pc versions 2.x to 4.x, all named libcrypto) has
    # the OpenSSL 1.1 interface, which crypto_openssl.c supports separately
    # from LibreSSL 3.5 on (it fails to compile with older ones). It has no
    # Argon2: its version is set to 0 for the Argon2 test below. Anything
    # else older than OpenSSL 3.0 is not accepted.
    if(_mc_found_openssl)
      include(CheckSymbolExists)
      set(CMAKE_REQUIRED_INCLUDES ${SQLITE3MC_CRYPTO_INCLUDE_DIRS})
      check_symbol_exists(LIBRESSL_VERSION_NUMBER "openssl/opensslv.h" SQLITE3MC_OPENSSL_IS_LIBRESSL)
      unset(CMAKE_REQUIRED_INCLUDES)
      if(SQLITE3MC_OPENSSL_IS_LIBRESSL)
        set(_mc_version_openssl 0)
        message(STATUS "OpenSSL backend: LibreSSL (OpenSSL 1.1 interface; no Argon2)")
      elseif(_mc_version_openssl VERSION_LESS "3.0")
        set(_mc_found_openssl OFF)
      endif()
    endif()
  elseif(_lib STREQUAL "sodium")
    _mc_find_pkg(sodium "libsodium>=1.0.18")
  elseif(_lib STREQUAL "nettle")
    _mc_find_pkg(nettle "nettle>=3.7")
  elseif(_lib STREQUAL "gcrypt")
    _mc_find_pkg(gcrypt "libgcrypt>=1.10")
  elseif(_lib STREQUAL "libargon2")
    _mc_find_pkg(libargon2 "libargon2")
  endif()
  if(NOT _mc_found_${_lib})
    message(FATAL_ERROR "SQLITE3MC_CRYPTO: library '${_lib}' not found (or too old); install its development package and pkg-config")
  endif()
endforeach()

# Argon2 is in OpenSSL from version 3.2 on
if(_mc_impl_ARGON2 STREQUAL "openssl" AND _mc_version_openssl VERSION_LESS "3.2")
  if(SQLITE3MC_CRYPTO_ARGON2 STREQUAL "")
    set(_mc_impl_ARGON2 bundled)
    message(STATUS "OpenSSL ${_mc_version_openssl} has no Argon2: Argon2 stays bundled (or set SQLITE3MC_CRYPTO_ARGON2=libargon2)")
  else()
    message(FATAL_ERROR "SQLITE3MC_CRYPTO_ARGON2=openssl requires OpenSSL 3.2 or later (found ${_mc_version_openssl})")
  endif()
endif()

set(SQLITE3MC_CRYPTO_DEFINITIONS)
set(_mc_summary)
foreach(_prim IN LISTS _MC_PRIMITIVES)
  string(TOUPPER "${_mc_impl_${_prim}}" _mc_upper)
  list(APPEND SQLITE3MC_CRYPTO_DEFINITIONS SQLITE3MC_CRYPTO_${_prim}=SQLITE3MC_CRYPTO_LIB_${_mc_upper})
  string(TOLOWER "${_prim}" _mc_lower)
  list(APPEND _mc_summary "${_mc_lower}=${_mc_impl_${_prim}}")
endforeach()
string(REPLACE ";" " " _mc_summary "${_mc_summary}")
message(STATUS "sqlite3mc crypto: ${_mc_summary} (Ascon and AEGIS: bundled)")

if(_mc_impl_ARGON2 STREQUAL "bundled")
  set(SQLITE3MC_CRYPTO_ARGON2_BUNDLED ON)
else()
  set(SQLITE3MC_CRYPTO_ARGON2_BUNDLED OFF)
endif()
list(REMOVE_DUPLICATES SQLITE3MC_CRYPTO_INCLUDE_DIRS)
string(REPLACE ";" " " SQLITE3MC_PC_REQUIRES_PRIVATE "${SQLITE3MC_PC_REQUIRES_PRIVATE}")
string(REPLACE ";" " " SQLITE3MC_PC_LIBS_PRIVATE "${SQLITE3MC_PC_LIBS_PRIVATE}")
