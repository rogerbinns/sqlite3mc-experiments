cmake_minimum_required(VERSION 3.24.0.0)
set(SQLITE3MC_VERSION "2.8.0")
# ABI version of the shared library: the soname is libsqlite3mc.so.<SOVERSION>
# (libsqlite3mc.<SOVERSION>.dylib on macOS; no effect on Windows DLL names).
# It changes only when the ABI changes incompatibly, not with the release
# version; see docs/distro-packaging.md, "Soname policy". The autoconf build
# sets the same with -version-info in Makefile.am: keep both in step.
set(SQLITE3MC_SOVERSION 0)
# All sources are C: without LANGUAGES, CMake also enables C++ and fails on
# systems without a C++ compiler (e.g. minimal distribution build roots)
project(sqlite3mc VERSION ${SQLITE3MC_VERSION} LANGUAGES C)

# Helper macro
macro(_Enable_MT _target)
  target_compile_options(${_target} PRIVATE
    $<$<CONFIG:Release>:/MT>$<$<CONFIG:Debug>:/MTd>
  )
endmacro()

set(_SQLITE3MC_REQUIRE_ZLIB OFF)

OPTION(SQLITE3MC_STATIC_RUNTIME_LINK "Link the c++ runtime statically" OFF)
OPTION(SQLITE3MC_STATIC "Build SQLITE3MC as a static library" OFF)
OPTION(SQLITE3MC_BUILD_SHELL "Builds the SQLITE3MC Shell" ON)
# Installed name of the shell (and of its manual page). Distribution packages
# use "sqlite3mc", which does not clash with the sqlite3 shell of the system.
set(SQLITE3MC_SHELL_NAME "sqlite3mc_shell" CACHE STRING "File name of the shell executable")
# Command line editing in the shell, as the autoconf build offers it:
# none, readline (GNU readline, or libedit's readline/readline.h) or editline
# (libedit with editline/readline.h). The header and library can be given
# with SQLITE3MC_LINE_EDITING_INCLUDE_DIR and SQLITE3MC_LINE_EDITING_LIBRARY.
set(SQLITE3MC_SHELL_LINE_EDITING "none" CACHE STRING "Line editing in the shell: none, readline, editline")
set_property(CACHE SQLITE3MC_SHELL_LINE_EDITING PROPERTY STRINGS none readline editline)
OPTION(SQLITE3MC_WITH_ICU "Builds SQLITE3MC with the ICU library. Will use the FindICU function to locate the library. (https://cmake.org/cmake/help/latest/module/FindICU.html)" OFF)

OPTION(SQLITE_ENABLE_DEBUG "Enable SQLite debugging" OFF)
OPTION(SQLITE_SOUNDEX "Enable the soundex() SQL function" ON)
OPTION(SQLITE_ENABLE_COLUMN_METADATA "Enable convenient access to meta-data about tables and queries" ON)
OPTION(SQLITE_SECURE_DELETE "Enable secure delete to overwrite deleted content with zeros" ON)
OPTION(SQLITE_ENABLE_FTS3 "Enable version 3 of the full-text search engine" ON)
OPTION(SQLITE_ENABLE_FTS3_PARENTHESIS "Support operators AND and NOT and nested parenthesis" ON)
OPTION(SQLITE_ENABLE_FTS4 "Enable version 4 of the full-text search engine" ON)
OPTION(SQLITE_ENABLE_FTS5 "Enable version 5 of the full-text search engine" ON)

OPTION(SQLITE_DEFAULT_FOREIGN_KEYS "Enforce foreign key constraints" ON)
OPTION(SQLITE_LIKE_DOESNT_MATCH_BLOBS "LIKE doesn't match BLOBs" ON)

OPTION(SQLITE_ENABLE_CARRAY "Enable extension 'carray'" ON)
OPTION(SQLITE_ENABLE_CSV "Enable extension 'csv'" ON)
OPTION(SQLITE_ENABLE_EXTFUNC "Enable extension 'extfunc'" ON)
OPTION(SQLITE_ENABLE_MATH_FUNCTIONS "Enable the built-in SQL math functions" ON)

OPTION(SQLITE_ENABLE_GEOPOLY "Enable extension 'geopoly'" ON)
OPTION(SQLITE_ENABLE_JSON1 "Enable extension 'json1'" ON)
OPTION(SQLITE_ENABLE_PERCENTILE "Enable extension 'percentile'" ON)
OPTION(SQLITE_ENABLE_RTREE "Enable extension 'rtree'" ON)
OPTION(SQLITE_ENABLE_UUID "Enable extension 'uuid'" ON)
OPTION(SQLITE_USE_URI "Enable the URI filename process logic" ON)
OPTION(SQLITE_ENABLE_PREUPDATE_HOOK "Enable preupdate hooks" OFF)
OPTION(SQLITE_ENABLE_SESSION "Enable session extension" OFF)
OPTION(SQLITE_ENABLE_SNAPSHOT "Enable snapshots" ON)
OPTION(SQLITE_SHELL_IS_UTF8 "Shell command line arguments in UTF-8 encoding" ON)

OPTION(SQLITE3MC_VLE "Enable extension 'sqlite3mc_vle' (Value Level Encryption)" ON)

# Options for library only
OPTION(SQLITE_ENABLE_FILEIO "Enable extension 'fileio'" ON)
OPTION(SQLITE_ENABLE_REGEXP "Enable extension 'regexp'" ON)
OPTION(SQLITE_ENABLE_SERIES "Enable extension 'series'" ON)
OPTION(SQLITE_ENABLE_SHA3 "Enable extension 'sha3'" ON)

# Options for shell only (compatibility with official SQLite shell)
OPTION(SQLITE_ENABLE_EXPLAIN_COMMENTS "Insert comment text into the output of EXPLAIN (shell only)" ON)
OPTION(SQLITE_ENABLE_DBPAGE_VTAB "Enable the SQLITE_DBPAGE virtual table (shell only)" ON)
OPTION(SQLITE_ENABLE_DBSTAT_VTAB "Enable the dbstat virtual table (shell only)" ON)
OPTION(SQLITE_ENABLE_STMTVTAB "Enable the SQLITE_STMT virtual table (shell only)" ON)
OPTION(SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION "Suppress 'unknown function' errors when running an EXPLAIN or EXPLAIN QUERY PLAN (shell only)" ON)

# Embedded Compression
OPTION(SQLITE3MC_USE_MINIZ "Use builtin ZLIB replacement" OFF)

# Compression/Options that require ZLIB
OPTION(SQLITE_ENABLE_COMPRESS "Enable extension 'compress'" OFF)
OPTION(SQLITE_ENABLE_SQLAR "Enable extension 'sqlar'" OFF)
OPTION(SQLITE_ENABLE_ZIPFILE "Enable extension 'zipfile'" OFF)

# Legacy Encryption Extensions
OPTION(SQLITE3MC_USE_SQLEET_LEGACY "Use sqleet legacy mode as default" OFF)
OPTION(SQLITE3MC_USE_SQLCIPHER_LEGACY "Use sqlcipher legacy mode as default" OFF)

# Additional memory security (filling freed memory allocations with zeros or random data)
OPTION(SQLITE3MC_SECURE_MEMORY "Enable pragma to secure freed memory" OFF)

# Omit AES hardware support
OPTION(SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT "Omit AES hardware support" OFF)
OPTION(SQLITE3MC_USE_OS_RNG "Take all random values directly from the operating system" OFF)

# Crypto libraries of the system instead of the bundled code (SQLITE3MC_CRYPTO,
# SQLITE3MC_CRYPTO_<primitive>; see docs/external-crypto.md)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/Sqlite3mcCrypto.cmake)

# TCL
#OPTION(SQLITE_ENABLE_TCL "Enable TCL interface" OFF)

set(SQLITE_MAX_ATTACHED "10" CACHE STRING "Max number of attached files (must be in the range 0..125)")

set(SQLITE_DQS "0" CACHE STRING "Allow double-quoted string literals")
set_property(CACHE SQLITE_DQS PROPERTY STRINGS 0 1 2 3)

set(SQLITE_THREADSAFE 1 CACHE STRING "Set threading mode (0 = single-threaded, 1 = serialized, 2 = multi-threaded)")
set_property(CACHE SQLITE_THREADSAFE PROPERTY STRINGS 0 1 2)

set(CODEC_TYPE CHACHA20 CACHE STRING "Set default codec type")
set_property(CACHE CODEC_TYPE PROPERTY STRINGS AES128 AES256 CHACHA20 SQLCIPHER RC4 ASCON128 AEGIS)

if(SQLITE_ENABLE_COMPRESS OR SQLITE_ENABLE_SQLAR OR SQLITE_ENABLE_ZIPFILE)
  if(NOT SQLITE3MC_USE_MINIZ)
    set(_SQLITE3MC_REQUIRE_ZLIB ON)
  endif()
endif()

# Setup the options
set(SQLITE3MC_BASE_DEFINITIONS 
  $<$<BOOL:${SQLITE_SHELL_IS_UTF8}>:SQLITE_SHELL_IS_UTF8=1>
  CODEC_TYPE=CODEC_TYPE_${CODEC_TYPE}
  SQLITE_DQS=${SQLITE_DQS}
  SQLITE_MAX_ATTACHED=${SQLITE_MAX_ATTACHED}
  $<$<BOOL:${SQLITE_ENABLE_DEBUG}>:SQLITE_ENABLE_DEBUG=1>
  SQLITE_THREADSAFE=${SQLITE_THREADSAFE}
  $<$<BOOL:${SQLITE_SOUNDEX}>:SQLITE_SOUNDEX=1>
  $<$<BOOL:${SQLITE_ENABLE_COLUMN_METADATA}>:SQLITE_ENABLE_COLUMN_METADATA=1>
  $<$<BOOL:${SQLITE_SECURE_DELETE}>:SQLITE_SECURE_DELETE=1>
  $<$<BOOL:${SQLITE_ENABLE_FTS3}>:SQLITE_ENABLE_FTS3=1>
  $<$<BOOL:${SQLITE_ENABLE_FTS3_PARENTHESIS}>:SQLITE_ENABLE_FTS3_PARENTHESIS=1>
  $<$<BOOL:${SQLITE_ENABLE_FTS4}>:SQLITE_ENABLE_FTS4=1>
  $<$<BOOL:${SQLITE_ENABLE_FTS5}>:SQLITE_ENABLE_FTS5=1>
  $<$<BOOL:${SQLITE_ENABLE_JSON1}>:SQLITE_ENABLE_JSON1=1>
  $<$<BOOL:${SQLITE_ENABLE_RTREE}>:SQLITE_ENABLE_RTREE=1>
  $<$<BOOL:${SQLITE_ENABLE_GEOPOLY}>:SQLITE_ENABLE_GEOPOLY=1>
  $<$<BOOL:${SQLITE_ENABLE_EXTFUNC}>:SQLITE_ENABLE_EXTFUNC=1>
  $<$<BOOL:${SQLITE_ENABLE_MATH_FUNCTIONS}>:SQLITE_ENABLE_MATH_FUNCTIONS=1>
  $<$<BOOL:${SQLITE_ENABLE_CARRAY}>:SQLITE_ENABLE_CARRAY=1>
  $<$<BOOL:${SQLITE_ENABLE_PERCENTILE}>:SQLITE_ENABLE_PERCENTILE=1>
  $<$<BOOL:${SQLITE_ENABLE_UUID}>:SQLITE_ENABLE_UUID=1>
  SQLITE_TEMP_STORE=2
  $<$<BOOL:${SQLITE_USE_URI}>:SQLITE_USE_URI=1>
  $<$<BOOL:${SQLITE_ENABLE_PREUPDATE_HOOK}>:SQLITE_ENABLE_PREUPDATE_HOOK=1>
  $<$<BOOL:${SQLITE_ENABLE_SESSION}>:SQLITE_ENABLE_SESSION=1>
  $<$<BOOL:${SQLITE3MC_USE_MINIZ}>:SQLITE3MC_USE_MINIZ=1>
  $<$<BOOL:${SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT}>:SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT=1>
  $<$<BOOL:${SQLITE3MC_USE_OS_RNG}>:SQLITE3MC_USE_OS_RNG=1>
#  $<$<BOOL:${SQLITE_USE_TCL}>:SQLITE_USE_TCL=1>
  $<$<BOOL:${SQLITE_DEFAULT_FOREIGN_KEYS}>:SQLITE_DEFAULT_FOREIGN_KEYS=1>
  $<$<BOOL:${SQLITE_LIKE_DOESNT_MATCH_BLOBS}>:SQLITE_LIKE_DOESNT_MATCH_BLOBS=1>
  $<$<BOOL:${SQLITE_ENABLE_SNAPSHOT}>:SQLITE_ENABLE_SNAPSHOT=1>
  $<$<BOOL:${SQLITE3MC_VLE}>:SQLITE3MC_VLE=1>
  ${SQLITE3MC_CRYPTO_DEFINITIONS}
)

set(SQLITE3MC_LIBONLY_DEFINITIONS 
  $<$<BOOL:${SQLITE_ENABLE_FILEIO}>:SQLITE_ENABLE_FILEIO=1>
  $<$<BOOL:${SQLITE_ENABLE_REGEXP}>:SQLITE_ENABLE_REGEXP=1>
  $<$<BOOL:${SQLITE_ENABLE_SERIES}>:SQLITE_ENABLE_SERIES=1>
  $<$<BOOL:${SQLITE_ENABLE_SHA3}>:SQLITE_ENABLE_SHA3=1>
)

set(SQLITE3MC_ZLIB_DEFINITIONS 
)

set(SQLITE3MC_SHELL_DEFINITIONS 
  $<$<BOOL:${SQLITE_SHELL_IS_UTF8}>:SQLITE_SHELL_IS_UTF8=1>
  $<$<BOOL:${SQLITE_ENABLE_EXPLAIN_COMMENTS}>:SQLITE_ENABLE_EXPLAIN_COMMENTS=1>
  $<$<BOOL:${SQLITE_ENABLE_DBPAGE_VTAB}>:SQLITE_ENABLE_DBPAGE_VTAB=1>
  $<$<BOOL:${SQLITE_ENABLE_DBSTAT_VTAB}>:SQLITE_ENABLE_DBSTAT_VTAB=1>
  $<$<BOOL:${SQLITE_ENABLE_STMTVTAB}>:SQLITE_ENABLE_STMTVTAB=1>
  $<$<BOOL:${SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION}>:SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION=1>
)

if(SQLITE3MC_USE_SQLEET_LEGACY)
  set(SQLITE3MC_BASE_DEFINITIONS 
    ${SQLITE3MC_BASE_DEFINITIONS}
    SQLITE3MC_USE_SQLEET_LEGACY=1
  )
endif()
if(SQLITE3MC_USE_SQLCIPHER_LEGACY)
  if(NOT DEFINED SQLCIPHER_VERSION_DEFAULT)
    set(SQLCIPHER_VERSION_DEFAULT "4")
  endif()
  set(SQLITE3MC_BASE_DEFINITIONS 
    ${SQLITE3MC_BASE_DEFINITIONS}
    SQLITE3MC_USE_SQLCIPHER_LEGACY=1
    SQLCIPHER_VERSION_DEFAULT=${SQLCIPHER_VERSION_DEFAULT}
  )
endif()

if(SQLITE3MC_SECURE_MEMORY)
  set(SQLITE3MC_BASE_DEFINITIONS 
    ${SQLITE3MC_BASE_DEFINITIONS}
    SQLITE3MC_SECURE_MEMORY=1
  )
endif()

if(SQLITE3MC_USE_MINIZ OR _SQLITE3MC_REQUIRE_ZLIB)
  if(_SQLITE3MC_REQUIRE_ZLIB)
    # Use ZLIB_ROOT to specify the location to look
    find_package(ZLIB)
    if(NOT ZLIB_FOUND)
      message( FATAL_ERROR "One of the flags specified requires zlib. Zlib is not found. Try specifying the ZLIB_ROOT environment variable.")
    endif()
  endif()
  if(SQLITE3MC_USE_MINIZ OR ZLIB_FOUND)
    set(SQLITE3MC_BASE_DEFINITIONS 
      ${SQLITE3MC_BASE_DEFINITIONS}
      $<$<BOOL:${SQLITE_ENABLE_COMPRESS}>:SQLITE_ENABLE_COMPRESS=1>
    )
    set(SQLITE3MC_ZLIB_DEFINITIONS 
      ${SQLITE3MC_ZLIB_DEFINITIONS}
      $<$<BOOL:${SQLITE_ENABLE_SQLAR}>:SQLITE_ENABLE_SQLAR=1>
      $<$<BOOL:${SQLITE_ENABLE_ZIPFILE}>:SQLITE_ENABLE_ZIPFILE=1>
    )
    set(SQLITE3MC_SHELL_DEFINITIONS 
      ${SQLITE3MC_SHELL_DEFINITIONS}
      SQLITE_HAVE_ZLIB=1
    )
  endif()
endif()

if(SQLITE3MC_WITH_ICU)
  find_package(ICU REQUIRED COMPONENTS data i18n io uc)
  if(ICU_FOUND)
    set(SQLITE3MC_ICU_DEFINITIONS
      SQLITE_ENABLE_ICU=1
    )
  else()
    message( FATAL_ERROR "ICU not found.")
  endif()
endif()

# Only generate Debug and Release configuration types.
set(CMAKE_CONFIGURATION_TYPES Debug Release)

set(SQLITE3MC_PUBLIC_HEADERS
  src/sqlite3.h
  src/sqlite3ext.h
  src/sqlite3mc.h
  src/sqlite3mc_version.h
  src/sqlite3mc_vfs.h
)

set(SQLITE3MC_BASE_SRCS
  src/sqlite3mc.c
  src/cipher_common.h
  src/cipher_config.h
  src/sqlite3mc_hooks.h
  src/fastpbkdf2.h
  src/mystdint.h
  src/rijndael.h
  src/sha1.h
  src/sha2.h
  src/windirent.h
  ${SQLITE3MC_PUBLIC_HEADERS}
)
set(SQLITE3MC_DLLRES_SRCS
  src/sqlite3mc.rc
)
set(SQLITE3MC_SHELL_SRCS
  src/shell.c
  src/sqlite3mc.c
  src/sqlite3mc_shell.rc
)

set(SQLITE3MC_INCLUDEDIRS
  src
  src/aegis/include
)
# The bundled argon2.h must not hide the one of libargon2
if(SQLITE3MC_CRYPTO_ARGON2_BUNDLED)
  list(APPEND SQLITE3MC_INCLUDEDIRS src/argon2/include)
endif()
list(APPEND SQLITE3MC_INCLUDEDIRS ${SQLITE3MC_CRYPTO_INCLUDE_DIRS})

set(SQLITE3MC_LINK_LIBRARIES ${SQLITE3MC_CRYPTO_LIBRARIES})

set(SQLITE3MC_DLL_DEFINITIONS )

set(SQLITE3MC_SHELL_SYSTEM_LINKS )

set(SQLITE3MC_SHELL_LINE_EDITING_DEFINITIONS )
set(SQLITE3MC_SHELL_LINE_EDITING_INCLUDEDIRS )
if(SQLITE3MC_BUILD_SHELL AND NOT SQLITE3MC_SHELL_LINE_EDITING STREQUAL "none")
  if(SQLITE3MC_SHELL_LINE_EDITING STREQUAL "readline")
    find_path(SQLITE3MC_LINE_EDITING_INCLUDE_DIR readline/readline.h)
    find_library(SQLITE3MC_LINE_EDITING_LIBRARY NAMES readline edit)
    set(SQLITE3MC_SHELL_LINE_EDITING_DEFINITIONS HAVE_READLINE=1)
  elseif(SQLITE3MC_SHELL_LINE_EDITING STREQUAL "editline")
    find_path(SQLITE3MC_LINE_EDITING_INCLUDE_DIR editline/readline.h)
    find_library(SQLITE3MC_LINE_EDITING_LIBRARY NAMES edit)
    set(SQLITE3MC_SHELL_LINE_EDITING_DEFINITIONS HAVE_EDITLINE=1)
  else()
    message(FATAL_ERROR "SQLITE3MC_SHELL_LINE_EDITING=${SQLITE3MC_SHELL_LINE_EDITING}: use none, readline or editline")
  endif()
  if(NOT SQLITE3MC_LINE_EDITING_INCLUDE_DIR OR NOT SQLITE3MC_LINE_EDITING_LIBRARY)
    message(FATAL_ERROR "SQLITE3MC_SHELL_LINE_EDITING=${SQLITE3MC_SHELL_LINE_EDITING}: header or library not found")
  endif()
  list(APPEND SQLITE3MC_SHELL_SYSTEM_LINKS ${SQLITE3MC_LINE_EDITING_LIBRARY})
  set(SQLITE3MC_SHELL_LINE_EDITING_INCLUDEDIRS ${SQLITE3MC_LINE_EDITING_INCLUDE_DIR})
  message(STATUS "Shell line editing: ${SQLITE3MC_SHELL_LINE_EDITING} (${SQLITE3MC_LINE_EDITING_LIBRARY})")
endif()

if(MSVC)
  set(SQLITE3MC_DLL_DEFINITIONS
    _USRDLL
  )
endif()

if (CMAKE_SYSTEM_NAME STREQUAL "Linux"
    OR CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  list(APPEND SQLITE3MC_LINK_LIBRARIES
    pthread
    dl
    m
  )
  set(SHARED_LIB_EXPORT_DEFINITION "__attribute__((visibility(\"default\")))")
elseif (CMAKE_SYSTEM_NAME STREQUAL "Android")
  if (ANDROID_ABI STREQUAL "arm64-v8a")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -march=armv8-a+crypto")
  elseif (ANDROID_ABI STREQUAL "x86_64")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mvaes")
  endif()
elseif (UNIX)
  # The BSDs, Solaris and other Unix systems: as Linux (libdl only where it exists)
  list(APPEND SQLITE3MC_LINK_LIBRARIES
    pthread
    ${CMAKE_DL_LIBS}
    m
  )
  set(SHARED_LIB_EXPORT_DEFINITION "__attribute__((visibility(\"default\")))")
else()
  set(SHARED_LIB_EXPORT_DEFINITION "__declspec(dllexport)")
endif()

# With SQLITE3MC_USE_OS_RNG, Windows builds use BCryptGenRandom
if(SQLITE3MC_USE_OS_RNG AND WIN32)
  list(APPEND SQLITE3MC_LINK_LIBRARIES bcrypt)
endif()

set(_LIB_DIFINITIONS
  _LIB
)

set(_DEFAULT_DEFINITIONS
  _CRT_SECURE_NO_WARNINGS
  _CRT_SECURE_NO_DEPRECATE
  _CRT_NONSTDC_NO_WARNINGS
  _CRT_NONSTDC_NO_DEPRECATE
  _UNICODE
  UNICODE
)

set(SQLITE3MC_SHELL_TARGET "sqlite3mc_shell")

if(SQLITE3MC_STATIC)
  set(SQLITE3MC_LINK "STATIC")
  set(SQLITE3MC_TARGET "sqlite3mc_static")
else()
  set(SQLITE3MC_LINK "SHARED")
  set(SQLITE3MC_TARGET "sqlite3mc")
  list(APPEND SQLITE3MC_BASE_SRCS ${SQLITE3MC_DLLRES_SRCS})
endif()

# Lib Project
add_library(${SQLITE3MC_TARGET} ${SQLITE3MC_LINK})
add_library(${PROJECT_NAME}::${SQLITE3MC_TARGET} ALIAS ${SQLITE3MC_TARGET})

target_sources(${SQLITE3MC_TARGET}
  PRIVATE
    ${SQLITE3MC_BASE_SRCS}

  PUBLIC
    FILE_SET HEADERS
    BASE_DIRS src
    FILES ${SQLITE3MC_PUBLIC_HEADERS}
)
target_include_directories(${SQLITE3MC_TARGET} PRIVATE
  ${SQLITE3MC_INCLUDEDIRS}
)
target_compile_definitions(${SQLITE3MC_TARGET} PRIVATE
  ${_LIB_DIFINITIONS}
  ${_DEFAULT_DEFINITIONS}
  ${SQLITE3MC_BASE_DEFINITIONS}
  ${SQLITE3MC_LIBONLY_DEFINITIONS}
  ${SQLITE3MC_ZLIB_DEFINITIONS}
)
target_link_libraries(${SQLITE3MC_TARGET} PRIVATE
  ${SQLITE3MC_LINK_LIBRARIES}
)

if(NOT SQLITE3MC_STATIC)
  target_compile_definitions(${SQLITE3MC_TARGET} PRIVATE
    SQLITE_API=${SHARED_LIB_EXPORT_DEFINITION}
  )
  # libsqlite3mc.so.0.0.0 with soname libsqlite3mc.so.0, the same file names
  # as libtool makes for -version-info 0:0:0 (before, the CMake build made an
  # unversioned libsqlite3mc.so with no soname, which distributions cannot ship)
  set_target_properties(${SQLITE3MC_TARGET} PROPERTIES
    VERSION ${SQLITE3MC_SOVERSION}.0.0
    SOVERSION ${SQLITE3MC_SOVERSION}
  )
endif()

if(ZLIB_FOUND)
  target_include_directories(${SQLITE3MC_TARGET} PRIVATE
    ${ZLIB_INCLUDE_DIRS}
  )
  target_link_libraries(${SQLITE3MC_TARGET} PRIVATE
    ${ZLIB_LIBRARIES}
  )
  message(${ZLIB_LIBRARIES})
endif()

if(SQLITE3MC_WITH_ICU)
  target_compile_definitions(${SQLITE3MC_TARGET} PRIVATE
    ${SQLITE3MC_ICU_DEFINITIONS}
  )
  target_include_directories(${SQLITE3MC_TARGET} PRIVATE
    ${ICU_INCLUDE_DIRS}
  )
  target_link_libraries(${SQLITE3MC_TARGET} PRIVATE
    ${ICU_LIBRARIES}
  )
  message("Will build ${SQLITE3MC_TARGET} with ICU")
endif()

if(SQLITE3MC_STATIC_RUNTIME_LINK)
  message("Will build ${SQLITE3MC_TARGET} with static runtime link")
  _Enable_MT(${SQLITE3MC_TARGET})
endif()
message("Will build ${SQLITE3MC_TARGET} as ${SQLITE3MC_LINK}")

# The shell and the test programs are position-independent executables
# where the toolchain supports it (CMP0083 is NEW with the minimum CMake
# version, so POSITION_INDEPENDENT_CODE adds -fPIE and -pie). Distributions
# require PIE for address space layout randomisation, and not every compiler
# makes it by default (openSUSE's GCC does not).
include(CheckPIESupported)
check_pie_supported(OUTPUT_VARIABLE _mc_pie_output LANGUAGES C)  # no warning where unsupported (MSVC)

include(GNUInstallDirs)
INSTALL(TARGETS ${SQLITE3MC_TARGET}
  EXPORT sqlite3mcTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  FILE_SET HEADERS DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/${PROJECT_NAME}
  COMPONENT libraries
)

install(EXPORT sqlite3mcTargets NAMESPACE sqlite3mc:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/sqlite3mc)

# Create config for find_package()
include(CMakePackageConfigHelpers)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/sqlite3mcConfigVersion.cmake COMPATIBILITY SameMajorVersion)
set(SQLITE3MC_CONFIG_CONTENT "@PACKAGE_INIT@\n")
string(APPEND SQLITE3MC_CONFIG_CONTENT "include(\"\${CMAKE_CURRENT_LIST_DIR}/sqlite3mcTargets.cmake\")")
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/sqlite3mcConfig.cmake.in ${SQLITE3MC_CONFIG_CONTENT})

configure_package_config_file(
  ${CMAKE_CURRENT_BINARY_DIR}/sqlite3mcConfig.cmake.in
  sqlite3mcConfig.cmake
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/sqlite3mc"
)

install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/sqlite3mcConfigVersion.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/sqlite3mcConfig.cmake
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/sqlite3mc"
)

# pkg-config file, from the template that autoconf uses as well; Requires.private
# and Libs.private name the crypto libraries (see cmake/Sqlite3mcCrypto.cmake)
set(prefix "${CMAKE_INSTALL_PREFIX}")
set(exec_prefix "\${prefix}")
if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
  set(includedir "${CMAKE_INSTALL_INCLUDEDIR}")
else()
  set(includedir "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()
if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
  set(libdir "${CMAKE_INSTALL_LIBDIR}")
else()
  set(libdir "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
set(VERSION "${SQLITE3MC_VERSION}")
set(SQLITE3MC_LIBNAME "${SQLITE3MC_TARGET}")
configure_file(sqlite3mc.pc.in ${CMAKE_CURRENT_BINARY_DIR}/sqlite3mc.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/sqlite3mc.pc DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")

# Tests (SQLITE3MC_BUILD_TESTS=ON, then "ctest"): the test programs of the CI
# (test/*.c; each includes the amalgamation and is built with the options of
# the shell, as in Makefile.am) and the SQL scripts, run by the shell.
# The tests use the same crypto configuration as the library, so a package
# build checks the crypto libraries it links with. threadtest is labelled
# "flaky": it fails intermittently (a race in the test, see
# docs/distro-packaging.md), so packages run "ctest -LE flaky".
option(SQLITE3MC_BUILD_TESTS "Build the test programs and register them with CTest" OFF)
if(SQLITE3MC_BUILD_TESTS)
  enable_testing()
  set(_mc_test_programs
    cryptotest aestest rekeytest vfsstacktest tempfiletest zeropagetest oomtest crashtest threadtest
    pagerhooktest hooktest
  )
  foreach(_t IN LISTS _mc_test_programs)
    add_executable(${_t} test/${_t}.c)
    set_target_properties(${_t} PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(${_t} PRIVATE ${SQLITE3MC_INCLUDEDIRS})
    target_compile_definitions(${_t} PRIVATE
      ${_DEFAULT_DEFINITIONS}
      ${SQLITE3MC_BASE_DEFINITIONS}
      ${SQLITE3MC_SHELL_DEFINITIONS}
    )
    target_link_libraries(${_t} PRIVATE ${SQLITE3MC_LINK_LIBRARIES})
    if(ZLIB_FOUND)
      target_include_directories(${_t} PRIVATE ${ZLIB_INCLUDE_DIRS})
      target_link_libraries(${_t} PRIVATE ${ZLIB_LIBRARIES})
    endif()
  endforeach()

  # _mc_add_test(<name> <program target> [<arguments separated by |>] [TESTDATA])
  # Each test runs in an empty directory test-work/<name> of the build tree
  # (cmake/Sqlite3mcRunTest.cmake); with TESTDATA, the test databases of
  # test/ are copied to test-work/<name>/test first.
  function(_mc_add_test _name _program)
    set(_args "")
    set(_data "")
    foreach(_a IN LISTS ARGN)
      if(_a STREQUAL "TESTDATA")
        set(_data "-DTESTDATA=${CMAKE_CURRENT_SOURCE_DIR}/test")
      else()
        set(_args "${_a}")
      endif()
    endforeach()
    add_test(NAME ${_name}
      COMMAND ${CMAKE_COMMAND}
        "-DWORKDIR=${CMAKE_CURRENT_BINARY_DIR}/test-work/${_name}"
        "-DPROGRAM=$<TARGET_FILE:${_program}>"
        "-DARGS=${_args}" ${_data}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/Sqlite3mcRunTest.cmake)
  endfunction()

  foreach(_t cryptotest aestest rekeytest vfsstacktest zeropagetest oomtest crashtest threadtest hooktest)
    _mc_add_test(${_t} ${_t})
  endforeach()
  # tempfiletest: the four runs of the CI
  _mc_add_test(tempfiletest-plain  tempfiletest "20000")
  _mc_add_test(tempfiletest-faults tempfiletest "20000|1|faults")
  _mc_add_test(tempfiletest-db4096 tempfiletest "20000|1|db4096")
  _mc_add_test(tempfiletest-chunk  tempfiletest "20000|1|chunk|faults")
  # pagerhooktest: its argument is the directory of the fixtures
  # test/oldjournal-*.db3 and their -journal files, which it copies before use
  # (TESTDATA would copy only *.db and *.db3, not the journals)
  _mc_add_test(pagerhooktest pagerhooktest "${CMAKE_CURRENT_SOURCE_DIR}/test")
  set_tests_properties(threadtest PROPERTIES LABELS flaky)

  # The SQL scripts of the CI, run by the shell (test3, test4 and
  # sqlciphertest open the databases in test/)
  if(SQLITE3MC_BUILD_SHELL)
    set(_mc_sql ${CMAKE_CURRENT_SOURCE_DIR}/test)
    _mc_add_test(sql-test1 ${SQLITE3MC_SHELL_TARGET} "t1.db3|.read '${_mc_sql}/test1.sql'")
    _mc_add_test(sql-test2 ${SQLITE3MC_SHELL_TARGET} "t2.db3|.read '${_mc_sql}/test2.sql'")
    _mc_add_test(sql-test3 ${SQLITE3MC_SHELL_TARGET}
      "test/persons-aegis-testkey.db3|.read '${_mc_sql}/test3.sql'" TESTDATA)
    _mc_add_test(sql-test4 ${SQLITE3MC_SHELL_TARGET}
      "test/persons-ascon128-testkey.db3|.read '${_mc_sql}/test4.sql'" TESTDATA)
    _mc_add_test(sql-sqlciphertest ${SQLITE3MC_SHELL_TARGET}
      "dummy.db3|.read '${_mc_sql}/sqlciphertest.sql'" TESTDATA)
  endif()
endif()

# Shell Executable project
if(SQLITE3MC_BUILD_SHELL)
  add_executable(${SQLITE3MC_SHELL_TARGET}
    ${SQLITE3MC_SHELL_SRCS}
  )
  set_target_properties(${SQLITE3MC_SHELL_TARGET} PROPERTIES
    OUTPUT_NAME ${SQLITE3MC_SHELL_NAME}
    POSITION_INDEPENDENT_CODE ON
  )
  target_include_directories(${SQLITE3MC_SHELL_TARGET} PRIVATE
    ${SQLITE3MC_INCLUDEDIRS}
    ${SQLITE3MC_SHELL_LINE_EDITING_INCLUDEDIRS}
  )
  target_compile_definitions(${SQLITE3MC_SHELL_TARGET} PRIVATE
    ${_DEFAULT_DEFINITIONS}
    ${SQLITE3MC_BASE_DEFINITIONS}
    ${SQLITE3MC_SHELL_DEFINITIONS}
    ${SQLITE3MC_SHELL_LINE_EDITING_DEFINITIONS}
  )
  target_link_libraries(${SQLITE3MC_SHELL_TARGET} PRIVATE
    ${SQLITE3MC_SHELL_SYSTEM_LINKS}
    ${SQLITE3MC_LINK_LIBRARIES}
  )
  if(ZLIB_FOUND)
    target_include_directories(${SQLITE3MC_SHELL_TARGET} PRIVATE
      ${ZLIB_INCLUDE_DIRS}
    )
    target_link_libraries(${SQLITE3MC_SHELL_TARGET} PRIVATE
      ${ZLIB_LIBRARIES}
    )
  endif()

  if(SQLITE3MC_WITH_ICU)
    target_compile_definitions(${SQLITE3MC_SHELL_TARGET} PRIVATE
      ${SQLITE3MC_ICU_DEFINITIONS}
    )
    target_include_directories(${SQLITE3MC_SHELL_TARGET} PRIVATE
      ${ICU_INCLUDE_DIRS}
    )
    target_link_libraries(${SQLITE3MC_SHELL_TARGET} PRIVATE
      ${ICU_LIBRARIES}
    )
    message("Will build ${SQLITE3MC_SHELL_TARGET} with ICU")
  endif()

  if(SQLITE3MC_RUNTIME_LINK)
    message("Will build ${SQLITE3MC_SHELL_TARGET} with static runtime")
    _Enable_MT(${SQLITE3MC_SHELL_TARGET})
  endif()
  message("Will build ${SQLITE3MC_SHELL_TARGET}")

  INSTALL(TARGETS ${SQLITE3MC_SHELL_TARGET}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  )

  # Manual page of the shell, named after the installed shell
  if(UNIX)
    string(TOUPPER "${SQLITE3MC_SHELL_NAME}" SQLITE3MC_SHELL_NAME_UPPER)
    configure_file(docs/sqlite3mc.1.in ${CMAKE_CURRENT_BINARY_DIR}/${SQLITE3MC_SHELL_NAME}.1 @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${SQLITE3MC_SHELL_NAME}.1
      DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
    )
  endif()
endif()
