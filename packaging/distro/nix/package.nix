# SQLite3 Multiple Ciphers for Nix / nixpkgs (callPackage style).
# In nixpkgs this would be pkgs/by-name/sq/sqlite3mc/package.nix.
# See docs/distro-packaging.md of the upstream source.
{
  lib,
  stdenv,
  fetchFromGitHub,
  cmake,
  pkg-config,
  openssl,
  libargon2,
  readline,
}:

stdenv.mkDerivation (finalAttrs: {
  pname = "sqlite3mc";
  version = "2.8.0";

  src = fetchFromGitHub {
    owner = "utelle";
    repo = "SQLite3MultipleCiphers";
    tag = "v${finalAttrs.version}";
    # Hash of the unpacked tag archive: regenerate at each release
    # (nix-prefetch-github utelle SQLite3MultipleCiphers --rev v<version>)
    hash = "sha256-PFgdLsamKxO0/7fezWiby8Epl81N6fkvjmFKILd1z9k=";
  };

  outputs = [
    "out"
    "dev"
    "man"
  ];

  nativeBuildInputs = [
    cmake
    pkg-config
  ];

  buildInputs = [ readline ];
  # sqlite3mc.pc has "Requires.private: libcrypto libargon2", which pkg-config
  # resolves even for dynamic linking: users of the dev output need them
  propagatedBuildInputs = [
    openssl
    libargon2
  ];

  # SQLITE3MC_CRYPTO=system: OpenSSL and libargon2 provide the cryptographic
  # primitives; only Ascon, AEGIS and RC4 stay bundled.
  cmakeFlags = [
    (lib.cmakeFeature "SQLITE3MC_CRYPTO" "system")
    (lib.cmakeBool "SQLITE_ENABLE_SESSION" true)
    (lib.cmakeBool "SQLITE_ENABLE_PREUPDATE_HOOK" true)
    (lib.cmakeFeature "SQLITE3MC_SHELL_NAME" "sqlite3mc")
    (lib.cmakeFeature "SQLITE3MC_SHELL_LINE_EDITING" "readline")
    (lib.cmakeBool "SQLITE3MC_BUILD_TESTS" finalAttrs.doCheck)
  ];

  doCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
  # threadtest has the label "flaky" (a race in the test, not in the library)
  checkPhase = ''
    runHook preCheck
    ctest --label-exclude flaky --output-on-failure -j $NIX_BUILD_CORES
    runHook postCheck
  '';

  meta = {
    description = "SQLite3 encryption extension with support for multiple ciphers";
    homepage = "https://utelle.github.io/SQLite3MultipleCiphers/";
    changelog = "https://github.com/utelle/SQLite3MultipleCiphers/blob/v${finalAttrs.version}/CHANGELOG.md";
    # MIT: the project and the bundled AEGIS code; CC0-1.0: the bundled Ascon
    # code; SQLite itself is public domain
    license = with lib.licenses; [
      mit
      cc0
      publicDomain
    ];
    platforms = lib.platforms.unix;
    mainProgram = "sqlite3mc";
    pkgConfigModules = [ "sqlite3mc" ];
  };
})
