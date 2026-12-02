# Builds and runs packaging/distro/smoketest against the package, the way a
# user of the dev output would (pkg-config sqlite3mc), next to nixpkgs' sqlite:
#   nix-build packaging/distro/nix/smoketest.nix [--arg src ./tarball.tar.gz]
{
  pkgs ? import <nixpkgs> { },
  src ? null,
}:
let
  sqlite3mc = import ./default.nix { inherit pkgs src; };
in
pkgs.runCommandCC "sqlite3mc-smoketest"
  {
    nativeBuildInputs = [
      pkgs.pkg-config
      sqlite3mc
      pkgs.sqlite
    ];
    buildInputs = [ sqlite3mc ];
  }
  ''
    sh ${../smoketest}/smoketest.sh $PWD/smoke | tee $out
  ''
