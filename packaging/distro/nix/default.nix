# Builds package.nix with the nixpkgs of the system (or <nixpkgs>):
#   nix-build packaging/distro/nix
# To build from a local tarball instead of the GitHub tag (for testing
# before a release):
#   nix-build packaging/distro/nix --arg src ./SQLite3MultipleCiphers-2.8.0.tar.gz
{
  pkgs ? import <nixpkgs> { },
  src ? null,
}:
let
  pkg = pkgs.callPackage ./package.nix { };
in
if src == null then pkg else pkg.overrideAttrs { inherit src; }
