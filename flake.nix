{
  description = "Prototype: what runs on a NixOS machine that its configuration doesn't explain";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forAll = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ];
    in
    {
      nixosModules.default = ./module.nix;
      packages = forAll (s: {
        default = nixpkgs.legacyPackages.${s}.callPackage ./package.nix { };
      });
      checks = forAll (
        s:
        let
          pkgs = nixpkgs.legacyPackages.${s};
        in
        {
          unit = pkgs.runCommand "nixos-drift-unit" { } ''
            cp ${./drift.py} drift.py; cp ${./tests/unit.py} unit.py
            ${pkgs.python3.interpreter} unit.py -v && touch $out
          '';
          vm = pkgs.testers.runNixOSTest ./tests/vm.nix;
        }
      );
    };
}
