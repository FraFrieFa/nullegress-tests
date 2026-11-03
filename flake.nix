{
  description = "NullEgress test kit: red-team harness and sample backends";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          pkgs.nodejs
          pkgs.php
          pkgs.mariadb
          pkgs.xvfb
          pkgs.bubblewrap
          pkgs.unzip
        ];
        CHROME_PATH = "${pkgs.google-chrome}/bin/google-chrome-stable";
        EDGE_PATH = "${pkgs.microsoft-edge}/bin/microsoft-edge-stable";
        PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = "1";
      };
    };
}
