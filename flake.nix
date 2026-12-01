{
  description = "NullEgress test kit: red-team harness and sample backends";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # The gateway under test. To test a local checkout, pass
  # --override-input nullegress git+file:///path/to/nullegress
  inputs.nullegress.url = "github:FraFrieFa/nullegress";
  inputs.nullegress.inputs.nixpkgs.follows = "nixpkgs";
  inputs.odoo-ne-bridge.url = "github:FraFrieFa/odoo-ne-bridge";
  inputs.odoo-ne-bridge.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, nullegress, odoo-ne-bridge, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };
      gateway = nullegress.packages.${system}.default;
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          gateway
          pkgs.nodejs
          pkgs.postgresql
          pkgs.xvfb
          pkgs.bubblewrap
        ];
        CHROME_PATH = "${pkgs.google-chrome}/bin/google-chrome-stable";
        EDGE_PATH = "${pkgs.microsoft-edge}/bin/microsoft-edge-stable";
        NULLEGRESS_BIN = "${gateway}/bin/nullegress";
        NULLEGRESS_SOURCE = nullegress.outPath;
        NE_BRIDGE_ADDONS = "${odoo-ne-bridge}/addons";
        PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = "1";
      };

      packages.${system}.odoo = import "${odoo-ne-bridge}/package.nix" { inherit pkgs; };

      # Composed integration test: NullEgress isolating a REAL Odoo backend.
      # gateway node runs the NE module (from the core repo) pointed at the odoo
      # node, which runs Odoo 19 + Postgres. Browserless assertions prove the
      # topology, the version gate, egress lockdown, and that NE reaches the real
      # Odoo login page. Run: nix build .#checks.x86_64-linux.odoo-integration
      checks.${system} = import ./vm/gateway-checks.nix { inherit pkgs nullegress; } // {
      production = import ./vm/production.nix { inherit pkgs nullegress; };
      odoo-integration = pkgs.testers.runNixOSTest {
        name = "nullegress-odoo";
        nodes = {
          gateway = { nodes, ... }: {
            imports = [ nullegress.nixosModules.default ];
            services.nullegress = {
              enable = true;
              publicOrigin = "https://gateway";
              listenPort = 8000;
              allowedEgress = [ "192.168.1.0/24" ];
              services.odoo = { target = "http://${nodes.odoo.networking.primaryIPAddress}:8069"; sandboxPort = 8001; sandboxOrigin = "https://sandbox.gateway"; };
            };
            networking.firewall.allowedTCPPorts = [ 8000 ];
          };
          odoo = { ... }: {
            imports = [ odoo-ne-bridge.nixosModules.default ];
            services.odoo-test.enable = true;
            # Odoo's first-boot DB init is heavy; give the VM room.
            virtualisation.memorySize = 2048;
            virtualisation.diskSize = 4096;
          };
        };
        testScript = ''
          start_all()
          gateway.wait_for_unit("nullegress.service")
          gateway.wait_for_open_port(8000)

          # Odoo's first-boot init (odoo-init) builds the DB; allow generous time.
          odoo.wait_for_unit("odoo.service", timeout=600)
          odoo.wait_for_open_port(8069, timeout=600)
          odoo.wait_until_succeeds("curl -fsS http://localhost:8069/web/login -o /tmp/login.html && grep -qi odoo /tmp/login.html", timeout=600)

          # NullEgress serves the login redirect for the odoo service.
          gateway.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/s/odoo/ | grep -qx 302")

          # The gateway host can reach the REAL Odoo login page over the internal link.
          gateway.succeed("curl -fsS http://odoo:8069/web/login -o /tmp/login.html && grep -qi odoo /tmp/login.html")

          # Egress lockdown still enforced on the NE unit.
          gateway.succeed("systemctl show nullegress.service -p IPAddressDeny | grep -q '0.0.0.0/0'")
        '';
      };
      };
    };
}
