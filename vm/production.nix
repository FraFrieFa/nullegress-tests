{ pkgs, nullegress }:
let
  certs = pkgs.runCommand "nullegress-test-certs" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -keyout $out/key.pem -out $out/cert.pem -subj /CN=apps.test \
      -addext "subjectAltName=DNS:apps.test,DNS:odoo.sandbox.test"
    openssl x509 -in $out/cert.pem -pubkey -noout | openssl pkey -pubin -outform der \
      | openssl dgst -sha256 -binary | base64 | tr -d '\n' > $out/spki
  '';
  site = port: {
    onlySSL = true;
    sslCertificate = "${certs}/cert.pem";
    sslCertificateKey = "${certs}/key.pem";
    locations."/".proxyPass = "http://127.0.0.1:${toString port}";
  };
in
pkgs.testers.runNixOSTest {
  name = "nullegress-production";
  nodes = {
    gateway = { nodes, ... }: {
      imports = [ nullegress.nixosModules.default ];
      services.nullegress = {
        enable = true;
        publicOrigin = "https://apps.test";
        listenPort = 8000;
        allowedEgress = [ "192.168.1.0/24" ];
        services.odoo = { target = "http://${nodes.odoo.networking.primaryIPAddress}:8069"; sandboxPort = 8001; sandboxOrigin = "https://odoo.sandbox.test"; };
      };
      systemd.services.nullegress.environment.GW_MIN_CHROMIUM = toString (pkgs.lib.versions.major pkgs.chromium.version);
      services.nginx = {
        enable = true;
        recommendedProxySettings = true;
        virtualHosts."apps.test" = site 8000;
        virtualHosts."odoo.sandbox.test" = site 8001;
      };
      networking.firewall.allowedTCPPorts = [ 443 ];
    };
    odoo = { pkgs, ... }: {
      networking.firewall.allowedTCPPorts = [ 8069 ];
      systemd.tmpfiles.rules = [ "f /srv/index.html 0644 root root - ODOO-SECRET-DATA" ];
      systemd.services.odoo-stub = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8069 --directory /srv";
      };
    };
    client = { nodes, ... }: {
      virtualisation.memorySize = 2048;
      networking.hosts.${nodes.gateway.networking.primaryIPAddress} = [ "apps.test" "odoo.sandbox.test" ];
      environment.systemPackages = [ pkgs.chromium pkgs.nodejs ];
    };
  };
  testScript = ''
    import shlex
    start_all()
    gateway.wait_for_unit("nullegress.service")
    gateway.wait_for_unit("nginx.service")
    odoo.wait_for_open_port(8069)

    gateway.wait_for_open_port(8000)
    gateway.wait_for_open_port(8001)
    out = gateway.succeed("nullegress-admin invite alice odoo")
    lines = out.splitlines()
    link = next(line for line in lines if "one channel" in line).split()[-1]
    code = next(line for line in lines if "another" in line).split()[-1]

    client.execute("chromium --headless=new --no-sandbox --remote-debugging-port=9222 --user-data-dir=/tmp/chrome --ignore-certificate-errors-spki-list=$(cat ${certs}/spki) about:blank >/tmp/chrome.log 2>&1 &")
    client.wait_for_open_port(9222)
    print(client.succeed(f"node ${./browser.mjs} {shlex.quote(link)} {shlex.quote(code)}"))
  '';
}
