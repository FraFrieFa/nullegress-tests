{ pkgs, nullegress, odoo-ne-bridge }:
let
  keys = {
    gateway = { private = pkgs.writeText "wg-gateway" "mD+U54O4Hc6OTB4rHFNMyhIuy93N99JUUnHdVYrqxn8="; public = "uy2UKaLh8tltLJNN8HKfd26bRzQHMRVhscoXzVlulAM="; };
    odoo = { private = pkgs.writeText "wg-odoo" "MN5+nb+6/CYI5o6MGCR1ix+C60J44xHTbwQPkvDmfk0="; public = "PU/DDB+g8s1QokxhoJ+ZCiDmCyyKeN41r0KEwObRbzE="; };
  };
  ssoSecret = pkgs.writeText "sso-secret" "test-only-shared-secret-0123456789abcdef0123456789";
  assertion = pkgs.writers.writePython3Bin "ne-assertion" { } ''
    import base64
    import hashlib
    import hmac
    import secrets
    import sys
    import time

    secret, user, sid, method, path = sys.argv[1:6]
    key = open(secret).read().strip().encode()


    def mac(data):
        digest = hmac.new(key, data.encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


    ts, nonce = int(time.time()), secrets.token_urlsafe(16)
    session = mac(f"session\n{sid}")
    data = f"v2\nodoo\n{user}\n{ts}\n{nonce}\n{session}\n{method}\n{path}"
    print(f"v2.{ts}.{nonce}.{session}.{mac(data)}")
  '';
in
pkgs.testers.runNixOSTest {
  name = "nullegress-odoo";
  nodes = {
    gateway = { nodes, ... }: {
      imports = [ nullegress.nixosModules.default ];
      services.nullegress = {
        enable = true;
        publicOrigin = "https://gateway";
        listenPort = 8000;
        tunnel = {
          enable = true;
          address = "10.100.0.1/24";
          privateKeyFile = keys.gateway.private;
          peers.odoo = { publicKey = keys.odoo.public; endpoint = "${nodes.odoo.networking.primaryIPAddress}:51820"; address = "10.100.0.2"; };
        };
        services.odoo = { target = "http://10.100.0.2:8069"; sandboxPort = 8001; sandboxOrigin = "https://sandbox.gateway"; ssoSecretFile = ssoSecret; };
      };
      environment.systemPackages = [ assertion pkgs.curl ];
      networking.firewall.allowedTCPPorts = [ 8000 ];
    };
    odoo = { ... }: {
      imports = [ odoo-ne-bridge.nixosModules.default ];
      services.odoo-test = {
        enable = true;
        ssoSecretFile = ssoSecret;
        tunnel = {
          enable = true;
          address = "10.100.0.2/24";
          privateKeyFile = keys.odoo.private;
          gateway = { publicKey = keys.gateway.public; address = "10.100.0.1"; };
        };
      };
      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 4096;
    };
  };
  testScript = ''
    import shlex

    start_all()
    gateway.wait_for_unit("nullegress.service")
    gateway.wait_for_open_port(8000)
    odoo.wait_for_unit("odoo.service", timeout=900)
    odoo.wait_until_succeeds("curl -sS -o /tmp/login.html http://10.100.0.2:8069/web/login && grep -qi nullegress /tmp/login.html", timeout=900)

    with subtest("Odoo listens only inside the tunnel"):
        odoo.fail("curl -sS --max-time 5 http://127.0.0.1:8069/web/login")
        gateway.fail("curl -sS --max-time 5 http://odoo:8069/web/login")
        gateway.succeed("curl -sS --max-time 10 -o /tmp/login.html http://10.100.0.2:8069/web/login && grep -qi nullegress /tmp/login.html")

    with subtest("NullEgress may reach only the tunnel peer"):
        gateway.succeed("systemctl show nullegress.service -p IPAddressDeny | grep -q '0.0.0.0/0'")
        allow = gateway.succeed("systemctl show nullegress.service -p IPAddressAllow")
        assert "10.100.0.2" in allow, allow
        assert "192.168." not in allow, allow
        gateway.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/s/odoo/ | grep -qx 302")

    odoo.succeed(
        "sudo -u odoo psql odoo -c \""
        "INSERT INTO ne_identity (name) VALUES ('alice'); "
        "INSERT INTO ne_identity_res_users_rel (identity_id, user_id) "
        "SELECT i.id, u.id FROM ne_identity i, res_users u WHERE i.name = 'alice' AND u.login = 'admin';\""
    )

    def call(method, path, sid="sid-1", user="alice", jar="/tmp/jar", assertion=None, data=None):
        if assertion is None:
            assertion = gateway.succeed(f"ne-assertion ${ssoSecret} {user} {sid} {method} '{path}'").strip()
        headers = f"-H 'x-gateway-user: {user}' -H 'x-gateway-assertion: {assertion}'" if assertion else ""
        body = f"-H 'content-type: application/json' --data {shlex.quote(data)}" if data else ""
        return gateway.succeed(
            f"curl -s -o /tmp/body -w '%{{http_code}} %{{redirect_url}}' -b {jar} -c {jar} -X {method} {headers} {body} "
            f"'http://10.100.0.2:8069{path}'"
        ).strip(), assertion

    info = '{"jsonrpc":"2.0","method":"call","params":{}}'
    def signed_in(**kw):
        call("POST", "/web/session/get_session_info", data=info, **kw)
        return gateway.succeed("grep -c '\"uid\": *[0-9]' /tmp/body || true").strip() != "0"

    with subtest("NullEgress is the only way in"):
        status, _ = call("GET", "/web/login?password_login=1", jar="/tmp/jar-pw", assertion="")
        assert status.startswith("403"), status
        gateway.fail("grep -q 'name=\"password\"' /tmp/body")
        login = '{"jsonrpc":"2.0","method":"call","params":{"service":"common","method":"login","args":["odoo","admin","admin"]}}'
        gateway.succeed(f"curl -s -H 'content-type: application/json' --data {shlex.quote(login)} http://10.100.0.2:8069/jsonrpc | grep -q '\"result\": false'")
        for path in ("/web/signup", "/web/reset_password"):
            status, _ = call("GET", path, jar="/tmp/jar-pw", assertion="")
            assert status.startswith("404"), f"{path} {status}"

    with subtest("a signed assertion signs alice in without a password"):
        status, used = call("GET", "/ne/login")
        assert status.startswith("303") and "/odoo" in status, status
        assert signed_in()

    with subtest("a replayed sign-in assertion is refused"):
        status, _ = call("GET", "/ne/login", jar="/tmp/jar-replay", assertion=used)
        assert "/odoo" not in status, status
        assert not signed_in(jar="/tmp/jar-replay")

    with subtest("a forged assertion is refused"):
        status, _ = call("GET", "/ne/login", jar="/tmp/jar-forged", assertion=used[:-4] + "AAAA")
        assert "/odoo" not in status, status

    with subtest("a copied Odoo cookie is useless without its NE session"):
        gateway.succeed("cp /tmp/jar /tmp/jar-stolen && cp /tmp/jar /tmp/jar-bare")
        assert not signed_in(jar="/tmp/jar-stolen", sid="another-ne-session")
        assert not signed_in(jar="/tmp/jar-bare", assertion="")
        assert signed_in(), "the real NE session lost its Odoo session"

    with subtest("removing the mapping ends the Odoo session"):
        odoo.succeed("sudo -u odoo psql odoo -c 'DELETE FROM ne_identity_res_users_rel'")
        assert not signed_in()
  '';
}
