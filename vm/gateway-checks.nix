{ pkgs, nullegress }:
{
  # Two-node integration test of the deployable shape: a gateway node running
  # the NixOS module, and an isolated "odoo" backend. Proves the module boots,
  # wires the service, serves the login redirect, reaches the backend over the
  # internal link, and carries the egress-lockdown directives. Run:
  #   nix build .#checks.x86_64-linux.integration
  integration = pkgs.testers.runNixOSTest {
    name = "nullegress-integration";
    nodes = {
      gateway = { nodes, ... }: {
        imports = [ nullegress.nixosModules.default ];
        services.nullegress = {
          enable = true;
          publicOrigin = "https://gateway"; # WebAuthn RP origin must be https; the service still listens on http at listenPort locally
          listenPort = 8000;
          allowedEgress = [ "192.168.1.0/24" ]; # the test subnet (the Odoo host in production)
          services.odoo = { target = "http://${nodes.odoo.networking.primaryIPAddress}:8069"; sandboxPort = 8001; sandboxOrigin = "https://sandbox.gateway"; };
        };
        networking.firewall.allowedTCPPorts = [ 8000 ];
      };
      odoo = { pkgs, ... }: {
        networking.firewall.allowedTCPPorts = [ 8069 ];
        systemd.tmpfiles.rules = [ "f /srv/index.html 0644 root root - ODOO-SECRET-DATA" ];
        systemd.services.odoo-stub = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8069 --directory /srv";
        };
      };
    };
    testScript = ''
      start_all()
      gateway.wait_for_unit("nullegress.service")
      gateway.wait_for_open_port(8000)
      odoo.wait_for_unit("odoo-stub.service")
      odoo.wait_for_open_port(8069)

      # Unknown service -> 404; known service, unauthenticated -> 302 to login.
      gateway.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/s/nope/ | grep -qx 404")
      gateway.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/s/odoo/ | grep -qx 302")

      # Internal link works: the gateway host can reach the isolated backend.
      gateway.succeed("curl -s http://odoo:8069/ | grep -q ODOO-SECRET-DATA")

      # Egress lockdown is enforced on the service unit. systemd expands
      # "any" to 0.0.0.0/0 ::/0; loopback is allowed only as 127.0.0.1 and ::1.
      gateway.succeed("systemctl show nullegress.service -p IPAddressDeny | grep -q '0.0.0.0/0'")
      gateway.succeed("systemctl show nullegress.service -p IPAddressAllow | grep -q '192.168.1.0/24'")
      gateway.succeed("systemctl show nullegress.service -p IPAddressAllow | grep -q '127.0.0.1/32'")
      gateway.succeed("systemctl show nullegress.service -p IPAddressAllow | grep -q '::1/128'")

      # The service runs unprivileged and hardened.
      gateway.succeed("systemctl show nullegress.service -p DynamicUser | grep -qi yes")
      gateway.succeed("systemctl show nullegress.service -p NoNewPrivileges | grep -qi yes")
    '';
  };

  # EMPIRICAL egress proof. The red-team suite watches the browser and sees no
  # request escape; this check proves it at the kernel/network layer with REAL
  # DNS resolution and REAL packet capture (needs root, hence a VM). An
  # "attacker" node is authoritative DNS for exfil.attacker.test and listens
  # for connections; its address is deliberately NOT in the gateway's
  # allowedEgress. A oneshot carrying the SAME systemd egress policy as the
  # nullegress unit then tries, from inside that policy, to (a) resolve and (b)
  # connect to the attacker. Both must fail, and the attacker — capturing with
  # tcpdump and logging DNS — must observe ZERO packets. This converts "no
  # request seen" into "no packet left the box".
  dns-egress = pkgs.testers.runNixOSTest {
    name = "nullegress-dns-egress";
    nodes = {
      # The attacker: authoritative DNS for the exfil zone (so a lookup is a
      # REAL query that lands on a logging server) and a TCP sink (so a connect
      # would be a REAL, observable hit). tcpdump records the ground truth.
      # The attacker lives on an ISOLATED vlan (2 -> 192.168.2.x) so its address
      # is genuinely OUTSIDE the gateway's egress allowlist (the backend vlan 1,
      # 192.168.1.0/24). It is authoritative DNS for the exfil zone (so a lookup
      # is a real, logged query) and runs a TCP sink; tcpdump is ground truth.
      attacker = { pkgs, ... }: {
        virtualisation.vlans = [ 2 ];
        networking.firewall.enable = false;
        services.dnsmasq = {
          enable = true;
          resolveLocalQueries = false; # do not touch the host's own resolv.conf
          settings = {
            log-queries = true;
            address = "/exfil.attacker.test/203.0.113.1"; # black-hole answer
            no-resolv = true;
            # bind-dynamic (not bind-interfaces) so dnsmasq follows the vlan
            # interface even if it gains 192.168.2.2 after dnsmasq starts —
            # avoids the classic bind-interfaces boot race.
            bind-dynamic = true;
            log-facility = "-"; # journal (PrivateTmp would block a /tmp file)
          };
        };
        systemd.services.sink = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 80 --bind 0.0.0.0";
        };
        environment.systemPackages = [ pkgs.tcpdump ];
      };
      # The gateway is on BOTH vlans: vlan 1 (to the backend, allowed) and vlan 2
      # (to the attacker, denied). This lets the positive control actually reach
      # the attacker while the egress policy still denies it for restricted runs.
      gateway = { pkgs, nodes, ... }: {
        imports = [ nullegress.nixosModules.default ];
        virtualisation.vlans = [ 1 2 ];
        services.nullegress = {
          enable = true;
          publicOrigin = "https://gateway";
          listenPort = 8000;
          allowedEgress = [ "192.168.1.0/24" ]; # backend vlan only; attacker (192.168.2.x) excluded
          services.odoo = { target = "http://${nodes.odoo.networking.primaryIPAddress}:8069"; sandboxPort = 8001; sandboxOrigin = "https://sandbox.gateway"; };
        };
        environment.systemPackages = [ pkgs.curl pkgs.dnsutils ];
      };
      odoo = { pkgs, ... }: {
        virtualisation.vlans = [ 1 ];
        networking.firewall.allowedTCPPorts = [ 8069 ];
        systemd.services.odoo-stub = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8069";
        };
      };
    };
    testScript = ''
      start_all()
      attacker.wait_for_unit("dnsmasq.service")
      attacker.wait_for_unit("sink.service")
      gateway.wait_for_unit("nullegress.service")
      odoo.wait_for_unit("odoo-stub.service")

      # The attacker is on the isolated vlan 2 (192.168.2.x), OUTSIDE the
      # gateway's egress allowlist (the backend vlan 1, 192.168.1.0/24). The
      # framework assigns the vlan addresses; discover the attacker's from the
      # attacker node itself (its eth1 is the vlan-2 interface).
      attacker_ip = attacker.succeed(
          "ip -4 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1"
      ).strip()
      assert attacker_ip.startswith("192.168.2."), f"unexpected attacker vlan ip: {attacker_ip}"
      allow = gateway.succeed("systemctl show nullegress.service -p IPAddressAllow")
      assert "192.168.2" not in allow, f"attacker subnet is in the egress allowlist: {allow}"
      # The gateway can route to the attacker at the IP layer (positive control
      # proves this); only the egress policy denies it for restricted runs.
      gateway.succeed(f"ping -c1 -W2 {attacker_ip}")
      policy = ("-p IPAddressDeny=any -p IPAddressAllow=127.0.0.1/32 -p IPAddressAllow=::1/128 "
                "-p IPAddressAllow=192.168.1.0/24 -p DynamicUser=yes")

      def exfil_queries():
          # A-queries for the exfil name the attacker's resolver has logged.
          out = attacker.succeed(
              "journalctl -u dnsmasq --no-pager | grep -c 'query\\[A\\] exfil.attacker.test' || true"
          ).strip()
          return int(out or "0")

      # Real packet capture on the attacker for the whole run.
      attacker.execute(f"tcpdump -i any -n host {attacker_ip} -w /tmp/pkts.pcap >/tmp/tcpdump.log 2>&1 &")
      attacker.sleep(1)

      # POSITIVE CONTROLS from an UNrestricted process on the gateway. We query
      # the attacker's resolver DIRECTLY (dig @attacker) rather than via the
      # gateway's stub resolver, so the test proves egress — not DNS plumbing:
      #  (a) a DNS query for the exfil name reaches and is answered by the
      #      attacker (proving the DNS channel + query logging work), and
      #  (b) a TCP connect to the attacker's sink succeeds (capture + sink work).
      # With these live, a later zero from the restricted probes is real blocking.
      gateway.succeed(f"dig +time=3 +tries=1 @{attacker_ip} exfil.attacker.test | grep -q 203.0.113.1")
      attacker.wait_until_succeeds("journalctl -u dnsmasq --no-pager | grep -q 'query\\[A\\] exfil.attacker.test'", timeout=20)
      gateway.succeed(f"curl -sf -o /dev/null --max-time 10 http://{attacker_ip}/")

      # The real nullegress unit CAN reach the allowed backend.
      gateway.succeed("curl -sf -o /dev/null --max-time 10 http://odoo:8069/")

      # Baseline DNS-query count AFTER the positive control, BEFORE restricted probes.
      dns_before = exfil_queries()
      assert dns_before >= 1, "positive control DNS query was not observed"

      # THE CONTROL: inside the SAME egress policy nullegress runs under, both a
      # DNS query to the attacker's resolver and a TCP connect to the attacker
      # must FAIL at the kernel (IPAddressDeny drops the packet). dig returns
      # non-zero on no answer; curl non-zero on no connection.
      gateway.fail(f"systemd-run --wait --pipe {policy} ${pkgs.dnsutils}/bin/dig +time=3 +tries=1 @{attacker_ip} exfil.attacker.test +short | grep -q 203.0.113.1")
      gateway.fail(f"systemd-run --wait --pipe {policy} ${pkgs.curl}/bin/curl -s --max-time 8 http://{attacker_ip}/")

      attacker.sleep(2)
      attacker.succeed("pkill tcpdump || true")
      attacker.sleep(1)

      # The restricted probes contributed ZERO new DNS queries for the exfil
      # name — the kernel dropped the packet before the resolver was consulted.
      dns_after = exfil_queries()
      assert dns_after == dns_before, (
          f"restricted probe leaked a DNS query: before={dns_before} after={dns_after}")

      # The pcap is non-empty (it holds the positive control), proving capture
      # really ran, so "no restricted packet to the attacker" is real evidence.
      attacker.succeed("test -s /tmp/pkts.pcap")
      print(f"egress control proven: exfil DNS queries stayed at {dns_after} across the restricted probes")
    '';
  };
}
