# NixOS module running Odoo 17 as a service with a local Postgres, for the
# NullEgress integration test (and as a reference for deploying the isolated
# Odoo host). Odoo is the untrusted backend; it must have NO internet egress in
# production (enforced at the host firewall on the Odoo machine).
{ config, lib, pkgs, ... }:
let
  cfg = config.services.odoo-test;
  odoo = import ./package.nix { inherit pkgs; };
  # The ne_bridge addon (additive, no core patch) makes stock Odoo run behind
  # NullEgress by routing its network through window.NE.
  neAddons = ./addons;
  addonsPath = "${neAddons},${odoo}/libexec/odoo/addons,${odoo}/libexec/odoo/odoo/addons";
  common = "--addons-path=${addonsPath} --data-dir=/var/lib/odoo --db_host=/run/postgresql --db_user=odoo --no-database-list --db_maxconn=200";
in
{
  options.services.odoo-test = {
    enable = lib.mkEnableOption "the Odoo test backend";
    httpPort = lib.mkOption { type = lib.types.port; default = 8069; };
    database = lib.mkOption { type = lib.types.str; default = "odoo"; };
  };

  config = lib.mkIf cfg.enable {
    services.postgresql = {
      enable = true;
      ensureUsers = [{ name = "odoo"; ensureClauses = { createdb = true; login = true; }; }];
    };

    users.users.odoo = { isSystemUser = true; group = "odoo"; home = "/var/lib/odoo"; createHome = true; };
    users.groups.odoo = { };

    # One-shot: initialise the database with the base module on first boot.
    systemd.services.odoo-init = {
      description = "Odoo database initialisation";
      after = [ "postgresql.service" ];
      requires = [ "postgresql.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "odoo";
        StateDirectory = "odoo";
      };
      script = ''
        if ! ${pkgs.postgresql}/bin/psql -lqt | cut -d'|' -f1 | grep -qw ${cfg.database}; then
          ${odoo}/bin/odoo ${common} -d ${cfg.database} --init base,ne_bridge --stop-after-init --without-demo=false
        fi
      '';
    };

    systemd.services.odoo = {
      description = "Odoo 17 (untrusted backend)";
      after = [ "odoo-init.service" ];
      requires = [ "odoo-init.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${odoo}/bin/odoo ${common} -d ${cfg.database} --http-port=${toString cfg.httpPort} --http-interface=0.0.0.0";
        User = "odoo";
        StateDirectory = "odoo";
        Restart = "on-failure";
      };
    };

    networking.firewall.allowedTCPPorts = [ cfg.httpPort ];
  };
}
