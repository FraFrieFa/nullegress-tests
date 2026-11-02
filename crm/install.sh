#!/usr/bin/env bash
[ -n "${IN_NIX_SHELL:-}" ] || exec nix develop "$(dirname "$(readlink -f "$0")")/.." --command "$0" "$@"
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/app/install"
step() { php -d memory_limit=512M cli.php -a "$1" -d "$2"; }
step step1 "user-lang=en_US"
step setupConfirmation "host-name=127.0.0.1:3307&db-name=espo&db-user-name=espo&db-user-password=espo&db-platform=Mysql"
step checkPermission ""
step saveSettings "site-url=http://127.0.0.1:8080&default-permissions-user=$(id -un)&default-permissions-group=$(id -gn)"
step buildDatabase ""
step createUser "user-name=admin&user-pass=admin"
step savePreferences "dateFormat=YYYY-MM-DD&timeFormat=HH:mm&timeZone=UTC&weekStart=1&defaultCurrency=EUR&thousandSeparator=,&decimalMark=."
step finish ""
