#!/usr/bin/env bash
[ -n "${IN_NIX_SHELL:-}" ] || exec nix develop "$(dirname "$(readlink -f "$0")")/.." --command "$0" "$@"
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
CRM="$PWD"
RUN="$CRM/.run"
mkdir -p "$RUN"

if [ ! -d "$CRM/.db/mysql" ]; then
  mkdir -p "$CRM/.db"
  mariadb-install-db --no-defaults --datadir="$CRM/.db" --auth-root-authentication-method=normal > "$RUN/db-init.log" 2>&1
fi

setsid nohup mariadbd --no-defaults --datadir="$CRM/.db" --socket="$RUN/db.sock" --pid-file="$RUN/db.pid" --bind-address=127.0.0.1 --port=3307 > "$RUN/db.log" 2>&1 &

until mariadb-admin --no-defaults --socket="$RUN/db.sock" -uroot ping >/dev/null 2>&1; do sleep 1; done
mariadb --no-defaults --socket="$RUN/db.sock" -uroot -e "CREATE DATABASE IF NOT EXISTS espo; CREATE USER IF NOT EXISTS 'espo'@'127.0.0.1' IDENTIFIED BY 'espo'; GRANT ALL ON espo.* TO 'espo'@'127.0.0.1';"

setsid nohup php -S 127.0.0.1:8080 "$CRM/router.php" > "$RUN/php.log" 2>&1 &
echo "EspoCRM: http://127.0.0.1:8080"
