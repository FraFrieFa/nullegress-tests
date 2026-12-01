#!/usr/bin/env bash
# Provision an ephemeral Postgres + Odoo on the host for the browser e2e.
# Usage: source/run inside `nix develop`. Prints ODOO_PORT; writes PIDs/dirs to
# $ODOO_RUN. Call tests/odoo-down.sh to tear down.
set -euo pipefail

ODOO_PKG="${ODOO_PKG:?set ODOO_PKG to the odoo store path}"
ODOO_RUN="${ODOO_RUN:-/tmp/odoo-e2e-run}"
ODOO_PORT="${ODOO_PORT:-8069}"
rm -rf "$ODOO_RUN"; mkdir -p "$ODOO_RUN"
PGDATA="$ODOO_RUN/pg"; SOCK="$ODOO_RUN/sock"; DATA="$ODOO_RUN/data"
mkdir -p "$SOCK" "$DATA"

echo "[odoo-up] initdb..."
initdb -D "$PGDATA" -U postgres --auth=trust >/dev/null 2>&1
pg_ctl -D "$PGDATA" -l "$ODOO_RUN/pg.log" -o "-k $SOCK -h '' -c max_connections=300" -w start
createuser -h "$SOCK" -U postgres -s odoo

ADDONS="${NE_BRIDGE_ADDONS:?enter the dev shell (nix develop)},$ODOO_PKG/libexec/odoo/addons,$ODOO_PKG/libexec/odoo/odoo/addons"
# db_maxconn is raised because the webclient boot fires many requests in
# parallel through NE; the dev default (64) is exhausted during boot.
COMMON="${ODOO_CONF:+-c $ODOO_CONF }--addons-path=$ADDONS --data-dir=$DATA --db_host=$SOCK --db_user=odoo --no-database-list --db_maxconn=200"

# mail is installed so the e2e can exercise Odoo's chat (Discuss) in isolation.
echo "[odoo-up] init db (base + mail + ne_bridge + demo)..."
"$ODOO_PKG/bin/odoo" $COMMON -d odoo --init base,mail,ne_bridge --stop-after-init --with-demo >"$ODOO_RUN/init.log" 2>&1

if [ -n "${ODOO_SETUP_SQL:-}" ]; then psql -h "$SOCK" -U odoo -d odoo -qc "$ODOO_SETUP_SQL"; fi

echo "[odoo-up] start odoo on :$ODOO_PORT ..."
"$ODOO_PKG/bin/odoo" $COMMON -d odoo --http-port="$ODOO_PORT" --http-interface=127.0.0.1 >"$ODOO_RUN/odoo.log" 2>&1 &
echo $! > "$ODOO_RUN/odoo.pid"

echo "[odoo-up] waiting for /web/login ..."
for i in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$ODOO_PORT/web/login" -o "$ODOO_RUN/login.html" 2>/dev/null && grep -qi odoo "$ODOO_RUN/login.html"; then
    echo "[odoo-up] ready"; exit 0
  fi
  sleep 2
done
echo "[odoo-up] FAILED to come up; last log:"; tail -20 "$ODOO_RUN/odoo.log"; exit 1
