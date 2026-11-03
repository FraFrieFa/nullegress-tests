#!/usr/bin/env bash
set -uo pipefail
ODOO_RUN="${ODOO_RUN:-/tmp/odoo-e2e-run}"
[ -f "$ODOO_RUN/odoo.pid" ] && kill "$(cat "$ODOO_RUN/odoo.pid")" 2>/dev/null || true
[ -d "$ODOO_RUN/pg" ] && pg_ctl -D "$ODOO_RUN/pg" stop -m immediate >/dev/null 2>&1 || true
rm -rf "$ODOO_RUN"
echo "[odoo-down] torn down"
