#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."
export ODOO_RUN="${ODOO_RUN:-/tmp/odoo-sso-run}"
export ODOO_PORT="${ODOO_PORT:-8079}"
export TARGET="http://127.0.0.1:$ODOO_PORT"
: "${ODOO_PKG:?set ODOO_PKG}"

SECRETS=$(mktemp -d)
export NE_SSO_SECRET_FILE="$SECRETS/odoo.key"
head -c 48 /dev/urandom | base64 -w0 > "$NE_SSO_SECRET_FILE"
printf '[options]\nne_sso_secret = %s\nne_sso_service = odoo\n' "$(cat "$NE_SSO_SECRET_FILE")" > "$SECRETS/odoo.conf"
export ODOO_CONF="$SECRETS/odoo.conf"
export ODOO_SETUP_SQL="INSERT INTO ne_identity (name) VALUES ('alice'), ('bob'); INSERT INTO ne_identity_res_users_rel (identity_id, user_id) SELECT i.id, u.id FROM ne_identity i, res_users u WHERE (i.name = 'alice' AND u.login IN ('admin', 'demo')) OR (i.name = 'bob' AND u.login = 'demo');"

cleanup() { bash tests/odoo-down.sh || true; rm -rf "$SECRETS"; }
trap cleanup EXIT
bash tests/odoo-up.sh || { echo "provision failed"; exit 1; }

DISP=":98"
Xvfb "$DISP" -screen 0 1280x900x24 >"$ODOO_RUN/xvfb.log" 2>&1 &
XVFB_PID=$!
trap 'kill $XVFB_PID 2>/dev/null; cleanup' EXIT
sleep 1
DISPLAY="$DISP" node tests/odoo-sso-e2e.mjs
