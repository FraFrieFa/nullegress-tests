#!/usr/bin/env bash
# One self-contained job: provision Postgres+Odoo, run the browser e2e under
# Xvfb, tear everything down. Keeping it in a single process keeps the daemons
# alive for the test's lifetime. Run inside `nix develop`.
set -uo pipefail
cd "$(dirname "$0")/.."
export ODOO_RUN="${ODOO_RUN:-/tmp/odoo-e2e-run}"
export ODOO_PORT="${ODOO_PORT:-8069}"
export TARGET="http://127.0.0.1:$ODOO_PORT"
: "${ODOO_PKG:?set ODOO_PKG}"

cleanup() { bash tests/odoo-down.sh || true; }
trap cleanup EXIT

echo "=== provisioning Odoo ==="
if ! bash tests/odoo-up.sh; then echo "provision failed"; exit 1; fi

echo "=== running browser e2e under Xvfb ==="
DISP=":99"
Xvfb "$DISP" -screen 0 1280x900x24 >"$ODOO_RUN/xvfb.log" 2>&1 &
XVFB_PID=$!
trap 'kill $XVFB_PID 2>/dev/null; cleanup' EXIT
sleep 1
# Disable the version gate for the e2e (test browser is Chrome 156 < 157). Must
# be set before node starts: the gate reads it at module load.
DISPLAY="$DISP" GW_MIN_CHROMIUM=0 node tests/odoo-e2e.mjs
rc=$?
echo "=== e2e exit: $rc ==="
exit $rc
