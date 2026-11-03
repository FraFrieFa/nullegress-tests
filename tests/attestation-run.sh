#!/usr/bin/env bash
# Runs the TPM attestation rejection test under a throwaway Xvfb (the WebAuthn
# virtual authenticator needs a real Chrome, which needs a display). Run inside
# `nix develop`. CHROME_PATH comes from the dev shell.
set -euo pipefail
DISP=":98"
Xvfb "$DISP" -screen 0 1280x900x24 >/tmp/ne-xvfb-attest.log 2>&1 &
XVFB_PID=$!
trap 'kill $XVFB_PID 2>/dev/null || true' EXIT
sleep 1
DISPLAY="$DISP" node tests/attestation-test.mjs
