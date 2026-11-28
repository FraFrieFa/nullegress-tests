# nullegress-testkit

Red-team harness, attack corpus and sample backends for [NullEgress](https://github.com/FraFrieFa/nullegress). The gateway repo holds only the shipped code; this repo holds the tooling that tests it.

The npm suites drive the gateway binary from a sibling checkout (`../nullegress/target/release/nullegress`, override with `NULLEGRESS_BIN`):

```
~/nullegress           # the gateway
~/nullegress-tests     # this testkit
```

## Setup

```sh
git clone https://github.com/FraFrieFa/nullegress
cd nullegress          && nix develop --command cargo build --release
cd ../nullegress-tests && nix develop --command npm install
```

## Tests

| Command | What it checks | Browser |
|---|---|---|
| `npm test` | Browser-level isolation red-team (the `attacks/` corpus + built-in vectors) across top-level / control / allowlist / isolated setups | real Chrome + Edge |
| `npm run test:gateway` | Gateway proxy red-team: bridge/exfil, forged Host, CRLF, etc. | real Chrome + Edge |
| `npm run test:auth` | Auth: WebAuthn, sessions, rate-limit, audit log | Playwright chromium |
| `npm run test:http` | Gateway HTTP surface: tickets, path validation, request smuggling, `Set-Cookie` filtering | none (HTTP only) |
| `npm run test:jar` | Backend logins survive a gateway restart | none (HTTP only) |
| `npm run test:hardening` | Cookie path/expiry handling, error pages, rate limit | none (HTTP only) |
| `npm run test:gate` | Browser-version gate: 403 below Chromium 157, 200 at/above | none (HTTP only) |
| `npm run test:odoo` | Real Odoo 19 behind NE: login, webclient, Discuss, zero egress | Chromium (`CHROME_PATH`) |
| `nix build .#checks.x86_64-linux.<name>` | NixOS VM checks: `integration` (module boots, egress directives), `dns-egress` (kernel drops every packet to the attacker), `production` (TLS front, two hostnames, real browser: register, sign in, frame on the sandbox origin, zero egress), `odoo-integration` (real Odoo behind the module) | Chromium inside the VM (`production` only) |

The flake takes the gateway from `github:FraFrieFa/nullegress`. To test a local checkout, add `--override-input nullegress git+file://$PWD/../nullegress` to `nix develop` and `nix build`.

The functional and red-team suites run with `GW_MIN_CHROMIUM=0` so they can use pre-157 test browsers; `test:gate` runs the gate at its default.

`RECOMMENDATION.md` has the deployment guidance and the full results.
