# nullegress-testkit

Red-team harness, attack corpus and sample backends for [NullEgress](https://github.com/FraFrieFa/nullegress). The gateway repo holds only the shipped code; this repo holds the tooling that tests it.

The flake locks the gateway source and provides its Nix-built binary to the test shell. The npm suites use that binary and the matching frame shim source.

## Setup

```sh
git clone https://github.com/FraFrieFa/nullegress-tests
cd nullegress-tests
nix develop --command npm ci
```

Run the npm commands below inside `nix develop`, or prefix each with `nix develop --command`.

## Tests

| Command | What it checks | Browser |
|---|---|---|
| `npm test` | Browser-level isolation red-team (the `attacks/` corpus + built-in vectors) across top-level / control / allowlist / isolated setups | real Chrome + Edge |
| `npm run test:gateway` | Gateway proxy red-team: bridge/exfil, forged Host, CRLF, etc. | real Chrome + Edge |
| `npm run test:auth` | Auth: WebAuthn, sessions, rate-limit, audit log | Playwright chromium |
| `npm run test:http` | Gateway HTTP surface: tickets, path validation, request smuggling, `Set-Cookie` filtering | none (HTTP only) |
| `npm run test:jar` | Backend logins survive a gateway restart | none (HTTP only) |
| `npm run test:hardening` | Cookie path/expiry handling, error pages, rate limit | none (HTTP only) |
| `npm run test:gate` | Browser-version gate: 403 below `GW_MIN_CHROMIUM`, 200 at/above | none (HTTP only) |
| `npm run test:odoo-sso` | Single sign-on into real Odoo 19: account picker, switching, single-account users, unmapped users and forged headers refused (no password login), zero egress | Chromium (`CHROME_PATH`) |
| `npm run test:odoo` | Real Odoo 19 behind NE: login, webclient, Discuss, zero egress | Chromium (`CHROME_PATH`) |
| `nix build .#checks.x86_64-linux.<name>` | NixOS VM checks: `integration` (module boots, egress directives), `dns-egress` (kernel drops every packet to the attacker), `production` (TLS front, two hostnames, real browser: register, sign in, frame on the sandbox origin, zero egress), `odoo-integration` (real Odoo behind the module over WireGuard; Odoo reachable only through the tunnel; sign-in assertion replay, forgery and session binding) | Chromium inside the VM (`production` only) |

The flake takes the gateway from `github:FraFrieFa/nullegress`. To test a local checkout, add `--override-input nullegress git+file:///absolute/path/to/nullegress` to `nix develop` or `nix build`. The override supplies both the binary and shim source.

Every suite runs stable Chrome and Edge from nixpkgs with the gate at its default.

`RECOMMENDATION.md` has the deployment guidance and the full results.
