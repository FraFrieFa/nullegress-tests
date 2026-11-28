# nullegress-testkit

Red-team harness, attack corpus, and sample backends for **NullEgress**. This is
dev-only tooling, deliberately kept out of the shippable gateway repo so that
repo's audit surface stays minimal.

It drives the gateway binary from a sibling checkout (`../nullegress/target/release/nullegress`,
override with `NULLEGRESS_BIN`). Clone both side by side:

```
~/nullegress           # the gateway (reviewable, shipped)
~/nullegress-tests     # this testkit
```

## Setup

```sh
cd ../nullegress       && nix develop --command cargo build --release
cd ../nullegress-tests && nix develop --command npm install
```

## Tests

| Command | What it checks | Browser |
|---|---|---|
| `npm test` | Browser-level isolation red-team (the `attacks/` corpus + built-in vectors) across top-level / control / allowlist / isolated setups | real Chrome + Edge |
| `npm run test:gateway` | Gateway proxy red-team: bridge/exfil, forged Host, CRLF, etc. | real Chrome + Edge |
| `npm run test:auth` | Auth: WebAuthn, sessions, rate-limit, audit log | Playwright chromium |
| `npm run test:gate` | Browser-version gate: 403 below Chromium 157, 200 at/above | none (HTTP only) |
| `npm run test:odoo` | Real Odoo 19 behind NE: login, webclient, Discuss, zero egress | Chromium (`CHROME_PATH`) |
| `nix build .#checks.x86_64-linux.<name>` | NixOS VM checks: `integration` (module boots, egress directives), `dns-egress` (no packet leaves the box), `production` (TLS front, two hostnames, real browser: register, sign in, frame on the sandbox origin, zero egress), `odoo-integration` (real Odoo behind the module) | Chromium inside the VM (`production` only) |

The flake takes the gateway from `github:FraFrieFa/nullegress`. To test a local
checkout instead, add `--override-input nullegress git+file://$PWD/../nullegress`
to `nix develop` and `nix build`.

The functional/red-team suites run with `GW_MIN_CHROMIUM=0` so the version gate
doesn't block their (pre-157) test browsers; `test:gate` runs the gate at its real
default to assert it.

See `RECOMMENDATION.md` for deployment guidance, including why the gateway requires
Chromium 157+ (the one historical preconnect leak was a Chromium bug fixed in 157;
the gate fails closed below it).
