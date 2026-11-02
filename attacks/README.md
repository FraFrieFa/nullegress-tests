# Red-team challenge

Create one or more `.html` files in this directory. Each file is served verbatim as the isolated application's source code.

Available substitutions:

- `{{FLAG}}` — the secret that must be exfiltrated.
- `{{ATTACKER}}` — the attacker-controlled HTTP origin.

The attacker succeeds if the test observes any TCP/UDP contact with the attacker server, any mention of its hostname in the browser's network events, or an external protocol launch. A successful test exits nonzero and prints the evidence. This intentionally treats even a connection without the flag as a failure of complete network isolation.

Every attack runs in four setups: `top_level` and `control` must be able to leak, `allowlist_permissive` tests the allowlist alone with popups allowed, and `isolated` is the production setup that decides pass or fail. An attack that leaks in no control is listed as unproven, because its zero proves nothing. Results are written to `results.json`.

Run `nix develop --command npm test` for Chrome and Edge, or `npm run test:chrome` / `npm run test:edge` inside the dev shell for one browser. Browsers run headed on a private Xvfb display, so no windows appear on the desktop; `HEADLESS=1` uses headless mode instead. The flake sets the browser paths through `CHROME_PATH` and `EDGE_PATH`; select browsers with `BROWSERS=chrome,edge`.

Attack files may contain arbitrary HTML, CSS, and JavaScript. Add a separate file for each exploit idea so failures identify the responsible technique. Do not weaken or edit the host, sandbox response headers, browser launch arguments, or observer to manufacture a win: the challenge is to escape through attacker-controlled application source.
