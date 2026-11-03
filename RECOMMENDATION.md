# NullEgress: isolating untrusted frontends from the internet

**Serve the untrusted frontend from a dedicated sandbox origin with `Connection-Allowlist: ()`, and support only current Chrome and Edge.** The frontend runs normal JavaScript in the DOM, and its only way out is one secure function that calls the trusted gateway. A compromised frontend can skip that function, but then it can't communicate at all.

**One leak is open.** As of 2026-11-03, a `<link rel="preconnect">` added by script while the frame navigates opens a TCP connection, and off loopback a DNS lookup, to an attacker-chosen host that `Connection-Allowlist: ()` does not block. It reproduces 6/6 in both Chrome and Edge, on Linux and Windows. No request body leaves, but the hostname is a DNS-exfiltration channel. No gateway header or CSP directive closes it (see `PRECONNECT-LEAK.md`), so it is a gap in the allowlist feature itself and is being filed upstream. Every other probe was blocked in the isolated setup.

## Architecture

```
Browser
  Gateway page (trusted origin, holds the secure function)
    | postMessage only
    v
  <iframe sandbox="allow-scripts"> on its own origin
    Connection-Allowlist: ()
    Strict CSP + CSP sandbox
    Frontend HTML with assets inlined, plus the wrapper
    |
Gateway page -> gateway server -> that service's machine only
```

The gateway fetches the service's HTML, inlines its scripts and styles, adds the wrapper and sets the headers. The wrapper (`gateway/frame-shim.js`) sends `fetch`, `XMLHttpRequest`, dynamic scripts and images through the secure function, so the service mostly doesn't need changing. The wrapper is not a security control: all enforcement sits in the headers and the gateway.

## Design rules

1. **Use the empty allowlist `()`, never `response-origin`.** With `response-origin`, pages, workers and service workers served without the header leaked in both browsers. The allowlist doesn't carry over to them.
2. **Never use `allow-same-origin` or `allow-popups`.** `allow-same-origin` didn't leak under `()`, but it adds risk for no benefit. Popups stayed blocked only because `allow-popups` was off, so the allowlist wasn't tested on them.
3. **Put the header on every response from the sandbox origin.** Set it at the edge so it also covers errors. Use a separate origin for each app or tenant.
4. **Keep the secure function narrow.** The frame only supplies a method, a path, headers and a body. The gateway decides the destination, so one frame can only ever reach its own machine.
5. **Treat the machine as hostile.** Replace its security headers, never follow its redirects, keep its cookies in the gateway and never give it gateway credentials.
6. **Refuse to run on unsupported browsers.** Firefox and WebKit ignore the header and leaked through WebRTC. Enforce the browser requirement through device management, because user agent checks can be spoofed.

Keep CSP and the sandbox as well, since Chromium describes this feature as one layer of defense. Once it's stable, add the `connectionallowlist` iframe attribute, which refuses to load a frame that doesn't meet the requirement. It's in origin trial for Chrome 156–159 and is untested here.

## Registration and login

Windows devices only. Each user registers a Windows Hello key held in the TPM, and the gateway stores only the public key.

1. An admin runs `npm run admin -- invite <user> <service,service>`, then sends the link and the confirmation code through two different channels. The invite is single-use, expires after 15 minutes and is burned after 5 wrong codes.
2. The user opens the link on the trusted gateway origin, enters the code and confirms with Windows Hello.
3. The gateway accepts the key only with TPM attestation that chains to the pinned Microsoft TPM root, from the Windows Hello hardware authenticator, device-bound and user-verified.
4. Login signs a single-use challenge valid for 60 seconds. The session is an `HttpOnly`, `Secure`, `SameSite=Strict` cookie with a 15-minute idle limit and a 12-hour maximum, stored only as a hash.

The sandbox origin must stay on an unrelated domain. Each frame load needs a single-use ticket, and the gateway checks the user's access to that service on every secure function call. Machines get the user's name in `x-gateway-user`, never a credential. There is no password or email fallback: a user who loses their device gets a new invite.

## Test results

All tests run through `nix develop --command`.

- `npm test` runs 110 probes against the browser setup alone. See `results.json`.
  Latest sweep (Chrome 156 + Edge 156, 2026-11-03): the empty connection-allowlist
  (`allowlist_permissive`) blocks **all 110 vectors** — zero leaks. The only leak in
  the stricter `isolated` setup is the known `preconnect-navigation` (fixed in
  Chromium 157; see `PRECONNECT-LEAK.md`). The 21 channels added this round (Cache
  API, WASM streaming, JS FontFace, CSS mask/border-image/list-style/content/
  shape-outside, picture/video/audio source, credentialless iframe, no-cors/sync
  XHR, keepalive fetch, SVG xlink) are all blocked.
- `npm run test:gateway` runs those probes plus attacks on the secure function and hostile machine responses through the real gateway, with and without the wrapper. See `results-gateway.json`.
- `npm run test:auth` tests registration, login, sessions, tickets, access and revocation.
- `npm run test:http` is a browserless red-team of the gateway's own surface:
  ticket forgery/replay/cross-service, path/service-name validation, request
  smuggling (`x-gateway-user`/Host/Cookie/CRLF/bad method/`//host`), and response
  `Set-Cookie` filtering. 19 checks, all pass.
- `npm run test:gate` asserts the browser-version gate (403 below Chromium 157).
- `npm run test:e2e` registers a virtual authenticator, signs in, logs in to EspoCRM inside the isolation and creates a contact.
- `npm run test:odoo` provisions **real Odoo 17 + Postgres** (via the Nix package in
  `odoo/`), then runs the WebAuthn sign-in and loads Odoo in the sandbox under Xvfb.
  **Result: Odoo's login UI renders inside the isolation with zero egress**
  (`odoo-isolated-login.png`). There is also a browserless two-node VM check:
  `nix build .#checks.x86_64-linux.odoo-integration` (gateway + real Odoo).

## Running Odoo behind NullEgress — functionality notes

- **Odoo renders and is isolated** (login page styled, assets proxied, zero egress).
  Serving the frame document follows the backend's same-host redirect chain
  (`/` → `/web` → `/web/login`), so Odoo lands on a real page.
- **The login form POST is blocked by the sandbox, by design.** Odoo's login is a
  native `<form method=post>`; the sandbox is `allow-scripts` only (no
  `allow-forms`), so the submit is refused. Odoo's post-login SPA uses XHR, which
  the frame-shim proxies — so full interactive use needs login via Odoo's
  JSON-RPC (`/web/session/authenticate`) through the shim, or shim-level handling
  of form submissions. This is a functionality item, not an isolation hole: the
  block is the isolation working.

## Remaining risks and gaps

- **Some probes prove nothing yet.** Probes that fire in no control are listed as unproven on every run, so their zero isn't evidence. `svg_use`, `worker_url` and `meta_csp_report` didn't fire when the browser refused them without any isolation. `attributionsrc` never fired, even with its features enabled. `external_mailto_*` launches aren't detected. `speculationrules` only fires in a foreground tab, so it needs `CONCURRENCY=1`.
- **Test conditions were limited.** Network traffic went to loopback, and hostnames were mapped by the browser, so a real DNS query wasn't observed. There is no firewall capture, which needs root.
- **The gateway is a prototype.** It has no websockets and doesn't terminate TLS itself. Service logins in the frame are lost on refresh because storage there is in memory.
- **Windows Hello now works on a real device.** On 2026-11-03 a physical Windows laptop registered and logged in through the full gateway with a TPM-backed Windows Hello key. The hardware reported AAGUID `9ddd1817-af5a-4672-a2b9-3e3dd95000a9` (Windows Hello VBS Hardware Authenticator), which was added to the allowlist beside `08987058-...`; the software authenticator `6028b017-...` stays blocked. Automated tests still use Chrome's virtual authenticator, which can't produce TPM attestation, so the root-pinning path (rejecting attestation from outside the Microsoft TPM root) is still unproven and should get a dedicated test.
- **Side channels remain.** The allowlist's explainer puts CPU, memory and socket-exhaustion channels out of scope, so a colluding page in the same browser could still receive data slowly. It also can't stop a user being tricked into copying data out.
- **The feature is new.** It shipped in Chrome 152 according to the web-features data, though another write-up questions that. The header worked in 156 without a trial token, but the spec is still a Community Group draft, so run the test suite in CI against each browser release.

## Sources

- [Chrome: Connection Allowlists origin trial](https://developer.chrome.com/blog/connection-allowlists-origin-trial)
- [WICG explainer](https://raw.githubusercontent.com/WICG/connection-allowlists/main/README.md)
- [Intent to Experiment: Embedded Enforcement](http://www.mail-archive.com/blink-dev@chromium.org/msg17485.html)
- [Interop issue #1424 (shipping status)](https://github.com/web-platform-tests/interop/issues/1424)
- [BotBrowser: rollout and context boundaries](https://botbrowser.io/en/blog/connection-allowlist-rollout-and-context-boundaries/)
