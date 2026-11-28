# NullEgress: isolating untrusted frontends from the internet

**Serve the untrusted frontend from a dedicated sandbox origin with `Connection-Allowlist: ()`, and support only current Chrome and Edge.** The frontend runs normal JavaScript in the DOM, and its only way out is one secure function that calls the trusted gateway. A compromised frontend can skip that function, but then it can't communicate at all.

**Every probe is blocked on supported browsers.** Chromium 156 has one bug: a `<link rel="preconnect">` added by script while the frame navigates opens a TCP connection (and off loopback a DNS lookup) to an attacker-chosen host. Chromium 157 fixes it, so the boundary is **156 leaks, 157 is clean** (verified 2026-11-03 against Chrome for Testing 157.0.8092.0 with a positive egress control firing in the permissive setup, and against Edge Dev 158), and the gateway **fails closed below 157**: the shell handler returns HTTP 403 with no ticket and no app frame when `Sec-CH-UA` reports a Chromium brand under `GW_MIN_CHROMIUM` (default 157) or no Chromium brand at all (`test:gate`, 6/6). While stable Chrome and Edge are 156, the default gate admits only Chrome and Edge 157+ channels; lower `GW_MIN_CHROMIUM` only if you accept the preconnect leak. The isolated setup blocked every other probe.

## Architecture

```
Browser
  Gateway page (trusted origin, holds the secure function)
    | postMessage only
    v
  <iframe sandbox="allow-scripts"> on its own origin
    Connection-Allowlist: ()
    Strict CSP + CSP sandbox
    Frontend HTML (the app inlines its own assets), plus the wrapper
    |
Gateway page -> gateway server -> that service's machine only
```

The gateway fetches the service's HTML, adds the shim and sets the headers. The page must be self-contained (inline scripts and styles); for Odoo the ne_bridge addon inlines its asset bundles server-side and loads lazy bundles, fonts and images through `window.NE`. The frame has **no ambient network**: native `fetch`/`XMLHttpRequest`/`WebSocket`/form submits are blocked by CSP (`connect-src 'none'`, `form-action 'none'`) and the empty connection-allowlist. The **only** egress is `window.NE` — a generic authenticated reverse proxy the frontend calls on purpose (`NE.get/post/put/patch/delete(path[, body])`). NE is application-agnostic: the frame supplies a method, a same-machine path and a body; the gateway picks the destination host, attaches `x-gateway-user`, strips credential/hop-by-hop headers and forwards to the one backend. An authenticated user may do whatever that backend allows; per-record authorization stays in the backend. The shim is a convenience: all enforcement sits in the headers and the gateway.

This is a **block-all + explicit-API** design. A frontend can always rewrite itself (act, then restore a clean DOM before any check, all inside its own context), so security rests entirely on egress containment, and one small explicit channel is easy to contain. A compromised frontend is harmless because it cannot exfiltrate and holds only the user's own privileges.

Collaborating backends opt in at their network chokepoint. For Odoo this is a single additive addon, `ne_bridge`, on stock Odoo: it points Odoo's `browser.fetch`/`XMLHttpRequest` indirection at `window.NE`, routes the native login-form POST through NE, makes `SharedWorker`/`Worker`/`navigator.serviceWorker` inert (the bus/PWA can't run on the opaque sandbox origin), and drops one eager pre-bundle `fetch()` from the webclient bootstrap. Real Odoo 19 then renders and runs fully in isolation with zero egress.

## Design rules

1. **Use the empty allowlist `()`, never `response-origin`.** With `response-origin`, pages, workers and service workers served without the header leaked in both browsers. The allowlist doesn't carry over to them.
2. **Never use `allow-same-origin` or `allow-popups`.** `allow-same-origin` stayed clean under `()`, but it adds risk for no benefit. Keeping `allow-popups` off is what blocks popups.
3. **Put the header on every response from the sandbox origin.** Set it at the edge so it also covers errors. Use a separate origin for each app or tenant.
4. **Keep the secure function narrow.** The frame only supplies a method, a path, headers and a body. The gateway decides the destination, so one frame can only ever reach its own machine.
5. **Treat the machine as hostile.** Replace its security headers, never follow its redirects, keep its cookies in the gateway and never give it gateway credentials.
6. **Refuse to run on unsupported browsers.** Firefox and WebKit ignore the header and leaked through WebRTC. Enforce the browser requirement through device management, because user agent checks can be spoofed.

Keep CSP and the sandbox as well, since Chromium describes this feature as one layer of defense. Once it's stable, add the `connectionallowlist` iframe attribute, which refuses to load a frame that doesn't meet the requirement. It's in origin trial for Chrome 156–159.

## Registration and login

Any platform. Each user registers a device-bound WebAuthn key (Windows Hello, a Mac's Touch ID, or a hardware security key such as a YubiKey), and the gateway stores only the public key.

1. An admin runs `nullegress-admin invite <user> <service,service>`, then sends the link and the confirmation code through two different channels. The invite is single-use, expires after 15 minutes and is burned after 5 wrong codes.
2. The user opens the link on the trusted gateway origin, enters the code and confirms on their authenticator.
3. The gateway accepts any key that is user-verified and device-bound (backup-eligible and backed-up flags both 0), so synced passkeys are refused. No attestation is requested: the flags are the authenticator's claim, and enrollment control rests on the two-channel invite.
4. Login signs a single-use challenge valid for 60 seconds. The session is an `HttpOnly`, `Secure`, `SameSite=Strict` cookie with a 15-minute idle limit and a 12-hour maximum, stored only as a hash.

The sandbox origin must stay on an unrelated domain. Each frame load needs a single-use ticket, and the gateway checks the user's access to that service on every secure function call. Machines get the user's name in `x-gateway-user`, never a credential. Recovery is a new invite: a user who loses their device gets one from an admin.

## Test results

All tests run through `nix develop --command`.

- `npm test` runs 110 probes against the browser setup alone. See `results.json`.
  Latest sweep (Chrome 156 + Edge 156, 2026-11-03): the empty connection-allowlist
  (`allowlist_permissive`) blocks **all 110 vectors** — zero leaks. The only leak in
  the stricter `isolated` setup is the `preconnect-navigation` channel, a Chromium
  bug fixed in 157 (the gate blocks <157). The 21 channels added this round (Cache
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
- `npm run test:jar` proves backend logins survive a gateway **process restart**
  (the per-session cookie jar is persisted to the auth DB and rehydrated) and that
  deleting a session cascade-deletes its jar.
- `nix build .#checks.x86_64-linux.dns-egress` is an **empirical** egress proof in
  a VM (needs root): an attacker node is authoritative DNS for an exfil name and
  runs a TCP sink with `tcpdump`. A positive control confirms an unrestricted
  gateway process both resolves (real logged DNS query) and connects to the
  attacker; then, from inside the exact systemd egress policy nullegress runs
  under, both a name lookup and a direct connect to the attacker **fail at the
  kernel**, adding zero new DNS queries. This converts "no request seen in the
  browser" into "no packet left the box".
- `npm run test:odoo` provisions **real Odoo 19 + Postgres** (via the Nix package in
  `odoo/`, with the `ne_bridge` addon), then runs the WebAuthn sign-in, logs in to
  Odoo through `ne_bridge` and loads the backend in the sandbox under Xvfb.
  **Result: the full Odoo backend (navbar, systray, Apps action) renders and runs
  inside the isolation with zero egress**. The browserless two-node VM check is
  `nix build .#checks.x86_64-linux.odoo-integration` (gateway + real Odoo).

## Running Odoo behind NullEgress — functionality notes

- **The full Odoo backend runs in isolation with zero egress.** Login (through
  `ne_bridge`), menus, translations, the home action and the Apps kanban all work;
  all of Odoo's network flows through `window.NE`.
- **Login** is a native `<form method=post>`, which the `allow-scripts`-only sandbox
  blocks. `ne_bridge` intercepts the submit *trigger* (the sandbox suppresses the
  `submit` event itself, so the click/Enter is caught instead), replays the POST
  (with the csrf_token) through NE, then asks the trusted shell to re-navigate the
  frame to the post-login page (minting a fresh ticket and re-packing it). The
  backend session cookie is kept in the gateway's per-session jar, shared between
  the data channel and the frame navigation, so the logged-in page renders.
- **Chat (Discuss) works, minus live push.** Discuss loads and a message can be
  sent and rendered — it rides ordinary RPC through `window.NE` like the rest of
  Odoo (`test:odoo` installs `mail` and exercises this).
  What is missing is **real-time delivery**: Odoo pushes new messages over the bus
  (a SharedWorker longpoll), which is inert under isolation, so incoming messages
  arrive on reload or poll. Sending,
  history and threads are unaffected.
- **What the sandbox withholds, by design:** the live bus (it needs a SharedWorker,
  which the opaque sandbox origin cannot create, so `ne_bridge` makes it inert;
  this is the Discuss real-time delivery above), service workers / PWA install
  (inert), and images via `<img src=http…>` (CSP-blocked; app icons show as
  placeholders). Data and actions are unaffected.
- **Cost:** one additive Odoo addon (`odoo/addons/ne_bridge`) and
  one raised dev setting (`db_maxconn`, because the webclient boot fans out many
  requests through NE at once). Odoo itself stays stock and upgrade-clean.

## Remaining risks and gaps

- **Some probes prove nothing yet.** Probes that fire in no control are listed as unproven on every run, so their zero carries no weight. The browser refuses `svg_use`, `worker_url` and `meta_csp_report` even without isolation. `attributionsrc` stays silent even with its features enabled. The observer detects `external_*` launches except `external_mailto_*`. `speculationrules` only fires in a foreground tab, so it needs `CONCURRENCY=1`.
- **Egress is proven at the kernel.** The browser red-team sends traffic to loopback with browser-mapped hostnames. `checks.dns-egress` (above) adds real DNS and `tcpdump` in a VM and shows the systemd egress policy drops a disallowed connection, and `checks.production` runs a real browser against the module with zero egress.
- **Gateway scope.** The gateway proxies HTTP; front it with a reverse proxy or load balancer for TLS. The per-(session, service) cookie jar is persisted to the auth DB, survives a gateway restart and is cascade-deleted with its session (`test:jar`). In-frame `localStorage`/`sessionStorage` lives in memory and resets on a frame reload.
- **Real hardware keys work.** A Windows Hello TPM key (2026-11-03) and a YubiKey on Linux (2026-11-09) registered and logged in through the full gateway. Since 2026-11-09 the gateway accepts every platform's authenticator.
- **Side channels remain.** The allowlist's explainer puts CPU, memory and socket-exhaustion channels out of scope, so a colluding page in the same browser could receive data slowly. A user can also be tricked into copying data out.
- **The feature is new.** The web-features data lists it as shipped in Chrome 152, and one write-up disputes that. The header works in 156 without a trial token, and the spec is a Community Group draft, so run the test suite in CI against each browser release.

## Sources

- [Chrome: Connection Allowlists origin trial](https://developer.chrome.com/blog/connection-allowlists-origin-trial)
- [WICG explainer](https://raw.githubusercontent.com/WICG/connection-allowlists/main/README.md)
- [Intent to Experiment: Embedded Enforcement](http://www.mail-archive.com/blink-dev@chromium.org/msg17485.html)
- [Interop issue #1424 (shipping status)](https://github.com/web-platform-tests/interop/issues/1424)
- [BotBrowser: rollout and context boundaries](https://botbrowser.io/en/blog/connection-allowlist-rollout-and-context-boundaries/)
