# NullEgress: isolating untrusted frontends from the internet

**Serve the untrusted frontend from a dedicated sandbox origin with `Connection-Allowlist: ()`, and support only current Chrome and Edge.** The frontend runs normal JavaScript in the DOM, and its only way out is one secure function that calls the trusted gateway. A compromised frontend can skip that function, but then it can't communicate at all.

**No egress leak is open on supported browsers.** The one historical gap — a `<link rel="preconnect">` added by script while the frame navigates, which opened a TCP connection (and off loopback a DNS lookup) to an attacker-chosen host that `Connection-Allowlist: ()` did not block — was a Chromium bug, not a flaw in this design. It was bisected to the boundary **Chromium 156 leaks, 157 does not** (verified 2026-11-03 against Chrome for Testing 157.0.8092.0 with a positive egress control firing in the permissive setup, and against Edge Dev 158), and the gateway **fails closed below 157**: the shell handler returns HTTP 403 with no ticket and no app frame when `Sec-CH-UA` reports a Chromium brand under `GW_MIN_CHROMIUM` (default 157) or no Chromium brand at all (`test:gate`, 6/6). Because current *stable* Chrome/Edge is 156, the default gate blocks all stable browsers until the fix promotes to stable; only lower `GW_MIN_CHROMIUM` if you accept the residual leak. Every other probe was blocked in the isolated setup.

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

The gateway fetches the service's HTML, inlines its scripts and styles, adds the shim and sets the headers. The frame has **no ambient network**: native `fetch`/`XMLHttpRequest`/`WebSocket`/form submits are blocked by CSP (`connect-src 'none'`, `form-action 'none'`) and the empty connection-allowlist. The **only** egress is `window.NE` — a generic authenticated reverse proxy the frontend calls on purpose (`NE.get/post/put/patch/delete(path[, body])`). NE knows nothing about the application: the frame supplies a method, a same-machine path and a body; the gateway picks the destination host, attaches `x-gateway-user`, strips credential/hop-by-hop headers and forwards to the one backend. An authenticated user may do whatever that backend allows; NE enforces no per-record authorization (that stays in the backend). The shim is not a security control: all enforcement sits in the headers and the gateway.

This is a deliberate **block-all + explicit-API** design rather than transparent interception. Runtime frontend integrity is impossible (a malicious frontend can mutate itself, act, and restore a clean DOM before any check, all inside its own context), so security rests entirely on egress containment — which a small, explicit channel serves far better than an open-ended emulation of the whole web platform. A compromised frontend is harmless because it cannot exfiltrate and holds only the user's own privileges.

Collaborating backends opt in at their network chokepoint. For Odoo this is a single additive addon, `ne_bridge` (no core patch): it points Odoo's `browser.fetch`/`XMLHttpRequest` indirection at `window.NE`, routes the native login-form POST through NE, makes `SharedWorker`/`Worker`/`navigator.serviceWorker` inert (the bus/PWA can't run on the opaque sandbox origin), and drops one eager pre-bundle `fetch()` from the webclient bootstrap. Real Odoo 17 then renders and runs fully in isolation with zero egress (`odoo-isolated-backend.png`).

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
  the stricter `isolated` setup is the `preconnect-navigation` channel, a Chromium
  bug fixed in 157 (156 leaks, 157 does not; the gate blocks <157). The 21 channels added this round (Cache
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
- `npm run test:attestation` proves the TPM root-pinning rejection path: with the
  real Microsoft TPM root pinned (production default), a Chrome virtual
  authenticator is refused at registration, stores no credential, does not burn
  the invite, and is audited.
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
- `npm run test:e2e` registers a virtual authenticator, signs in, logs in to EspoCRM inside the isolation and creates a contact.
- `npm run test:odoo` provisions **real Odoo 17 + Postgres** (via the Nix package in
  `odoo/`, with the `ne_bridge` addon), then runs the WebAuthn sign-in, logs in to
  Odoo through `ne_bridge` and loads the backend in the sandbox under Xvfb.
  **Result: the full Odoo backend (navbar, systray, Apps action) renders and runs
  inside the isolation with zero egress** (`odoo-isolated-backend.png`). There is
  also a browserless two-node VM check:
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
  Odoo (`test:odoo` installs `mail` and exercises this; `odoo-isolated-discuss.png`).
  What is missing is **real-time delivery**: Odoo pushes new messages over the bus
  (a SharedWorker longpoll), which is inert under isolation, so incoming messages
  are not pushed — a reload/poll is needed to see others' replies. Sending,
  history and threads are unaffected.
- **What does not run, by design:** the live bus (needs a SharedWorker, impossible
  on the opaque sandbox origin — made inert, so updates are not pushed — this is
  what disables Discuss's real-time delivery above), service
  workers / PWA install (inert), and images via `<img src=http…>` (CSP-blocked;
  app icons show as placeholders). None are isolation holes; they are capabilities
  the sandbox intentionally withholds. Data and actions are unaffected.
- **Cost:** one additive Odoo addon (`odoo/addons/ne_bridge`, no core patch) and
  one raised dev setting (`db_maxconn`, because the webclient boot fans out many
  requests through NE at once). Odoo itself stays stock and upgrade-clean.

## Remaining risks and gaps

- **Some probes prove nothing yet.** Probes that fire in no control are listed as unproven on every run, so their zero isn't evidence. `svg_use`, `worker_url` and `meta_csp_report` didn't fire when the browser refused them without any isolation. `attributionsrc` never fired, even with its features enabled. `external_mailto_*` launches aren't detected. `speculationrules` only fires in a foreground tab, so it needs `CONCURRENCY=1`.
- **Browser test conditions were limited, but egress is now proven at the kernel.** The red-team traffic went to loopback with browser-mapped hostnames, so a real DNS query wasn't observed there. That gap is now closed by `checks.dns-egress` (above), which uses real DNS and `tcpdump` in a VM to prove the systemd egress policy actually drops a disallowed connection. The browser-level red-team still has no in-browser firewall capture.
- **The gateway is still a prototype in two ways.** It has no WebSocket proxying and doesn't terminate TLS itself (front it with a reverse proxy/LB in production). **Fixed since the prototype note:** backend logins no longer vanish on a gateway restart — the per-(session, service) cookie jar is persisted to the auth DB and rehydrated, and cascade-deleted with its session (`test:jar`). (A browser refresh already kept the login via the same `gw_session`.) In-frame `localStorage`/`sessionStorage` is still in-memory, so app state kept only there does not survive a frame reload.
- **Windows Hello now works on a real device.** On 2026-11-03 a physical Windows laptop registered and logged in through the full gateway with a TPM-backed Windows Hello key. The hardware reported AAGUID `9ddd1817-af5a-4672-a2b9-3e3dd95000a9` (Windows Hello VBS Hardware Authenticator), which was added to the allowlist beside `08987058-...`; the software authenticator `6028b017-...` stays blocked. The **rejection** direction of root-pinning now has a deterministic test (`npm run test:attestation`): with the real Microsoft TPM root pinned (production default), a Chrome virtual authenticator — which produces non-TPM attestation — is refused at `/auth/register/verify`, no credential is stored, the invite is not burned, and the rejection is audited. The **acceptance** direction (a genuine TPM blob chaining to the root) can't be synthesized without Microsoft's private key; it rests on the physical-device registration above until a captured `attestationObject` is committed as a fixture.
- **Side channels remain.** The allowlist's explainer puts CPU, memory and socket-exhaustion channels out of scope, so a colluding page in the same browser could still receive data slowly. It also can't stop a user being tricked into copying data out.
- **The feature is new.** It shipped in Chrome 152 according to the web-features data, though another write-up questions that. The header worked in 156 without a trial token, but the spec is still a Community Group draft, so run the test suite in CI against each browser release.

## Sources

- [Chrome: Connection Allowlists origin trial](https://developer.chrome.com/blog/connection-allowlists-origin-trial)
- [WICG explainer](https://raw.githubusercontent.com/WICG/connection-allowlists/main/README.md)
- [Intent to Experiment: Embedded Enforcement](http://www.mail-archive.com/blink-dev@chromium.org/msg17485.html)
- [Interop issue #1424 (shipping status)](https://github.com/web-platform-tests/interop/issues/1424)
- [BotBrowser: rollout and context boundaries](https://botbrowser.io/en/blog/connection-allowlist-rollout-and-context-boundaries/)
