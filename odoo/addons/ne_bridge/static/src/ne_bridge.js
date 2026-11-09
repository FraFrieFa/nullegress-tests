/** @odoo-module ignore **/
/*
 * ne_bridge — the ONE Odoo-side adapter that makes Odoo run behind NullEgress.
 *
 * NullEgress gives the isolated frame no ambient network: native fetch / XHR /
 * form submits are blocked by CSP, and the only egress is window.NE (a generic
 * authenticated reverse proxy to this same Odoo backend). Odoo already funnels
 * ALL of its network through two swappable indirections — browser.XMLHttpRequest
 * (used by the rpc/jsonrpc service) and browser.fetch (used by load_menus, the
 * http service and lazy asset loading). This file replaces the WINDOW globals
 * those indirections capture with NE-backed equivalents, so stock Odoo talks to
 * its server through NE without any core change. It also routes the login page's
 * native form POST through NE. No business module is touched; this is pure
 * network glue. Loaded (prepended) into web.assets_backend and web.assets_frontend.
 *
 * This runs INSIDE the untrusted frame and is NOT a security control: it only
 * moves Odoo's traffic onto the one legal channel. All isolation enforcement is
 * in the NullEgress headers + gateway.
 */
(function () {
    "use strict";
    var NE = window.NE;
    if (!NE || window.__ne_bridge_installed__) {
        return;
    }
    window.__ne_bridge_installed__ = true;

    // The sandbox origin is opaque ("null"), so SharedWorker/Worker construction
    // throws a SecurityError. Odoo's bus service constructs a SharedWorker at
    // startup and lets that throw crash the whole webclient (Owl root). The bus
    // is a live-update channel we neither need nor can support in isolation, so
    // replace these with benign no-op constructors that never connect: the bus
    // then simply stays "disconnected" instead of taking down the UI. This only
    // disables push/live updates; all request/response data still flows via NE.
    function InertWorker() {
        this.port = { postMessage: function () {}, start: function () {}, close: function () {}, addEventListener: function () {}, removeEventListener: function () {}, onmessage: null };
        this.postMessage = function () {};
        this.terminate = function () {};
        this.addEventListener = function () {};
        this.removeEventListener = function () {};
        this.onmessage = null;
        this.onerror = null;
    }
    try { window.SharedWorker = InertWorker; } catch (e) {}
    try { window.Worker = InertWorker; } catch (e) {}

    // Reading navigator.serviceWorker throws in the sandbox (no allow-same-origin);
    // Odoo's PWA service touches it during startup and crashes the webclient. Give
    // it an inert, non-throwing container (service workers are an egress path we do
    // not want anyway). Set here in the earliest-running bundle code so it is in
    // place before any Odoo module reads it.
    var inertSW = {
        controller: null,
        ready: new Promise(function () {}),
        register: function () { return Promise.reject(new Error("service workers are disabled under NullEgress")); },
        getRegistration: function () { return Promise.resolve(undefined); },
        getRegistrations: function () { return Promise.resolve([]); },
        addEventListener: function () {},
        removeEventListener: function () {},
    };
    try { Object.defineProperty(navigator, "serviceWorker", { value: inertSW, configurable: true }); } catch (e) {}

    // IndexedDB.open throws synchronously on the opaque sandbox origin, which
    // bypasses Odoo's own onerror fallback. Report the failure asynchronously
    // instead so Odoo degrades to its no-cache path.
    function failedRequest() {
        var request = { result: undefined, error: new DOMException("IndexedDB is disabled under NullEgress", "SecurityError"), onsuccess: null, onerror: null, onupgradeneeded: null, onblocked: null };
        setTimeout(function () {
            if (typeof request.onerror === "function") { request.onerror({ target: request, type: "error" }); }
        }, 0);
        return request;
    }
    var inertIDB = {
        open: failedRequest,
        deleteDatabase: failedRequest,
        databases: function () { return Promise.resolve([]); },
        cmp: function (a, b) { return a < b ? -1 : a > b ? 1 : 0; },
    };
    try { Object.defineProperty(window, "indexedDB", { value: inertIDB, configurable: true, writable: true }); } catch (e) {}

    const memoryStorage = () => {
      const storage = {};
      const hide = (name, value) => Object.defineProperty(storage, name, { value, enumerable: false });
      hide('getItem', key => Object.prototype.hasOwnProperty.call(storage, key) ? storage[key] : null);
      hide('setItem', (key, value) => { storage[key] = String(value); });
      hide('removeItem', key => { delete storage[key]; });
      hide('clear', () => Object.keys(storage).forEach(key => delete storage[key]));
      hide('key', index => Object.keys(storage)[index] ?? null);
      Object.defineProperty(storage, 'length', { get: () => Object.keys(storage).length, enumerable: false });
      return storage;
    };
    const defineGlobal = (name, value) => Object.defineProperty(window, name, { value, configurable: true, writable: true });
    defineGlobal('localStorage', memoryStorage());
    defineGlobal('sessionStorage', memoryStorage());
    defineGlobal('caches', undefined);

    const cookies = new Map();
    Object.defineProperty(document, 'cookie', {
      configurable: true,
      get: () => [...cookies].map(([name, value]) => `${name}=${value}`).join('; '),
      set: value => {
        const [pair, ...attributes] = String(value).split(';');
        const split = pair.indexOf('=');
        const name = pair.slice(0, split).trim();
        const expired = attributes.some(attribute => /^\s*expires=/i.test(attribute) && Date.parse(attribute.split('=')[1]) < Date.now());
        if (expired) cookies.delete(name);
        else cookies.set(name, pair.slice(split + 1));
      },
    });

    // Only same-origin, same-path requests belong on the NE channel; anything
    // else is a programming error (NE reaches exactly one backend).
    function toPath(input) {
        var url = new URL(input, window.location.href);
        if (url.origin !== window.location.origin) {
            throw new TypeError("ne_bridge: cross-origin request blocked: " + url.href);
        }
        return url.pathname + url.search;
    }

    // --- NE-backed fetch (subset Odoo's browser.fetch uses) -------------------
    // Odoo uses browser.fetch(url) and reads .ok/.status/.text()/.json()/.blob().
    window.fetch = function (input, init) {
        init = init || {};
        var method = (init.method || "GET").toUpperCase();
        var path = toPath(input && input.url ? input.url : input);
        var headers = {};
        if (init.headers) {
            new Headers(init.headers).forEach(function (value, name) { headers[name] = value; });
        }
        return NE.request({ method: method, path: path, headers: headers, body: init.body }).then(function (reply) {
            // NE's reply is already a Response-like object (status/ok/text/json/
            // blob/headers), so Odoo's usage works directly. Wrap headers in a
            // Headers instance for the few callers that call .get().
            var h = new Headers(reply.headers || {});
            return {
                ok: reply.ok,
                status: reply.status,
                statusText: reply.statusText,
                headers: h,
                url: path,
                text: function () { return Promise.resolve(reply.text()); },
                json: function () { return Promise.resolve(reply.json()); },
                blob: function () { return Promise.resolve(reply.blob()); },
                arrayBuffer: function () { return Promise.resolve(reply.body); },
            };
        });
    };

    // --- NE-backed XMLHttpRequest (subset jsonrpc uses) -----------------------
    // jsonrpc() uses: new XHR(); addEventListener('load'|'error'); open('POST',url);
    // setRequestHeader; send(body); .status; .response; .abort(). We implement
    // exactly that surface against NE.post, plus just enough XHR shape for other
    // Odoo callers (responseText, readyState, onload/onerror).
    function NeXhr() {
        this.readyState = 0;
        this.status = 0;
        this.statusText = "";
        this.response = "";
        this.responseText = "";
        this.responseType = "";
        this.onload = null;
        this.onerror = null;
        this.onreadystatechange = null;
        this.withCredentials = false;
        this._headers = {};
        this._listeners = { load: [], error: [], loadend: [], readystatechange: [], abort: [] };
        this._aborted = false;
    }
    NeXhr.prototype.addEventListener = function (type, fn) {
        (this._listeners[type] || (this._listeners[type] = [])).push(fn);
    };
    NeXhr.prototype.removeEventListener = function (type, fn) {
        var list = this._listeners[type];
        if (list) { this._listeners[type] = list.filter(function (f) { return f !== fn; }); }
    };
    NeXhr.prototype._emit = function (type) {
        var ev = { type: type, target: this, currentTarget: this };
        var handler = this["on" + type];
        if (typeof handler === "function") { handler.call(this, ev); }
        (this._listeners[type] || []).forEach(function (fn) { fn.call(this, ev); }, this);
    };
    NeXhr.prototype.open = function (method, url) {
        this._method = String(method).toUpperCase();
        this._path = toPath(url);
        this.readyState = 1;
        this._emit("readystatechange");
    };
    NeXhr.prototype.setRequestHeader = function (name, value) {
        this._headers[String(name)] = String(value);
    };
    NeXhr.prototype.getResponseHeader = function (name) {
        return (this._responseHeaders || {})[String(name).toLowerCase()] || null;
    };
    NeXhr.prototype.getAllResponseHeaders = function () {
        var h = this._responseHeaders || {};
        return Object.keys(h).map(function (k) { return k + ": " + h[k] + "\r\n"; }).join("");
    };
    NeXhr.prototype.overrideMimeType = function () {};
    NeXhr.prototype.abort = function () {
        this._aborted = true;
        this.readyState = 0;
        this._emit("abort");
    };
    NeXhr.prototype.send = function (body) {
        var self = this;
        NE.request({ method: self._method, path: self._path, headers: self._headers, body: body }).then(function (reply) {
            if (self._aborted) { return; }
            self.status = reply.status;
            self.statusText = reply.statusText;
            self._responseHeaders = reply.headers || {};
            self.readyState = 4;
            if (self.responseType === "json") { try { self.response = reply.json(); } catch (e) { self.response = null; } }
            else if (self.responseType === "arraybuffer") { self.response = reply.body; }
            else if (self.responseType === "blob") { self.response = reply.blob(); }
            else {
                self.responseText = reply.text();
                self.response = self.responseText;
            }
            self._emit("readystatechange");
            self._emit("load");
            self._emit("loadend");
        }).catch(function () {
            if (self._aborted) { return; }
            self.status = 0;
            self.readyState = 4;
            self._emit("readystatechange");
            self._emit("error");
            self._emit("loadend");
        });
    };
    window.XMLHttpRequest = NeXhr;

    // --- login page: route the native form POST through NE --------------------
    // Odoo's /web/login is a server-rendered <form method=post>. In a frame
    // sandboxed WITHOUT allow-forms the browser suppresses the submit entirely:
    // it logs "Blocked form submission" and never dispatches a cancelable
    // `submit` event, so a submit listener can't catch it. Instead we intercept
    // the submit TRIGGER — a click on a submit control, or Enter in a field — in
    // the capture phase, cancel it, and replay the POST (same fields, incl.
    // csrf_token) through NE. Kept separate from NE's WebAuthn login, as required.
    function submitFormViaNE(form) {
        // Honour Odoo's onsubmit action rewrite (adds location.hash) by using
        // the resolved action if present, else the form's action.
        var action = form.getAttribute("action") || window.location.pathname;
        var path = toPath(action + (action.indexOf("#") === -1 ? window.location.hash : ""));
        var fields = new URLSearchParams();
        Array.prototype.forEach.call(form.elements, function (el) {
            if (el.name && !el.disabled && el.type !== "submit" && el.type !== "button") {
                if ((el.type === "checkbox" || el.type === "radio") && !el.checked) { return; }
                fields.append(el.name, el.value);
            }
        });
        NE.request({
            method: "POST",
            path: path,
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: fields.toString(),
        }).then(function (reply) {
            // A successful Odoo login replies with a redirect (typically 303 ->
            // /web). The frame cannot re-pack a page itself, so ask the trusted
            // shell to navigate the app to the redirect target, which re-runs the
            // gateway GET -> fresh ticket -> shim injection path. If login failed, Odoo
            // re-renders the login form (200) with Location absent, so we fall
            // back to /web and the gateway's redirect-follow lands back on login.
            var dest = (reply.headers && (reply.headers.location || reply.headers.Location)) || "/web";
            var destUrl = new URL(dest, window.location.origin);
            window.parent.postMessage({ gw: 1, nav: destUrl.pathname + destUrl.search }, "*");
        }).catch(function (err) {
            console.error("ne_bridge login failed:", err);
        });
    }
    function triggerFor(target) {
        if (!target || !target.closest) { return null; }
        var ctrl = target.closest("button, input[type=submit], input[type=image]");
        if (ctrl && ctrl.form && !ctrl.disabled && !(ctrl.tagName === "BUTTON" && ctrl.type && ctrl.type !== "submit")) {
            return ctrl.form;
        }
        return null;
    }
    function maybeIntercept(event, form) {
        if (!form || form.tagName !== "FORM" || (form.method || "").toLowerCase() !== "post") { return; }
        event.preventDefault();
        event.stopPropagation();
        submitFormViaNE(form);
    }
    document.addEventListener("click", function (event) {
        maybeIntercept(event, triggerFor(event.target));
    }, true);
    document.addEventListener("keydown", function (event) {
        if (event.key !== "Enter") { return; }
        var el = event.target;
        if (el && el.form) { maybeIntercept(event, el.form); }
    }, true);
    // Also catch any `submit` event that *does* fire (e.g. requestSubmit paths).
    document.addEventListener("submit", function (event) {
        maybeIntercept(event, event.target);
    }, true);

    // Images: CSP allows only data:/blob: images, so same-machine <img src> is
    // fetched through NE and swapped for a blob URL.
    var selfOrigin = new URL(window.location.href).origin;
    var imageCache = new Map();
    function imagePath(src) {
        if (!src || /^(data:|blob:)/i.test(src)) { return null; }
        var url;
        try { url = new URL(src, window.location.href); } catch (e) { return null; }
        return url.origin === selfOrigin ? url.pathname + url.search : null;
    }
    function loadImage(path) {
        if (!imageCache.has(path)) {
            imageCache.set(path, NE.get(path).then(function (reply) {
                if (!reply.ok) { throw new Error("image " + reply.status); }
                return URL.createObjectURL(reply.blob());
            }).catch(function (err) {
                imageCache.delete(path);
                throw err;
            }));
        }
        return imageCache.get(path);
    }
    function fixImage(img) {
        var path = imagePath(img.getAttribute("src"));
        if (!path) { return; }
        loadImage(path).then(function (blobUrl) {
            if (imagePath(img.getAttribute("src")) === path) { img.setAttribute("src", blobUrl); }
        }, function () {});
    }
    function scan(node) {
        if (node.nodeType !== 1) { return; }
        if (node.tagName === "IMG") { fixImage(node); }
        if (node.querySelectorAll) { node.querySelectorAll("img[src]").forEach(fixImage); }
    }
    new MutationObserver(function (records) {
        records.forEach(function (record) {
            if (record.type === "attributes" && record.target.tagName === "IMG") { fixImage(record.target); }
            else { record.addedNodes.forEach(scan); }
        });
    }).observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ["src"] });
    scan(document.documentElement);
    var cssUrl = /url\(\s*["']?([^"')]+)["']?\s*\)/g;
    var dataUriCache = new Map();
    function toDataUri(path) {
        if (!dataUriCache.has(path)) {
            dataUriCache.set(path, NE.get(path).then(function (reply) {
                if (!reply.ok) { throw new Error("asset " + reply.status); }
                var bytes = new Uint8Array(reply.body);
                var binary = "";
                for (var i = 0; i < bytes.length; i += 0x8000) {
                    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
                }
                var type = String(reply.headers["content-type"] || "application/octet-stream").split(";")[0];
                return "data:" + type + ";base64," + btoa(binary);
            }));
        }
        return dataUriCache.get(path);
    }
    function inlineCss(css, base) {
        var paths = new Map();
        css.replace(cssUrl, function (whole, ref) {
            if (/^(data:|blob:|#)/i.test(ref)) { return whole; }
            var url;
            try { url = new URL(ref, new URL(base || "/", window.location.href)); } catch (e) { return whole; }
            if (url.origin === selfOrigin) { paths.set(ref, url.pathname + url.search); }
            return whole;
        });
        var refs = Array.from(paths.keys());
        return Promise.all(refs.map(function (ref) {
            return toDataUri(paths.get(ref)).catch(function () { return "data:,"; });
        })).then(function (uris) {
            var map = new Map(refs.map(function (ref, i) { return [ref, uris[i]]; }));
            return css.replace(cssUrl, function (whole, ref) {
                return map.has(ref) ? 'url("' + map.get(ref) + '")' : whole;
            });
        });
    }
    function fixStyle(style) {
        if (style.__neInlined) { return; }
        style.__neInlined = true;
        var css = style.textContent;
        if (!cssUrl.test(css)) { return; }
        cssUrl.lastIndex = 0;
        inlineCss(css).then(function (fixed) { style.textContent = fixed; });
    }
    document.querySelectorAll("style").forEach(fixStyle);
    new MutationObserver(function (records) {
        records.forEach(function (record) {
            record.addedNodes.forEach(function (node) {
                if (node.tagName === "STYLE") { fixStyle(node); }
                else if (node.querySelectorAll) { node.querySelectorAll("style").forEach(fixStyle); }
            });
        });
    }).observe(document.documentElement, { subtree: true, childList: true });

    window.__neLoadJS = function (path) {
        return NE.get(path).then(function (reply) {
            if (!reply.ok) { throw new Error("script " + reply.status); }
            var script = document.createElement("script");
            script.textContent = reply.text();
            document.head.appendChild(script);
        });
    };
    window.__neLoadCSS = function (path, targetDoc) {
        return NE.get(path).then(function (reply) {
            if (!reply.ok) { throw new Error("stylesheet " + reply.status); }
            return inlineCss(reply.text(), path);
        }).then(function (css) {
            var style = (targetDoc || document).createElement("style");
            style.__neInlined = true;
            style.textContent = css;
            (targetDoc || document).head.appendChild(style);
        });
    };
})();
