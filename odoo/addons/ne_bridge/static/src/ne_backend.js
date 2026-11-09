/** @odoo-module **/
/*
 * Backend half of ne_bridge. Odoo's `browser` object captures window.fetch /
 * window.XMLHttpRequest ONCE at module-evaluation time (browser.fetch =
 * window.fetch.bind(window)). Bundle text order is not a reliable way to run
 * before that capture, so instead we patch the exported `browser` object
 * directly from a module that depends on it. This is order-independent: the
 * module loader evaluates @web/core/browser/browser first (our import), then we
 * overwrite its fetch/XHR with NE-backed versions before the webclient boots and
 * makes its first network call. SharedWorker/Worker are made inert so Odoo's bus
 * (which can't run on the opaque sandbox origin) degrades instead of crashing.
 *
 * All network still flows through window.NE, the single NullEgress egress channel.
 */
import { browser } from "@web/core/browser/browser";
import { assets } from "@web/core/assets";

const NE = window.NE;
if (NE) {
    function toPath(input) {
        const url = new URL(input, window.location.href);
        if (url.origin !== window.location.origin) {
            throw new TypeError("ne_bridge: cross-origin request blocked: " + url.href);
        }
        return url.pathname + url.search;
    }

    const neFetch = function (input, init) {
        init = init || {};
        const method = (init.method || "GET").toUpperCase();
        const path = toPath(input && input.url ? input.url : input);
        const headers = {};
        if (init.headers) {
            new Headers(init.headers).forEach((value, name) => { headers[name] = value; });
        }
        return NE.request({ method, path, headers, body: init.body }).then((reply) => {
            const h = new Headers(reply.headers || {});
            return {
                ok: reply.ok,
                status: reply.status,
                statusText: reply.statusText,
                headers: h,
                url: path,
                text: () => Promise.resolve(reply.text()),
                json: () => Promise.resolve(reply.json()),
                blob: () => Promise.resolve(reply.blob()),
                arrayBuffer: () => Promise.resolve(reply.body),
            };
        });
    };

    class NeXhr {
        constructor() {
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
            this._listeners = {};
            this._aborted = false;
        }
        addEventListener(type, fn) { (this._listeners[type] || (this._listeners[type] = [])).push(fn); }
        removeEventListener(type, fn) {
            const list = this._listeners[type];
            if (list) { this._listeners[type] = list.filter((f) => f !== fn); }
        }
        _emit(type) {
            const ev = { type, target: this, currentTarget: this };
            if (typeof this["on" + type] === "function") { this["on" + type](ev); }
            (this._listeners[type] || []).forEach((fn) => fn.call(this, ev));
        }
        open(method, url) {
            this._method = String(method).toUpperCase();
            this._path = toPath(url);
            this.readyState = 1;
            this._emit("readystatechange");
        }
        setRequestHeader(name, value) { this._headers[String(name)] = String(value); }
        getResponseHeader(name) { return (this._responseHeaders || {})[String(name).toLowerCase()] || null; }
        getAllResponseHeaders() {
            const h = this._responseHeaders || {};
            return Object.keys(h).map((k) => k + ": " + h[k] + "\r\n").join("");
        }
        overrideMimeType() {}
        abort() { this._aborted = true; this.readyState = 0; this._emit("abort"); }
        send(body) {
            NE.request({ method: this._method, path: this._path, headers: this._headers, body }).then((reply) => {
                if (this._aborted) { return; }
                this.status = reply.status;
                this.statusText = reply.statusText;
                this._responseHeaders = reply.headers || {};
                this.readyState = 4;
                if (this.responseType === "json") { try { this.response = reply.json(); } catch (e) { this.response = null; } }
                else if (this.responseType === "arraybuffer") { this.response = reply.body; }
                else if (this.responseType === "blob") { this.response = reply.blob(); }
                else { this.responseText = reply.text(); this.response = this.responseText; }
                this._emit("readystatechange");
                this._emit("load");
                this._emit("loadend");
            }).catch(() => {
                if (this._aborted) { return; }
                this.status = 0;
                this.readyState = 4;
                this._emit("readystatechange");
                this._emit("error");
                this._emit("loadend");
            });
        }
    }
    browser.fetch = neFetch;
    browser.XMLHttpRequest = NeXhr;
    // Some code (and libraries) call the GLOBAL fetch / XHR rather than the
    // browser indirection. The NullEgress shim stubbed those to throw; point them
    // at the NE-backed versions too so every caller works, not just browser.*.
    try { window.fetch = neFetch; } catch (e) { /* non-writable */ }
    try { window.XMLHttpRequest = NeXhr; } catch (e) { /* non-writable */ }

    // The bus needs a SharedWorker, impossible on the opaque sandbox origin.
    // Make it inert so the bus stays disconnected instead of crashing the UI.
    function InertWorker() {
        this.port = { postMessage() {}, start() {}, close() {}, addEventListener() {}, removeEventListener() {}, onmessage: null };
        this.postMessage = () => {};
        this.terminate = () => {};
        this.addEventListener = () => {};
        this.removeEventListener = () => {};
        this.onmessage = null;
        this.onerror = null;
    }
    browser.SharedWorker = InertWorker;
    browser.Worker = InertWorker;
    try { window.SharedWorker = InertWorker; } catch (e) { /* non-writable */ }
    try { window.Worker = InertWorker; } catch (e) { /* non-writable */ }

    // Reading navigator.serviceWorker THROWS in the sandbox (no allow-same-origin),
    // and Odoo's PWA service touches it in onWillStart, which crashes the webclient
    // root. Provide an inert serviceWorker container so the access is safe and the
    // PWA/update service simply no-ops. Service workers are an egress path we do not
    // want anyway; keeping them unavailable (but non-throwing) is correct.
    const inertSW = {
        controller: null,
        ready: new Promise(function () { /* never resolves; registration never completes */ }),
        register: function () { return Promise.reject(new Error("service workers are disabled under NullEgress")); },
        getRegistration: function () { return Promise.resolve(undefined); },
        getRegistrations: function () { return Promise.resolve([]); },
        addEventListener: function () {},
        removeEventListener: function () {},
    };
    try { Object.defineProperty(navigator, "serviceWorker", { value: inertSW, configurable: true }); } catch (e) { /* non-configurable */ }

    const loaded = new Map();
    const once = (key, load) => {
        if (!loaded.has(key)) {
            loaded.set(key, load().catch((error) => { loaded.delete(key); throw error; }));
        }
        return loaded.get(key);
    };
    assets.loadJS = (url) => once("js:" + url, () => window.__neLoadJS(toPath(url)));
    assets.loadCSS = (url, { targetDoc = document } = {}) => once("css:" + url, () => window.__neLoadCSS(toPath(url), targetDoc));
}
