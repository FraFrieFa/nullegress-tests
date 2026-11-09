# ne_bridge — the single, additive Odoo addon that lets stock Odoo run behind
# NullEgress. NullEgress serves the page as-is, so the addon makes it
# self-contained: an ir.qweb override inlines every t-call-assets bundle, and the
# JS routes Odoo's traffic, lazy bundles, fonts and images through window.NE. No
# models, no core patch, no change to Odoo's data. Prepended into both the backend (webclient)
# and frontend (login page) asset bundles so it runs before Odoo captures the
# window.fetch / window.XMLHttpRequest globals.
{
    "name": "NullEgress bridge",
    "version": "19.0.1.0.0",
    "summary": "Route Odoo's network through the NullEgress secure channel",
    "category": "Technical",
    "license": "LGPL-3",
    "depends": ["web"],
    "data": [
        "views/ne_bridge_templates.xml",
    ],
    "assets": {
        # Backend (webclient): an Odoo module that patches the `browser` object
        # directly, so it is independent of bundle text order. This is what routes
        # Odoo's rpc/XHR + fetch through NE once the app is running.
        "web.assets_backend": [
            # First (prepended, plain IIFE): point the window globals at NE
            # synchronously, before any Odoo module runs, so even direct
            # window.fetch / XHR callers work from the very first line.
            ("prepend", "ne_bridge/static/src/ne_bridge.js"),
            # Then (module): patch Odoo's captured `browser` object, which binds
            # the globals once at its own module-eval time.
            "ne_bridge/static/src/ne_backend.js",
        ],
        # Login page: a plain IIFE that overrides the window globals and routes the
        # native login-form POST through NE. Loaded in the EAGER "minimal" bundle
        # (the general frontend bundle is lazy/deferred on the login page) so it is
        # installed before the login form can be submitted.
        "web.assets_frontend_minimal": [
            ("prepend", "ne_bridge/static/src/ne_bridge.js"),
        ],
        "web.assets_frontend": [
            ("prepend", "ne_bridge/static/src/ne_bridge.js"),
        ],
    },
    "installable": True,
    "application": False,
    "auto_install": False,
}
