from markupsafe import Markup, escape

from odoo import models
from odoo.addons.base.models.ir_qweb import indent_code


class IrQweb(models.AbstractModel):
    _inherit = "ir.qweb"

    def _compile_directive_call_assets(self, el, compile_context, level):
        if len(el) > 0:
            raise SyntaxError("t-call-assets cannot contain children nodes")
        code = self._flush_text(compile_context, level)
        bundle = el.attrib.pop("t-call-assets")
        css = self._compile_bool(el.attrib.pop("t-css", True))
        js = self._compile_bool(el.attrib.pop("t-js", True))
        el.attrib.pop("defer_load", None)
        el.attrib.pop("lazy_load", None)
        media = el.attrib.pop("media", False)
        autoprefix = self._compile_bool(el.attrib.pop("t-autoprefix", False))
        code.append(indent_code(
            f"yield self._ne_inline_assets({bundle!r}, {css}, {js}, values.get('debug'), {media!r}, {autoprefix})",
            level,
        ))
        return code

    def _ne_inline_assets(self, bundle, css, js, debug, media, autoprefix):
        rtl = self.env["res.lang"].sudo()._get_data(code=(self.env.lang or self.env.user.lang)).direction == "rtl"
        assets = self._get_asset_bundle(
            bundle, css=css, js=js, debug_assets=bool(debug and "assets" in debug),
            rtl=rtl, autoprefix=autoprefix,
        )
        parts = []
        if css and assets.stylesheets:
            media_attr = f' media="{escape(media)}"' if media else ""
            for attachment in assets.css():
                text = attachment.raw.decode().replace("</style", "<\\/style")
                parts.append(f"<style{media_attr}>{text}</style>")
        if js and assets.javascripts:
            text = assets.js().raw.decode().replace("</script", "<\\/script")
            parts.append(f'<script type="text/javascript">{text}</script>')
        return Markup("\n".join(parts))
