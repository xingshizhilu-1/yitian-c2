# -*- coding: utf-8 -*-
"""控制台静态资源下发（自 operator._console 拆出，1.0.8）。

/console -> console.html（外壳）
/console.css、/console.js -> 外链同源静态资源（CSP 仍为 'self'，不引入外部 CDN）
"""
import os
import urllib.parse

SERVER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ASSETS = {
    "/": ("console.html", "text/html; charset=utf-8"),
    "/console": ("console.html", "text/html; charset=utf-8"),
    "/console.css": ("console.css", "text/css; charset=utf-8"),
    "/console-core.js": ("console-core.js", "application/javascript; charset=utf-8"),
    "/console-commands.js": ("console-commands.js", "application/javascript; charset=utf-8"),
    "/console-files.js": ("console-files.js", "application/javascript; charset=utf-8"),
    "/console-build.js": ("console-build.js", "application/javascript; charset=utf-8"),
    "/console-desk.js": ("console-desk.js", "application/javascript; charset=utf-8"),
    "/console-ops.js": ("console-ops.js", "application/javascript; charset=utf-8"),
    "/console-boot.js": ("console-boot.js", "application/javascript; charset=utf-8"),
}


def is_console_path(path):
    return path in _ASSETS


def send_console(h):
    path = urllib.parse.urlsplit(getattr(h, "path", "/")).path
    name, ctype = _ASSETS.get(path, (None, None))
    if not name:
        return h._send(404, {"error": "not found"})
    p = os.path.join(SERVER_DIR, name)
    if not os.path.exists(p):
        return h._send(404, {"error": "%s 缺失" % name})
    with open(p, "rb") as fh:
        body = fh.read()
    h._last_status = 200
    h.send_response(200)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    h.send_header("Cache-Control", "no-store")
    if name == "console.html":
        h.send_header("Content-Security-Policy", h._CSP)
    h.end_headers()
    h.wfile.write(body)
