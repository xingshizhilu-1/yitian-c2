# -*- coding: utf-8 -*-
"""F1 热更新 API：/api/update + 免鉴权 /u/<ticket> 下载。"""
import os
import urllib.parse

from .common import _confine
from ..updates import UpdateError


def _update_lang(path):
    low = path.lower()
    if low.endswith((".exe", ".dll")):
        return "cs"
    if low.endswith((".py", ".pyz")):
        return "linux"
    if low.endswith(".apk"):
        return "apk"
    return ""


class UpdateRoutesMixin:
    def _route_update(self, h, method, path, qs):
        srv = self.server
        if path == "/api/update":
            if method == "GET":
                return h._send(200, {"updates": srv.updates.list()})
            if method != "POST":
                return h._send(405, {"error": "method"})
            return self._update_start(h, h._body())
        if path.startswith("/api/update/") and method == "GET":
            u = srv.updates.get(path[len("/api/update/"):])
            if not u:
                return h._send(404, {"error": "更新不存在"})
            return h._send(200, {k: v for k, v in u.items() if k not in ("path", "url_base")})
        return h._send(404, {"error": "未知接口"})

    def _update_start(self, h, body):
        srv = self.server
        if not isinstance(body, dict):
            return h._send(400, {"error": "请求体必须是 JSON 对象"})
        sess = srv.registry.get(str(body.get("session") or ""))
        if sess is None:
            return h._send(404, {"error": "会话不存在"})
        name = str(body.get("payload_name") or body.get("path") or "").strip()
        if not name:
            return h._send(400, {"error": "缺少 payload_name"})
        pdir = os.path.join(os.path.dirname(srv.cfg.path), "payloads")
        fp = _confine(pdir, name)
        if not fp or not os.path.isfile(fp):
            base = os.path.basename(name.replace("\\", "/"))
            fp = None
            for ext in ("", ".exe", ".py", ".apk", ".dll", ".bin"):
                cand = os.path.join(pdir, base + ext if ext else base)
                if os.path.isfile(cand):
                    fp = cand
                    break
        if not fp:
            return h._send(404, {"error": "更新产物不存在: %s" % name})
        lang = _update_lang(fp)
        if not lang:
            return h._send(400, {"error": "无法识别载荷类型"})
        try:
            info = srv.updates.create(sess, fp, os.path.basename(fp), lang, body.get("url_base"),
                                      bool(body.get("inband", False)))
        except UpdateError as exc:
            return h._send(exc.status, {"error": exc.msg})
        return h._send(200, info)

    def _handle_update_download(self, h, method, path):
        if method not in ("GET", "HEAD"):
            return h._send(405, {"error": "仅支持 GET"})
        token = urllib.parse.unquote(path[len("/u/"):]).strip()
        fp, name = self.server.updates.ticket(token)
        if not fp:
            return h._send(404, {"error": "更新票据无效或已过期"})
        return h._stream_path(fp, name)
