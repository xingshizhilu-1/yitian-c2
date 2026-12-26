# -*- coding: utf-8 -*-
"""F5 传输 API：/api/xfer/get|put|list|cancel。"""
import os

from .common import _confine
from ..xfer import XferError


class XferRoutesMixin:
    def _route_xfer(self, h, method, path, qs):
        srv = self.server
        if path == "/api/xfer":
            if method != "GET":
                return h._send(405, {"error": "method"})
            sid = (qs.get("session") or [None])[0]
            return h._send(200, {"xfers": srv.xfers.list(sid)})
        if path.startswith("/api/xfer/") and method == "GET":
            x = srv.xfers.get(path[len("/api/xfer/"):])
            if x is None:
                return h._send(404, {"error": "传输不存在"})
            return h._send(200, x.info())
        if method != "POST":
            return h._send(405, {"error": "method"})
        body = h._body()
        if not isinstance(body, dict):
            return h._send(400, {"error": "请求体必须是 JSON 对象"})
        try:
            return self._xfer_post(h, path, body)
        except XferError as exc:
            return h._send(exc.status, {"error": exc.msg})

    def _xfer_post(self, h, path, body):
        srv = self.server
        if path == "/api/xfer/get":
            sess = srv.registry.get(str(body.get("session") or ""))
            info = srv.xfers.create_get(
                sess, body.get("path"), body.get("name"), body.get("enc", "gzip"),
                body.get("chunk_size", 65536), body.get("rate_kbps", 0))
            return h._send(200, info)
        if path == "/api/xfer/put":
            return self._xfer_put(h, body)
        if path == "/api/xfer/cancel":
            return h._send(200, srv.xfers.cancel(str(body.get("xfer_id") or "")))
        return h._send(404, {"error": "未知接口"})

    def _xfer_put(self, h, body):
        srv = self.server
        raw_local = str(body.get("local_path") or "").strip()
        if (not raw_local or raw_local != os.path.basename(raw_local.replace("\\", "/"))
                or ".." in raw_local):
            return h._send(400, {"error": "local_path 越界，只允许 loot 根目录文件名"})
        local = _confine(srv.cfg.loot_dir, raw_local)
        if not local:
            return h._send(400, {"error": "local_path 必须位于 loot 目录内"})
        sess = srv.registry.get(str(body.get("session") or ""))
        info = srv.xfers.create_put(
            sess, local, body.get("remote_path"), body.get("enc", "gzip"),
            body.get("chunk_size", 65536), body.get("rate_kbps", 0))
        return h._send(200, info)
