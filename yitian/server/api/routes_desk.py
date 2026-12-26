# -*- coding: utf-8 -*-
"""F8 实时桌面 API。"""
from ..desk import DeskError


class DeskRoutesMixin:
    def _route_desk(self, h, method, path, qs):
        srv = self.server
        if path.startswith("/api/desk/") and method == "GET":
            ds = srv.desks.get(path[len("/api/desk/"):])
            if not ds:
                return h._send(404, {"error": "桌面流不存在"})
            return h._send(200, ds.meta())
        if method != "POST":
            return h._send(405, {"error": "method"})
        body = h._body()
        if not isinstance(body, dict):
            return h._send(400, {"error": "请求体必须是 JSON 对象"})
        try:
            if path == "/api/desk/open":
                sess = srv.registry.get(str(body.get("session") or ""))
                return h._send(200, srv.desks.open(sess, body))
            if path == "/api/desk/tune":
                return h._send(200, srv.desks.tune(str(body.get("stream") or ""), body))
            if path == "/api/desk/input":
                return h._send(200, srv.desks.input(str(body.get("stream") or ""), body))
            if path == "/api/desk/close":
                return h._send(200, srv.desks.close(str(body.get("stream") or "")))
            return h._send(404, {"error": "未知接口"})
        except DeskError as exc:
            return h._send(exc.status, {"error": exc.msg})
