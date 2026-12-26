# -*- coding: utf-8 -*-
"""F4 交互式终端 API：/api/term/*。"""
import base64

from ..term import TermError


class TermRoutesMixin:
    def _route_term(self, h, method, path, qs):
        srv = self.server
        if path == "/api/term":
            if method != "GET":
                return h._send(405, {"error": "method"})
            sid = (qs.get("session") or [None])[0]
            return h._send(200, {"terms": srv.terms.list(sid)})
        if path.startswith("/api/term/") and method == "GET":
            term = srv.terms.get(path[len("/api/term/"):])
            if term is None:
                return h._send(404, {"error": "终端不存在"})
            return h._send(200, term.info(include_ring=True))
        if method != "POST":
            return h._send(405, {"error": "method"})
        body = h._body()
        if not isinstance(body, dict):
            return h._send(400, {"error": "请求体必须是 JSON 对象"})
        try:
            if path == "/api/term/open":
                return self._term_open(h, body)
            return self._term_control(h, path, body)
        except TermError as exc:
            return h._send(exc.status, {"error": exc.msg})

    def _term_open(self, h, body):
        srv = self.server
        sess = srv.registry.get(str(body.get("session") or ""))
        if sess is None:
            return h._send(404, {"error": "会话不存在"})
        term = srv.terms.open(sess, shell_name=body.get("shell"), cwd=body.get("cwd") or "",
                              cols=body.get("cols", 120), rows=body.get("rows", 30),
                              env=body.get("env"))
        return h._send(200, term.info(False))

    def _term_control(self, h, path, body):
        srv = self.server
        stream = str(body.get("stream") or "")
        if path == "/api/term/input":
            try:
                data = base64.b64decode(str(body.get("data_b64") or ""), validate=True)
            except Exception:
                return h._send(400, {"error": "data_b64 非法"})
            srv.terms.input(stream, data)
            return h._send(200, {"ok": True})
        if path == "/api/term/resize":
            srv.terms.resize(stream, body.get("cols"), body.get("rows"))
            return h._send(200, {"ok": True})
        if path == "/api/term/signal":
            srv.terms.signal(stream, body.get("sig"))
            return h._send(200, {"ok": True})
        if path == "/api/term/close":
            srv.terms.close(stream)
            return h._send(200, {"ok": True})
        return h._send(404, {"error": "未知接口"})
