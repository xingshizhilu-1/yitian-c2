# -*- coding: utf-8 -*-
"""运行时热配置路由（F9）：会话 config 查询/PATCH 与 wake。"""
from ..meta import parse_caps


class OpsRoutesMixin:
    def _route_ops(self, h, method, path, qs):
        if not path.startswith("/api/sessions/"):
            return None
        parts = path.split("/")
        if len(parts) != 5 or parts[4] not in ("config", "wake", "profile"):
            return None
        sess = self.server.registry.get(parts[3])
        if sess is None:
            return h._send(404, {"error": "会话不存在"})
        caps = parse_caps((sess.meta or {}).get("caps"))
        if parts[4] == "profile":
            return self._profile_route(h, method, sess, caps, parts[3])
        if parts[4] == "config":
            return self._hotcfg_route(h, method, sess, caps, parts[3])
        return self._wake_route(h, method, sess, caps)

    def _profile_route(self, h, method, sess, caps, sid):
        if method != "GET":
            return h._send(405, {"error": "method"})
        meta = sess.meta or {}
        return h._send(200, {"session": sid, "caps": caps,
                             "env": meta.get("env") or {},
                             "tags": meta.get("tags") or [],
                             "advice": meta.get("advice") or {},
                             "ops_plan_report": meta.get("ops_plan_report") or {}})

    def _hotcfg_route(self, h, method, sess, caps, sid):
        if method == "GET":
            meta = sess.meta or {}
            return h._send(200, {"session": sid, "sleep": sess.sleep, "jitter": sess.jitter,
                                 "caps": caps, "runtime_config": meta.get("runtime_config") or {}})
        if method not in ("PATCH", "POST"):
            return h._send(405, {"error": "method"})
        if "hotcfg" not in caps:
            return h._send(409, {"error": "payload_too_old", "error_code": "PAYLOAD_TOO_OLD"})
        body = h._body()
        patch = body.get("patch") if isinstance(body, dict) else None
        if not isinstance(patch, dict):
            return h._send(400, {"error": "缺少 patch"})
        seq = int((sess.meta or {}).get("cfg_seq", 0)) + 1
        meta = dict(sess.meta or {})
        meta["cfg_seq"] = seq
        sess.meta = meta
        ok = self.server.send_control(sess, "config", seq, patch=patch,
                                      force_reconnect=bool(body.get("force_reconnect", False)))
        return h._send(200, {"ok": bool(ok), "pending": True, "seq": seq})

    def _wake_route(self, h, method, sess, caps):
        if method != "POST":
            return h._send(405, {"error": "method"})
        if "hotcfg" not in caps:
            return h._send(409, {"error": "payload_too_old", "error_code": "PAYLOAD_TOO_OLD"})
        seq = int((sess.meta or {}).get("cfg_seq", 0)) + 1
        ok = self.server.send_control(sess, "wake", seq)
        return h._send(200, {"ok": bool(ok), "seq": seq})
