# -*- coding: utf-8 -*-
"""请求级访问日志 + 管理面审计（P1-5）：AccessLogMixin。

dispatch 包装原 OperatorAPI._dispatch：每个请求分配 trace_id，处理结束后写
http.access 结构化日志；登录 / 状态变更 / 票据下载再写一条独立审计日志。
"""
import time
import urllib.parse

from .. import logs as yj_logs


class AccessLogMixin:
    _AUDIT_ACTIONS = {
        "/api/login": "auth.login",
        "/api/task": "task.create", "/api/v2/task": "task.create",
        "/api/extend": "task.extend",
        "/api/builds": "build.create", "/api/v2/builds": "build.create",
        "/api/pull": "file.pull", "/api/push": "file.push", "/api/grab": "file.grab",
        "/api/collect": "intel.collect", "/api/upload": "file.upload",
        "/api/share": "file.share", "/api/deliver": "deliver.create",
        "/api/pivot": "pivot.set",
    }

    def dispatch(self, h, method):
        """请求入口：分配 trace_id → 原鉴权分发 → 访问日志 + 管理面审计。"""
        h._trace_id = yj_logs.new_trace_id()
        h._last_status = None
        h._audit_body = None
        t0 = time.time()
        try:
            self._dispatch(h, method)
        except Exception:
            try:
                h._last_status = h._last_status or 500
                yj_logs.get_logger("yitian.api").exception(
                    "dispatch 未捕获异常",
                    extra={"event_type": "http.error", "trace_id": h._trace_id})
            except Exception:
                pass
        finally:
            try:
                u = urllib.parse.urlparse(getattr(h, "path", "") or "")
                status = h._last_status or 200
                if status == 200 and (u.path.rstrip("/") or "/") == "/ws":
                    status = 101
                dur = int((time.time() - t0) * 1000)
                self._log_request(h, method, u, status, dur)
            except Exception:
                pass

    def _audit_action(self, method, path, query):
        if path == "/api/login":
            return "auth.login"
        if path.startswith("/dl/"):
            return "share.download" if method in ("GET", "HEAD") else None
        if method in ("GET", "HEAD"):
            if path.startswith("/api/payloads/") and ("delete=" in query or "purge=" in query):
                return "payload.delete"
            return None
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        if path in self._AUDIT_ACTIONS:
            return self._AUDIT_ACTIONS[path]
        if path.startswith("/api/sessions/") or path.startswith("/api/v2/sessions/"):
            return "session.remove"
        if path.startswith("/api/loot/"):
            return "loot.delete"
        if path.startswith("/api/bait/"):
            return "bait.delete"
        if path.startswith("/api/payloads/"):
            return "payload.delete"
        return method.lower() + " " + path

    def _log_request(self, h, method, url, status, duration_ms):
        path = url.path.rstrip("/") or "/"
        try:
            ip = self._client_ip(h)
        except Exception:
            ip = "?"
        trace_id = getattr(h, "_trace_id", "") or ""
        yj_logs.get_logger("yitian.api").info(
            "%s %s -> %s" % (method, path, status),
            extra={"event_type": "http.access", "trace_id": trace_id,
                   "method": method, "path": path, "status": status,
                   "source_ip": ip, "duration_ms": duration_ms})
        action = self._audit_action(method, path, url.query)
        if not action:
            return
        body = getattr(h, "_audit_body", None)
        detail = {}
        if isinstance(body, dict):
            for k in ("session", "cmd", "name", "lang", "host", "port", "kind",
                      "pack", "patterns", "scope", "action"):
                if k in body and isinstance(body[k], (str, int, float, bool)):
                    detail[k] = str(body[k])[:200]
        if path == "/api/login":
            actor, target = "anonymous", "console"
        elif path.startswith("/dl/"):
            actor, target = "share-token", "/dl"
        else:
            actor = "operator"
            target = str(detail.get("name") or detail.get("session") or path)
        if status < 400:
            result = "SUCCESS"
        elif status in (401, 403) or (status == 429 and path == "/api/login"):
            result = "DENIED"
        else:
            result = "ERROR"
        yj_logs.audit(action, actor=actor, source_ip=ip, target=target, result=result,
                      detail=detail, trace_id=trace_id)

