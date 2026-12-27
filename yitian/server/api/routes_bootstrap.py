# -*- coding: utf-8 -*-
"""F11 一行命令：管理面 /api/bootstrap 与免鉴权 /b/<token> 现构建下载。"""
import os
import time
import threading
import urllib.parse

from .. import bootstrap as yj_bootstrap
from .. import logs as yj_logs
from .common import _jsonable

_BOOT_RL = {}
_BOOT_RL_LOCK = threading.Lock()


def _bootstrap_rate_ok(token, now, rate_per_s=1.25, burst=2.0):
    """F11 永久 token 防滥用：每 token 令牌桶 burst=2、持续速率 1.25 次/秒。"""
    with _BOOT_RL_LOCK:
        toks, last = _BOOT_RL.get(token, (burst, now))
        toks = min(burst, toks + max(0.0, now - last) * rate_per_s)
        if toks < 1.0:
            _BOOT_RL[token] = (toks, now)
            return False
        _BOOT_RL[token] = (toks - 1.0, now)
        if len(_BOOT_RL) > 2048:
            floor = now - 3600
            for k, (_, ts) in list(_BOOT_RL.items()):
                if ts < floor:
                    _BOOT_RL.pop(k, None)
        return True


def _plain(h, status, text, extra=None):
    """纯文本响应（/b/ 给 curl/PowerShell 看，不返回 JSON 壳）。"""
    body = (text or "").encode("utf-8")
    h._last_status = status
    try:
        h.send_response(status)
        h.send_header("Content-Type", "text/plain; charset=utf-8")
        h.send_header("Content-Length", str(len(body)))
        h.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            h.send_header(k, str(v))
        h._cors_headers()
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(body)
            h.wfile.flush()
    except Exception:
        pass
    return False


class BootstrapRoutesMixin:
    # ------------------------------------------------ 管理面：模板 token --
    def _route_bootstrap(self, h, method, path, qs):
        if path == "/api/bootstrap":
            if method == "GET":
                return h._send(200, {"tokens": yj_bootstrap.list_tokens(self.server)})
            if method != "POST":
                return h._send(405, {"error": "method"})
            body = h._body()
            if not isinstance(body, dict):
                return h._send(400, {"error": "请求体必须是 JSON 对象"})
            try:
                resp = yj_bootstrap.create_token(self.server, body, self._public_base(h))
            except ValueError as exc:
                return h._send(400, {"error": str(exc)})
            return h._send(200, _jsonable(resp))
        if not path.startswith("/api/bootstrap/"):
            return h._send(404, {"error": "未知接口"})
        token = urllib.parse.unquote(path[len("/api/bootstrap/"):]).strip()
        if not token or "/" in token:
            return h._send(404, {"error": "token 不存在"})
        if method != "DELETE":
            return h._send(405, {"error": "method"})
        if self.server.store.bootstrap_delete(token):
            return h._send(200, {"ok": True, "token": token})
        row = self.server.store.bootstrap_get(token)
        if row and row.get("in_flight"):
            return h._send(409, {"error": "正在构建，无法撤销"})
        return h._send(404, {"error": "token 不存在"})

    # ------------------------------------------- 免鉴权：/b/<token> 下载 --
    def _handle_bootstrap_download(self, h, method, path):
        if method != "GET":
            return _plain(h, 405, "仅支持 GET\n", {"Allow": "GET"})
        token = urllib.parse.unquote(path[len("/b/"):]).strip()
        if not token or "/" in token:
            return _plain(h, 404, "链接无效\n")
        if not _bootstrap_rate_ok(token, time.time()):
            return _plain(h, 429, "请求过于频繁，请稍后重试\n", {"Retry-After": "1"})
        status, row = self.server.store.bootstrap_claim(token, time.time())
        if status == "missing":
            return _plain(h, 404, "链接无效\n")
        if status == "gone":
            return _plain(h, 410, "链接已过期或已用尽\n")
        if status == "busy":
            return _plain(h, 409, "正在构建，请稍后重试\n", {"Retry-After": "2"})
        try:
            return self._serve_claimed_bootstrap(h, token, row)
        except Exception as exc:
            yj_logs.get_logger("yitian.bootstrap").error(
                "bootstrap serve error: %s: %s" % (type(exc).__name__, exc),
                extra={"event_type": "bootstrap.error", "token_prefix": token[:8]})
            try:
                self.server.store.bootstrap_finish(token, False)
            except Exception:
                pass
            return _plain(h, 500, "构建或发送失败\n")

    def _serve_claimed_bootstrap(self, h, token, row):
        srv = self.server
        started = time.time()
        if not yj_bootstrap._BUILD_SEM.acquire(timeout=30):
            srv.store.bootstrap_finish(token, False)
            return _plain(h, 503, "构建队列繁忙，请稍后重试\n", {"Retry-After": "2"})
        finalized = False
        res = None
        try:
            try:
                res = yj_bootstrap.build_once(srv, row)
            except Exception as exc:
                yj_logs.get_logger("yitian.bootstrap").warning(
                    "bootstrap build failed: %s: %s" % (type(exc).__name__, exc),
                    extra={"event_type": "bootstrap.build_failed",
                           "token_prefix": token[:8]})
                return _plain(h, 500, "构建失败，请稍后重试\n")
            fp = res.get("path") or ""
            if not fp or not os.path.isfile(fp):
                return _plain(h, 500, "构建产物不存在\n")
            sent = False
            try:
                local_name = yj_bootstrap.download_filename(row)
                # 现构建是一次性完整交付，不接受 Range 分段：否则拿到一半
                # 也会被当成成功扣次并删产物，无法重试。
                if "Range" in h.headers:
                    del h.headers["Range"]
                sent = h._stream_path(fp, local_name) is True
            finally:
                try:
                    if os.path.isfile(fp):
                        os.remove(fp)
                except OSError:
                    pass
            srv.store.bootstrap_finish(token, sent)
            finalized = True
            yj_bootstrap.log_build(token, res.get("build_id"), res.get("size"), started, sent)
            return sent
        finally:
            yj_bootstrap._BUILD_SEM.release()
            if not finalized:
                try:
                    srv.store.bootstrap_finish(token, False)
                  # 失败回滚（构建异常、队列满、产物缺失）。
                except Exception:
                    pass
                yj_bootstrap.log_build(token, (res or {}).get("build_id"),
                                       (res or {}).get("size"), started, False)
