# -*- coding: utf-8 -*-
"""F4 交互式终端管理器：TermSession（流回调/回放环）与 TermManager。"""
import base64
import secrets
import threading
import time

from ..common.protocol import MSG_STREAM, envelope


class TermError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.msg = message


def _clamp(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


class TermSession:
    RING_MAX = 256 * 1024

    def __init__(self, server, sess, stream_id, shell, cwd, cols, rows, env=None):
        self.server = server
        self.sess = sess
        self.stream_id = stream_id
        self.shell = shell
        self.cwd = cwd
        self.cols = _clamp(cols, 120, 20, 500)
        self.rows = _clamp(rows, 30, 5, 200)
        self.env = dict(env or {})
        self.alive = True
        self.status = "opening"
        self.created = time.time()
        self.exit_code = None
        self.seq = 0
        self.ring = bytearray()
        self.lock = threading.Lock()

    def on_status(self, ok, err=""):
        if ok:
            self.status = "open"
            return
        with self.lock:
            if self.status in ("closed", "failed"):
                return
            self.status = "failed"
            self.alive = False
            self.exit_code = -1
        self.server.registry.publish("term_error", {
            "session": self.sess.id, "stream": self.stream_id,
            "error": str(err or "植入体建立终端失败")[:500]})

    def __call__(self, data, close):
        data = data if isinstance(data, (bytes, bytearray)) else b""
        payload = None
        if data:
            with self.lock:
                self.ring.extend(data)
                if len(self.ring) > self.RING_MAX:
                    del self.ring[:len(self.ring) - self.RING_MAX]
                self.seq += 1
                seq = self.seq
            payload = base64.b64encode(bytes(data)).decode("ascii")
        if payload is not None:
            self.server.registry.publish("term_data", {
                "session": self.sess.id, "stream": self.stream_id,
                "data": payload, "seq": seq})
        if close:
            with self.lock:
                already = self.status == "closed"
                self.status = "closed"
                self.alive = False
                code = self.exit_code
            if not already:
                self.server.registry.publish("term_exit", {
                    "session": self.sess.id, "stream": self.stream_id,
                    "code": code})

    def info(self, include_ring=False):
        with self.lock:
            code = self.exit_code
            d = {
                "stream": self.stream_id, "session": self.sess.id,
                "shell": self.shell, "cwd": self.cwd, "cols": self.cols,
                "rows": self.rows, "alive": self.alive, "status": self.status,
                "created": self.created, "exit_code": code, "seq": self.seq,
            }
            if include_ring:
                d["ring"] = base64.b64encode(bytes(self.ring)).decode("ascii")
        return d


class TermManager:
    MAX_TERMS = 256

    def __init__(self, server):
        self.server = server
        self._terms = {}
        self._lock = threading.Lock()

    def _prune(self):
        with self._lock:
            if len(self._terms) <= self.MAX_TERMS:
                return
            dead = [t for t in self._terms.values() if not t.alive]
            dead.sort(key=lambda x: x.created)
            for t in dead[:max(0, len(self._terms) - self.MAX_TERMS)]:
                self._terms.pop(t.stream_id, None)

    def open(self, sess, shell_name=None, cwd="", cols=120, rows=30, env=None):
        if sess is None or not sess.alive:
            raise TermError(409, "会话不在线")
        if sess.transport not in ("tcp", "relay"):
            raise TermError(409, "终端需要 TCP/长连接会话")
        if not sess.has_cap("pty"):
            raise TermError(409, "payload_too_old: 载荷不支持终端（缺少 pty）")
        oslow = (sess.os or "").lower()
        shell = (shell_name or ("cmd" if "win" in oslow else "bash")).strip()[:120]
        cwd = (cwd or "").strip()[:1000]
        env = env if isinstance(env, dict) else {}
        env = {str(k)[:128]: str(v)[:4096] for k, v in env.items()
               if isinstance(k, str) and k and v is not None}
        self._prune()
        with self._lock:
            sid = "t" + secrets.token_hex(4)
            while sid in self._terms or sid in sess.streams:
                sid = "t" + secrets.token_hex(4)
            term = TermSession(self.server, sess, sid, shell, cwd,
                               _clamp(cols, 120, 20, 500), _clamp(rows, 30, 5, 200), env)
            self._terms[sid] = term
            sess.streams[sid] = term
        body = {"action": "open", "kind": "term", "stream": sid, "shell": shell,
                "cwd": cwd, "cols": term.cols, "rows": term.rows, "env": env}
        if not self.server.send(sess, envelope(MSG_STREAM, body)):
            with self._lock:
                self._terms.pop(sid, None)
            sess.streams.pop(sid, None)
            raise TermError(503, "终端打开帧发送失败")
        return term

    def get(self, stream_id):
        with self._lock:
            return self._terms.get(stream_id)

    def list(self, session_id=None):
        with self._lock:
            terms = list(self._terms.values())
        if session_id:
            terms = [t for t in terms if t.sess.id == session_id]
        return [t.info(False) for t in terms]

    def _active(self, stream_id):
        term = self.get(stream_id)
        if term is None:
            raise TermError(404, "终端不存在")
        if not term.alive or term.status not in ("open", "opening"):
            raise TermError(409, "终端已关闭")
        return term

    def _send(self, term, body):
        body = dict(body)
        body["stream"] = term.stream_id
        if not self.server.send(term.sess, envelope(MSG_STREAM, body)):
            raise TermError(503, "发送到植入体失败")
        return True

    def input(self, stream_id, data):
        term = self._active(stream_id)
        if len(data) > 64 * 1024:
            raise TermError(413, "单次输入超过 64KB")
        if not data:
            return True
        return self._send(term, {"data": bytes(data)})

    def resize(self, stream_id, cols, rows):
        term = self._active(stream_id)
        term.cols = _clamp(cols, term.cols, 20, 500)
        term.rows = _clamp(rows, term.rows, 5, 200)
        return self._send(term, {"action": "resize", "cols": term.cols, "rows": term.rows})

    def signal(self, stream_id, sig):
        term = self._active(stream_id)
        sig = str(sig or "").upper()
        if sig not in ("INT", "TERM", "KILL", "EOF"):
            raise TermError(400, "sig 必须是 INT/TERM/KILL/EOF")
        return self._send(term, {"action": "signal", "sig": sig})

    def close(self, stream_id):
        term = self.get(stream_id)
        if term is None:
            raise TermError(404, "终端不存在")
        if not term.alive:
            return True
        return self._send(term, {"close": True})
