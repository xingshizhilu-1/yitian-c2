# -*- coding: utf-8 -*-
"""F8 实时桌面：DeskSession 接收 JPEG 帧并通过 WS 广播，API 管理流。"""
import base64
import json
import os
import threading
import time

from ..common.protocol import MSG_STREAM, envelope


class DeskError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.msg = message


class DeskSession:
    def __init__(self, server, sess, sid, params):
        self.server = server
        self.sess = sess
        self.id = sid
        self.params = dict(params)
        self.info = None
        self.latest = None
        self.frames = 0
        self.closed = False
        self.created = time.time()

    def __call__(self, body, close):
        if isinstance(body, (bytes, bytearray)):
            try:
                body = json.loads(bytes(body).decode("utf-8"))
            except Exception:
                return
        if not isinstance(body, dict):
            return
        if "b64" in body:
            try:
                body["data"] = base64.b64decode(body["b64"])
            except Exception:
                return
        if body.get("status") == "fail":
            self.on_status(False, str(body.get("err") or "open_failed"))
            return
        if body.get("status") == "ok":
            self.on_status(True)
        action = str(body.get("action") or "")
        if action == "frame":
            self.latest = body
            self.frames += 1
            data = body.get("data") or b""
            self.server.registry.publish("desk_frame", {
                "session": self.sess.id, "stream": self.id,
                "seq": body.get("seq", 0), "ts": body.get("ts", 0),
                "w": body.get("w", 0), "h": body.get("h", 0),
                "format": body.get("format", "jpeg"),
                "data": base64.b64encode(bytes(data)).decode("ascii")})
        elif action == "info":
            self.info = {"monitors": body.get("monitors") or [],
                         "virtual": body.get("virtual") or {}}
            self.server.registry.publish("desk_info", {
                "session": self.sess.id, "stream": self.id, "info": self.info})
        if close:
            self.closed = True
            self.server.registry.publish("desk_close", {"session": self.sess.id, "stream": self.id})

    def on_status(self, ok, err=""):
        if ok:
            self.server.registry.publish("desk_status", {
                "session": self.sess.id, "stream": self.id, "ok": True})
        else:
            self.closed = True
            self.server.registry.publish("desk_error", {
                "session": self.sess.id, "stream": self.id, "error": str(err or "open_failed")})

    def meta(self):
        out = {"stream": self.id, "session": self.sess.id, "params": self.params,
               "info": self.info, "frames": self.frames, "closed": self.closed,
               "created": self.created}
        if self.latest:
            out.update({k: self.latest.get(k) for k in ("seq", "ts", "w", "h", "format")})
            out["data"] = base64.b64encode(bytes(self.latest.get("data") or b"")).decode("ascii")
        return out


class DeskManager:
    def __init__(self, server):
        self.server = server
        self._lock = threading.Lock()
        self._by_id = {}
        self._by_sess = {}

    @staticmethod
    def _num(v, default, lo, hi, typ=float):
        try:
            return max(lo, min(hi, typ(v)))
        except (TypeError, ValueError):
            return default

    def _params(self, body):
        return {"fps": self._num(body.get("fps"), 2.0, 0.2, 10.0, float),
                "quality": self._num(body.get("quality"), 60, 30, 90, int),
                "max_width": self._num(body.get("max_width"), 1280, 320, 3840, int),
                "monitor": self._num(body.get("monitor"), 0, -1, 15, int),
                "format": "jpeg", "input": bool(body.get("input", True))}

    def open(self, sess, body):
        if sess is None or not sess.alive:
            raise DeskError(409, "会话不在线")
        if sess.transport not in ("tcp", "relay"):
            raise DeskError(409, "实时桌面仅支持 TCP/relay 会话")
        if not sess.has_cap("desktop"):
            raise DeskError(409, "payload_too_old: 载荷不支持实时桌面")
        with self._lock:
            old = self._by_sess.get(sess.id)
        if old:
            self.close(old.id, notify=True)
        sid = "d" + os.urandom(4).hex()
        params = self._params(body)
        ds = DeskSession(self.server, sess, sid, params)
        with self._lock:
            self._by_id[sid] = ds
            self._by_sess[sess.id] = ds
        sess.streams[sid] = ds
        p = dict(params)
        p.update({"action": "open", "kind": "desk", "stream": sid})
        if not self.server.send(sess, envelope(MSG_STREAM, p)):
            self.close(sid, notify=False)
            raise DeskError(503, "发送桌面打开帧失败")
        return {"stream": sid, "session": sess.id, "params": params}

    def get(self, sid):
        with self._lock:
            return self._by_id.get(str(sid or ""))

    def _owned(self, sid, sess_id=None):
        ds = self.get(sid)
        if ds is None:
            raise DeskError(404, "桌面流不存在")
        if sess_id and ds.sess.id != sess_id:
            raise DeskError(403, "桌面流不属于该会话")
        return ds

    def tune(self, sid, body):
        ds = self._owned(sid, str(body.get("session") or "") or None)
        patch = {}
        if "fps" in body:
            patch["fps"] = self._num(body.get("fps"), ds.params["fps"], 0.2, 10.0, float)
        if "quality" in body:
            patch["quality"] = self._num(body.get("quality"), ds.params["quality"], 30, 90, int)
        if "max_width" in body:
            patch["max_width"] = self._num(body.get("max_width"), ds.params["max_width"], 320, 3840, int)
        ds.params.update(patch)
        p = {"action": "tune", "stream": ds.id}
        p.update(patch)
        self.server.send(ds.sess, envelope(MSG_STREAM, p))
        return {"ok": True, "stream": ds.id, "params": ds.params}

    def input(self, sid, body):
        ds = self._owned(sid, str(body.get("session") or "") or None)
        events = body.get("events")
        if not isinstance(events, list):
            raise DeskError(400, "events 必须是列表")
        if not ds.params.get("input"):
            raise DeskError(403, "该桌面流未启用输入")
        self.server.send(ds.sess, envelope(MSG_STREAM, {
            "action": "input", "stream": ds.id, "events": events}))
        return {"ok": True, "count": len(events)}

    def close(self, sid, notify=True):
        ds = self._owned(sid)
        with self._lock:
            if self._by_id.get(ds.id) is ds:
                self._by_id.pop(ds.id, None)
            if self._by_sess.get(ds.sess.id) is ds:
                self._by_sess.pop(ds.sess.id, None)
        ds.closed = True
        ds.sess.streams.pop(ds.id, None)
        if notify:
            try:
                self.server.send(ds.sess, envelope(MSG_STREAM, {"action": "close", "stream": ds.id}))
            except Exception:
                pass
        self.server.registry.publish("desk_close", {"session": ds.sess.id, "stream": ds.id})
        return {"ok": True, "stream": ds.id}
