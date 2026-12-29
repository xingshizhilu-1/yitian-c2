# -*- coding: utf-8 -*-
"""热更新 API：/api/update + 免鉴权 /u/<ticket> 下载。"""
import json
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
    @staticmethod
    def _payload_exts(sess):
        meta = sess.meta or {}
        lang = str(meta.get("lang") or meta.get("track") or "").lower()
        osname = str(getattr(sess, "os", "") or "").lower()
        if lang in ("java", "apk", "android") or osname.startswith("android"):
            return (".apk",)
        if lang in ("py", "python", "linux"):
            return (".py",)
        return (".exe",)

    @staticmethod
    def _list_candidates(pdir, exts):
        files = []
        try:
            names = os.listdir(pdir)
        except OSError:
            return files
        for fn in names:
            fp = os.path.join(pdir, fn)
            if os.path.isfile(fp) and fn.lower().endswith(exts):
                files.append(fp)
        files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        return files

    @staticmethod
    def _build_base(srv, sess):
        try:
            rec = srv.store.get_build(str(getattr(sess, "build_id", "") or ""))
            return str((rec or {}).get("name") or "").strip()
        except Exception:
            return ""

    @staticmethod
    def _same_build_file(srv, sess, pdir, exts):
        """优先取该会话同 build_id 的构建产物（热更新验签要求同身份）。"""
        try:
            rec = srv.store.get_build(str(getattr(sess, "build_id", "") or ""))
            meta = json.loads((rec or {}).get("meta") or "{}")
            raw = str(meta.get("path") or "")
        except Exception:
            return None
        if not raw:
            return None
        path = os.path.realpath(raw)
        if os.path.dirname(path) != os.path.realpath(pdir):
            return None
        if not path.lower().endswith(exts) or not os.path.isfile(path):
            return None
        return path

    @staticmethod
    def _auto_payload(srv, sess):
        """一键更新：按会话平台自动选最新匹配的构建产物。"""
        pdir = os.path.join(os.path.dirname(srv.cfg.path), "payloads")
        if not os.path.isdir(pdir):
            return None
        exts = UpdateRoutesMixin._payload_exts(sess)
        same = UpdateRoutesMixin._same_build_file(srv, sess, pdir, exts)
        if same:
            return same
        files = UpdateRoutesMixin._list_candidates(pdir, exts)
        if not files:
            return None
        base = UpdateRoutesMixin._build_base(srv, sess)
        if base:
            for p in files:
                if os.path.splitext(os.path.basename(p))[0].startswith(base):
                    return p
        return files[0]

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
            fp = self._auto_payload(srv, sess)
            if not fp:
                return h._send(400, {"error": "没有可用的更新包，请先生成当前平台的载荷"})
            name = os.path.basename(fp)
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
        info["payload_name"] = os.path.basename(fp)
        return h._send(200, info)

    def _handle_update_download(self, h, method, path):
        if method not in ("GET", "HEAD"):
            return h._send(405, {"error": "仅支持 GET"})
        token = urllib.parse.unquote(path[len("/u/"):]).strip()
        fp, name = self.server.updates.ticket(token)
        if not fp:
            return h._send(404, {"error": "更新票据无效或已过期"})
        return h._stream_path(fp, name)
