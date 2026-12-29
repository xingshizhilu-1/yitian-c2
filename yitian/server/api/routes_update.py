# -*- coding: utf-8 -*-
"""热更新 API：/api/update + 免鉴权 /u/<ticket> 下载。"""
import hashlib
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
    def _build_meta(srv, sess):
        try:
            rec = srv.store.get_build(str(getattr(sess, "build_id", "") or ""))
            meta = json.loads((rec or {}).get("meta") or "{}")
            return meta if isinstance(meta, dict) else {}
        except Exception:
            return {}

    @staticmethod
    def _file_sha256(path):
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
        except OSError:
            return ""
        return h.hexdigest()

    @staticmethod
    def _usable_artifact(path, exts):
        return bool(path) and path.lower().endswith(exts) and os.path.isfile(path)

    @staticmethod
    def _same_build_file(srv, sess, pdir, exts):
        """只接受构建记录 sha256 与同 build_id 产物一致的更新包。"""
        meta = UpdateRoutesMixin._build_meta(srv, sess)
        want = str(meta.get("sha256") or "").lower()
        if not want:
            return None
        root = os.path.realpath(pdir)
        hint = str(meta.get("path") or "")
        if hint:
            real = os.path.realpath(hint)
            if os.path.dirname(real) == root and UpdateRoutesMixin._usable_artifact(real, exts):
                if UpdateRoutesMixin._file_sha256(real) == want:
                    return real
        for p in UpdateRoutesMixin._list_candidates(pdir, exts):
            if UpdateRoutesMixin._file_sha256(p) == want:
                return p
        return None

    @staticmethod
    def _auto_payload(srv, sess):
        """一键更新：只选与当前会话同 build 身份（sha256 匹配）的产物。"""
        pdir = os.path.join(os.path.dirname(srv.cfg.path), "payloads")
        if not os.path.isdir(pdir):
            return None
        exts = UpdateRoutesMixin._payload_exts(sess)
        return UpdateRoutesMixin._same_build_file(srv, sess, pdir, exts)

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
                return h._send(409, {"error": "没有与当前会话同 build 身份的更新包"
                                     "（构建记录缺少 sha256 或产物已被清理）；"
                                     "请用「复用于热更新」或 CLI gen --reuse-build 重建同身份包"})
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
