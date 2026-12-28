# -*- coding: utf-8 -*-
"""F1 热更新：manifest 签名、下载票据、状态跟踪。"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from ..common.protocol import MSG_CONTROL, envelope

from ..common.purecrypto import hkdf_sha256

INFO = b"yitian-update-v1"


class UpdateError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.msg = message


def norm_arch(arch):
    a = str(arch or "").strip().lower()
    if a in ("x64", "amd64", "x86_64"):
        return "x64"
    if a in ("x86", "i386", "i686"):
        return "x86"
    if a in ("arm64", "aarch64"):
        return "arm64"
    return "any"


def update_key(psk):
    return hkdf_sha256(psk, b"", INFO, 32)


def sign_content(m):
    return ("%s|%s|%s|%s|%s|%s|%s" % (
        m.get("update_id", ""), m.get("target_build_id", ""), m.get("lang", ""),
        m.get("platform", ""), m.get("arch", ""), m.get("sha256", ""),
        int(m.get("size", 0)))).encode("utf-8")


def sign_manifest(psk, m):
    return hmac.new(update_key(psk), sign_content(m), hashlib.sha256).hexdigest()


def verify_manifest(psk, m):
    try:
        expect = sign_manifest(psk, m)
        return hmac.compare_digest(expect, str(m.get("sig") or "").lower())
    except Exception:
        return False


class UpdateManager:
    def __init__(self, server):
        self.server = server
        self._updates = {}
        self._tickets = {}
        self._save_lock = threading.Lock()
        self._load()

    def _state_path(self):
        return os.path.join(os.path.dirname(self.server.cfg.path), "updates.json")

    def _load(self):
        """重启后恢复更新状态与票据，避免已发出的下载链接在重试窗口内 404。"""
        try:
            with open(self._state_path(), "r", encoding="utf-8") as fh:
                data = json.load(fh)
            now = time.time()
            for uid, rec in (data.get("updates") or {}).items():
                if not isinstance(rec, dict) or float(rec.get("expires_at") or 0) < now:
                    continue
                self._updates[uid] = rec
                tp = str(rec.get("ticket_path") or "")
                if tp.startswith("/u/"):
                    self._tickets[tp[3:]] = uid
        except Exception:
            pass

    def _save(self):
        with self._save_lock:
            try:
                path = self._state_path()
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump({"updates": self._updates}, fh, ensure_ascii=False)
                os.replace(tmp, path)
            except Exception:
                pass

    def get(self, update_id):
        u = self._updates.get(str(update_id or ""))
        return dict(u) if u else None

    def list(self):
        return [dict(u) for u in self._updates.values()]

    def _default_base(self):
        pub = str(self.server.cfg.get("public_url") or self.server.cfg.get("update_url_base") or "").strip().rstrip("/")
        if pub:
            return pub
        host = str(self.server.cfg.get("default_payload_host") or "").strip().rstrip("/")
        if not host:
            return ""
        if "://" in host:
            return host
        https_port = int(self.server.cfg.get("https_port") or 0)
        port = https_port or int(self.server.cfg.get("http_port") or 0)
        if port <= 0:
            return ""
        return "%s://%s:%d" % ("https" if https_port else "http", host, port)

    def create(self, sess, fp, file_name, lang, url_base=None, inband=False):
        if sess is None or not sess.alive:
            raise UpdateError(409, "会话不在线")
        if not sess.has_cap("update"):
            raise UpdateError(409, "payload_too_old: 载荷不支持热更新")
        target = str(sess.build_id or "").lower()
        if len(target) != 32:
            raise UpdateError(400, "会话缺少 build_id")
        try:
            psk = self.server.psk_of(bytes.fromhex(target))
        except Exception:
            psk = None
        if not psk:
            raise UpdateError(400, "找不到目标 build 的密钥")
        if not fp or not os.path.isfile(fp):
            raise UpdateError(404, "更新文件不存在")
        base = (url_base or "").strip().rstrip("/") or self._default_base()
        if not inband and not base.startswith(("http://", "https://")):
            raise UpdateError(400, "无法推断 url_base，请显式传入 http(s):// 地址")
        update_id = secrets.token_hex(8)
        ticket = secrets.token_hex(16)
        now = time.time()
        with open(fp, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        size = os.path.getsize(fp)
        plat = {"cs": "windows", "linux": "linux", "apk": "android"}[lang]
        m = {"update_id": update_id, "target_build_id": target, "lang": lang,
             "platform": plat, "arch": norm_arch(sess.arch), "file_name": file_name,
             "size": size, "sha256": sha, "ticket_path": "/u/" + ticket}
        m["sig"] = sign_manifest(psk, m)
        meta = dict(sess.meta or {})
        seq = int(meta.get("update_seq") or 0) + 1
        meta["update_seq"] = seq
        sess.meta = meta
        rec = dict(m)
        rec.update({"session_id": sess.id, "path": fp, "url_base": base,
                    "inband": bool(inband),
                    "expires_at": now + 3600, "status": "pending", "stage": "sent",
                    "error": "", "created": now, "updated": now, "seq": seq})
        self._updates[update_id] = rec
        self._tickets[ticket] = update_id
        self._save()
        if inband:
            ok = self.server.send_control(sess, "update", seq, manifest=m, url_base="", inband=True)
        else:
            ok = self.server.send_control(sess, "update", seq, manifest=m, url_base=base)
        if not ok:
            rec["status"] = "failed"
            rec["error"] = "control_send_failed"
            self._save()
            raise UpdateError(503, "下发更新指令失败")
        self.server.registry.publish("update_status", {
            "update_id": update_id, "session_id": sess.id, "stage": "sent", "err": ""})
        if inband:
            threading.Thread(target=self._send_chunks, args=(rec, sess), daemon=True).start()
        return {"update_id": update_id, "ticket_path": m["ticket_path"],
                "url_base": base, "manifest": m, "status": "pending"}

    def _send_chunks(self, rec, sess):
        """inband=true：通过 MSG_CONTROL update_chunk 分块推给当前会话。"""
        uid = rec["update_id"]
        try:
            seq = 0
            with open(rec["path"], "rb") as fh:
                while True:
                    data = fh.read(65536)
                    nxt = fh.read(1)
                    last = len(nxt) == 0
                    if nxt:
                        fh.seek(-1, 1)
                    body = {"action": "update_chunk", "update_id": uid, "seq": seq,
                            "last": last, "data": data}
                    if not self.server.send(sess, envelope(MSG_CONTROL, body)):
                        rec["error"] = "inband_send_failed"
                        rec["status"] = "failed"
                        self._publish(rec, "failed")
                        return
                    seq += 1
                    if last:
                        break
                    time.sleep(0.002)
        except Exception as exc:
            rec["error"] = "inband: %s" % exc
            rec["status"] = "failed"
            self._publish(rec, "failed")

    def ticket(self, token):
        uid = self._tickets.get(str(token or ""))
        if not uid:
            return None, ""
        u = self._updates.get(uid)
        if not u:
            return None, ""
        if time.time() > u["expires_at"]:
            return None, ""
        if not os.path.isfile(u["path"]):
            return None, ""
        return u["path"], u["file_name"]

    def _publish(self, u, stage):
        self._save()
        self.server.registry.publish("update_status", {
            "update_id": u["update_id"], "session_id": u["session_id"],
            "stage": stage, "err": u.get("error", ""), "status": u["status"]})

    def on_event(self, sess, body):
        uid = str(body.get("update_id") or "")
        u = self._updates.get(uid)
        if not u or u.get("session_id") != sess.id:
            return
        stage = str(body.get("stage") or "")
        err = str(body.get("err") or "")
        allowed = ("rejected", "downloading", "verifying", "applying", "restarting",
                   "done", "failed", "verify_failed")
        if stage not in allowed:
            return
        u["stage"] = stage
        u["error"] = err
        u["updated"] = time.time()
        if stage in ("rejected", "failed", "verify_failed"):
            u["status"] = "failed"
        elif stage == "done":
            u["status"] = "done"
        else:
            u["status"] = "running"
        self._publish(u, stage)

    def on_register(self, sess, body):
        uid = str(body.get("updated_from") or "")
        if not uid:
            return
        u = self._updates.get(uid)
        if not u:
            return
        u["status"] = "done"
        u["stage"] = "done"
        u["error"] = ""
        u["updated"] = time.time()
        self._publish(u, "done")
