# -*- coding: utf-8 -*-
"""F5 分块传输（get 下载到 loot / put 上传到目标），gzip 可选、ack 流控、续传。"""
import gzip
import hashlib
import json
import os
import secrets
import threading
import time
import zlib

from ..common.protocol import MSG_STREAM, envelope
from .transfer import _safe_name, _unique_path
from .xfer_types import Xfer, XferError

ACTIONS = ("meta", "chunk", "ack", "end", "done", "resume", "cancel")
CHUNK_MIN, CHUNK_MAX = 4096, 1024 * 1024


class XferManager:
    def __init__(self, server):
        self.server = server
        self._lock = threading.Lock()
        self._xfers = {}
        self.root = os.path.join(server.cfg.loot_dir, ".xfer")
        try:
            os.makedirs(self.root, exist_ok=True)
        except OSError:
            pass

    def get(self, xid):
        with self._lock:
            return self._xfers.get(xid)

    def list(self, session_id=None):
        with self._lock:
            xs = list(self._xfers.values())
        if session_id:
            xs = [x for x in xs if x.sess.id == session_id]
        return [x.info() for x in xs]

    def _new_id(self):
        with self._lock:
            while True:
                xid = "x" + secrets.token_hex(4)
                if xid not in self._xfers:
                    return xid

    def _add(self, x):
        with self._lock:
            self._xfers[x.id] = x

    def _send(self, x, body):
        body = dict(body)
        body["stream"] = x.id
        body["xfer_id"] = x.id
        try:
            return bool(self.server.send(x.sess, envelope(MSG_STREAM, body)))
        except Exception:
            return False

    def _publish(self, x, kind="xfer_progress"):
        x.updated = time.time()
        try:
            self.server.registry.publish(kind, {
                "xfer_id": x.id, "session_id": x.sess.id, "dir": x.dir,
                "name": x.name, "offset": x.next_offset, "size": x.size,
                "state": x.state, "error": x.error})
        except Exception:
            pass

    def _check_sess(self, sess):
        if sess is None or not sess.alive:
            raise XferError(409, "会话不在线")
        if sess.transport not in ("tcp", "relay"):
            raise XferError(409, "分块传输仅支持 TCP/relay 会话")
        if not sess.has_cap("xfer"):
            raise XferError(409, "payload_too_old: 载荷不支持分块传输")

    @staticmethod
    def _norm_opt(enc, chunk_size, rate_kbps):
        enc = str(enc or "gzip").lower()
        if enc == "zlib":
            enc = "gzip"
        if enc not in ("raw", "gzip"):
            raise XferError(400, "enc 只能是 raw 或 gzip")
        try:
            cs = int(chunk_size or 65536)
        except (TypeError, ValueError):
            cs = 65536
        cs = max(CHUNK_MIN, min(CHUNK_MAX, cs))
        try:
            rate = max(0, min(1000000, int(rate_kbps or 0)))
        except (TypeError, ValueError):
            rate = 0
        return enc, cs, rate

    def create_get(self, sess, remote_path, name=None, enc="gzip", chunk_size=65536, rate_kbps=0):
        self._check_sess(sess)
        remote_path = str(remote_path or "").strip()
        if not remote_path:
            raise XferError(400, "缺少 path")
        enc, cs, rate = self._norm_opt(enc, chunk_size, rate_kbps)
        xid = self._new_id()
        disp = _safe_name(name or os.path.basename(remote_path.replace("\\", "/")), "download.bin")
        x = Xfer(xid, sess, "get", remote_path, disp, enc, cs, rate)
        self._add(x)
        body = {"action": "open", "kind": "xfer", "dir": "get", "xfer_id": xid,
                "path": remote_path, "name": disp, "chunk_size": cs, "enc": enc,
                "rate_kbps": rate, "size": 0}
        if not self._send(x, body):
            x.state, x.error = "failed", "open_send_failed"
            raise XferError(503, "发送传输打开帧失败")
        self._publish(x)
        return x.info()

    def create_put(self, sess, local_path, remote_path, enc="gzip", chunk_size=65536, rate_kbps=0):
        self._check_sess(sess)
        remote_path = str(remote_path or "").strip()
        if not remote_path:
            raise XferError(400, "缺少 remote_path")
        if not local_path or not os.path.isfile(local_path):
            raise XferError(404, "本地文件不存在")
        enc, cs, rate = self._norm_opt(enc, chunk_size, rate_kbps)
        xid = self._new_id()
        name = os.path.basename(remote_path.replace("\\", "/")) or "upload.bin"
        x = Xfer(xid, sess, "put", remote_path, _safe_name(name, "upload.bin"), enc, cs, rate)
        x.local_path = local_path
        try:
            x.size = os.path.getsize(local_path)
            h = hashlib.sha256()
            with open(local_path, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            x.sha256 = h.hexdigest()
        except OSError as exc:
            raise XferError(400, "读取本地文件失败: %s" % exc)
        self._add(x)
        threading.Thread(target=self._run_put, args=(x,), name="yj-xfer-put", daemon=True).start()
        return x.info()

    def cancel(self, xid):
        x = self.get(xid)
        if x is None:
            raise XferError(404, "传输不存在")
        if x.state in ("done", "failed", "cancelled"):
            return x.info()
        x.state = "cancelled"
        x.notify("cancel")
        if x.dir == "get":
            self._cleanup_receive(x, remove_temp=True)
        self._send(x, {"action": "cancel"})
        self._publish(x, "xfer_done")
        return x.info()

    def _send_state(self, x):
        return {"v": 1, "xfer_id": x.id, "dir": x.dir, "name": x.name,
                "size": x.size, "sha256": x.sha256, "next_offset": x.next_offset,
                "state": x.state, "error": x.error, "saved_path": x.saved_path}

    def _save_state(self, x):
        if not x.state_path:
            return
        tmp = x.state_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._send_state(x), fh, ensure_ascii=False)
            os.replace(tmp, x.state_path)
        except OSError:
            pass

    def _cleanup_receive(self, x, remove_temp=False):
        if x.dir != "get":
            return
        if remove_temp:
            for p in (x.temp_path, x.state_path):
                try:
                    if p and os.path.exists(p):
                        os.remove(p)
                except OSError:
                    pass

    def _unique_loot_path(self, name):
        os.makedirs(self.server.cfg.loot_dir, exist_ok=True)
        return _unique_path(self.server.cfg.loot_dir, _safe_name(name, "download.bin"))

    def _activate_get_meta(self, x, body):
        try:
            size = int(body.get("size", 0))
            cs = int(body.get("chunk_size", x.chunk_size))
        except (TypeError, ValueError):
            return False
        if size < 0 or not (CHUNK_MIN <= cs <= CHUNK_MAX):
            return False
        enc = str(body.get("enc") or x.enc).lower()
        if enc == "zlib":
            enc = "gzip"
        if enc not in ("raw", "gzip"):
            return False
        sha = str(body.get("sha256") or "").lower()
        if len(sha) != 64:
            return False
        x.size, x.sha256, x.chunk_size, x.enc = size, sha, cs, enc
        x.name = _safe_name(body.get("name") or x.name, "download.bin")
        x.meta_received = True
        x.temp_path = os.path.join(self.root, x.id + ".part")
        x.state_path = os.path.join(self.root, x.id + ".json")
        os.makedirs(self.root, exist_ok=True)
        try:
            existing = os.path.getsize(x.temp_path) if os.path.isfile(x.temp_path) else 0
        except OSError:
            existing = 0
        if existing > size:
            existing = 0
            try:
                os.remove(x.temp_path)
            except OSError:
                pass
        x.next_offset = existing
        x.state = "receiving"
        self._save_state(x)
        return True

    def _handle_get(self, x, action, body):
        if action == "meta":
            if not self._activate_get_meta(x, body):
                x.state, x.error = "failed", "bad_meta"
                self._publish(x, "xfer_done")
                self._send(x, {"action": "done", "ok": False, "err": "bad_meta"})
                return True
            self._publish(x)
            self._send(x, {"action": "resume", "next_offset": x.next_offset})
            return True
        if action == "chunk":
            return self._handle_get_chunk(x, body)
        if action == "end":
            return self._finish_get(x)
        if action == "done":
            if not body.get("ok"):
                x.state, x.error = "failed", str(body.get("err") or "sender_failed")
                self._publish(x, "xfer_done")
            return True
        if action == "resume":
            x.notify("resume", next_offset=x.next_offset)
            return True
        return True

    def _handle_get_chunk(self, x, body):
        if x.state != "receiving":
            return True
        try:
            offset, seq, raw_len = int(body.get("offset", -1)), int(body.get("seq", 0)), int(body.get("raw_len", -1))
            crc = int(body.get("crc32", -1)) & 0xffffffff
            enc = str(body.get("enc") or "r")
            wire = body.get("data", b"")
        except (TypeError, ValueError):
            return self._bad_chunk(x, "bad_chunk")
        if offset < x.next_offset:
            self._send(x, {"action": "ack", "seq": seq, "next_offset": x.next_offset})
            return True
        if offset != x.next_offset or enc not in ("r", "z") or not isinstance(wire, (bytes, bytearray)):
            return self._bad_chunk(x, "offset")
        try:
            raw = gzip.decompress(bytes(wire)) if enc == "z" else bytes(wire)
        except Exception:
            return self._bad_chunk(x, "gzip")
        if len(raw) != raw_len or (zlib.crc32(raw) & 0xffffffff) != crc:
            return self._bad_chunk(x, "crc")
        try:
            mode = "r+b" if os.path.exists(x.temp_path) else "wb"
            with open(x.temp_path, mode) as fh:
                fh.seek(offset)
                fh.write(raw)
                fh.flush()
        except OSError:
            return self._bad_chunk(x, "io")
        x.next_offset += len(raw)
        x.seq = seq
        x.wire_bytes += len(wire)
        x.raw_bytes += len(raw)
        self._save_state(x)
        self._send(x, {"action": "ack", "seq": seq, "next_offset": x.next_offset})
        self._publish(x)
        return True

    def _bad_chunk(self, x, err):
        x.state, x.error = "failed", err
        self._save_state(x)
        self._send(x, {"action": "done", "ok": False, "err": err, "next_offset": x.next_offset})
        self._publish(x, "xfer_done")
        return True

    def _finish_get(self, x):
        if x.state != "receiving":
            return True
        try:
            size = os.path.getsize(x.temp_path) if os.path.isfile(x.temp_path) else -1
            if size != x.size:
                return self._bad_chunk(x, "size_mismatch")
            h = hashlib.sha256()
            with open(x.temp_path, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            if h.hexdigest() != x.sha256:
                return self._bad_chunk(x, "sha_mismatch")
            dst = self._unique_loot_path(x.name)
            os.replace(x.temp_path, dst)
            x.saved_path = dst
            x.name = os.path.basename(dst)
            x.next_offset = x.size
            x.state = "done"
            x.error = ""
            self._send(x, {"action": "done", "ok": True})
            self._publish(x, "xfer_done")
            try:
                if x.state_path and os.path.exists(x.state_path):
                    os.remove(x.state_path)
            except OSError:
                pass
        except OSError as exc:
            return self._bad_chunk(x, "io:%s" % exc)
        return True

    def _run_put(self, x):
        try:
            self._put_open_meta(x)
            offset = self._wait_first_resume(x)
            if offset is None:
                return
            self._put_send_loop(x, offset)
        except Exception as exc:
            x.state, x.error = "failed", str(exc)[:300]
            self._publish(x, "xfer_done")

    def _put_open_meta(self, x):
        x.state = "waiting_resume"
        self._publish(x)
        self._send(x, {"action": "open", "kind": "xfer", "dir": "put", "xfer_id": x.id,
                       "path": x.remote_path, "name": x.name, "chunk_size": x.chunk_size,
                       "enc": x.enc, "rate_kbps": x.rate_kbps, "size": x.size})
        self._send(x, {"action": "meta", "dir": "put", "name": x.name,
                       "path": x.remote_path, "size": x.size, "sha256": x.sha256,
                       "chunk_size": x.chunk_size, "enc": x.enc})

    def _wait_first_resume(self, x):
        retries = 0
        while x.state not in ("cancelled", "failed", "done"):
            kind, data = x.wait_signal(2.0)
            if kind in ("resume", "ack"):
                try:
                    off = int(data.get("next_offset", 0))
                except (TypeError, ValueError):
                    off = 0
                return max(0, min(x.size, off))
            if kind == "done" and not data.get("ok"):
                raise XferError(500, str(data.get("err") or "receiver_failed"))
            retries += 1
            if retries > 60:
                raise XferError(504, "waiting resume timeout")
            if retries % 3 == 0:
                self._send(x, {"action": "meta", "dir": "put", "name": x.name,
                               "path": x.remote_path, "size": x.size, "sha256": x.sha256,
                               "chunk_size": x.chunk_size, "enc": x.enc})
        return None

    def _put_chunk_body(self, x, raw, offset):
        if x.enc == "gzip":
            packed = gzip.compress(raw, compresslevel=6)
            if len(packed) < len(raw):
                enc, wire = "z", packed
            else:
                enc, wire = "r", raw
        else:
            enc, wire = "r", raw
        return {"action": "chunk", "seq": x.seq, "offset": offset, "raw_len": len(raw),
                "enc": enc, "crc32": zlib.crc32(raw) & 0xffffffff, "data": wire}, len(wire)

    def _put_send_loop(self, x, offset):
        x.state = "sending"
        self._publish(x)
        with open(x.local_path, "rb") as fh:
            while x.state not in ("cancelled", "failed", "done") and offset < x.size:
                fh.seek(offset)
                raw = fh.read(x.chunk_size)
                if not raw:
                    raise XferError(500, "local file truncated")
                body, wire_len = self._put_chunk_body(x, raw, offset)
                x.wire_bytes += wire_len
                x.raw_bytes += len(raw)
                started = time.monotonic()
                retries = 0
                advanced = False
                while x.state not in ("cancelled", "failed", "done"):
                    self._send(x, body)
                    kind, data = x.wait_signal(2.0)
                    if kind in ("ack", "resume"):
                        try:
                            nxt = int(data.get("next_offset", offset + len(raw)))
                        except (TypeError, ValueError):
                            nxt = offset + len(raw)
                        if nxt > offset:
                            offset = min(x.size, nxt)
                            x.seq += 1
                            advanced = True
                            break
                        continue
                    if kind == "done":
                        if not data.get("ok"):
                            raise XferError(500, str(data.get("err") or "receiver_failed"))
                        x.state = "done"
                        return
                    retries += 1
                    if retries > 20:
                        raise XferError(504, "chunk ack timeout")
                if not advanced:
                    return
                self._rate_sleep(x, wire_len, started)
                x.next_offset = offset
                self._publish(x)
        self._put_wait_done(x)

    @staticmethod
    def _rate_sleep(x, wire_len, started):
        if x.rate_kbps <= 0:
            return
        need = wire_len * 8.0 / (x.rate_kbps * 1000.0)
        left = need - (time.monotonic() - started)
        if left > 0:
            time.sleep(left)

    def _put_wait_done(self, x):
        retries = 0
        while x.state not in ("cancelled", "failed", "done"):
            self._send(x, {"action": "end"})
            kind, data = x.wait_signal(2.0)
            if kind == "done":
                if data.get("ok"):
                    x.state, x.error = "done", ""
                    x.next_offset = x.size
                    self._publish(x, "xfer_done")
                    return
                if data.get("err") == "offset" and isinstance(data.get("next_offset"), int):
                    x.next_offset = data["next_offset"]
                    raise XferError(500, "receiver_offset")
                raise XferError(500, str(data.get("err") or "receiver_failed"))
            retries += 1
            if retries > 20:
                raise XferError(504, "done timeout")

    def handle_stream(self, sess, body):
        action = str(body.get("action") or "")
        if action not in ACTIONS:
            return False
        xid = str(body.get("xfer_id") or body.get("stream") or "")
        x = self.get(xid)
        if x is None or x.sess.id != sess.id:
            return False
        if action == "cancel":
            x.state = "cancelled"
            x.notify("cancel")
            if x.dir == "get":
                self._cleanup_receive(x, remove_temp=True)
            self._publish(x, "xfer_done")
            return True
        if x.dir == "get":
            return self._handle_get(x, action, body)
        if action == "done":
            x.notify("done", ok=bool(body.get("ok")),
                     err=str(body.get("err") or ""), next_offset=body.get("next_offset"))
        elif action in ("ack", "resume"):
            x.notify(action, next_offset=body.get("next_offset"))
        return True

    def on_session_ready(self, sess):
        with self._lock:
            xs = [x for x in self._xfers.values() if x.sess.id == sess.id]
        for x in xs:
            if x.state in ("done", "failed", "cancelled"):
                continue
            if x.dir == "get" and x.meta_received:
                self._send(x, {"action": "resume", "next_offset": x.next_offset})
            elif x.state == "opening":
                body = {"action": "open", "kind": "xfer", "dir": x.dir, "xfer_id": x.id,
                        "path": x.remote_path, "name": x.name, "chunk_size": x.chunk_size,
                        "enc": x.enc, "rate_kbps": x.rate_kbps, "size": x.size}
                self._send(x, body)
