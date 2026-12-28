# -*- coding: utf-8 -*-
"""F5 分块传输（Python 植入体）：get 发送本地文件 / put 接收远端文件。"""
import gzip
import hashlib
import json
import os
import threading
import time
import zlib

from ..common.protocol import MSG_STREAM, envelope
from .transports import TcpTransport

ACTIONS = ("meta", "chunk", "ack", "end", "done", "resume", "cancel")


class XferTask:
    def __init__(self, manager, xid, body):
        self.manager = manager
        self.agent = manager.agent
        self.xid = xid
        self.dir = str(body.get("dir") or "get")
        self.path = str(body.get("path") or "")
        self.name = str(body.get("name") or os.path.basename(self.path.replace("\\", "/")))
        self.chunk_size = self._clamp(body.get("chunk_size"), 65536, 4096, 1048576)
        self.enc = "gzip" if str(body.get("enc") or "gzip").lower() in ("gzip", "zlib") else "raw"
        self.rate_kbps = max(0, int(body.get("rate_kbps") or 0))
        self.size = int(body.get("size") or 0)
        self.sha256 = ""
        self.next_offset = 0
        self.seq = 0
        self.state = "opening"
        self.error = ""
        self.temp_path = ""
        self.state_path = ""
        self.fh = None
        self.cv = threading.Condition()
        self.sig_kind = None
        self.sig_data = {}

    @staticmethod
    def _clamp(v, default, lo, hi):
        try:
            return max(lo, min(hi, int(v)))
        except (TypeError, ValueError):
            return default

    def notify(self, kind, **data):
        with self.cv:
            self.sig_kind = kind
            self.sig_data = dict(data)
            self.cv.notify_all()

    def _fail(self, msg):
        self.state, self.error = "failed", str(msg)[:300]
        self.manager.remove(self.xid, self)

    def wait_signal(self, timeout=2.0):
        with self.cv:
            if self.sig_kind is None and self.state not in ("done", "failed", "cancelled"):
                self.cv.wait(timeout)
            if self.sig_kind is None:
                return None, {}
            k, d = self.sig_kind, self.sig_data
            self.sig_kind, self.sig_data = None, {}
            return k, d

    def _send(self, body):
        body = dict(body)
        body["stream"] = self.xid
        body["xfer_id"] = self.xid
        try:
            tr = self.agent.transport
            env = envelope(MSG_STREAM, body)
            if isinstance(tr, TcpTransport):
                tr.send_frame(env)
            else:
                tr.roundtrip(env)
            return True
        except Exception:
            return False

    # ------------------------------------------------------------ get 发送 --
    def start_get(self):
        threading.Thread(target=self._run_get, name="yj-xfer-send", daemon=True).start()

    def _run_get(self):
        try:
            st = os.stat(self.path)
            self.size = st.st_size
            h = hashlib.sha256()
            with open(self.path, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            self.sha256 = h.hexdigest()
            self.state = "waiting_resume"
            self._send({"action": "meta", "dir": "get", "name": self.name, "path": self.path,
                        "size": self.size, "sha256": self.sha256,
                        "chunk_size": self.chunk_size, "enc": self.enc})
            offset = self._wait_first_resume()
            if offset is None:
                return
            self._send_chunks(offset)
        except Exception as exc:
            self.state, self.error = "failed", str(exc)[:200]
            self._send({"action": "done", "ok": False, "err": self.error})
            self.manager.remove(self.xid, self)

    def _wait_first_resume(self):
        retries = 0
        while self.state not in ("cancelled", "failed", "done"):
            kind, data = self.wait_signal(2.0)
            if kind in ("resume", "ack"):
                try:
                    return max(0, min(self.size, int(data.get("next_offset", 0))))
                except (TypeError, ValueError):
                    return 0
            if kind == "done" and not data.get("ok"):
                self.state, self.error = "failed", str(data.get("err") or "receiver_failed")
                return None
            retries += 1
            if retries > 45:
                self._fail("waiting resume timeout")
                return None
            if retries % 3 == 0:
                self._send({"action": "meta", "dir": "get", "name": self.name, "path": self.path,
                            "size": self.size, "sha256": self.sha256,
                            "chunk_size": self.chunk_size, "enc": self.enc})
        return None

    def _make_chunk(self, raw, offset):
        if self.enc == "gzip":
            packed = gzip.compress(raw, compresslevel=6)
            if len(packed) < len(raw):
                enc, wire = "z", packed
            else:
                enc, wire = "r", raw
        else:
            enc, wire = "r", raw
        body = {"action": "chunk", "seq": self.seq, "offset": offset, "raw_len": len(raw),
                "enc": enc, "crc32": zlib.crc32(raw) & 0xffffffff, "data": wire}
        return body, len(wire)

    def _send_chunks(self, offset):
        self.state = "sending"
        with open(self.path, "rb") as fh:
            while self.state not in ("cancelled", "failed", "done") and offset < self.size:
                fh.seek(offset)
                raw = fh.read(self.chunk_size)
                if not raw:
                    raise RuntimeError("source truncated")
                body, wire_len = self._make_chunk(raw, offset)
                started = time.monotonic()
                retries = 0
                advanced = False
                while self.state not in ("cancelled", "failed", "done"):
                    self._send(body)
                    kind, data = self.wait_signal(2.0)
                    if kind in ("ack", "resume"):
                        try:
                            nxt = int(data.get("next_offset", offset + len(raw)))
                        except (TypeError, ValueError):
                            nxt = offset + len(raw)
                        if nxt > offset:
                            offset = min(self.size, nxt)
                            self.next_offset = offset
                            self.seq += 1
                            advanced = True
                            break
                        continue
                    if kind == "done":
                        if not data.get("ok"):
                            self.state, self.error = "failed", str(data.get("err") or "receiver_failed")
                            return
                        self.state = "done"
                        return
                    retries += 1
                    if retries > 20:
                        self._fail("chunk ack timeout")
                        return
                if not advanced:
                    return
                self._rate_sleep(wire_len, started)
        self._wait_done()

    def _rate_sleep(self, wire_len, started):
        if self.rate_kbps <= 0:
            return
        need = wire_len * 8.0 / (self.rate_kbps * 1000.0)
        left = need - (time.monotonic() - started)
        if left > 0:
            time.sleep(left)

    def _wait_done(self):
        retries = 0
        while self.state not in ("cancelled", "failed", "done"):
            self._send({"action": "end"})
            kind, data = self.wait_signal(2.0)
            if kind == "done":
                if data.get("ok"):
                    self.state = "done"
                    return
                self.state, self.error = "failed", str(data.get("err") or "receiver_failed")
                return
            retries += 1
            if retries > 20:
                self._fail("done timeout")
                return

    # ------------------------------------------------------------ put 接收 --
    def _on_put_meta(self, body):
        if self.fh is not None:
            return
        try:
            self.size = max(0, int(body.get("size", 0)))
            self.chunk_size = self._clamp(body.get("chunk_size"), self.chunk_size, 4096, 1048576)
        except (TypeError, ValueError):
            self._put_fail("bad_meta")
            return
        self.sha256 = str(body.get("sha256") or "").lower()
        if len(self.sha256) != 64:
            self._put_fail("bad_meta")
            return
        self.name = str(body.get("name") or self.name)
        self.temp_path = self.path + ".yjpart." + self.xid
        self.state_path = self.temp_path + ".json"
        try:
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            self.fh = open(self.temp_path, "a+b")
            self.fh.seek(0, os.SEEK_END)
            existing = self.fh.tell()
            if existing > self.size:
                self.fh.seek(0)
                self.fh.truncate(0)
                existing = 0
            self.fh.seek(0, os.SEEK_END)
            self.next_offset = existing
        except OSError as exc:
            self._put_fail("io:%s" % exc)
            return
        self.state = "receiving"
        self._save_state()
        self._send({"action": "resume", "next_offset": self.next_offset})

    def _save_state(self):
        if not self.state_path:
            return
        try:
            with open(self.state_path, "w", encoding="utf-8") as fh:
                json.dump({"xfer_id": self.xid, "next_offset": self.next_offset,
                           "size": self.size, "sha256": self.sha256}, fh)
        except OSError:
            pass

    def _put_fail(self, err):
        self.state, self.error = "failed", str(err)[:300]
        self._send({"action": "done", "ok": False, "err": self.error,
                    "next_offset": self.next_offset})
        self.manager.remove(self.xid, self)
        self._close_fh(keep=False)

    def _close_fh(self, keep=False):
        if self.fh is not None:
            try:
                self.fh.close()
            except OSError:
                pass
            self.fh = None
        if not keep:
            for p in (self.temp_path, self.state_path):
                try:
                    if p and os.path.exists(p):
                        os.remove(p)
                except OSError:
                    pass

    def _on_put_chunk(self, body):
        if self.state != "receiving" or self.fh is None:
            return
        try:
            offset, seq, raw_len = int(body.get("offset", -1)), int(body.get("seq", 0)), int(body.get("raw_len", -1))
            crc = int(body.get("crc32", -1)) & 0xffffffff
            enc = str(body.get("enc") or "r")
            wire = body.get("data", b"")
        except (TypeError, ValueError):
            self._put_fail("bad_chunk")
            return
        if offset < self.next_offset:
            self._send({"action": "ack", "seq": seq, "next_offset": self.next_offset})
            return
        if offset != self.next_offset or enc not in ("r", "z") or not isinstance(wire, (bytes, bytearray)):
            self._put_fail("offset")
            return
        try:
            raw = gzip.decompress(bytes(wire)) if enc == "z" else bytes(wire)
        except Exception:
            self._put_fail("gzip")
            return
        if len(raw) != raw_len or (zlib.crc32(raw) & 0xffffffff) != crc:
            self._put_fail("crc")
            return
        try:
            self.fh.seek(offset)
            self.fh.write(raw)
            self.fh.flush()
        except OSError:
            self._put_fail("io")
            return
        self.next_offset += len(raw)
        self._save_state()
        self._send({"action": "ack", "seq": seq, "next_offset": self.next_offset})

    def _finish_put(self):
        if self.state != "receiving":
            return
        try:
            self.fh.flush()
            self.fh.close()
            self.fh = None
            size = os.path.getsize(self.temp_path)
            h = hashlib.sha256()
            with open(self.temp_path, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            if size != self.size:
                self._put_fail("size_mismatch")
                return
            if h.hexdigest() != self.sha256:
                self._put_fail("sha_mismatch")
                return
            if os.path.exists(self.path):
                os.remove(self.path)
            os.replace(self.temp_path, self.path)
            self.state = "done"
            if self.state_path and os.path.exists(self.state_path):
                try:
                    os.remove(self.state_path)
                except OSError:
                    pass
            self._send({"action": "done", "ok": True})
            self.manager.remove(self.xid, self)
        except OSError as exc:
            self._put_fail("io:%s" % exc)

    def cancel(self):
        self.state = "cancelled"
        self.notify("cancel")
        if self.dir == "put":
            self._close_fh(keep=False)
        self.manager.remove(self.xid, self)

    def handle(self, body):
        action = body.get("action")
        if action == "cancel":
            self.cancel()
        elif self.dir == "put":
            if action == "meta":
                self._on_put_meta(body)
            elif action == "chunk":
                self._on_put_chunk(body)
            elif action == "end":
                self._finish_put()
            elif action == "done" and not body.get("ok"):
                self.state, self.error = "failed", str(body.get("err") or "sender_failed")
                self._close_fh(keep=False)
                self.manager.remove(self.xid, self)
        else:
            if action in ("ack", "resume"):
                self.notify(action, next_offset=body.get("next_offset"))
            elif action == "done":
                self.notify("done", ok=bool(body.get("ok")), err=body.get("err"))


class XferManager:
    def __init__(self, agent):
        self.agent = agent
        self._tasks = {}
        self._lock = threading.Lock()

    def open(self, sid, body):
        t = XferTask(self, sid, body)
        with self._lock:
            self._tasks[sid] = t
        if t.dir == "get":
            t.start_get()

    def remove(self, sid, task):
        with self._lock:
            if self._tasks.get(sid) is task:
                self._tasks.pop(sid, None)

    def handle(self, sid, body):
        with self._lock:
            t = self._tasks.get(sid)
        if t is None:
            return False
        t.handle(body)
        return True

    def on_connected(self):
        with self._lock:
            tasks = list(self._tasks.values())
        for t in tasks:
            if t.dir == "put" and t.state == "receiving":
                t._send({"action": "resume", "next_offset": t.next_offset})
