# -*- coding: utf-8 -*-
"""F5 传输状态对象与异常（从 xfer.py 拆出，保持大文件门禁）。"""
import threading
import time


class XferError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.msg = message


class Xfer:
    def __init__(self, xid, sess, direction, remote_path, name, enc, chunk_size, rate_kbps):
        self.id = xid
        self.sess = sess
        self.dir = direction
        self.remote_path = remote_path
        self.name = name
        self.enc = enc
        self.chunk_size = chunk_size
        self.rate_kbps = rate_kbps
        self.size = 0
        self.sha256 = ""
        self.next_offset = 0
        self.state = "opening"
        self.error = ""
        self.saved_path = ""
        self.local_path = ""
        self.temp_path = ""
        self.state_path = ""
        self.created = time.time()
        self.updated = self.created
        self.meta_received = False
        self.wire_bytes = 0
        self.raw_bytes = 0
        self.cv = threading.Condition()
        self.sig_kind = None
        self.sig_data = {}
        self.seq = 0

    def notify(self, kind, **data):
        with self.cv:
            self.sig_kind = kind
            self.sig_data = dict(data)
            self.cv.notify_all()

    def wait_signal(self, timeout=2.0):
        with self.cv:
            if self.sig_kind is None and self.state not in ("done", "failed", "cancelled"):
                self.cv.wait(timeout)
            if self.sig_kind is None:
                return None, {}
            k, d = self.sig_kind, self.sig_data
            self.sig_kind, self.sig_data = None, {}
            return k, d

    def info(self):
        return {
            "xfer_id": self.id, "session_id": self.sess.id, "dir": self.dir,
            "name": self.name, "remote_path": self.remote_path,
            "local_path": self.local_path, "saved_path": self.saved_path,
            "size": self.size, "sha256": self.sha256, "offset": self.next_offset,
            "state": self.state, "error": self.error, "chunk_size": self.chunk_size,
            "enc": self.enc, "rate_kbps": self.rate_kbps,
            "wire_bytes": self.wire_bytes, "raw_bytes": self.raw_bytes,
            "created": self.created, "updated": self.updated,
        }
