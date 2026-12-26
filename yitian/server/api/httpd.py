# -*- coding: utf-8 -*-
"""有界并发的 ThreadingHTTPServer。"""
import os
import threading
from http.server import ThreadingHTTPServer

from .. import logs as yj_logs


class _ExclusiveHTTPServer(ThreadingHTTPServer):
    """HTTP 服务的端口复用策略。

    两个平台语义完全不同，必须分开处理：

    * Windows：SO_REUSEADDR 会让两个进程同时绑上同一端口，连接被
      随机分给其中一个，控制台就会随机登到另一个实例上。所以必须关掉。
    * Linux：SO_REUSEADDR 只允许绑到 TIME_WAIT 状态的端口，不允许
      两个进程同时 listen（那要 SO_REUSEPORT，这里没开）。关掉它的唯一
      后果是：服务被 kill / systemd 重启 / 改完代码重启时，只要旧连接
      还在 TIME_WAIT（60 秒），bind 就报 EADDRINUSE 起不来，部署到
      服务器后会表现成「重启就挂，等一分钟又能起来」，非常难查。

    所以：Windows 关，其它平台开。
    """

    allow_reuse_address = (os.name != "nt")
    daemon_threads = True
    # 每连接一线程的模型必须有上限：慢连接 / 连接洪水不该把线程数打到无限。
    # 超限时直接关掉新连接（不排队、不起线程），控制台正常请求远低于这个数。
    request_cap = 256

    def __init__(self, *args, **kwargs):
        self._req_slots = threading.BoundedSemaphore(self.request_cap)
        ThreadingHTTPServer.__init__(self, *args, **kwargs)

    def process_request(self, request, client_address):
        if not self._req_slots.acquire(blocking=False):
            yj_logs.get_logger("yitian.httpd").warning(
                "HTTP 并发已满，拒绝新连接（cap=%d）" % self.request_cap,
                extra={"event_type": "conn.rejected", "component": "httpd",
                       "cap": self.request_cap})
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            ThreadingHTTPServer.process_request(self, request, client_address)
        except Exception:
            self._req_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            ThreadingHTTPServer.process_request_thread(self, request, client_address)
        finally:
            self._req_slots.release()
