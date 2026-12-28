#!/usr/bin/env python3
"""团队服务器命令行入口。

用法:
    python -m yitian.server.cli serve
    python -m yitian.server.cli serve --tcp 8443 --http 8080 --api 5000 --dns 53 --socks 1080
    python -m yitian.server.cli gen --host 1.2.3.4 --port 8443 --transport tcp
    python -m yitian.server.cli sessions
    python -m yitian.server.cli task <session> shell whoami
    python -m yitian.server.cli result <task_id>
    python -m yitian.server.cli watch
    python -m yitian.server.cli console

设计说明：除 serve 外，所有子命令都走 REST API 而不是直接读 SQLite。
早期版本直接打开数据库，导致「服务端已在运行时的下发任务只写库、
不进入内存会话队列」，命令永远不执行。改为 API 调用后语义正确。
"""

import argparse
import asyncio
import base64
import json
import os
import shutil
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from ..common.config import Config, ConfigError, validate_config
from ..common.purecrypto import CRYPTO_BACKEND
from .api import OperatorAPI, SocksServer
from .core import TeamServer
from .listeners import DnsListener, HttpListener, TcpListener, make_ssl_ctx


# ------------------------------------------------------------------ API 客户端 --
class ApiClient:
    def __init__(self, cfg):
        self.base = "http://%s:%d" % (
            "127.0.0.1" if cfg.api_host in ("0.0.0.0", "") else cfg.api_host,
            cfg.api_port)
        self.token = os.environ.get("YITIAN_API_TOKEN") or cfg.api_token

    def call(self, path, method="GET", body=None, timeout=15):
        data = None
        headers = {"Authorization": "Bearer " + self.token}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, data=data,
                                   headers=headers, method=method)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                msg = json.loads(raw).get("error", raw)
            except Exception:
                msg = raw
            raise SystemExit("[!] %s -> %s" % (e.code, msg))
        except urllib.error.URLError as e:
            raise SystemExit("[!] 无法连接 %s (%s)\n    先运行: python -m yitian.server.cli serve"
                             % (self.base, e.reason))

    def download(self, path, dest, timeout=60):
        """下载 API 返回的二进制（例如 /api/loot/<name>）到本机路径。"""
        req = urllib.request.Request(self.base + path,
                                     headers={"Authorization": "Bearer " + self.token})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                parent = os.path.dirname(os.path.abspath(dest))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(dest, "wb") as fh:
                    shutil.copyfileobj(resp, fh, 1024 * 1024)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            raise SystemExit("[!] download %s -> %s: %s" % (path, e.code, raw))


# ---------------------------------------------------------------------- serve --
def _mask_secret(value):
    """日志脱敏：只留首尾各 2 位，长度不足 10 时全部打码。"""
    s = str(value or "")
    if len(s) < 10:
        return "*" * len(s)
    return s[:2] + "***" + s[-2:]
