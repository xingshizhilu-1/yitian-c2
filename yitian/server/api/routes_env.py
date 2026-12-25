# -*- coding: utf-8 -*-
"""环境路由：/api/stats /api/env。"""
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import struct
import threading
import time
import urllib.parse
import zipfile

from ...common import codec
from ...common.protocol import MSG_STREAM, envelope, now_ms
from .common import (BodyError, SERVER_DIR, _classify_payload, _confine,
                     _ct_eq, _int, _jsonable, _local_ips, _payload_sizes,
                     _tag8, _txt, _v2_caps_for, _v2_command_groups, _v2_commands)


class EnvRoutesMixin:
    def _route_env(self, h, method, path, qs):
        srv = self.server

        if path == "/api/stats":
            sessions = srv.registry.all()
            return h._send(200, {
                "sessions": len(sessions),
                "alive": sum(1 for s in sessions if s.alive),
                "builds": len(srv.store.list_builds()),
                "tasks": srv.store.count_tasks(),
                "ts": now_ms(),
            })

        if path == "/api/env":
            # 控制台「回连地址」的数据源。
            # 操作员通常不知道自己的局域网 IP 是什么，让人手填是最蠢的设计。
            # 这里把本机所有可用 IPv4 列出来，前端做候选；同时给出配置里的
            # 默认回连域名，前端只在输入框为空时才填它，不覆盖手填内容。
            #
            # ports 必须把服务端实际在监听的传输端口一起给出。硬编码 8443
            # 而部署脚本把 TCP 改到 18443 时，生成的载荷全在连空端口，
            # 表现是双击运行了但永远不上线。前端现在直接读 default_port。
            return h._send(200, {
                "ips": _local_ips(),
                "host": socket.gethostname(),
                "default_host": srv.cfg.get("default_payload_host") or "",
                "default_port": srv.cfg.tcp_port,
                "ports": {"tcp": srv.cfg.tcp_port,
                          "http": srv.cfg.http_port,
                          "api": srv.cfg.api_port},
                # 各形态载荷的真实体积（字节）。构建成功时由 common.sizes
                # 写盘，这里原样给出去，前端自己换算成 KB/MB。
                # 以前这些数字是手写死在页面上的，载荷一变大就变成假话，
                # 而且改的人永远记不住。现在构建过什么就显示什么。
                "sizes": _payload_sizes(srv),
            })
