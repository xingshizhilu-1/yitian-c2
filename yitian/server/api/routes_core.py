# -*- coding: utf-8 -*-
"""基础路由：ping / sessions / packs / pivot（SOCKS 目标会话）。"""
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


class CoreRoutesMixin:
    def _route_core(self, h, method, path, qs):
        srv = self.server

        if path == "/api/ping":
            return h._send(200, {"ok": True, "ts": now_ms(), "server": self.cfg.server_name})

        if path == "/api/sessions":
            return h._send(200, {"sessions": [_jsonable(s.info()) for s in srv.registry.all()]})

        if path.startswith("/api/sessions/"):
            sid = path.split("/")[3]
            sess = srv.registry.get(sid)
            if not sess:
                raise KeyError("会话不存在")
            if method == "DELETE":
                srv.registry.remove(sid, "operator kill")
                srv.store.mark_dead(sid)
                return h._send(200, {"ok": True})
            return h._send(200, _jsonable(sess.info()))

        if path == "/api/packs":
            from .. import plugins
            return h._send(200, {"packs": [
                {"name": n, "desc": d, "cmds": c, "size": s}
                for n, d, c, s in plugins.listing()]})

        # ---- 跳板（SOCKS5）目标会话 ----
        # 不指定时 SocksServer 会退化成「取第一个 TCP 会话」，多会话并存时
        # 会走到错误的机器上。这两个端点让操作员显式钉住出口会话。
        if path == "/api/pivot" and method == "POST":
            body = h._body()
            sid = (body.get("session") or "").strip()
            if not sid:
                self.cfg.set("_socks_target", "")
                return h._send(200, {"ok": True, "target": "",
                                     "note": "已清除，回退到「第一个存活 TCP 会话」"})
            sess = srv.registry.get(sid)
            if not sess:
                raise KeyError("会话不存在: " + sid)
            if not sess.alive:
                raise ValueError("会话已离线: " + sid)
            if sess.transport != "tcp":
                raise ValueError("该会话是 %s 传输，SOCKS 流需要 tcp 长连接" % sess.transport)
            self.cfg.set("_socks_target", sid)
            return h._send(200, {"ok": True, "target": sid})

        if path == "/api/pivot":
            cur = self.cfg.get("_socks_target") or ""
            live = [s.info() for s in srv.registry.all() if s.alive]
            return h._send(200, {"target": cur,
                                 "port": self.cfg.get("_socks_port") or 0,
                                 "bind": self.cfg.get("_socks_bind") or "127.0.0.1",
                                 "user": self.cfg.get("_socks_user") or "",
                                 "pass": self.cfg.get("_socks_pass") or "",
                                 "live": _jsonable(live)})

        if path == "/api/pivot/test" and method == "POST":
            # 真跑一次 SOCKS5 握手 + CONNECT，验证「本机 -> 植入体 -> 目标内网」
            # 这条链路是通的。不实际建这条流，只回「配置看起来没问题」是骗人的：
            # 流开不起来的原因有十几种（会话半死、植入体连不上、目标端口不通），
            # 只有握手拿到 REP=0 才算真的能用。
            body = h._body()
            sid = (body.get("session") or "").strip() or (self.cfg.get("_socks_target") or "")
            port = _int(body.get("port"), 445, 1, 65535)
            host = (body.get("host") or "").strip()
            sport = self.cfg.get("_socks_port") or 0
            if not sport:
                return h._send(200, {"ok": False,
                                     "detail": "服务端启动时没开 SOCKS 端口，用 --socks 1080 重启"})
            # 会话兜底必须和 SocksServer._handle 一致：指定了 session 就用它，
            # 没指定或指定的已不在线就自动挑第一个 alive 的 tcp 会话。
            # 早期这里直接 registry.get("") 得 None 就报「没有可用的 TCP 会话」，
            # 而真实链路能跑通，于是出现测试说不可用、实际却能用。
            sess = srv.registry.get(sid) if sid else None
            if sess is None or not sess.alive or sess.transport != "tcp":
                live = [s for s in srv.registry.all()
                        if s.alive and s.transport == "tcp"]
                if not live:
                    return h._send(200, {"ok": False,
                                         "detail": "没有可用的 TCP 会话（HTTP/DNS 会话不支持跳板）"})
                sess = live[0]
            if not host:
                # 默认测「目标机自己的回环」而不是它的公网出口 IP。
                #
                # 不能用 sess.ip：目标机从内网连自己的公网出口 IP 会被
                # hairpin NAT 挡住，运营商普遍不启用，结果链路明明通、
                # 测试永远报 timed out。连 127.0.0.1:445 才是对 SOCKS 全链
                # 是否可用的正确探针，它由植入体在本机发起，不经过 NAT。
                host = "127.0.0.1"
            try:
                c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                c.settimeout(12)
                c.connect(("127.0.0.1", int(sport)))
                # 认证协商必须和 SocksServer._handle 对称。服务端配了账号密码
                # （--socks-bind 0.0.0.0 时强制启用）后，只提供 0x00 的客户端
                # 会拿到 0x05 0xFF 被拒，测试永远报「SOCKS 服务端拒绝握手」。
                s_user = self.cfg.get("_socks_user") or ""
                s_pass = self.cfg.get("_socks_pass") or ""
                if s_user and s_pass:
                    c.sendall(b"\x05\x01\x02")
                    if c.recv(2) != b"\x05\x02":
                        c.close()
                        return h._send(200, {"ok": False,
                                             "detail": "SOCKS 服务端没选用户名密码认证"})
                    ub, pb = s_user.encode(), s_pass.encode()
                    c.sendall(b"\x01" + bytes([len(ub)]) + ub
                              + bytes([len(pb)]) + pb)
                    if c.recv(2) != b"\x01\x00":
                        c.close()
                        return h._send(200, {"ok": False,
                                             "detail": "SOCKS 认证失败（账号密码与服务端不一致）"})
                else:
                    c.sendall(b"\x05\x01\x00")
                    if c.recv(2) != b"\x05\x00":
                        c.close()
                        return h._send(200, {"ok": False,
                                             "detail": "SOCKS 服务端拒绝握手"})
                try:
                    hb = socket.inet_aton(host)
                    req = b"\x05\x01\x00\x01" + hb
                except OSError:
                    nb = host.encode("latin-1")[:255]
                    req = b"\x05\x01\x00\x03" + bytes([len(nb)]) + nb
                req += struct.pack(">H", port)
                c.sendall(req)
                rep = c.recv(10)
                c.close()
                if len(rep) < 2:
                    return h._send(200, {"ok": False, "detail": "SOCKS 应答被截断"})
                code = rep[1]
                names = {0: "成功", 1: "一般故障", 2: "规则禁止", 3: "网络不可达",
                         4: "主机不可达", 5: "连接被拒绝", 6: "TTL 过期",
                         7: "不支持的命令", 8: "不支持的地址类型"}
                ok = (code == 0)
                return h._send(200, {
                    "ok": ok,
                    "detail": "%s:%d -> %s" % (host, port, names.get(code, "REP=%d" % code)),
                })
            except Exception as ex:
                return h._send(200, {"ok": False, "detail": "异常: %s" % ex})
