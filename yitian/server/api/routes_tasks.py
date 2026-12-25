# -*- coding: utf-8 -*-
"""任务路由：extend / task / task/<id> / tasks / events。"""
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


class TaskRoutesMixin:
    def _route_tasks(self, h, method, path, qs):
        srv = self.server

        if path == "/api/extend" and method == "POST":
            body = h._body()
            sid = body.get("session")
            name = (body.get("pack") or "").strip().lower()
            if not sid or not name:
                return h._send(400, {"error": "缺少 session / pack"})
            from .. import plugins
            got = plugins.packed(name)
            if not got:
                return h._send(400, {"error": "未知能力包: %s" % name,
                                     "available": plugins.names()})
            pname, comp, raw_len = got
            tid = srv.task(sid, "extend", {
                "action": "load",
                "name": pname,
                "src": comp,
            })
            return h._send(200, {"task_id": tid, "pack": pname,
                                 "raw_size": raw_len, "compressed": len(comp)})

        if path == "/api/task" and method == "POST":
            body = h._body()
            sid = body.get("session")
            cmd = body.get("cmd")
            if not sid or not cmd:
                return h._send(400, {"error": "缺少 session / cmd"})
            args = body.get("args") or {}
            # 二进制参数走 base64 通道
            #   JSON 无法直接承载 bytes，upload 这类命令需要把文件内容
            #   塞进 args。调用方传 data_b64（base64 字符串），这里还原成
            #   bytes 再进队列，植入体侧收到的就是真正的 byte[]。
            if isinstance(args, dict) and "data_b64" in args:
                try:
                    args = dict(args)
                    args["data"] = base64.b64decode(args.pop("data_b64"))
                except Exception as exc:
                    return h._send(400, {"error": "data_b64 解码失败: %s" % exc})
            tid = srv.task(sid, cmd, args)
            return h._send(200, {"task_id": tid})

        if path.startswith("/api/task/"):
            # 裸 int() 会让 GET /api/task/abc 一路冒到 dispatch 变成 500
            # 「ValueError: invalid literal for int()」，而真实原因是路径
            # 写错了。用 _int 兜成 0，下面 get_task(0) 找不到就直接 404。
            tid = _int(path.rsplit("/", 1)[-1], 0)
            t = srv.store.get_task(tid)
            if not t:
                raise KeyError("任务不存在")
            # 二进制安全通道
            #   默认把 output 按文本解码，方便浏览器 / curl 直接看 shell 回显。
            #   但 download / grab 的正文是任意二进制，走 _txt() 会被 UTF-8
            #   解码器替换非法字节，体积膨胀且数据不可逆。
            #   带 ?b64=1 时改走 base64，由调用方自己解码。
            want_b64 = (qs.get("b64") or ["0"])[0] in ("1", "true", "yes")
            if want_b64:
                raw = t.get("output") or b""
                if isinstance(raw, str):
                    raw = raw.encode("utf-8", "surrogatepass")
                t["output"] = base64.b64encode(bytes(raw)).decode()
                t["output_b64"] = True
            elif t.get("output"):
                t["output"] = _txt(t["output"])
            if isinstance(t.get("args"), (bytes, bytearray, memoryview)):
                try:
                    t["args"] = codec.unpack(bytes(t["args"]))
                except Exception:
                    t["args"] = {}
            return h._send(200, _jsonable(t))

        if path == "/api/tasks":
            sid = (qs.get("session") or [None])[0]
            # limit 夹在 1..1000。前端只传 session，但 curl / 脚本会带 limit；
            # 早期没有上限，?limit=99999999 会把整张表连同 output 全读进内存。
            lim = _int((qs.get("limit") or ["200"])[0], 200, 1, 1000)
            # 默认不带 output（表格用不到，带上会让单次响应膨胀到几十 MB）。
            # 需要正文时走 /api/task/<id>。
            with_out = (qs.get("output") or ["0"])[0] in ("1", "true", "yes")
            rows = srv.store.list_tasks(sid, limit=lim, with_output=with_out)
            return h._send(200, {"tasks": [_jsonable(t) for t in rows]})

        if path == "/api/events":
            # 同上：?since=abc 不该是 500。_int 失败时回落到 0（从头推）。
            eid = _int((qs.get("since") or ["0"])[0], 0, 0)
            return h._send(200, {"events": srv.store.events_since(eid)})
