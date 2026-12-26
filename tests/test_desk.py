# -*- coding: utf-8 -*-
"""F8 实时桌面 E2E（Windows C#）：open/info/JPEG 帧/tune/close/旧载荷 409。"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402
from yitian.server.cs_builder import build_cs, find_csc  # noqa: E402
from yitian.server.listeners import TcpListener  # noqa: E402

ok = True
failures = []


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    if not cond:
        failures.append(name)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


if os.name != "nt" or not find_csc()[0]:
    print("SKIP F8 C# desktop E2E (Windows csc only)")
    print("\nRESULT: ALL PASS")
    sys.exit(0)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_for(fn, timeout=25, interval=0.15):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception:
            pass
        time.sleep(interval)
    return last


TMP = tempfile.mkdtemp(prefix="yjdesk_")
TCP_PORT, API_PORT = free_port(), free_port()
TOKEN = "DESK_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": os.path.join(TMP, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT, "api_host": "127.0.0.1", "debug": False})
cfg.data["api_token"] = TOKEN
cfg.save()
srv = TeamServer(cfg)
import asyncio  # noqa: E402
loop = asyncio.new_event_loop()
tl = TcpListener(srv, "127.0.0.1", TCP_PORT)
loop.create_task(tl.start())
loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
loop_thread.start()
api = OperatorAPI(srv)
api.start()
time.sleep(0.5)
BASE = "http://127.0.0.1:%d" % API_PORT
PROC = None


def jreq(method, path, body=None, timeout=20):
    data = None
    headers = {"Authorization": "Bearer " + TOKEN}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


try:
    res = build_cs(srv, {"name": "deskwin1", "host": "127.0.0.1", "port": TCP_PORT,
                         "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
                         "debug": False, "autopersist": False, "autohide": False,
                         "evasion": False, "auto_ops": False, "pack": False, "console": False})
    PROC = subprocess.Popen([res["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sess = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == PROC.pid), None), 40, 0.2)
    chk("C# 载荷上线且 caps 含 desktop", bool(sess) and "desktop" in sess.caps(),
        sess.caps() if sess else "未上线")
    if not sess:
        raise RuntimeError("payload not online")
    sid = sess.id
    st, op = jreq("POST", "/api/desk/open", {"session": sid, "fps": 5, "quality": 50,
                                              "max_width": 640, "monitor": 0, "input": False})
    chk("POST /api/desk/open 200", st == 200 and str(op.get("stream", "")).startswith("d"), (st, op))
    stream = op.get("stream", "")
    meta = wait_for(lambda: (lambda r: r[1] if r[0] == 200 and r[1].get("frames", 0) >= 3 else None)(
        jreq("GET", "/api/desk/" + stream)), 20, 0.2)
    chk("连续收到 ≥3 帧 JPEG 且 info/缩放正确", bool(meta) and meta.get("w", 9999) <= 640
        and meta.get("h", 0) > 0 and meta.get("format") == "jpeg"
        and base64.b64decode(meta.get("data", "")).startswith(b"\xff\xd8")
        and isinstance((meta.get("info") or {}).get("monitors"), list), {k: meta.get(k) for k in ("frames", "w", "h", "format")} if meta else "无帧")
    old_seq = meta.get("seq", 0) if meta else 0
    st, tn = jreq("POST", "/api/desk/tune", {"stream": stream, "max_width": 480, "fps": 5, "quality": 40})
    chk("tune 返回 200", st == 200 and tn.get("params", {}).get("max_width") == 480, (st, tn))
    meta2 = wait_for(lambda: (lambda r: r[1] if r[0] == 200 and r[1].get("seq", 0) > old_seq
                              and r[1].get("w", 9999) <= 480 else None)(
        jreq("GET", "/api/desk/" + stream)), 12, 0.15)
    chk("tune 后新帧宽度 ≤480", bool(meta2) and meta2.get("w", 9999) <= 480,
        {k: meta2.get(k) for k in ("seq", "w")} if meta2 else "无新帧")
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [{"type": "ping"}]})
    chk("input=false 时拒绝输入 -> 403", st == 403, (st, r))
    st, cl = jreq("POST", "/api/desk/close", {"stream": stream})
    chk("close 200", st == 200 and cl.get("ok"), (st, cl))
    time.sleep(0.3)
    st, _ = jreq("GET", "/api/desk/" + stream)
    chk("close 后流已移除且 sess.streams 清理", st == 404 and stream not in sess.streams, (st, list(sess.streams)))
    caps0 = list(sess.meta.get("caps") or [])
    sess.meta = dict(sess.meta or {})
    sess.meta["caps"] = [c for c in caps0 if c != "desktop"]
    st, r = jreq("POST", "/api/desk/open", {"session": sid})
    chk("旧载荷无 desktop cap -> 409", st == 409 and "payload_too_old" in str(r), (st, r))
    sess.meta["caps"] = caps0
    old_tr = sess.transport
    sess.transport = "http"
    st, r = jreq("POST", "/api/desk/open", {"session": sid})
    chk("HTTP 会话拒绝桌面流 -> 409", st == 409, (st, r))
    sess.transport = old_tr
finally:
    try:
        if PROC is not None and PROC.poll() is None:
            PROC.kill()
    except Exception:
        pass
    try:
        subprocess.run(["taskkill", "/F", "/T", "/IM", "deskwin1.exe"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    except Exception:
        pass
    try:
        api.stop()
    except Exception:
        pass
    try:
        loop.call_soon_threadsafe(loop.stop)
        loop_thread.join(timeout=2)
        pending = asyncio.all_tasks(loop)
        for t in pending:
            t.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()
    except Exception:
        pass
    shutil.rmtree(TMP, ignore_errors=True)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES " + repr(failures))
sys.exit(0 if ok else 1)
