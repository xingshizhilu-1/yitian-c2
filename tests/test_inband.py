# -*- coding: utf-8 -*-
"""F1 inband update_chunk E2E：不传 url_base，经 MSG_CONTROL 分块更新 Python/C# 载荷。"""
import hashlib
import json
import os
import shutil
import signal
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
sys.path.insert(0, os.path.join(ROOT, "tests", "helpers"))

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


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait_for(fn, timeout=40, interval=0.15):
    end = time.time() + timeout; last = None
    while time.time() < end:
        try:
            last = fn()
            if last: return last
        except Exception: pass
        time.sleep(interval)
    return last


TMP = tempfile.mkdtemp(prefix="yjinband_")
TCP_PORT, API_PORT = free_port(), free_port()
TOKEN = "INBAND_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": os.path.join(TMP, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT, "api_host": "127.0.0.1", "debug": False})
cfg.data["api_token"] = TOKEN
cfg.save()
srv = TeamServer(cfg)
import asyncio  # noqa: E402
loop = asyncio.new_event_loop(); tl = TcpListener(srv, "127.0.0.1", TCP_PORT)
loop.create_task(tl.start())
lt = threading.Thread(target=loop.run_forever, daemon=True); lt.start()
api = OperatorAPI(srv); api.start(); time.sleep(0.5)
BASE = "http://127.0.0.1:%d" % API_PORT
PROCS = []


def jreq(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Authorization": "Bearer " + TOKEN}
    if data is not None: h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r: return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def wait_update(uid):
    return wait_for(lambda: (lambda r: r[1] if r[0] == 200 and r[1].get("status") == "done" else None)(
        jreq("GET", "/api/update/" + uid)), 45, 0.2)


def kill_tree(pid):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            os.kill(int(pid), signal.SIGKILL)
    except Exception: pass


try:
    from mkpayload import make_payload
    v1 = make_payload(srv, {"name": "inband_py1", "host": "127.0.0.1", "port": TCP_PORT,
                            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
                            "debug": False, "autopersist": False, "autohide": False})
    p = subprocess.Popen([sys.executable, v1["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(p)
    s = wait_for(lambda: next((x for x in srv.registry.all() if x.alive and x.pid == p.pid), None), 25, 0.2)
    chk("Python v1 上线", bool(s))
    if not s: raise RuntimeError("py v1")
    sid, old_pid = s.id, p.pid
    v2 = make_payload(srv, {"name": "inband_py2", "host": "127.0.0.1", "port": TCP_PORT,
                            "transport": "tcp", "mode": "session", "sleep": 2, "jitter": 5,
                            "debug": False, "autopersist": False, "autohide": False,
                            "build_id": v1["build_id"], "build_token": v1["build_token"]})
    st, up = jreq("POST", "/api/update", {"session": sid, "payload_name": os.path.basename(v2["path"]), "inband": True})
    chk("Python inband 更新受理（无 url_base）", st == 200 and up.get("manifest", {}).get("sig"), (st, up))
    uid = up.get("update_id", "") if isinstance(up, dict) else ""
    chk("Python inband 更新完成", bool(wait_update(uid)), jreq("GET", "/api/update/" + uid))
    s2 = wait_for(lambda: (lambda x: x if x and x.alive and x.pid and x.pid != old_pid else None)(srv.registry.get(sid)), 15, 0.2)
    chk("Python inband 后同会话新进程上线", bool(s2))
    if s2: PROCS.append(type("P", (), {"pid": s2.pid, "poll": lambda self: None, "kill": lambda self: None})())
    chk("Python inband 目标 sha256 为 v2", hashlib.sha256(open(v1["path"], "rb").read()).hexdigest() == v2["sha256"])
    if os.name == "nt" and find_csc()[0]:
        base = {"host": "127.0.0.1", "port": TCP_PORT, "transport": "tcp", "mode": "session",
                "sleep": 1, "jitter": 0, "debug": False, "autopersist": False, "autohide": False,
                "evasion": False, "auto_ops": False, "pack": False, "console": False}
        c1 = build_cs(srv, dict(base, name="inbv1"))
        p1 = subprocess.Popen([c1["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        PROCS.append(p1)
        cs = wait_for(lambda: next((x for x in srv.registry.all() if x.alive and x.pid == p1.pid), None), 40, 0.2)
        chk("C# v1 上线", bool(cs))
        if cs:
            cid, cpid = cs.id, p1.pid
            c2 = build_cs(srv, dict(base, name="inbv2", sleep=2, jitter=5,
                                    build_id=bytes.fromhex(c1["build_id"]), build_token=bytes.fromhex(c1["build_token"])))
            st, cu = jreq("POST", "/api/update", {"session": cid, "payload_name": os.path.basename(c2["path"]), "inband": True})
            chk("C# inband 更新受理（无 url_base）", st == 200 and cu.get("manifest", {}).get("sig"), (st, cu))
            cuid = cu.get("update_id", "") if isinstance(cu, dict) else ""
            chk("C# inband 更新完成", bool(wait_update(cuid)), jreq("GET", "/api/update/" + cuid))
            cs2 = wait_for(lambda: (lambda x: x if x and x.alive and x.pid and x.pid != cpid else None)(srv.registry.get(cid)), 15, 0.2)
            chk("C# inband 后同会话新进程上线", bool(cs2))
            chk("C# inband 目标 sha256 为 v2", hashlib.sha256(open(c1["path"], "rb").read()).hexdigest() == c2["sha256"])
            if cs2:
                tid = srv.task(cid, "shell", {"cmd": "echo INBAND_CS_OK"})
                rec = wait_for(lambda: (lambda t: t if t and t.get("status") in (2, 3) else None)(srv.store.get_task(tid)), 15, 0.1)
                out = ((rec or {}).get("output") or b"")
                if isinstance(out, bytes): out = out.decode("utf-8", "replace")
                chk("C# inband 更新后 shell 成功", "INBAND_CS_OK" in out, out[:120])
                try: kill_tree(cs2.pid)
                except Exception: pass
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/IM", "inbv1.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
finally:
    for pid in list({x.pid for x in PROCS if isinstance(x.pid, int)}):
        kill_tree(pid)
    if os.name == "nt":
        for nm in ("inbv1.exe", "inbv2.exe"):
            try: subprocess.run(["taskkill", "/F", "/T", "/IM", nm], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
            except Exception: pass
    try: api.stop()
    except Exception: pass
    try:
        loop.call_soon_threadsafe(loop.stop); lt.join(timeout=2)
        pending = asyncio.all_tasks(loop)
        for t in pending: t.cancel()
        if pending: loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()
    except Exception: pass
    shutil.rmtree(TMP, ignore_errors=True)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES " + repr(failures))
sys.exit(0 if ok else 1)
