# -*- coding: utf-8 -*-
"""F1 Python 载荷热更新 E2E：同 build 身份重建 .pyz → 下载验签替换 → 新进程同会话上线。"""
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
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_for(fn, timeout=30, interval=0.15):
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


TMP = tempfile.mkdtemp(prefix="yjpyupd_")
TCP_PORT, API_PORT = free_port(), free_port()
TOKEN = "PYUPDATE_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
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
TRACKED_PIDS = []


def jreq(method, path, body=None, timeout=30):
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


def kill_pid(pid):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        else:
            os.kill(int(pid), signal.SIGKILL)
    except Exception:
        pass


try:
    from mkpayload import make_payload
    old_proc = None
    v1 = make_payload(srv, {"name": "pyupd_v1", "host": "127.0.0.1", "port": TCP_PORT,
                            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
                            "debug": True, "autopersist": False, "autohide": False})
    old_path, old_sha, bid = v1["path"], v1["sha256"], v1["build_id"]
    old_proc = subprocess.Popen([sys.executable, old_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    TRACKED_PIDS.append(old_proc.pid)
    sess = wait_for(lambda: next((s for s in srv.registry.all()
                                  if s.alive and s.pid == old_proc.pid), None), 25, 0.2)
    chk("Python v1 载荷上线且 caps 含 update", bool(sess) and "update" in sess.caps(),
        sess.caps() if sess else "未上线")
    if not sess:
        raise RuntimeError("v1 not online")
    sid, old_pid = sess.id, old_proc.pid
    v2 = make_payload(srv, {"name": "pyupd_v2", "host": "127.0.0.1", "port": TCP_PORT,
                            "transport": "tcp", "mode": "session", "sleep": 2, "jitter": 5,
                            "debug": True, "autopersist": False, "autohide": False,
                            "build_id": bid, "build_token": v1["build_token"]})
    v2_path, v2_sha = v2["path"], v2["sha256"]
    chk("v2 复用 build_id/token 且内容不同", v2["build_id"] == bid and v2_sha != old_sha)
    st, up = jreq("POST", "/api/update", {"session": sid, "payload_name": os.path.basename(v2_path), "url_base": BASE})
    chk("POST /api/update 受理 Python 包", st == 200 and up.get("update_id"), (st, up))
    uid = up.get("update_id", "")
    final = wait_for(lambda: (lambda r: r[1] if r[0] == 200 and r[1].get("status") == "done" else None)(
        jreq("GET", "/api/update/" + uid)), 45, 0.2)
    chk("更新完成且新进程上报 updated_from", bool(final), jreq("GET", "/api/update/" + uid))
    s2 = wait_for(lambda: (lambda s: s if s and s.alive and s.pid and s.pid != old_pid else None)(srv.registry.get(sid)), 15, 0.2)
    chk("同一 session_id 由新 Python 进程重新上线", bool(s2), srv.registry.get(sid).info() if srv.registry.get(sid) else None)
    if s2:
        TRACKED_PIDS.append(s2.pid)
    chk("目标 .pyz 已替换为 v2 sha256", hashlib.sha256(open(old_path, "rb").read()).hexdigest() == v2_sha)
    bak = old_path + ".yjbak"
    chk("替换前保留 .yjbak 备份", os.path.isfile(bak) and hashlib.sha256(open(bak, "rb").read()).hexdigest() == old_sha)
    if s2:
        tid = srv.task(sid, "shell", {"cmd": "echo PYUPDATE_OK"})
        rec = wait_for(lambda: (lambda t: t if t and t.get("status") in (2, 3) else None)(srv.store.get_task(tid)), 15, 0.1)
        out = (rec or {}).get("output") or b""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        chk("更新后同会话执行 shell 成功", "PYUPDATE_OK" in out, out[:160])
finally:
    for pid in set(TRACKED_PIDS):
        kill_pid(pid)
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
