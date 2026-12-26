# -*- coding: utf-8 -*-
"""F4 交互式终端端到端：Windows 真 C# 载荷 / Linux 真 Python PTY 载荷。"""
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
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_for(fn, timeout=15, interval=0.1):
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


TMP = tempfile.mkdtemp(prefix="yjterm_")
TCP_PORT = free_port()
API_PORT = free_port()
TOKEN = "TERM_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": os.path.join(TMP, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT, "api_host": "127.0.0.1",
                 "debug": False})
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
EXE_NAME = "termwin1.exe"
IS_WIN = os.name == "nt"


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


def send(stream, data):
    return jreq("POST", "/api/term/input",
                {"stream": stream, "data_b64": base64.b64encode(data).decode("ascii")})


def ring(stream):
    st, j = jreq("GET", "/api/term/" + stream)
    if st != 200 or not isinstance(j, dict):
        return b""
    return base64.b64decode(j.get("ring") or "")


def wait_ring(stream, needle, timeout=8):
    def hit():
        b = ring(stream)
        return b if needle.encode("utf-8") in b else None
    return wait_for(hit, timeout, 0.12)


def wait_status(stream, statuses, timeout=8):
    def hit():
        st, j = jreq("GET", "/api/term/" + stream)
        return j if st == 200 and j.get("status") in statuses else None
    return wait_for(hit, timeout, 0.12)


def open_term(shell):
    st, j = jreq("POST", "/api/term/open",
                 {"session": sid, "shell": shell, "cols": 100, "rows": 30})
    return st, j


try:
    if IS_WIN:
        csc, _ = find_csc()
        chk("Windows csc 可用", bool(csc), csc)
        res = build_cs(srv, {
            "name": "termwin1", "host": "127.0.0.1", "port": TCP_PORT,
            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
            "debug": False, "autopersist": False, "autohide": False,
            "evasion": False, "auto_ops": False, "pack": False, "console": False,
        })
        cmd = [res["path"]]
        env = dict(os.environ)
    else:
        from mkpayload import make_payload
        res = make_payload(srv, {
            "name": "term_lin", "host": "127.0.0.1", "port": TCP_PORT,
            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
            "debug": True, "autopersist": False, "autohide": False,
        })
        cmd = [sys.executable, res["path"]]
        env = dict(os.environ)
        env["YJ_NO_LOCK"] = "1"
    PROC = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sess = wait_for(lambda: next((s for s in srv.registry.all()
                                  if s.alive and s.hostname and s.pid == PROC.pid), None),
                    20, 0.2)
    chk("载荷上线（%s）" % ("C# Windows" if IS_WIN else "Python Linux"), bool(sess), "未上线")
    if not sess:
        raise RuntimeError("payload not online")
    sid = sess.id
    chk("上报 caps 含 pty", "pty" in sess.caps(), sess.caps())
    shell = "cmd" if IS_WIN else "bash"
    eol = "\r\n" if IS_WIN else "\r"

    # 1) 打开终端 / echo / 回放环
    st, t1 = open_term(shell)
    chk("POST /api/term/open 200", st == 200 and t1.get("stream", "").startswith("t"), t1)
    s1 = t1["stream"]
    j1 = wait_status(s1, ("open",))
    chk("终端建链 status=open", bool(j1), jreq("GET", "/api/term/" + s1))
    chk("终端元信息字段齐全",
        isinstance(j1, dict) and j1.get("session") == sid and j1.get("cols") == 100 and "ring" in j1, j1)
    st, r = send(s1, ("echo term_hello" + eol).encode("utf-8"))
    chk("输入 echo 返回 ok", st == 200 and r.get("ok") is True, (st, r))
    # Linux PTY 至少两次（输入回显 + 命令输出），Windows 管道无回显只要求一次。
    # 必须等到期望次数，否则只读到回显会因调度时序偶发误判。
    need = 1 if IS_WIN else 2
    out1 = wait_for(lambda: ring(s1) if ring(s1).count(b"term_hello") >= need else None, 8, 0.12)
    chk("term_data 回放包含 echo 输出", bool(out1), ring(s1)[:300])
    if out1:
        chk("输出有独立命令结果", out1.count(b"term_hello") >= need, out1[:300])

    # 2) 两个终端并发，输出互不串流
    st, t2 = open_term(shell)
    chk("第二个终端打开", st == 200 and t2.get("stream") and t2["stream"] != s1, t2)
    s2 = t2["stream"]
    chk("第二终端 status=open", bool(wait_status(s2, ("open",))))
    send(s1, ("echo first_only" + eol).encode())
    send(s2, ("echo second_only" + eol).encode())
    chk("终端 1 收到 first_only", bool(wait_ring(s1, "first_only")))
    chk("终端 2 收到 second_only", bool(wait_ring(s2, "second_only")))
    r1 = ring(s1)
    r2 = ring(s2)
    chk("终端 1 不含 second_only", b"second_only" not in r1, r1[-200:])
    chk("终端 2 不含 first_only", b"first_only" not in r2, r2[-200:])
    st, lst = jreq("GET", "/api/term?session=" + sid)
    chk("GET /api/term?session= 列表", st == 200 and len(lst.get("terms", [])) >= 2, (st, lst))

    # 3) resize / signal 接口
    st, r = jreq("POST", "/api/term/resize", {"stream": s2, "cols": 120, "rows": 40})
    chk("resize 接口 200", st == 200 and r.get("ok") is True, (st, r))
    if not IS_WIN:
        send(s2, b"stty size\r")
        chk("Linux PTY resize 后 stty size=40 120", bool(wait_ring(s2, "40 120")),
            ring(s2)[-300:])
        # Ctrl-C 中断前台 sleep，再执行 echo
        send(s2, b"sleep 100\r")
        time.sleep(0.4)
        st, r = jreq("POST", "/api/term/signal", {"stream": s2, "sig": "INT"})
        chk("signal INT 接口 200", st == 200 and r.get("ok") is True, (st, r))
        time.sleep(0.3)
        send(s2, b"echo after_int\r")
        chk("Linux Ctrl-C 后 shell 仍可交互", bool(wait_ring(s2, "after_int")),
            ring(s2)[-400:])
        st, r = jreq("POST", "/api/term/signal", {"stream": s2, "sig": "BOGUS"})
        chk("非法 signal 400", st == 400, (st, r))

    # 4) close 关闭第二终端
    st, r = jreq("POST", "/api/term/close", {"stream": s2})
    chk("close 接口 200", st == 200 and r.get("ok") is True, (st, r))
    j2c = wait_status(s2, ("closed",))
    chk("关闭后状态 closed/alive=false", bool(j2c) and j2c.get("alive") is False, j2c)

    # 5) exit 正常退出 → code 0
    send(s1, ("exit" + eol).encode())
    j1c = wait_status(s1, ("closed",), timeout=10)
    chk("exit 后终端关闭", bool(j1c), jreq("GET", "/api/term/" + s1))
    if j1c:
        chk("exit 退出码 0", j1c.get("exit_code") == 0 and j1c.get("alive") is False, j1c)
    chk("关闭后 sess.streams 已清理", s1 not in sess.streams and s2 not in sess.streams,
        list(sess.streams))

    # 6) 错误路径 / 老载荷兼容
    st, r = jreq("POST", "/api/term/input", {"stream": "tmissing", "data_b64": "YQ=="})
    chk("未知终端输入 -> 404", st == 404, (st, r))
    st, r = jreq("POST", "/api/term/input", {"stream": s1, "data_b64": "!!!"})
    chk("非法 data_b64 -> 400", st == 400, (st, r))
    st, r = jreq("POST", "/api/term/open", {"session": "nosuch"})
    chk("未知 session -> 404", st == 404, (st, r))
    old_caps = list(sess.meta.get("caps") or [])
    sess.meta = dict(sess.meta or {})
    sess.meta["caps"] = [c for c in old_caps if c != "pty"]
    st, r = jreq("POST", "/api/term/open", {"session": sid})
    chk("无 pty cap 的旧载荷 -> 409", st == 409 and "pty" in str(r), (st, r))
    sess.meta["caps"] = old_caps
    old_tr = sess.transport
    sess.transport = "http"
    st, r = jreq("POST", "/api/term/open", {"session": sid})
    chk("HTTP 会话不允许终端 -> 409", st == 409, (st, r))
    sess.transport = old_tr
finally:
    try:
        if PROC is not None and PROC.poll() is None:
            PROC.kill()
            try:
                PROC.wait(timeout=3)
            except Exception:
                pass
    except Exception:
        pass
    if IS_WIN:
        try:
            subprocess.run(["taskkill", "/F", "/T", "/IM", EXE_NAME],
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
