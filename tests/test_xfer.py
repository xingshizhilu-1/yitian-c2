# -*- coding: utf-8 -*-
"""F5 分块传输 E2E：Windows C# / Linux Python 载荷，get/put/gzip/错误与取消。"""
import hashlib
import json
import os
import shutil
import socket
import sqlite3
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


def wait_for(fn, timeout=20, interval=0.1):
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


TMP = tempfile.mkdtemp(prefix="yjxfer_")
LOOT = os.path.join(TMP, "loot")
os.makedirs(LOOT, exist_ok=True)
TCP_PORT = free_port()
API_PORT = free_port()
TOKEN = "XFER_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": LOOT,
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
EXE_NAME = "xferwin1.exe"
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


def wait_state(xid, states=("done", "failed", "cancelled"), timeout=40):
    def hit():
        st, j = jreq("GET", "/api/xfer/" + xid)
        return j if st == 200 and j.get("state") in states else None
    return wait_for(hit, timeout, 0.1)


try:
    if IS_WIN:
        chk("Windows csc 可用", bool(find_csc()[0]))
        res = build_cs(srv, {
            "name": "xferwin1", "host": "127.0.0.1", "port": TCP_PORT,
            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
            "debug": False, "autopersist": False, "autohide": False,
            "evasion": False, "auto_ops": False, "pack": False, "console": False,
        })
        cmd = [res["path"]]
    else:
        from mkpayload import make_payload
        res = make_payload(srv, {
            "name": "xfer_lin", "host": "127.0.0.1", "port": TCP_PORT,
            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
            "debug": True, "autopersist": False, "autohide": False,
        })
        cmd = [sys.executable, res["path"]]
    env = dict(os.environ)
    env["YJ_NO_LOCK"] = "1"
    PROC = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sess = wait_for(lambda: next((s for s in srv.registry.all()
                                  if s.alive and s.hostname and s.pid == PROC.pid), None),
                    45, 0.2)
    chk("载荷上线（%s）" % ("C# Windows" if IS_WIN else "Python Linux"), bool(sess), "未上线")
    if not sess:
        raise RuntimeError("payload not online")
    sid = sess.id
    chk("caps 含 xfer", "xfer" in sess.caps(), sess.caps())
    con = sqlite3.connect(cfg.data["db_path"])
    tasks_before = con.execute("select count(*) from tasks").fetchone()[0]
    con.close()

    # 1) GET 可压缩文本：gzip 明显小于原文，sha 一致、落 loot
    text = (b"yitian-xfer-compressible-line-0123456789\n" * 50000)
    src_txt = os.path.join(TMP, "source_text.txt")
    open(src_txt, "wb").write(text)
    st, g1 = jreq("POST", "/api/xfer/get", {
        "session": sid, "path": src_txt, "name": "got_text.txt",
        "enc": "gzip", "chunk_size": 65536})
    chk("POST /api/xfer/get 受理", st == 200 and g1.get("xfer_id", "").startswith("x"), g1)
    done1 = wait_state(g1.get("xfer_id", ""))
    chk("GET 传输完成", bool(done1) and done1.get("state") == "done", done1)
    if done1:
        saved = done1.get("saved_path") or ""
        chk("get 文件落到 loot 且内容一致",
            os.path.isfile(saved) and open(saved, "rb").read() == text
            and hashlib.sha256(text).hexdigest() == done1.get("sha256"), saved)
        chk("gzip 线上字节明显小于原文",
            done1.get("wire_bytes", 1 << 60) < len(text) // 2, done1)
    # 2) GET 不可压缩随机数据：逐块回退 raw
    rnd = os.urandom(512 * 1024)
    src_rnd = os.path.join(TMP, "source_random.bin")
    open(src_rnd, "wb").write(rnd)
    st, g2 = jreq("POST", "/api/xfer/get", {
        "session": sid, "path": src_rnd, "name": "got_random.bin", "enc": "gzip"})
    done2 = wait_state(g2.get("xfer_id", ""))
    chk("随机数据 GET 完成", bool(done2) and done2.get("state") == "done", done2)
    if done2:
        chk("不可压缩块回退 raw（wire==raw）",
            done2.get("wire_bytes") == done2.get("raw_bytes") == len(rnd)
            and open(done2.get("saved_path", ""), "rb").read() == rnd,
            (done2.get("wire_bytes"), done2.get("raw_bytes")))
    con = sqlite3.connect(cfg.data["db_path"])
    tasks_after = con.execute("select count(*) from tasks").fetchone()[0]
    con.close()
    chk("大文件不进 tasks.output（任务数不变）", tasks_after == tasks_before,
        (tasks_before, tasks_after))

    # 3) PUT 到远端：随机 1MB，sha 一致
    put_data = os.urandom(1024 * 1024)
    put_local = os.path.join(LOOT, "putsrc.bin")
    open(put_local, "wb").write(put_data)
    put_remote = os.path.join(TMP, "remote_uploaded.bin")
    st, p1 = jreq("POST", "/api/xfer/put", {
        "session": sid, "local_path": "putsrc.bin", "remote_path": put_remote,
        "enc": "gzip", "chunk_size": 32768})
    chk("POST /api/xfer/put 受理", st == 200 and p1.get("xfer_id", "").startswith("x"), p1)
    donep = wait_state(p1.get("xfer_id", ""))
    chk("PUT 传输完成", bool(donep) and donep.get("state") == "done", donep)
    if donep:
        chk("put 远端文件内容/sha 一致",
            os.path.isfile(put_remote) and open(put_remote, "rb").read() == put_data,
            put_remote)
        chk("put 临时分片文件已清理",
            not any(n.startswith("remote_uploaded.bin.yjpart") for n in os.listdir(TMP)),
            os.listdir(TMP))

    # 4) 失败场景：远程文件不存在 -> failed；local_path 越界 -> 400
    st, badget = jreq("POST", "/api/xfer/get", {
        "session": sid, "path": os.path.join(TMP, "no-such-remote.bin"), "name": "bad.bin"})
    if st == 200:
        bad_done = wait_state(badget.get("xfer_id", ""), timeout=10)
        chk("远端文件不存在 -> failed", bool(bad_done) and bad_done.get("state") == "failed", bad_done)
    else:
        chk("远端文件不存在 -> failed", False, (st, badget))
    st, badput = jreq("POST", "/api/xfer/put", {
        "session": sid, "local_path": "../outside.bin", "remote_path": os.path.join(TMP, "x.bin")})
    chk("put local_path 越界 -> 400", st == 400, (st, badput))

    # 5) 取消正在限速发送的 put：状态 cancelled，临时文件清理
    big = os.urandom(256 * 1024)
    open(os.path.join(LOOT, "cancel_src.bin"), "wb").write(big)
    cancel_remote = os.path.join(TMP, "cancel_target.bin")
    st, pc = jreq("POST", "/api/xfer/put", {
        "session": sid, "local_path": "cancel_src.bin", "remote_path": cancel_remote,
        "enc": "raw", "chunk_size": 65536, "rate_kbps": 64})
    chk("限速 PUT 受理", st == 200, (st, pc))
    cid = pc.get("xfer_id", "")
    wait_for(lambda: jreq("GET", "/api/xfer/" + cid)[1].get("state") == "sending", 5, 0.02)
    st, ca = jreq("POST", "/api/xfer/cancel", {"xfer_id": cid})
    chk("POST /api/xfer/cancel 200", st == 200 and ca.get("state") == "cancelled", (st, ca))
    wait_for(lambda: not any(n.startswith("cancel_target.bin.yjpart") for n in os.listdir(TMP)),
             8, 0.1)
    chk("取消后远端不残留 .yjpart 临时文件且目标未出现",
        not os.path.exists(cancel_remote)
        and not any(n.startswith("cancel_target.bin.yjpart") for n in os.listdir(TMP)),
        os.listdir(TMP))

    # 6) 旧载荷/传输限制
    caps0 = list(sess.meta.get("caps") or [])
    sess.meta = dict(sess.meta or {})
    sess.meta["caps"] = [c for c in caps0 if c != "xfer"]
    st, r = jreq("POST", "/api/xfer/get", {"session": sid, "path": src_txt})
    chk("无 xfer cap 的旧载荷 -> 409", st == 409 and "payload_too_old" in str(r), (st, r))
    sess.meta["caps"] = caps0
    old_tr = sess.transport
    sess.transport = "http"
    st, r = jreq("POST", "/api/xfer/get", {"session": sid, "path": src_txt})
    chk("HTTP 会话不允许分块传输 -> 409", st == 409, (st, r))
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
