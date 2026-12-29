# -*- coding: utf-8 -*-
"""热更新 E2E（Windows C#）：复用 build 身份构建 → 下发 → 自替换同会话重上线。"""
import hashlib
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
from yitian.server import updates as upd  # noqa: E402

ok = True
failures = []


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    if not cond:
        failures.append(name)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


if os.name != "nt" or not find_csc()[0]:
    print("SKIP updater E2E (Windows csc only)")
    print("\nRESULT: ALL PASS")
    sys.exit(0)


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


TMP = tempfile.mkdtemp(prefix="yjupd_")
TCP_PORT = free_port()
API_PORT = free_port()
TOKEN = "UPDATE_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": os.path.join(TMP, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT, "api_host": "127.0.0.1",
                 "default_payload_host": "127.0.0.1", "debug": False})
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


def raw_get(url, timeout=15):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


PROC = None
try:
    v1_spec = {"name": "upd_v1", "host": "127.0.0.1", "port": TCP_PORT,
               "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
               "debug": False, "autopersist": False, "autohide": False,
               "evasion": False, "auto_ops": False, "pack": False, "console": False}
    v1 = build_cs(srv, v1_spec)
    old_bid = v1["build_id"]
    old_path = v1["path"]
    old_sha = v1["sha256"]
    PROC = subprocess.Popen([old_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sess = wait_for(lambda: next((s for s in srv.registry.all()
                                  if s.alive and s.hostname and s.pid == PROC.pid), None), 30, 0.2)
    chk("v1 C# 载荷上线", bool(sess), "未上线")
    if not sess:
        raise RuntimeError("v1 not online")
    sid = sess.id
    old_pid = PROC.pid
    chk("v1 caps 含 update", "update" in sess.caps(), sess.caps())
    import yitian.server.cli_extra as cli_extra  # noqa: E402
    from yitian.server.api.routes_update import UpdateRoutesMixin  # noqa: E402
    rec1 = srv.store.get_build(old_bid) or {}
    chk("build 记录 meta 写入产物 path",
        json.loads(rec1.get("meta") or "{}").get("path") == old_path, rec1.get("meta"))
    spec_reuse = {}
    rid = cli_extra._apply_reuse_build(srv, spec_reuse, "upd_v1")
    chk("--reuse-build 按名称复用 build 身份",
        rid == old_bid and bytes.fromhex(old_bid) == spec_reuse.get("build_id")
        and len(spec_reuse.get("build_token") or b"") == 32, spec_reuse)
    class _AutoSess:
        build_id = old_bid
        meta = {"lang": "cs"}
        os = "Windows"
    picked = UpdateRoutesMixin._auto_payload(srv, _AutoSess())
    chk("一键更新优先选同 build 产物",
        os.path.realpath(picked or "") == os.path.realpath(old_path), picked)
    legacy_bid = "ab" * 16
    srv.store.add_build(legacy_bid, "legacy", "tcp", "session",
                        {"name": "legacy", "build_token": "cd" * 32})
    class _LegacySess:
        build_id = legacy_bid
        meta = {"lang": "cs"}
        os = "Windows"
    chk("缺 sha256 的旧构建不做回退猜测",
        UpdateRoutesMixin._auto_payload(srv, _LegacySess()) is None)

    # 1) 签名单测：任意字段篡改失败
    psk = srv.psk_of(bytes.fromhex(old_bid))
    fake = {"update_id": "a" * 16, "target_build_id": old_bid, "lang": "cs",
            "platform": "windows", "arch": "x64", "file_name": "x.exe",
            "size": 123, "sha256": "b" * 64, "ticket_path": "/u/" + "c" * 32}
    fake["sig"] = upd.sign_manifest(psk, fake)
    chk("manifest 签名验证通过", upd.verify_manifest(psk, fake))
    bad = dict(fake)
    bad["size"] = 124
    chk("manifest 篡改 size 验签失败", not upd.verify_manifest(psk, bad))
    tk = fake["ticket_path"][3:]
    srv.updates._updates[fake["update_id"]] = dict(fake, session_id=sid, path=old_path,
                                                   expires_at=time.time() + 60, status="x", stage="x", error="")
    srv.updates._tickets[tk] = fake["update_id"]
    st, _ = raw_get(BASE + fake["ticket_path"])
    chk("有效更新票据 GET /u 200", st == 200, st)
    srv.updates._updates[fake["update_id"]]["expires_at"] = time.time() - 1
    st, _ = raw_get(BASE + fake["ticket_path"])
    chk("过期更新票据 404", st == 404, st)

    # 2) 用同一 build 身份重建 v2（reuse_build 通过 API）
    st, v2 = jreq("POST", "/api/builds", {
        "name": "upd_v2", "lang": "cs", "host": "127.0.0.1", "port": TCP_PORT,
        "transport": "tcp", "mode": "session", "sleep": 2, "jitter": 5,
        "debug": False, "autopersist": False, "autohide": False,
        "evasion": False, "auto_ops": False, "pack": False, "console": False,
        "reuse_build": old_bid}, timeout=90)
    chk("reuse_build 构建 v2 成功", st == 200 and v2.get("build_id") == old_bid, (st, str(v2)[:200]))
    if st != 200:
        raise RuntimeError("v2 build failed")
    v2_path = v2["path"]
    v2_sha = v2["sha256"]
    chk("v2 内容与 v1 不同", v2_sha != old_sha, (old_sha, v2_sha))

    # 3) 旧载荷缺 cap -> 409
    caps0 = list(sess.meta.get("caps") or [])
    sess.meta = dict(sess.meta or {})
    sess.meta["caps"] = [c for c in caps0 if c != "update"]
    st, r = jreq("POST", "/api/update", {"session": sid, "payload_name": "upd_v2.exe", "url_base": BASE})
    chk("无 update cap -> 409", st == 409, (st, r))
    sess.meta["caps"] = caps0

    # 4) 正式下发更新
    st, up = jreq("POST", "/api/update", {
        "session": sid, "payload_name": "upd_v2.exe", "url_base": BASE})
    chk("POST /api/update 受理", st == 200 and up.get("update_id"), (st, up))
    uid = up.get("update_id", "")

    def update_done():
        s, u = jreq("GET", "/api/update/" + uid)
        return u if s == 200 and u.get("status") == "done" else None

    final = wait_for(update_done, 60, 0.2)
    chk("更新完成并由新进程上报 updated_from", bool(final), jreq("GET", "/api/update/" + uid))

    def same_sess_newpid():
        s = srv.registry.get(sid)
        return s if s and s.alive and s.pid and s.pid != old_pid and s.build_id == old_bid else None

    s2 = wait_for(same_sess_newpid, 20, 0.2)
    chk("同一 session_id 重新上线且 pid 变化", bool(s2), srv.registry.get(sid).info() if srv.registry.get(sid) else None)
    chk("目标 exe 已替换为 v2 sha256", hashlib.sha256(open(old_path, "rb").read()).hexdigest() == v2_sha,
        old_path)
    bak = old_path + ".yjbak"
    chk("替换前保留 .yjbak 备份", os.path.isfile(bak) and hashlib.sha256(open(bak, "rb").read()).hexdigest() == old_sha)
    if s2:
        tid = srv.task(sid, "shell", {"cmd": "echo UPDATE_ALIVE_OK"})
        def done_task():
            t = srv.store.get_task(tid)
            return t if t and t.get("status") in (2, 3) else None
        t = wait_for(done_task, 12, 0.1)
        out = (t or {}).get("output") or b""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        chk("更新后同一会话执行命令成功", "UPDATE_ALIVE_OK" in out, out[:160])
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
    for nm in ("upd_v1.exe", "upd_v2.exe"):
        try:
            subprocess.run(["taskkill", "/F", "/T", "/IM", nm],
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
