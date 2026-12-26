"""C# 载荷 F9/F3/F2 实机回归：热配置 + 持久化 + 节律 next + 端点故障切换。

只在 Windows 且能找到 csc.exe 时运行；其它平台视为通过（KPI 同 test_cs_build）。
"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config  # noqa: E402
from yitian.implant import state as yj_state  # noqa: E402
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


csc, _ = find_csc()
if os.name != "nt" or not csc:
    print("SKIP C# runtime e2e (no Windows csc.exe)")
    print("\nRESULT: ALL PASS")
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "_run_cs_runtime")
if os.path.isdir(RUN):
    shutil.rmtree(RUN, ignore_errors=True)
os.makedirs(RUN, exist_ok=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


TCP_PORT = free_port()
PORT2 = free_port()
DEAD_PORT = free_port()
API_PORT = free_port()
cfg = Config(os.path.join(RUN, "s.json"))
cfg.data.update({"db_path": os.path.join(RUN, "t.db"), "loot_dir": os.path.join(RUN, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT, "api_host": "127.0.0.1",
                 "debug": True})
cfg.save()
srv = TeamServer(cfg)
import asyncio  # noqa: E402
loop = asyncio.new_event_loop()
tl = TcpListener(srv, "127.0.0.1", TCP_PORT)
loop.create_task(tl.start())
tl2 = TcpListener(srv, "127.0.0.1", PORT2)
loop.create_task(tl2.start())
import threading  # noqa: E402
threading.Thread(target=loop.run_forever, daemon=True).start()
api = OperatorAPI(srv)
api.start()
time.sleep(0.5)
BASE = "http://127.0.0.1:%d" % API_PORT
TOKEN = api.token


def req(path, method="GET", body=None):
    data = None
    headers = {"Authorization": "Bearer " + TOKEN}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def wait_for(fn, timeout=15.0, interval=0.2):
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
    return None


proc = None
state_path = None
try:
    build_spec = {
        "name": "csrf1", "host": "127.0.0.1", "port": DEAD_PORT,
        "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
        "debug": True, "autopersist": False, "autohide": False,
        "evasion": False, "auto_ops": False, "pack": False,
        "endpoints": [
            {"id": "ep-dead", "priority": 10, "transport": "tcp", "mode": "session",
             "host": "127.0.0.1", "port": DEAD_PORT, "enabled": True},
            {"id": "ep-live", "priority": 20, "transport": "tcp", "mode": "session",
             "host": "127.0.0.1", "port": TCP_PORT, "enabled": True},
        ],
    }
    res = build_cs(srv, build_spec)
    chk("C# 载荷带端点构建成功", os.path.exists(res.get("path", "")))

    proc = subprocess.Popen([res["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def online():
        for s in srv.registry.all():
            if s.alive and s.pid == proc.pid and s.hostname:
                return s
        return None

    sess = wait_for(online, 20, 0.25)
    chk("主端点拒连后从备用端点上线", bool(sess), "未上线")
    if not sess:
        raise RuntimeError("C# 载荷未上线")
    sid = sess.id
    info = srv.registry.get(sid)
    caps = info.caps()
    chk("C# 上报 caps", set(["hotcfg", "rhythm", "endpoints"]).issubset(set(caps)), caps)
    ep = (info.meta or {}).get("active_endpoint") or {}
    chk("active_endpoint 为 ep-live", ep.get("id") == "ep-live" and ep.get("port") == TCP_PORT, ep)
    chk("registered rhythm snapshot", isinstance((info.meta or {}).get("rhythm"), dict), info.meta)

    st, conf = req("/api/sessions/%s/config" % sid)
    chk("GET config 200", st == 200 and conf.get("sleep") == 1, conf)

    st, r = req("/api/sessions/%s/config" % sid, "PATCH", {"patch": {
        "sleep": 2, "jitter": 3, "kill_date": "2099-12-31", "bogus": 1,
        "rhythm": {"idle_backoff": {"enabled": True, "after": 2, "factor": 2.0, "max_sleep": 8}}
    }})
    chk("PATCH config 受理", st == 200 and r.get("seq") == 1, r)

    def acked1():
        _, c = req("/api/sessions/%s/config" % sid)
        rc = c.get("runtime_config") or {}
        return c if rc.get("seq") == 1 else None

    c = wait_for(acked1, 8, 0.15)
    chk("收到 config_ack", bool(c), "无回执")
    if c:
        rc = c["runtime_config"]
        chk("会话 sleep/jitter 同步", c.get("sleep") == 2 and c.get("jitter") == 3, c)
        chk("applied 列表", rc.get("applied") == ["jitter", "kill_date", "rhythm", "sleep"], rc)
        chk("rejected 列未知键", rc.get("rejected") == {"bogus": "unknown"}, rc)
        cur = rc.get("current") or {}
        rid = ((cur.get("rhythm") or {}).get("idle_backoff") or {})
        chk("ack current.rhythm 归一化", rid.get("enabled") is True and rid.get("max_sleep") == 8, cur)
        chk("ack current.kill_date", cur.get("kill_date") == "2099-12-31", cur)

    # 持久化文件能被 Python state.load_state 用同一 key 验 MAC。
    bid_hex = res["build_id"]
    bid_b64 = base64.b64encode(bytes.fromhex(bid_hex)).decode("ascii")
    psk = srv.psk_of(bytes.fromhex(bid_hex))
    state_path = yj_state.state_path(bid_b64)
    saved = wait_for(lambda: yj_state.load_state(psk, bid_b64) if os.path.exists(state_path) else None, 5, 0.1)
    chk("状态文件存在且 HMAC 跨端可验", bool(saved), state_path)
    if saved:
        chk("状态含 sleep/jitter", saved.get("sleep") == 2 and saved.get("jitter") == 3, saved)
        chk("状态含 kill_date", saved.get("kill_date") == "2099-12-31", saved)
        chk("状态含 rhythm 策略", ((saved.get("rhythm") or {}).get("idle_backoff") or {}).get("enabled") is True, saved)

    # F3：idle_backoff 生效，PING 的 next 增长（服务端 _note_beat 记录）。
    def next_grew():
        s = srv.registry.get(sid)
        return s.next_beat_s if s and s.next_beat_s >= 3.5 else None

    nb = wait_for(next_grew, 18, 0.25)
    chk("节律 idle_backoff next 增长", bool(nb), srv.registry.get(sid).next_beat_s)

    # 非法值逐键拒绝，合法键不受影响（本包全非法 -> applied=[]）。
    st, r = req("/api/sessions/%s/config" % sid, "PATCH", {"patch": {
        "sleep": 0, "jitter": 500, "bogus": 1, "user_agent": "ua"}})
    chk("非法 PATCH 受理", st == 200 and r.get("seq") == 2, r)

    def acked2():
        _, c = req("/api/sessions/%s/config" % sid)
        rc = c.get("runtime_config") or {}
        return c if rc.get("seq") == 2 else None

    c = wait_for(acked2, 8, 0.15)
    chk("非法值 config_ack", bool(c), "无回执")
    if c:
        rc = c["runtime_config"]
        chk("非法值 applied=[]", rc.get("applied") == [], rc)
        rj = rc.get("rejected") or {}
        chk("非法值 rejected 明细", rj == {"sleep": "invalid", "jitter": "invalid",
                                            "bogus": "unknown", "user_agent": "not_supported"}, rj)
        chk("非法值未改当前值", c.get("sleep") == 2 and c.get("jitter") == 3, c)

    # 在线热更新端点（当前端点不在新表 -> 回执后无重启切到新表）。
    st, r = req("/api/sessions/%s/config" % sid, "PATCH", {"patch": {"endpoints": [
        {"id": "ep-new", "priority": 10, "transport": "tcp", "mode": "session",
         "host": "127.0.0.1", "port": PORT2, "enabled": True}
    ]}})
    chk("端点热更新受理", st == 200 and r.get("seq") == 3, r)

    def acked3():
        _, c = req("/api/sessions/%s/config" % sid)
        rc = c.get("runtime_config") or {}
        return c if rc.get("seq") == 3 else None

    c = wait_for(acked3, 8, 0.15)
    chk("端点热更新 config_ack", bool(c) and c["runtime_config"].get("applied") == ["endpoints"], c)

    def switched_ep():
        for s in srv.registry.all():
            ep2 = (s.meta or {}).get("active_endpoint") or {}
            if s.alive and s.pid == proc.pid and ep2.get("id") == "ep-new":
                return s
        return None

    s_sw = wait_for(switched_ep, 8, 0.15)
    chk("热更新后同进程切到 ep-new", bool(s_sw), "未切端点")
    if s_sw:
        sid = s_sw.id

    # 长睡眠 + wake 立即出下一拍。
    st, r = req("/api/sessions/%s/config" % sid, "PATCH", {"patch": {"sleep": 3600, "jitter": 0}})
    chk("改长睡眠受理", st == 200 and r.get("seq") == 4, r)

    def acked4():
        _, c = req("/api/sessions/%s/config" % sid)
        rc = c.get("runtime_config") or {}
        return c if rc.get("seq") == 4 else None

    c = wait_for(acked4, 8, 0.15)
    chk("长睡眠 config_ack", bool(c) and c.get("sleep") == 3600 and c.get("jitter") == 0, c)
    time.sleep(0.7)
    before = srv.registry.get(sid).last_seen
    st, r = req("/api/sessions/%s/wake" % sid, "POST", {})
    chk("wake 路由受理", st == 200 and r.get("ok"), r)

    def woke():
        s = srv.registry.get(sid)
        return s.last_seen > before + 5 if s else False

    chk("wake 打断长睡并立即 PING", bool(wait_for(woke, 3, 0.05)), srv.registry.get(sid).last_seen - before)

    # 重启载荷：状态文件覆盖内嵌 sleep/jitter/rhythm/kill_date。
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    wait_for(lambda: not srv.registry.get(sid).alive, 5, 0.1)
    proc = subprocess.Popen([res["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def online2():
        for s in srv.registry.all():
            if s.alive and s.pid == proc.pid and s.hostname:
                return s
        return None

    sess2 = wait_for(online2, 20, 0.25)
    chk("重启后重新上线", bool(sess2), "未上线")
    if sess2:
        chk("重启后沿用持久化 sleep/jitter", sess2.sleep == 3600 and sess2.jitter == 0, (sess2.sleep, sess2.jitter))
        ep2 = (sess2.meta or {}).get("active_endpoint") or {}
        chk("重启后沿用持久化端点 ep-new", ep2.get("id") == "ep-new" and ep2.get("port") == PORT2, ep2)
        # 复用旧会话 id 时 meta 里 cfg_seq 可能还在；等 ack seq=max(4, 旧+1) 不现实，
        # 这里直接看当前注册后的 meta 是否包含先前 runtime_config/持久化值。
        st, c2 = req("/api/sessions/%s/config" % sess2.id)
        chk("重启后 GET config 正常", st == 200 and c2.get("sleep") == 3600, c2)
finally:
    try:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass
    except Exception:
        pass
    # 载荷会自拉 /wd 看门狗（同映像不同进程）；单杀主进程会留下看门狗
    # 占着 exe 或重新拉起，下次构建覆盖文件时报“正在使用”。
    try:
        subprocess.run(["taskkill", "/F", "/T", "/IM", "csrf1.exe"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    except Exception:
        pass
    try:
        api.stop()
    except Exception:
        pass
    try:
        if state_path and os.path.exists(state_path):
            os.remove(state_path)
    except Exception:
        pass

print("\nRESULT:", "ALL PASS" if ok else "FAILURES " + repr(failures))
sys.exit(0 if ok else 1)
