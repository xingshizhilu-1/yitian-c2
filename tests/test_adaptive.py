# -*- coding: utf-8 -*-
"""F7 环境自适应：规则纯函数 + Python/C# 载荷画像上报、建议与 profile 命令。"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests", "helpers"))

from yitian.common import secprod  # noqa: E402
from yitian.common.config import Config  # noqa: E402
from yitian.server.adaptive import advise, classify  # noqa: E402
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


def base_env(**kw):
    e = {"os": "Windows", "os_version": "10.0.19045", "arch": "x64", "is_admin": True,
         "is_domain": True, "domain": "corp.local", "hostname": "WS01", "uptime_s": 999999,
         "cpu_count": 8, "mem_mb": 16384, "disk_free_mb": 200000,
         "user": {"name": "alice", "idle_s": 500, "session": "console"},
         "vm": {"is_vm": False, "signs": []}, "debugger": {"present": False, "signs": []},
         "security_products": [], "processes": ["explorer.exe", "chrome.exe"], "lang": "cs"}
    e.update(kw)
    return e


# ---------------- 规则纯函数 ----------------
t = classify(base_env())
chk("无安全产品 Windows -> win10/admin/domain", "win10" in t and "admin" in t and "domain" in t, t)
chk("无 AV 非 VM -> ops_plan 为空", advise(t, "cs")["ops_plan"] == [], advise(t, "cs"))
av = base_env(security_products=[{"name": "Microsoft Defender", "kind": "av", "running": True}])
ta = classify(av)
aa = advise(ta, "cs")
chk("Defender -> av:defender + amsi/etw", "av:defender" in ta and "amsi" in aa["ops_plan"]
    and "etw" in aa["ops_plan"] and aa["risk"] in ("medium", "high"), (ta, aa))
edr = base_env(security_products=[{"name": "CrowdStrike Falcon", "kind": "edr", "running": True}])
te = classify(edr)
ae = advise(te, "cs")
chk("CrowdStrike -> edr:crowdstrike + 用户态重型建议",
    "edr:crowdstrike" in te and aa["ops_plan"] != [] and
    set(["unhook", "mask", "pebmask", "syscall"]).issubset(set(ae["ops_plan"])) and ae["risk"] == "high",
    (te, ae))
sb = base_env(uptime_s=30, cpu_count=2, mem_mb=1500, disk_free_mb=20000, hostname="SANDBOX-01")
ts = classify(sb)
asb = advise(ts, "cs")
chk("沙箱启发 -> sandbox 且不落地持久化/不做重型对抗",
    "sandbox" in ts and asb["ops_plan"] == [] and asb["persistence"] == [], (ts, asb))
noadm = base_env(is_admin=False, user={"name": "bob", "idle_s": 1})
tn = classify(noadm)
an = advise(tn, "cs")
chk("非管理员 -> non_admin + run-only + 活跃提示",
    "non_admin" in tn and "user_active" in tn and an["persistence"] == ["run"]
    and "非管理员" in an["notes"], (tn, an))
vm = base_env(vm={"is_vm": True, "signs": ["BIOS: VMware"]})
tv = classify(vm)
chk("VM -> vm 标签 + high", "vm" in tv and advise(tv, "cs")["risk"] == "high", (tv, advise(tv, "cs")))
from yitian.implant.envprobe import collect  # noqa: E402
chk("secprod 大小写不敏感匹配/服务名匹配", secprod.match_products(["MsMpEng.EXE", "zzz"])[0]["name"] == "Microsoft Defender"
    and secprod.match_products(["explorer.exe"], ["windefend"])[0]["name"] == "Microsoft Defender"
    and len(secprod.match_products(["explorer.exe"], ["unknownsvc"])) == 0)
env_local = collect()
chk("envprobe.collect 本机返回必要字段", isinstance(env_local.get("os"), str)
    and env_local.get("lang") == "py" and len(env_local.get("processes", [])) > 0, list(env_local)[:8])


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


TMP = tempfile.mkdtemp(prefix="yjadapt_")
TCP_PORT = free_port()
API_PORT = free_port()
TOKEN = "ADAPT_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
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
PROCS = []


def api_get(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def run_profile_task(sid):
    tid = srv.task(sid, "profile", {})
    def done():
        t = srv.store.get_task(tid)
        return t if t and t.get("status") in (2, 3) else None
    rec = wait_for(done, 12, 0.1)
    out = (rec or {}).get("output") or b""
    if isinstance(out, bytes):
        out = out.decode("utf-8", "replace")
    return rec, out


try:
    # --- Python 载荷：注册带 env，profile API 可见，profile 命令重取 ---
    from mkpayload import make_payload
    py = make_payload(srv, {"name": "adapt_py", "host": "127.0.0.1", "port": TCP_PORT,
                            "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
                            "debug": False, "autopersist": False, "autohide": False})
    p1 = subprocess.Popen([sys.executable, py["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(p1)
    s1 = wait_for(lambda: next((s for s in srv.registry.all()
                                if s.alive and s.hostname and s.pid == p1.pid), None), 20, 0.2)
    chk("Python 载荷上线", bool(s1))
    if s1:
        chk("Python caps 含 adaptive", "adaptive" in s1.caps(), s1.caps())
        st, prof = api_get("/api/sessions/%s/profile" % s1.id)
        chk("Python GET profile 200 且含 env/tags/advice", st == 200 and prof.get("env", {}).get("lang") == "py"
            and isinstance(prof.get("tags"), list) and isinstance(prof.get("advice"), dict), prof if st != 200 else list(prof))
        chk("Python 画像标签含 OS 且建议含 ops_plan", any(x in prof.get("tags", []) for x in ("win10", "win11", "linux"))
            and isinstance(prof.get("advice", {}).get("ops_plan"), list), prof.get("tags"))
        rec, out = run_profile_task(s1.id)
        try:
            pj = json.loads(out.strip())
        except Exception:
            pj = {}
        chk("Python profile 命令返回 JSON 画像", bool(rec) and pj.get("lang") == "py"
            and isinstance(pj.get("processes"), list), out[:120])
    if p1.poll() is None:
        p1.kill()
    try:
        p1.wait(timeout=3)
    except Exception:
        pass

    # --- C# 载荷（Windows）：env/caps/profile 命令，adaptive level 但 auto_ops=False 不执行对抗 ---
    if os.name == "nt" and find_csc()[0]:
        res = build_cs(srv, {"name": "adaptcs1", "host": "127.0.0.1", "port": TCP_PORT,
                             "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
                             "debug": False, "autopersist": False, "autohide": False,
                             "evasion": False, "auto_ops": False, "auto_ops_level": "adaptive",
                             "pack": False, "console": False})
        p2 = subprocess.Popen([res["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        PROCS.append(p2)
        s2 = wait_for(lambda: next((s for s in srv.registry.all()
                                    if s.alive and s.hostname and s.pid == p2.pid), None), 45, 0.2)
        chk("C# 载荷上线且 caps 含 adaptive", bool(s2) and "adaptive" in s2.caps(),
            s2.caps() if s2 else "未上线")
        if s2:
            st, prof2 = api_get("/api/sessions/%s/profile" % s2.id)
            chk("C# GET profile 返回 env/tags/advice", st == 200 and prof2.get("env", {}).get("lang") == "cs"
                and any(x in prof2.get("tags", []) for x in ("win10", "win11"))
                and isinstance(prof2.get("advice", {}).get("ops_plan"), list), prof2.get("tags"))
            rec2, out2 = run_profile_task(s2.id)
            try:
                pj2 = json.loads(out2.strip())
            except Exception:
                pj2 = {}
            chk("C# profile 命令返回 JSON 画像", bool(rec2) and pj2.get("lang") == "cs"
                and "os_version" in pj2, out2[:120])
        if p2.poll() is None:
            p2.kill()
            try:
                p2.wait(timeout=3)
            except Exception:
                pass
finally:
    for p in PROCS:
        try:
            if p.poll() is None:
                p.kill()
        except Exception:
            pass
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/IM", "adaptcs1.exe"],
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
