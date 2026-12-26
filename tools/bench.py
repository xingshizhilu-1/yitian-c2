#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""短/长稳基准（P2-5）：本地回环 team server + Python 植入体端到端压测。

用法：
    python tools/bench.py --duration 30                  # 30 秒冒烟
    python tools/bench.py --duration 7200 --out bench_2h.json    # 2 小时长稳
    python tools/bench.py --duration 86400 --out bench_24h.json  # 24 小时长稳

测量内容（全部本地 127.0.0.1，不触外网）：
    * HTTP API `GET /api/v2/state` 延迟分位；
    * 真实 Python 植入体（tests/helpers/mkpayload）任务 round-trip：`shell echo`；
    * 进程内存 RSS 与句柄/FD 数量（每秒采样，给出起止与增长）；
    * 错误计数（任何 API 非 200 / 任务失败 / 连接异常）。

输出：stdout 末行打印 JSON 摘要；`--out` 另存一份。任何错误都会让退出码非 0
（长稳运行用来看是否出现泄漏 / 抖动 / 断连）。CI 只在 quality job 跑 3 秒冒烟。
"""
import argparse
import asyncio
import json
import os
import statistics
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
sys.path.insert(0, os.path.join(ROOT, "tools"))

from yitian.common.config import Config  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402
from yitian.server.listeners import TcpListener  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from mkpayload import make_payload  # noqa: E402


def _free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _proc_stats():
    """返回 (rss_mb, handles_or_fds)。跨平台，失败返回 (None, None)。"""
    rss = fds = None
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]
            k32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                                   wintypes.DWORD]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE,
                                                  ctypes.POINTER(wintypes.DWORD)]
            k32.GetProcessHandleCount.restype = wintypes.BOOL
            h = k32.GetCurrentProcess()
            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                rss = round(pmc.WorkingSetSize / 1048576.0, 2)
            cnt = wintypes.DWORD(0)
            if k32.GetProcessHandleCount(h, ctypes.byref(cnt)):
                fds = int(cnt.value)
        else:
            with open("/proc/self/statm", "r") as fh:
                pages = int(fh.read().split()[1])
            rss = round(pages * os.sysconf("SC_PAGE_SIZE") / 1048576.0, 2)
            fds = len(os.listdir("/proc/self/fd"))
    except Exception:
        pass
    return rss, fds


def _pct(vals, p):
    if not vals:
        return None
    vals = sorted(vals)
    k = min(len(vals) - 1, max(0, int(round((p / 100.0) * (len(vals) - 1)))))
    return round(vals[k], 2)


def main(argv):
    ap = argparse.ArgumentParser(description="yitian 本地回环基准 / 长稳")
    ap.add_argument("--duration", type=float, default=10.0, help="运行秒数（2h=7200, 24h=86400）")
    ap.add_argument("--out", default="", help="结果 JSON 输出路径")
    ap.add_argument("--tasks-per-sec", type=float, default=20.0, help="任务下发速率上限")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    tmp = tempfile.mkdtemp(prefix="yjbench_")
    tcp_port, api_port = _free_port(), _free_port()
    token = "BENCH_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
    cfg = Config(os.path.join(tmp, "server.json"))
    cfg.data.update({"db_path": os.path.join(tmp, "t.db"), "loot_dir": os.path.join(tmp, "loot"),
                     "tcp_port": tcp_port, "api_port": api_port, "api_host": "127.0.0.1"})
    cfg.data["api_token"] = token
    srv = TeamServer(cfg)
    loop = asyncio.new_event_loop()
    tl = TcpListener(srv, "127.0.0.1", tcp_port)
    loop.create_task(tl.start())
    threading.Thread(target=loop.run_forever, daemon=True).start()
    api = OperatorAPI(srv)
    api.start()
    time.sleep(0.5)

    res = make_payload(srv, {"name": "bench1", "host": "127.0.0.1", "port": tcp_port,
                             "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0})
    env = dict(os.environ)
    env["YJ_NO_LOCK"] = "1"
    proc = subprocess.Popen([sys.executable, res["path"]], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    BASE = "http://127.0.0.1:%d" % api_port
    errors = []
    sess = None
    t_wait = time.time()
    while time.time() - t_wait < 20:
        for s in srv.registry.all():
            if s.alive and s.hostname:
                sess = s
        if sess:
            break
        time.sleep(0.1)
    if not sess:
        proc.kill()
        api.stop()
        print(json.dumps({"ok": False, "error": "payload 未上线"}))
        return 2

    def call(method, path, body=None, timeout=10):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(BASE + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return r.status, raw, (time.time() - t0) * 1000.0
        except Exception as exc:
            return 0, str(exc).encode(), (time.time() - t0) * 1000.0

    # 预热
    for _ in range(3):
        call("GET", "/api/v2/state")
    mem0, fd0 = _proc_stats()
    samples = [(time.time(), mem0, fd0)]
    api_lat, task_lat = [], []
    api_ok = api_err = task_ok = task_err = 0
    end = time.time() + max(1.0, args.duration)
    last_sample = time.time()
    next_task = time.time()
    min_interval = 1.0 / max(0.1, args.tasks_per_sec)
    while time.time() < end:
        # HTTP API 延迟
        st, raw, lat = call("GET", "/api/v2/state")
        if st == 200:
            api_ok += 1
            api_lat.append(lat)
        else:
            api_err += 1
            if len(errors) < 20:
                errors.append("api %s %s" % (st, raw[:120]))
        # 任务 round-trip（限制速率）
        now = time.time()
        if now >= next_task and now < end:
            next_task = now + min_interval
            st, raw, _ = call("POST", "/api/task",
                              {"session": sess.id, "cmd": "shell",
                               "args": {"cmd": "echo BENCH_OK"}})
            tid = None
            if st == 200:
                try:
                    tid = json.loads(raw).get("task_id")
                except Exception:
                    pass
            if tid is None:
                task_err += 1
                if len(errors) < 20:
                    errors.append("task submit %s %s" % (st, raw[:120]))
            else:
                t1 = time.time()
                ok = False
                while time.time() - t1 < 8:
                    st2, raw2, _ = call("GET", "/api/task/%s" % tid)
                    if st2 == 200:
                        try:
                            tj = json.loads(raw2)
                        except Exception:
                            tj = {}
                        if tj.get("status") in (2, 3):
                            ok = tj.get("status") == 2 and "BENCH_OK" in str(tj.get("output") or "")
                            break
                    time.sleep(0.01)
                if ok:
                    task_ok += 1
                    task_lat.append((time.time() - t1) * 1000.0)
                else:
                    task_err += 1
                    if len(errors) < 20:
                        errors.append("task %s timeout/失败" % tid)
        if time.time() - last_sample >= 1.0:
            m, f = _proc_stats()
            samples.append((time.time(), m, f))
            last_sample = time.time()
        time.sleep(0.002)

    mem1, fd1 = _proc_stats()
    samples.append((time.time(), mem1, fd1))
    try:
        proc.kill()
        proc.wait(timeout=5)
    except Exception:
        pass
    try:
        api.stop()
    except Exception:
        pass

    out = {
        "ok": api_err == 0 and task_err == 0 and api_ok > 0 and task_ok > 0,
        "duration_s": round(args.duration, 1),
        "api_requests": api_ok, "api_errors": api_err,
        "api_latency_ms": {"p50": _pct(api_lat, 50), "p95": _pct(api_lat, 95), "p99": _pct(api_lat, 99)},
        "tasks_ok": task_ok, "tasks_err": task_err,
        "task_latency_ms": {"p50": _pct(task_lat, 50), "p95": _pct(task_lat, 95), "p99": _pct(task_lat, 99)},
        "rss_mb": {"start": mem0, "end": mem1,
                   "delta": round((mem1 - mem0), 2) if (mem0 is not None and mem1 is not None) else None,
                   "peak": max([s[1] for s in samples if s[1] is not None] or [None]) if any(s[1] is not None for s in samples) else None},
        "handles": {"start": fd0, "end": fd1,
                    "delta": (fd1 - fd0) if (fd0 is not None and fd1 is not None) else None},
        "errors": errors[:20],
    }
    line = json.dumps(out, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(line + "\n")
    if not args.quiet:
        print(line)
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
