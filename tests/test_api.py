"""控制台与 REST API 冒烟测试。

覆盖：登录鉴权、/console 页面、会话列表、构建植入体、任务下发与轮询、
WebSocket 事件推送。
"""
import os
import sys
import json
import time
import base64
import socket
import struct
import subprocess
import threading
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.common.config import Config
from yitian.server.core import TeamServer
from yitian.server.listeners import TcpListener
from yitian.server.api import OperatorAPI

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "_run_api")
os.makedirs(RUN, exist_ok=True)

TCP_PORT = 18446
API_PORT = 15001

cfg = Config(os.path.join(RUN, "s.json"))
cfg.data.update({"db_path": os.path.join(RUN, "t.db"),
                 "loot_dir": os.path.join(RUN, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT,
                 "api_host": "127.0.0.1", "debug": True})
cfg.save()

srv = TeamServer(cfg)
import asyncio
loop = asyncio.new_event_loop()
tl = TcpListener(srv, "127.0.0.1", TCP_PORT)
loop.create_task(tl.start())
threading.Thread(target=loop.run_forever, daemon=True).start()

api = OperatorAPI(srv)
api.start()
time.sleep(0.5)
BASE = "http://127.0.0.1:%d" % API_PORT
TOKEN = api.token
print("[*] API on %s" % BASE)

fail = []

def req(path, method="GET", body=None, token=TOKEN):
    url = BASE + path
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            raw = resp.read()
            ct = resp.headers.get("Content-Type", "")
            return resp.status, raw, ct
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Content-Type", "")

# 1) 未授权拒绝
st, _, _ = req("/api/sessions", token="")
print("[1] 无 token -> %d (期望 401)" % st)
if st != 401:
    fail.append("未授权未拒绝")

# 2) 登录
st, raw, _ = req("/api/login", "POST", {"password": TOKEN}, token=None)
print("[2] login -> %d" % st)
if st != 200 or json.loads(raw).get("token") != TOKEN:
    fail.append("登录失败")

# 3) console 页面
st, raw, ct = req("/console", token=None)
print("[3] /console -> %d %s (%d B)" % (st, ct, len(raw)))
if st != 200 or b"<html" not in raw.lower():
    fail.append("console 页面异常")
for _asset in ("/console.css", "/console-core.js", "/console-commands.js",
               "/console-files.js", "/console-build.js", "/console-boot.js"):
    st, raw, ct = req(_asset, token=None)
    if st != 200 or "javascript" not in ct and "css" not in ct:
        fail.append("控制台资源未公开下发: %s -> %d" % (_asset, st))

# 4) 生成植入体
#
# autopersist / autohide 必须显式关掉。这两个键在 Config 里默认 True
# （config.py:158-159），不传就是「首次运行自动写 HKCU\Run + 迁移到隐藏
# 目录」。测试会在本机真实执行这个载荷，于是每跑一次就在 %APPDATA% 下
# 铺一批隐藏副本、往注册表写启动项——跑十次就是十份，且不会自己清。
# 单元测试不该有这种本机副作用。
_build_spec = {
    "name": "api1", "host": "127.0.0.1", "port": TCP_PORT,
    "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0, "debug": True,
    "autopersist": False, "autohide": False}
# 非 Windows 的 CI runner 没有 csc.exe / mono：Linux 轨是单文件 Python，
# 同一套断言可以跨平台跑；Windows 上仍走默认的 C# 轨。
if os.name != "nt":
    _build_spec["lang"] = "linux"
st, raw, _ = req("/api/builds", "POST", _build_spec)
res = json.loads(raw)
print("[4] build -> %d %s (%s B)" % (st, res.get("path", "?")[-40:], res.get("size")))
if st != 200 or not os.path.exists(res.get("path", "")):
    fail.append("构建失败")

# 5) 上线 + 会话列表
# 构建默认走 cs 轨，产物是原生 exe，直接执行。
# 原先这里写的是 [sys.executable, res["path"]]，等于让 Python 解释器
# 去跑一个 PE 文件——解释器把 exe 当脚本读，启动即失败，会话自然
# 永远不上线，表现成「会话未上线 / stats 异常」两个连带失败。
lang = res.get("lang") or _build_spec.get("lang") or "cs"
cmd = [res["path"]] if lang in ("cs", "exe") else [sys.executable, res["path"]]
proc = subprocess.Popen(cmd,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
sess = None
end = time.time() + 20
while time.time() < end:
    st, raw, _ = req("/api/sessions")
    ss = json.loads(raw).get("sessions", [])
    # 必须筛 alive。服务端启动时会把 DB 里上次运行留下的会话装回 registry，
    # 它们有 hostname 但 alive=False。原来只判 hostname，第一次轮询就 break，
    # 任务发给死会话，等 25 秒拿不到输出。
    live = [s for s in ss if s.get("alive") and s.get("hostname")]
    if live:
        sess = live[0]
        break
    time.sleep(0.3)
print("[5] 会话列表 -> %s" % (sess and sess.get("hostname")))
if not sess:
    fail.append("会话未上线")

# 6) 下发任务并轮询结果
if sess:
    st, raw, _ = req("/api/task", "POST", {
        "session": sess["id"], "cmd": "shell",
        "args": {"cmd": "echo CONSOLE_API_OK"}})
    tid = json.loads(raw).get("task_id")
    print("[6] 下发任务 tid=%s" % tid)
    out = ""
    end = time.time() + 25
    while time.time() < end:
        st, raw, _ = req("/api/task/%d" % tid)
        t = json.loads(raw)
        if t.get("status") in (2, 3):
            out = t.get("output") or ""
            break
        time.sleep(0.4)
    print("    输出: %r" % out.strip())
    if "CONSOLE_API_OK" not in out:
        fail.append("任务输出异常")

# 7) 统计
st, raw, _ = req("/api/stats")
stt = json.loads(raw)
print("[7] stats -> %s" % stt)
if stt.get("sessions", 0) < 1:
    fail.append("stats 异常")

# 8) WebSocket 握手 + 收事件
try:
    s = socket.create_connection(("127.0.0.1", API_PORT), timeout=8)
    key = base64.b64encode(os.urandom(16)).decode()
    hs = ("GET /ws?token=%s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "Upgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (TOKEN, key))
    s.sendall(hs.encode())
    head = s.recv(4096)
    ok = b"101" in head.split(b"\r\n")[0]
    print("[8] WS 握手 -> %s" % ("101" if ok else head[:60]))
    if not ok:
        fail.append("WS 握手失败")
    else:
        # 触发一个事件
        srv.registry.publish("session_update", sess["id"] if sess else "x")
        s.settimeout(5)
        frame = s.recv(8192)
        print("    WS 帧长度 %d" % len(frame))
        if len(frame) < 3:
            fail.append("WS 未收到事件")
    s.close()
except Exception as exc:
    print("[8] WS 异常: %s" % exc)
    fail.append("WS 异常")

if os.name == "nt":
    # C# 载荷会拉起看门狗子进程，只杀主进程会留下 api1.exe 锁住下次构建产物。
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                   capture_output=True)
else:
    proc.kill()


def _shutdown():
    """优雅关停事件循环，避免解释器退出时打印 pending task 噪音。

    和 test_p2p 同样的处理：cancel 掉 accept / _handle 之类的残留任务，
    等它们结束再停循环。
    """
    async def _do():
        tasks = [t for t in asyncio.all_tasks()
                 if t is not asyncio.current_task()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        loop.stop()

    loop.create_task(_do())


loop.call_soon_threadsafe(_shutdown)
time.sleep(0.3)
api.stop()

print()
print("RESULT:", "ALL PASS" if not fail else "%d FAILURES: %s" % (len(fail), fail))
sys.exit(1 if fail else 0)
