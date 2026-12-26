"""端到端联调：起服务端 -> 生成植入体 -> 植入体上线 -> 下发任务 -> 校验输出。

用一个独立临时目录，不污染 ~/.yitian。
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "helpers"))

# 用系统临时目录，不再在仓库里建 tests/_run 再 rmtree。
# 原写法有两个问题：路径写死盘符导致换机即失败；rmtree 的目标在仓库内，
# 万一 ROOT 推导错就会删到真实文件。mkdtemp 由 OS 保证唯一且可写。
TMP = tempfile.mkdtemp(prefix="yj_e2e_")

from yitian.common.config import Config
from yitian.server.core import TeamServer
from mkpayload import make_payload
from yitian.server.api import OperatorAPI
from yitian.server.listeners import HttpListener, TcpListener
import asyncio
import threading

CFG_PATH = os.path.join(TMP, "server.json")
cfg = Config(CFG_PATH)
cfg.data["db_path"] = os.path.join(TMP, "t.db")
cfg.data["loot_dir"] = os.path.join(TMP, "loot")
cfg.data["tcp_port"] = 18443
cfg.data["http_port"] = 18080
cfg.data["api_port"] = 15000
cfg.data["api_token"] = "testtoken"
cfg.data["debug"] = True
cfg.save()

srv = TeamServer(cfg)
print("[*] server pub:", srv.server_pub.hex())

loop = asyncio.new_event_loop()
tcp = TcpListener(srv, "127.0.0.1", cfg.tcp_port)
loop.create_task(tcp.start())
threading.Thread(target=loop.run_forever, daemon=True).start()
http = HttpListener(srv, "127.0.0.1", cfg.http_port)
http.start()
api = OperatorAPI(srv)
api.start()
time.sleep(0.6)
print("[*] listeners up")

res = make_payload(srv, {"name": "t1", "host": "127.0.0.1",
                         "port": cfg.tcp_port, "transport": "tcp",
                         "mode": "session", "sleep": 2, "jitter": 0})
print("[*] payload:", res["path"], res["size"], "bytes")

proc = subprocess.Popen([sys.executable, res["path"]],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

# 等待上线
sess = None
for _ in range(80):
    time.sleep(0.25)
    alls = srv.registry.all()
    if alls:
        sess = alls[0]
        break
if not sess:
    print("[!] 植入体未上线，输出：")
    proc.kill()
    print(proc.stdout.read().decode("utf-8", "replace"))
    sys.exit(1)

print("[+] 上线:", sess.id, sess.hostname, sess.username, sess.os)

def _txt(v):
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("utf-8", "replace")
    return str(v)


def wait_task(tid, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        t = srv.store.get_task(tid)
        if t and t["status"] == 2:
            return t
        time.sleep(0.2)
    return srv.store.get_task(tid)

ok = True

# 1) shell
tid = srv.task(sess.id, "shell", {"cmd": "echo YITIAN_E2E_OK"})
t = wait_task(tid)
out = _txt(t["output"])
print("[1] shell 输出:", out.strip()[:200])
ok = ok and "YITIAN_E2E_OK" in out

# 2) sysinfo
tid = srv.task(sess.id, "sysinfo")
t = wait_task(tid)
out = _txt(t["output"])
print("[2] sysinfo:", out.replace("\n", " ")[:160])
ok = ok and "hostname" in out

# 3) 写文件 + 读文件
tmpf = os.path.join(TMP, "hello.txt")
tid = srv.task(sess.id, "upload", {"path": tmpf, "data": b"payload-data-123"})
wait_task(tid)
tid = srv.task(sess.id, "cat", {"path": tmpf})
t = wait_task(tid)
ok = ok and _txt(t["output"]) == "payload-data-123"
print("[3] upload/cat:", _txt(t["output"]))

# 4) ls
tid = srv.task(sess.id, "ls", {"path": TMP})
t = wait_task(tid)
ok = ok and "hello.txt" in _txt(t["output"])
print("[4] ls ok:", "hello.txt" in _txt(t["output"]))

# 5) API 校验
import urllib.request
req = urllib.request.Request("http://127.0.0.1:%d/api/sessions" % cfg.api_port,
                             headers={"Authorization": "Bearer testtoken"})
data = urllib.request.urlopen(req, timeout=5).read()
ok = ok and sess.id.encode() in data
print("[5] API sessions:", data.decode()[:120])

# 6) 错误 token 必须 401
try:
    req = urllib.request.Request("http://127.0.0.1:%d/api/sessions" % cfg.api_port,
                                 headers={"Authorization": "Bearer wrong"})
    urllib.request.urlopen(req, timeout=5)
    ok = False
    print("[6] FAIL: 错误 token 竟然通过")
except Exception as exc:
    print("[6] 错误 token 被拒:", "401" in str(exc) or "Unauthorized" in str(exc))

proc.kill()
proc.wait()
print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
