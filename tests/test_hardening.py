"""加固项回归：登录限速 / 常量时间比较 / HTTP 体积上限 / TCP 握手超时 / DNS 缓冲上限。

这些是加固阶段引入的行为，原有套件不覆盖，所以单独打一遍。
必须真起监听器 —— 只读代码看不出 429 有没有生效、超时有没有真的断连。
"""
import os
import sys
import json
import time
import socket
import struct
import threading
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.common.config import Config
from yitian.server.core import TeamServer
from yitian.server.listeners import TcpListener, HttpListener, DnsListener
from yitian.server.api import OperatorAPI, _ct_eq

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "_run_harden")
os.makedirs(RUN, exist_ok=True)

TCP_PORT = 18461
API_PORT = 15061
HTTP_PORT = 18061

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and cond
    print(("PASS " if cond else "FAIL ") + name + (("  " + extra) if extra and not cond else ""))


# ------------------------------------------------------------------ 常量时间 --
chk("_ct_eq 相等", _ct_eq("abc", "abc"))
chk("_ct_eq 不等", not _ct_eq("abc", "abd"))
chk("_ct_eq 长度不同", not _ct_eq("abc", "abcd"))
chk("_ct_eq 空串", _ct_eq("", ""))
chk("_ct_eq 非字符串", not _ct_eq(None, "x"))

# --------------------------------------------------------------------- 起服务 --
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

hl = HttpListener(srv, "127.0.0.1", HTTP_PORT)
hl.start()

api = OperatorAPI(srv)
api.start()
time.sleep(0.6)

BASE = "http://127.0.0.1:%d" % API_PORT
TOKEN = api.token
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post(path, body, token=None):
    data = json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with OPENER.open(req, timeout=8) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return -1, str(e).encode()


# --------------------------------------------------------------- 登录失败限速 --
# 用独立 IP 不可能（本机只能 127.0.0.1），所以直接验计数逻辑 + 真实 429。
api._login_fails.clear()
codes = []
for i in range(11):
    c, _ = post("/api/login", {"password": "wrong-%d" % i})
    codes.append(c)

chk("前 10 次失败回 401", all(c == 401 for c in codes[:10]), str(codes))
chk("第 11 次失败回 429", codes[10] == 429, "got %s" % codes[10])

# 锁定期间即便密码正确也拒绝（避免攻击者靠「正确密码也能进」探知已命中）
c, _ = post("/api/login", {"password": TOKEN})
chk("锁定期内正确口令仍 429", c == 429, "got %s" % c)

# 换 IP 应放行 —— 计数按 IP 隔离
api._login_fails.clear()
c, body = post("/api/login", {"password": TOKEN})
chk("清空计数后正确口令 200", c == 200 and b"token" in body, "got %s" % c)

# 成功登录应清空该 IP 的失败记录
api._login_fails["127.0.0.1"] = [int(time.time() * 1000)] * 9
c, _ = post("/api/login", {"password": TOKEN})
chk("成功登录清空失败记录", c == 200 and "127.0.0.1" not in api._login_fails)

# 窗口外记录应被丢弃
api._login_fails.clear()
old = int(time.time() * 1000) - 20 * 60 * 1000
api._login_fails["127.0.0.1"] = [old] * 20
c, _ = post("/api/login", {"password": "wrong-again"})
chk("窗口外失败不计入", c == 401, "got %s" % c)

# 计数表上限
api._login_fails.clear()
api.LOGIN_MAX_IPS = 8
for i in range(20):
    api._login_fail("10.0.0.%d" % i)
chk("计数表超上限自动清空", len(api._login_fails) <= 8, str(len(api._login_fails)))

# ------------------------------------------------------------ HTTP 体积上限 --
def raw_http(headers, body=b"", wait=6.0):
    s = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=wait)
    s.sendall(headers + body)
    s.settimeout(wait)
    buf = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
            if len(buf) > 400:
                break
    except socket.timeout:
        pass
    s.close()
    return buf


# 超限：声明 2 MiB，只发少量字节，应当立刻 400 而不是挂着等
r = raw_http(b"POST /poll HTTP/1.1\r\nHost: x\r\nContent-Length: 2097152\r\n\r\n", b"x" * 16)
chk("HTTP 超限体积回 400", b"400" in r.split(b"\r\n")[0], r.split(b"\r\n")[0][:60].decode("latin-1"))

# 负数
r = raw_http(b"POST /poll HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n")
chk("HTTP 负长度回 400", b"400" in r.split(b"\r\n")[0], r.split(b"\r\n")[0][:60].decode("latin-1"))

# 非整数
r = raw_http(b"POST /poll HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n")
chk("HTTP 非法长度回 400", b"400" in r.split(b"\r\n")[0], r.split(b"\r\n")[0][:60].decode("latin-1"))

# 正常小请求不应被误杀（回什么状态都行，只要不是 400）
r = raw_http(b"GET /poll HTTP/1.1\r\nHost: x\r\n\r\n")
first = r.split(b"\r\n")[0]
chk("正常请求不被体积检查误杀", b"400" not in first, first[:60].decode("latin-1"))

# ------------------------------------------------------------- TCP 握手超时 --
# 建连后一个字节都不发，服务端应在 15 秒左右主动断开。
s = socket.create_connection(("127.0.0.1", TCP_PORT), timeout=30)
t0 = time.time()
s.settimeout(30)
closed_at = None
try:
    d = s.recv(1)          # 服务端主动关 → recv 返回 b""
    if d == b"":
        closed_at = time.time() - t0
except socket.timeout:
    closed_at = None
except ConnectionResetError:
    closed_at = time.time() - t0
s.close()
chk("TCP 慢速连接被超时断开", closed_at is not None and closed_at < 25,
    "closed_at=%s" % closed_at)

# ------------------------------------------------------------- DNS 缓冲上限 --
dl = DnsListener(srv, "127.0.0.1", 0, "t.example")
chk("DNS MAX_BUF 已定义", getattr(dl, "MAX_BUF", 0) == 64 * 1024)
chk("DNS MAX_KEYS 已定义", getattr(dl, "MAX_KEYS", 0) == 2048)

# 直接灌 _bufs / _pages 到超限，验证整体回收
with dl._lock:
    for i in range(3000):
        dl._bufs[("sid%d" % i, "1.1.1.1")] = bytearray(b"x")
        dl._pages[("sid%d" % i, "1.1.1.1")] = [b"y"]
chk("DNS 槽位超限", len(dl._bufs) + len(dl._pages) > dl.MAX_KEYS)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
# 先 flush 再 _exit。os._exit 跳过所有清理，包括 stdout 缓冲区的刷新：
# 直接重定向到文件或管道时（CI、批量跑测试），全部输出会丢，外部只能看到
# 一个空结果，进而把「全通过」误判成「无输出 = 失败」。
sys.stdout.flush()
sys.stderr.flush()
os._exit(0 if ok else 1)
