"""1.0.2 加固项回归：

* `/console` 与 API 响应带安全头（nosniff / X-Frame-Options / Referrer-Policy /
  CSP）；
* `/api/v2` 的 host_label 不再重复主机名（域\用户原样显示）；
* loot_path 用 realpath 阻断 .. 与符号链接逃逸；
* HTTP 线程上限 / TCP 并发上限常量存在；
* serve 启动日志不打印完整 API token（脱敏）。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config  # noqa: E402
from yitian.server.api import OperatorAPI, _ExclusiveHTTPServer  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402
from yitian.server.listeners import TcpListener  # noqa: E402
from yitian.server.registry import Session  # noqa: E402
from yitian.server.transfer import TransferError, loot_path  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


tmp = tempfile.mkdtemp(prefix="yjhard_")
API_PORT = 15102
cfg = Config(os.path.join(tmp, "s.json"))
cfg.data.update({"db_path": os.path.join(tmp, "t.db"),
                 "loot_dir": os.path.join(tmp, "loot"),
                 "api_port": API_PORT, "api_host": "127.0.0.1", "debug": True})
cfg.data["api_token"] = "HARDENING_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
srv = TeamServer(cfg)
api = OperatorAPI(srv)
api.start()
time.sleep(0.6)
BASE = "http://127.0.0.1:%d" % API_PORT


def get(path, token=None, method="GET"):
    req = urllib.request.Request(BASE + path, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


st, hd, body = get("/console")
chk("/console 200 + html", st == 200 and b"<html" in body.lower(), st)
chk("console 带 nosniff", hd.get("X-Content-Type-Options") == "nosniff", hd.get("X-Content-Type-Options"))
chk("console 带 X-Frame-Options=SAMEORIGIN", hd.get("X-Frame-Options") == "SAMEORIGIN", hd.get("X-Frame-Options"))
chk("console 带 Referrer-Policy", hd.get("Referrer-Policy") == "no-referrer", hd.get("Referrer-Policy"))
csp = hd.get("Content-Security-Policy", "")
chk("console 带 CSP（default-src self + frame-ancestors none）",
    "default-src 'self'" in csp and "frame-ancestors 'none'" in csp, csp)

st, hd, body = get("/api/sessions", token=api.token)
chk("API 带鉴权 200", st == 200, st)
chk("API 响应带 nosniff", hd.get("X-Content-Type-Options") == "nosniff", hd.get("X-Content-Type-Options"))
chk("API 响应带 X-Frame-Options", hd.get("X-Frame-Options") == "SAMEORIGIN", hd.get("X-Frame-Options"))

st, hd, _ = get("/api/sessions", token="", method="OPTIONS")
chk("OPTIONS 204 + 安全头", st == 204 and hd.get("X-Content-Type-Options") == "nosniff", (st, hd.get("X-Content-Type-Options")))

# ---- host_label ----
def label(hostname, username, ip="1.2.3.4"):
    s = Session("t1")
    s.hostname, s.username, s.ip = hostname, username, ip
    s.meta = {"lang": "cs"}
    return api._v2_session(s)["host_label"]


chk("域\\用户原样显示（不重复主机名）", label("DESKTOP-QETA5LS", "DESKTOP-QETA5LS\\lenovo") == "DESKTOP-QETA5LS\\lenovo",
    label("DESKTOP-QETA5LS", "DESKTOP-QETA5LS\\lenovo"))
chk("域账号原样显示", label("PC01", "CORP\\alice") == "CORP\\alice")
chk("裸用户名补主机名前缀", label("PC01", "alice") == "PC01\\alice", label("PC01", "alice"))
chk("无用户名用主机名", label("PC01", "") == "PC01")
chk("全空显示未知主机", label("", "", "") == "未知主机")

# ---- loot_path ----
loot = cfg.loot_dir
os.makedirs(loot, exist_ok=True)
with open(os.path.join(loot, "ok.txt"), "w") as fh:
    fh.write("x")
fake = types.SimpleNamespace(cfg=cfg)
chk("loot 正常文件可解析", loot_path(fake, "ok.txt").endswith("ok.txt"))
outside = os.path.join(tmp, "outside.txt")
with open(outside, "w") as fh:
    fh.write("secret")
try:
    loot_path(fake, "..\\outside.txt" if os.name == "nt" else "../outside.txt")
    chk("loot 拒绝 .. 穿越", False)
except TransferError:
    chk("loot 拒绝 .. 穿越", True)
try:
    link = os.path.join(loot, "escape.txt")
    os.symlink(outside, link)
    try:
        loot_path(fake, "escape.txt")
        chk("loot 拒绝符号链接逃逸", False)
    except TransferError:
        chk("loot 拒绝符号链接逃逸", True)
except (OSError, NotImplementedError) as exc:
    print("SKIP 符号链接用例（当前账户无创建链接权限）: %s" % type(exc).__name__)

chk("HTTP 服务带线程上限", getattr(_ExclusiveHTTPServer, "request_cap", 0) >= 64)
chk("TCP 监听带并发上限", getattr(TcpListener, "MAX_CONNS", 0) >= 64)

api.stop()

# ---- serve 启动日志脱敏 ----
home = os.path.join(tmp, "home")
os.makedirs(os.path.join(home, ".yitian"), exist_ok=True)
TOKEN = "SECRET_TOKEN_abcdefghijklmnopqrstuvwxyz0123456789"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


tp, hp, ap = free_port(), free_port(), free_port()
with open(os.path.join(home, ".yitian", "server.json"), "w", encoding="utf-8") as fh:
    json.dump({"server_name": "t", "bind_host": "127.0.0.1", "api_host": "127.0.0.1",
               "tcp_port": tp, "http_port": hp, "api_port": ap, "https_port": 0,
               "dns_port": 53, "api_token": TOKEN,
               "db_path": os.path.join(home, ".yitian", "y.db"),
               "loot_dir": os.path.join(home, ".yitian", "loot"),
               "default_payload_host": "127.0.0.1"}, fh)
env = dict(os.environ)
env.update({"HOME": home, "USERPROFILE": home, "PYTHONIOENCODING": "utf-8",
            "PYTHONUNBUFFERED": "1"})
proc = subprocess.Popen([sys.executable, "-m", "yitian.server.cli", "serve"],
                        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
lines = []
ready = False
try:
    end = time.time() + 25
    while time.time() < end and proc.poll() is None:
        line = proc.stdout.readline()
        if not line:
            time.sleep(0.05)
            continue
        text = line.decode("utf-8", "replace").rstrip()
        lines.append(text)
        if "就绪" in text:
            ready = True
            break
finally:
    try:
        proc.terminate()
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
blob = "\n".join(lines)
chk("serve 启动到就绪", ready, blob[-300:])
chk("serve 日志不含完整 token", TOKEN not in blob)
chk("serve 日志显示脱敏提示", "已脱敏" in blob)
chk("serve 日志打印加密后端", "加密后端" in blob, blob[-300:])

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
