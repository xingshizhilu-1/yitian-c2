"""1.0.5 安全边界：CORS 白名单 + 管理面请求体上限。

* 默认 cors_origins 为空：任何 Origin 都不下发 Access-Control-Allow-Origin，
  只保留同源调用；OPTIONS 仍需 204（预检不报错，浏览器自行拦截）。
* 配置白名单后：只有列表内的 Origin 被回显；配置 "*" 才通配。
* 默认 max_body_mb=32；超限请求立即 413 + ERR_BODY_TOO_LARGE + trace_id，
  不读请求体（用原始 socket 只发 headers 验证）。
"""
import json
import os
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config, ConfigError, validate_config  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


tmp = tempfile.mkdtemp(prefix="yjcors_")
API_PORT = 15105
TOKEN = "CORS_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(tmp, "s.json"))
cfg.data.update({"db_path": os.path.join(tmp, "t.db"), "loot_dir": os.path.join(tmp, "loot"),
                 "api_port": API_PORT, "api_host": "127.0.0.1"})
cfg.data["api_token"] = TOKEN
chk("默认配置: max_body_mb=32 / cors_origins 为空",
    cfg.data.get("max_body_mb") == 32 and cfg.data.get("cors_origins") == "")
try:
    validate_config(cfg)
    chk("默认配置通过 validate_config", True)
except ConfigError as exc:
    chk("默认配置通过 validate_config", False, exc)

# 校验器拒绝非法值
for label, k, v in (("max_body_mb=0 被拒", "max_body_mb", 0),
                    ("max_body_mb=999 被拒", "max_body_mb", 999),
                    ("cors_origins=ftp:// 被拒", "cors_origins", "ftp://x.example")):
    c2 = Config(os.path.join(tmp, "bad.json"))
    c2.data["api_token"] = "x" * 40
    c2.data["db_path"] = os.path.join(tmp, "y.db")
    c2.data["loot_dir"] = os.path.join(tmp, "l")
    c2.data[k] = v
    try:
        validate_config(c2)
        chk(label, False)
    except ConfigError as exc:
        chk(label, k in str(exc), str(exc)[:100])

srv = TeamServer(cfg)
api = OperatorAPI(srv)
api.start()
time.sleep(0.6)
BASE = "http://127.0.0.1:%d" % API_PORT


def call(method, path, origin=None, token=None, body=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if origin is not None:
        headers["Origin"] = origin
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


# 1) 默认：无 Origin 时既无 ACAO 也不必有 Vary
st, hd, _ = call("GET", "/api/sessions", token=TOKEN)
chk("无 Origin: 200 且无 ACAO", st == 200 and "access-control-allow-origin" not in hd, (st, hd.get("access-control-allow-origin")))

# 2) 默认：跨域 Origin 不回显 ACAO，带 Vary: Origin
st, hd, _ = call("GET", "/api/sessions", origin="http://evil.example", token=TOKEN)
chk("默认拒绝跨域: 无 ACAO + Vary: Origin",
    st == 200 and "access-control-allow-origin" not in hd and hd.get("vary") == "Origin",
    (hd.get("access-control-allow-origin"), hd.get("vary")))

# 3) 默认：OPTIONS 预检仍是 204，但不给 ACAO
st, hd, _ = call("OPTIONS", "/api/sessions", origin="http://evil.example")
chk("默认 OPTIONS: 204 且无 ACAO",
    st == 204 and "access-control-allow-origin" not in hd, (st, hd.get("access-control-allow-origin")))

# 4) 白名单：只回显列表内 Origin
api.cors_origins = ["https://gui.example", "http://127.0.0.1:8081"]
st, hd, _ = call("GET", "/api/sessions", origin="https://gui.example", token=TOKEN)
chk("白名单内 Origin 被回显",
    st == 200 and hd.get("access-control-allow-origin") == "https://gui.example"
    and hd.get("vary") == "Origin", hd.get("access-control-allow-origin"))
st, hd, _ = call("OPTIONS", "/api/sessions", origin="https://gui.example")
chk("白名单内 OPTIONS: 204 + ACAO + Allow-Methods",
    st == 204 and hd.get("access-control-allow-origin") == "https://gui.example"
    and "Authorization" in (hd.get("access-control-allow-headers") or ""), st)
st, hd, _ = call("GET", "/api/sessions", origin="http://evil.example", token=TOKEN)
chk("白名单外 Origin 不回显 ACAO",
    st == 200 and "access-control-allow-origin" not in hd, hd.get("access-control-allow-origin"))

# 5) 显式 "*" 才通配
api.cors_origins = ["*"]
st, hd, _ = call("GET", "/api/stats", origin="http://any.example", token=TOKEN)
chk("显式 \"*\" 才通配", st == 200 and hd.get("access-control-allow-origin") == "*", hd.get("access-control-allow-origin"))
api.cors_origins = []


def raw_post(path, headers, expect_status=None):
    s = socket.create_connection(("127.0.0.1", API_PORT), timeout=4)
    req = "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\n%s\r\n" % (path, headers)
    s.sendall(req.encode())
    s.settimeout(4)
    buf = b""
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            buf += d
            if b"\r\n\r\n" in buf:
                head, _, body = buf.partition(b"\r\n\r\n")
                cl = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":", 1)[1].strip())
                if len(body) >= cl:
                    break
    except Exception:
        pass
    s.close()
    return buf


handler_cls = api._httpd.RequestHandlerClass
orig_limit = handler_cls._MAX_BODY
try:
    handler_cls._MAX_BODY = 100
    hdrs = ("Authorization: Bearer %s\r\nContent-Type: application/json\r\n"
            "Content-Length: 200\r\n\r\n" % TOKEN)
    buf = raw_post("/api/task", hdrs)
    head, _, body = buf.partition(b"\r\n\r\n")
    chk("超过请求体上限立即 413（未发送 body 也已拒绝）",
        b" 413 " in head.split(b"\r\n")[0], head[:80])
    try:
        j = json.loads(body.decode("utf-8"))
    except Exception:
        j = {}
    chk("413 错误体: ERR_BODY_TOO_LARGE + trace_id + error",
        j.get("error_code") == "ERR_BODY_TOO_LARGE" and bool(j.get("trace_id")) and j.get("error"), j)
    # 小请求体在限额内正常通过
    st, hd, raw = call("POST", "/api/pivot", token=TOKEN, body={"session": ""})
    chk("限额内的小请求正常 200", st == 200, st)
finally:
    handler_cls._MAX_BODY = orig_limit

chk("默认上限为 32MB", api.max_body_bytes == 32 * 1024 * 1024, api.max_body_bytes)
api.stop()
print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
