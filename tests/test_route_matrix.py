"""P0-6 残余验证：路由 × 鉴权 / 安全头矩阵。

遍历 `yitian/server/api/router.py` 能命中的全部路由（44 条样例），不带 token
一律 401，且响应体保留 `error` 并新增 `error_code` / `trace_id`，安全响应头齐全；
带 token 访问不存在路径 → 404 + ERR_NOT_FOUND；OPTIONS 预检 204 + 安全头。
"""
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


tmp = tempfile.mkdtemp(prefix="yjmatrix_")
API_PORT = 15103
TOKEN = "MATRIX_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(tmp, "s.json"))
cfg.data.update({"db_path": os.path.join(tmp, "t.db"),
                 "loot_dir": os.path.join(tmp, "loot"),
                 "api_port": API_PORT, "api_host": "127.0.0.1"})
cfg.data["api_token"] = TOKEN
srv = TeamServer(cfg)
api = OperatorAPI(srv)
api.start()
time.sleep(0.6)
BASE = "http://127.0.0.1:%d" % API_PORT


def call(method, path, token=None, body=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


# 覆盖 router.py 六个分发分支的全部路径（含方法区分的 POST-only 路由）
ROUTES = [
    ("GET", "/api/ping"), ("GET", "/api/sessions"), ("GET", "/api/sessions/abc"),
    ("DELETE", "/api/sessions/abc"), ("GET", "/api/packs"), ("GET", "/api/pivot"),
    ("POST", "/api/pivot"), ("POST", "/api/pivot/test"),
    ("POST", "/api/extend"), ("POST", "/api/task"), ("GET", "/api/task/1"),
    ("GET", "/api/tasks"), ("GET", "/api/events"),
    ("GET", "/api/bootstrap"), ("POST", "/api/bootstrap"),
    ("DELETE", "/api/bootstrap/demo"),
    ("GET", "/api/term"), ("GET", "/api/term/t1"),
    ("POST", "/api/term/open"), ("POST", "/api/term/input"),
    ("POST", "/api/term/resize"), ("POST", "/api/term/signal"),
    ("POST", "/api/term/close"),
    ("GET", "/api/xfer"), ("GET", "/api/xfer/x1"),
    ("POST", "/api/xfer/get"), ("POST", "/api/xfer/put"),
    ("POST", "/api/xfer/cancel"),
    ("GET", "/api/sessions/abc/profile"),
    ("GET", "/api/sessions/abc/relay_candidates"),
    ("GET", "/api/topology"),
    ("POST", "/api/desk/open"), ("POST", "/api/desk/tune"),
    ("POST", "/api/desk/input"), ("POST", "/api/desk/close"),
    ("GET", "/api/desk/d1"),
    ("GET", "/api/update"), ("GET", "/api/update/u1"),
    ("POST", "/api/update"),
    ("GET", "/api/builds"), ("POST", "/api/builds"),
    ("GET", "/api/loot"), ("GET", "/api/loot/x"), ("DELETE", "/api/loot/x"),
    ("POST", "/api/ls"), ("DELETE", "/api/bait/x"), ("GET", "/api/payloads/x"),
    ("GET", "/api/payloads"), ("GET", "/api/deliver/kinds"), ("POST", "/api/upload"),
    ("GET", "/api/bait"), ("POST", "/api/deliver"), ("POST", "/api/share"),
    ("POST", "/api/pull"), ("POST", "/api/push"), ("POST", "/api/grab"),
    ("POST", "/api/collect"), ("GET", "/api/stats"), ("GET", "/api/env"),
    ("GET", "/api/v2"), ("GET", "/api/v2/state"), ("GET", "/api/v2/sessions"),
    ("GET", "/api/v2/sessions/abc"), ("GET", "/api/v2/commands"),
    ("POST", "/api/v2/task"), ("GET", "/api/v2/tasks"), ("GET", "/api/v2/tasks/1"),
    ("GET", "/api/v2/builds"), ("POST", "/api/v2/builds"), ("GET", "/api/v2/stats"),
]

bad = []
for method, path in ROUTES:
    st, hd, raw = call(method, path)
    if st != 401:
        bad.append("%s %s -> %s (期望 401)" % (method, path, st))
        continue
    try:
        j = json.loads(raw)
    except Exception:
        j = {}
    if j.get("error_code") != "ERR_AUTH_REQUIRED" or not j.get("trace_id") or "error" not in j:
        bad.append("%s %s 错误体缺字段: %s" % (method, path, str(j)[:80]))
    if (hd.get("X-Content-Type-Options") != "nosniff"
            or hd.get("X-Frame-Options") != "SAMEORIGIN"
            or hd.get("Referrer-Policy") != "no-referrer"):
        bad.append("%s %s 安全头缺失" % (method, path))
chk("全路由未授权 = 401 + 错误码/trace_id + 安全头（%d 条）" % len(ROUTES), not bad, bad[:6])

# 带 token：未知路径 404，错误体带 ERR_NOT_FOUND 与 trace_id
st, hd, raw = call("GET", "/api/definitely-not-exist", token=TOKEN)
j = json.loads(raw) if raw else {}
chk("未知路径 404 + ERR_NOT_FOUND + trace_id",
    st == 404 and j.get("error_code") == "ERR_NOT_FOUND" and bool(j.get("trace_id")), (st, j))
chk("404 响应带安全头", hd.get("X-Content-Type-Options") == "nosniff" and hd.get("X-Frame-Options") == "SAMEORIGIN")

# 方法不匹配（GET /api/task 只支持 POST）→ 与原语义一致：404 未知接口
st, hd, raw = call("GET", "/api/task", token=TOKEN)
j = json.loads(raw) if raw else {}
chk("方法不匹配 -> 404（保持原语义）", st == 404 and j.get("error_code") == "ERR_NOT_FOUND", (st, j))

# OPTIONS 预检无 token 也放行 204 + 安全头
st, hd, raw = call("OPTIONS", "/api/v2/state")
chk("OPTIONS 预检 204 + 安全头",
    st == 204 and hd.get("X-Content-Type-Options") == "nosniff" and hd.get("X-Frame-Options") == "SAMEORIGIN", st)

# 登录失败：401 ERR_AUTH_INVALID；登录成功：200 token
st, hd, raw = call("POST", "/api/login", body={"password": "wrong-password"})
j = json.loads(raw) if raw else {}
chk("登录失败 401 + ERR_AUTH_INVALID + trace_id",
    st == 401 and j.get("error_code") == "ERR_AUTH_INVALID" and bool(j.get("trace_id")), (st, j))
st, hd, raw = call("POST", "/api/login", body={"password": TOKEN})
j = json.loads(raw) if raw else {}
chk("登录成功 200 + token", st == 200 and j.get("token") == TOKEN, (st, str(j)[:80]))

api.stop()
print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
