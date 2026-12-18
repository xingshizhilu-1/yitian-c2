# -*- coding: utf-8 -*-
"""远端部署冒烟：登录 -> 关键接口 -> 异常入参 -> 首页 200。

本机设了 HTTP_PROXY，必须绕开，否则请求会被代理吞掉。
"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8")

# 地址与口令一律从环境变量取。原实现写死了一台真实服务器的 IP 与面板
# 口令 —— 这份脚本一旦进仓库/打包外发，等于把面板交给拿到目录的人。
BASE = os.environ.get("YJ_API", "")
PWD = os.environ.get("YJ_API_PWD", "")
if not BASE or not PWD:
    sys.exit("需要环境变量 YJ_API（如 http://127.0.0.1:5000）与 YJ_API_PWD")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

fails = []


def req(path, data=None, token=None, raw=False, timeout=20):
    url = BASE + path
    body = None
    headers = {}
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(url, data=body, headers=headers,
                               method="POST" if data is not None else "GET")
    try:
        with OPENER.open(r, timeout=timeout) as resp:
            buf = resp.read()
            if raw:
                return resp.status, buf
            return resp.status, json.loads(buf.decode() or "{}")
    except urllib.error.HTTPError as e:
        buf = e.read()
        if raw:
            return e.code, buf
        try:
            return e.code, json.loads(buf.decode() or "{}")
        except Exception:
            return e.code, {"_raw": buf[:200].decode("utf-8", "replace")}
    except Exception as e:
        return 0, {"_err": repr(e)}


def check(name, cond, detail=""):
    print("[%s] %-42s %s" % ("PASS" if cond else "FAIL", name, detail))
    if not cond:
        fails.append(name)


# 1. 首页
st, buf = req("/", raw=True)
check("GET / 首页 200", st == 200 and b"<html" in buf.lower(), "status=%s len=%d" % (st, len(buf)))
check("首页已带新样式变量 --bg2", b"--bg2" in buf, "")
check("首页含抽屉开关 l-toggle", b'l-toggle' in buf, "")

# 2. 登录
st, j = req("/api/login", {"password": PWD})
tok = (j or {}).get("token") or ""
check("POST /api/login", st == 200 and bool(tok), "status=%s" % st)
if not tok:
    print("登录失败，后续跳过")
    sys.exit(1)

# 3. 鉴权
st, j = req("/api/sessions", token=tok)
check("GET /api/sessions", st == 200 and "sessions" in (j or {}), "status=%s" % st)
st, j = req("/api/sessions")
check("GET /api/sessions 无 token -> 401", st == 401, "status=%s" % st)

# 4. 本轮改动点：/api/tasks 默认不带 output
st, j = req("/api/tasks?limit=5", token=tok)
tasks = (j or {}).get("tasks") or []
no_out = all("output" not in t for t in tasks)
check("GET /api/tasks 默认不返回 output", st == 200 and no_out,
      "status=%s n=%d" % (st, len(tasks)))

# 5. 本轮改动点：异常入参不再 500
for path, want in [("/api/task/abc", 404), ("/api/events?since=abc", 200),
                   ("/api/tasks?limit=abc", 200), ("/api/tasks?limit=99999999", 200),
                   ("/api/payloads/abc?delete=1&grace=abc", None)]:
    st, _j = req(path, token=tok)
    ok = (st == want) if want else (st < 500)
    check("异常入参 %s -> %s" % (path, want or "<500"), ok, "status=%s" % st)

# 6. 统计 / 构建列表 / 环境
for p in ["/api/stats", "/api/builds", "/api/env", "/api/payloads", "/api/loot",
          "/api/bait", "/api/pivot", "/api/deliver/kinds"]:
    st, _j = req(p, token=tok)
    check("GET %s" % p, st == 200, "status=%s" % st)

# 7. 非法 JSON 体 -> 400 而不是 500
r = urllib.request.Request(BASE + "/api/login", data=b"{bad json",
                           headers={"Content-Type": "application/json"}, method="POST")
try:
    with OPENER.open(r, timeout=20) as resp:
        st = resp.status
except urllib.error.HTTPError as e:
    st = e.code
except Exception:
    st = 0
check("非法 JSON 体 -> 400", st == 400, "status=%s" % st)

print("\n" + ("全部通过" if not fails else "失败项: %s" % fails))
sys.exit(0 if not fails else 1)
