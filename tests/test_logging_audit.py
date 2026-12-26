"""P1-5 回归：结构化 JSON 日志 / 独立审计日志 / 全局脱敏 / 错误码 / trace_id。

步骤：初始化日志（注册token、口令、SOCKS密码为敏感字面量）→ 起本地 API →
登录失败/成功、404、pivot 配置变更、分享 404 → 核对：
  * 错误响应保留 error 并新增 error_code / trace_id（响应头 X-Trace-Id 同值）；
  * server.jsonl 全部为合法 JSON 行，http.access 字段齐全；
  * audit.log 记录 auth.login(DENIED/SUCCESS)、pivot.set、file.share(ERROR)，
    字段 ts/actor/source_ip/action/target/result/trace_id/detail 齐全；
  * 两个日志文件均不含 token / 密码明文；文件权限 600（POSIX）。
"""
import json
import logging
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config  # noqa: E402
from yitian.server import logs as yj_logs  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


tmp = tempfile.mkdtemp(prefix="yjlogs_")
API_PORT = 15104
TOKEN = "AUDIT_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
PASS = "AUDIT_PASS_zzzzzz0123456789"
SOCKS = "AUDIT_SOCKS_yyyyyy0123456789"
cfg = Config(os.path.join(tmp, "server.json"))
cfg.data.update({"db_path": os.path.join(tmp, "t.db"), "loot_dir": os.path.join(tmp, "loot"),
                 "api_port": API_PORT, "api_host": "127.0.0.1",
                 "api_password": PASS, "_socks_pass": SOCKS})
cfg.data["api_token"] = TOKEN
logs_dir = yj_logs.configure_logging(cfg, secrets_list=[TOKEN, PASS, SOCKS])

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


# 屏蔽前的原地测试
masked = yj_logs.mask_text(
    "Authorization: Bearer abcdefghijklmnop token=abc123456 password=hunter2 "
    + TOKEN + " " + SOCKS)
chk("mask_text 脱敏常规敏感字段", all(x not in masked for x in (
    "abcdefghijklmnop", "abc123456", "hunter2", TOKEN, SOCKS)) and "***" in masked)

# 1) 登录失败
st, hd, raw = call("POST", "/api/login", body={"password": "wrong-password-xyz"})
j = json.loads(raw)
trace_login_fail = j.get("trace_id")
chk("登录失败: 401 + error + ERR_AUTH_INVALID + trace_id",
    st == 401 and j.get("error") and j.get("error_code") == "ERR_AUTH_INVALID"
    and bool(trace_login_fail), j)
chk("登录失败响应头 X-Trace-Id == body.trace_id",
    hd.get("X-Trace-Id") == trace_login_fail, (hd.get("X-Trace-Id"), trace_login_fail))

# 2) 登录成功
st, hd, raw = call("POST", "/api/login", body={"password": TOKEN})
j = json.loads(raw)
trace_login_ok = hd.get("X-Trace-Id")
chk("登录成功 200 + token", st == 200 and j.get("token") == TOKEN, st)
chk("登录成功响应头带 trace_id", bool(trace_login_ok))

# 3) 带 token 的 404：error_code ERR_NOT_FOUND + trace_id
st, hd, raw = call("GET", "/api/task/0", token=TOKEN)
j = json.loads(raw)
chk("404 错误体: ERR_NOT_FOUND + trace_id + error",
    st == 404 and j.get("error_code") == "ERR_NOT_FOUND" and bool(j.get("trace_id"))
    and j.get("error"), j)

# 4) 配置变更：清空 pivot 目标
st, hd, raw = call("POST", "/api/pivot", token=TOKEN, body={"session": ""})
chk("POST /api/pivot 200", st == 200, (st, raw[:120]))

# 5) 无鉴权访问 → 401 ERR_AUTH_REQUIRED
st, hd, raw = call("GET", "/api/v2/state")
j = json.loads(raw)
chk("未授权: 401 + ERR_AUTH_REQUIRED + trace_id",
    st == 401 and j.get("error_code") == "ERR_AUTH_REQUIRED" and bool(j.get("trace_id")), j)

# 6) 文件分享不存在 → 404（审计为 file.share ERROR）
st, hd, raw = call("POST", "/api/share", token=TOKEN, body={"name": "no-such-payload-xyz"})
j = json.loads(raw)
chk("分享不存在 404 + ERR_NOT_FOUND", st == 404 and j.get("error_code") == "ERR_NOT_FOUND", (st, j))

# 7) 一次连接拒绝告警（验证 listeners/httpd 的 logger 走同一个 JSON 通道）
yj_logs.get_logger("yitian.httpd").warning(
    "HTTP 并发已满，拒绝新连接（cap=256）",
    extra={"event_type": "conn.rejected", "component": "httpd", "cap": 256})

time.sleep(0.2)
for name in ("yitian", "yitian.audit"):
    for h in logging.getLogger(name).handlers:
        try:
            h.flush()
        except Exception:
            pass
api.stop()

server_log = os.path.join(logs_dir, "server.jsonl")
audit_log = os.path.join(logs_dir, "audit.log")
chk("server.jsonl / audit.log 已生成", os.path.isfile(server_log) and os.path.isfile(audit_log))
sraw = open(server_log, "r", encoding="utf-8").read()
araw = open(audit_log, "r", encoding="utf-8").read()

# 8) server.jsonl 全部是合法 JSON，字段齐全
srows = []
svalid = True
for line in sraw.splitlines():
    if not line.strip():
        continue
    try:
        srows.append(json.loads(line))
    except Exception:
        svalid = False
chk("server.jsonl 全部为合法 JSON 行", svalid and len(srows) >= 5, len(srows))
acc = [r for r in srows if r.get("event_type") == "http.access"]
chk("http.access 记录齐全（含 trace_id/source_ip/status/duration_ms）",
    bool(acc) and all(all(k in r for k in ("trace_id", "source_ip", "status", "duration_ms",
                                           "method", "path")) for r in acc), len(acc))
chk("登录失败访问日志带同一个 trace_id",
    any(r.get("trace_id") == trace_login_fail and r.get("status") == 401 for r in acc))
chk("conn.rejected 事件进入结构化日志",
    any(r.get("event_type") == "conn.rejected" and r.get("component") == "httpd" for r in srows))
chk("server.jsonl 不含 token / 口令 / SOCKS 明文",
    all(x not in sraw for x in (TOKEN, PASS, SOCKS, "wrong-password-xyz")))

# 9) audit.log 结构
arows = [json.loads(l) for l in araw.splitlines() if l.strip()]
chk("audit.log 全部为合法 JSON 行", len(arows) >= 4, len(arows))
need = ("ts", "actor", "source_ip", "action", "target", "result", "trace_id", "detail")
chk("审计行字段齐全", all(all(k in r for k in need) for r in arows))
chk("auth.login DENIED 审计（anonymous / console / trace_id 对应）",
    any(r["action"] == "auth.login" and r["result"] == "DENIED" and r["actor"] == "anonymous"
        and r["target"] == "console" and r["trace_id"] == trace_login_fail for r in arows),
    [r.get("action") + ":" + r.get("result") for r in arows])
chk("auth.login SUCCESS 审计",
    any(r["action"] == "auth.login" and r["result"] == "SUCCESS" for r in arows))
chk("pivot.set SUCCESS 审计", any(r["action"] == "pivot.set" and r["result"] == "SUCCESS"
                                     and r["actor"] == "operator" for r in arows))
chk("file.share ERROR 审计（target=nope）",
    any(r["action"] == "file.share" and r["result"] == "ERROR"
        and "no-such-payload-xyz" in r["target"] for r in arows))
chk("audit.log 不含 token / 口令 / SOCKS 明文",
    all(x not in araw for x in (TOKEN, PASS, SOCKS, "wrong-password-xyz")))
chk("source_ip 为回环地址", all(r["source_ip"] == "127.0.0.1" for r in arows),
    sorted(set(r["source_ip"] for r in arows)))

if os.name != "nt":
    chk("server.jsonl 权限 600", (os.stat(server_log).st_mode & 0o777) == 0o600,
        oct(os.stat(server_log).st_mode & 0o777))
    chk("audit.log 权限 600", (os.stat(audit_log).st_mode & 0o777) == 0o600,
        oct(os.stat(audit_log).st_mode & 0o777))
else:
    print("SKIP 权限位检查（Windows）")

# 清理 logging handler，避免影响同进程后续测试
for name in ("yitian", "yitian.audit"):
    lg = logging.getLogger(name)
    for h in list(lg.handlers):
        lg.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass
yj_logs.clear_secrets()

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
