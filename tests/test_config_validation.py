"""启动期配置校验（P0-5）回归测试。

覆盖：默认配置通过；端口越界 / 冲突、token 过短、数值越界、TLS 只配一半、
数据目录父路径不可用 均被拒绝；`cli serve` 在配置非法时非零退出且不落盘。
"""
import copy
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config, ConfigError, validate_config  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


tmp = tempfile.mkdtemp(prefix="yjcfg_")


def fresh():
    c = Config(os.path.join(tmp, "server.json"))
    c.data["api_token"] = "t" * 40
    c.data["db_path"] = os.path.join(tmp, "yitian.db")
    c.data["loot_dir"] = os.path.join(tmp, "loot")
    return c


base = fresh()
try:
    validate_config(base)
    chk("默认配置通过校验", True)
except ConfigError as exc:
    chk("默认配置通过校验", False, str(exc))


def bad_case(name, mutate, expect_key):
    c = fresh()
    c.data = copy.deepcopy(c.data)
    mutate(c.data)
    try:
        validate_config(c)
        chk(name, False, "未抛 ConfigError")
    except ConfigError as exc:
        chk(name, expect_key in str(exc), str(exc)[:160])


bad_case("tcp 端口越界被拒", lambda d: d.update(tcp_port=70000), "tcp_port")
bad_case("端口 0 被拒", lambda d: d.update(http_port=0), "http_port")
bad_case("端口冲突被拒", lambda d: d.update(http_port=d["tcp_port"]), "冲突")
bad_case("api_token 过短被拒", lambda d: d.update(api_token="short"), "api_token")
bad_case("max_sessions=0 被拒", lambda d: d.update(max_sessions=0), "max_sessions")
bad_case("default_jitter>90 被拒", lambda d: d.update(default_jitter=91), "default_jitter")
bad_case("TLS 只配证书被拒", lambda d: d.update(tls_cert="/tmp/nope.pem"), "tls_key")
bad_case("TLS 证书不存在被拒",
         lambda d: d.update(tls_cert="/nonexistent/a.pem", tls_key="/nonexistent/b.key"),
         "tls_cert")
bad_case("URI 不以 / 开头被拒", lambda d: d.update(http_uri_poll="status"), "http_uri_poll")
bad_case("server_name 为空被拒", lambda d: d.update(server_name="  "), "server_name")


def db_under_file(d):
    f = os.path.join(tmp, "not_a_dir")
    with open(f, "w") as fh:
        fh.write("x")
    d["db_path"] = os.path.join(f, "yitian.db")


bad_case("数据目录父路径是文件被拒", db_under_file, "db_path")

# CLI 启动入口：坏端口必须在 bind / 写盘之前退出，退出码 2。
home = os.path.join(tmp, "home")
os.makedirs(home, exist_ok=True)
env = dict(os.environ)
env["USERPROFILE"] = home
env["HOME"] = home
env["PYTHONIOENCODING"] = "utf-8"
p = subprocess.run([sys.executable, "-m", "yitian.server.cli", "serve", "--tcp", "70000"],
                   cwd=ROOT, env=env, capture_output=True, text=True,
                   encoding="utf-8", errors="replace", timeout=60)
out = (p.stdout or "") + (p.stderr or "")
chk("cli serve 坏端口退出码非 0", p.returncode != 0, "rc=%s" % p.returncode)
chk("cli serve 打印配置校验失败", "配置校验失败" in out and "tcp_port" in out, out[-200:])
chk("cli serve 校验失败不写 server.json",
    not os.path.exists(os.path.join(home, ".yitian", "server.json")))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
