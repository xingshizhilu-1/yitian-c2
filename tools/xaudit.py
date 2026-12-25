"""跨模块一致性审计。

读代码容易漏，所以直接做三方对账：
  1) console.html 里 fetch("...") 调用的 API 路径  vs  api.py 里的路由
  2) console.html 里 POST /api/task 下发的 cmd         vs  agent.py 命令表
  3) 能力包（plugins.py）声明的命令                    vs  植入体 extend 装载逻辑
  4) Python 轨命令集                                   vs  C# 轨 case 分支
  5) 构建参数（BuildSpec 字段）                        vs  cs_builder / linux_builder 消费的键
"""
import ast
import io
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(p):
    with io.open(os.path.join(ROOT, p), "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def section(t):
    print("\n" + "=" * 70)
    print(t)
    print("=" * 70)


# ---------------------------------------------------------------- 1) API 路由 --
section("1) API 路由对账")

# 1.0.3 起 API 拆成了 yitian/server/api/ 包：把包内所有 .py 拼起来再对账，
# 路由块分布在 routes_*.py 里，只看一个文件会漏。
_api_dir = os.path.join(ROOT, "yitian", "server", "api")
api_src = ""
for _fn in sorted(os.listdir(_api_dir)):
    if _fn.endswith(".py"):
        api_src += read("yitian/server/api/%s" % _fn) + "\n"
# if path == "/api/xxx"  /  path.startswith("/api/xxx")
routes = set(re.findall(r'path\s*==\s*"([^"]+)"', api_src))
routes |= set(re.findall(r'path\.startswith\(\s*"([^"]+)"', api_src))
routes |= set(re.findall(r'path\s*==\s*f"([^"{]+)"', api_src))
routes = {r for r in routes if r.startswith("/api") or r.startswith("/ws") or r == "/"}
print("api 包声明路由 %d 个:" % len(routes))
for r in sorted(routes):
    print("   " + r)

html = read("yitian/server/console.html")
called = set(re.findall(r'''fetch\(\s*[`"']([^`"']+)[`"']''', html))
called |= set(re.findall(r'''api\(\s*[`"']([^`"']+)[`"']''', html))
called = {c.split("?")[0].split("${")[0] for c in called}
print("\nconsole.html 调用 %d 个:" % len(called))
missing = []
for c in sorted(called):
    base = c.rstrip("/")
    hit = any(base == r.rstrip("/") or base.startswith(r.rstrip("/") + "/")
              or r.rstrip("/") == base.split("/")[0] + "//" for r in routes)
    # 前缀式路由（/api/task/ /api/loot/ /api/sessions/）按前缀匹配
    if not hit:
        hit = any(base.startswith(r) for r in routes if r.endswith("/"))
    if not hit and base != "/console" and base != "/":
        missing.append(c)
    print("   %-28s %s" % (c, "OK" if hit else "!! 服务端无此路由"))
if missing:
    print("\n[!!] 前端调用了不存在的接口: %s" % missing)

# ------------------------------------------------------------- 2) 命令对账 --
section("2) 命令对账：console.html -> agent.py")

agent_src = read("yitian/implant/agent.py")
# agent 的命令分派是 dict 或 if/elif
py_cmds = set(re.findall(r'^\s*"([a-z_]+)":\s*self\._cmd_', agent_src, re.M))
py_cmds |= set(re.findall(r'elif\s+cmd\s*==\s*"([a-z_]+)"', agent_src))
py_cmds |= set(re.findall(r'if\s+cmd\s*==\s*"([a-z_]+)"', agent_src))
print("agent.py 命令 %d: %s" % (len(py_cmds), " ".join(sorted(py_cmds))))

cs_src = read("yitian/server/cs/YjAgent.cs")
cs_cmds = set(re.findall(r'case\s+"([a-z_]+)"', cs_src))
print("YjAgent.cs 命令 %d: %s" % (len(cs_cmds), " ".join(sorted(cs_cmds))))

only_py = py_cmds - cs_cmds
only_cs = cs_cmds - py_cmds
print("\n仅 Python 有 (%d): %s" % (len(only_py), " ".join(sorted(only_py))))
print("仅 C# 有   (%d): %s" % (len(only_cs), " ".join(sorted(only_cs))))

# console.html 里硬编码的命令按钮
html_cmds = set(re.findall(r'data-cmd="([a-z_]+)"', html))
print("\nconsole.html 硬编码命令 %d: %s" % (len(html_cmds), " ".join(sorted(html_cmds))))
bad = {c for c in html_cmds if c not in py_cmds and c not in cs_cmds}
if bad:
    print("[!!] 控制台按钮对应的命令两边都没有: %s" % sorted(bad))

# --------------------------------------------------------- 3) 能力包对账 --
section("3) 能力包命令")
plug_src = read("yitian/server/plugins.py")
pack_cmds = set(re.findall(r'"([a-z_]+)"\s*:\s*\(', plug_src))
print("plugins.py 中形如 \"cmd\": ( 的键 %d: %s" % (len(pack_cmds), " ".join(sorted(pack_cmds))))

# ------------------------------------------------------- 4) BuildSpec 字段 --
section("4) 构建参数消费")
cfg_src = read("yitian/common/config.py")
m = re.search(r'class BuildSpec.*?(?=\nclass |\Z)', cfg_src, re.S)
if m:
    fields = re.findall(r'^\s{4}([a-z_]+)\s*[:=]', m.group(0), re.M)
    print("BuildSpec 字段 %d: %s" % (len(fields), " ".join(fields)))
    csb = read("yitian/server/cs_builder.py")
    cs_used = set(re.findall(r'spec\.([a-z_]+)', csb))
    unused_in_cs = [f for f in fields if f not in cs_used and f not in ("name",)]
    print("\ncs_builder 消费: %d" % len(cs_used))
    print("cs_builder 未消费的 BuildSpec 字段: %s" % unused_in_cs)

    exb = read("yitian/server/linux_builder.py")
    ex_used = set(re.findall(r'spec\.([a-z_]+)', exb))
    print("linux_builder 未消费的 BuildSpec 字段: %s" % [f for f in fields if f not in ex_used])

# ------------------------------------------------------------ 5) 配置键 --
section("5) 配置键引用")
all_py = []
for dp, dn, fn in os.walk(os.path.join(ROOT, "yitian")):
    dn[:] = [d for d in dn if d != "__pycache__"]
    for f in fn:
        if f.endswith(".py"):
            all_py.append(os.path.join(dp, f))
keys = set()
for p in all_py:
    s = open(p, encoding="utf-8", errors="replace").read()
    keys |= set(re.findall(r'cfg\.(?:get|set)\(\s*"([^"]+)"', s))
print("cfg.get/set 引用的键 %d: %s" % (len(keys), " ".join(sorted(keys))))
