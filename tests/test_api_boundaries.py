"""P0-6 拆分后的 API 包静态边界检查。

* 各模块行数：告警线 500，硬上限 650（拆分后 operator.py / routes_files.py 仍
  略高于任务书建议的 300 行，先固化现状，后续批次继续瘦身）；
* `yitian/server/api/` 包内模块之间无循环导入；
* OperatorAPI 通过 Mixin 组合了全部路由组，公开导出保持不变。
"""
import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PKG = os.path.join(ROOT, "yitian", "server", "api")
ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


files = sorted(f for f in os.listdir(PKG) if f.endswith(".py"))
mods = {f[:-3] for f in files}
SOFT, HARD = 500, 650
sizes = {}
for f in files:
    n = len(open(os.path.join(PKG, f), "r", encoding="utf-8").read().splitlines())
    sizes[f] = n
    chk("%s <= %d 行（硬上限）" % (f, HARD), n <= HARD, n)
    if n > SOFT:
        print("WARN %s = %d 行，超过 %d 行建议线（已记录，下批继续瘦身）" % (f, n, SOFT))

print("[*] 行数:" + ", ".join("%s=%d" % (k, v) for k, v in sorted(sizes.items())))

# 包内相对导入图（level==1 才属于本包；level>=2 指向 yitian.server 或 yitian）
graph = {}
for f in files:
    mod = f[:-3]
    tree = ast.parse(open(os.path.join(PKG, f), "r", encoding="utf-8").read())
    deps = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if node.module:
                deps.add(node.module.split(".")[0])
            else:
                for a in node.names:
                    deps.add(a.name.split(".")[0])
    graph[mod] = sorted(d for d in deps if d in mods and d != mod)

print("[*] 包内依赖: " + "; ".join("%s -> %s" % (k, ",".join(v) or "-")
                                   for k, v in sorted(graph.items())))

WHITE, GRAY, BLACK = 0, 1, 2
color = {m: WHITE for m in mods}
cycles = []


def dfs(m, path):
    color[m] = GRAY
    path.append(m)
    for d in graph.get(m, []):
        if color[d] == GRAY:
            cycles.append(path[path.index(d):] + [d])
        elif color[d] == WHITE:
            dfs(d, path)
    path.pop()
    color[m] = BLACK


for m in sorted(mods):
    if color[m] == WHITE:
        dfs(m, [])
chk("api 包内无循环导入", not cycles, cycles)

from yitian.server.api import OperatorAPI, SocksServer, _ExclusiveHTTPServer  # noqa: E402
from yitian.server.api.router import RouterMixin  # noqa: E402
from yitian.server.api.routes_core import CoreRoutesMixin  # noqa: E402
from yitian.server.api.routes_tasks import TaskRoutesMixin  # noqa: E402
from yitian.server.api.routes_builds import BuildRoutesMixin  # noqa: E402
from yitian.server.api.routes_files import FileRoutesMixin  # noqa: E402
from yitian.server.api.routes_env import EnvRoutesMixin  # noqa: E402
from yitian.server.api.routes_v2 import V2RoutesMixin  # noqa: E402
from yitian.server.api.shares import ShareMixin  # noqa: E402
from yitian.server.api.ratelimit import LoginRateLimitMixin  # noqa: E402
from yitian.server.api.access import AccessLogMixin  # noqa: E402

chk("OperatorAPI 继承全部 Mixin",
    all(issubclass(OperatorAPI, m) for m in (
        RouterMixin, CoreRoutesMixin, TaskRoutesMixin, BuildRoutesMixin,
        FileRoutesMixin, EnvRoutesMixin, V2RoutesMixin, ShareMixin,
        LoginRateLimitMixin, AccessLogMixin)))
chk("旧导入符号保持可用",
    all(x is not None for x in (OperatorAPI, SocksServer, _ExclusiveHTTPServer)))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
