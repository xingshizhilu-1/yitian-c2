# -*- coding: utf-8 -*-
"""统计项目真实代码规模，供 PPT 引用。

口径：排除 .venv / __pycache__ / docs / _archive / _out / _usbtest /
_android / .screenshots 这些非交付目录，只算真正跑在服务端与载荷里的代码。
"""
import os
import sys

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".venv", "__pycache__", "docs", "_archive", "_out", "_usbtest",
             "_android", ".screenshots", ".git", "node_modules"}
SKIP_NAMES = {"_ppt_check.py", "_ppt_dump.py", "_ppt_render.py",
              "_stat.py", "_ui_shot.py", "_js_check.py", "_smoke.py"}


def walk():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn in SKIP_NAMES:
                continue
            yield os.path.join(dirpath, fn)


buckets = {}


def add(key, path):
    try:
        with open(path, "rb") as fh:
            n = fh.read().count(b"\n") + 1
    except OSError:
        return
    cur = buckets.setdefault(key, [0, 0])
    cur[0] += 1
    cur[1] += n


for p in walk():
    rel = os.path.relpath(p, ROOT).replace("\\", "/")
    low = p.lower()
    if low.endswith(".cs"):
        add("C# 载荷源码", p)
    elif low.endswith(".py"):
        if rel.startswith("yitian/server/"):
            add("server 服务端", p)
        elif rel.startswith("yitian/implant/"):
            add("implant Python 载荷", p)
        elif rel.startswith("yitian/common/"):
            add("common 协议层", p)
        elif rel.startswith("yitian/android/"):
            add("android 构建", p)
        elif rel.startswith("tools/"):
            add("tools 运维脚本", p)
        elif rel.startswith("tests/"):
            add("tests 测试", p)
        elif rel.startswith("loadtest/"):
            add("loadtest 压测", p)
        else:
            add("根目录杂项", p)
    elif low.endswith(".html"):
        add("console.html 前端", p)
    elif low.endswith(".java"):
        add("Java (APK 轨)", p)

order = ["C# 载荷源码", "server 服务端", "tools 运维脚本", "loadtest 压测",
         "implant Python 载荷", "console.html 前端", "tests 测试",
         "common 协议层", "android 构建", "Java (APK 轨)", "根目录杂项"]

tf = tl = 0
print("%-24s %6s %8s" % ("模块", "文件", "行数"))
print("-" * 44)
for k in order:
    if k not in buckets:
        continue
    f, l = buckets[k]
    tf += f
    tl += l
    print("%-24s %6d %8d" % (k, f, l))
print("-" * 44)
print("%-24s %6d %8d" % ("合计", tf, tl))
print()
print("CS_FILES=%d" % buckets.get("C# 载荷源码", [0, 0])[0])
print("PY_FILES=%d" % sum(v[0] for k, v in buckets.items() if k not in ("C# 载荷源码", "console.html 前端")))
print("CONSOLE_KB=%.0f" % (os.path.getsize(os.path.join(ROOT, "yitian", "server", "console.html")) / 1024.0))
