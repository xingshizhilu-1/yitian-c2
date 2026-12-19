# -*- coding: utf-8 -*-
"""本地工作区敏感串自查。清单从 .env 的 YJ_BAD_WORDS 取。"""
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from _env import _load_dotenv  # noqa: E402

_load_dotenv()

BAD = [w.strip() for w in (os.environ.get("YJ_BAD_WORDS") or "").split(",") if w.strip()]
if not BAD:
    print("YJ_BAD_WORDS 没配，先写 .env")
    sys.exit(2)

EXT = (".py", ".cs", ".html", ".js", ".json", ".md", ".txt",
       ".java", ".bat", ".ps1", ".yml", ".yaml")

hits = 0
n = 0
for d, dirs, fs in os.walk(ROOT):
    dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "node_modules")]
    for f in fs:
        if not f.lower().endswith(EXT):
            continue
        p = os.path.join(d, f)
        try:
            t = io.open(p, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        n += 1
        for b in BAD:
            if b in t:
                print("HIT %s -> %s" % (os.path.relpath(p, ROOT), b))
                hits += 1

print("扫描 %d 个文件，命中 %d 处" % (n, hits))
sys.exit(0 if hits == 0 else 1)
