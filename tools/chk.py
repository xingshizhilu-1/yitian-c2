# -*- coding: utf-8 -*-
"""抽出 console.html 的内联 <script> 做语法校验 + 重复函数/缺失 id 检查。"""
import re
import subprocess
import os
import sys
from collections import Counter

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "yitian", "server", "console.html")
html = open(P, encoding="utf-8").read()

m = re.search(r"<script>(.*?)</script>", html, re.S)
if not m:
    print("FAIL: no <script>")
    sys.exit(1)
js = m.group(1)

tmp = os.path.join(os.path.dirname(P), "_console_check.js")
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(js)

r = subprocess.run(["node", "--check", tmp], capture_output=True)
print("node --check exit=%d" % r.returncode)
if r.returncode != 0:
    print((r.stdout or b"").decode("utf-8", "replace"))
    print((r.stderr or b"").decode("utf-8", "replace"))

# 重复函数
funcs = re.findall(r"^(?:async )?function (\w+)", js, re.M)
dup = [k for k, v in Counter(funcs).items() if v > 1]
print("DUP FUNC:", dup or "none")
print("FUNC COUNT:", len(funcs))

# id 完整性：$("x") 引用的 id 必须存在于 HTML
ids = set(re.findall(r'id="([^"]+)"', html))
refs = set(re.findall(r'\$\("([^"]+)"\)', js))
missing = sorted(refs - ids)
print("IDS:", len(ids), "REFS:", len(refs), "MISSING:", missing or "none")

# dv-* 专项
dv_refs = sorted(r for r in refs if r.startswith("dv-"))
print("DV REFS:", dv_refs)

os.remove(tmp)
