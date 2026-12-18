# 把 console.html 里的 <script> 抠出来做语法检查。
# 浏览器里报语法错只会静默白屏，命令行能直接指到行号。
import io
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HTML = os.path.join(ROOT, "yitian", "server", "console.html")

src = io.open(HTML, encoding="utf-8").read()
blocks = re.findall(r"<script>(.*?)</script>", src, re.S)
print("script blocks:", len(blocks))

tmp = os.path.join(HERE, "_console_extract.js")
io.open(tmp, "w", encoding="utf-8").write("\n".join(blocks))

r = subprocess.run(["node", "--check", tmp], capture_output=True, text=True)
print("exit:", r.returncode)
if r.stdout.strip():
    print(r.stdout)
if r.stderr.strip():
    print(r.stderr)
os.remove(tmp)
sys.exit(r.returncode)
