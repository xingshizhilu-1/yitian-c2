"""P2-6 质量棘轮门禁自检：基线存在、当前代码通过、超复杂函数能被识别。"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


env = dict(os.environ)
env["PYTHONIOENCODING"] = "utf-8"
p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "quality_gate.py")],
                   cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
                   errors="replace", timeout=60)
chk("quality_gate.py 当前通过", p.returncode == 0 and "quality gate OK" in p.stdout,
    (p.stdout + p.stderr)[-300:])

bl = os.path.join(ROOT, "tools", "quality_baseline.json")
chk("基线文件存在且结构正确", os.path.isfile(bl))
data = json.load(open(bl, encoding="utf-8"))
chk("基线含 functions/files 两段", isinstance(data.get("functions"), dict)
    and isinstance(data.get("files"), dict))

import quality_gate  # noqa: E402

# 构造一个圈复杂度 > 20 的函数与一个小函数，验证分析器识别
lines = ["def hot(x):", "    total = 0"]
for i in range(25):
    lines.append("    if x == %d:" % i)
    lines.append("        total += 1")
lines += ["    return total", "", "def cool(x):", "    return x + 1", ""]
src = "\n".join(lines)
fns, nlines = quality_gate.analyze_source(src, "demo.py")
d = dict(fns)
hot = [k for k, v in d.items() if v > quality_gate.COMPLEXITY_MAX]
chk("复杂度分析: 识别 hot>阈值 且 cool<=阈值",
    len(hot) == 1 and "hot" in hot[0] and d.get("demo.py::cool", 99) <= quality_gate.COMPLEXITY_MAX,
    d)
chk("行数统计正确", nlines == len(src.splitlines()), nlines)

# 基线中的每个大文件确实存在
missing = [k for k in data["files"] if not os.path.isfile(os.path.join(ROOT, k))]
chk("大文件基线路径均存在", not missing, missing)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
