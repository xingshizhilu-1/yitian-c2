"""分层架构门禁自检（1.1.2）：当前依赖图通过 + 合成环可被检测。"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "arch_check.py")],
                   cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                   errors="replace", timeout=60)
chk("arch_check.py 当前通过", p.returncode == 0 and "arch check OK" in p.stdout,
    (p.stdout + p.stderr)[-300:])

import arch_check  # noqa: E402

edges, bad = arch_check.check()
chk("当前无分层违规与模块级循环", not bad, bad[:3])
chk("新解耦模块已纳入检查",
    "yitian.implant.runtime" in arch_check.MODS and "yitian.implant.ops_common" in arch_check.MODS
    and "yitian.implant.ops_persist" in arch_check.MODS and "yitian.server.cs_toolchain" in arch_check.MODS)
chk("implant 子模块不依赖门面 agent",
    all("yitian.implant.agent" not in arch_check.resolve_imports(m, pr)
        for m, pr in arch_check.MODS.items()
        if m.startswith("yitian.implant.") and m != "yitian.implant.agent"))
# 合成环检测器自检
cycles = arch_check.find_cycles({"a": {"b"}, "b": {"a"}, "c": {"a"}})
chk("find_cycles 能识别合成环", cycles == [["a", "b"]], cycles)
chk("无环图返回空", arch_check.find_cycles({"a": {"b"}, "b": set()}) == [])

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
