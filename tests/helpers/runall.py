# 跑全部测试套件，逐条汇总。失败不中断，最后统一报。
#
# 环境变量 YJ_SKIP_TESTS 可跳过指定套件（逗号分隔文件名），例如 CI 的
# Linux 任务没有 Windows 的 csc.exe，会设 YJ_SKIP_TESTS=test_cs_build.py。
import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = sys.executable

files = sorted(glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
skip = set(x.strip() for x in (os.environ.get("YJ_SKIP_TESTS") or "").split(",")
           if x.strip())
res = []
for fp in files:
    name = os.path.basename(fp)
    if name in skip:
        res.append((name, None, 0, "SKIPPED (YJ_SKIP_TESTS)"))
        continue
    t0 = __import__("time").time()
    try:
        p = subprocess.run([PY, fp], cwd=ROOT, capture_output=True,
                           text=True, timeout=600, encoding="utf-8",
                           errors="replace")
        out = (p.stdout or "") + (p.stderr or "")
        ok = p.returncode == 0 and "ALL PASS" in out
        # test_cs_build 用 "OK" 结尾，单独认
        if not ok and p.returncode == 0 and ("全部通过" in out or "RESULT: OK" in out):
            ok = True
        tail = [l for l in out.splitlines() if l.strip()][-1:] or [""]
        res.append((name, ok, round(__import__("time").time() - t0, 1), tail[0][:110]))
    except subprocess.TimeoutExpired:
        res.append((name, False, 600, "TIMEOUT"))
    except Exception as exc:
        res.append((name, False, 0, repr(exc)[:110]))

print("\n" + "=" * 78)
for name, ok, sec, tail in res:
    state = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
    print("%-28s %-5s %6.1fs  %s" % (name, state, sec, tail))
bad = [r for r in res if r[1] is False]
ran = [r for r in res if r[1] is not None]
skipped = [r for r in res if r[1] is None]
print("=" * 78)
print("%d/%d 通过%s" % (len(ran) - len(bad), len(ran),
                       ("，%d 跳过" % len(skipped)) if skipped else ""))
sys.exit(1 if bad else 0)
