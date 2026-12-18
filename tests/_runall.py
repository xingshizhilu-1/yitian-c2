# 跑全部 14 个测试套件，逐条汇总。失败不中断，最后统一报。
import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

files = sorted(glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
res = []
for fp in files:
    name = os.path.basename(fp)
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
    print("%-28s %-5s %6.1fs  %s" % (name, "PASS" if ok else "FAIL", sec, tail))
bad = [r for r in res if not r[1]]
print("=" * 78)
print("%d/%d 通过" % (len(res) - len(bad), len(res)))
sys.exit(1 if bad else 0)
