"""长稳/基准冒烟：调用 tools/bench.py 跑约 3 秒真实端到端，检查 JSON 关键字段。"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main():
    out = os.path.join(tempfile.mkdtemp(prefix="yjbench_"), "r.json")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "bench.py"),
                        "--duration", "3", "--tasks-per-sec", "25", "--out", out, "--quiet"],
                       cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=120)
    if p.returncode != 0 or not os.path.exists(out):
        print("FAIL bench rc=%s\n%s\n%s" % (p.returncode, p.stdout[-500:], p.stderr[-500:]))
        return 1
    j = json.load(open(out, encoding="utf-8"))
    ok = (j.get("ok") and j.get("api_errors") == 0 and j.get("tasks_err") == 0
          and j.get("api_requests", 0) > 0 and j.get("tasks_ok", 0) > 0
          and "rss_mb" in j and "api_latency_ms" in j)
    print(json.dumps(j, ensure_ascii=False))
    print("BENCH SMOKE:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
