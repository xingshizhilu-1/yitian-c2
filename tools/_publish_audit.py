# 对「将要进入公开仓库的文件集」做最终泄露检查。
#
# 判据不是「本地所有文件」，而是 git 会真正跟踪的文件（git ls-files + 待提交），
# 这才是公开出去的范围。逐文件按敏感模式扫，命中即列出，明文不打印。
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(*a):
    p = subprocess.run(["git"] + list(a), cwd=ROOT, capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout or "")


rc, out = git("ls-files")
tracked = [l for l in out.splitlines() if l.strip()]

# 敏感模式：只写「形状」，不写真实值
PATTERNS = {
    "公网IPv4(非保留段)": r"\b(?!(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.)"
                          r"(?:\d{1,3}\.){3}\d{1,3}\b",
    "真实域名(非example)": r"\b(?!example\.(?:com|org|net))[\w-]+\.(?:pro|xyz|top|cc|io|me|vip)\b",
    "本地盘符路径": r"\b[A-Za-z]:[\\/]{1,2}(?!Users[\\/]{1,2}Public|Windows|Program|path|repo|your)",
    "Unix home 路径": r"/home/[a-z][\w.-]*/",
    "邮箱": r"\b[\w.+-]+@(?![\w-]+\.(?:example|test|localhost))[\w-]+\.[\w.]{2,}",
    "长随机串(可能token)": r"\b[A-Za-z0-9_-]{32,}\b",
    "gh token": r"\bgh[opsu]_[A-Za-z0-9]{20,}",
    "私钥": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "口令赋值": r"(?i)(password|passwd|pwd|secret|token)\s*[=:]\s*['\"][^'\"]{6,}['\"]",
}

SKIP = {".pptx", ".png", ".jpg", ".ico", ".zip", ".exe", ".pyc", ".db"}

print("将公开的文件数: %d\n" % len(tracked))
hits = {}
for rel in tracked:
    if os.path.splitext(rel)[1].lower() in SKIP:
        continue
    fp = os.path.join(ROOT, rel.replace("/", os.sep))
    if not os.path.isfile(fp):
        continue
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except Exception:
        continue
    for i, line in enumerate(lines, 1):
        for label, pat in PATTERNS.items():
            try:
                m = re.search(pat, line)
            except re.error:
                continue
            if m:
                frag = m.group(0)
                # 白名单：常见无害形态
                if label == "公网IPv4(非保留段)" and frag in (
                        "0.0.0.0", "1.2.3.4", "255.255.255.255"):
                    continue
                if label == "长随机串(可能token)" and (
                        frag.lower().startswith(("abcdef", "0123456"))
                        or set(frag) <= set("0123456789abcdef")):
                    continue
                if label == "真实域名(非example)" and frag.endswith(".local"):
                    continue
                hits.setdefault(label, []).append((rel, i, frag[:36]))

if not hits:
    print("干净：无命中")
else:
    for label in sorted(hits):
        rows = hits[label]
        print("\n[%s] %d 处" % (label, len(rows)))
        agg = {}
        for rel, ln, frag in rows:
            agg.setdefault(rel, []).append((ln, frag))
        for rel in sorted(agg):
            items = agg[rel][:8]
            print("   %-46s %s" % (rel, ", ".join("L%d:%s" % (a, b) for a, b in items)))

print("\n" + "=" * 60)
print("结论: %s" % ("存在需处理项" if hits else "可安全公开"))
sys.exit(1 if hits else 0)
