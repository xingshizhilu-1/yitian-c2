# 公开仓库最终核验：匿名可见性 + 文件清单 + 敏感串复查。
#
# 匿名访问用「不带 Authorization 头」的请求来测 —— 这是判断仓库是否真的
# 公开的唯一硬标准。带 token 访问私有库也会成功，测不出问题。
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import _load_dotenv  # noqa: E402

_load_dotenv()

TOKEN = os.environ.get("YJ_GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
BRANCH = os.environ.get("YJ_GH_BRANCH") or "main"

_NO_PROXY = urllib.request.ProxyHandler({})
_OPENER = urllib.request.build_opener(_NO_PROXY)


def get(path, auth=True, raw_url=None):
    url = raw_url or ("https://api.github.com" + path)
    req = urllib.request.Request(url, method="GET")
    if auth:
        req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian-verify")
    try:
        with _OPENER.open(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as exc:
        return 0, repr(exc).encode()


print("=== 1. 匿名可见性（不带 token）===")
st, raw = get("/repos/%s" % REPO, auth=False)
if st == 200:
    d = json.loads(raw)
    print("  PASS  匿名可读  private=%s  default=%s" % (
        d.get("private"), d.get("default_branch")))
elif st == 404:
    print("  FAIL  匿名 404 —— 仓库仍是私有")
    sys.exit(1)
else:
    print("  ?     %s %s" % (st, raw[:150]))

print("\n=== 2. 分支与 commit ===")
st, raw = get("/repos/%s/branches" % REPO, auth=False)
if st == 200:
    for b in json.loads(raw):
        print("  %-8s %s" % (b["name"], b["commit"]["sha"][:12]))
st, raw = get("/repos/%s/commits?per_page=3" % REPO, auth=False)
if st == 200:
    for c in json.loads(raw):
        print("  commit %s  %s  by %s" % (
            c["sha"][:12], c["commit"]["message"].splitlines()[0][:40],
            c["commit"]["author"]["name"]))

print("\n=== 3. 文件树（匿名）===")
st, raw = get("/repos/%s/git/trees/%s?recursive=1" % (REPO, BRANCH), auth=False)
if st != 200:
    print("  FAIL 取树失败 %s" % st)
    sys.exit(1)
tree = json.loads(raw).get("tree", [])
blobs = [t for t in tree if t.get("type") == "blob"]
print("  文件总数: %d" % len(blobs))
dirs = {}
for t in blobs:
    top = t["path"].split("/")[0] if "/" in t["path"] else "(根)"
    dirs[top] = dirs.get(top, 0) + 1
for k in sorted(dirs):
    print("    %-14s %d" % (k, dirs[k]))

print("\n=== 4. 敏感串复查（匿名拉取每个文本文件）===")
# 只写「形状」，不含任何真实值。本机用户名不能写死在这里 ——
# 这个脚本本身要进公开仓库，写死就等于自己泄露一次。
# 从运行环境取，取不到就跳过该项。
BAD = {
    "服务器IP形态": r"\b103\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
    "gh token": r"gh[opsu]_[A-Za-z0-9]{20,}",
    "私钥": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}
# 域名也不能写死。仓库是公开的，把要防泄露的那个字符串本身写进扫描器，
# 等于用泄露去防泄露。从 YJ_DOMAIN 取（.env 已 gitignore）。
_domain = (os.environ.get("YJ_DOMAIN") or "").strip()
if _domain:
    BAD["用户域名"] = re.escape(_domain)
_local_user = os.environ.get("USERNAME") or ""
if _local_user and len(_local_user) > 2:
    BAD["本机用户名"] = re.escape(_local_user)
_home_drive = os.environ.get("SystemDrive") or "C:"
BAD["本机路径"] = re.escape(_home_drive) + r"[\\/]" + re.escape(_local_user or "Users")

SKIP_EXT = (".pptx", ".png", ".jpg", ".ico", ".zip", ".exe", ".pyc", ".db")
hits = {}
scanned = 0
for t in blobs:
    p = t["path"]
    if p.lower().endswith(SKIP_EXT):
        continue
    if t.get("size", 0) > 400_000:
        continue
    st, raw = get("/repos/%s/contents/%s?ref=%s" % (REPO, p, BRANCH), auth=False)
    if st != 200:
        continue
    try:
        obj = json.loads(raw)
        content = base64.b64decode(obj["content"])
        text = content.decode("utf-8", "replace")
    except Exception:
        continue
    scanned += 1
    for label, pat in BAD.items():
        m = re.search(pat, text)
        if m:
            hits.setdefault(label, []).append((p, m.group(0)[:30]))

print("  已扫描 %d 个文本文件" % scanned)
if not hits:
    print("  PASS  未发现敏感串")
else:
    for label, rows in hits.items():
        print("  FAIL  [%s] %d 处" % (label, len(rows)))
        for p, frag in rows[:6]:
            print("         %s → %s" % (p, frag))

print("\n=== 5. 结果 ===")
print("  仓库地址: https://github.com/%s" % REPO)
print("  公开状态: %s" % ("公开" if st else "未知"))
sys.exit(0 if not hits else 2)
