# 用 GitHub contents API 取远端文件，与本地逐字节比对。
#
# 为什么不用 _tri_check.py 里的方式：它走 raw.githubusercontent.com，
# 这个域名在本机被阻断（ERR:HTTP Error）。contents API 走 api.github.com，
# 是通的，返回 base64 内容，等价且更可靠。
import base64
import hashlib
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import _load_dotenv  # noqa: E402

_load_dotenv()

TOKEN = os.environ.get("YJ_GH_TOKEN") or os.environ.get("GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
BRANCH = os.environ.get("YJ_GH_BRANCH") or "main"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(path):
    url = "https://api.github.com" + path
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian-check")
    with _OPENER.open(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def remote_blob(path):
    d = api("/repos/%s/contents/%s?ref=%s" % (REPO, urllib.request.quote(path), BRANCH))
    if isinstance(d, list):
        return None
    return base64.b64decode(d["content"])


def local_blob(path):
    with open(os.path.join(ROOT, path.replace("/", os.sep)), "rb") as fh:
        raw = fh.read()
    if b"\x00" in raw[:8192]:
        return raw
    return raw.replace(b"\r\n", b"\n")


FILES = [
    "yitian/common/config.py",
    "yitian/common/protocol.py",
    "yitian/server/api/__init__.py",
    "yitian/server/api/operator.py",
    "yitian/server/api/router.py",
    "yitian/server/api/routes_files.py",
    "yitian/server/api/common.py",
    "yitian/server/core.py",
    "yitian/server/listeners.py",
    "yitian/server/registry.py",
    "yitian/server/cs/YjAgent.cs",
    "yitian/server/android_builder.py",
    "tools/deploy_srv.py",
    "tests/test_api.py",
    "tests/test_crypto.py",
    "tests/test_protocol.py",
    "tests/test_e2e.py",
    "tests/test_http_socks.py",
    "tests/test_hardening.py",
    "README.md",
    ".gitignore",
]

print("%-34s %-14s %-14s %s" % ("文件", "本地", "GitHub", "结论"))
print("-" * 78)
bad = 0
for f in FILES:
    try:
        lb = local_blob(f)
        rb = remote_blob(f)
    except Exception as exc:
        print("%-34s %-14s %-14s ERR %s" % (f, "?", "?", repr(exc)[:28]))
        bad += 1
        continue
    lh = hashlib.sha256(lb).hexdigest()[:10]
    if rb is None:
        print("%-34s %-14s %-14s 远端缺失" % (f, lh, "-"))
        bad += 1
        continue
    rh = hashlib.sha256(rb).hexdigest()[:10]
    ok = lb == rb
    if not ok:
        bad += 1
    print("%-34s %-14s %-14s %s" % (f, lh, rh, "OK" if ok else "MISMATCH"))

print("-" * 78)
print("%d/%d 一致" % (len(FILES) - bad, len(FILES)))
sys.exit(1 if bad else 0)
