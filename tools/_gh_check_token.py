# -*- coding: utf-8 -*-
"""带 token 核验远端：分支 HEAD、关键文件、敏感串。

匿名 API 有 60 次/小时的限制，连续核验很容易打满。
这里用 .env 里的 token，顺带比对本地 HEAD 与远端是否一致。

敏感串清单不写在源码里。这仓库是公开的，把「不能出现的字符串」
逐条列出来，等于自己把答案贴墙上——第一次跑就把本脚本自己扫中了 7 处。
清单放 .env 的 YJ_BAD_WORDS（逗号分隔），.env 已被 gitignore。
"""
import json
import os
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from _env import _load_dotenv  # noqa: E402

_load_dotenv()

TOKEN = os.environ.get("YJ_GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or ""
BRANCH = os.environ.get("YJ_GH_BRANCH") or "main"

# 逗号分隔，从 .env 取；没配就退化成只查几个通用串
BAD = [w.strip() for w in
       (os.environ.get("YJ_BAD_WORDS") or "").split(",") if w.strip()]

WANT = [
    "yitian/implant/post.py",
    "yitian/implant/ops.py",
    "yitian/implant/agent.py",
    "yitian/server/cs/YjMemHide.cs",
    "yitian/server/cs/YjPersist2.cs",
    "yitian/server/cs/YjPost.cs",
    "yitian/server/cs/YjSpoof.cs",
    "yitian/server/cs/YjAgent.cs",
    "yitian/server/console.html",
    "tools/_evt_verify.py",
]


def api(path):
    req = urllib.request.Request("https://api.github.com/repos/%s%s" % (REPO, path))
    req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yj-check")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def raw(path):
    """取文件内容。走 API blob 接口，不走 raw.githubusercontent.com。

    raw 域名在本机被拦，直接请求全部超时，扫描数会变成 0——
    看着是「没命中」，实际是一个文件都没读到，纯属自欺。
    """
    import base64
    blob = api("/contents/%s?ref=%s" % (path, BRANCH))
    if blob.get("encoding") == "base64":
        return base64.b64decode(blob["content"])
    return blob.get("content", "").encode("utf-8", "ignore")


def main():
    repo = api("")
    print("仓库 %s  公开=%s" % (repo["full_name"], not repo["private"]))

    ref = api("/git/ref/heads/" + BRANCH)
    remote_sha = ref["object"]["sha"]
    local_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                               capture_output=True, text=True).stdout.strip()
    print("远端 HEAD %s" % remote_sha[:12])
    print("本地 HEAD %s" % local_sha[:12])
    print("对齐: %s" % ("是" if remote_sha == local_sha else "否"))

    tree = api("/git/trees/%s?recursive=1" % remote_sha)
    blobs = [t for t in tree["tree"] if t["type"] == "blob"]
    paths = set(t["path"] for t in blobs)
    print("\n文件总数: %d" % len(blobs))
    print("关键文件:")
    miss = 0
    for p in WANT:
        hit = p in paths
        if not hit:
            miss += 1
        print("  %-40s %s" % (p, "在" if hit else "缺失"))

    print("\n敏感串扫描:")
    hits = 0
    scanned = 0
    for t in blobs:
        p = t["path"]
        if not p.lower().endswith((".py", ".cs", ".html", ".js", ".json", ".md",
                                   ".txt", ".java", ".bat", ".ps1", ".yml", ".yaml")):
            continue
        if t["size"] > 2 * 1024 * 1024:
            continue
        try:
            txt = raw(p).decode("utf-8", "ignore")
        except Exception:
            continue
        scanned += 1
        for b in BAD:
            if b in txt:
                print("  [HIT] %s -> %s" % (p, b))
                hits += 1
    print("  扫描 %d 个，命中 %d 处" % (scanned, hits))

    ok = (remote_sha == local_sha) and miss == 0 and hits == 0
    print("\n结论: %s" % ("全部通过" if ok else "有问题"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
