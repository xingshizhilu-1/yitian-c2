# -*- coding: utf-8 -*-
"""单独核对 console.html 的三方一致性（本地 / 服务器 / GitHub）。

为什么单独写：_tri_check.py 的清单只覆盖 .py，控制台是前端单文件，
每次 UI 改动都是它，必须单独盯。
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import urllib.request

import paramiko

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import Ssh  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = "yitian/server/console.html"
TOKEN = os.environ.get("YJ_GH_TOKEN") or os.environ.get("GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def norm(raw):
    """按 .gitattributes 的 text=auto eol=lf 规范化。"""
    if b"\x00" in raw[:8192]:
        return raw
    return raw.replace(b"\r\n", b"\n")


def sha(raw):
    return hashlib.sha256(norm(raw)).hexdigest()


def local_sha():
    with open(os.path.join(ROOT, REL.replace("/", os.sep)), "rb") as fh:
        return sha(fh.read())


def remote_sha():
    ssh = Ssh()
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(ssh.host, port=ssh.port, username=ssh.user,
                password=ssh.pwd, timeout=30, banner_timeout=30)
    try:
        _, out, _ = cli.exec_command("sha256sum /opt/yitian/%s" % REL)
        return out.read().decode("utf-8", "replace").strip().split()[0]
    finally:
        cli.close()


def github_sha():
    """从 GitHub 取文件内容算 sha。

    注意：raw.githubusercontent.com 在本机被中间设备阻断（10054），
    只能走 api.github.com（这条通）。contents API 返回 base64 内容，
    解出来的就是仓库里存的内容（LF），与本地规范化后一致。
    """
    url = "https://api.github.com/repos/%s/contents/%s?ref=main" % (REPO, REL)
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian-check")
    with OPENER.open(req, timeout=60) as r:
        j = json.loads(r.read().decode("utf-8"))
    raw = base64.b64decode(j["content"])
    return sha(raw)


def main():
    a = local_sha()
    b = remote_sha()
    c = github_sha()
    print("%-32s %-14s %-14s %-14s %s" % ("文件", "本地", "服务器", "GitHub", "结论"))
    print("-" * 88)
    ok = "OK" if a == b == c else "MISMATCH"
    print("%-32s %-14s %-14s %-14s %s" % (REL, a[:12], b[:12], c[:12], ok))
    return 0 if ok == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())
