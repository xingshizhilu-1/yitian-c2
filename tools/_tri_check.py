# -*- coding: utf-8 -*-
"""三方一致性核对：本地工作区 / 服务器 / GitHub。

用法: python tools/_tri_check.py
比对的是「内容 sha256」，GitHub 侧按 .gitattributes 的 LF 规范化后再算，
否则本地 CRLF 与远端 LF 永远对不上。
"""
import base64
import hashlib
import json
import os
import sys
import urllib.request

import paramiko

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import need  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = os.environ.get("YJ_GH_TOKEN") or os.environ.get("GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
REMOTE = "/opt/yitian"

# 服务器凭据一律从环境变量 / 项目根 .env 取，绝不写进源码。
# 这个文件曾经硬编码 HOST/PORT/USER/PWD，而仓库当时是公开的，
# 等于把 root 口令连同 IP 一起挂在互联网上——任何人 clone 一次
# 就能直接登服务器。现在统一走 _env.need()，缺变量就明确报错退出，
# 不做任何默认值兜底（有默认值等于又有了一份明文）。
HOST = need("YJ_HOST")
PORT = int(os.environ.get("YJ_SSH_PORT") or 22)
USER = need("YJ_SSH_USER")
PWD = need("YJ_SSH_PWD")

FILES = [
    "yitian/common/config.py",
    "yitian/implant/agent.py",
    "yitian/implant/ops.py",
    "yitian/implant/ops_common.py",
    "yitian/implant/ops_persist.py",
    "yitian/implant/ops_win.py",
    "yitian/implant/ops_lifecycle.py",
    "yitian/implant/ops_linux.py",
    "yitian/implant/ops_hide.py",
    "yitian/implant/ops_spread.py",
    "yitian/implant/runtime.py",
    "yitian/implant/residency.py",
    "yitian/implant/endpoints.py",
    "yitian/implant/relay_parent.py",
    "yitian/implant/hotcfg.py",
    "yitian/implant/state.py",
    "yitian/implant/rhythm.py",
    "yitian/implant/term.py",
    "yitian/implant/xfer.py",
    "yitian/implant/envprobe.py",
    "yitian/implant/mesh.py",
    "yitian/implant/hotupdate.py",
    "yitian/server/updates.py",
    "yitian/server/api/routes_update.py",
    "yitian/implant/transports.py",
    "yitian/implant/executor.py",
    "yitian/implant/proc.py",
    "yitian/implant/identity.py",
    "yitian/implant/agent_core.py",
    "yitian/common/protocol_v4.py",
    "yitian/server/cs/YjCryptoV4.cs",
    "yitian/server/api/__init__.py",
    "yitian/server/api/console_assets.py",
    "yitian/server/console.css",
    "yitian/server/console-core.js",
    "yitian/server/console-commands.js",
    "yitian/server/console-files.js",
    "yitian/server/console-build.js",
    "yitian/server/console-boot.js",
    "yitian/server/api/common.py",
    "yitian/server/api/operator.py",
    "yitian/server/api/access.py",
    "yitian/server/api/router.py",
    "yitian/server/api/routes_core.py",
    "yitian/server/api/routes_tasks.py",
    "yitian/server/api/routes_builds.py",
    "yitian/server/api/routes_bootstrap.py",
    "yitian/server/api/routes_term.py",
    "yitian/server/api/routes_xfer.py",
    "yitian/server/api/routes_update.py",
    "yitian/server/api/routes_files.py",
    "yitian/server/api/routes_files_upload.py",
    "yitian/server/api/routes_env.py",
    "yitian/server/api/routes_v2.py",
    "yitian/server/api/shares.py",
    "yitian/server/api/ratelimit.py",
    "yitian/server/api/socks.py",
    "yitian/server/api/websocket.py",
    "yitian/server/api/httpd.py",
    "yitian/server/cli.py",
    "yitian/server/core.py",
    "yitian/server/bootstrap.py",
    "yitian/server/term.py",
    "yitian/server/xfer.py",
    "yitian/server/xfer_types.py",
    "yitian/server/updates.py",
    "yitian/server/adaptive.py",
    "yitian/common/secprod.py",
    "yitian/server/desk.py",
    "yitian/server/api/routes_desk.py",
    "yitian/server/delivery/__init__.py",
    "yitian/server/delivery/common.py",
    "yitian/server/delivery/iso.py",
    "yitian/server/delivery/docs.py",
    "yitian/server/delivery/scripts.py",
    "yitian/server/listeners/__init__.py",
    "yitian/server/listeners/common.py",
    "yitian/server/listeners/tcp.py",
    "yitian/server/listeners/http.py",
    "yitian/server/listeners/dns.py",
    "yitian/server/listeners/relay.py",
    "yitian/server/registry.py",
    "yitian/common/endpoints.py",
    "yitian/implant/watchdog.py",
    "yitian/server/api/routes_ops.py",
    "yitian/server/console-desk.js",
    "yitian/server/console-ops.js",
    "yitian/server/cs/YjAdaptive.cs",
    "yitian/server/cs/YjAgentRuntime.cs",
    "yitian/server/cs/YjDesk.cs",
    "yitian/server/cs/YjEndpoints.cs",
    "yitian/server/cs/YjEnv.cs",
    "yitian/server/cs/YjJson.cs",
    "yitian/server/cs/YjMesh.cs",
    "yitian/server/cs/YjRhythm.cs",
    "yitian/server/cs/YjTerm.cs",
    "yitian/server/cs/YjUpdate.cs",
    "yitian/server/cs/YjXfer.cs",
    "yitian/server/events.py",
    "yitian/server/meta.py",
    "yitian/server/relay_route.py",
    "yitian/server/cli_extra.py",
]

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def norm(raw):
    """按 .gitattributes (* text=auto eol=lf) 规范化。"""
    if b"\x00" in raw[:8192]:
        return raw
    return raw.replace(b"\r\n", b"\n")


def local_sha(rel):
    with open(os.path.join(ROOT, rel.replace("/", os.sep)), "rb") as fh:
        return hashlib.sha256(norm(fh.read())).hexdigest()


def gh_sha(rel):
    """走 contents API 取文件（自动 base64），再算规范化 sha。"""
    url = "https://api.github.com/repos/%s/contents/%s?ref=main" % (REPO, rel)
    req = urllib.request.Request(url)
    req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian")
    with _OPENER.open(req, timeout=60) as r:
        obj = json.loads(r.read().decode("utf-8"))
    raw = base64.b64decode(obj["content"])
    return hashlib.sha256(norm(raw)).hexdigest()


def main():
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(HOST, port=PORT, username=USER, password=PWD, timeout=30,
                allow_agent=False, look_for_keys=False)

    print("%-30s %-12s %-12s %-12s %s" % (
        "文件", "本地", "服务器", "GitHub", "结论"))
    print("-" * 88)
    bad = 0
    for rel in FILES:
        _, out, _ = cli.exec_command(
            "sha256sum %s/%s 2>/dev/null | awk '{print $1}'" % (REMOTE, rel))
        srv = out.read().decode().strip()
        lo = local_sha(rel)
        try:
            gh = gh_sha(rel)
        except Exception as exc:
            gh = "ERR:" + str(exc)[:20]
        ok = (lo == srv == gh)
        if not ok:
            bad += 1
        print("%-30s %-12s %-12s %-12s %s" % (
            rel, lo[:10], srv[:10], gh[:10], "OK" if ok else "MISMATCH"))

    _, out, _ = cli.exec_command("systemctl is-active yitian")
    print("\n服务状态: " + out.read().decode().strip())
    cli.close()
    print("\n结论: " + ("三方完全一致" if bad == 0 else "%d 个文件不一致" % bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
