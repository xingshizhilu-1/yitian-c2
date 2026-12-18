# -*- coding: utf-8 -*-
"""GitHub OAuth Device Flow 取一个带 repo 权限的 token。

为什么不走 cookie：Edge 127+ 的 cookie 是 App-Bound Encryption，
密钥由 MicrosoftEdgeElevator 在 msedge.exe 进程内解封，并校验调用方
image path。DPAPI 那条路被刻意堵死，硬破属于另一件事，没必要。

Device Flow 是 GitHub 官方给 CLI 用的授权方式，不需要密码、不需要
复制 token：脚本给出一个 8 位短码，用户在已登录的浏览器里输一次、
点一次 Authorize 就完事。

client_id 用 GitHub CLI 的公开值（OAuth App 的 client_id 本就是公开的，
不是密钥；密钥是 client_secret，Device Flow 不需要它）。
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request

CLIENT_ID = "178c6fc778ccc68e1d6a"   # GitHub CLI 公开 client_id
SCOPE = "repo read:org"
UA = "yitian-deploy/1.0"

sys.stdout.reconfigure(encoding="utf-8")


def _opener():
    """github.com 必须走系统代理。

    实测：api.github.com 直连能通，但 github.com 直连超时、
    走系统代理才 200。早先统一用 ProxyHandler({}) 绕代理的写法
    在 OAuth 端点上反而失败，所以这里显式用默认 opener。
    """
    return urllib.request.build_opener()


def post(url, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Accept": "application/json",
        "User-Agent": UA,
        "Content-Type": "application/x-www-form-urlencoded",
    })
    with _opener().open(req, timeout=30) as r:
        return json.loads(r.read().decode())


def main():
    print("向 GitHub 申请设备码…")
    try:
        d = post("https://github.com/login/device/code",
                 {"client_id": CLIENT_ID, "scope": SCOPE})
    except Exception as e:
        print("申请失败:", e)
        return 1
    if "user_code" not in d:
        print("返回异常:", json.dumps(d, ensure_ascii=False))
        return 1

    code = d["user_code"]
    uri = d.get("verification_uri", "https://github.com/login/device")
    dev = d["device_code"]
    interval = int(d.get("interval", 5))
    expires = int(d.get("expires_in", 900))

    print()
    print("=" * 58)
    print("  在已登录 xingshizhilu-1 的浏览器里打开:")
    print("     " + uri)
    print("  输入这个码:")
    print("     " + code)
    print("  然后点 Authorize。")
    print("=" * 58)
    print()
    print("等待授权（%d 秒内有效，每 %d 秒轮询）…" % (expires, interval))

    end = time.time() + expires
    while time.time() < end:
        time.sleep(interval)
        try:
            r = post("https://github.com/login/oauth/access_token", {
                "client_id": CLIENT_ID,
                "device_code": dev,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            })
        except Exception as e:
            print("  轮询出错，继续:", e)
            continue
        err = r.get("error")
        if err == "authorization_pending":
            sys.stdout.write(".")
            sys.stdout.flush()
            continue
        if err == "slow_down":
            interval += 5
            continue
        if err == "expired_token":
            print("\n设备码已过期，重跑本脚本。")
            return 1
        if err == "access_denied":
            print("\n用户拒绝了授权。")
            return 1
        tok = r.get("access_token")
        if tok:
            print("\n授权成功，token 前缀:", tok[:8] + "…", "长度", len(tok))
            root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            env = os.path.join(root, ".env")
            lines = []
            if os.path.exists(env):
                with open(env, "r", encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
            out, done = [], False
            for ln in lines:
                if ln.strip().startswith("YJ_GH_TOKEN"):
                    out.append("YJ_GH_TOKEN=" + tok)
                    done = True
                else:
                    out.append(ln)
            if not done:
                out.append("YJ_GH_TOKEN=" + tok)
            with open(env, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("\n".join(out) + "\n")
            print("已写入", env, "的 YJ_GH_TOKEN")
            return 0
        print("\n未知返回:", json.dumps(r, ensure_ascii=False))
        return 1
    print("\n超时。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
