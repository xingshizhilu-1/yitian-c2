# -*- coding: utf-8 -*-
"""通过 GitHub Git Data REST API 推送改动（本机 git HTTPS 被中间设备阻断）。

用法: python tools/_gh_push.py
凭据: 环境变量 GH_TOKEN / GH_REPO，或脚本内默认值。
"""
import base64
import json
import os
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import _load_dotenv  # noqa: E402

# 必须先加载 .env 再读 token。原先直接读 os.environ，.env 里的
# YJ_GH_TOKEN 根本不会被看到，脚本会静默退回环境变量里那个只读的
# GH_TOKEN，然后在写 blob 时被 GitHub 以 403 打回，错误信息还是
# "Resource not accessible by integration"——完全指不到真实原因。
_load_dotenv()

# token 只从环境变量取。源码里不留任何兜底值：
# 仓库是公开的，写死在源码里的 token 等于公开发布，GitHub 的
# secret scanning 也会把它标成已泄露并要求吊销。
TOKEN = os.environ.get("YJ_GH_TOKEN") or os.environ.get("GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
BRANCH = os.environ.get("YJ_GH_BRANCH") or "main"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 本机在墙内，直连 api.github.com 会被掐：TLS 握手刚完对面就断，
# 报 RemoteDisconnected，看起来像 token 失效，其实根本没到认证那步。
# 所以 HTTP 请求也得跟 git 一样走代理。没有代理时才退回直连。
_OPENER_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_OPENER_PROXY = None


def _opener():
    """优先用系统代理；没有代理配置就直连。"""
    global _OPENER_PROXY
    p = _proxy_url()
    if not p:
        return _OPENER_DIRECT
    if _OPENER_PROXY is None:
        _OPENER_PROXY = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": p, "https": p}))
    return _OPENER_PROXY


def api(method, path, payload=None):
    url = "https://api.github.com" + path
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian-push")
    if data:
        req.add_header("Content-Type", "application/json")
    # 先走代理，失败再直连试一次。两条都挂才把原始异常抛出去，
    # 免得只看到直连那条 RemoteDisconnected 而误判成 token 问题。
    op = _opener()
    try:
        with op.open(req, timeout=90) as r:
            body = r.read()
    except Exception as first:
        if op is _OPENER_DIRECT:
            raise
        try:
            with _OPENER_DIRECT.open(req, timeout=90) as r:
                body = r.read()
        except Exception:
            raise first
    return json.loads(body.decode("utf-8")) if body else {}


def changed_files():
    """待推送文件清单，返回 (改动列表, 删除列表)。

    优先用「相对远端基准 commit 的差异」（YJ_GH_FROM 指定），
    没有则退回 git status 的未提交改动。
    为什么需要这个：本地已经 commit 的改动在 git status 里是干净的，
    而远端是另一条线（Git Data API 推的），两边没有共同的 git 历史，
    只能用「本地某个 commit 相对空树」或「指定基线」来算。

    删除必须单独返回。原实现用 --diff-filter=ACMR 把 D 过滤掉了，
    结果是本地删了文件、推上去 GitHub 上还留着——两边内容不一致，
    而且下次三方核对时那个幽灵文件会被算进差异里。Git Data API
    删文件的写法是 tree entry 里 sha 置 null，和写入走同一个接口。
    """
    base = os.environ.get("YJ_GH_FROM")
    if base:
        mod = subprocess.check_output(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", base, "HEAD"],
            cwd=ROOT)
        dele = subprocess.check_output(
            ["git", "diff", "--name-only", "--diff-filter=D", base, "HEAD"],
            cwd=ROOT)
        mods = [p for p in mod.decode("utf-8", "surrogateescape").splitlines() if p]
        dels = [p for p in dele.decode("utf-8", "surrogateescape").splitlines() if p]
        return mods, dels

    out = subprocess.check_output(
        ["git", "status", "--porcelain", "-z"], cwd=ROOT)
    items = out.decode("utf-8", "surrogateescape").split("\x00")
    files = []
    dels = []
    i = 0
    while i < len(items):
        e = items[i]
        if not e:
            i += 1
            continue
        st = e[:2]
        path = e[3:]
        # 重命名/复制后面还跟一个源路径
        if st[0] in ("R", "C"):
            i += 2
        else:
            i += 1
        if st.strip() == "D":
            dels.append(path)
            continue
        files.append(path)
    return files, dels


def blob_of(path):
    """取工作区文件内容。按 .gitattributes 规范化：git 存 LF。

    关键：.gitattributes 有 `* text=auto eol=lf`，工作区是 CRLF，
    直接推 CRLF 会让 GitHub 上的内容与 git 对象库里的 sha 不一致，
    三方核对必然 MISMATCH。
    """
    full = os.path.join(ROOT, path.replace("/", os.sep))
    with open(full, "rb") as fh:
        raw = fh.read()
    if b"\x00" in raw[:8192]:
        return raw          # 二进制原样
    return raw.replace(b"\r\n", b"\n")


def build_message(files, dels):
    """生成 commit message。

    原来这里取 `git log -1`，想复用本地最近一条提交说明。那是错的：
    --full 推完之后会 reset --mixed 到远端新 commit，下一次再取 `git log -1`
    拿到的就是「上一次自己推的那条」，于是每次推送都复读同一条 message，
    仓库历史变成十几行一样的话，完全没法看。

    现在改成：GH_MSG 环境变量优先（想手写说明时用），否则按实际改动
    的文件清单生成一句能看懂的摘要。
    """
    env = os.environ.get("GH_MSG")
    if env:
        return env.strip()

    parts = []
    if files:
        parts.append("更新 %d 个文件" % len(files))
    if dels:
        parts.append("删除 %d 个" % len(dels))
    head = "、".join(parts) or "同步"

    # 附上改动的顶层目录，一眼能看出动的是哪一块
    tops = {}
    for p in files:
        top = p.split("/")[0] if "/" in p else p
        tops[top] = tops.get(top, 0) + 1
    detail = sorted(tops.items(), key=lambda kv: -kv[1])[:6]
    if detail:
        head += "\n\n" + "\n".join("  %-24s %d" % (k, v) for k, v in detail)
    return head


def main():
    full = "--full" in sys.argv
    if full:
        files = subprocess.check_output(
            ["git", "ls-files"], cwd=ROOT
        ).decode("utf-8", "surrogateescape").splitlines()
        files = [p for p in files if p]
        # 远端多出来的路径要删掉，否则会留下本地已不存在的幽灵文件
        try:
            ref0 = api("GET", "/repos/%s/git/ref/heads/%s" % (REPO, BRANCH))
            c0 = api("GET", "/repos/%s/git/commits/%s" % (REPO, ref0["object"]["sha"]))
            tree0 = api("GET", "/repos/%s/git/trees/%s?recursive=1" % (
                REPO, c0["tree"]["sha"]))
            remote = set(t["path"] for t in tree0.get("tree", [])
                         if t.get("type") == "blob")
        except Exception:
            remote = set()          # 空库
        dels = sorted(remote - set(files))
        print("全量同步：本地 %d 个文件，远端 %d 个，待删 %d 个" % (
            len(files), len(remote), len(dels)))
    else:
        files, dels = changed_files()
    if not files and not dels:
        print("没有改动，跳过")
        return 0
    if not full:
        print("待推送 %d 个文件，待删除 %d 个" % (len(files), len(dels)))

    # 空库没有 ref，Git Data API 的 GET ref 会 404。首次推送要自己建 ref，
    # 而且 tree 不能带 base_tree、commit 不能带 parents —— 否则 422。
    try:
        ref = api("GET", "/repos/%s/git/ref/heads/%s" % (REPO, BRANCH))
        base_commit = ref["object"]["sha"]
        commit = api("GET", "/repos/%s/git/commits/%s" % (REPO, base_commit))
        base_tree = commit["tree"]["sha"]
        print("基准 commit %s" % base_commit[:12])
    except Exception as exc:
        # 空库的两种表现：GET ref 返回 409 "Git Repository is empty"，
        # 或者 404 Not Found（分支尚未创建）。都按首次推送处理。
        msg = str(exc)
        if not ("409" in msg or "404" in msg or "Conflict" in msg
                or "Not Found" in msg or "empty" in msg.lower()):
            raise
        print("空库首次推送（无 %s 分支），走初始 commit 路径" % BRANCH)
        base_commit = None
        base_tree = None

    entries = []
    for path in files:
        content = blob_of(path)
        blob = api("POST", "/repos/%s/git/blobs" % REPO, {
            "content": base64.b64encode(content).decode("ascii"),
            "encoding": "base64",
        })
        entries.append({
            "path": path, "mode": "100644", "type": "blob",
            "sha": blob["sha"],
        })
        print("  blob %-34s %s (%d B)" % (path, blob["sha"][:12], len(content)))

    # 删除：tree entry 的 sha 置 null，Git Data API 据此把该路径从树里摘掉。
    # mode 必须保留 "100644"，缺了它 GitHub 会返回 422。
    for path in dels:
        entries.append({
            "path": path, "mode": "100644", "type": "blob", "sha": None,
        })
        print("  del  %s" % path)

    tree_body = {"tree": entries}
    if base_tree:
        tree_body["base_tree"] = base_tree
    tree = api("POST", "/repos/%s/git/trees" % REPO, tree_body)
    msg = build_message(files, dels)
    commit_body = {"message": msg, "tree": tree["sha"]}
    if base_commit:
        commit_body["parents"] = [base_commit]
    new = api("POST", "/repos/%s/git/commits" % REPO, commit_body)
    if base_commit:
        api("PATCH", "/repos/%s/git/refs/heads/%s" % (REPO, BRANCH),
            {"sha": new["sha"], "force": False})
    else:
        api("POST", "/repos/%s/git/refs" % REPO,
            {"ref": "refs/heads/%s" % BRANCH, "sha": new["sha"]})
    print("已推送 commit %s" % new["sha"])
    print("https://github.com/%s/commit/%s" % (REPO, new["sha"]))

    sync_local(new["sha"])
    return 0


def _git(args, timeout=120):
    """跑一条 git 命令。超时和缺 git 都吞掉，返回非 0。

    同步失败不该让整个推送流程崩掉——内容已经在 GitHub 上了，
    本地指针只是个记账问题，事后手动补一条命令就行。
    """
    try:
        p = subprocess.run(["git"] + args, cwd=ROOT, capture_output=True,
                           text=True, errors="surrogateescape", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 1, "git %s 超时 %ds" % (" ".join(args), timeout)
    except Exception as exc:
        return 1, "git %s 出错: %s" % (" ".join(args), exc)
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()


def sync_local(sha):
    """把本地 git 指针挪到刚推上去的那个 commit。

    不能在这里另做一次 commit：Git Data API 建的 commit 有确定的 sha，
    本地再造一个 sha 必然不同，两边立刻分叉，下次核对全是假差异。

    正确做法是把远端的对象拉进本地对象库，然后直接把分支指针指过去。
    fetch 走 HTTPS，本机 schannel 握手被中间设备打断过，直连会超时
    120 秒然后卡死整个脚本，所以先试代理，代理不行再直连。
    """
    print("")
    print("--- 本地指针同步 ---")

    proxy = _proxy_url()
    ok, out = 1, ""
    if proxy:
        ok, out = _git_with_proxy(proxy, ["fetch", "origin", BRANCH])
    if ok != 0:
        if proxy:
            print("  代理 %s 不通，退回直连" % proxy)
        ok, out = _git(["fetch", "origin", BRANCH], timeout=45)
    if ok != 0:
        print("  [WARN] fetch 失败，本地指针没动。远端是对的，只是本地 git log 看不到。")
        if out:
            print("         %s" % out.splitlines()[0][:150])
        print("         手动补：git fetch origin %s && git reset --mixed FETCH_HEAD" % BRANCH)
        return False

    head_rc, head = _git(["rev-parse", "HEAD"])
    if head_rc != 0:
        print("  [WARN] 读不到 HEAD，跳过")
        return False
    if head == sha:
        print("  已对齐 %s" % sha[:12])
        return True

    # 只在能快进时移动，避免覆盖本地真实改动
    anc, _ = _git(["merge-base", "--is-ancestor", "HEAD", sha])
    if anc != 0:
        print("  [WARN] 本地 HEAD %s 不是 %s 的祖先，存在分叉，不敢自动挪。" % (
            head[:12], sha[:12]))
        print("         本地 git log 会看不到这次推送，但远端内容是正确的。")
        return False

    # 用 reset --mixed 而不是 merge --ff-only。
    #
    # merge 要求工作区干净：刚推完的文件在 index 里还是旧 blob，git 会判成
    # 「未提交改动会被覆盖」然后拒绝。而 reset --mixed 只动 HEAD 和 index，
    # 一个字节都不碰工作区文件——推上去的内容本来就已经在工作区里了。
    #
    # 副作用是本地尚未推送的改动会变成未暂存状态，这恰好是真实情况。
    rc, out = _git(["reset", "--mixed", sha])
    if rc == 0:
        print("  指针移到 %s（工作区未动）" % sha[:12])
        return True
    print("  [WARN] 移动指针失败: %s" % out.splitlines()[0][:150])
    return False


def _proxy_url():
    """从系统 IE 代理设置里取一个可用代理，取不到返回空。"""
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                           r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        try:
            enable = winreg.QueryValueEx(k, "ProxyEnable")[0]
            server = winreg.QueryValueEx(k, "ProxyServer")[0]
        finally:
            winreg.CloseKey(k)
    except Exception:
        return ""
    if not enable or not server:
        return ""
    if "=" in server:
        # 形如 http=127.0.0.1:7897;https=127.0.0.1:7897
        for part in server.split(";"):
            if part.lower().startswith("https="):
                return "http://" + part.split("=", 1)[1]
        for part in server.split(";"):
            if part.lower().startswith("http="):
                return "http://" + part.split("=", 1)[1]
        return ""
    return "http://" + server


def _git_with_proxy(proxy, args, timeout=60):
    env = dict(os.environ)
    env["HTTPS_PROXY"] = proxy
    env["HTTP_PROXY"] = proxy
    env["ALL_PROXY"] = proxy
    try:
        p = subprocess.run(["git"] + args, cwd=ROOT, capture_output=True,
                           text=True, errors="surrogateescape", timeout=timeout,
                           env=env)
    except subprocess.TimeoutExpired:
        return 1, "git %s 超时 %ds" % (" ".join(args), timeout)
    except Exception as exc:
        return 1, "git %s 出错: %s" % (" ".join(args), exc)
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()


if __name__ == "__main__":
    sys.exit(main())
