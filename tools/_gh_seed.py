# 给空仓库打第一个 commit，让 Git Data API 可用。
#
# GitHub 对「零 commit 的仓库」会拒绝 POST /git/blobs、/git/trees 等调用，
# 一律返回 409 Conflict（body: "Git Repository is empty."）。这不是权限问题，
# 是 API 的设计：没有 ref 就没有可操作的树。
# 唯一能写进空库的是 contents API（PUT /contents/{path}），它会隐式建分支。
# 所以先用它塞一个占位文件，之后 _gh_push.py --full 就能正常全量推。
import base64
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import _load_dotenv  # noqa: E402

_load_dotenv()

TOKEN = os.environ.get("YJ_GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
BRANCH = os.environ.get("YJ_GH_BRANCH") or "main"

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(path, method="GET", body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request("https://api.github.com" + path, data=data, method=method)
    req.add_header("Authorization", "token " + TOKEN)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian-seed")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw.decode("utf-8") or "null") if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:500]
    except Exception as exc:
        return 0, repr(exc)


st, info = api("/repos/%s" % REPO)
if st != 200:
    print("仓库不可达 %s %s" % (st, str(info)[:200]))
    sys.exit(1)
print("仓库: %s  private=%s  空=%s" % (
    info.get("full_name"), info.get("private"), info.get("size") == 0))

# 已经有 commit 就不用种
st, cm = api("/repos/%s/commits?per_page=1" % REPO)
if st == 200 and isinstance(cm, list) and cm:
    print("已有 commit %s，无需种首提交" % cm[0]["sha"][:12])
    sys.exit(0)

print("空库，用 contents API 创建首个文件以初始化 %s 分支…" % BRANCH)
content = base64.b64encode(
    "# yitian-c2\n\n初始化占位，随后由 tools/_gh_push.py --full 全量覆盖。\n".encode("utf-8")
).decode("ascii")

st, body = api("/repos/%s/contents/.yitian_seed" % REPO, method="PUT", body={
    "message": "初始化仓库",
    "content": content,
    "branch": BRANCH,
})
if st in (200, 201):
    print("首提交成功: %s" % body["commit"]["sha"][:12])
    print("分支: %s" % BRANCH)
else:
    print("失败 %s %s" % (st, str(body)[:400]))
    sys.exit(1)
