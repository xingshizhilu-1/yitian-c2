# -*- coding: utf-8 -*-
"""把仓库转私有，并回读确认。"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import _load_dotenv  # noqa: E402

_load_dotenv()
TOK = os.environ.get("YJ_GH_TOKEN") or ""
REPO = os.environ.get("YJ_GH_REPO") or "xingshizhilu-1/yitian-c2"
OP = urllib.request.build_opener()


def call(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request("https://api.github.com" + path, data=data,
                                 method=method)
    req.add_header("Authorization", "token " + TOK)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "yitian-priv")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with OP.open(req, timeout=40) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


st, d = call("PATCH", "/repos/" + REPO, {"private": True})
print("PATCH ->", st)
if st != 200:
    print("  错误:", json.dumps(d, ensure_ascii=False)[:300])
    sys.exit(1)

st, d = call("GET", "/repos/" + REPO)
print("回读 private =", d.get("private"), "visibility =", d.get("visibility"))
print("html_url =", d.get("html_url"))
sys.exit(0 if d.get("private") else 1)
