#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核实 main 分支保护是否与发布规范一致（1.0.9）。

读取仓库根 .env 的 YJ_GH_TOKEN / YJ_GH_REPO（仅本地用，不入库），调用 GitHub API：
  GET /repos/{repo}/branches/main/protection
预期：
  * required_status_checks 至少包含 CI 五个必需检查；
  * required_pull_request_reviews.required_approving_review_count >= 1；
  * allow_force_pushes / allow_deletions 均为 false。
退出码 0 表示符合；1 表示不符合或无法查询。
"""
import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECT_CHECKS = ("python 3.10", "python 3.12", "python 3.12 pure crypto fallback",
                 "windows csc payload build", "quality gates")


def _load_env():
    p = os.path.join(ROOT, ".env")
    if not os.path.isfile(p):
        return
    for line in open(p, "r", encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"').strip("'")
        if k.strip() == "YJ_GH_TOKEN":
            os.environ.setdefault("YJ_GH_TOKEN", v)
        elif k.strip() == "YJ_GH_REPO":
            os.environ.setdefault("YJ_GH_REPO", v)


def main():
    _load_env()
    token = os.environ.get("YJ_GH_TOKEN", "")
    repo = os.environ.get("YJ_GH_REPO", "xingshizhilu-1/yitian-c2")
    if not token:
        print("[!] 缺少 YJ_GH_TOKEN（从 .env 或环境变量提供）")
        return 1
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/branches/main/protection" % repo,
        headers={"Authorization": "Bearer " + token, "User-Agent": "yitian-check",
                 "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            j = json.loads(r.read().decode("utf-8"))
    except Exception as exc:
        print("[!] 查询分支保护失败: %s" % exc)
        return 1
    ctx = set((j.get("required_status_checks") or {}).get("contexts") or [])
    missing = [c for c in EXPECT_CHECKS if c not in ctx]
    reviews = ((j.get("required_pull_request_reviews") or {})
               .get("required_approving_review_count") or 0)
    force = bool((j.get("allow_force_pushes") or {}).get("enabled"))
    dele = bool((j.get("allow_deletions") or {}).get("enabled"))
    errs = []
    if missing:
        errs.append("缺少必需检查: %s" % ", ".join(missing))
    if reviews < 1:
        errs.append("PR 审核数 < 1（当前 %s）" % reviews)
    if force:
        errs.append("allow_force_pushes 应为 false")
    if dele:
        errs.append("allow_deletions 应为 false")
    print("contexts: %s" % ", ".join(sorted(ctx)))
    print("reviews=%s enforce_admins=%s force_push=%s deletions=%s"
          % (reviews, (j.get("enforce_admins") or {}).get("enabled"), force, dele))
    if errs:
        for e in errs:
            print("[!] " + e)
        return 1
    print("branch protection OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
