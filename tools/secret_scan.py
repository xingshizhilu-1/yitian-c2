#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""敏感串门禁（P0-4 / P1-6）：只拦「将要进入版本库的内容」，不回溯 git 历史。

检查范围：
    --tracked (默认)  git 已跟踪文件（CI 门禁 / 发布前自查）
    --staged          git 暂存区里将要提交的文件（.pre-commit-config.yaml 调用）

检查项：
    1. 明显的新增凭据形态（GitHub PAT、AWS AK、私钥块、sk- 长密钥、
       非空的 YJ_SSH_PWD/YJ_GH_TOKEN/YJ_API_TOKEN 赋值）；
    2. 本地 .env 的 YJ_BAD_WORDS 清单（有 .env 才生效，CI 没有 .env 就跳过）；
    3. 被误跟踪的本地临时路径（tools/local/、tests/_run*/、包含 _tmp_ 的路径）。

输出只打印「文件 + 命中规则名」，绝不回显命中的明文。
"""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

GENERIC = [
    ("github_classic_token", re.compile(r"gh[opusr]_[A-Za-z0-9]{28,}")),
    ("github_fine_grained", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("long_sk_key", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{32,}")),
    ("yitian_env_secret",
     re.compile(r"^YJ_(?:SSH_PWD|GH_TOKEN|API_TOKEN)\s*=\s*[^\s#][^\r\n]*$", re.M)),
]

TEMP_PATH_RULES = [
    ("tracked_tools_local", re.compile(r"^tools/local/")),
    ("tracked_tmp_path", re.compile(r"(^|/)_tmp_[^/]*/")),
    ("tracked_test_run", re.compile(r"^tests/_run[^/]*/")),
]


def git(args, text=True):
    p = subprocess.run(["git"] + args, cwd=ROOT, capture_output=True)
    if p.returncode != 0:
        return None
    return p.stdout.decode("utf-8", "replace") if text else p.stdout


def load_bad_words():
    path = os.path.join(ROOT, ".env")
    words = []
    if os.path.exists(path):
        try:
            for raw in open(path, "r", encoding="utf-8", errors="ignore"):
                line = raw.strip()
                if line.startswith("YJ_BAD_WORDS="):
                    words = [w.strip() for w in line.split("=", 1)[1].split(",") if w.strip()]
        except OSError:
            pass
    return words


def scan_blob(rel, raw, bad_words):
    hits = []
    for name, rx in TEMP_PATH_RULES:
        if rx.search(rel):
            hits.append(name)
    if b"\x00" in raw[:8192]:
        return hits
    text = raw.decode("utf-8", "ignore")
    for name, rx in GENERIC:
        if rx.search(text):
            hits.append(name)
    for i, w in enumerate(bad_words):
        if w in text:
            hits.append("bad_word#%d" % (i + 1))
    return hits


def main(argv):
    ap = argparse.ArgumentParser(description="yitian 敏感串门禁（不扫描 git 历史）")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--tracked", action="store_true", help="扫描已跟踪文件（默认）")
    g.add_argument("--staged", action="store_true", help="只扫描暂存区文件")
    args = ap.parse_args(argv)

    bad = load_bad_words()
    hits = []
    if args.staged:
        names = git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
        if names is None:
            print("[!] 不在 git 仓库里，无法检查暂存区", file=sys.stderr)
            return 2
        for rel in [x.strip() for x in names.splitlines() if x.strip()]:
            raw = git(["show", ":" + rel], text=False)
            if raw is None:
                continue
            for h in scan_blob(rel, raw, bad):
                hits.append((rel, h))
        scope = "暂存区"
    else:
        names = git(["ls-files"])
        if names is None:
            print("[!] 不在 git 仓库里，无法列出跟踪文件", file=sys.stderr)
            return 2
        files = [x.strip() for x in names.splitlines() if x.strip()]
        for rel in files:
            p = os.path.join(ROOT, rel.replace("/", os.sep))
            try:
                with open(p, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            for h in scan_blob(rel, raw, bad):
                hits.append((rel, h))
        scope = "已跟踪文件(%d)" % len(files)

    if hits:
        print("[!] 敏感串门禁命中 %d 处（%s）：" % (len(hits), scope))
        for rel, h in hits[:60]:
            print("  %s  ->  %s" % (rel, h))
        print("请移除命中内容（或把个人脚本移到 tools/local/，该目录已被忽略）。")
        return 1
    print("敏感串门禁 OK（%s，BAD_WORDS=%d 条）" % (scope, len(bad)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
