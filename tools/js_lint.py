#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""控制台 JS 静态门禁（1.1.1）：node --check 语法检查 + 资源表/HTML 引用一致性。"""
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from yitian.server.api import console_assets  # noqa: E402


def main():
    node = shutil.which("node")
    if not node:
        print("[!] 未找到 node（需要 Node.js 做 JS 语法静态检查）")
        return 1
    errs = []
    js_files = []
    for path, (name, ctype) in sorted(console_assets._ASSETS.items()):
        if not path.startswith("/console"):
            continue
        p = os.path.join(console_assets.SERVER_DIR, name)
        if not os.path.isfile(p):
            errs.append("缺少资源文件: %s" % name)
            continue
        if ctype.startswith("application/javascript"):
            js_files.append((path, name))
            r = subprocess.run([node, "--check", p], capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=30)
            if r.returncode != 0:
                errs.append("node --check 失败 %s: %s" % (name, (r.stderr or r.stdout)[-300:]))
        elif ctype.startswith("text/css"):
            if len(open(p, "rb").read()) < 100:
                errs.append("CSS 文件疑似为空: %s" % name)
    html = open(os.path.join(console_assets.SERVER_DIR, "console.html"),
                encoding="utf-8").read()
    for path, name in js_files:
        if ('<script src="%s"></script>' % path) not in html:
            errs.append("console.html 未按资源表引用 %s" % path)
    if '<link rel="stylesheet" href="/console.css">' not in html:
        errs.append("console.html 未引用 /console.css")
    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>\s*\S", html, re.I):
        errs.append("console.html 仍含内联脚本正文（应外链到 console-*.js）")
    if not js_files:
        errs.append("资源表中没有 JS 文件")
    if errs:
        print("[!] JS 静态门禁不通过（%d 项）：" % len(errs))
        for e in errs:
            print("    - " + e)
        return 1
    print("js lint OK（node --check %d 个 JS 文件；HTML 引用与资源表一致）" % len(js_files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
