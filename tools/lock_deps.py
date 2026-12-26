#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""重新生成带哈希的依赖锁文件（P2-1）。

前置：`python -m pip install pip-tools`
用法：
    python tools/lock_deps.py            # 生成 requirements.lock + requirements-dev.lock
    python tools/lock_deps.py --check    # 只校验锁文件存在且非空（CI 用；不联网）

CI 与本地统一用：
    python -m pip install --require-hashes -r requirements-dev.lock
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def compile_one(src, out):
    cmd = [sys.executable, "-m", "piptools", "compile", "--generate-hashes",
           "--strip-extras", "--quiet", "--output-file", os.path.join(ROOT, out),
           os.path.join(ROOT, src)]
    p = subprocess.run(cmd, cwd=ROOT)
    if p.returncode != 0:
        raise SystemExit("[!] pip-compile 失败: %s" % src)
    print("[+] %s -> %s" % (src, out))


def main(argv):
    if "--check" in argv:
        for name in ("requirements.lock", "requirements-dev.lock"):
            p = os.path.join(ROOT, name)
            if not os.path.isfile(p) or os.path.getsize(p) < 200:
                print("[!] 缺少锁文件或内容为空: %s（运行 python tools/lock_deps.py）" % name)
                return 1
            txt = open(p, "r", encoding="utf-8").read()
            if "--hash=sha256:" not in txt:
                print("[!] %s 不含哈希（需 --generate-hashes）" % name)
                return 1
        print("依赖锁文件 OK（requirements.lock / requirements-dev.lock）")
        return 0
    compile_one("requirements.in", "requirements.lock")
    compile_one("requirements-dev.in", "requirements-dev.lock")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
