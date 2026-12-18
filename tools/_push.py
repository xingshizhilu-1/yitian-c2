# -*- coding: utf-8 -*-
"""只上传改动的服务端文件并重启（比全量 deploy_srv 快）。

用法: python tools/_push.py yitian/server/api.py [更多文件...]
"""
import os
import sys

import paramiko

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import Ssh  # noqa: E402

# 凭据从环境变量读（YJ_HOST / YJ_SSH_PORT / YJ_SSH_USER / YJ_SSH_PWD），
# 不再写死在源码里。
_ssh = Ssh()
HOST, PORT, USER, PWD = _ssh.host, _ssh.port, _ssh.user, _ssh.pwd
REMOTE = "/opt/yitian"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    files = sys.argv[1:]
    if not files:
        raise SystemExit("用法: _push.py <相对路径> ...")
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(HOST, port=PORT, username=USER, password=PWD, timeout=30,
                allow_agent=False, look_for_keys=False)
    s = cli.open_sftp()
    for rel in files:
        local = os.path.join(ROOT, rel.replace("/", os.sep))
        remote = REMOTE + "/" + rel
        d = os.path.dirname(remote)
        # 逐级 mkdir
        parts = d.strip("/").split("/")
        for i in range(1, len(parts) + 1):
            p = "/" + "/".join(parts[:i])
            try:
                s.stat(p)
            except IOError:
                s.mkdir(p)
        s.put(local, remote)
        print("[+] %s -> %s (%d 字节)" % (rel, remote, os.path.getsize(local)))
    s.close()

    # 只对 .py 做语法校验。早期实现把命令行里的全部文件都丢给
    # py_compile，推 console.html 时会报
    #   SyntaxError: invalid character '·' (U+00B7)
    # 而且 && 短路会让后面的 restart 被跳过（现在改成 ; 分隔也不行，
    # 因为报错信息会误导成「服务端代码有问题」）。
    pyfiles = [f for f in files if f.endswith(".py")]
    check = ("python3 -m py_compile %s && echo COMPILE_OK; " % " ".join(pyfiles)
             if pyfiles else "echo NO_PY_SKIP_COMPILE; ")
    cmd = ("cd %s && %s"
           "find . -name '__pycache__' -prune -exec rm -rf {} + ; "
           "systemctl restart yitian && sleep 4 && systemctl is-active yitian"
           % (REMOTE, check))
    _in, out, err = cli.exec_command(cmd, timeout=120)
    print(out.read().decode("utf-8", "replace").strip())
    e = err.read().decode("utf-8", "replace").strip()
    if e:
        print("[err]", e[:2000])
    cli.close()


if __name__ == "__main__":
    main()
