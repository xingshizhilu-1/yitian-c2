# -*- coding: utf-8 -*-
"""部署与运维脚本的统一配置入口。

为什么要有这一层
    早先每个脚本都在源码里写死主机地址与 root 口令。一旦仓库进了远端
    （哪怕是私有库），凭据就跟着代码走，改口令还要挨个文件改。
    现在统一从环境变量读，源码里只剩变量名。

用法
    set YJ_HOST=1.2.3.4
    set YJ_SSH_PORT=22
    set YJ_SSH_USER=root
    set YJ_SSH_PWD=******
    python tools/deploy_srv.py

    或者放一个 .env 到项目根（已被 .gitignore 排除），本模块会自动加载。

缺变量时的行为
    直接抛 SystemExit 并说明缺哪个变量。不要给默认值兜底 —— 默认值一旦
    被误用，就会往一台不该连的机器上推代码。
"""
import os
import sys


def _load_dotenv():
    """加载项目根的 .env（KEY=VALUE 每行一条，# 开头为注释）。"""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, ".env")
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except OSError:
        pass


_load_dotenv()


def need(name, hint=""):
    """取必填环境变量，缺失则退出。"""
    v = os.environ.get(name, "").strip()
    if not v:
        msg = "[配置缺失] 环境变量 %s 未设置" % name
        if hint:
            msg += "\n            %s" % hint
        msg += "\n            可写入项目根 .env 文件，或 export / set 后重跑。"
        print(msg, file=sys.stderr)
        raise SystemExit(2)
    return v


def opt(name, default=""):
    return os.environ.get(name, default).strip() or default


class Ssh(object):
    """SSH 端点四元组，从环境变量一次性取出。"""

    def __init__(self):
        self.host = need("YJ_HOST", "例：YJ_HOST=203.0.113.10")
        self.port = int(opt("YJ_SSH_PORT", "22"))
        self.user = opt("YJ_SSH_USER", "root")
        self.pwd = need("YJ_SSH_PWD", "SSH 登录口令，不要写进源码")

    def __repr__(self):
        # 口令永远不 repr，避免误打进日志
        return "Ssh(%s@%s:%d)" % (self.user, self.host, self.port)


def api_base():
    """控制台 API 根地址，例：http://203.0.113.10:5000"""
    return need("YJ_API", "例：YJ_API=http://203.0.113.10:5000")


def api_password():
    return need("YJ_API_PWD", "控制台登录口令")


def payload_host():
    """载荷回连地址（植入体 C2 host）。"""
    return need("YJ_PAYLOAD_HOST", "例：YJ_PAYLOAD_HOST=203.0.113.10")
