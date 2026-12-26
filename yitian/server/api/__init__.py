# -*- coding: utf-8 -*-
"""操作员 API 包。

1.0.3 起由单文件 api.py（2800+ 行）拆分为本包。对外入口保持不变：
``from yitian.server.api import OperatorAPI, SocksServer``。

模块职责：
    common.py      常量时间比较 / BodyError / 路径与文本工具 / v2 命令自省
    websocket.py   WebSocket 帧编解码（WsReader / ws_encode / ws_accept_key）
    socks.py       SOCKS5 跳板（SocksServer / SocksStream）
    httpd.py       有界线程的 ThreadingHTTPServer
    shares.py      一次性下载票据 + 一行命令（ShareMixin）
    ratelimit.py   登录失败限速与真实客户端 IP（LoginRateLimitMixin）
    operator.py    OperatorAPI：生命周期 / HTTP Handler / 鉴权分发 / WS 广播
    access.py      请求级访问日志 + 管理面审计（AccessLogMixin，P1-5）
    router.py      _route：按路径把请求分发给各领域路由组
    routes_*.py    领域路由：core / tasks / builds / files / env / v2
"""
from .common import (BodyError, _classify_payload, _confine, _ct_eq, _int,
                     _jsonable, _local_ips, _payload_sizes, _tag8, _txt)
from .websocket import WsReader, ws_accept_key, ws_encode
from .socks import SocksServer, SocksStream
from .httpd import _ExclusiveHTTPServer
from .operator import OperatorAPI

__all__ = [
    "OperatorAPI", "SocksServer", "SocksStream", "_ExclusiveHTTPServer",
    "BodyError", "_ct_eq", "_int", "_confine", "_classify_payload",
    "_jsonable", "_txt", "_tag8", "_local_ips", "_payload_sizes",
    "WsReader", "ws_accept_key", "ws_encode",
]
