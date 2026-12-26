"""监听器：TCP 长连接、HTTP(S) 轮询、DNS 隧道、P2P 中继。

三种传输共用同一套握手与信封逻辑（core.TeamServer），差异只在「怎么搬字节」。
对标 Mythic 的 C2 profile 抽象，但用进程内插件实现，不引入容器编排。
"""

import asyncio
import base64
import os
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ...common.protocol import (FrameReader, Handshake, ProtocolError, envelope,
                               parse_envelope, session_id_for, session_id_for_ip,
                               PROTO_VERSION, MSG_POLL, MSG_REGISTER, MSG_RELAY, PROTO_VERSION_SUITE, CRYPTO_SUITE_STANDARD)
from .. import logs as yj_logs
from ..registry import Session


# ------------------------------------------------------------ 握手读取辅助 --
async def read_hello(reader, magic_len=2):
    """从流里读一个完整的 HELLO，长度按第 3 字节的版本号决定。

    为什么要分两步读：HELLO 有多个合法长度（v2/v3/v4），
    版本号在第 3 个字节。一次 readexactly(83) 会让线上所有 v2 载荷卡住
    等 16 个永远不会到的字节；一次 readexactly(67) 又会把 v3 载荷的
    host_uid 留在缓冲区里，被当成下一帧的帧头，整条连接从此错位。

    只先读 3 字节的代价是可以忽略的：TCP 上载荷本来就是一个 write 把
    整个 HELLO 推出来，第二次 read 直接命中内核缓冲区。

    未知版本立刻抛错而不是继续等，否则一个乱发的字节就能占住 fd 到超时。
    """
    head = await reader.readexactly(4)
    if head[:magic_len] != b"YJ":
        raise ProtocolError("握手 MAGIC 不匹配")
    need = Handshake.hello_len_for(head[2])
    if need == 0:
        raise ProtocolError("不支持的协议版本: %d" % head[2])
    if head[2] == PROTO_VERSION_SUITE and head[3] != CRYPTO_SUITE_STANDARD:
        raise ProtocolError("不支持的密码套件: %d" % head[3])
    return head + await reader.readexactly(need - 4)


# ---------------------------------------------------------------- TCP 长连接 --
