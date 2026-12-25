# -*- coding: utf-8 -*-
"""WebSocket 帧编解码（RFC 6455 最小实现）。"""
import base64
import hashlib
import struct

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_accept_key(key: str) -> str:
    return base64.b64encode(
        hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()


def ws_encode(payload: bytes, opcode: int = 1) -> bytes:
    head = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head.append(n)
    elif n < 65536:
        head.append(126)
        head += struct.pack(">H", n)
    else:
        head.append(127)
        head += struct.pack(">Q", n)
    return bytes(head) + payload


class WsReader:
    """WebSocket 帧读取器（带自持缓冲）。

    为什么不用 `rfile.read(n)` 直接拼帧：`read(n)` 在缓冲区里剩的字节不足
    n 时只会返回已有的那部分（BufferedReader 对 socket 的语义是
    「最多读 n 字节」，不是「读满 n 字节」）。按原写法逐个字段读，
    一旦某个字段跨了 TCP 分段，后续字段就会错位，控制台收到一堆乱码帧
    然后断连。这里统一走 _take(n)：凑不满就一直读，凑满才切走。

    自持缓冲还有个附带好处：调用方即使在中途异常退出，已收字节仍留在
    _buf 里，不会污染下一条连接的状态。
    """

    def __init__(self, rfile):
        self.rfile = rfile
        self._buf = b""

    def _need(self, n):
        while len(self._buf) < n:
            chunk = self.rfile.read(n - len(self._buf))
            if not chunk:
                raise ConnectionError("ws 关闭")
            self._buf += chunk

    def _take(self, n):
        self._need(n)
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def recv(self):
        b1, b2 = self._take(2)
        opcode = b1 & 0x0F
        masked = b2 & 0x80
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self._take(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._take(8))[0]
        mask = self._take(4) if masked else b"\x00" * 4
        data = bytearray(self._take(n)) if n else bytearray()
        if masked:
            for i in range(len(data)):
                data[i] ^= mask[i % 4]
        return opcode, bytes(data)


