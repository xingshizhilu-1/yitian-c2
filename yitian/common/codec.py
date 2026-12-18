"""紧凑二进制序列化（mini-msgpack）。

为什么不用 JSON: 文件传输 / 截图 / 内存块需要 bytes，JSON 只能 base64，
体积膨胀 33%。为什么不直接上 msgpack: 植入体必须零第三方依赖，
这里 120 行就能拿到同样的类型覆盖与更小的开销。

标签:
    0x00 None      0x01 False     0x02 True      0x03 int (zigzag varint)
    0x04 float64   0x05 str       0x06 bytes     0x07 list
    0x08 dict      0x09 uint varint
"""

import struct

__all__ = ["pack", "unpack", "packb", "unpackb", "CodecError"]


class CodecError(Exception):
    pass


# 嵌套深度上限，与 C# 侧 YjProto.MAX_DEPTH 保持一致
_MAX_DEPTH = 32


def _wv(out: bytearray, n: int) -> None:
    """无符号 varint（LEB128）。"""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return


def _rv(buf: bytes, i: int):
    shift = 0
    val = 0
    while True:
        if i >= len(buf):
            raise CodecError("varint 截断")
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7
        # 上限必须是 64：Python 的 int 是任意精度，不像 C/Go 那样会自然
        # 溢出，所以这里不设闸的话，一串 0x80 能让 val 涨到几十万位
        # 后续任何一次位移/比较都要按大整数算，一条几百字节的畸形帧
        # 就能让 CPU 跑满。C# 侧同一个检查见 YjProto.Rv。
        if shift >= 64:
            raise CodecError("varint 溢出")


def _pack(obj, out: bytearray) -> None:
    if obj is None:
        out.append(0x00)
    elif obj is True:
        out.append(0x02)
    elif obj is False:
        out.append(0x01)
    elif isinstance(obj, int):
        if obj >= 0:
            out.append(0x09)
            _wv(out, obj)
        else:
            out.append(0x03)
            _wv(out, (-obj << 1) - 1)
    elif isinstance(obj, float):
        out.append(0x04)
        out += struct.pack("<d", obj)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8", "surrogatepass")
        out.append(0x05)
        _wv(out, len(raw))
        out += raw
    elif isinstance(obj, (bytes, bytearray, memoryview)):
        raw = bytes(obj)
        out.append(0x06)
        _wv(out, len(raw))
        out += raw
    elif isinstance(obj, (list, tuple)):
        out.append(0x07)
        _wv(out, len(obj))
        for it in obj:
            _pack(it, out)
    elif isinstance(obj, dict):
        out.append(0x08)
        _wv(out, len(obj))
        for k, v in obj.items():
            _pack(k, out)
            _pack(v, out)
    else:
        raise CodecError("不支持的类型: %r" % type(obj))


def _unpack(buf: bytes, i: int, depth: int = 0):
    # 递归深度上限。T_LIST / T_DICT 的嵌套层数完全由对端控制，
    # 一条构造好的帧可以嵌套几十万层把栈打爆。Python 抛的是
    # RecursionError（可捕获），但一旦发生在解析中途，调用方通常
    # 只 catch CodecError，异常照样会穿透到读循环把线程打死。
    if depth > _MAX_DEPTH:
        raise CodecError("嵌套过深: %d" % depth)
    if i >= len(buf):
        raise CodecError("缓冲区截断")
    tag = buf[i]
    i += 1
    if tag == 0x00:
        return None, i
    if tag == 0x01:
        return False, i
    if tag == 0x02:
        return True, i
    if tag == 0x03:
        n, i = _rv(buf, i)
        return -((n + 1) >> 1), i
    if tag == 0x09:
        n, i = _rv(buf, i)
        return n, i
    if tag == 0x04:
        if i + 8 > len(buf):
            raise CodecError("float 截断")
        return struct.unpack_from("<d", buf, i)[0], i + 8
    if tag in (0x05, 0x06):
        n, i = _rv(buf, i)
        if i + n > len(buf):
            raise CodecError("blob 截断")
        raw = buf[i:i + n]
        if tag == 0x05:
            return raw.decode("utf-8", "surrogatepass"), i + n
        return raw, i + n
    if tag == 0x07:
        n, i = _rv(buf, i)
        # 每个元素至少占 1 字节 tag，所以 n 不可能超过剩余长度。
        # 不加这道闸，range(260) 会直接卡死（Python 的 range 惰性，
        # 但循环体里每次都要 _unpack，实际等价于死循环）。
        if n > len(buf) - i:
            raise CodecError("list 长度越界 %d > %d" % (n, len(buf) - i))
        arr = []
        for _ in range(n):
            v, i = _unpack(buf, i, depth + 1)
            arr.append(v)
        return arr, i
    if tag == 0x08:
        n, i = _rv(buf, i)
        if n > (len(buf) - i) // 2:
            raise CodecError("dict 长度越界 %d" % n)
        d = {}
        for _ in range(n):
            k, i = _unpack(buf, i, depth + 1)
            v, i = _unpack(buf, i, depth + 1)
            d[k] = v
        return d, i
    raise CodecError("未知标签 0x%02x @%d" % (tag, i - 1))


def pack(obj) -> bytes:
    out = bytearray()
    _pack(obj, out)
    return bytes(out)


def unpack(buf: bytes):
    val, i = _unpack(buf, 0)
    if i != len(buf):
        raise CodecError("尾部残留 %d 字节" % (len(buf) - i))
    return val


packb = pack
unpackb = unpack
