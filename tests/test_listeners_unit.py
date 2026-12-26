"""listeners 包单元测试（1.1.0）：read_hello 多版本解析 + base32 编解码。"""
import asyncio
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common import protocol as P  # noqa: E402
from yitian.common import protocol_v4 as V4  # noqa: E402
from yitian.server.listeners import read_hello, _b32, _unb32  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


server_pub = b"\x11" * 32
build_id = bytes(range(16))
host_uid = bytes(range(100, 116))
p256_pub = V4.p256_generate()[1]


async def _read(blob):
    r = asyncio.StreamReader()
    r.feed_data(blob)
    r.feed_eof()
    return await read_hello(r)


async def main():
    for label, p256 in (("v3", None), ("v4", p256_pub)):
        hello, _a, _b, _c = P.Handshake.client_hello(server_pub, build_id, host_uid, p256)
        got = await _read(hello)
        chk("read_hello %s 回显且长度 %d" % (label, len(hello)),
            got == hello, (len(got), len(hello)))
    # v2（无 host_uid，67 字节）
    hello2, _a, _b, _c = P.Handshake.client_hello(server_pub, build_id)
    chk("read_hello v2 回显", await _read(hello2) == hello2)
    # 坏魔数必须报错
    try:
        await _read(b"XX" + b"\x02" + b"\x00" * 67)
        chk("read_hello 坏魔数被拒", False)
    except Exception:
        chk("read_hello 坏魔数被拒", True)
    # 不支持的版本号也必须报错
    try:
        await _read(b"YJ" + b"\x7f" + b"\x00" * 80)
        chk("read_hello 未知版本被拒", False)
    except Exception:
        chk("read_hello 未知版本被拒", True)


asyncio.run(main())
for n in (0, 1, 10, 32, 100):
    data = bytes((i * 7 + 3) & 0xFF for i in range(n))
    chk("_unb32(_b32(%d)) 往返" % n, _unb32(_b32(data)) == data)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
