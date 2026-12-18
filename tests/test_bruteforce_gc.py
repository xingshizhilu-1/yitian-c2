# -*- coding: utf-8 -*-
"""验证 SOCKS 认证失败计数的内存回收。

背景：_fails / _bans 以「每个不同的源 IP」为键，公网全网扫描一轮就能
塞进几十万条，早期实现只增不减 —— 稳定的内存泄漏。这里验证：
1. 封禁到期后两个字典都清掉该 IP；
2. 超过阈值时，只失败过一次的探测源会被回收；
3. 真正在连续失败的 IP 不会被误清（否则封禁形同虚设）。
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.server.api import SocksServer  # noqa: E402


def main():
    s = SocksServer(server=None, host="127.0.0.1", port=0)

    # --- 1. 连续失败触发封禁 ---
    for _ in range(6):
        banned = s._note_fail("1.2.3.4")
    assert banned, "第 6 次失败应触发封禁"
    assert s._banned("1.2.3.4"), "应处于封禁中"
    print("[+] 连续 6 次失败正确触发封禁")

    # --- 2. 封禁到期后自动清理 ---
    with s._lock:
        s._bans["1.2.3.4"] = time.time() - 1      # 手工置为已过期
        s._fails["1.2.3.4"] = 3
    assert not s._banned("1.2.3.4"), "过期封禁应失效"
    assert "1.2.3.4" not in s._bans, "过期封禁条目应被删除"
    assert "1.2.3.4" not in s._fails, "解禁后失败计数应归零"
    print("[+] 封禁到期后 _bans/_fails 均被清理")

    # --- 3. 大量一次性探测源被回收 ---
    with s._lock:
        s._fails.clear()
        s._bans.clear()
    for i in range(5000):
        s._note_fail("10.%d.%d.%d" % (i // 65536, (i // 256) % 256, i % 256))
    n = len(s._fails)
    assert n <= 4200, "失败计数字典应被回收到阈值附近，实际 %d" % n
    print("[+] 5000 个一次性探测源被回收，剩余 %d 条" % n)

    # --- 4. 正在连续失败的 IP 不被误清 ---
    with s._lock:
        s._fails.clear()
    for _ in range(3):
        s._note_fail("9.9.9.9")
    for i in range(5000):
        s._note_fail("10.%d.%d.%d" % (i // 65536, (i // 256) % 256, i % 256))
    assert s._fails.get("9.9.9.9", 0) >= 3, \
        "计数 >=2 的活跃 IP 不应被清理，实际 %r" % s._fails.get("9.9.9.9")
    print("[+] 活跃失败计数 %d 未被误清" % s._fails["9.9.9.9"])

    print("\nRESULT: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
