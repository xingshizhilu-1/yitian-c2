# -*- coding: utf-8 -*-
"""Registry 容量满时的行为回归。

验证三件事：
1. 容量满但有死会话时，新会话能挤进去（死会话被回收）；
2. 容量满且全是活会话时，明确拒绝（返回 False）；
3. 被回收的死会话，其 conn 会被关闭。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.server.registry import Registry, Session  # noqa: E402


class FakeConn:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def main():
    # --- 场景 1：满表但有死会话 ---
    r = Registry(max_sessions=3)
    alive = []
    for i in range(2):
        s = Session()
        s.alive = True
        assert r.add(s), "活会话应能加入"
        alive.append(s)
    dead = Session()
    dead.alive = False
    dead_conn = FakeConn()
    dead.conn = dead_conn
    assert r.add(dead), "第 3 条（死会话）应能加入"
    print("[+] 已填满 3 条配额（2 活 1 死）")

    newcomer = Session()
    ok = r.add(newcomer)
    assert ok, "满表但有死会话时，新会话必须能挤进来"
    assert r.get(dead.id) is None, "死会话应被回收"
    # 回收时会把 conn 置 None 以避免悬挂引用，所以要在回收前留一份引用再断言
    assert dead_conn.closed, "被回收死会话的 conn 必须关闭"
    assert dead.conn is None, "回收后 conn 应置 None"
    assert r.get(newcomer.id) is newcomer, "新会话应已登记"
    print("[+] 死会话被回收，新会话成功挤入，conn 已关闭")

    # --- 场景 2：满表且全活 ---
    r2 = Registry(max_sessions=2)
    for _ in range(2):
        s = Session()
        s.alive = True
        assert r2.add(s)
    rejected = Session()
    assert not r2.add(rejected), "全活满表时必须拒绝"
    assert r2.get(rejected.id) is None, "被拒绝的会话不应登记"
    print("[+] 全活满表时正确拒绝新会话")

    # --- 场景 3：回收顺序按 last_seen 最老优先 ---
    r3 = Registry(max_sessions=2)
    olds = []
    for ts in (1000, 5000):
        s = Session()
        s.alive = False
        s.last_seen = ts
        assert r3.add(s)
        olds.append(s)
    r3.add(Session())
    assert r3.get(olds[0].id) is None, "应优先回收 last_seen 最老的"
    assert r3.get(olds[1].id) is olds[1], "较新的死会话应保留"
    print("[+] 回收顺序按 last_seen 最老优先")

    print("\nRESULT: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
