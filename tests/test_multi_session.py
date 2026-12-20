# -*- coding: utf-8 -*-
"""「同一份 payload 投到多台机器」的会话隔离回归。

现场：Win11 测试机上跑了两遍载荷，回来控制台里那条会话被改成了 Win11
的主机名，操作员以为没连上。根因是会话键只有 build_id，两台机器算出的
键完全相同，后上线那台把前一台的身份字段覆盖掉了。

这里把当时的调用序列直接打回 Registry / TeamServer._on_register，
断言修复后：
  1. 两台机器是两条独立会话，身份互不覆盖；
  2. 同一台机器重连仍然复用原会话（id 不变）；
  3. HTTP/DNS 那种「名字由 build_id 派生」的传输，第二台靠 alias 认回自己；
  4. upsert_session 的 UPDATE 分支推进 last_seen（否则重启丢会话）；
  5. rekey 后的新 id 是确定性派生的，重启后能重新对上。
"""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.common.config import Config  # noqa: E402
from yitian.common.protocol import session_id_for, session_id_for_ip  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402
from yitian.server.registry import Session  # noqa: E402

BUILD = bytes(range(16))
IP_A = "218.68.64.97"
IP_B = "111.31.152.122"
ID_A = {"hostname": "DESKTOP-ANSNDBB", "username": "lenovo",
        "os": "Windows", "arch": "AMD64", "pid": 100}
ID_B = {"hostname": "User-2025FLCVHG", "username": "Administrator",
        "os": "Windows", "arch": "AMD64", "pid": 200}


def _srv():
    tmp = tempfile.mkdtemp(prefix="yj_multi_")
    cfg = Config()
    cfg.path = os.path.join(tmp, "yitian.json")
    cfg.data["db_path"] = os.path.join(tmp, "yitian.db")
    cfg.data["loot_dir"] = os.path.join(tmp, "loot")
    return TeamServer(cfg), tmp


def case_tcp_two_hosts():
    srv, tmp = _srv()
    try:
        a = Session()
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.transport = "tcp"
        srv.registry.add(a)
        srv._on_register(a, ID_A)

        # 第二台：同一份 exe，不同 IP
        b = Session()
        b.build_id = BUILD.hex()
        b.ip = IP_B
        b.transport = "tcp"
        srv.registry.add(b)
        srv._on_register(b, ID_B)

        assert a.id != b.id, "两台机器必须是两条独立会话"
        assert a.hostname == ID_A["hostname"], \
            "先上线那台的身份不能被覆盖，实际=%r" % a.hostname
        assert b.hostname == ID_B["hostname"]
        live = [s for s in srv.registry.all() if s.alive]
        assert len(live) == 2, "控制台应看到两台在线主机，实际=%d" % len(live)
        print("[+] TCP 同 build 两台机器：两条独立会话，身份互不覆盖")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_tcp_reconnect_same_ip():
    srv, tmp = _srv()
    try:
        a = Session()
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.transport = "tcp"
        srv.registry.add(a)
        srv._on_register(a, ID_A)
        sid = a.id
        hit = srv.registry.by_build(BUILD.hex(), IP_A)
        assert hit is a, "同 IP 重连必须命中同一条会话"
        assert hit.id == sid, "重连后会话 id 不能变"
        print("[+] TCP 同 IP 重连：复用原会话")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_http_two_hosts():
    srv, tmp = _srv()
    try:
        base = session_id_for(BUILD)
        a = Session(base)
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.transport = "http"
        srv.registry.add(a)
        srv._on_register(a, ID_A)

        # 第二台握手时按「老名字 + 自己 IP」找不到，服务端派生第二个名字
        assert srv.registry.by_alias(base, IP_B) is None
        b = Session(session_id_for_ip(BUILD, IP_B))
        b.build_id = BUILD.hex()
        b.ip = IP_B
        b.transport = "http"
        b.alias = base
        srv.registry.add(b)
        srv._on_register(b, ID_B)

        assert a.hostname == ID_A["hostname"]
        assert b.hostname == ID_B["hostname"]
        assert srv.registry.by_alias(base, IP_B) is b, \
            "植入体按老名字投递时必须能认回第二台"
        assert srv.registry.by_alias(base, IP_A) is a, \
            "植入体按老名字投递时必须能认回第一台"
        print("[+] HTTP 同 build 两台机器：各自独立，alias 双向可认")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_last_seen_persisted():
    srv, tmp = _srv()
    try:
        sid = "deadbeefdeadbeef"
        srv.store.upsert_session(sid, hostname="A", alive=1)
        first = [r for r in srv.store.list_sessions() if r["id"] == sid][0]["last_seen"]
        time.sleep(1.1)
        srv.store.upsert_session(sid, hostname="B", alive=1)
        row = [r for r in srv.store.list_sessions() if r["id"] == sid][0]
        assert row["last_seen"] > first, \
            "UPDATE 分支必须推进 last_seen（前 %d 后 %d）" % (first, row["last_seen"])
        assert row["hostname"] == "B"
        print("[+] upsert_session 的 UPDATE 分支已推进 last_seen")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_rekey():
    srv, tmp = _srv()
    try:
        base = session_id_for(BUILD)
        s = Session(base)
        s.build_id = BUILD.hex()
        s.ip = IP_B
        s.transport = "http"
        srv.registry.add(s)
        srv._on_register(s, ID_B)
        # 再报一个不同身份，触发换 id
        srv._on_register(s, {"hostname": "OTHER-HOST", "username": "someone",
                             "os": "Windows", "arch": "AMD64"})
        assert s.id != base, "身份变了必须换 id"
        assert s.alias == base, "老名字必须记进 alias"
        assert s.hostname == "OTHER-HOST"
        assert srv.registry.get(base) is None, "旧 id 不应留在内存"
        assert srv.registry.get(s.id) is s
        assert s.id == session_id_for_ip(BUILD, IP_B), \
            "新 id 必须确定性派生，重启后才能对上"
        print("[+] rekey 正确：新 id 确定性派生，alias 保留老名字")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_restore_after_restart():
    """重启后从 DB 装回来的 http 会话，必须能凭 build_id 反算出 alias。"""
    srv, tmp = _srv()
    try:
        base = session_id_for(BUILD)
        new_sid = session_id_for_ip(BUILD, IP_B)
        srv.store.upsert_session(new_sid, build_id=BUILD.hex(), hostname="W11",
                                 username="Administrator", os="Windows",
                                 arch="AMD64", ip=IP_B, transport="http",
                                 alive=0)
        srv2 = TeamServer(srv.cfg)
        got = srv2.registry.get(new_sid)
        assert got is not None, "重启后必须把会话记录装回来"
        assert got.alias == base, "重启后必须能反算出植入体认识的老名字"
        assert srv2.registry.by_alias(base, IP_B) is got, \
            "重启后植入体按老名字投递必须能认回这条会话"
        print("[+] 重启恢复：http 会话的 alias 能凭 build_id 反算")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    case_tcp_two_hosts()
    case_tcp_reconnect_same_ip()
    case_http_two_hosts()
    case_last_seen_persisted()
    case_rekey()
    case_restore_after_restart()
    print("\nRESULT: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
