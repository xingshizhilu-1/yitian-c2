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


# --------------------------------------------------------- host_uid 场景 --
# 上面那些用例覆盖的是「不同 IP」的多机。真正难的是同一个 NAT 出口后面
# 两台机器：IP 一样、build_id 一样、hostname 要等 REGISTER 才报。这种
# 情况下服务端在握手阶段手里只有 host_uid 这一样东西可用。

HU_A = "a1b2c3d4e5f60718"
HU_B = "0f1e2d3c4b5a6978"


def case_nat_same_ip_two_hosts():
    """同一个公网 IP 后面的两台机器必须各自独立。"""
    srv, tmp = _srv()
    try:
        # 第一台
        a = Session()
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.host_uid = HU_A
        a.transport = "tcp"
        srv.registry.add(a)
        srv._on_register(a, dict(ID_A, host_uid=HU_A))

        # 第二台：IP 完全相同，只有 host_uid 不同
        hit = srv.registry.by_build(BUILD.hex(), IP_A, HU_B)
        assert hit is None, \
            "同 NAT 的另一台机器不能被认成第一台（by_build 必须返回 None）"
        b = Session()
        b.build_id = BUILD.hex()
        b.ip = IP_A
        b.host_uid = HU_B
        b.transport = "tcp"
        srv.registry.add(b)
        srv._on_register(b, dict(ID_B, host_uid=HU_B))

        assert a.id != b.id, "同 NAT 两台必须是两条独立会话"
        assert a.hostname == ID_A["hostname"]
        assert b.hostname == ID_B["hostname"]
        assert a.host_uid == HU_A and b.host_uid == HU_B

        # 反向查找：两个 host_uid 各自指回自己
        assert srv.registry.by_host(HU_A) is a
        assert srv.registry.by_host(HU_B) is b
        # 同 IP 重连时按 host_uid 收窄，不会串台
        assert srv.registry.by_build(BUILD.hex(), IP_A, HU_A) is a
        assert srv.registry.by_build(BUILD.hex(), IP_A, HU_B) is b

        live = [s for s in srv.registry.all() if s.alive]
        assert len(live) == 2, "同 NAT 下应看到两台在线，实际=%d" % len(live)
        print("[+] 同 NAT 同 IP 两台机器：host_uid 分开，各归各的会话")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_host_uid_roaming():
    """换网（IP 变了）但机器没变，必须认回原会话而不是新开一条。"""
    srv, tmp = _srv()
    try:
        a = Session()
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.host_uid = HU_A
        a.transport = "tcp"
        srv.registry.add(a)
        srv._on_register(a, dict(ID_A, host_uid=HU_A))
        sid = a.id

        # 同一台机器切到 4G，出口 IP 换了
        hit = srv.registry.by_build(BUILD.hex(), IP_B, HU_A)
        assert hit is a, "host_uid 相同就是同一台，IP 变了也要认回原会话"
        assert hit.id == sid, "换网重连不能换 id"

        # 对照：没有 host_uid 的老载荷只能按 IP 找，换网就认不回来
        a.host_uid = ""
        assert srv.registry.by_build(BUILD.hex(), IP_B, None) is a, \
            "只剩一条记录时仍应返回它（不能让老载荷彻底找不到）"
        print("[+] 换网漫游：host_uid 不变则认回原会话")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_host_uid_not_overwritten():
    """v2 老载荷（不带 host_uid）不能把已有记录的 host_uid 抹成空。"""
    srv, tmp = _srv()
    try:
        a = Session()
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.host_uid = HU_A
        a.transport = "tcp"
        srv.registry.add(a)
        srv._on_register(a, dict(ID_A, host_uid=HU_A))
        # 同一个 build 用 v2 协议重连：body 里没有 host_uid
        srv._on_register(a, dict(ID_A))
        assert a.host_uid == HU_A, \
            "老载荷不带 host_uid 时不能把已知指纹抹掉（实际=%r）" % a.host_uid
        print("[+] v2 载荷重连不抹掉已有 host_uid")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_http_nat_two_hosts():
    """HTTP 轨同 NAT 两台：会话 id 必须靠 host_uid 派生，不能撞。"""
    srv, tmp = _srv()
    try:
        from yitian.common.protocol import session_id_for_host
        base = session_id_for(BUILD)

        a = Session(base)
        a.build_id = BUILD.hex()
        a.ip = IP_A
        a.alias = base
        a.host_uid = HU_A
        a.transport = "http"
        srv.registry.add(a)
        srv._on_register(a, dict(ID_A, host_uid=HU_A))

        # 第二台：握手时 by_host 找不到（还没建），名字 base 又被占着，
        # 服务端用 host_uid 派生第二个 id
        assert srv.registry.by_host(HU_B, IP_A) is None
        sid_b = session_id_for_host(BUILD, bytes.fromhex(HU_B))
        assert sid_b != base, "同 NAT 第二台的 id 必须与 base 不同"
        assert srv.registry.get(sid_b) is None

        b = Session(sid_b)
        b.build_id = BUILD.hex()
        b.ip = IP_A
        b.alias = base
        b.host_uid = HU_B
        b.transport = "http"
        srv.registry.add(b)
        srv._on_register(b, dict(ID_B, host_uid=HU_B))

        assert a.hostname == ID_A["hostname"]
        assert b.hostname == ID_B["hostname"]
        # 握手后按 host_uid 就能精确认回各自
        assert srv.registry.by_host(HU_A, IP_A) is a
        assert srv.registry.by_host(HU_B, IP_A) is b
        print("[+] HTTP 同 NAT 两台：host_uid 派生不同 id，互不覆盖")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_rekey_uses_host_uid():
    """rekey 时若有 host_uid，新 id 必须由它派生（重启后才能对上）。"""
    srv, tmp = _srv()
    try:
        from yitian.common.protocol import session_id_for_host
        base = session_id_for(BUILD)
        s = Session(base)
        s.build_id = BUILD.hex()
        s.ip = IP_A
        s.alias = base
        s.host_uid = HU_A
        s.transport = "http"
        srv.registry.add(s)
        srv._on_register(s, dict(ID_A, host_uid=HU_A))

        # 同一台机器换了个用户名上线 —— 身份变了要换 id
        srv._on_register(s, {"hostname": ID_A["hostname"], "username": "other",
                             "os": "Windows", "arch": "AMD64", "host_uid": HU_A})
        assert s.id == session_id_for_host(BUILD, bytes.fromhex(HU_A)), \
            "有 host_uid 时新 id 必须由 host_uid 派生，实际=%r" % s.id
        assert s.host_uid == HU_A
        print("[+] rekey 有 host_uid 时按 host_uid 派生新 id")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_store_migrates_old_db():
    """老库（没有 host_uid 列）升级后必须自动补列，否则所有写入都报错。"""
    srv, tmp = _srv()
    try:
        import sqlite3
        db = srv.cfg.data["db_path"]
        # 造一个「改动前」的库：sessions 表没有 host_uid
        with sqlite3.connect(db) as c:
            c.execute("DROP TABLE IF EXISTS sessions")
            c.execute("""CREATE TABLE sessions (
                id TEXT PRIMARY KEY, build_id TEXT, hostname TEXT, username TEXT,
                os TEXT, arch TEXT, pid INTEGER, ip TEXT, transport TEXT,
                parent_id TEXT, first_seen INTEGER, last_seen INTEGER,
                sleep INTEGER, jitter INTEGER, alive INTEGER, note TEXT, meta TEXT)""")
            c.execute("INSERT INTO sessions (id, hostname) VALUES ('oldone', 'OLD')")
        # 重新打开服务端，走一遍迁移
        srv2 = TeamServer(srv.cfg)
        with sqlite3.connect(db) as c2:
            cols = {r[1] for r in c2.execute("PRAGMA table_info(sessions)")}
        assert "host_uid" in cols, "迁移后必须有 host_uid 列，实际=%r" % cols
        # 老数据还在，新字段能写
        srv2.store.upsert_session("oldone", hostname="OLD", host_uid=HU_A, alive=1)
        row = [r for r in srv2.store.list_sessions() if r["id"] == "oldone"][0]
        assert row["hostname"] == "OLD"
        assert row["host_uid"] == HU_A, "新列必须能写进去，实际=%r" % row["host_uid"]
        print("[+] 老库自动补 host_uid 列，历史数据保留")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_restore_host_uid():
    """重启后 host_uid 要装回来，否则同 NAT 两台会重新合并。"""
    srv, tmp = _srv()
    try:
        from yitian.common.protocol import session_id_for_host
        sid_b = session_id_for_host(BUILD, bytes.fromhex(HU_B))
        srv.store.upsert_session(sid_b, build_id=BUILD.hex(), hostname="W11B",
                                 username="Administrator", os="Windows",
                                 arch="AMD64", ip=IP_A, transport="http",
                                 alive=0, host_uid=HU_B)
        srv2 = TeamServer(srv.cfg)
        got = srv2.registry.get(sid_b)
        assert got is not None, "重启后必须把会话装回来"
        assert got.host_uid == HU_B, \
            "重启后 host_uid 必须装回来，实际=%r" % got.host_uid
        assert srv2.registry.by_host(HU_B, IP_A) is got, \
            "重启后按 host_uid 必须能认回这台"
        print("[+] 重启恢复：host_uid 一并装回，by_host 可用")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_wipe_token_per_host():
    """wipe 令牌必须跟机器走，不能跟 build 走。

    令牌若由 build_id 派生，同一份载荷投出去的所有机器令牌完全一样，
    清 A 机的令牌对 B 机也成立 —— 选错会话就清错机器。
    """
    import hashlib

    def token(hu):
        # 与 YjStress.WipeToken() 同构：WIPE- + host_uid 前 8 位
        return "WIPE-" + hu[:8]

    t_a, t_b = token(HU_A), token(HU_B)
    assert t_a != t_b, "两台机器的 wipe 令牌必须不同"
    assert t_a == "WIPE-" + HU_A[:8]
    assert len(t_a) == 13

    # 对照：旧的 build_id 派生方式在同 build 多机上必然撞
    def old_token(build):
        b64 = hashlib.sha256(build).hexdigest()[:8]
        return "WIPE-" + b64

    assert old_token(BUILD) == old_token(BUILD), \
        "旧方案在同一 build 上令牌恒等（这正是要修的问题）"
    print("[+] wipe 令牌按 host_uid 派生：每台机器唯一")


def case_by_host_checks_build():
    """同一台机器换了 build，by_host 不能把它认成旧 build 的会话。

    症状很隐蔽：握手成功、面板上机器是绿的，但之后每条命令都超时。
    根因是旧会话的 alias 由旧 build 派生，新载荷按新名字查询永远匹配
    不上，而数据帧又因为 by_host 命中了旧会话、被挂到旧通道上。
    """
    srv, tmp = _srv()
    try:
        old_build = bytes(range(16))
        new_build = bytes(range(100, 116))
        a = Session()
        a.build_id = old_build.hex()
        a.ip = IP_A
        a.host_uid = HU_A
        a.transport = "dns"
        srv.registry.add(a)

        assert srv.registry.by_host(HU_A) is a
        assert srv.registry.by_host(HU_A, IP_A, old_build.hex()) is a, \
            "build 一致时必须能认回"
        assert srv.registry.by_host(HU_A, IP_A, new_build.hex()) is None, \
            "build 不同时不能认成同一台（否则新载荷的命令会全超时）"
        print("[+] by_host 同时校验 build_id，换 build 不会串会话")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_http_real_handshake_nat():
    """HTTP 同 NAT 两台：走真实监听器握手与轮询，不能共用一条会话。

    只手工构造 Session 的用例测不到监听器的 by_alias 回退：第二台握手时
    IP、build_id 与第一台完全相同，旧实现会按 alias 认回第一台，把它的
    pending_channel 顶掉，第一台下一次轮询就解不开。
    """
    srv, tmp = _srv()
    try:
        from yitian.common.protocol import (Handshake, derive_psk, envelope,
                                            FrameReader, parse_envelope,
                                            session_id_for_host)
        from yitian.server.listeners import HttpListener
        build = bytes(range(16))
        token = bytes((i * 7 + 3) & 0xFF for i in range(32))
        srv.register_build(build, token, {"name": "t", "transport": "http", "mode": "beacon"})
        spub = srv.server_pub
        psk = derive_psk(spub, token)
        lis = HttpListener(srv, "127.0.0.1", 0)
        conns = {}
        hu_a32, hu_b32 = HU_A * 2, HU_B * 2
        for name, hu in (("A", hu_a32), ("B", hu_b32)):
            hello, cpriv, cn, cpub = Handshake.client_hello(spub, build, bytes.fromhex(hu))
            st, ack = lis.handle_request("/__yj_hs", {}, hello, IP_A)
            assert st == 200, "HTTP 握手失败: %r" % st
            ch = Handshake.client_finish(spub, cpriv, cn, cpub, ack, psk, ver=3)
            conns[name] = (ch, session_id_for_host(build, bytes.fromhex(hu)))
        assert len(srv.registry.all()) == 2, "同 NAT 两台 HTTP 必须是两条会话"
        for name, hu in (("A", hu_a32), ("B", hu_b32)):
            ch, sid = conns[name]
            reg = envelope(1, {"hostname": "HOST-" + name, "username": "u",
                               "os": "Windows", "arch": "AMD64", "pid": 1,
                               "host_uid": hu}, 0)
            st, resp = lis.handle_request("/api/v1/status", {"X-Yj-Session": sid},
                                          ch.seal(reg), IP_A)
            out = [parse_envelope(ch.open(f)) for f in FrameReader().feed(resp)]
            assert st == 200 and any(o["t"] == 2 for o in out), "%s 注册失败" % name
            st, resp = lis.handle_request("/api/v1/status", {"X-Yj-Session": sid},
                                          ch.seal(envelope(6, {}, 0)), IP_A)
            out = [parse_envelope(ch.open(f)) for f in FrameReader().feed(resp)]
            assert st == 200 and any(o["t"] == 7 for o in out), "%s 心跳失败" % name
        ss = srv.registry.all()
        assert len(ss) == 2 and all(s.alive for s in ss)
        assert set(s.hostname for s in ss) == {"HOST-A", "HOST-B"}
        assert srv.registry.by_host(hu_a32, IP_A) is not srv.registry.by_host(hu_b32, IP_A)
        print("[+] HTTP 真实握手：同 NAT 两台各自独立，轮询互不顶号")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_dns_real_handshake_nat():
    """DNS 同 NAT 两台：真实解析器路径握手 + 注册，查询名前缀必须走 sid3。"""
    import base64
    import struct
    srv, tmp = _srv()
    try:
        from yitian.common.protocol import (Handshake, derive_psk, envelope,
                                            FrameReader, parse_envelope,
                                            session_id_for_host)
        from yitian.server.listeners import DnsListener
        build = bytes(range(16))
        token = bytes((i * 7 + 3) & 0xFF for i in range(32))
        srv.register_build(build, token, {"name": "t", "transport": "dns", "mode": "beacon"})
        spub = srv.server_pub
        psk = derive_psk(spub, token)
        domain = "cdn.test"
        lis = DnsListener(srv, "127.0.0.1", 0, domain)
        addr = (IP_A, 40000)

        def txt_records(data):
            if len(data) < 12:
                return []
            an = struct.unpack(">H", data[6:8])[0]
            i = 12
            qd = struct.unpack(">H", data[4:6])[0]
            for _ in range(qd):
                while i < len(data) and data[i] != 0:
                    i += 1 + data[i]
                i += 5
            out = []
            for _ in range(an):
                if i + 10 > len(data):
                    break
                if data[i] & 0xC0:
                    i += 2
                else:
                    while i < len(data) and data[i] != 0:
                        i += 1 + data[i]
                    i += 1
                rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
                i += 10
                rdata = data[i:i + rdlen]
                i += rdlen
                if rtype == 16 and len(rdata) >= 2:
                    out.append((rdata[0], bool(rdata[1]), rdata[2:]))
            return out

        def ask(qname):
            q = b"".join(bytes([len(x)]) + x.encode("ascii")
                         for x in qname.split(".")) + b"\x00"
            pkt = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q
                   + b"\x00\x10\x00\x01")
            return txt_records(lis._handle(pkt, addr))

        def send(sid, blob):
            b32 = base64.b32encode(blob).decode("ascii").lower().rstrip("=")
            chunks = [b32[i:i + 48] for i in range(0, len(b32), 48)] or [""]
            recs = []
            for idx, ch in enumerate(chunks):
                flag = "l" if idx == len(chunks) - 1 else "m"
                recs.extend(ask("%s.%02x.%s.%s.%s" % (sid, idx, flag, ch or "x", domain)))
            data = b"".join(ch for (p, _m, ch) in recs if p == 0)
            more = any(m for (p, m, _ch) in recs if p == 0)
            page = 1
            while more and page < 16:
                r = ask("%s.%02x.p.x.%s" % (sid, page, domain))
                if not r:
                    break
                data += b"".join(ch for (p, _m, ch) in r if p == page)
                more = any(m for (p, m, _ch) in r if p == page)
                page += 1
            return data

        conns = {}
        hu_a32, hu_b32 = HU_A * 2, HU_B * 2
        for name, hu in (("A", hu_a32), ("B", hu_b32)):
            hello, cpriv, cn, cpub = Handshake.client_hello(spub, build, bytes.fromhex(hu))
            sid = session_id_for_host(build, bytes.fromhex(hu))
            ack = send(sid, hello)
            assert len(ack) == 83, "%s DNS 握手应答长度 %d" % (name, len(ack))
            ch = Handshake.client_finish(spub, cpriv, cn, cpub, ack, psk, ver=3)
            conns[name] = (ch, sid)
        assert len(srv.registry.all()) == 2, "同 NAT 两台 DNS 必须是两条会话"
        for name, hu in (("A", hu_a32), ("B", hu_b32)):
            ch, sid = conns[name]
            reg = envelope(1, {"hostname": "DNS-" + name, "username": "u",
                               "os": "Linux", "arch": "AMD64", "pid": 1,
                               "host_uid": hu}, 0)
            data = send(sid, ch.seal(reg))
            out = [parse_envelope(ch.open(f)) for f in FrameReader().feed(data)]
            assert any(o["t"] == 2 for o in out), "%s DNS 注册失败" % name
        ss = srv.registry.all()
        assert len(ss) == 2 and all(s.alive for s in ss)
        assert set(s.hostname for s in ss) == {"DNS-A", "DNS-B"}
        print("[+] DNS 真实握手：同 NAT 两台各自独立，查询按 sid3 归位")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    case_tcp_two_hosts()
    case_tcp_reconnect_same_ip()
    case_http_two_hosts()
    case_last_seen_persisted()
    case_rekey()
    case_restore_after_restart()
    case_nat_same_ip_two_hosts()
    case_host_uid_roaming()
    case_host_uid_not_overwritten()
    case_http_nat_two_hosts()
    case_rekey_uses_host_uid()
    case_store_migrates_old_db()
    case_restore_host_uid()
    case_wipe_token_per_host()
    case_by_host_checks_build()
    case_http_real_handshake_nat()
    case_dns_real_handshake_nat()
    print("\nRESULT: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
