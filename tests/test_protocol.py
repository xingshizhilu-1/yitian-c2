import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from yitian.common.protocol import (Handshake, derive_psk, envelope, frame,
                                    FrameReader, parse_envelope, MSG_PING,
                                    SecureChannel)
from yitian.common.purecrypto import x25519_keypair

ok = True


def chk(name, cond):
    global ok
    ok = ok and cond
    print(("PASS " if cond else "FAIL ") + name)


# 服务端密钥对
s_priv, s_pub = x25519_keypair()
build_id = os.urandom(16)
build_token = os.urandom(32)
psk = derive_psk(s_pub, build_token)

# 客户端握手
hello, c_priv, c_nonce, c_pub = Handshake.client_hello(s_pub, build_id)
ack, s_ch, bid, huid = Handshake.server_ack(hello, s_priv, s_pub, lambda b: psk if b == build_id else None)
chk("build_id 回传", bid == build_id)
chk("v2 不带 host_uid", huid == b"")
c_ch = Handshake.client_finish(s_pub, c_priv, c_nonce, c_pub, ack, psk)

# 双向加解密
m1 = envelope(MSG_PING, {"x": 1, "s": "你好", "bin": b"\x00\xff"})
sealed = c_ch.seal(m1)
r = FrameReader()
chk("单帧解析", len(r.feed(sealed)) == 1)
pt = s_ch.open(sealed[4:])
chk("客户端->服务端解密", parse_envelope(pt)["b"]["s"] == "你好")
chk("bytes 保真", parse_envelope(pt)["b"]["bin"] == b"\x00\xff")

# 反向
back = s_ch.seal(envelope(MSG_PING, {"y": 2}))
chk("服务端->客户端解密", parse_envelope(c_ch.open(back[4:]))["b"]["y"] == 2)

# 重放应失败
try:
    s_ch.open(sealed[4:])
    chk("重放被拒", False)
except Exception:
    chk("重放被拒", True)

# 分片喂入
r2 = FrameReader()
blob = c_ch.seal(envelope(MSG_PING, {"big": b"a" * 5000}))
out = []
for i in range(0, len(blob), 7):
    out += r2.feed(blob[i:i + 7])
chk("分片重组", len(out) == 1 and len(s_ch.open(out[0])) > 5000)

# 错误 psk 必须失败
bad_psk = os.urandom(32)
hello2, c2_priv, c2_nonce, c2_pub = Handshake.client_hello(s_pub, build_id)
ack2, s2_ch, _, _ = Handshake.server_ack(hello2, s_priv, s_pub, lambda b: psk)
try:
    Handshake.client_finish(s_pub, c2_priv, c2_nonce, c2_pub, ack2, bad_psk)
    chk("错误 psk 被拒", False)
except Exception:
    chk("错误 psk 被拒", True)

# 未知 build_id 被拒
hello3, *_ = Handshake.client_hello(s_pub, os.urandom(16))
try:
    Handshake.server_ack(hello3, s_priv, s_pub, lambda b: None)
    chk("未知 build 被拒", False)
except Exception:
    chk("未知 build 被拒", True)

# ---------------------------------------------------------- v2 冒充攻击回归 --
# 攻击者抓到一个合法 HELLO（build_id 明文可见），但不知道 build_token。
# v1 的 ikm = e1‖e2 只由公开信息构成，攻击者能算出与合法端一致的密钥材料。
# v2 把 psk 拌进 ikm，没有 build_token 就派生不出同一个会话密钥。
from yitian.common.purecrypto import x25519, aead_seal  # noqa: E402

hello4, a4_priv, a4_nonce, a4_pub = Handshake.client_hello(s_pub, build_id)
# 攻击者用错误的 psk 也能通过 HMAC 校验吗？不能 —— 但这里验证的是更本质的一点：
# 即便攻击者伪造了 proof（假设它拿到了 build_id 与全部公开参数），
# 只要 psk 不对，两边派生出的会话密钥就不同，密文互通必然失败。
ack4, s4_ch, _, _ = Handshake.server_ack(hello4, s_priv, s_pub, lambda b: psk)
fake_psk = os.urandom(32)
try:
    Handshake.client_finish(s_pub, a4_priv, a4_nonce, a4_pub, ack4, fake_psk)
    chk("冒充者拿不到会话", False)
except Exception:
    chk("冒充者拿不到会话", True)

# 正向确认：psk 确实参与了 KDF —— 同 e1/e2、不同 psk 派生的密钥必须不同
from yitian.common.protocol import _finish_derive  # noqa: E402

e1 = os.urandom(32)
e2 = os.urandom(32)
n1 = os.urandom(16)
n2 = os.urandom(16)
c_a = _finish_derive(e1, e2, n1, n2, psk, False)
c_b = _finish_derive(e1, e2, n1, n2, os.urandom(32), False)
ka = c_a.seal(envelope(MSG_PING, {"z": 1}))
try:
    c_b.open(ka[4:])
    chk("psk 参与 KDF", False)
except Exception:
    chk("psk 参与 KDF", True)

# ------------------------------------------------- v3 host_uid 协议回归 --
# 同一份载荷投到两台机器，握手阶段唯一的区分依据就是 host_uid。
# 这段验证三件事：长度分流正确、host_uid 能原样送到服务端、
# 两台的 host_uid 不同且各自能独立握手。
from yitian.common.protocol import (PROTO_VERSION, PROTO_VERSION_HOST,
                                    derive_host_uid, session_id_for,
                                    session_id_for_host, session_id_for_ip)  # noqa: E402

hu_a = derive_host_uid(b"machine-guid-A", b"S-1-5-21-AAA")
hu_b = derive_host_uid(b"machine-guid-B", b"S-1-5-21-BBB")
chk("host_uid 是 16 字节", len(hu_a) == 16 and len(hu_b) == 16)
chk("不同机器 host_uid 不同", hu_a != hu_b)
chk("同原料 host_uid 稳定", hu_a == derive_host_uid(b"machine-guid-A", b"S-1-5-21-AAA"))
chk("原料顺序敏感", derive_host_uid(b"x", b"y") != derive_host_uid(b"y", b"x"))

hello_v3, v3_priv, v3_nonce, v3_pub = Handshake.client_hello(s_pub, build_id, hu_a)
chk("v3 HELLO 长度 83", len(hello_v3) == 83)
chk("v3 版本号 3", hello_v3[2] == PROTO_VERSION_HOST)
chk("peek_version 读到 3", Handshake.peek_version(hello_v3) == PROTO_VERSION_HOST)
chk("hello_len_for(3)=83", Handshake.hello_len_for(PROTO_VERSION_HOST) == 83)
chk("hello_len_for(2)=67", Handshake.hello_len_for(PROTO_VERSION) == 67)
chk("未知版本返回 0", Handshake.hello_len_for(9) == 0)

ack_v3, s_v3, bid_v3, huid_v3 = Handshake.server_ack(hello_v3, s_priv, s_pub, lambda b: psk)
chk("v3 host_uid 送达服务端", huid_v3 == hu_a)
chk("v3 build_id 正确", bid_v3 == build_id)
chk("v3 ACK 回显版本 3", ack_v3[2] == PROTO_VERSION_HOST)
c_v3 = Handshake.client_finish(s_pub, v3_priv, v3_nonce, v3_pub, ack_v3, psk,
                              ver=PROTO_VERSION_HOST)
chk("v3 通道可用", parse_envelope(s_v3.open(c_v3.seal(envelope(MSG_PING, {"v": 3}))[4:]))["b"]["v"] == 3)

# v2 载荷仍然要能握上手（线上旧样本不能被这次改动打断）
hello_v2, v2_priv, v2_nonce, v2_pub = Handshake.client_hello(s_pub, build_id)
chk("v2 HELLO 长度 67", len(hello_v2) == 67)
ack_v2, s_v2, _, huid_v2 = Handshake.server_ack(hello_v2, s_priv, s_pub, lambda b: psk)
chk("v2 ACK 回显版本 2", ack_v2[2] == PROTO_VERSION)
chk("v2 无 host_uid", huid_v2 == b"")
Handshake.client_finish(s_pub, v2_priv, v2_nonce, v2_pub, ack_v2, psk, ver=PROTO_VERSION)
chk("v2 通道仍可握手", True)

# 版本不匹配必须拒绝，否则同一段字节在两边含义不同，密钥必然对不上
try:
    Handshake.client_finish(s_pub, v3_priv, v3_nonce, v3_pub, ack_v2, psk,
                            ver=PROTO_VERSION_HOST)
    chk("版本降级被拒", False)
except Exception:
    chk("版本降级被拒", True)

# 长度不符必须拒绝（截断/超长的 HELLO 都是错位前兆）
for bad in (hello_v3[:80], hello_v3 + b"\x00"):
    try:
        Handshake.server_ack(bad, s_priv, s_pub, lambda b: psk)
        chk("长度不符被拒 %d" % len(bad), False)
    except Exception:
        chk("长度不符被拒 %d" % len(bad), True)

# 会话 id 派生：同 build 两台机器，有 host_uid 时必须分开，没有时按 IP 分
sid_base = session_id_for(build_id)
chk("session_id_for 稳定", sid_base == session_id_for(build_id))
chk("同 build 不同 host 派生不同 id",
    session_id_for_host(build_id, hu_a) != session_id_for_host(build_id, hu_b))
chk("host_uid 派生与 base 不同", session_id_for_host(build_id, hu_a) != sid_base)
chk("host_uid 派生稳定",
    session_id_for_host(build_id, hu_a) == session_id_for_host(build_id, hu_a))
chk("空 host_uid 退回 base", session_id_for_host(build_id, b"") == sid_base)
chk("同 IP 同 build 派生同一个 id（这是要修的 bug）",
    session_id_for_ip(build_id, "1.2.3.4") == session_id_for_ip(build_id, "1.2.3.4"))
chk("同 NAT 两台靠 host_uid 分开",
    session_id_for_host(build_id, hu_a) != session_id_for_host(build_id, hu_b))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")