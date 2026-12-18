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
ack, s_ch, bid = Handshake.server_ack(hello, s_priv, s_pub, lambda b: psk if b == build_id else None)
chk("build_id 回传", bid == build_id)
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
ack2, s2_ch, _ = Handshake.server_ack(hello2, s_priv, s_pub, lambda b: psk)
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
ack4, s4_ch, _ = Handshake.server_ack(hello4, s_priv, s_pub, lambda b: psk)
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

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
