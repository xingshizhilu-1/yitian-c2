"""密码学原语层（零第三方依赖为底线，可选标准后端）。

提供:
    x25519(k, u)                  RFC 7748 标量乘法
    x25519_base(k)                固定基点 (9) 乘法 -> 公钥
    chacha20_block / chacha20_xor RFC 8439 流密码
    poly1305(msg, key)            RFC 8439 一次性认证码
    aead_seal / aead_open         ChaCha20-Poly1305 AEAD
    hkdf_sha256                   RFC 5869 密钥派生
    hmac_sha256 / sha256          便捷封装

设计取舍:
    线格式固定为 RFC 7748 X25519 + RFC 8439 ChaCha20-Poly1305 + RFC 5869 HKDF。
    本文件里的纯 Python 实现是兜底（植入体不能假设目标机装了密码学库）。
    如果运行环境装了 ``cryptography``（OpenSSL 绑定），模块导入时会自动把
    x25519 / x25519_base / aead_seal / aead_open 换成标准库实现——线格式
    逐字节一致，新旧节点可混跑，没有协议变更。可用环境变量强制选择：

        YJ_CRYPTO_BACKEND=auto      默认：有 cryptography 就用，没有退回纯实现
        YJ_CRYPTO_BACKEND=pure      强制纯 Python（对照/排障）
        YJ_CRYPTO_BACKEND=standard  强制标准后端，缺库直接报错（生产建议）

    当前后端写在模块级 ``CRYPTO_BACKEND``（"pure" / "standard"），启动日志会
    打印它。HKDF / HMAC / SHA-256 本来就来自标准库 hashlib + hmac，没有自研。
    纯实现保留作跨后端对照基线（tests/test_crypto_backend.py 逐字节比对）。
性能: 纯 Python ChaCha20 约 3~6 MB/s，cryptography 后端走 OpenSSL 硬件加速。
"""

import hashlib
import hmac as _hmac
import os
import struct

__all__ = [
    "x25519", "x25519_base", "x25519_keypair",
    "chacha20_block", "chacha20_xor", "poly1305",
    "aead_seal", "aead_open", "AEADError",
    "hkdf_sha256", "hmac_sha256", "sha256",
    "CRYPTO_BACKEND", "PURE_IMPL",
]

# ---------------------------------------------------------------- X25519 ----
P = 2 ** 255 - 19
_A24 = 121665
_MASK32 = 0xFFFFFFFF


def _cswap(swap, x2, x3):
    """常数时间条件交换（swap ∈ {0,1}，输入输出均在 [0, P)）。"""
    dummy = swap * (x2 - x3)
    return x2 - dummy, x3 + dummy


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 X25519 标量乘法。"""
    if len(k) != 32 or len(u) != 32:
        raise ValueError("x25519: 需要 32 字节标量与 32 字节 u 坐标")
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    scalar = int.from_bytes(bytes(kb), "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (scalar >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) % P
        x3 = x3 * x3 % P
        z3 = (da - cb) % P
        z3 = z3 * z3 % P
        z3 = z3 * x1 % P
        x2 = aa * bb % P
        z2 = e * (aa + _A24 * e) % P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def x25519_base(k: bytes) -> bytes:
    return x25519(k, b"\x09" + b"\x00" * 31)


def x25519_keypair(seed: bytes = None):
    seed = seed or _rand(32)
    return seed, x25519_base(seed)


# --------------------------------------------------------------- ChaCha20 ----
def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] ^= s[a]
    s[d] = ((s[d] << 16) | (s[d] >> 16)) & _MASK32
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] ^= s[c]
    s[b] = ((s[b] << 12) | (s[b] >> 20)) & _MASK32
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] ^= s[a]
    s[d] = ((s[d] << 8) | (s[d] >> 24)) & _MASK32
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] ^= s[c]
    s[b] = ((s[b] << 7) | (s[b] >> 25)) & _MASK32


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("chacha20: key 需 32 字节, nonce 需 12 字节")
    st = (list(struct.unpack("<4I", b"expand 32-byte k"))
          + list(struct.unpack("<8I", key))
          + [counter & _MASK32]
          + list(struct.unpack("<3I", nonce)))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & _MASK32 for i in range(16)])


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, counter, nonce)
        counter = (counter + 1) & _MASK32
        chunk = data[off:off + 64]
        out[off:off + len(chunk)] = bytes(x ^ y for x, y in zip(chunk, ks))
    return bytes(out)


# --------------------------------------------------------------- Poly1305 ----
_P1305 = (1 << 130) - 5
_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def poly1305(msg: bytes, key: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("poly1305: key 需 32 字节")
    r = int.from_bytes(key[:16], "little") & _CLAMP
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


# ------------------------------------------------------------------- AEAD ----
class AEADError(Exception):
    """认证失败（密文被篡改或密钥不匹配）。"""


def _pad16(b: bytes) -> bytes:
    return b"\x00" * ((16 - len(b) % 16) % 16)


def _aead_mac_data(aad: bytes, ct: bytes) -> bytes:
    return (aad + _pad16(aad) + ct + _pad16(ct)
            + struct.pack("<QQ", len(aad), len(ct)))


def aead_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, nonce, plaintext, counter=1)
    return ct + poly1305(_aead_mac_data(aad, ct), otk)


def aead_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    if len(sealed) < 16:
        raise AEADError("密文长度不足")
    ct, tag = sealed[:-16], sealed[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    expect = poly1305(_aead_mac_data(aad, ct), otk)
    if not _hmac.compare_digest(tag, expect):
        raise AEADError("Poly1305 校验失败")
    return chacha20_xor(key, nonce, ct, counter=1)


# ------------------------------------------------------------- KDF / hash ----
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 72) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac_sha256(salt, ikm)
    okm = b""
    t = b""
    i = 1
    while len(okm) < length:
        t = hmac_sha256(prk, t + info + bytes([i]))
        okm += t
        i += 1
    return okm[:length]


def _rand(n: int) -> bytes:
    return os.urandom(n)


# ------------------------------------------------------- 可选标准后端 --------
# 记录纯实现，既作 fallback 也作测试对照基线（测试会同时跑两边比对结果）。
PURE_IMPL = {
    "x25519": x25519,
    "x25519_base": x25519_base,
    "aead_seal": aead_seal,
    "aead_open": aead_open,
}


def _install_standard_backend():
    """装了 cryptography 就切到 OpenSSL 后端；线格式与纯实现完全一致。"""
    global CRYPTO_BACKEND
    mode = (os.environ.get("YJ_CRYPTO_BACKEND") or "auto").strip().lower()
    if mode not in ("auto", "pure", "standard"):
        raise ValueError("YJ_CRYPTO_BACKEND 只能是 auto / pure / standard，"
                         "当前为 %r" % mode)
    if mode == "pure":
        return
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey, X25519PublicKey)
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except Exception:
        if mode == "standard":
            raise RuntimeError(
                "YJ_CRYPTO_BACKEND=standard 但 cryptography 不可用；"
                "请安装 cryptography 或把变量设为 auto / pure")
        return

    def std_x25519(k, u):
        if len(k) != 32 or len(u) != 32:
            raise ValueError("x25519: 需要 32 字节标量与 32 字节 u 坐标")
        return X25519PrivateKey.from_private_bytes(bytes(k)).exchange(
            X25519PublicKey.from_public_bytes(bytes(u)))

    def std_x25519_base(k):
        if len(k) != 32:
            raise ValueError("x25519: 需要 32 字节标量")
        return X25519PrivateKey.from_private_bytes(bytes(k)).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def std_aead_seal(key, nonce, plaintext, aad=b""):
        if len(key) != 32 or len(nonce) != 12:
            raise ValueError("chacha20poly1305: key 需 32 字节, nonce 需 12 字节")
        # cryptography 的返回值就是 ciphertext || tag，与 RFC 8439 及纯实现一致。
        return ChaCha20Poly1305(bytes(key)).encrypt(
            bytes(nonce), bytes(plaintext), bytes(aad))

    def std_aead_open(key, nonce, sealed, aad=b""):
        if len(sealed) < 16:
            raise AEADError("密文长度不足")
        if len(key) != 32 or len(nonce) != 12:
            raise ValueError("chacha20poly1305: key 需 32 字节, nonce 需 12 字节")
        try:
            return ChaCha20Poly1305(bytes(key)).decrypt(
                bytes(nonce), bytes(sealed), bytes(aad))
        except InvalidTag:
            raise AEADError("Poly1305 校验失败")

    globals()["x25519"] = std_x25519
    globals()["x25519_base"] = std_x25519_base
    globals()["aead_seal"] = std_aead_seal
    globals()["aead_open"] = std_aead_open
    CRYPTO_BACKEND = "standard"


CRYPTO_BACKEND = "pure"
_install_standard_backend()
