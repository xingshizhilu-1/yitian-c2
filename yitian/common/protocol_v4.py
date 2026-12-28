"""Protocol v4 standard crypto suite: P-256 ECDH + HKDF-SHA256 + AES-256-GCM.

Only the standard library is imported at module load.  The ``cryptography``
import is lazy so legacy payloads built without ``server_p256_pub`` can still
run on hosts where the optional dependency is absent.
"""

import base64
import hmac
import os
import struct
import threading

from . import protocol_gen as _gen
from .purecrypto import AEADError, hkdf_sha256, hmac_sha256, sha256

MAGIC = _gen.MAGIC
VERSION = _gen.PROTOCOL_VERSION_SUITE
SUITE = _gen.CRYPTO_SUITE_STANDARD
HKDF_INFO = _gen.HKDF_INFO_V4
HELLO_LEN = _gen.HELLO_LEN_V4
ACK_LEN = _gen.ACK_LEN_V4
P256_PUB_LEN = _gen.P256_PUB_LEN


class V4CryptoError(Exception):
    pass


def _crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as exc:
        raise V4CryptoError("协议 v4 需要 cryptography 库: %s" % exc)
    return ec, AESGCM, InvalidTag


def _protocol_error(message):
    from .protocol import ProtocolError
    return ProtocolError(message)


def _load_public(ec, raw):
    raw = bytes(raw or b"")
    if len(raw) != P256_PUB_LEN or raw[0] != 0x04:
        raise V4CryptoError("P-256 公钥必须是 65 字节未压缩点")
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    try:
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except ValueError:
        raise V4CryptoError("P-256 公钥不在曲线上")


def _load_private(ec, scalar):
    scalar = bytes(scalar or b"")
    if len(scalar) != 32:
        raise V4CryptoError("P-256 私钥必须是 32 字节标量")
    try:
        return ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
    except ValueError:
        raise V4CryptoError("P-256 私钥标量非法")


def _public_bytes(pub):
    nums = pub.public_numbers()
    return b"\x04" + nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def p256_generate():
    """返回 (32 字节私钥标量, 65 字节未压缩公钥)。"""
    ec, _aes, _tag = _crypto()
    priv = ec.generate_private_key(ec.SECP256R1())
    scalar = priv.private_numbers().private_value.to_bytes(32, "big")
    return scalar, _public_bytes(priv.public_key())


def p256_public_from_private(priv_scalar):
    ec, _aes, _tag = _crypto()
    return _public_bytes(_load_private(ec, priv_scalar).public_key())


def load_or_create_p256_key(path):
    """读取/生成服务端静态 P-256 标量（32 字节，权限 600）。"""
    if os.path.exists(path):
        with open(path, "rb") as fh:
            raw = fh.read()
        if len(raw) != 32:
            raise V4CryptoError("server_p256.key 长度非法: %d" % len(raw))
        return raw, p256_public_from_private(raw)
    priv, pub = p256_generate()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(priv)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return priv, pub


def p256_ecdh(priv_scalar, peer_pub):
    """P-256 ECDH，返回共享点的 32 字节大端 X 坐标。"""
    ec, _aes, _tag = _crypto()
    priv = _load_private(ec, priv_scalar)
    peer = _load_public(ec, peer_pub)
    try:
        shared = bytes(priv.exchange(ec.ECDH(), peer))
    except ValueError as exc:
        raise V4CryptoError("P-256 ECDH 失败: %s" % exc)
    if len(shared) > 32:
        raise V4CryptoError("P-256 ECDH 结果超过 32 字节")
    return b"\x00" * (32 - len(shared)) + shared


def aes_gcm_seal(key, nonce, plaintext, aad):
    _ec, aes_cls, _tag = _crypto()
    if len(key) != 32 or len(nonce) != 12:
        raise V4CryptoError("AES-256-GCM 需要 32 字节 key 与 12 字节 nonce")
    return bytes(aes_cls(bytes(key)).encrypt(bytes(nonce), bytes(plaintext), bytes(aad)))


def aes_gcm_open(key, nonce, sealed, aad):
    _ec, aes_cls, invalid_tag = _crypto()
    if len(key) != 32 or len(nonce) != 12:
        raise V4CryptoError("AES-256-GCM 需要 32 字节 key 与 12 字节 nonce")
    try:
        return bytes(aes_cls(bytes(key)).decrypt(bytes(nonce), bytes(sealed), bytes(aad)))
    except invalid_tag:
        raise AEADError("AES-GCM 认证失败")


class V4SecureChannel:
    """v4 加解密通道，保留与旧 SecureChannel 相同的重放窗口与双锁语义。"""

    def __init__(self, tx_key, rx_key, tx_iv, rx_iv, is_server):
        self.tx_key = tx_key
        self.rx_key = rx_key
        self.tx_iv = tx_iv
        self.rx_iv = rx_iv
        self.tx_seq = 0
        self.rx_seq = 0
        self.rx_seen = 0
        self.rx_window = 0
        self.is_server = is_server
        self.tx_bytes = 0
        self.rx_bytes = 0
        self.version = VERSION
        self.suite = SUITE
        self._tx_lock = threading.Lock()
        self._rx_lock = threading.Lock()

    @staticmethod
    def _nonce(iv, seq):
        return bytes(iv) + struct.pack(">Q", seq & 0xFFFFFFFFFFFFFFFF)

    def _aad(self, tx):
        use_server = self.is_server if tx else not self.is_server
        direction = _gen.AAD_SERVER if use_server else _gen.AAD_CLIENT
        return MAGIC + direction + bytes([VERSION, SUITE])

    def seal(self, payload):
        if len(payload) + _gen.TAG_LEN > _gen.MAX_FRAME:
            raise _protocol_error("帧过大: %d" % len(payload))
        with self._tx_lock:
            nonce = self._nonce(self.tx_iv, self.tx_seq)
            ct = aes_gcm_seal(self.tx_key, nonce, payload, self._aad(True))
            self.tx_seq += 1
            self.tx_bytes += len(payload)
        return struct.pack(">I", len(ct)) + ct

    def open(self, sealed):
        if len(sealed) < _gen.TAG_LEN:
            raise _protocol_error("密文过短")
        with self._rx_lock:
            return self._open_locked(sealed)

    def _try_decrypt(self, seq, sealed, aad):
        try:
            return aes_gcm_open(self.rx_key, self._nonce(self.rx_iv, seq), sealed, aad)
        except AEADError:
            return None

    def _open_locked(self, sealed):
        aad = self._aad(False)
        pt = self._try_decrypt(self.rx_seq, sealed, aad)
        if pt is not None:
            self._advance(self.rx_seq)
            return pt
        for back in range(1, _gen.REORDER_WINDOW + 1):
            cand = self.rx_seq - back
            if cand < 0:
                break
            if self._already_seen(cand):
                continue
            pt = self._try_decrypt(cand, sealed, aad)
            if pt is not None:
                self._mark_seen(cand)
                return pt
        for ahead in range(1, _gen.REORDER_WINDOW + 1):
            cand = self.rx_seq + ahead
            if self._already_seen(cand):
                continue
            pt = self._try_decrypt(cand, sealed, aad)
            if pt is not None:
                self._mark_seen(cand)
                return pt
        raise _protocol_error("解密失败：密钥不匹配或重放")

    def _already_seen(self, seq):
        if seq > self.rx_seen:
            return False
        if self.rx_seen - seq >= _gen.REPLAY_WINDOW:
            return True
        return bool(self.rx_window & (1 << (self.rx_seen - seq)))

    def _mark_seen(self, seq):
        if seq > self.rx_seen:
            shift = seq - self.rx_seen
            if shift >= 64:
                self.rx_window = 1
            else:
                self.rx_window = ((self.rx_window << shift) | 1) & 0xFFFFFFFFFFFFFFFF
            self.rx_seen = seq
        else:
            self.rx_window |= 1 << (self.rx_seen - seq)

    def _advance(self, seq):
        self._mark_seen(seq)
        self.rx_seq = seq + 1


def derive_channel(e1, e2, c_nonce, s_nonce, psk, is_server):
    if len(e1) != 32 or len(e2) != 32 or len(psk) != 32:
        raise V4CryptoError("v4 密钥材料长度非法")
    ikm = e1 + e2 + psk
    salt = sha256(bytes(c_nonce) + bytes(s_nonce))
    okm = hkdf_sha256(ikm, salt, HKDF_INFO, 72)
    k1, k2 = okm[0:32], okm[32:64]
    iv1, iv2 = okm[64:68], okm[68:72]
    if is_server:
        return V4SecureChannel(k2, k1, iv2, iv1, True)
    return V4SecureChannel(k1, k2, iv1, iv2, False)


def _transcript(c_pub, c_nonce, s_pub, s_nonce):
    return (MAGIC + bytes([VERSION, SUITE]) + bytes(c_pub) + bytes(c_nonce)
            + bytes(s_pub) + bytes(s_nonce))


def parse_hello(hello):
    hello = bytes(hello or b"")
    if len(hello) != HELLO_LEN or hello[:2] != MAGIC:
        raise V4CryptoError("v4 握手请求格式错误")
    if hello[2] != VERSION or hello[3] != SUITE:
        raise V4CryptoError("v4 握手版本或密码套件不匹配")
    return (VERSION, hello[4:69], hello[69:85], hello[85:101], hello[101:117])


def client_hello(server_p256_pub, build_id, host_uid):
    build_id = bytes(build_id or b"")
    host_uid = bytes(host_uid or b"")
    if len(build_id) != _gen.BUILD_ID_LEN:
        raise V4CryptoError("build_id 必须是 %d 字节" % _gen.BUILD_ID_LEN)
    if len(host_uid) != _gen.HOST_UID_LEN:
        raise V4CryptoError("v4 host_uid 必须是 %d 字节" % _gen.HOST_UID_LEN)
    ec, _aes, _tag = _crypto()
    _load_public(ec, server_p256_pub)
    c_priv, c_pub = p256_generate()
    c_nonce = os.urandom(_gen.CLIENT_NONCE_LEN)
    pkt = (MAGIC + bytes([VERSION, SUITE]) + c_pub + c_nonce
           + build_id + host_uid)
    return pkt, c_priv, c_nonce, c_pub


def client_finish(server_p256_pub, c_priv, c_nonce, c_pub, ack, psk):
    ack = bytes(ack or b"")
    if len(ack) != ACK_LEN or ack[:2] != MAGIC:
        raise V4CryptoError("v4 握手应答格式错误")
    if ack[2] != VERSION or ack[3] != SUITE:
        raise V4CryptoError("v4 握手应答版本或套件不匹配")
    s_pub, s_nonce, proof = ack[4:69], ack[69:85], ack[85:117]
    transcript = _transcript(c_pub, c_nonce, s_pub, s_nonce)
    if not hmac.compare_digest(hmac_sha256(psk, transcript), proof):
        raise V4CryptoError("服务端身份校验失败")
    e1 = p256_ecdh(c_priv, s_pub)
    e2 = p256_ecdh(c_priv, server_p256_pub)
    return derive_channel(e1, e2, c_nonce, s_nonce, psk, False)


def server_ack(hello, server_static_priv, psk_of_build):
    _ver, c_pub, c_nonce, build_id, host_uid = parse_hello(hello)
    psk = psk_of_build(build_id)
    if psk is None:
        raise V4CryptoError("未知植入体 build_id")
    s_priv, s_pub = p256_generate()
    s_nonce = os.urandom(_gen.SERVER_NONCE_LEN)
    transcript = _transcript(c_pub, c_nonce, s_pub, s_nonce)
    ack = (MAGIC + bytes([VERSION, SUITE]) + s_pub + s_nonce
           + hmac_sha256(psk, transcript))
    e1 = p256_ecdh(s_priv, c_pub)
    e2 = p256_ecdh(server_static_priv, c_pub)
    channel = derive_channel(e1, e2, c_nonce, s_nonce, psk, True)
    return ack, channel, build_id, host_uid


def prepare_client_handshake(cfg, build_id, host_uid):
    """给 Python 植入体用的握手准备器，按配置选择 v4 或 legacy。"""
    from .protocol import Handshake
    server_pub = base64.b64decode(cfg["server_pub"])
    raw_p256 = cfg.get("server_p256_pub")
    p256 = base64.b64decode(raw_p256) if raw_p256 else None
    hello, c_priv, c_nonce, c_pub = Handshake.client_hello(
        server_pub, build_id, host_uid, p256)
    ver = hello[2]

    def finish(ack, psk):
        return Handshake.client_finish(
            server_pub, c_priv, c_nonce, c_pub, ack, psk, ver=ver,
            server_p256_pub=p256)

    return hello, finish
