"""协议层：握手、会话密钥、加密封帧、消息语义。

协议栈（自下而上）
    传输  TCP 长连接 / HTTP(S) 短轮询 / P2P 中继（经已有植入体转发）
    分帧  uint32 大端长度 || AEAD 密文
    加密  ChaCha20-Poly1305，双向独立密钥，nonce = 方向IV(4) || 序号(8)
    握手  X25519 临时-静态三重 DH + HKDF-SHA256
    语义  mini-msgpack 信封 {"t": 类型, "id": 任务号, "b": 负载}

为什么这么设计（对标 Sliver / Havoc / Mythic 后取长补短）
    * 对标 Sliver：Sliver 用编译期嵌入的 X.509 证书做 mTLS，安全但每颗
      植入体都要带证书链。这里用「服务端静态公钥 + 每次连接临时密钥」，
      植入体只需 32 字节，握手仍然是前向安全的。
    * 对标 Havoc：Demon 的信令是明文 msgpack 套一层 AES，密钥硬编码在
      payload 里；一旦样本被逆出即全盘失守。这里会话密钥每次握手重算，
      静态私钥永不离开服务端。
    * 对标 Cobalt Strike：Beacon 的 sleep/jitter + 任务队列模型非常好用，
      直接吸收（见 server/tasking.py），但拒绝其 4 字节长度 + 明文校验和
      的老式分帧。
    * 对标 Mythic：Mythic 把 C2 profile 拆成独立容器，扩展性极佳但运维
      重。这里用「传输插件」抽象达到同样扩展性，纯进程内，零容器。

重放防护
    每个方向独立单调序号，nonce 里含序号，AEAD 认证即隐含防重放；
    接收端另维护 64 位滑动窗口，容忍传输层乱序（HTTP 并发请求场景）。
"""

import hmac as _std_hmac
import os
import struct
import threading
import time
from typing import Optional
from . import codec
from . import protocol_gen as _gen
from . import protocol_v4 as _v4
from .purecrypto import (AEADError, aead_open, aead_seal, hkdf_sha256,
                         hmac_sha256, sha256, x25519, x25519_keypair)
# ------------------------------------------------------------------ 常量 ----
# 协议的 MAGIC / 版本 / 长度上限 / 信息串 / 消息类型 / 任务状态全部来自
# spec/protocol.json 生成的 protocol_gen.py（P1-4 SSOT）。这里保留旧名字作为
# 别名，三端（Python / C# / Java）都由同一份 JSON 生成，禁止再手写第二份。
PROTO_VERSION = _gen.PROTOCOL_VERSION
# v3 = v2 的 HELLO 后面再接 16 字节 host_uid。
#
# 为什么要单开一个版本号而不是把 v2 的 HELLO 加长：旧载荷已经发到目标机上
# 了，改长度等于让它们全部握手失败（服务端按 67 字节读，多出来的字节会被
# 当成下一帧的帧头，整条连接错位）。版本号写进 HELLO 第 3 字节，服务端按
# 长度分流，新旧两代载荷可以同时在线。
#
# host_uid 必须进 HELLO 而不是留在 REGISTER 里：TCP 的会话复用决策发生在
# 握手之后、REGISTER 之前。同一个 NAT 出口后面的两台机器 IP 完全相同，
# 只靠 IP 分不开，第二条连接会把第一台的 channel 顶掉（pending 解出首帧
# 就升级为正式通道），第一台此后每帧都解不开、静默失联。等 REGISTER 报上
# 来 host_uid 时通道已经被抢走了，救不回来。
PROTO_VERSION_HOST = _gen.PROTOCOL_VERSION_HOST
PROTO_VERSION_SUITE = _gen.PROTOCOL_VERSION_SUITE
CRYPTO_SUITE_LEGACY = _gen.CRYPTO_SUITE_LEGACY
CRYPTO_SUITE_STANDARD = _gen.CRYPTO_SUITE_STANDARD
MAGIC = _gen.MAGIC                 # 倚天剑
MAX_FRAME = _gen.MAX_FRAME         # 单帧上限 32MB，防内存炸弹
INFO = _gen.HKDF_INFO

# ------------------------------------------------------------------ 消息类型
MSG_REGISTER = _gen.MSG_REGISTER            # 植入体 -> 服务端：上线元信息
MSG_REGISTER_ACK = _gen.MSG_REGISTER_ACK
MSG_POLL = _gen.MSG_POLL                    # 植入体 -> 服务端：取任务
MSG_TASK = _gen.MSG_TASK                    # 服务端 -> 植入体：下发任务
MSG_RESULT = _gen.MSG_RESULT                # 任务输出（可多帧）
MSG_PING = _gen.MSG_PING
MSG_PONG = _gen.MSG_PONG
MSG_STREAM = _gen.MSG_STREAM                # 双向流（shell / SOCKS / 转发）
MSG_ERROR = _gen.MSG_ERROR
MSG_CONTROL = _gen.MSG_CONTROL              # sleep 调整 / 自毁 / 转发注册
MSG_RELAY = _gen.MSG_RELAY                  # P2P：内层帧封装
MSG_EVENT = _gen.MSG_EVENT                  # 植入体异步事件（回执/进度）

# ------------------------------------------------------------------ 任务状态
TASK_QUEUED = _gen.TASK_QUEUED
TASK_SENT = _gen.TASK_SENT
TASK_DONE = _gen.TASK_DONE
TASK_FAILED = _gen.TASK_FAILED


class ProtocolError(Exception):
    pass


# ------------------------------------------------------------------ 分帧 ----
def frame(payload: bytes) -> bytes:
    if len(payload) > MAX_FRAME:
        raise ProtocolError("帧过大: %d" % len(payload))
    return struct.pack(">I", len(payload)) + payload


class FrameReader:
    """流式解帧器：喂入任意切分的字节，吐出完整 payload。"""

    def __init__(self, max_frame: int = MAX_FRAME):
        self.buf = bytearray()
        self.max_frame = max_frame
        # 已消费到的位置。不再每次 feed 都 del buf[:n]
        # bytearray 头部删除要整体前移剩余字节，32MB 帧按 64KB 分片
        # 到达时累计复制量是 O(n²)，大文件传输会明显拖慢。
        # 这里只推进读偏移，攒够一定量再统一压缩一次。
        self._pos = 0

    def feed(self, data: bytes):
        self.buf += data
        out = []
        pos = self._pos
        blen = len(self.buf)
        while blen - pos >= 4:
            # ">I" 是无符号，不会出现 C# 那种负数长度问题
            n = struct.unpack_from(">I", self.buf, pos)[0]
            if n > self.max_frame:
                raise ProtocolError("声明长度 %d 超过上限" % n)
            if blen - pos - 4 < n:
                break
            out.append(bytes(self.buf[pos + 4:pos + 4 + n]))
            pos += 4 + n
        self._pos = pos
        # 已消费部分够多才压缩，摊薄复制成本
        if pos and (pos >= 1024 * 1024 or pos == blen):
            del self.buf[:pos]
            self._pos = 0
        return out


# -------------------------------------------------------------- 会话通道 ----
class SecureChannel:
    """单向/双向加解密 + 重放窗口。握手完成后由 make_keys() 构造。"""

    def __init__(self, tx_key: bytes, rx_key: bytes, tx_iv: bytes, rx_iv: bytes,
                 is_server: bool):
        self.tx_key = tx_key
        self.rx_key = rx_key
        self.tx_iv = tx_iv
        self.rx_iv = rx_iv
        self.tx_seq = 0
        self.rx_seq = 0
        self.rx_seen = 0            # 已收到的最高序号
        self.rx_window = 0          # 位图：bit0 对应 rx_seen
        self.is_server = is_server
        self.tx_bytes = 0
        self.rx_bytes = 0
        # ------------------------------------------------------------ 并发保护
        #
        # 这两把锁不是「防御性编程」，是正确性要求。
        #
        # seal() 里 `self.tx_seq += 1` 是读改写三步，GIL 不保证整段原子。
        # 同一会话至少有两个线程会 seal：asyncio 读线程回 TASK/PONG，
        # API 线程下发命令。两者拿到同一个 tx_seq 就会用同一 nonce 加密两段
        # 不同明文，密钥流与 Poly1305 一次性密钥一起重复，等于可伪造任意消息。
        # 必须串行化。
        #
        # open() 同理：rx_seq / rx_window 的推进在 HTTP 并发轮询下会
        # 双写，导致同一帧被解密两次、序号错位。
        self._tx_lock = threading.Lock()
        self._rx_lock = threading.Lock()

    # -- nonce 由方向 IV 与单调序号拼成，序号本身被 AEAD 认证 --
    def _nonce(self, iv: bytes, seq: int) -> bytes:
        return iv + struct.pack(">Q", seq & 0xFFFFFFFFFFFFFFFF)

    def seal(self, payload: bytes) -> bytes:
        # 判的是密文长度（明文 + 16 字节 AEAD 尾巴），与 frame() 里
        # 的检查口径一致。否则明文落在 (MAX_FRAME-16, MAX_FRAME] 的帧
        # 本端能发、对端必拒，表现为大文件分片最后一帧莫名丢失。
        if len(payload) + 16 > MAX_FRAME:
            raise ProtocolError("帧过大: %d" % len(payload))
        # 取号 + 加密 + 推进序号必须在同一把锁内完成（见 __init__ 注释：
        # 并发取号会复用 nonce，属密码学事故）。加锁区间只包住这四行，
        # 里面没有任何阻塞 IO，不会拖慢吞吐。
        with self._tx_lock:
            nonce = self._nonce(self.tx_iv, self.tx_seq)
            aad = MAGIC + (_gen.AAD_SERVER if self.is_server else _gen.AAD_CLIENT)
            ct = aead_seal(self.tx_key, nonce, payload, aad)
            self.tx_seq += 1
            self.tx_bytes += len(payload)
        return frame(ct)

    def open(self, sealed: bytes) -> bytes:
        if len(sealed) < 16:
            raise ProtocolError("密文过短")
        with self._rx_lock:
            return self._open_locked(sealed)

    def _open_locked(self, sealed: bytes) -> bytes:
        # 试探序号：先按期望值，再允许窗口内乱序
        seq = self.rx_seq
        nonce = self._nonce(self.rx_iv, seq)
        aad = MAGIC + (_gen.AAD_CLIENT if self.is_server else _gen.AAD_SERVER)
        try:
            pt = aead_open(self.rx_key, nonce, sealed, aad)
            self._advance(seq)
            return pt
        except AEADError:
            pass
        # 乱序：在窗口内逐个试，HTTP 并发轮询时会出现。
        # 窗口取 16 而非 64：每次试探是一次完整 AEAD 解密，且都在会话锁内，
        # 64 次会把锁占用放大 64 倍。在途请求数很少超过 8。
        # C# 侧 SecureChannel.Open 用同一个值。
        for back in range(1, _gen.REORDER_WINDOW + 1):
            cand = self.rx_seq - back
            if cand < 0:
                break
            if self._already_seen(cand):
                continue
            try:
                pt = aead_open(self.rx_key, self._nonce(self.rx_iv, cand), sealed, aad)
            except AEADError:
                continue
            self._mark_seen(cand)
            return pt
        raise ProtocolError("解密失败：密钥不匹配或重放")

    def _already_seen(self, seq: int) -> bool:
        if seq > self.rx_seen:
            return False
        if self.rx_seen - seq >= _gen.REPLAY_WINDOW:
            return True
        return bool(self.rx_window & (1 << (self.rx_seen - seq)))

    def _mark_seen(self, seq: int) -> None:
        if seq > self.rx_seen:
            shift = seq - self.rx_seen
            if shift >= 64:
                # 一步跨过整个窗口，之前的位全部无意义，直接重置。
                # 不重置会让 Python 计算 (window << 1000)，开销与 shift 成正比。
                self.rx_window = 1
            else:
                self.rx_window = ((self.rx_window << shift) | 1) & 0xFFFFFFFFFFFFFFFF
            self.rx_seen = seq
        else:
            self.rx_window |= 1 << (self.rx_seen - seq)

    def _advance(self, seq: int) -> None:
        self._mark_seen(seq)
        self.rx_seq = seq + 1


# ------------------------------------------------------------------ 握手 ----
class Handshake:
    """客户端（植入体）侧握手状态机。

    流程:
        C -> S  HELLO   : MAGIC | ver | c_eph_pub(32) | c_nonce(16) | build_id(16)
                          v3 再追加 host_uid(16)
        S -> C  ACK     : MAGIC | ver | s_eph_pub(32) | s_nonce(16) | proof(32)
        proof = HMAC-SHA256(psk, transcript) ，植入体据此确认对端持有服务端私钥

    psk 由「服务端静态公钥」与「build token」共同派生，生成器写进植入体。

    ACK 里的 ver 回显 HELLO 的 ver，不是硬编码 PROTO_VERSION。两端各自校验
    「对方回的是我发出去的那个版本」才等价于协商成功；服务端若固定回 2，
    v3 载荷会以为自己被降级，而服务端实际按 v3 解析过 HELLO，两边对同一个
    字节位置的理解从此分叉。
    """

    # v2：MAGIC + ver + c_pub + c_nonce + build_id
    HELLO_LEN_V2 = _gen.HELLO_LEN_V2
    # v3：v2 之后追加 host_uid，老载荷不受影响（长度不同即分流）
    HOST_UID_LEN = _gen.HOST_UID_LEN
    HELLO_LEN_V3 = _gen.HELLO_LEN_V3
    HELLO_LEN_V4 = _gen.HELLO_LEN_V4
    # 「当前版本」的长度。注意服务端读流时不能直接用这个值：
    # 版本号在 HELLO 第 3 字节，读满 3 字节就能算出该收多少（hello_len_for）。
    # 保留这个名字是因为协议测试和生成器还在引用它，含义是「最新版 HELLO 多长」。
    HELLO_LEN = HELLO_LEN_V3
    ACK_LEN = _gen.ACK_LEN
    ACK_LEN_V4 = _gen.ACK_LEN_V4
    @staticmethod
    def hello_len_for(ver: int) -> int:
        """该协议版本的 HELLO 总长；未知版本返回 0。

        读连接的调用方靠它决定还要再收多少字节。返回 0 而不是抛异常，
        是为了让调用方能在只拿到 3 个字节（MAGIC + ver）时就判断
        「这个版本我不认识」，直接关连接，不必等满 67 字节。
        """
        if ver == PROTO_VERSION:
            return Handshake.HELLO_LEN_V2
        if ver == PROTO_VERSION_HOST:
            return Handshake.HELLO_LEN_V3
        if ver == PROTO_VERSION_SUITE:
            return Handshake.HELLO_LEN_V4
        return 0

    @staticmethod
    def ack_len_for(ver: int) -> int:
        return Handshake.ACK_LEN_V4 if ver == PROTO_VERSION_SUITE else Handshake.ACK_LEN
    @staticmethod
    def peek_version(head: bytes) -> int:
        """从流的前 3 字节里取协议版本，不足 3 字节返回 -1。"""
        if len(head) < 3:
            return -1
        return head[2]

    @staticmethod
    def parse_hello(hello: bytes):
        """拆 HELLO，返回 (ver, c_pub, c_nonce, build_id, host_uid)。

        两个版本的字段偏移完全相同，v3 只是在尾部多挂 16 字节。所以这里
        不做两套解析，只按长度把尾巴取出来。
        """
        if len(hello) < 3 or hello[:2] != MAGIC:
            raise ProtocolError("握手请求格式错误")
        ver = hello[2]
        need = Handshake.hello_len_for(ver)
        if need == 0:
            raise ProtocolError("协议版本不匹配: %d" % ver)
        if len(hello) != need:
            raise ProtocolError("握手请求长度不符: 版本 %d 应为 %d 字节，实收 %d"
                                % (ver, need, len(hello)))
        if ver == PROTO_VERSION_SUITE:
            return _v4.parse_hello(hello)
        host_uid = b""
        if need == Handshake.HELLO_LEN_V3:
            host_uid = hello[Handshake.HELLO_LEN_V2:need]
        return ver, hello[3:35], hello[35:51], hello[51:67], host_uid

    @staticmethod
    def client_hello(server_pub: bytes, build_id: bytes, host_uid: bytes = b"",
                     server_p256_pub: Optional[bytes] = None):
        if server_p256_pub is not None:
            return _v4.client_hello(server_p256_pub, build_id, host_uid)
        c_priv, c_pub = x25519_keypair()
        c_nonce = os.urandom(16)
        if host_uid:
            if len(host_uid) != Handshake.HOST_UID_LEN:
                raise ProtocolError("host_uid 必须是 %d 字节" % Handshake.HOST_UID_LEN)
            ver = PROTO_VERSION_HOST
        else:
            # 不传 host_uid 就走 v2。Python 植入体在拿不到机器唯一标识
            # （某些精简 Linux 没有 /etc/machine-id）时靠这条路径降级，
            # 行为与改动前完全一致。
            ver = PROTO_VERSION
        pkt = MAGIC + bytes([ver]) + c_pub + c_nonce + build_id + (host_uid or b"")
        return pkt, c_priv, c_nonce, c_pub

    @staticmethod
    def client_finish(server_pub: bytes, c_priv: bytes, c_nonce: bytes,
                      c_pub: bytes, ack: bytes, psk: bytes, ver: int = PROTO_VERSION,
                      server_p256_pub: Optional[bytes] = None):
        if ver == PROTO_VERSION_SUITE:
            if server_p256_pub is None:
                raise ProtocolError("v4 握手缺少服务端 P-256 公钥")
            return _v4.client_finish(server_p256_pub, c_priv, c_nonce, c_pub, ack, psk)
        if len(ack) != Handshake.ACK_LEN or ack[:2] != MAGIC:
            raise ProtocolError("握手应答格式错误")
        if ack[2] != ver:
            raise ProtocolError("协议版本不匹配: 发 %d 回 %d" % (ver, ack[2]))
        s_pub = ack[3:35]
        s_nonce = ack[35:51]
        proof = ack[51:83]
        transcript = MAGIC + bytes([ver]) + c_pub + c_nonce + s_pub + s_nonce
        # 必须用 compare_digest：`==` 在第一个不同字节处就返回，字节级耗时
        # 差异可以被对端测量出来，逐字节还原正确的 proof 之后就能伪造一个
        # 「持有 psk」的服务端，把植入体骗到攻击者的机器上（后续所有命令
        # 与回传数据都落在对方手里）。C# 侧 Crypt.Eq 与 Java 侧
        # MessageDigest.isEqual 本来都是常数时间，这里是三侧里唯一的缺口。
        if not _std_hmac.compare_digest(hmac_sha256(psk, transcript), proof):
            raise ProtocolError("服务端身份校验失败")
        e1 = x25519(c_priv, s_pub)              # 临时-临时
        e2 = x25519(c_priv, server_pub)         # 临时-服务端静态
        return _finish_derive(e1, e2, c_nonce, s_nonce, psk, is_server=False)

    @staticmethod
    def server_ack(hello: bytes, server_priv: bytes, server_pub: bytes,
                   psk_of_build, server_p256_priv: Optional[bytes] = None):
        """返回 (ack_bytes, SecureChannel, build_id, host_uid)。

        psk_of_build(build_id) -> psk|None。host_uid 在 v2 载荷上是空串。
        """
        if Handshake.peek_version(hello) == PROTO_VERSION_SUITE:
            if server_p256_priv is None:
                raise ProtocolError("v4 握手缺少服务端 P-256 私钥")
            try:
                return _v4.server_ack(hello, server_p256_priv, psk_of_build)
            except _v4.V4CryptoError as exc:
                raise ProtocolError(str(exc))
        ver, c_pub, c_nonce, build_id, host_uid = Handshake.parse_hello(hello)
        psk = psk_of_build(build_id)
        if psk is None:
            raise ProtocolError("未知植入体 build_id")
        s_priv, s_pub = x25519_keypair()
        s_nonce = os.urandom(16)
        transcript = MAGIC + bytes([ver]) + c_pub + c_nonce + s_pub + s_nonce
        ack = MAGIC + bytes([ver]) + s_pub + s_nonce + hmac_sha256(psk, transcript)
        e1 = x25519(s_priv, c_pub)              # 临时-临时
        e2 = x25519(server_priv, c_pub)         # 服务端静态-临时
        ch = _finish_derive(e1, e2, c_nonce, s_nonce, psk, is_server=True)
        return ack, ch, build_id, host_uid


def _finish_derive(e1: bytes, e2: bytes, peer_nonce: bytes, my_nonce: bytes,
                   psk: bytes, is_server: bool) -> SecureChannel:
    """从两重 DH 结果 + psk 派生会话密钥。

    psk 必须进 KDF（v2 修正）。原因：build_id 在 HELLO 里是明文，攻击者
    抓到一次 HELLO 就知道了 build_id 和客户端临时公钥。若 ikm 只由 e1‖e2
    构成，而 e1 用的服务端临时公钥、e2 用的服务端静态公钥都是公开信息，
    那么任何能拿到 HELLO 的人都能自己算出一份「同款」密钥材料，
    再冒充植入体与服务端建立会话，服务端只校验 build_id 是否登记过。

    把 psk 拌进 ikm 之后，没有 build_token 就算不出会话密钥。
    psk 由 derive_psk(服务端公钥, build_token) 派生，只存在于服务端内存
    与植入体内部，不落盘、不外发、不在任何报文里出现。
    """
    ikm = e1 + e2 + psk
    salt = sha256(peer_nonce + my_nonce)
    okm = hkdf_sha256(ikm, salt, INFO, 72)
    k1, k2 = okm[0:32], okm[32:64]
    iv1, iv2 = okm[64:68], okm[68:72]
    if is_server:
        # 服务端: 发送用 k2, 接收用 k1（与客户端相反）
        return SecureChannel(k2, k1, iv2, iv1, True)
    return SecureChannel(k1, k2, iv1, iv2, False)


def derive_psk(server_pub: bytes, build_token: bytes) -> bytes:
    return hkdf_sha256(build_token, server_pub, _gen.PSK_INFO, _gen.KEY_LEN)


def session_id_for(build_id: bytes) -> str:
    """会话 ID 由 build_id 确定性派生。

    为什么不用随机 ID：HTTP / DNS 传输里植入体必须自己知道往哪个 session
    投递（请求头 / 查询名），若 ID 由服务端随机生成就得额外一轮协商。
    确定性派生让握手一结束双方就对齐，同时 build_id 是 128 bit 随机，
    碰撞概率可忽略。
    """
    return sha256(_gen.SID_PREFIX + build_id).hex()[:16]


def session_id_for_ip(build_id: bytes, ip: str) -> str:
    """同一份 payload 在「另一台机器」上用的第二个会话 ID。

    session_id_for 只吃 build_id，同一份载荷投到两台机器上算出的名字
    一模一样，服务端只能靠来源 IP 区分。而服务端一重启，内存里的
    「名字 -> 会话」映射就没了，只能靠这个函数把第二条会话重新算出来：
    输入是 build_id + IP，与是否重启无关，重启前后指向同一条记录。

    植入体不认识这个 ID（它永远只发 session_id_for 的结果），
    服务端靠 Session.alias 把两者对上。
    """
    return sha256(_gen.SID2_PREFIX + build_id + ip.encode("utf-8", "replace")).hex()[:16]


def session_id_for_host(build_id: bytes, host_uid: bytes) -> str:
    """同 NAT 出口后面那台机器用的会话 ID。

    session_id_for_ip 在「两台机器同一个公网 IP」时失效（同一个办公室、
    同一个 4G 基站、同一台路由器的 NAT 后面）。此时能区分两者的只剩
    植入体自报的 host_uid。

    和 session_id_for_ip 一样是确定性派生：服务端重启后凭 build_id +
    host_uid 就能把这条会话重新算出来，不需要植入体配合改任何东西。
    """
    if not host_uid:
        return session_id_for(build_id)
    return sha256(_gen.SID3_PREFIX + build_id + host_uid).hex()[:16]


def derive_host_uid(*parts: bytes) -> bytes:
    """把若干「这台机器独有的原始标识」压成 16 字节 host_uid。

    各轨各自决定原料（Windows 用 MachineGuid + 用户 SID，Linux 用
    /etc/machine-id + uid，Android 用 ANDROID_ID），但压缩方式必须一致，
    否则同一台机器换轨上线会被当成两台。

    不要求原料保密：host_uid 会出现在握手明文中，它的作用是把两台机器
    区分开，不是认证。真正的认证仍然是 psk（见 _finish_derive 的注释）。
    """
    raw = _gen.HOST_UID_PREFIX
    for p in parts:
        if p:
            raw += b"|" + p
    return sha256(raw)[:16]


# --------------------------------------------------------------- 信封工具 ----
def envelope(msg_type: int, body=None, task_id: int = 0) -> bytes:
    return codec.pack({"t": msg_type, "id": task_id, "b": body if body is not None else {}})


def parse_envelope(payload: bytes) -> dict:
    try:
        env = codec.unpack(payload)
    except codec.CodecError as exc:
        raise ProtocolError("信封解析失败: %s" % exc)
    if not isinstance(env, dict) or "t" not in env:
        raise ProtocolError("信封结构非法")
    env.setdefault("id", 0)
    env.setdefault("b", {})
    return env


def now_ms() -> int:
    return int(time.time() * 1000)
