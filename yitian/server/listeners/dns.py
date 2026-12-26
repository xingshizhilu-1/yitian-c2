# -*- coding: utf-8 -*-
"""DNS 隧道监听器（自 listeners.py 拆出，1.0.8）。"""
from .common import *  # noqa: F401,F403
from .http import _unb32



class DnsListener:
    """DNS 隧道：查询名承载上行，TXT 记录承载下行。

    设计约束: 单个 label ≤ 63 字节、整名 ≤ 253 字节，所以分块。
    用 base32(小写) 编码，避免大小写/特殊字符问题（也兼容部分中间件）。

    查询名格式
        <sid16>.<seq2>.<flag>.<b32chunk...>.<domain>
            sid16   会话 ID（由 build_id 确定性派生，与 HTTP 一致）
            seq2    本消息内的分块序号，两位十六进制
            flag    'm' 后续还有分块 / 'l' 最后一块 / 'p' 拉取下一页响应
            b32     该块数据（flag='p' 时为空）

    响应
        最多 16 条 TXT，每条 rdata = page(1) | more(1) | data(≤200)
        客户端若见到 more=1，用 flag='p' 再拉下一页，seq2 即页码。

    定位：低带宽信令通道（上线 / 取任务 / 回传小结果）。大文件走 TCP/HTTP。
    """

    MAX_TXT = 200
    MAX_RECORDS = 16

    # 重组缓冲与分页缓存的硬上限。
    #
    # 原实现用 sid 作唯一键且完全无界：任何人伪造查询就能往 _bufs /
    # _pages 里塞条目，撑爆内存。DNS 是 UDP，源 IP 可以随便伪造，
    # 所以这里的键必须带上 peer_ip，否则同一 sid 的不同来源会互相
    # 拼包、互相覆盖分页，正常载荷反而被搅坏。
    MAX_BUF = 64 * 1024        # 单槽上行重组上限
    MAX_KEYS = 2048            # 槽总数上限，打满整体回收

    def __init__(self, server, host, port, domain):
        self.server = server
        self.host = host
        self.port = port
        self.domain = domain.lower().strip(".")
        self._sock = None
        self._thread = None
        self._bufs = {}      # (sid, peer) -> bytearray   上行重组
        self._pages = {}     # (sid, peer) -> list[bytes] 下行分页缓存
        self._lock = threading.Lock()

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        self._sock = sock
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return sock

    def stop(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def _loop(self):
        while True:
            try:
                data, addr = self._sock.recvfrom(4096)
            except OSError:
                return
            try:
                resp = self._handle(data, addr)
                if resp:
                    self._sock.sendto(resp, addr)
            except Exception:
                continue

    # ------------------------------------------------------------ DNS 解析 --
    @staticmethod
    def _parse_query(data):
        if len(data) < 12:
            return None, None
        tid = data[:2]
        if struct.unpack(">H", data[4:6])[0] != 1:
            return tid, None
        i, labels = 12, []
        while i < len(data):
            ln = data[i]
            if ln == 0:
                i += 1
                break
            labels.append(data[i + 1:i + 1 + ln].decode("latin-1"))
            i += 1 + ln
        if i + 4 > len(data):
            return tid, None
        qtype = struct.unpack(">H", data[i:i + 2])[0]
        return tid, (".".join(labels), qtype, i + 4)

    @staticmethod
    def _nxdomain(tid, data):
        return tid + b"\x81\x83" + data[4:6] + b"\x00" * 6

    def _handle(self, data, addr):
        tid, parsed = self._parse_query(data)
        if not tid or not parsed:
            return None
        name, qtype, qend = parsed
        question = data[12:qend]
        lower = name.lower()
        if not lower.endswith("." + self.domain):
            return self._nxdomain(tid, data)
        prefix = lower[:-(len(self.domain) + 1)].split(".")
        if len(prefix) < 3:
            return self._nxdomain(tid, data)
        sid = prefix[0]
        try:
            seq = int(prefix[1], 16)
        except ValueError:
            return self._nxdomain(tid, data)
        flag = prefix[2]
        blob = b""
        if flag != "p" and len(prefix) > 3:
            try:
                blob = _unb32("".join(prefix[3:]))
            except Exception:
                blob = b""
        sess = self._lookup_session(sid, addr[0])
        key = (sid, addr[0])
        if flag == "p":
            return self._dns_fetch_page(tid, question, key, seq)
        payload = self._dns_collect(key, blob, flag)
        if not payload:
            return self._empty_reply(tid, question)
        if payload[:2] == b"YJ" and len(payload) == Handshake.hello_len_for(
                Handshake.peek_version(payload)):
            return self._dns_handshake(payload, tid, data, question, key, addr)
        return self._dns_data(sess, payload, key, tid, question, data)

    def _lookup_session(self, sid, ip):
        sess = self.server.registry.get(sid)
        if sess is not None and sess.ip and sess.ip != ip:
            sess = None
        if sess is None:
            sess = self.server.registry.by_alias(sid, ip)
        return sess

    def _dns_fetch_page(self, tid, question, key, seq):
        with self._lock:
            pages = self._pages.get(key) or []
        if seq >= len(pages):
            return self._txt_reply(tid, question, [])
        return self._txt_reply(tid, question, [pages[seq]],
                               more=(seq + 1 < len(pages)), base_page=seq)

    def _dns_collect(self, key, blob, flag):
        with self._lock:
            if len(self._bufs) + len(self._pages) > self.MAX_KEYS:
                self._bufs.clear()
                self._pages.clear()
            buf = self._bufs.setdefault(key, bytearray())
            if len(buf) + len(blob) > self.MAX_BUF:
                self._bufs[key] = bytearray()
                return None
            buf += blob
            if flag == "m":
                return None
            payload = bytes(buf)
            self._bufs[key] = bytearray()
            return payload

    def _dns_handshake(self, payload, tid, data, question, key, addr):
        try:
            ack, ch, build_hex, host_hex = self.server.accept_hello(payload, addr[0], "dns")
        except ProtocolError:
            return self._nxdomain(tid, data)
        sess = self._dns_find_or_create(build_hex, host_hex, addr, tid, data)
        if sess is None:
            return self._nxdomain(tid, data)
        sess.pending_channel = ch
        sess.transport = "dns"
        sess.ip = addr[0]
        if host_hex:
            sess.host_uid = host_hex
        sess.alive = True
        sess.last_seen = time.time() * 1000
        self.server.store.log("info", sess.id, "DNS 握手 %s" % addr[0])
        return self._reply_pages(tid, question, key, ack)

    def _dns_find_or_create(self, build_hex, host_hex, addr, tid, data):
        from ...common.protocol import session_id_for_host
        base_sid = session_id_for(bytes.fromhex(build_hex))
        known_sid = base_sid
        if host_hex:
            known_sid = session_id_for_host(bytes.fromhex(build_hex), bytes.fromhex(host_hex))
        sess = self._dns_lookup_existing(build_hex, host_hex, addr, known_sid)
        if sess is not None:
            return sess
        return self._dns_create_session(build_hex, host_hex, addr, known_sid)

    def _dns_lookup_existing(self, build_hex, host_hex, addr, known_sid):
        sess = self.server.registry.by_host(host_hex, addr[0], build_hex) if host_hex else None
        if sess is not None and sess.transport != "dns":
            sess = None
        if sess is None:
            sess = self.server.registry.get(known_sid)
            if sess is not None and (sess.transport != "dns" or (
                    sess.ip and sess.ip != addr[0])):
                sess = None
        if sess is not None and host_hex and sess.host_uid and sess.host_uid != host_hex:
            sess = None
        if sess is None:
            sess = self.server.registry.by_alias(known_sid, addr[0])
        if sess is not None and (sess.transport != "dns" or (
                host_hex and sess.host_uid and sess.host_uid != host_hex)):
            sess = None
        return sess

    def _dns_create_session(self, build_hex, host_hex, addr, known_sid):
        new_sid = known_sid
        if self.server.registry.get(new_sid) is not None:
            from ...common.protocol import session_id_for_ip
            new_sid = session_id_for_ip(bytes.fromhex(build_hex), addr[0])
        if self.server.registry.get(new_sid) is not None:
            import uuid
            new_sid = uuid.uuid4().hex[:16]
            while self.server.registry.get(new_sid) is not None:
                new_sid = uuid.uuid4().hex[:16]
        sess = Session(new_sid)
        sess.build_id = build_hex
        sess.transport = "dns"
        sess.ip = addr[0]
        sess.alias = known_sid
        sess.host_uid = host_hex
        if not self.server.registry.add(sess):
            return None
        return sess

    def _dns_data(self, sess, payload, key, tid, question, data):
        if sess is None or (not sess.channel and not sess.pending_channel):
            return self._nxdomain(tid, data)
        frames = FrameReader().feed(payload)
        if not frames:
            return self._empty_reply(tid, question)
        sess.last_seen = time.time() * 1000
        self.server.registry.touch(sess.id)
        out = []
        for sealed in frames:
            ch = sess.pending_channel
            pt = None
            if ch is not None:
                try:
                    pt = ch.open(sealed)
                except ProtocolError:
                    pt = None
            if pt is None:
                ch = sess.channel
                if ch is None:
                    continue
                try:
                    pt = ch.open(sealed)
                except ProtocolError:
                    continue
            if ch is sess.pending_channel:
                sess.channel = ch
                sess.pending_channel = None
            try:
                env = parse_envelope(pt)
            except ProtocolError:
                continue
            out.extend(self.server.handle(sess, env))
        blob = b"".join(sess.channel.seal(r) for r in out)
        if not blob:
            return self._empty_reply(tid, question)
        return self._reply_pages(tid, question, key, blob)


    # ------------------------------------------------------------ 响应组装 --
    def _reply_pages(self, tid, question, key, blob):
        # 页数上限必须与客户端 DnsTransport._fetch_pages 的 `page < 16` 对齐。
        # 客户端最多只会来拉 16 页，服务端缓存再多也没人取，只会白占内存
        # （键是 (sid, peer_ip)，UDP 源地址可伪造，缓存本身就是攻击面）。
        max_pages = 16
        chunk = self.MAX_TXT * self.MAX_RECORDS
        pages = [blob[i:i + chunk] for i in range(0, len(blob), chunk)][:max_pages]
        if not pages:
            return self._empty_reply(tid, question)
        with self._lock:
            self._pages[key] = pages
        return self._txt_reply(tid, question, [pages[0]],
                               more=(len(pages) > 1), base_page=0)

    def _txt_reply(self, tid, question, chunks, more=False, base_page=0):
        """组装 TXT 应答。

        base_page 是这一批 chunks 的起始页码，必须写进每条 TXT 的 rdata[0]。

        原实现只写 page_i（chunks 内的下标，恒为 0），而客户端
        DnsTransport._assemble(records, page=seq) 是按「实际页码」过滤的：
        拉第 1 页时它筛 p==1 的记录，服务端却把所有记录都标成 0，
        于是第二页开始的字节全部被客户端丢弃。症状是 DNS 传输下
        任何超过 200*16=3200 字节的响应只剩前 3200 字节，FrameReader
        拿不到完整帧，任务静默丢失（不报错、不重传，控制台永久「已下发」）。
        """
        answers = []
        for page_i, ch in enumerate(chunks):
            for j in range(0, len(ch), self.MAX_TXT):
                part = ch[j:j + self.MAX_TXT]
                rdata = bytes([(base_page + page_i) & 0xFF, 1 if more else 0]) + part
                if len(rdata) > 255:
                    rdata = rdata[:255]
                answers.append(b"\xc0\x0c" +
                               struct.pack(">HHIH", 16, 1, 30, len(rdata)) + rdata)
                if len(answers) >= self.MAX_RECORDS:
                    break
        header = (tid + b"\x81\x80" + struct.pack(">HH", 1, len(answers)) +
                  b"\x00\x00\x00\x00")
        return header + question + b"".join(answers)

    def _empty_reply(self, tid, question):
        return (tid + b"\x81\x80" + struct.pack(">HH", 1, 0) +
                b"\x00\x00\x00\x00" + question)
