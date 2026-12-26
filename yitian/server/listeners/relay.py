# -*- coding: utf-8 -*-
"""P2P 中继管道（自 listeners.py 拆出，1.0.8）。"""
from .common import *  # noqa: F401,F403



def make_ssl_ctx(cert_path, key_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# ------------------------------------------------------------- P2P 中继管道 --
class RelayConn:
    """把「父节点转发来的字节流」伪装成 TeamServer 认识的 conn.send_frame。

    TeamServer 通过 sess.conn.send_frame(blob) 下行；这里把 blob 封成
    MSG_RELAY(data) 交回父节点，由父节点原样写进子连接 socket。
    """

    def __init__(self, server, parent_sess, rid):
        self.server = server
        self.parent = parent_sess
        self.rid = rid
        self.closed = False

    def send_frame(self, blob: bytes):
        if self.closed:
            return
        self.server.send(self.parent, envelope(MSG_RELAY, {
            "rid": self.rid, "action": "data", "data": blob}))

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.server.send(self.parent, envelope(MSG_RELAY, {
                "rid": self.rid, "action": "close"}))
        except Exception:
            pass


class RelayPipe:
    """一条 P2P 中继管道：把父节点推来的字节当成虚拟 TCP 连接处理。

    与 TcpListener._handle 的差别只有字节来源：不是 socket.read，
    而是父节点推来的 MSG_RELAY(data)。

    注册必须同步完成（在 core.handle 返回前），否则紧随其后的
    MSG_RELAY(data) 会因为 streams 里还没有回调而被丢弃。
    """

    def __init__(self, server, parent_sess, rid):
        self.server = server
        self.parent = parent_sess
        self.rid = rid
        self.buf = bytearray()
        self.fr = FrameReader()
        self.sess = None
        self.ready = False
        self.done = threading.Event()
        parent_sess.streams[rid] = self.feed

    # 父节点推来的数据
    def feed(self, blob, close):
        if close:
            self.done.set()
            return
        self.buf.extend(blob)
        if not self.ready:
            # 中继是流式的，HELLO 可能分几片到达，所以要按版本算出该等多少
            # 字节而不是写死长度。写死 83 会让 v2 载荷永远凑不满、卡在
            # 「握手未完成」；写死 67 会把 v3 的 host_uid 当成第一帧的帧头。
            if len(self.buf) < 3:
                return
            need = Handshake.hello_len_for(Handshake.peek_version(self.buf))
            if need == 0 or len(self.buf) < need:
                return
            hello = bytes(self.buf[:need])
            del self.buf[:need]
            try:
                ack, ch, build_hex, host_hex = self.server.accept_hello(hello, "p2p", "relay")
            except ProtocolError:
                self.done.set()
                return
            depth = relay_admit(self.server, self.parent, self.rid, build_hex, host_hex)
            if depth is None:
                self.done.set()
                try:
                    self.server.send(self.parent, envelope(MSG_RELAY, {
                        "rid": self.rid, "action": "close"}))
                except Exception:
                    pass
                return
            conn = RelayConn(self.server, self.parent, self.rid)
            sess = Session()
            sess.build_id = build_hex
            sess.ip = self.parent.ip
            sess.host_uid = host_hex
            sess.transport = "relay"
            sess.channel = ch
            sess.conn = conn
            sess.parent_id = self.parent.id
            sess.meta = {"relay_depth": depth}
            if not self.server.registry.add(sess):
                self.done.set()
                return
            self.sess = sess
            self.ready = True
            conn.send_frame(ack)
            self.server.store.log("info", sess.id,
                                  "P2P 中继上线（父 %s）" % self.parent.id)
        sess = self.sess
        if not sess or not self.buf:
            return
        for sealed in self.fr.feed(bytes(self.buf)):
            try:
                env = parse_envelope(sess.channel.open(sealed))
            except ProtocolError:
                continue
            for r in self.server.handle(sess, env):
                sess.conn.send_frame(sess.channel.seal(r))
        self.buf.clear()

    def wait(self):
        # F6：不再 3600s 超时硬摘活会话；循环等到 close 或父子会话已死。
        while not self.done.wait(30):
            sess = self.sess
            if sess is not None and (not sess.alive
                                     or self.server.registry.get(sess.id) is None):
                break
        self.parent.streams.pop(self.rid, None)
        if self.sess:
            self.server.registry.remove(self.sess.id, "relay closed")
            self.server.store.mark_dead(self.sess.id)


def serve_relay(server, parent_sess, rid):
    """同步注册管道后，在后台线程里等待管道结束。"""
    pipe = RelayPipe(server, parent_sess, rid)
    threading.Thread(target=pipe.wait, daemon=True).start()
    return pipe


def relay_admit(server, parent, rid, build_hex, host_hex):
    """F6：返回子会话 relay_depth，超跳数/父容量/祖先环时返回 None。"""
    pm = dict(parent.meta or {})
    rinfo = pm.get("relay") if isinstance(pm.get("relay"), dict) else {}
    depth = int(pm.get("relay_depth") or 0) + 1
    if depth > int(rinfo.get("max_hops") or 3):
        return None
    kids = [c for c in server.registry.children_of(parent.id) if c.alive]
    if len(kids) >= int(rinfo.get("max_children") or 16):
        return None
    anc = parent
    while anc is not None:
        if anc.build_id == build_hex and (not host_hex or anc.host_uid == host_hex):
            return None
        anc = server.registry.get(anc.parent_id) if anc.parent_id else None
    return depth
