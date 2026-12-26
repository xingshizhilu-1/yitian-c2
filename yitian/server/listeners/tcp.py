# -*- coding: utf-8 -*-
"""TCP 监听器（自 listeners.py 拆出，1.0.8）。"""
from .common import *  # noqa: F401,F403
from .common import read_hello  # noqa: F401


class TcpConn:
    """把 asyncio StreamWriter 包装成 TeamServer 期望的 send_frame 接口。

    线程安全：TeamServer 可能从操作员线程 / API 线程调用 send()，
    而 StreamWriter 只能在事件循环线程里操作，因此统一走
    call_soon_threadsafe 投递。
    """

    def __init__(self, loop, writer):
        self.loop = loop
        self.writer = writer

    def send_frame(self, blob: bytes):
        """投递一帧，返回是否真的交给了事件循环。

        返回值被 core.TeamServer.send 用来判断「要不要 mark_sent」。
        事件循环已关闭（服务端在 shutdown）时 call_soon_threadsafe 抛
        RuntimeError，此处吞掉并返回 False，让任务留在队列里等重连补投，
        而不是被误标成「已发送」后永久卡死。
        """
        try:
            self.loop.call_soon_threadsafe(self._write, blob)
            return True
        except Exception:
            return False

    def send_raw(self, payload: bytes):
        try:
            self.loop.call_soon_threadsafe(self._write, payload)
            return True
        except Exception:
            return False

    def _write(self, blob: bytes):
        try:
            self.writer.write(blob)
            self.loop.create_task(self.writer.drain())
        except Exception:
            pass

    def close(self):
        """主动断开这条连接。

        巡检线程（Registry.sweep）判定半开连接已死时会调它，必须真的把
        transport 关掉，否则 asyncio 那个 read() 任务永远挂着占一个 fd，
        反复掉线重连后 fd 耗尽（EMFILE），表现为「新连接连不上」。
        StreamWriter 只能在事件循环线程操作，所以走 call_soon_threadsafe。
        """
        def _do():
            try:
                self.writer.close()
            except Exception:
                pass
        try:
            self.loop.call_soon_threadsafe(_do)
        except Exception:
            pass


class TcpListener:
    # 并发处理中的 TCP 连接上限。达到上限后新连接直接关闭（不排队），
    # 防止连接洪水把 asyncio 任务数无限撑大；真实载荷远低于这个量级。
    MAX_CONNS = 1024

    def __init__(self, server, host, port, ssl_ctx=None):
        self.server = server
        self.host = host
        self.port = port
        self.ssl_ctx = ssl_ctx
        self._srv = None
        self._sem = None

    async def start(self):
        # 端口复用策略按平台区分：
        #
        # Windows：SO_REUSEADDR 允许两个进程同时 bind 同一端口，内核把新
        # 连接随机分给其中之一，植入体会被「另一个服务端」接管后立刻断开。
        # 必须独占绑定，所以 reuse_address=False。
        #
        # Linux：SO_REUSEADDR 只复用 TIME_WAIT 的端口，不会让两个进程同时
        # listen。关掉它反而会在重启时因 TIME_WAIT（60s）bind 失败
        # 部署后表现为「重启就起不来」。这里必须打开。
        self._sem = asyncio.Semaphore(self.MAX_CONNS)
        self._srv = await asyncio.start_server(
            self._handle, self.host, self.port, ssl=self.ssl_ctx,
            limit=1024 * 1024, reuse_address=(os.name != "nt"))
        return self._srv

    async def _handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "?"
        sess = None
        # 本条连接自己的 conn 包装，全程不变。
        #
        # 不能用 sess.conn 代替：pending 分支里 sess.conn 还指着「老连接」，
        # 拿它当本连接的标识会让 finally 里的归属判断失效——探测连接断开时
        # 既清不掉自己的 pending，又可能误把正式通道标死。
        my_conn = TcpConn(asyncio.get_running_loop(), writer)
        loop = asyncio.get_running_loop()
        sem = self._sem
        if sem is None or sem.locked():
            # 并发已满：直接关连接，不再为它分配处理任务。
            yj_logs.get_logger("yitian.tcp").warning(
                "TCP 并发已满，拒绝新连接（cap=%d）" % self.MAX_CONNS,
                extra={"event_type": "conn.rejected", "component": "tcp",
                       "cap": self.MAX_CONNS})
            try:
                writer.close()
            except Exception:
                pass
            return
        await sem.acquire()
        try:
            # 1) 握手：读 HELLO
            #
            # 必须带超时。readexactly 在数据不足时会一直等，只要建连后发一个
            # 字节就能挂住一个连接，占一个 fd 加一个 task。公网端口上几百个
            # 慢速连接就能把监听器拖死。15 秒对真实载荷绰绰有余。
            #
            # 长度不再固定：v2 载荷发 67 字节，v3 发 83 字节，先读 3 字节
            # 拿版本号再补读剩余部分。按固定 83 字节读会让线上所有 v2 载荷
            # 卡在 readexactly 上等那 16 个永远不会来的字节，15 秒后超时断连
            # —— 表现就是「升级服务端之后老载荷全部掉线」。
            hello = await asyncio.wait_for(read_hello(reader), timeout=15)
            ack, ch, build_hex, host_hex = self.server.accept_hello(hello, ip, "tcp")
            writer.write(ack)
            await writer.drain()

            # 2) 绑定会话
            #
            # 只在「同 build_id 且同为 tcp 传输」时复用旧会话，这是断线
            # 重连的常态路径。必须带 transport 判断：同一份 payload 换个
            # 传输方式重连（或 http 会话残留）时，复用会把 http 会话的
            # channel 顶成 tcp 的，HTTP 那边下一次轮询直接解密失败。
            #
            # 注意：这里只挂 pending，不直接覆盖 sess.channel。
            # 握手只证明「服务端持有 psk」，不证明「客户端持有」——build_id
            # 是 HELLO 明文，谁都能拿它换到一个 ch。若在这里无条件覆盖，
            # 拿到 build_id 的人反复重连就能把在线会话的通道顶掉，真载荷
            # 下一帧解密失败被丢弃，表现为「在线但命令全超时」的 DoS。
            # 真正的通道升级在主循环里：用 pending 成功解开一帧才认。
            existing = self.server.registry.by_build(build_hex, ip, host_hex or None)
            reuse = existing is not None and existing.transport == "tcp"
            if reuse and existing.alive and existing.conn is not None \
                    and existing.ip and existing.ip != ip:
                # 同一个 build 的第二台机器上线。
                #
                # 会话键只有 build_id，两台跑同一份 payload 的机器算出来的
                # 键完全一样。复用会把前一台的正式通道换成这台的，前一台
                # 此后每一帧都解不开被静默丢弃（会话看着还是绿的在线的），
                # 等它自己超时重连又把通道抢回去——两台来回抢，控制台里
                # 永远只剩一台，另一边所有命令超时。
                # 连接还在、IP 又不是同一个，说明这是另一台机器，另开一条。
                reuse = False
            if reuse and host_hex and existing.host_uid \
                    and existing.host_uid != host_hex:
                # 同一个 NAT 出口后面的两台机器。
                #
                # 上面那条 IP 判断在这里完全失效：两台机器看到的外网 IP
                # 一模一样，于是第二条连接被当成「第一台重连」去复用它的
                # 会话，把第一台的通道顶掉，然后第一台重连又顶回来。
                # host_uid 是 MachineGuid 派生，跨机器必然不同，这是握手
                # 阶段唯一能分开两者的东西。
                reuse = False
            if reuse:
                sess = existing
                sess.ip = ip
                if host_hex:
                    sess.host_uid = host_hex
                sess.pending_channel = ch
                sess.pending_conn = my_conn
                sess.alive = True
                sess.last_seen = time.time() * 1000
                # 老通道还活着就继续用它收发，等新连接解出第一帧再切。
                if sess.channel is None:
                    sess.channel = ch
                    sess.conn = my_conn
                    sess.pending_channel = None
                    sess.pending_conn = None
                self.server.registry.publish("session_update", sess.info())
            else:
                sess = Session()
                sess.build_id = build_hex
                sess.ip = ip
                sess.host_uid = host_hex
                sess.transport = "tcp"
                sess.channel = ch
                sess.conn = my_conn
                if not self.server.registry.add(sess):
                    return
            self.server.store.log("info", sess.id, "TCP 连接建立 %s" % ip)

            # 3) 主循环
            #
            # 解帧优先用 pending 通道：能解开就说明这条新连接的对端持有 psk，
            # 此时才把它升级为正式通道（并接管 conn）。解不开就退回老通道，
            # 老通道能解说明来的是真载荷的旧连接，新连接只是噪声。
            # 两条都解不开 → 丢弃这一帧，不断连（断连会被当成探测信号）。
            fr = FrameReader()
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                for sealed in fr.feed(data):
                    pt = None
                    used = None
                    if sess.pending_channel is not None:
                        try:
                            pt = sess.pending_channel.open(sealed)
                            used = sess.pending_channel
                        except ProtocolError:
                            pt = None
                    if pt is None and sess.channel is not None:
                        try:
                            pt = sess.channel.open(sealed)
                            used = sess.channel
                        except ProtocolError:
                            continue
                    if pt is None:
                        continue
                    # 升级：pending 解出了第一帧 → 它就是真载荷的新连接。
                    if used is not None and used is sess.pending_channel:
                        with sess.io_lock:
                            sess.channel = used
                            sess.conn = my_conn
                            sess.pending_channel = None
                            sess.pending_conn = None
                        self.server.registry.publish("session_update", sess.info())
                    try:
                        env = parse_envelope(pt)
                    except ProtocolError:
                        continue
                    resp = self.server.handle(sess, env)
                    for r in resp:
                        writer.write(used.seal(r))
                    if resp:
                        await writer.drain()
                    sess.last_seen = time.time() * 1000
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            if self.server.cfg.get("debug"):
                print("[tcp] 异常:", exc)
        finally:
            # 只在「这条连接仍是会话的当前连接」时才处理收尾。
            #
            # 竞态：植入体重连时新连接已把 sess.conn 换成自己的 writer，
            # 随后旧连接的 finally 才执行。无条件 registry.remove(sess.id)
            # 会把刚上线的新会话立刻删掉，表现为上线一瞬间又消失。
            #
            # 这里只标死、不摘除。摘除权归 Registry.sweep 独占，它在判静默后
            # 还要留 KEEP_DEAD 秒给重连复用同一条会话。直接 remove 会让载荷
            # 重连时变成全新会话，控制台里同一台机器反复闪断。
            #
            # pending 通道也要单独清：一条没解出任何帧就断掉的探测连接，
            # 会把自己的 pending_channel 留在会话上。不清的话它会一直挂着，
            # 后续真载荷重连时又被新 pending 覆盖，等于给每个探测者留了个
            # 可被反复写入的槽位（虽然顶不掉正式通道，但没必要留着）。
            if sess is not None and sess.pending_conn is not None \
                    and sess.pending_conn is my_conn:
                sess.pending_channel = None
                sess.pending_conn = None
            if sess is not None and sess.conn is my_conn:
                sess.alive = False
                sess.conn = None
                # 正式通道随连接一起失效。留着它会让「会话还 alive、但 conn 是
                # None」这种半死状态被下一轮 push 用到，send_frame 直接抛。
                # 清掉后由 pending 或重连重新挂，语义更干净。
                sess.channel = None
                self.server.store.mark_dead(sess.id)
                self.server.store.log("warn", sess.id, "TCP 断开")
                self.server.registry.publish("session_lost",
                                             {"id": sess.id, "reason": "tcp disconnect"})
            try:
                writer.close()
            except Exception:
                pass
            sem.release()
