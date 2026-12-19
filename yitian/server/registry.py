"""会话注册表：内存态 + 广播订阅。

Session 保存长连接（TCP）或轮询状态（HTTP/DNS）所需的全部运行时对象。
"""

import threading
import time
import uuid

from ..common.protocol import now_ms


# TCP 会话的「静默容忍下限」（秒）。
#
# 目标机合盖休眠、NAT 表项老化、载荷侧后台动作（sleep mask 会把收发
# 两侧一起挂住几十秒到几分钟）都会造成「socket 仍 ESTABLISHED 但几分钟
# 无帧」。这类静默绝大多数可自愈，窗口太紧会把它们直接判成死亡。
TCP_QUIET_FLOOR = 600

# 判定静默后仍保留会话对象的时长（秒）。
#
# 保留期内载荷重连时，listeners 会按 build_id 复用同一条会话
# 会话 id 不变，控制台不闪、任务历史不断。过期才真正从注册表摘掉。
KEEP_DEAD = 1800


class Session:
    def __init__(self, sid=None):
        self.id = sid or uuid.uuid4().hex[:16]
        self.build_id = ""
        self.hostname = ""
        self.username = ""
        self.os = ""
        self.arch = ""
        self.pid = 0
        self.ip = ""
        self.transport = "tcp"
        self.parent_id = ""
        self.first_seen = now_ms()
        self.last_seen = now_ms()
        self.sleep = 5
        self.jitter = 20
        self.alive = True
        # 运行时
        self.conn = None              # TCP 长连接（socket 或 asyncio writer）
        self.channel = None           # SecureChannel
        # 待接管通道。
        #
        # 握手只证明「服务端持有 psk」，不证明「客户端持有 psk」：
        # HELLO 里的 build_id 是明文，server_ack 用它取到 psk、算出 proof
        # 回给客户端就算完成。所以任何人拿到 build_id（它出现在 HELLO 明文里，
        # 也出现在控制台的构建列表里）都能走完握手，拿到一个 ch。
        #
        # 原先握手成功就无条件 `sess.channel = ch`，等于让「没有 psk 的人」
        # 把在线会话的通道顶掉：真植入体的下一帧用旧通道加密，服务端用新通道
        # 解，必然失败并被静默丢弃，表现为会话还活着但所有命令超时。
        # 一个人反复重连就能把某台机器永久按住（DoS），不需要知道任何密钥。
        #
        # 现在新通道先进 pending，只有「用它成功解开一帧」才升级为正式通道。
        # 解开一帧就等价于对端持有 psk —— 没有 psk 就推不出会话密钥，
        # 造不出能被 open() 接受的密文。攻击者能顶掉的只有自己那条 pending。
        self.pending_channel = None
        self.pending_conn = None
        self.queue = []               # 待下发任务（内存镜像）
        self.outbox = []              # 非 TCP 传输的下行缓冲（poll 时刷出）
        self.pending_http = {}        # task_id -> 累积的输出
        self.streams = {}             # stream_id -> 回调
        self.meta = {}
        self.lock = threading.Lock()
        # 通道串行锁（可重入）。
        #
        # SecureChannel 的 rx_seq / tx_seq / rx_window 是自增状态，而 HTTP
        # 传输下同一会话可能同时有多个轮询在途。两条请求同时 open() 同一个
        # 密文帧时两边都能解密成功、都把 rx_seq 推到 N+1，同一条命令被处理
        # 两次。解帧到 seal 这一段必须在会话级互斥。
        #
        # 用 RLock 而不是 Lock：handle() 内部会走到 _take_tasks / drain_outbox，
        # 那些路径自己也会拿 sess.lock（另一把锁），而 relay 内层信封会
        # 递归调 handle，嵌套获取必须可重入。
        self.io_lock = threading.RLock()

    def info(self):
        return {
            "id": self.id, "build_id": self.build_id, "hostname": self.hostname,
            "username": self.username, "os": self.os, "arch": self.arch,
            "pid": self.pid, "ip": self.ip, "transport": self.transport,
            "parent_id": self.parent_id, "first_seen": self.first_seen,
            "last_seen": self.last_seen, "sleep": self.sleep, "jitter": self.jitter,
            "alive": self.alive, "meta": self.meta,
        }


class Registry:
    def __init__(self, max_sessions=512):
        self._sessions = {}
        self._lock = threading.RLock()
        self.max_sessions = max_sessions
        self._subs = []               # (callback) 事件订阅

    def add(self, sess: Session) -> bool:
        """登记会话。返回 False 表示确实塞不下了。

        容量打满时先回收已判死的会话，而不是直接拒绝新会话。
        原因：sweep 判静默后只把 alive 置 False，还要再留 KEEP_DEAD（30 分钟）
        才真正摘除，这段时间它们纯占配额。512 条配额被一堆关机/换网的僵尸
        占满之后，一台真机重连会被 `return False` 挡在门外，TCP 分支
        直接 return 关连接、HTTP/DNS 分支更糟（见下），表现为「新机器怎么
        都上不了线，控制台里全是早就死掉的会话」。

        只有「全表都是活会话」时才真的拒绝，这时拒绝是对的：宁可挡新连接，
        也不能把正在工作的主机挤下线。
        """
        with self._lock:
            if len(self._sessions) >= self.max_sessions:
                # 只回收「刚好够用」的条数，不要一次清光。
                # 死会话在 KEEP_DEAD 期内仍可被重连复用（会话 id 不变、
                # 控制台不闪、任务历史不断），一次全踢会把这种可复用性
                # 白白丢掉。按 last_seen 从老到新踢，保留最新的那些。
                dead = [s for s in self._sessions.values() if not s.alive]
                dead.sort(key=lambda s: s.last_seen)
                need = len(self._sessions) - self.max_sessions + 1
                for s in dead[:need]:
                    self._sessions.pop(s.id, None)
                    if s.conn is not None:
                        try:
                            s.conn.close()
                        except Exception:
                            pass
                        s.conn = None
                if len(self._sessions) >= self.max_sessions:
                    return False
            self._sessions[sess.id] = sess
        self.publish("session_new", sess.info())
        return True

    def get(self, sid):
        with self._lock:
            return self._sessions.get(sid)

    def by_build(self, build_id):
        """按 build_id 找会话，同 build 有多条时取 last_seen 最新的那条。

        为什么不能返回第一条，同一个 payload 反复重连（网络抖动、目标机
        休眠唤醒）时，早期版本会为每次重连新建 Session，旧的就变成僵尸。
        一旦存在多条同 build_id 的记录，返回「第一条」等于永远复用最老的
        那个死会话，新连接被判定为「已有会话」后僵尸永远清不掉，控制台里
        同一台机器越堆越多。
        """
        with self._lock:
            best = None
            for s in self._sessions.values():
                if s.build_id != build_id:
                    continue
                if best is None or s.last_seen > best.last_seen:
                    best = s
            return best

    def remove(self, sid, reason="disconnect"):
        with self._lock:
            s = self._sessions.pop(sid, None)
        if s:
            s.alive = False
            self.publish("session_lost", {"id": sid, "reason": reason})
        return s

    def all(self):
        """全部会话，在线的排前面，同状态内按最后活跃时间倒序。

        不能直接返回 dict.values()。加了会话恢复之后，DB 里上次运行的
        记录会在启动时装进内存，插入顺序比新上线的载荷更早——直接按
        插入顺序返回的话，控制台顶部是一堆离线的历史会话，真正在线的
        那台要往下翻才看得见。API 的 sessions[0] 也会取到死会话。

        排序规则：alive 优先，其次 last_seen 新的在前。控制台和 API
        都按这个顺序渲染，操作员打开就能看到当前活着的机器。
        """
        with self._lock:
            items = list(self._sessions.values())
        items.sort(key=lambda s: (not s.alive, -(s.last_seen or 0)))
        return items

    def children_of(self, sid):
        return [s for s in self.all() if s.parent_id == sid]

    def touch(self, sid):
        s = self.get(sid)
        if s:
            s.last_seen = time.time() * 1000
            s.alive = True
        return s

    # ------------------------------------------------------------ pubsub --
    def subscribe(self, fn):
        self._subs.append(fn)

    def publish(self, kind, data):
        for fn in list(self._subs):
            try:
                fn(kind, data)
            except Exception:
                pass

    def sweep(self, timeout=180, tcp_timeout=None):
        """清理超时会话，返回被清掉的 sid 列表。

        阈值按会话自己的 sleep 周期自适应，不用固定值，beacon 模式默认
        sleep=90、jitter=40%，单次轮询最长可达 126 秒；用固定 180 秒去卡，
        丢一个包就误杀，操作员会看到会话「随机掉线」。

        HTTP/DNS 是拉模式，没有「连接断开」事件可监听，只能靠 last_seen。

        TCP 也必须扫，早期实现只扫轮询型传输，理由是「长连接断了会走
        finally 注销」。那个假设是错的：目标机休眠 / 换网卡 / NAT 表项过期
        留下的是半开连接，对端已经不在了但本端 socket 仍是 ESTABLISHED，
        asyncio 的 read() 一直挂着不返回，finally 永远不执行。内核要等 TCP
        keepalive 超时（Windows 默认 2 小时）才报错，这期间控制台里那条
        会话一直是绿灯，操作员对着死会话反复下发命令全部超时。
        """
        now = time.time() * 1000
        stale, purge = [], []
        for s in self.all():
            # 每次心跳最长间隔 ≈ sleep * (1 + jitter%)，留 3 倍余量
            period = max(1, int(s.sleep or 5)) * (1.0 + max(0, int(s.jitter or 0)) / 100.0)
            base = max(timeout, period * 3)
            if s.transport in ("http", "https", "dns"):
                limit = base
            else:
                # TCP 长连接：给一个足够宽的静默容忍窗口。
                #
                # 180 秒的紧窗口在真实环境里是错的：笔记本合盖休眠、NAT 表项
                # 老化、载荷侧后台动作把主循环卡住几分钟，都会出现 socket
                # 仍是 ESTABLISHED 但对端几分钟不发一个字节。这种静默绝大多数
                # 可自愈，紧窗口会直接判死并主动 close。
                limit = max(base, period * 6, TCP_QUIET_FLOOR, tcp_timeout or 0)
            silent = now - s.last_seen
            if s.alive:
                if silent > limit * 1000:
                    stale.append(s.id)
            else:
                # 已经判过静默的会话不立刻销毁，而是保留 KEEP_DEAD 秒：
                # 载荷在保留期内重连时 listeners 会按 build_id 复用同一条
                # 会话（id 不变、控制台不闪、历史任务不丢），过期才真清。
                if silent > max(limit, KEEP_DEAD) * 1000:
                    purge.append(s.id)

        for sid in stale:
            s = self.get(sid)
            if s is None:
                continue
            s.alive = False
            # 半开连接的 socket 必须主动关掉，否则 asyncio 那个 read() 任务
            # 会一直挂着占一个 fd，反复掉线重连后 fd 耗尽（EMFILE）。
            # 注意：这里只关 socket，不删会话，删会话会把「可自愈的静默」
            # 变成「必须重新上线的掉线」。
            #
            # 关闭后立刻把 conn 置空：listeners 的 finally 靠
            # `sess.conn is my_conn` 判断「这条连接是否还归我管」，
            # 不置空的话那条 finally 会认为仍是自己，再发一次
            # session_lost，控制台就会把同一台机器记成两次掉线。
            if s.conn is not None:
                try:
                    s.conn.close()
                except Exception:
                    pass
                s.conn = None
            self.publish("session_lost", {"id": sid, "reason": "timeout"})

        for sid in purge:
            # 保留期也过了：直接从注册表摘掉，不再发 session_lost
            # （它在转入静默那一轮已经发过了，重复广播只会让控制台
            # 把同一台机器记成两次掉线）。
            with self._lock:
                s = self._sessions.pop(sid, None)
            if s is not None:
                s.alive = False
                if s.conn is not None:
                    try:
                        s.conn.close()
                    except Exception:
                        pass

        return stale
