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
        # 植入体自报的会话名。
        #
        # HTTP / DNS 的会话 id 是 session_id_for(build_id) 确定性派生的，
        # 植入体在请求头 / 查询名里带的就是它。同一份 payload 投到两台机器时
        # 两台算出的名字一模一样，光靠 id 无法区分，必须再拌上来源 IP
        # （见 Registry.by_alias）。TCP 用不上这个字段，留空。
        self.alias = ""
        # 主机指纹（16 字节 hex），由植入体在握手 HELLO 里上报。
        #
        # 这一列存在的唯一理由是「同一个 NAT 出口后面的两台机器」。IP 相同、
        # build_id 相同、hostname 要等 REGISTER 才报——握手阶段服务端手里
        # 什么都没有，只能把两条连接并成一条，然后两台机器来回抢通道。
        # host_uid 由 MachineGuid + 用户 SID 派生，同机稳定、跨机不同，
        # 是握手阶段唯一能拿到的区分依据。
        #
        # 老载荷（v2 协议）不上报，这里留空串，所有判断自动退回按 IP 分。
        self.host_uid = ""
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
        self.next_beat_s = 0.0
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

    def caps(self):
        from .meta import parse_caps
        return parse_caps((self.meta or {}).get("caps"))

    def has_cap(self, name):
        return name in self.caps()

    def info(self):
        return {
            "id": self.id, "build_id": self.build_id, "hostname": self.hostname,
            "username": self.username, "os": self.os, "arch": self.arch,
            "pid": self.pid, "ip": self.ip, "transport": self.transport,
            "parent_id": self.parent_id, "alias": self.alias,
            "host_uid": self.host_uid,
 "first_seen": self.first_seen,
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
            old = self._sessions.get(sess.id)
            if old is not None and old is not sess:
                for c in (getattr(old, "conn", None), getattr(old, "pending_conn", None)):
                    if c is not None:
                        try:
                            c.close()
                        except Exception:
                            pass
                old.conn = None
                old.pending_conn = None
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

    def by_build(self, build_id, ip=None, host_uid=None):
        """按 build_id 找会话，同 build 有多条时按 host_uid → IP → 最新 逐级收窄。

        为什么不能返回第一条，同一个 payload 反复重连（网络抖动、目标机
        休眠唤醒）时，早期版本会为每次重连新建 Session，旧的就变成僵尸。
        一旦存在多条同 build_id 的记录，返回「第一条」等于永远复用最老的
        那个死会话，新连接被判定为「已有会话」后僵尸永远清不掉，控制台里
        同一台机器越堆越多。

        为什么还要看 IP：同一份 payload 投到两台机器之后，表里会有两条
        build_id 完全相同的记录。只按 last_seen 取最新的话，先上线那台
        重连时会命中另一台的会话，随后的 REGISTER 身份比对判成「不同机器」，
        又给它开第三条会话，控制台里同一台机器越堆越多。IP 是握手阶段唯一
        能提前拿到的区分依据，先按它把最常见的重连场景锁回原会话。

        host_uid 优先于 IP，且不因为「IP 对不上」就放弃匹配：目标机换网
        （WiFi 切 4G、笔记本从公司带回家里）时 IP 天天变，host_uid 不变，
        这时按 IP 找必然落空，只能靠 host_uid 认回自己。反过来，IP 相同
        而 host_uid 不同说明是同 NAT 后面的另一台机器，必须另开一条。

        传进来的 host_uid 为空（v2 老载荷）时整个 host_uid 环节跳过，
        行为与加这个参数之前完全一致。
        """
        with self._lock:
            cands = [s for s in self._sessions.values() if s.build_id == build_id]
        if not cands:
            return None
        if host_uid:
            same_host = [s for s in cands if s.host_uid == host_uid]
            if same_host:
                return max(same_host, key=lambda s: s.last_seen or 0)
            # 表里有 host_uid 却都对不上 → 这台是新机器。
            # 不能退回去按 IP 猜：同 NAT 下 IP 一定撞，猜中的是别人。
            # 但表里可能全是没报 host_uid 的老记录（服务刚重启、记录从
            # DB 装回来的那一瞬间），那种情况下没有可比性，继续往下走。
            if any(s.host_uid for s in cands):
                return None
        if ip:
            same = [s for s in cands if s.ip == ip]
            if same:
                cands = same
        return max(cands, key=lambda s: s.last_seen or 0)

    def by_host(self, host_uid, ip=None, build_id=None):
        """按 host_uid 找会话，可选再用 build_id / IP 收窄。

        HTTP / DNS 的握手是独立请求，by_alias 只能拿「名字 + IP」区分，
        而同一个 NAT 后面两台机器这两样都撞。host_uid 是握手 body 里
        唯一不撞的东西，所以建会话之前先按它找一遍。

        build_id 必须一起校验，不能省。同一台机器先后跑过两个不同 build
        （换了载荷、改了配置重新打包）时，host_uid 完全相同而 build_id
        不同——只按 host_uid 匹配会把新载荷的握手挂到旧 build 的会话上：
        旧会话的 alias 是旧 build 派生的名字，新载荷按新名字查询永远
        匹配不上，表现是「握手成功、上线成功，之后每一条命令都超时」，
        而面板上那台机器看着还是绿的。

        表里没有 host_uid 列的历史记录（v2 载荷留下的）不参与匹配，
        直接返回 None 让调用方退回 by_alias，老载荷行为不变。
        """
        if not host_uid:
            return None
        with self._lock:
            hits = [s for s in self._sessions.values() if s.host_uid == host_uid]
        if build_id:
            hits = [s for s in hits if s.build_id == build_id]
        if not hits:
            return None
        if ip:
            same = [s for s in hits if s.ip == ip]
            if same:
                hits = same
        hits.sort(key=lambda s: (not s.alive, -(s.last_seen or 0)))
        return hits[0]

    def by_alias(self, alias, ip):
        """按「植入体自报的会话名 + 来源 IP」找会话，找不到返回 None。

        HTTP / DNS 的会话名是 session_id_for(build_id)，两台跑同一份 payload
        的机器算出来完全一样。只按名字找（等于早期的 registry.get(sid)），
        后一台握手时会把前一台的 pending 通道和 ip 覆盖掉，前一台此后每次
        轮询都解密失败，控制台里只剩后一台——正是「Win11 跑完看不到会话」
        那类现象的另一种形态。

        把来源 IP 拌进键里，两台机器各自落在自己的会话上。
        已知局限：同一 NAT 出口后面的两台机器 IP 相同，仍会撞成一条。

        alias 为空时退回用 id 当别名：服务重启后从 DB 装回来的记录没有
        alias 字段，而 http/dns 会话当初就是用确定性 id 建的，id 本身
        就是植入体认识的那个名字。

        排序：活着的优先，其次 last_seen 新的。rekey 之后可能同时存在
        「换过 id 的活会话（alias 记着老名字）」和「同名死会话」，
        不能靠 dict 插入顺序随机挑一个。
        """
        with self._lock:
            hits = [s for s in self._sessions.values()
                    if s.ip == ip and (s.alias or s.id) == alias]
        if not hits:
            return None
        hits.sort(key=lambda s: (not s.alive, -(s.last_seen or 0)))
        return hits[0]

    def rekey(self, sess, reason=""):
        """给会话换一个新 id，旧 id 留在 DB 里当历史记录。

        为什么需要这个：会话键是 build_id（TCP）或 build_id 派生的 sid
        （HTTP/DNS），同一份载荷投到两台机器上时两边算出的键完全相同。
        没有它，后上线那台会把先上线那台的身份字段覆盖掉，控制台里
        只剩一台——这就是「Win11 上跑了两遍，回来一个会话都没有」的成因。

        只改 id、不换对象：调用方（listeners 的连接循环）手里握的是同一个
        Session 实例，换成新对象会让那条循环继续往旧对象上写帧。

        旧 id 不留在内存里。DB 里那行本来就是这台机器上一次的身份记录，
        mark_dead 之后它就是一条正常的历史会话；内存里留着只会让控制台
        多一条和当前连接无关的死记录。重启后 _restore_sessions 会把它读回来。

        http/dns 的新 id 用 session_id_for_ip 确定性派生而不是随机串：
        植入体手里只有编译期算出的那个名字，重启后内存里的 alias 映射没了，
        服务端必须能凭 build_id + IP 重新算出「第二台机器该叫什么」，
        否则那台机器每次重连都会被当成新机器，控制台里越堆越多。
        """
        old = sess.id
        new = ""
        client_name = ""
        if sess.transport in ("http", "https", "dns") and sess.build_id and sess.ip:
            from ..common.protocol import (session_id_for, session_id_for_host,
                                           session_id_for_ip)
            try:
                bid = bytes.fromhex(sess.build_id)
                # 植入体认识的会话名：v3 带 host_uid 时是 sid3，v2 是 base。
                client_name = session_id_for(bid)
                # 有 host_uid 就用它派生。同一个 NAT 后面的两台机器 IP 相同，
                # session_id_for_ip 会算出同一个名字，第二条会话建不出来。
                if sess.host_uid:
                    client_name = session_id_for_host(bid, bytes.fromhex(sess.host_uid))
                    new = client_name
                else:
                    new = session_id_for_ip(bid, sess.ip)
            except ValueError:
                new = ""
                client_name = ""
            if new == old:
                new = ""
        with self._lock:
            if not new or new in self._sessions:
                new = uuid.uuid4().hex[:16]
                while new in self._sessions:
                    new = uuid.uuid4().hex[:16]
            self._sessions.pop(old, None)
            # 植入体认的名字记进 alias，后续按老名字投递时 by_alias 才能认回来。
            # 必须每次 rekey 都覆盖：v3 会话创建时 alias 已经是 sid3，只在为空
            # 时写的话，rekey 后仍记着旧名，下一轮轮询就对不上号了。
            if sess.transport in ("http", "https", "dns"):
                sess.alias = client_name or old
            sess.id = new
            self._sessions[new] = sess
        self.publish("session_update", sess.info())
        return sess

    def migrate_parent(self, old_id, new_id):
        """rekey：relay 子会话的 parent_id 跟着父会话新 id 迁移。"""
        with self._lock:
            for s in self._sessions.values():
                if s.parent_id == old_id:
                    s.parent_id = new_id

    def remove(self, sid, reason="disconnect"):
        with self._lock:
            s = self._sessions.pop(sid, None)
        if s:
            s.alive = False
            for c in (s.conn, s.pending_conn):
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
            s.conn = None
            s.pending_conn = None
            s.pending_channel = None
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
            nb = float(getattr(s, "next_beat_s", 0) or 0)
            if nb >= 1:
                limit = max(limit, max(180.0, 3.0 * nb + 60.0))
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
