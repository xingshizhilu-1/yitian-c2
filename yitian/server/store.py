"""SQLite 持久化：构建记录、会话、任务、事件、loot 索引。

为什么用 SQLite 而不是纯内存：
    * 服务端重启后会话元数据、任务输出不丢（对标 Mythic 的 Postgres 但零运维）
    * WAL 模式 + 单写线程，读多写少场景下足够
    * 不使用 ORM，避免引入依赖
"""

import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS builds (
    id          TEXT PRIMARY KEY,
    name        TEXT,
    transport   TEXT,
    mode        TEXT,
    created     INTEGER,
    meta        TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    build_id    TEXT,
    hostname    TEXT,
    username    TEXT,
    os          TEXT,
    arch        TEXT,
    pid         INTEGER,
    ip          TEXT,
    transport   TEXT,
    parent_id   TEXT,
    first_seen  INTEGER,
    last_seen   INTEGER,
    sleep       INTEGER,
    jitter      INTEGER,
    alive       INTEGER,
    note        TEXT,
    host_uid    TEXT,
    meta        TEXT
);
CREATE TABLE IF NOT EXISTS tasks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT,
    cmd         TEXT,
    args        TEXT,
    status      INTEGER,
    created     INTEGER,
    sent        INTEGER,
    done        INTEGER,
    output      BLOB
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER,
    level       TEXT,
    session_id  TEXT,
    message     TEXT
);
CREATE TABLE IF NOT EXISTS bootstrap_tokens (
    token       TEXT PRIMARY KEY,
    spec        TEXT NOT NULL,
    lang        TEXT,
    name        TEXT,
    created     INTEGER,
    exp         INTEGER,
    left        INTEGER,
    in_flight   INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tasks_sess ON tasks(session_id, status);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
"""


class Store:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._local = threading.local()
        self._lock = threading.Lock()
        # 线程到连接的登记表。threading.local() 的连接随线程存活，而 API 是
        # 每个 HTTP 连接一个线程，线程结束后没人关连接。控制台反复刷新会让
        # fd 持续泄漏，几百次之后 sqlite3.connect 报 unable to open database。
        self._conns = {}
        self._conns_lock = threading.Lock()
        with self._conn() as c:
            c.executescript(SCHEMA)
            self._migrate(c)
            # F11 长期化迁移：历史限时/限次 bootstrap 一行命令也统一转为
            # 永不过期(exp=0)且不限次数(left=-1)，旧链接无需重新生成。
            try:
                c.execute("UPDATE bootstrap_tokens SET exp=0, left=-1 "
                          "WHERE exp!=0 OR left!=-1")
                c.execute("UPDATE bootstrap_tokens SET in_flight=0")
            except sqlite3.Error:
                pass

    # 旧库补列。
    #
    # CREATE TABLE IF NOT EXISTS 对已存在的表什么都不做，所以给 sessions
    # 加 host_uid 之后，所有已经在跑的服务端（库文件早就在了）都不会长出
    # 这一列，随后每一条带 host_uid 的 UPDATE 都会抛 OperationalError。
    # 症状是「升级后所有会话都上不了线」，而日志里只有一句 no such column。
    #
    # 用 PRAGMA 先读现有列再按需 ALTER，而不是 try/except 吞异常：
    # 吞异常会把「磁盘只读」「库被别的进程锁住」这类真问题一起吃掉。
    def _migrate(self, c):
        want = {
            "sessions": [("host_uid", "TEXT")],
        }
        for table, cols in want.items():
            try:
                have = {r[1] for r in c.execute("PRAGMA table_info(%s)" % table)}
            except sqlite3.Error:
                continue
            for name, decl in cols:
                if name in have:
                    continue
                try:
                    c.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, decl))
                except sqlite3.Error:
                    # 多进程同时启动时的竞态：另一个进程刚好补上了这一列。
                    # 只有 duplicate column 会走到这里，别的错误在上面
                    # PRAGMA 阶段就已经暴露了。
                    pass
        try:
            c.execute("CREATE INDEX IF NOT EXISTS idx_sess_host "
                      "ON sessions(build_id, host_uid)")
        except sqlite3.Error:
            pass

    def _prune(self):
        """关闭已退出线程遗留的连接。"""
        live = set()
        for t in threading.enumerate():
            try:
                live.add(t.ident)
            except Exception:
                pass
        with self._conns_lock:
            dead = [k for k in self._conns if k not in live]
            for k in dead:
                c = self._conns.pop(k, None)
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass

    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            # 解释器退出 / 显式 close 后连接会失效，探测一次并按需重开，
            # 避免后台线程在 shutdown 阶段抛 ProgrammingError。
            try:
                conn.execute("SELECT 1")
                return conn
            except (sqlite3.ProgrammingError, sqlite3.OperationalError):
                self._local.conn = None
        conn = sqlite3.connect(self.path, timeout=15, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        self._local.conn = conn
        with self._conns_lock:
            self._conns[threading.get_ident()] = conn
            over = len(self._conns) > 24
        if over:
            self._prune()
        return conn

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    # ------------------------------------------------------------- builds --
    def add_build(self, build_id, name, transport, mode, meta):
        with self._lock:
            c = self._conn()
            c.execute("INSERT OR REPLACE INTO builds VALUES (?,?,?,?,?,?)",
                      (build_id, name, transport, mode, int(time.time()),
                       json.dumps(meta, ensure_ascii=False)))
            c.commit()

    def get_build(self, build_id):
        r = self._conn().execute("SELECT * FROM builds WHERE id=?", (build_id,)).fetchone()
        return dict(r) if r else None

    def list_builds(self):
        return [dict(r) for r in self._conn().execute(
            "SELECT * FROM builds ORDER BY created DESC").fetchall()]

    # --------------------------------------------------- bootstrap tokens --
    def bootstrap_add(self, token, spec_json, lang, name, created, exp, left):
        with self._lock:
            c = self._conn()
            c.execute("INSERT INTO bootstrap_tokens "
                      "(token,spec,lang,name,created,exp,left,in_flight) "
                      "VALUES (?,?,?,?,?,?,?,0)",
                      (token, spec_json, lang, name, created, exp, left))
            c.commit()

    def bootstrap_list(self):
        return [dict(r) for r in self._conn().execute(
            "SELECT token,spec,lang,name,created,exp,left,in_flight "
            "FROM bootstrap_tokens ORDER BY created DESC").fetchall()]

    def bootstrap_get(self, token):
        r = self._conn().execute(
            "SELECT token,spec,lang,name,created,exp,left,in_flight "
            "FROM bootstrap_tokens WHERE token=?", (token,)).fetchone()
        return dict(r) if r else None

    def bootstrap_claim(self, token, now):
        """原子占用一次：返回 (状态, 行)。

        状态: ok / missing / gone（过期或用尽）/ busy（另有请求在构建）。
        占用时先暂扣 left，失败由 bootstrap_finish(False) 回滚。
        """
        with self._lock:
            c = self._conn()
            r = c.execute(
                "SELECT token,spec,lang,name,created,exp,left,in_flight "
                "FROM bootstrap_tokens WHERE token=?", (token,)).fetchone()
            if not r:
                return "missing", None
            row = dict(r)
            if row["exp"] > 0 and row["exp"] <= now:
                return "gone", row
            if row["in_flight"]:
                return "busy", row
            if row["left"] < -1:
                return "gone", row
            if row["left"] == 0:
                return "gone", row
            if row["left"] < 0:
                cur = c.execute(
                    "UPDATE bootstrap_tokens SET in_flight=1 "
                    "WHERE token=? AND in_flight=0", (token,))
                c.commit()
                if cur.rowcount != 1:
                    return "busy", row
                row["in_flight"] = 1
                return "ok", row
            cur = c.execute(
                "UPDATE bootstrap_tokens SET in_flight=1, left=left-1 "
                "WHERE token=? AND in_flight=0 AND left>0 AND exp>?",
                (token, now))
            c.commit()
            if cur.rowcount != 1:
                return "busy", row
            row["left"] -= 1
            row["in_flight"] = 1
            return "ok", row

    def bootstrap_finish(self, token, success):
        """结束占用：成功保留已扣次数，失败回滚 left 并允许重试。"""
        with self._lock:
            c = self._conn()
            if success:
                c.execute("UPDATE bootstrap_tokens SET in_flight=0 WHERE token=?",
                          (token,))
            else:
                c.execute("UPDATE bootstrap_tokens SET in_flight=0, "
                          "left=CASE WHEN left<0 THEN left ELSE left+1 END "
                          "WHERE token=?", (token,))
            c.commit()

    def bootstrap_delete(self, token):
        """撤销未在构建中的 token；返回是否删到行。"""
        with self._lock:
            c = self._conn()
            cur = c.execute(
                "DELETE FROM bootstrap_tokens WHERE token=? AND in_flight=0",
                (token,))
            c.commit()
            return cur.rowcount > 0

    # ----------------------------------------------------------- sessions --
    def upsert_session(self, sid, **kw):
        with self._lock:
            c = self._conn()
            cur = c.execute("SELECT id FROM sessions WHERE id=?", (sid,)).fetchone()
            # 时间戳统一用毫秒，与 registry.Session.last_seen 同单位。
            #
            # 单位必须是毫秒。registry 里全是 time.time()*1000，早期这里写
            # int(time.time()) 秒，同一个 last_seen 字段混用两种单位，DB 里的
            # 1795384284 被前端按毫秒解析成 1970-01-21。
            now = int(time.time() * 1000)
            if cur:
                # last_seen 必须跟着每次更新一起写。
                #
                # 早期 UPDATE 分支只写调用方显式传进来的 kw，而 _on_register
                # 传的是 build_id / hostname / alive 这些身份字段，不含
                # last_seen。结果 DB 里 first_seen == last_seen，永远停在
                # 第一次上线那一刻。_restore_sessions 又按 last_seen 过滤
                # 超过 KEEP_DEAD*2（1 小时）的记录，于是「跑了半天的主机」
                # 在服务重启后直接从控制台消失——记录还在，只是被当成
                # 半年前的垃圾跳过了。
                kw = dict(kw)
                kw["last_seen"] = now
                sets = ", ".join("%s=?" % k for k in kw)
                c.execute("UPDATE sessions SET %s WHERE id=?" % sets,
                          list(kw.values()) + [sid])
            else:
                kw.setdefault("first_seen", now)
                kw["last_seen"] = now
                kw.setdefault("alive", 1)
                cols = ["id"] + list(kw)
                c.execute("INSERT INTO sessions (%s) VALUES (%s)" %
                          (",".join(cols), ",".join("?" * len(cols))),
                          [sid] + list(kw.values()))
            c.commit()

    def touch_session(self, sid):
        with self._lock:
            c = self._conn()
            # 毫秒，与 upsert_session / registry.Session.last_seen 保持一致
            c.execute("UPDATE sessions SET last_seen=?, alive=1 WHERE id=?",
                      (int(time.time() * 1000), sid))
            c.commit()

    def mark_dead(self, sid):
        with self._lock:
            c = self._conn()
            c.execute("UPDATE sessions SET alive=0 WHERE id=?", (sid,))
            c.commit()

    def reset_alive(self):
        """把所有 alive=1 抹成 0，返回受影响行数。

        只应在服务启动时调用一次：进程刚起，内存 registry 是空的，DB 里
        残留的 alive=1 必然是上次异常退出留下的僵尸。植入体重连时
        _on_register 会重新写 alive=1，不会影响真实在线的机器。
        """
        with self._lock:
            c = self._conn()
            cur = c.execute("UPDATE sessions SET alive=0 WHERE alive=1")
            c.commit()
            return cur.rowcount or 0

    def get_session(self, sid):
        r = self._conn().execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
        return dict(r) if r else None

    def list_sessions(self):
        return [dict(r) for r in self._conn().execute(
            "SELECT * FROM sessions ORDER BY last_seen DESC").fetchall()]

    # -------------------------------------------------------------- tasks --
    def add_task(self, session_id, cmd, args) -> int:
        # 用二进制 codec 存参数：任务参数里可能含 bytes（上传文件内容），
        # JSON 无法表达，base64 又会膨胀 33%。
        from ..common import codec
        blob = codec.pack(args or {})
        with self._lock:
            c = self._conn()
            cur = c.execute(
                "INSERT INTO tasks (session_id,cmd,args,status,created) VALUES (?,?,?,?,?)",
                (session_id, cmd, blob, 0, int(time.time())))
            c.commit()
            return cur.lastrowid

    def pending_tasks(self, session_id):
        return [dict(r) for r in self._conn().execute(
            "SELECT * FROM tasks WHERE session_id=? AND status=0 ORDER BY id",
            (session_id,)).fetchall()]

    def mark_sent(self, tid):
        with self._lock:
            c = self._conn()
            c.execute("UPDATE tasks SET status=1, sent=? WHERE id=?",
                      (int(time.time()), tid))
            c.commit()

    def requeue_stale(self, session_id, older_than=180):
        """把「已下发但一直没回结果」的任务退回队列，返回退回条数。

        为什么需要这一步：status=1 表示「服务端已经把帧写进连接」，但
        「写进去」不等于「目标机执行了」。半开连接、载荷主循环卡死、
        目标机休眠都会让帧进了内核缓冲区却永远到不了对端，而任务此后
        既不会重发也不会超时，控制台里永久停在「已发送」。
        会话重连（REGISTER）时调用一次，把超过 older_than 秒仍无回音的
        任务退回 status=0，由 _take_tasks 一并补投。
        """
        cutoff = int(time.time()) - max(30, int(older_than))
        with self._lock:
            c = self._conn()
            cur = c.execute(
                "UPDATE tasks SET status=0, sent=NULL "
                "WHERE session_id=? AND status=1 AND (sent IS NULL OR sent<?)",
                (session_id, cutoff))
            c.commit()
            return cur.rowcount or 0

    def requeue_sent(self, session_id):
        with self._lock: c = self._conn(); cur = c.execute("UPDATE tasks SET status=0, sent=NULL WHERE session_id=? AND status=1", (session_id,)); c.commit(); return cur.rowcount or 0

    def migrate_session(self, old_id, new_id):
        with self._lock: c = self._conn(); c.execute("UPDATE tasks SET session_id=? WHERE session_id=?", (new_id, old_id)); c.commit()

    def append_output(self, tid, chunk: bytes):
        with self._lock:
            c = self._conn()
            # 必须用 x''（BLOB 字面量）而不是 ''（TEXT）。用 '' 时 SQLite 的
            # || 会把结果整体转成 TEXT，而命令输出常含 GBK 编码的中文路径
            # 字节，再读出来按 UTF-8 解码失败，抛 OperationalError。
            c.execute("UPDATE tasks SET output=COALESCE(output,x'')||? WHERE id=?",
                      (sqlite3.Binary(chunk), tid))
            c.commit()

    def finish_task(self, tid, status):
        with self._lock:
            c = self._conn()
            c.execute("UPDATE tasks SET status=?, done=? WHERE id=?",
                      (status, int(time.time()), tid))
            c.commit()

    # 历史脏数据（TEXT 类型存了非 UTF-8 字节）在 SELECT 时用
    # CAST(... AS BLOB) 强制走 bytes 通道，绕开 sqlite3 的 UTF-8 解码。
    _TASK_COLS = ("id, session_id, cmd, args, status, created, sent, done, "
                  "CAST(output AS BLOB) AS output")

    def get_task(self, tid):
        r = self._conn().execute(
            "SELECT %s FROM tasks WHERE id=?" % self._TASK_COLS, (tid,)).fetchone()
        return dict(r) if r else None

    def task_status(self, tid):
        """只取 status 列，不碰 output BLOB。

        给轮询场景用（transfer._wait_task / API 的任务进度查询）：
        走主键索引读一个整数，代价与任务输出大小无关。用 get_task 轮询
        大文件下载会让每次轮询都读一遍几十 MB 的 BLOB。
        任务不存在返回 None。
        """
        r = self._conn().execute(
            "SELECT status FROM tasks WHERE id=?", (tid,)).fetchone()
        return int(r[0]) if r is not None and r[0] is not None else None

    def task_owner(self, tid):
        r = self._conn().execute("SELECT session_id, status FROM tasks WHERE id=?", (tid,)).fetchone()
        return (r[0], int(r[1] or 0)) if r is not None else (None, None)

    def count_tasks(self, session_id=None):
        """只数行数，不读 output。

        /api/stats 每几秒被控制台拉一次，早期实现是
        len(list_tasks(limit=10000))，相当于每次刷新都把上万条任务的
        输出 BLOB 全部读进内存再丢掉。跑久了（截图、下载、grab 回传的
        输出都不小）内存和磁盘 IO 都会被打满，控制台越用越卡。
        COUNT(*) 走索引，代价可以忽略。
        """
        if session_id:
            r = self._conn().execute(
                "SELECT COUNT(*) FROM tasks WHERE session_id=?", (session_id,)).fetchone()
        else:
            r = self._conn().execute("SELECT COUNT(*) FROM tasks").fetchone()
        return int(r[0]) if r else 0

    def list_tasks(self, session_id=None, limit=200, with_output=False):
        """列出任务。默认**不读 output**。

        控制台的任务表每 3 秒轮询一次 /api/tasks，表格只用到
        id / cmd / session_id / status / created。早期实现把 output 一起
        SELECT 出来再 JSON 序列化给前端，200 条任务里只要有几条是
        截图或 grab 回传的，单次响应就是几十 MB，浏览器每 3 秒解析一遍，
        控制台越用越卡，服务器带宽也被白白吃掉。需要正文时用 get_task。
        """
        cols = self._TASK_COLS if with_output else (
            "id, session_id, cmd, status, created, sent, done")
        if session_id:
            rows = self._conn().execute(
                "SELECT %s FROM tasks WHERE session_id=? ORDER BY id DESC LIMIT ?"
                % cols, (session_id, limit)).fetchall()
        else:
            rows = self._conn().execute(
                "SELECT %s FROM tasks ORDER BY id DESC LIMIT ?"
                % cols, (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------- events --
    def log(self, level, session_id, message):
        with self._lock:
            c = self._conn()
            c.execute("INSERT INTO events (ts,level,session_id,message) VALUES (?,?,?,?)",
                      (int(time.time()), level, session_id or "", message))
            c.commit()

    def events_since(self, eid=0, limit=500):
        return [dict(r) for r in self._conn().execute(
            "SELECT * FROM events WHERE id>? ORDER BY id LIMIT ?", (eid, limit)).fetchall()]
