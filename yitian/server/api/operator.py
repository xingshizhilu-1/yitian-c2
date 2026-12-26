# -*- coding: utf-8 -*-
"""OperatorAPI：控制台/API 服务生命周期、HTTP Handler、鉴权分发、WS 广播。

方法来自原 api.py 的 OperatorAPI；票据、限速、各领域路由已拆到同包其他模块，
通过 Mixin 组合回本类。对外仍是同一个 OperatorAPI。
"""
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import struct
import threading
import time
import urllib.parse
import zipfile

from ...common import codec
from ...common.protocol import MSG_STREAM, envelope, now_ms
from http.server import BaseHTTPRequestHandler

from .. import logs as yj_logs
from ..errors import classify_error
from .access import AccessLogMixin
from .common import BodyError, SERVER_DIR, _ct_eq, _jsonable
from .httpd import _ExclusiveHTTPServer
from .ratelimit import LoginRateLimitMixin
from .router import RouterMixin
from .shares import ShareMixin
from .websocket import WsReader, ws_accept_key, ws_encode


class OperatorAPI(AccessLogMixin, ShareMixin, LoginRateLimitMixin, RouterMixin):
    def __init__(self, server):
        self.server = server
        self.cfg = server.cfg
        self.token = os.environ.get("YITIAN_API_TOKEN") or self.cfg.api_token
        # 1.0.5：CORS 白名单 + 管理面请求体上限（默认 32MB）。
        raw_cors = self.cfg.get("cors_origins") or ""
        if isinstance(raw_cors, str):
            self.cors_origins = [x.strip() for x in raw_cors.split(",") if x.strip()]
        elif isinstance(raw_cors, (list, tuple)):
            self.cors_origins = [str(x).strip() for x in raw_cors if str(x).strip()]
        else:
            self.cors_origins = []
        try:
            mb = int(self.cfg.get("max_body_mb") or 32)
        except Exception:
            mb = 32
        self.max_body_mb = max(1, min(256, mb))
        self.max_body_bytes = self.max_body_mb * 1024 * 1024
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

            # 请求体上限由配置 `max_body_mb`（默认 32MB）决定；超过直接 413
            # 并且不读 body。单文件上传若确需更大，在 server.json 调大该值。
            _MAX_BODY = api.max_body_bytes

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
                if getattr(self, "_trace_id", None):
                    self.send_header("X-Trace-Id", self._trace_id)
                BaseHTTPRequestHandler.end_headers(self)

            # ---------------------------------------------------- 工具 --
            def _cors_headers(self):
                """CORS 白名单（1.0.5 收紧）。

                默认只允许同源/同站调用（不下发任何 Access-Control-Allow-*）。
                外部图形化分控跨域访问时，在 server.json 配 `cors_origins`
                （逗号分隔，如 "https://gui.example,http://127.0.0.1:8081"），
                或设为 "*" 显式放开（不推荐，仅本地开发用）。
                鉴权仍是 Authorization: Bearer（无 Cookie），预检在 dispatch
                鉴权之前放行。
                """
                origin = (self.headers.get("Origin") or "").strip()
                allow = ""
                if origin:
                    if "*" in api.cors_origins:
                        allow = "*"
                    elif origin in api.cors_origins:
                        allow = origin
                    self.send_header("Vary", "Origin")
                if not allow:
                    return
                self.send_header("Access-Control-Allow-Origin", allow)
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
                self._last_status = code
                # 错误响应保留旧字段 error，新增稳定 error_code 与 trace_id。
                if isinstance(body, dict) and code >= 400 and "error" in body:
                    body = dict(body)
                    body.setdefault("error_code", classify_error(code, body.get("error")))
                    body.setdefault("trace_id", getattr(self, "_trace_id", "") or "-")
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
                self._last_status = 200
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
                        self._last_status = 416
                        self.send_response(416)
                        self.send_header("Content-Range", "bytes */%d" % total)
                        self.send_header("Content-Length", "0")
                        self._cors_headers()
                        self.end_headers()
                        return False

                length = end - start + 1 if total > 0 else 0
                self._last_status = 206 if partial else 200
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
                    self._audit_body = {}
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
                    data = json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    raise BodyError(400, "JSON 解析失败: %s" % exc)
                if isinstance(data, dict):
                    self._audit_body = data
                return data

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

    def _dispatch(self, h, method):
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
            yj_logs.get_logger("yitian.api").error(
                "router internal error: %s: %s" % (type(exc).__name__, exc),
                extra={"event_type": "http.error", "trace_id": getattr(h, "_trace_id", "")})
            return h._send(500, {"error": "%s: %s" % (type(exc).__name__, exc)})

    # ------------------------------------------------------------ 控制台 --
    def _console(self, h):
        p = os.path.join(SERVER_DIR, "console.html")
        if not os.path.exists(p):
            return h._send(404, {"error": "console.html 缺失"})
        with open(p, "rb") as fh:
            body = fh.read()
        h._last_status = 200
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

        h._last_status = 101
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
