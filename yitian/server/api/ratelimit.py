# -*- coding: utf-8 -*-
"""管理面登录限速与真实客户端 IP 解析（可信反代才采信转发头）。"""
import ipaddress
import threading
import time


class LoginRateLimitMixin:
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
