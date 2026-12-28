# -*- coding: utf-8 -*-
"""多 C2 端点调度（F2）：按优先级选端点，失败指数冷却，全部冷却时给出最小等待。"""
import time

from .runtime import cfg_int

CAP_SECONDS = 300.0
BASE_BACKOFF = 2.0


class EndpointPool:
    def __init__(self, endpoints, clock=None):
        self.clock = clock or time.time
        eps = [dict(e) for e in (endpoints or []) if isinstance(e, dict)]
        self.eps = [{"cfg": e, "fail": 0, "until": 0.0, "healthy": False, "idx": i}
                    for i, e in enumerate(eps)]
        self.current = None

    def select(self):
        now = self.clock()
        for slot in self.eps:
            if slot["healthy"] and slot["until"] <= now:
                self.current = slot
                return slot
        ready = [s for s in self.eps if s["until"] <= now]
        if ready:
            self.current = ready[0]
            return self.current
        self.current = None
        return None

    def wait_seconds(self):
        if not self.eps:
            return 30.0
        now = self.clock()
        return max(1.0, min(s["until"] for s in self.eps) - now)

    def success(self, slot):
        if slot is None:
            return
        slot["healthy"] = True
        slot["fail"] = 0
        slot["until"] = 0.0

    def failure(self, slot):
        if slot is None:
            return
        slot["healthy"] = False
        slot["fail"] += 1
        cd = min(CAP_SECONDS, BASE_BACKOFF * (2 ** (slot["fail"] - 1)))
        slot["until"] = self.clock() + cd
        return cd

    def update(self, endpoints):
        eps = [dict(e) for e in (endpoints or []) if isinstance(e, dict)]
        old = {self._key(s["cfg"]): s for s in self.eps}
        self.eps = []
        for i, e in enumerate(eps):
            prev = old.get(self._key(e))
            if prev is not None:
                prev["cfg"] = e
                prev["idx"] = i
                self.eps.append(prev)
            else:
                self.eps.append({"cfg": e, "fail": 0, "until": 0.0,
                                 "healthy": False, "idx": i})
        if self.current is not None:
            key = self._key(self.current["cfg"])
            self.current = next((s for s in self.eps if self._key(s["cfg"]) == key), None)

    @staticmethod
    def _key(ep):
        keys = ("host", "port", "transport", "mode", "uri_poll", "user_agent",
                "dns_domain", "resolver", "resolver_port")
        return tuple(str(ep.get(k, "")) for k in keys)

    def cfg_for(self, slot):
        ep = slot["cfg"] if slot else {}
        keys = ("host", "port", "transport", "mode", "uri_poll", "user_agent",
                "dns_domain", "resolver", "resolver_port")
        return {k: ep[k] for k in keys if k in ep}
