# -*- coding: utf-8 -*-
"""路由分发：把请求按路径分给各领域路由组（实现见 routes_*.py）。

分发条件与原 api.py 里 _route 的 if 链一一对应：路径（和方法）命中哪个
组，就交给该组的切片函数；切片内部仍是原来的 if 块，未命中任何组一律
KeyError -> dispatch 回 404，语义与拆分前一致。
"""
from .routes_core import CoreRoutesMixin
from .routes_tasks import TaskRoutesMixin
from .routes_builds import BuildRoutesMixin
from .routes_files import FileRoutesMixin
from .routes_env import EnvRoutesMixin
from .routes_v2 import V2RoutesMixin


class RouterMixin(CoreRoutesMixin, TaskRoutesMixin, BuildRoutesMixin,
                  FileRoutesMixin, EnvRoutesMixin, V2RoutesMixin):
    def _route(self, h, method, path, qs):
        if (path in ("/api/ping", "/api/sessions", "/api/packs", "/api/pivot")
                or path.startswith("/api/sessions/")
                or (path == "/api/pivot/test" and method == "POST")):
            return self._route_core(h, method, path, qs)
        if (path in ("/api/tasks", "/api/events")
                or (path in ("/api/extend", "/api/task") and method == "POST")
                or path.startswith("/api/task/")):
            return self._route_tasks(h, method, path, qs)
        if path == "/api/builds":
            return self._route_builds(h, method, path, qs)
        if (path in ("/api/loot", "/api/payloads")
                or path.startswith("/api/loot/")
                or path.startswith("/api/payloads/")
                or path.startswith("/api/bait/")
                or (path in ("/api/bait", "/api/deliver/kinds") and method == "GET")
                or (path in ("/api/deliver", "/api/upload", "/api/share", "/api/ls",
                             "/api/pull", "/api/push", "/api/grab", "/api/collect")
                    and method == "POST")):
            return self._route_files(h, method, path, qs)
        if path in ("/api/stats", "/api/env"):
            return self._route_env(h, method, path, qs)
        if (path in ("/api/v2", "/api/v2/", "/api/v2/state", "/api/v2/sessions",
                     "/api/v2/commands", "/api/v2/tasks", "/api/v2/builds", "/api/v2/stats")
                or path.startswith("/api/v2/sessions/")
                or path.startswith("/api/v2/tasks/")
                or (path == "/api/v2/task" and method == "POST")):
            return self._route_v2(h, method, path, qs)
        raise KeyError("未知接口: %s" % path)
