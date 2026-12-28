# -*- coding: utf-8 -*-
"""路由分发：表驱动（1.1.2 改），predicate 与领域 handler 一一对应。

先匹配 ops（热配置等会话子路由），再按原顺序匹配 core/tasks/builds/files/env/v2；
未命中一律 KeyError -> dispatch 回 404，语义与拆分前一致。
"""
from .routes_core import CoreRoutesMixin
from .routes_tasks import TaskRoutesMixin
from .routes_builds import BuildRoutesMixin
from .routes_files import FileRoutesMixin
from .routes_files_upload import FileUploadMixin
from .routes_env import EnvRoutesMixin
from .routes_v2 import V2RoutesMixin
from .routes_ops import OpsRoutesMixin
from .routes_bootstrap import BootstrapRoutesMixin
from .routes_term import TermRoutesMixin
from .routes_xfer import XferRoutesMixin
from .routes_update import UpdateRoutesMixin
from .routes_desk import DeskRoutesMixin


def _p_ops(method, path):
    if path == "/api/topology":
        return True
    if not path.startswith("/api/sessions/"):
        return False
    parts = path.split("/")
    return len(parts) == 5 and parts[4] in ("config", "wake", "profile", "relay_candidates")


def _p_core(method, path):
    return (path in ("/api/ping", "/api/sessions", "/api/packs", "/api/pivot")
            or path.startswith("/api/sessions/")
            or (path == "/api/pivot/test" and method == "POST"))


def _p_tasks(method, path):
    return (path in ("/api/tasks", "/api/events")
            or (path in ("/api/extend", "/api/task") and method == "POST")
            or path.startswith("/api/task/"))


def _p_builds(method, path):
    return path == "/api/builds"


def _p_bootstrap(method, path):
    return path == "/api/bootstrap" or path.startswith("/api/bootstrap/")


def _p_term(method, path):
    return path == "/api/term" or path.startswith("/api/term/")


def _p_xfer(method, path):
    return path == "/api/xfer" or path.startswith("/api/xfer/")


def _p_update(method, path):
    return path == "/api/update" or path.startswith("/api/update/")


def _p_desk(method, path):
    return path == "/api/desk/open" or path.startswith("/api/desk/")


def _p_files(method, path):
    if (path in ("/api/loot", "/api/payloads")
            or path.startswith("/api/loot/")
            or path.startswith("/api/payloads/")
            or path.startswith("/api/bait/")):
        return True
    if path in ("/api/bait", "/api/deliver/kinds") and method == "GET":
        return True
    return (method == "POST" and path in (
        "/api/deliver", "/api/upload", "/api/share", "/api/ls",
        "/api/pull", "/api/push", "/api/grab", "/api/collect"))


def _p_env(method, path):
    return path in ("/api/stats", "/api/env")


def _p_v2(method, path):
    if path in ("/api/v2", "/api/v2/", "/api/v2/state", "/api/v2/sessions",
                "/api/v2/commands", "/api/v2/tasks", "/api/v2/builds", "/api/v2/stats"):
        return True
    if path.startswith("/api/v2/sessions/") or path.startswith("/api/v2/tasks/"):
        return True
    return path == "/api/v2/task" and method == "POST"


class RouterMixin(CoreRoutesMixin, TaskRoutesMixin, BuildRoutesMixin,
                  FileRoutesMixin, FileUploadMixin, EnvRoutesMixin, V2RoutesMixin, OpsRoutesMixin,
                  BootstrapRoutesMixin, TermRoutesMixin, XferRoutesMixin,
                  UpdateRoutesMixin, DeskRoutesMixin):
    _ROUTE_TABLE = (
        (_p_ops, "_route_ops"),
        (_p_core, "_route_core"),
        (_p_tasks, "_route_tasks"),
        (_p_bootstrap, "_route_bootstrap"),
        (_p_term, "_route_term"),
        (_p_xfer, "_route_xfer"),
        (_p_update, "_route_update"),
        (_p_desk, "_route_desk"),
        (_p_builds, "_route_builds"),
        (_p_files, "_route_files"),
        (_p_env, "_route_env"),
        (_p_v2, "_route_v2"),
    )

    def _route(self, h, method, path, qs):
        for pred, handler in self._ROUTE_TABLE:
            if pred(method, path):
                return getattr(self, handler)(h, method, path, qs)
        raise KeyError("未知接口: %s" % path)
