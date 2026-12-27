# -*- coding: utf-8 -*-
"""多 C2 端点规范化（F2）：BuildSpec / 热配置 / 载荷共用。"""
TRANSPORTS = ("tcp", "http", "https", "dns")
MODES = ("session", "beacon")


def _port(v, default=0):
    try:
        n = int(v)
        return n if 1 <= n <= 65535 else default
    except (TypeError, ValueError):
        return default


def normalize_endpoints(raw, defaults, strict=False):
    """返回按 priority 排序、enabled 的端点列表；无效/空时回退为按默认值合成单端点。"""
    base = {
        "transport": defaults.get("transport", "tcp"),
        "mode": defaults.get("mode", "session"),
        "host": defaults.get("host", "127.0.0.1"),
        "port": _port(defaults.get("port"), 8443),
        "uri_poll": defaults.get("uri_poll", "/api/v1/status"),
        "user_agent": defaults.get("user_agent", ""),
        "dns_domain": defaults.get("dns_domain", ""),
        "resolver": defaults.get("resolver", ""),
        "resolver_port": _port(defaults.get("resolver_port"), 0),
    }
    out = []
    items = raw if isinstance(raw, list) else []
    for i, item in enumerate(items[:16]):
        if not isinstance(item, dict):
            continue
        d = dict(base)
        d.update(item)
        t = str(d.get("transport", "tcp")).lower()
        m = str(d.get("mode", "session")).lower()
        host = str(d.get("host") or "").strip()
        port = _port(d.get("port"))
        if t not in TRANSPORTS or m not in MODES or not host or not port:
            continue
        if not bool(d.get("enabled", True)):
            continue
        ep = {
            "id": str(d.get("id") or "e%d" % (i + 1))[:32],
            "priority": int(d.get("priority", (i + 1) * 10) or 0),
            "transport": t, "mode": m, "host": host, "port": port,
            "uri_poll": str(d.get("uri_poll") or base["uri_poll"]),
            "user_agent": str(d.get("user_agent") or base["user_agent"]),
            "dns_domain": str(d.get("dns_domain") or base["dns_domain"]),
            "resolver": str(d.get("resolver") or base["resolver"]),
            "resolver_port": _port(d.get("resolver_port"), base["resolver_port"]),
            "enabled": True,
        }
        if not any(x["id"] == ep["id"] for x in out):
            out.append(ep)
    if not out and strict:
        raise ValueError("endpoints")
    if not out:
        out = [dict(base, id="e1", priority=10, enabled=True)]
    out.sort(key=lambda x: x["priority"])
    return out


def endpoint_summary(ep):
    if not ep:
        return {}
    return {"id": ep.get("id", ""), "transport": ep.get("transport", ""),
            "host": ep.get("host", ""), "port": ep.get("port", 0)}
