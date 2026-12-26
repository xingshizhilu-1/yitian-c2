# -*- coding: utf-8 -*-
"""F6 静态候选选父：把 mesh 候选父转为 EndpointPool 的 TCP 端点。"""
import socket


def _local_addrs():
    out = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in out and not ip.startswith("127."):
                out.append(ip)
    except Exception:
        pass
    return out[:8]


def relay_info(cfg):
    port = int(cfg.get("relay_port") or 0)
    mesh = cfg.get("mesh") if isinstance(cfg.get("mesh"), dict) else {}
    return {"port": port, "addrs": _local_addrs() if port else [], "load": 0,
            "max_children": int(mesh.get("max_children") or 16),
            "max_hops": int(mesh.get("max_hops") or 3), "can_relay": port > 0}


def _endpoint(cfg, c, idx):
    ep = {"id": "mesh-%d" % idx, "priority": 60 + idx, "transport": "tcp",
          "mode": "session", "host": c["host"], "port": int(c["port"]),
          "uri_poll": cfg.get("uri_poll", "/api/v1/status"),
          "user_agent": cfg.get("user_agent", ""), "dns_domain": "", "resolver": "",
          "resolver_port": 0}
    return ep


def augment_endpoints(cfg):
    eps = [dict(e) for e in (cfg.get("endpoints") or []) if isinstance(e, dict)]
    mesh = cfg.get("mesh") if isinstance(cfg.get("mesh"), dict) else {}
    mode = str(mesh.get("mode") or "off")
    if mode not in ("auto", "relay_only"):
        return eps
    own_port = int(cfg.get("relay_port") or 0)
    seen = set((e.get("host"), int(e.get("port") or 0)) for e in eps)
    cands = []
    for c in mesh.get("parent_candidates") or []:
        if not isinstance(c, dict):
            continue
        key = (str(c.get("host") or ""), int(c.get("port") or 0))
        if not key[0] or key[1] <= 0 or key in seen or key[1] == own_port:
            continue
        seen.add(key)
        cands.append(_endpoint(cfg, {"host": key[0], "port": key[1]}, len(cands)))
        if len(cands) >= 16:
            break
    if mode == "relay_only":
        return cands
    if mesh.get("prefer_relay"):
        return cands + eps
    return eps + cands
