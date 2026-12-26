# -*- coding: utf-8 -*-
"""运行时热配置（F9）：校验 patch、应用到 Agent、本地持久化并生成 config_ack。"""
import datetime

from ..common.protocol import MSG_EVENT, envelope
from .rhythm import normalize_rhythm
from .state import save_state


def _int(v):
    if isinstance(v, bool):
        raise ValueError("bool")
    n = int(v)
    if isinstance(v, float) and v != n:
        raise ValueError("float")
    return n


def _validate_endpoints(v):
    from ..common.endpoints import normalize_endpoints
    if not isinstance(v, list) or not v:
        raise ValueError("endpoints")
    norm = normalize_endpoints(v, {"host": "127.0.0.1", "port": 1})
    if not norm:
        raise ValueError("endpoints")
    return norm


def _validate_relay_list(v):
    from ..common.config import normalize_mesh
    if not isinstance(v, list):
        raise ValueError("list")
    return normalize_mesh({"parent_candidates": v})["parent_candidates"]


def _apply_relay_patch(agent, applied):
    from ..common.config import normalize_mesh
    from .mesh import augment_endpoints
    cands = applied.get("relay_parents", applied.get("parent_candidates"))
    mesh = dict(agent.cfg.get("mesh") or normalize_mesh({}))
    mesh["parent_candidates"] = cands
    agent.cfg["mesh"] = mesh
    pool = getattr(agent, "endpoint_pool", None)
    if pool is not None:
        pool.update(augment_endpoints(agent.cfg))


def validate_patch(patch):
    """逐键校验；返回 (applied, rejected)。非法键不影响其它键。"""
    applied, rejected = {}, {}
    if not isinstance(patch, dict):
        return applied, {"patch": "invalid"}
    for k, v in patch.items():
        try:
            if k == "sleep":
                n = _int(v)
                if not 1 <= n <= 86400:
                    raise ValueError("range")
                applied[k] = n
            elif k == "jitter":
                n = _int(v)
                if not 0 <= n <= 90:
                    raise ValueError("range")
                applied[k] = n
            elif k == "kill_date":
                sv = "" if v is None else str(v)
                if sv:
                    datetime.datetime.strptime(sv, "%Y-%m-%d")
                applied[k] = sv
            elif k == "rhythm":
                if not isinstance(v, dict):
                    raise ValueError("type")
                norm = normalize_rhythm({"rhythm": v})
                if "sleep" not in v and "jitter" not in v:
                    # rhythm 只更新策略块；保留现有 sleep/jitter 由 apply 时补齐
                    pass
                applied[k] = v
            elif k == "endpoints":
                applied[k] = _validate_endpoints(v)
            elif k in ("relay_parents", "parent_candidates"):
                applied[k] = _validate_relay_list(v)
            elif k in ("user_agent", "uri_poll", "chaos"):
                rejected[k] = "not_supported"
            else:
                rejected[k] = "unknown"
        except Exception:
            rejected[k] = "invalid"
    return applied, rejected


def apply_patch(agent, patch, seq=0):
    """应用热配置并回执 dict（调用方负责发送）。"""
    seq = int(seq or 0)
    if seq and seq <= getattr(agent, "_cfg_seq", 0):
        return None
    applied, rejected = validate_patch(patch)
    if "sleep" in applied:
        agent.sleep = applied["sleep"]
    if "jitter" in applied:
        agent.jitter = applied["jitter"]
    if "kill_date" in applied:
        agent.kill_date = applied["kill_date"]
    if "endpoints" in applied:
        agent.cfg["endpoints"] = applied["endpoints"]
        pool = getattr(agent, "endpoint_pool", None)
        if pool is not None:
            pool.update(applied["endpoints"])
        tr = getattr(agent, "transport", None)
        if tr is not None and getattr(agent, "cfg", {}).get("debug") is not None:
            try:
                tr.close()
            except Exception:
                pass
    if "rhythm" in applied:
        merged = dict(agent.cfg)
        merged["rhythm"] = applied["rhythm"]
        merged["sleep"] = agent.sleep
        merged["jitter"] = agent.jitter
        from .rhythm import Rhythm
        agent.rhythm = Rhythm(merged, rng=getattr(agent.rhythm, "_rng", None),
                              clock=getattr(agent.rhythm, "_clock", None))
    if "relay_parents" in applied or "parent_candidates" in applied:
        _apply_relay_patch(agent, applied)
    agent.rhythm.update(sleep=agent.sleep, jitter=agent.jitter)
    if seq:
        agent._cfg_seq = seq
    for k, v in applied.items():
        agent._state_patch[k] = v
    try:
        save_state(agent.psk, agent.cfg.get("build_id", ""), getattr(agent, "_cfg_seq", 0),
                   agent._state_patch, last_seq=getattr(agent, "_last_dd_seq", None))
    except Exception:
        pass
    wake = getattr(agent, "_wake", None)
    if wake is not None:
        wake.set()
    r = normalize_rhythm({"sleep": agent.sleep, "jitter": agent.jitter,
                          "rhythm": applied.get("rhythm", agent.cfg.get("rhythm"))})
    return {"event": "config_ack", "seq": seq, "applied": sorted(applied.keys()),
            "rejected": rejected, "restart_required": [],
            "current": {"sleep": agent.sleep, "jitter": agent.jitter,
                        "rhythm": r, "kill_date": agent.kill_date}}


def handle_control(agent, body):
    if not isinstance(body, dict):
        return
    action = body.get("action")
    seq = body.get("seq") or 0
    if action == "config":
        ack = apply_patch(agent, body.get("patch") or {}, seq)
        if ack is not None:
            send_event(agent, ack)
    elif action == "wake":
        agent._wake.set()
        send_event(agent, {"event": "wake_ack", "seq": seq})
    elif action == "update":
        from .hotupdate import handle_update
        handle_update(agent, body)
    elif action == "update_chunk":
        from .hotupdate import handle_update_chunk
        handle_update_chunk(agent, body)


def cmd_sleep(agent, args):
    if agent is None:
        return {"sleep": args.get("sleep", 5), "jitter": args.get("jitter", 20)}
    patch = {}
    if "sleep" in args:
        patch["sleep"] = args["sleep"]
    if "jitter" in args:
        patch["jitter"] = args["jitter"]
    applied, rejected = validate_patch(patch)
    if "sleep" in applied:
        agent.sleep = applied["sleep"]
    if "jitter" in applied:
        agent.jitter = applied["jitter"]
    agent.rhythm.update(sleep=agent.sleep, jitter=agent.jitter)
    agent._wake.set()
    return {"sleep": agent.sleep, "jitter": agent.jitter, "rejected": rejected}


def send_event(agent, body):
    """经当前传输回送 MSG_EVENT（TCP send_frame / 拉模式 roundtrip）。"""
    try:
        from .transports import TcpTransport
        env = envelope(MSG_EVENT, body)
        if isinstance(agent.transport, TcpTransport):
            agent.transport.send_frame(env)
        else:
            agent.transport.roundtrip(env)
    except Exception:
        pass
