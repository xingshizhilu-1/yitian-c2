# -*- coding: utf-8 -*-
"""会话 meta 的 JSON 序列化/容错读取/caps 规范化（载荷增强地基）。"""
import ast
import json

META_MAX = 16000
_KEEP = ("caps", "runtime_config", "active_endpoint", "next_beat_s")


def parse_caps(value):
    if not isinstance(value, (list, tuple)):
        return []
    out = []
    for x in value:
        if isinstance(x, str) and x and x not in out:
            out.append(x[:32])
        if len(out) >= 32:
            break
    return out


def dump_meta(meta):
    d = dict(meta or {})
    try:
        s = json.dumps(d, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:
        s = "{}"
    if len(s) <= META_MAX:
        return s
    for k in sorted(list(d.keys()), key=lambda k: -len(str(d.get(k)))):
        if k in _KEEP:
            continue
        d.pop(k, None)
        s = json.dumps(d, ensure_ascii=False, separators=(",", ":"), default=str)
        if len(s) <= META_MAX:
            return s
    return json.dumps({"caps": parse_caps(d.get("caps")), "_truncated": True},
                      ensure_ascii=False, separators=(",", ":"))


def load_meta(raw):
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        v = json.loads(raw)
        return v if isinstance(v, dict) else {}
    except Exception:
        pass
    try:
        v = ast.literal_eval(raw)       # 兼容 1.1.2 以前 str(dict) 落库的旧记录
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def update_register_meta(sess, body):
    """REGISTER 更新 meta：合并而非整体覆盖（保留服务端写入的 active_endpoint/tags/advice 等）。"""
    skip = ("hostname", "username", "os", "arch", "pid", "host_uid")
    incoming = {k: v for k, v in body.items() if k not in skip}
    if "caps" in incoming or "caps" in body:
        incoming["caps"] = parse_caps(body.get("caps"))
    ep = body.get("endpoint")
    if isinstance(ep, dict):
        incoming["active_endpoint"] = {k: ep.get(k) for k in ("id", "transport", "host", "port")}
    meta = dict(getattr(sess, "meta", None) or {})
    meta.update(incoming)
    meta["caps"] = parse_caps(meta.get("caps"))
    # 内存中的 meta 与落库口径一致，避免畸形/超大 REGISTER 撑爆内存。
    sess.meta = load_meta(dump_meta(meta))
    return meta
