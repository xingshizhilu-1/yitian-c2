# -*- coding: utf-8 -*-
"""植入体异步事件（MSG_EVENT）分派（地基；各功能处理器在此扩展）。"""
from . import logs as yj_logs


def dispatch_event(srv, sess, body):
    ev = body.get("event")
    if ev == "config_ack":
        handle_config_ack(srv, sess, body)
        return
    if ev == "update_status":
        srv.updates.on_event(sess, body)
        return
    if ev == "ops_plan_report":
        meta = dict(sess.meta or {})
        meta["ops_plan_report"] = {k: v for k, v in body.items() if k != "event"}
        sess.meta = meta
        srv.registry.publish("payload_event", {
            "session_id": sess.id, "event": ev,
            "data": {k: v for k, v in body.items() if k != "event"}})
        srv.registry.publish("session_update", sess.info())
        return
    if ev in ("rhythm_state", "xfer_status", "profile",
              "deaddrop_state", "wake_ack"):
        srv.registry.publish("payload_event", {
            "session_id": sess.id, "event": ev,
            "data": {k: v for k, v in body.items() if k != "event"}})
        return
    yj_logs.get_logger("yitian.events").debug("unknown event %r from %s" % (ev, sess.id))


def handle_config_ack(srv, sess, body):
    """热配置回执（F9）：更新会话展示值/runtime_config 并广播。"""
    applied = body.get("applied") or []
    if not isinstance(applied, list):
        applied = []
    cur = body.get("current") or {}
    if not isinstance(cur, dict):
        cur = {}
    if "sleep" in cur:
        try:
            v = int(cur.get("sleep"))
            if 1 <= v <= 86400:
                sess.sleep = v
        except (TypeError, ValueError):
            pass
    if "jitter" in cur:
        try:
            v = int(cur.get("jitter"))
            if 0 <= v <= 90:
                sess.jitter = v
        except (TypeError, ValueError):
            pass
    meta = dict(sess.meta or {})
    rc = dict(meta.get("runtime_config") or {})
    rc.update({k: v for k, v in body.items() if k in ("seq", "applied", "rejected",
                                                       "restart_required", "current")})
    meta["runtime_config"] = rc
    sess.meta = meta
    try:
        from .meta import dump_meta
        srv.store.upsert_session(sess.id, sleep=sess.sleep, jitter=sess.jitter,
                                 meta=dump_meta(sess.meta))
    except Exception:
        pass
    srv.registry.publish("session_update", sess.info())
