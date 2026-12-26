# -*- coding: utf-8 -*-
"""MSG_RELAY 分支处理（自 core._handle_env 拆出，保持 _handle_env 复杂度不增长）。"""
from ..common.protocol import MSG_ERROR, MSG_RELAY, ProtocolError, envelope, parse_envelope


def handle_relay_msg(srv, sess, body, out):
        rid = body.get("rid")
        act = body.get("action")
        if act == "open" and rid:
            # 父节点开放一条中继管道：同步注册回调，随后数据帧才不会丢
            from .listeners import serve_relay
            serve_relay(srv, sess, rid)
        elif act == "data" and rid:
            cb = sess.streams.get(rid)
            if cb:
                cb(body.get("data") or b"", False)
        elif act == "close" and rid:
            cb = sess.streams.pop(rid, None)
            if cb:
                cb(b"", True)
        else:
            # 兼容旧路径：内层是已解密信封，交给子会话处理
            child_id = body.get("child")
            child = srv.registry.get(child_id) if child_id else None
            inner = body.get("inner")
            if child and isinstance(inner, (bytes, bytearray)):
                try:
                    sub = parse_envelope(bytes(inner))
                    resp = srv.handle(child, sub)
                    for r in resp:
                        out.append(envelope(MSG_RELAY, {"child": child_id, "inner": r}))
                except ProtocolError:
                    pass
            else:
                out.append(envelope(MSG_ERROR, {"msg": "relay 目标不存在"}))

