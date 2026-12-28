# -*- coding: utf-8 -*-
"""P2P 父节点中继监听（自 agent_core 拆出，为 F2/F3/F9 腾出主循环空间）。"""
import os
import socket
import sys
import threading

from ..common.protocol import MSG_RELAY, envelope


def start_relay_parent(agent, listen_port):
    """作为父节点监听子植入体 TCP 连接，把原始字节封成 MSG_RELAY 上行。"""
    """作为父节点监听子植入体的 TCP 连接，把字节流转发给服务端。

    子连接不做任何解密：原始字节流原样封进 MSG_RELAY(data) 上行，
    服务端在 listeners.serve_relay 里当成一条虚拟 TCP 连接完成握手。
    这样「父」只是一个字节泵，不接触子会话密钥。
    """
    if not listen_port:
        return None
    if getattr(agent, "_relay_parent_started", False):
        return listen_port
    agent._relay_parent_started = True
    mesh = agent.cfg.get("mesh") if isinstance(agent.cfg.get("mesh"), dict) else {}
    max_children = int(mesh.get("max_children") or 16)
    active = {"n": 0}

    def accept_loop():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", int(listen_port)))
            s.listen(16)
        except Exception as exc:
            agent._relay_parent_started = False
            if agent.cfg.get("debug"):
                sys.stderr.write("[agent] relay listen 失败: %s\n" % exc)
            return
        while agent.running:
            try:
                c, _ = s.accept()
            except OSError:
                return
            if active["n"] >= max_children:
                try:
                    c.close()
                except Exception:
                    pass
                continue
            threading.Thread(target=pump_child, args=(c,), daemon=True).start()

    def pump_child(c):
        active["n"] += 1
        rid = "r" + os.urandom(4).hex()
        agent.transport.send_frame(envelope(MSG_RELAY, {
            "rid": rid, "action": "open"}))
        agent.executor.streams[rid] = c

        def reader():
            try:
                while agent.running:
                    try:
                        data = c.recv(16384)
                    except Exception:
                        break
                    if not data:
                        break
                    try:
                        agent.transport.send_frame(envelope(MSG_RELAY, {
                            "rid": rid, "action": "data", "data": data}))
                    except Exception:
                        break
                try:
                    agent.transport.send_frame(envelope(MSG_RELAY, {
                        "rid": rid, "action": "close"}))
                except Exception:
                    pass
            finally:
                active["n"] = max(0, active["n"] - 1)
                agent.executor.streams.pop(rid, None)
                try:
                    c.close()
                except Exception:
                    pass

        threading.Thread(target=reader, daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return listen_port
