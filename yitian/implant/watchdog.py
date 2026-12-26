# -*- coding: utf-8 -*-
"""长连接入站静默看门狗：对端/中间父死亡后主动关闭旧 transport 触发选父重连。"""
import threading
import time


def start_rx_watchdog(agent, tr, read_thread):
    def loop():
        while agent.running and read_thread.is_alive() and getattr(agent, "transport", None) is tr:
            limit = max(12, int(getattr(agent, "sleep", 1)) * 4 + 5)
            if time.time() - getattr(agent, "_last_rx", time.time()) > limit:
                try:
                    tr.close()
                except Exception:
                    pass
                return
            time.sleep(1.0)
    threading.Thread(target=loop, daemon=True, name="yj-rx-wd").start()
