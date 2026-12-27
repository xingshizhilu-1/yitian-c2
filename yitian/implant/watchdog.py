# -*- coding: utf-8 -*-
"""长连接入站静默看门狗：对端/中间父死亡后主动关闭旧 transport 触发选父重连。"""
import threading
import time


def start_rx_watchdog(agent, tr, read_thread):
    def loop():
        while agent.running and read_thread.is_alive() and getattr(agent, "transport", None) is tr:
            r = getattr(agent, "rhythm", None)
            try:
                bound = r.max_delay_bound() if r is not None else float(getattr(agent, "sleep", 1))
            except Exception:
                bound = float(getattr(agent, "sleep", 5))
            limit = max(20, int(bound * 2 + 15))
            if time.time() - getattr(agent, "_last_rx", time.time()) > limit:
                try:
                    tr.close()
                except Exception:
                    pass
                return
            time.sleep(1.0)
    threading.Thread(target=loop, daemon=True, name="yj-rx-wd").start()
