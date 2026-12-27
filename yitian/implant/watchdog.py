# -*- coding: utf-8 -*-
"""长连接入站静默看门狗：对端/中间父死亡后主动关闭旧 transport 触发选父重连。"""
import threading
import time
import sys


def start_rx_watchdog(agent, tr, read_thread):
    def loop():
        while agent.running and getattr(agent, "transport", None) is tr:
            if not read_thread.is_alive():
                if getattr(agent, "cfg", {}).get("debug"):
                    sys.stderr.write("[agent] rx watchdog: read thread dead, closing transport\n")
                try:
                    tr.close()
                except Exception:
                    pass
                try:
                    agent._wake.set()
                except Exception:
                    pass
                return
            r = getattr(agent, "rhythm", None)
            try:
                bound = r.max_delay_bound() if r is not None else float(getattr(agent, "sleep", 1))
            except Exception:
                bound = float(getattr(agent, "sleep", 5))
            limit = max(20, int(bound * 2 + 15))
            if time.time() - getattr(agent, "_last_rx", time.time()) > limit:
                if getattr(agent, "cfg", {}).get("debug"):
                    sys.stderr.write("[agent] rx watchdog: silent timeout, closing transport\n")
                try:
                    tr.close()
                except Exception:
                    pass
                try:
                    agent._wake.set()
                except Exception:
                    pass
                return
            time.sleep(1.0)
    threading.Thread(target=loop, daemon=True, name="yj-rx-wd").start()
