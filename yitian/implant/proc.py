# -*- coding: utf-8 -*-
"""子进程输出泵 + 硬超时：到点直接 kill，阻塞 read 立即解除。"""
import threading


def pump_with_timeout(executor, proc, emit, timeout=0):
    timer = None
    if timeout and int(timeout) > 0:
        timer = threading.Timer(int(timeout), proc.kill)
        timer.daemon = True
        timer.start()
    try:
        executor._pump(proc, emit, timeout)
    finally:
        if timer is not None:
            timer.cancel()
