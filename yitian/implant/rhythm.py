# -*- coding: utf-8 -*-
"""自适应节律引擎（F3）：纯标准库、确定性可测，默认配置等价旧 sleep*(1+U(0,j))。"""
import datetime
import math
import random
import time


def _f(v, d):
    try:
        return float(v)
    except (TypeError, ValueError):
        return float(d)


def normalize_rhythm(cfg):
    """把 cfg 的 rhythm 块与顶层 sleep/jitter 合并为完整策略（非法值回退默认）。"""
    r = cfg.get("rhythm") if isinstance(cfg.get("rhythm"), dict) else {}
    sleep = int(_f(r.get("sleep", cfg.get("sleep", 5)), 5))
    jitter = int(_f(r.get("jitter", cfg.get("jitter", 20)), 20))
    sleep = max(1, min(86400, sleep))
    jitter = max(0, min(90, jitter))
    mode = r.get("jitter_mode", "upper")
    if mode not in ("upper", "two_sided", "gaussian"):
        mode = "upper"

    def _obj(key):
        v = r.get(key)
        return dict(v) if isinstance(v, dict) else {}

    ib = _obj("idle_backoff")
    ah = _obj("active_hours")
    sd = _obj("startup_delay")
    ug = _obj("user_gate")
    pg = _obj("power_gate")
    return {
        "sleep": sleep, "jitter": jitter, "jitter_mode": mode,
        "idle_backoff": {
            "enabled": bool(ib.get("enabled", False)),
            "after": max(1, int(_f(ib.get("after", 3), 3))),
            "factor": max(1.0, min(4.0, _f(ib.get("factor", 1.6), 1.6))),
            "max_sleep": max(sleep, min(86400, int(_f(ib.get("max_sleep", 600), 600)))),
        },
        "active_hours": {
            "enabled": bool(ah.get("enabled", False)),
            "tz_offset_min": int(_f(ah.get("tz_offset_min", 0), 0)),
            "ranges": [x for x in (ah.get("ranges") or []) if isinstance(x, (list, tuple)) and len(x) == 2],
            "weekdays": [int(x) for x in (ah.get("weekdays") or [1, 2, 3, 4, 5, 6, 7])
                         if isinstance(x, int) and 1 <= x <= 7],
            "off_sleep": max(sleep, min(86400, int(_f(ah.get("off_sleep", 1800), 1800)))),
        },
        "startup_delay": {
            "min": max(0.0, _f(sd.get("min", 0), 0)), "max": max(0.0, _f(sd.get("max", 0), 0)),
        },
        "user_gate": {
            "enabled": bool(ug.get("enabled", False)),
            "mode": ug.get("mode", "slow_when_active"),
            "active_factor": max(1.0, min(4.0, _f(ug.get("active_factor", 2.0), 2.0))),
            "idle_after_s": max(0.0, _f(ug.get("idle_after_s", 60), 60)),
        },
        "power_gate": {
            "enabled": bool(pg.get("enabled", False)),
            "on_battery_factor": max(1.0, min(4.0, _f(pg.get("on_battery_factor", 1.5), 1.5))),
        },
    }


def _hhmm(s, default_min):
    try:
        h, m = str(s).split(":", 1)
        return int(h) * 60 + int(m)
    except Exception:
        return default_min


def _user_idle():
    """尽力而为的输入空闲秒数；取不到返回 None（视为不启用门控）。"""
    try:
        if hasattr(os := __import__("os"), "name") and os.name == "nt":
            import ctypes
            from ctypes import wintypes
            class LASTINPUTINFO(ctypes.Structure):
                _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]
            li = LASTINPUTINFO()
            li.cbSize = ctypes.sizeof(li)
            if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(li)):
                return max(0.0, (ctypes.windll.kernel32.GetTickCount() - li.dwTime) / 1000.0)
    except Exception:
        pass
    return None


def _on_battery():
    try:
        import glob
        for p in glob.glob("/sys/class/power_supply/*/status"):
            try:
                if open(p).read().strip().lower() == "discharging":
                    return True
            except Exception:
                pass
    except Exception:
        pass
    return False


class Rhythm:
    def __init__(self, cfg, rng=None, clock=None):
        self.cfg = normalize_rhythm(cfg)
        self._rng = rng or random
        self._clock = clock or time.time
        self.sleep = self.cfg["sleep"]
        self.jitter = self.cfg["jitter"]

    def update(self, sleep=None, jitter=None):
        if sleep is not None:
            self.sleep = max(1, min(86400, int(sleep)))
            self.cfg["sleep"] = self.sleep
        if jitter is not None:
            self.jitter = max(0, min(90, int(jitter)))
            self.cfg["jitter"] = self.jitter

    def snapshot(self):
        return {"sleep": self.sleep, "jitter": self.jitter, "jitter_mode": self.cfg["jitter_mode"]}

    def startup_delay(self):
        sd = self.cfg["startup_delay"]
        lo, hi = min(sd["min"], sd["max"]), max(sd["min"], sd["max"])
        if hi <= 0:
            return 0.0
        return lo + (hi - lo) * self._rng.random()

    def _active(self, now):
        ah = self.cfg["active_hours"]
        if not ah["enabled"]:
            return True
        dt = datetime.datetime.utcfromtimestamp(now + ah["tz_offset_min"] * 60)
        if ah["weekdays"] and dt.isoweekday() not in ah["weekdays"]:
            return False
        if not ah["ranges"]:
            return True
        cur = dt.hour * 60 + dt.minute
        for a, b in ah["ranges"]:
            start, end = _hhmm(a, 0), _hhmm(b, 24 * 60)
            if start <= end:
                if start <= cur < end:
                    return True
            elif cur >= start or cur < end:
                return True
        return False

    def delay(self, idle_count=0, now=None, user_idle_s=None, on_battery=False):
        c = self.cfg
        base, jpct = float(self.sleep), self.jitter / 100.0
        mode = c["jitter_mode"]
        if mode == "upper":
            d = base * (1 + self._rng.random() * jpct)
        elif mode == "two_sided":
            d = base * (1 + (self._rng.random() * 2 - 1) * jpct)
        else:
            g = self._rng.gauss(0, jpct / 2.0) if hasattr(self._rng, "gauss") else 0.0
            g = max(-jpct, min(jpct, g))
            d = base * (1 + g)
        ib = c["idle_backoff"]
        if ib["enabled"] and idle_count >= ib["after"]:
            k = max(0, idle_count - ib["after"] + 1)
            d = min(ib["max_sleep"], d * (ib["factor"] ** k))
        now = self._clock() if now is None else now
        if not self._active(now):
            off = c["active_hours"]["off_sleep"] * (1 + self._rng.random() * jpct)
            d = max(d, off)
        ug = c["user_gate"]
        if ug["enabled"] and ug["mode"] == "slow_when_active" and user_idle_s is not None \
                and user_idle_s < ug["idle_after_s"]:
            d *= ug["active_factor"]
        pg = c["power_gate"]
        if pg["enabled"] and on_battery:
            d *= pg["on_battery_factor"]
        return max(0.5, min(86400.0, d))

    def next_delay(self, idle_count=0):
        ug = self.cfg["user_gate"]
        return self.delay(idle_count=idle_count,
                          user_idle_s=_user_idle() if ug["enabled"] else None,
                          on_battery=_on_battery() if self.cfg["power_gate"]["enabled"] else False)

    def max_delay_bound(self):
        """当前策略下合法单次等待的保守上界（用于读超时/看门狗，避免误杀）。"""
        c = self.cfg
        jpct = self.jitter / 100.0
        d = float(self.sleep) * (1 + jpct)
        ib = c["idle_backoff"]
        if ib["enabled"]:
            d = max(d, float(ib["max_sleep"]))
        ah = c["active_hours"]
        if ah["enabled"]:
            d = max(d, float(ah["off_sleep"]) * (1 + jpct))
        ug = c["user_gate"]
        if ug["enabled"] and ug["mode"] == "slow_when_active":
            d *= max(1.0, float(ug["active_factor"]))
        pg = c["power_gate"]
        if pg["enabled"]:
            d *= max(1.0, float(pg["on_battery_factor"]))
        return max(1.0, min(86400.0, d))
