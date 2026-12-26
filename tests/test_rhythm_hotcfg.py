# -*- coding: utf-8 -*-
"""F3 节律引擎 + F9 热配置/状态持久化 单元测试（不依赖网络/真实载荷）。"""
import base64
import os
import sys
import tempfile
import threading
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.implant.rhythm import Rhythm, normalize_rhythm  # noqa: E402
from yitian.implant import state as st  # noqa: E402
from yitian.implant import hotcfg  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


class R:
    def random(self):
        return 0.5

    def gauss(self, mu, sigma):
        return 0.0


r = Rhythm({"sleep": 5, "jitter": 20}, rng=R(), clock=lambda: 1740000000.0)
chk("默认 upper 等价旧公式", abs(r.delay() - 5.5) < 1e-6, r.delay())
chk("默认配置关闭所有门控", normalize_rhythm({})["idle_backoff"]["enabled"] is False)

cfg = {"sleep": 5, "jitter": 20, "rhythm": {
    "idle_backoff": {"enabled": True, "after": 2, "factor": 2.0, "max_sleep": 20}}}
r2 = Rhythm(cfg, rng=R())
chk("空闲退避低于阈值不变", abs(r2.delay(idle_count=1) - 5.5) < 1e-6)
chk("空闲退避按因子增长", abs(r2.delay(idle_count=2) - 11.0) < 1e-6, r2.delay(idle_count=2))
chk("空闲退避触顶 max_sleep", abs(r2.delay(idle_count=10) - 20.0) < 1e-6, r2.delay(idle_count=10))

# 活跃时段：UTC 2025-02-20 12:00 = 本地 20:00（+480），范围 09:00-18:00 → 非活跃
now = 1740052800.0
cfg3 = {"sleep": 5, "jitter": 20, "rhythm": {"active_hours": {
    "enabled": True, "tz_offset_min": 480, "ranges": [["09:00", "18:00"]],
    "weekdays": [1, 2, 3, 4, 5], "off_sleep": 30}}}
r3 = Rhythm(cfg3, rng=R(), clock=lambda: now)
chk("非活跃时段降频到 off_sleep 加抖动", abs(r3.delay() - 33.0) < 1e-6, r3.delay())
cfg4 = dict(cfg3, rhythm={"active_hours": {
    "enabled": True, "tz_offset_min": 480, "ranges": [["22:00", "06:00"]],
    "weekdays": [], "off_sleep": 30}})
r4 = Rhythm(cfg4, rng=R(), clock=lambda: now)
chk("跨午夜区间（20:00 在 22-06 外）", abs(r4.delay() - 33.0) < 1e-6)
chk("跨午夜区间内（23:00）", abs(r4.delay(now=1740063600.0) - 5.5) < 1e-6)

cfg5 = {"sleep": 5, "jitter": 20, "rhythm": {
    "user_gate": {"enabled": True, "mode": "slow_when_active", "active_factor": 2.0, "idle_after_s": 60},
    "power_gate": {"enabled": True, "on_battery_factor": 1.5}}}
r5 = Rhythm(cfg5, rng=R())
chk("用户活跃门控×2", abs(r5.delay(user_idle_s=10) - 11.0) < 1e-6, r5.delay(user_idle_s=10))
chk("用户空闲不加速", abs(r5.delay(user_idle_s=100) - 5.5) < 1e-6)
chk("电池门控×1.5", abs(r5.delay(on_battery=True) - 8.25) < 1e-6, r5.delay(on_battery=True))
g = Rhythm({"sleep": 5, "jitter": 20, "rhythm": {"jitter_mode": "gaussian"}}, rng=R())
chk("gaussian 模式可计算并在范围", 4.5 <= g.delay() <= 5.5, g.delay())
ts = Rhythm({"sleep": 5, "jitter": 20, "rhythm": {"jitter_mode": "two_sided", "startup_delay": {"min": 2, "max": 2}}},
            rng=R())
chk("two_sided 与 startup_delay", abs(ts.delay() - 5.0) < 1e-6 and ts.startup_delay() == 2.0)

# ---- state.py HMAC 持久化 ----
tmp = tempfile.mkdtemp(prefix="yjstate_")
os.environ["APPDATA"] = tmp
os.environ["HOME"] = tmp
psk = b"\x42" * 32
bid = base64.b64encode(b"b" * 16).decode()
p = os.path.join(tmp, "state.dat")
chk("save_state 成功", st.save_state(psk, bid, 3, {"sleep": 7, "jitter": 5}, path=p))
chk("load_state 往返", st.load_state(psk, bid, path=p) == {"sleep": 7, "jitter": 5})
raw = open(p, encoding="utf-8").read()
chk("篡改一字节被忽略", st.load_state(psk, bid, path=p) != {} and
    (open(p, "w", encoding="utf-8").write(raw.replace("7", "8", 1)),
     st.load_state(psk, bid, path=p) == {})[1])

# ---- hotcfg ----
ap, rj = hotcfg.validate_patch({"sleep": 1, "jitter": 500, "bogus": 1, "endpoints": []})
chk("validate_patch 合法/非法分离",
    ap == {"sleep": 1} and rj.get("jitter") == "invalid" and rj.get("bogus") == "unknown"
    and rj.get("endpoints") == "not_supported", (ap, rj))
agent = types.SimpleNamespace(
    psk=psk, cfg={"build_id": bid, "sleep": 5, "jitter": 20}, sleep=5, jitter=20,
    kill_date="", rhythm=Rhythm({}), _state_patch={}, _cfg_seq=0, _last_dd_seq=0,
    _wake=threading.Event(), transport=None)
ack = hotcfg.apply_patch(agent, {"sleep": 2, "jitter": 0}, seq=4)
chk("apply_patch 生效并回执",
    ack["event"] == "config_ack" and ack["seq"] == 4 and ack["applied"] == ["jitter", "sleep"]
    and agent.sleep == 2 and agent.jitter == 0 and ack["current"]["sleep"] == 2, ack)
chk("重复 seq 幂等忽略", hotcfg.apply_patch(agent, {"sleep": 9}, seq=4) is None and agent.sleep == 2)
ld = {k: v for k, v in st.load_state(psk, bid).items() if not k.startswith("_")}
chk("状态文件已持久化", ld == {"sleep": 2, "jitter": 0}, ld)
chk("cmd_sleep 修改生效", hotcfg.cmd_sleep(agent, {"sleep": 3, "jitter": 5})["sleep"] == 3 and agent.sleep == 3)
chk("cmd_sleep 无 agent 时兼容旧回显", hotcfg.cmd_sleep(None, {"sleep": 4})["sleep"] == 4)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
