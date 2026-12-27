# -*- coding: utf-8 -*-
"""1.3.2 审计修复回归：H1/H2/H3/H4/H5/M1/M8/L3 与 /api/v2 命令自省。"""
import os
import sys
import types
import zipfile
import io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import BuildSpec  # noqa: E402
from yitian.implant.mesh import augment_endpoints, relay_info  # noqa: E402
from yitian.implant.rhythm import Rhythm  # noqa: E402
from yitian.implant import hotcfg  # noqa: E402
from yitian.implant.runtime import CMD_HELP  # noqa: E402
from yitian.server import linux_builder  # noqa: E402
from yitian.server.api import common as api_common  # noqa: E402
from yitian.server.updates import UpdateManager  # noqa: E402
from yitian.server import cli_extra  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


# H1 看门狗/读超时阈值跟节律上界，不被 idle_backoff/off_sleep 误杀
r = Rhythm({"sleep": 5, "jitter": 20, "rhythm": {
    "idle_backoff": {"enabled": True, "max_sleep": 600},
    "active_hours": {"enabled": True, "off_sleep": 1200}}})
chk("H1 Rhythm.max_delay_bound 覆盖 idle/off_sleep", r.max_delay_bound() >= 1200, r.max_delay_bound())

# H2 同 relay_port 不同主机的候选不能被当自身过滤
eps = augment_endpoints({"endpoints": [], "relay_port": 39001,
                         "mesh": {"mode": "relay_only", "parent_candidates": [
                             {"host": "127.0.0.1", "port": 39001},
                             {"host": "10.0.0.5", "port": 39001},
                             {"host": "10.0.0.6", "port": 39001}]}})
chk("H2 同端口不同主机保留，仅过滤本机自身", [e["host"] for e in eps] == ["10.0.0.5", "10.0.0.6"], eps)

# H3 BuildSpec 接收 rhythm，并在 Linux zipapp / C# config 渲染中保留
sp = BuildSpec(server_pub=os.urandom(32), host="127.0.0.1", port=18443, sleep=5, jitter=20,
               rhythm={"sleep": 9, "jitter": 30, "idle_backoff": {"enabled": True, "max_sleep": 600}},
               mesh={"mode": "auto", "parent_candidates": [{"host": "10.0.0.5", "port": 39001}]},
               relay_port=39001)
chk("H3 BuildSpec 保存 rhythm 并同步 sleep/jitter",
    sp.rhythm.get("idle_backoff", {}).get("enabled") is True and sp.sleep == 9 and sp.jitter == 30, sp.rhythm)
raw = linux_builder._zipapp({"rhythm": sp.rhythm, "mesh": sp.mesh, "relay_port": 39001})
with zipfile.ZipFile(io.BytesIO(raw)) as zf:
    names = set(zf.namelist())
    cfg_txt = zf.read("yitian/implant/_config.py").decode("utf-8")
chk("H4 linux 正式 zipapp 含 common/config.py 且 cfg 带 rhythm/mesh",
    "yitian/common/config.py" in names and "'rhythm'" in cfg_txt and "'mesh'" in cfg_txt)
from yitian.server.cs_builder import _cs_mesh_values  # noqa: E402
vals = _cs_mesh_values(sp, {"relay_port": 39001})
chk("H3 C# config 渲染 rhythm_json/mesh", "idle_backoff" in vals["rhythm_json"] and "mesh_mode" in vals)

# H5 F9：恢复 endpoints/relay_parents；非法 endpoints 严格拒绝；rhythm 合并与 sleep 不被覆盖
restored = hotcfg.restore_cfg({"endpoints": [], "mesh": {"mode": "relay_only"}},
                              {"endpoints": [{"host": "1.2.3.4", "port": 443, "transport": "tcp"}],
                               "relay_parents": [{"host": "10.0.0.5", "port": 39001}], "sleep": 7})
chk("H5 restore_cfg 恢复 endpoints/relay_parents/sleep",
    restored["endpoints"][0]["host"] == "1.2.3.4" and restored["mesh"]["parent_candidates"][0]["host"] == "10.0.0.5"
    and restored["sleep"] == 7, restored)
applied, rejected = hotcfg.validate_patch({"endpoints": [{"transport": "bogus"}, {"host": "", "port": 0}]})
chk("H5 endpoints 全非法必须 rejected", "endpoints" in rejected and "endpoints" not in applied, (applied, rejected))
class _Pool:
    def __init__(self): self.eps = []
    def update(self, e): self.eps = list(e)
class _W:
    def __init__(self): self.setflag = False
    def set(self): self.setflag = True
fake = types.SimpleNamespace(
    sleep=5, jitter=20, kill_date="", psk=b"x" * 32, _cfg_seq=0, _last_dd_seq=0,
    cfg={"build_id": "x", "endpoints": [], "mesh": {"mode": "relay_only"}, "rhythm": {}},
    rhythm=Rhythm({"sleep": 5, "jitter": 20, "rhythm": {"idle_backoff": {"enabled": True, "max_sleep": 600}}}),
    _state_patch={}, _wake=_W(), transport=None, endpoint_pool=_Pool(), executor=types.SimpleNamespace(streams={}))
fake.cfg["rhythm"] = fake.rhythm.cfg
old_save = hotcfg.save_state
hotcfg.save_state = lambda *a, **k: None
try:
    ack = hotcfg.apply_patch(fake, {"rhythm": {"sleep": 9, "jitter": 30, "idle_backoff": {"max_sleep": 1200}},
                                    "relay_parents": [{"host": "10.0.0.5", "port": 39001}]}, seq=3)
finally:
    hotcfg.save_state = old_save
chk("H5 rhythm 内 sleep/jitter 生效且部分更新不丢原策略",
    fake.sleep == 9 and fake.jitter == 30 and ack["current"]["sleep"] == 9
    and fake.rhythm.cfg["idle_backoff"]["max_sleep"] == 1200
    and fake.cfg["rhythm"]["active_hours"]["enabled"] is False, ack)
chk("H5 relay_parents 热更新刷新候选池", any(e["port"] == 39001 for e in fake.endpoint_pool.eps), fake.endpoint_pool.eps)

# M1 https_port 默认基地址必须是 https
upd = UpdateManager(types.SimpleNamespace(cfg={
    "default_payload_host": "c2.example.com", "https_port": 8443, "http_port": 18080}))
chk("M1 update 默认基址优先 https", upd._default_base() == "https://c2.example.com:8443", upd._default_base())

# M8 relay load 不再硬编码 0；profile 帮助/命令自省恢复
chk("M8 relay_info 使用真实 load", relay_info({"relay_port": 39001, "mesh": {}}, 5)["load"] == 5)
chk("L3 Python CMD_HELP 登记 profile", any(x[1] == "profile" for x in CMD_HELP))
cmds = api_common._v2_commands()
chk("/api/v2/commands 非空且含 profile/新旧命令", len(cmds) > 50 and any(x["name"] == "profile" for x in cmds), len(cmds))

# CLI extra JSON 构建字段
spec = {}
cli_extra.apply_gen_extra(spec, types.SimpleNamespace(
    endpoints='[{"transport":"tcp","host":"1.1.1.1","port":443}]',
    rhythm='{"idle_backoff":{"enabled":true}}', mesh='{"mode":"auto","relay_port":39001}',
    evasion="off", auto_ops="on", auto_ops_level="adaptive"))
chk("CLI gen 支持 endpoints/rhythm/mesh/evasion/auto_ops_level",
    spec["endpoints"][0]["port"] == 443 and spec["rhythm"]["idle_backoff"]["enabled"]
    and spec["mesh"]["mode"] == "auto" and spec["relay_port"] == 39001
    and spec["evasion"] is False and spec["auto_ops_level"] == "adaptive", spec)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
