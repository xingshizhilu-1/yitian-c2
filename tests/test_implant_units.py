"""implant 拆分模块单元测试（1.1.0）：identity/ops/executor/transports 纯函数路径。"""
import base64
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import yitian.implant.agent as A  # noqa: E402
from yitian.implant import ops  # noqa: E402
from yitian.implant import identity  # noqa: E402
from yitian.implant import transports  # noqa: E402
from yitian.implant import executor  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


chk("agent 门面包导出",
    A.Executor is executor.Executor and A.TcpTransport is transports.TcpTransport
    and A.DnsTransport is transports.DnsTransport and A.Agent is not None)
chk("cfg_int 解析/默认",
    A.cfg_int({"sleep": "7"}, "sleep", 3) == 7
    and A.cfg_int({}, "sleep", 3) == 3
    and A.cfg_int({"sleep": "bad"}, "sleep", 3) == 3)
chk("HELP_TEXT 含 help 命令说明",
    isinstance(A.HELP_TEXT, str) and "shell" in A.HELP_TEXT and len(A.HELP_TEXT) > 50)
chk("_render_help 可重复调用", A._render_help() == A.HELP_TEXT)
uid = identity._host_uid()
chk("_host_uid 16 字节", isinstance(uid, (bytes, bytearray)) and len(uid) == 16, type(uid))
chk("_client_sid 16 位 hex",
    len(identity._client_sid(b"\x01" * 16)) == 16)
chk("_username 非空", bool(identity._username()))
chk("_primary_ip 为字符串", isinstance(identity._primary_ip(), str))
plist = list(identity._iter_pids())
chk("_iter_pids 返回 int 列表", isinstance(plist, list) and all(isinstance(x, int) for x in plist))
chk("install_persistence 可调用", callable(identity.install_persistence)
    and callable(identity._single_instance_lock) and callable(identity._supervised))

bid = base64.b64encode(b"x" * 16).decode()
ops.set_build_id(bid)
tag = ops._bid_tag()
chk("set_build_id/_bid_tag 产出短标签", isinstance(tag, str) and len(tag) == 16, tag)
chk("persist_missing({}) 返回空列表", ops.persist_missing({}) == [])
chk("persist_alive({}) 不崩溃", isinstance(ops.persist_alive({}), tuple))
chk("already_resident 返回 bool", isinstance(ops.already_resident(), bool))

ex = executor.Executor({"sleep": 5})
out = []


def emit(data, eof=False, status=0):
    out.append((data, eof, status))


ex.run("pwd", {}, emit)
text = b"".join(x[0] for x in out if isinstance(x[0], (bytes, bytearray))).decode("utf-8", "replace")
chk("Executor.run('pwd') 回传当前目录", bool(text.strip()) and out and out[-1][2] == 0, out[-1:])
out.clear()
ex.run("help", {}, emit)
text2 = b"".join(x[0] for x in out if isinstance(x[0], (bytes, bytearray))).decode("utf-8", "replace")
chk("Executor.run('help') 回传帮助", "shell" in text2 or len(text2) > 20, text2[:60])
out.clear()
ex.run("no_such_command_xyz", {}, emit)
chk("未知命令返回非 0 状态", out and out[-1][2] != 0, out[-1:])

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
