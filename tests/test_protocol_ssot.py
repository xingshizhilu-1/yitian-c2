"""协议 SSOT（P1-4）回归：

* `gen_protocol.py --check` 必须报三端生成文件与 spec/protocol.json 同步；
* protocol.py 的公开常量必须等于生成常量；
* 黄金向量（sid / sid2 / sid3 / psk / frame）必须与协议实现逐字节一致；
* 生成的 Python / C# / Java 文件带 GENERATED 头，消息类型全部落进去；
* 有 javac 时把 ProtoGen.java + Proto.java + Crypto.java 真编译一遍。
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


env = dict(os.environ)
env["PYTHONIOENCODING"] = "utf-8"
p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "codegen", "gen_protocol.py"), "--check"],
                   cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
                   errors="replace", timeout=60)
chk("gen_protocol.py --check 通过", p.returncode == 0, (p.stdout + p.stderr)[-300:])

with open(os.path.join(ROOT, "spec", "protocol.json"), "r", encoding="utf-8") as fh:
    spec = json.load(fh)
with open(os.path.join(ROOT, "spec", "test_vectors.json"), "r", encoding="utf-8") as fh:
    vectors = json.load(fh)["vectors"]

from yitian.common import protocol as P  # noqa: E402
from yitian.common import protocol_gen as G  # noqa: E402

int_map = {
    "protocol_version": "PROTOCOL_VERSION", "protocol_version_host": "PROTOCOL_VERSION_HOST",
    "host_uid_len": "HOST_UID_LEN", "build_id_len": "BUILD_ID_LEN",
    "build_token_len": "BUILD_TOKEN_LEN", "eph_pub_len": "EPH_PUB_LEN",
    "client_nonce_len": "CLIENT_NONCE_LEN", "server_nonce_len": "SERVER_NONCE_LEN",
    "proof_len": "PROOF_LEN", "hello_len_v2": "HELLO_LEN_V2", "hello_len_v3": "HELLO_LEN_V3",
    "ack_len": "ACK_LEN", "max_frame": "MAX_FRAME", "key_len": "KEY_LEN",
    "iv_len": "IV_LEN", "nonce_len": "NONCE_LEN", "tag_len": "TAG_LEN",
    "replay_window": "REPLAY_WINDOW", "reorder_window": "REORDER_WINDOW",
}
bad = [k for k, attr in int_map.items() if getattr(G, attr) != spec[k]]
chk("protocol_gen 整数常量 == spec", not bad, bad)

str_map = {
    "hkdf_info": "HKDF_INFO", "psk_info": "PSK_INFO", "sid_prefix": "SID_PREFIX",
    "sid2_prefix": "SID2_PREFIX", "sid3_prefix": "SID3_PREFIX",
    "host_uid_prefix": "HOST_UID_PREFIX", "aad_server": "AAD_SERVER",
    "aad_client": "AAD_CLIENT",
}
bad = [k for k, attr in str_map.items()
       if getattr(G, attr) != spec[k].encode("ascii")]
chk("protocol_gen 字节常量 == spec", not bad, bad)
chk("protocol_gen MAGIC == spec", G.MAGIC == spec["magic"].encode("ascii"))

bad = [name for name, val in spec["message_types"].items()
       if getattr(P, name) != val or getattr(G, name) != val]
bad += [name for name, val in spec["task_status"].items()
        if getattr(P, name) != val or getattr(G, name) != val]
chk("protocol.py 的 MSG_* / TASK_* 别名 == spec", not bad, bad)
chk("protocol.py 顶层常量走生成值",
    (P.PROTO_VERSION, P.PROTO_VERSION_HOST, P.MAGIC, P.MAX_FRAME, P.INFO)
    == (G.PROTOCOL_VERSION, G.PROTOCOL_VERSION_HOST, G.MAGIC, G.MAX_FRAME, G.HKDF_INFO))
chk("Handshake 长度 == spec",
    (P.Handshake.HELLO_LEN_V2, P.Handshake.HELLO_LEN_V3, P.Handshake.ACK_LEN,
     P.Handshake.HOST_UID_LEN, P.Handshake.HELLO_LEN)
    == (spec["hello_len_v2"], spec["hello_len_v3"], spec["ack_len"],
        spec["host_uid_len"], spec["hello_len_v3"]))

sv = vectors["session"]
build_id = bytes.fromhex(sv["build_id_hex"])
host_uid = bytes.fromhex(sv["host_uid_hex"])
chk("sid 向量", P.session_id_for(build_id) == sv["sid"])
chk("sid2 向量", P.session_id_for_ip(build_id, sv["ip"]) == sv["sid2"])
chk("sid3 向量", P.session_id_for_host(build_id, host_uid) == sv["sid3"])
chk("sid3 空 host_uid 退回 sid", P.session_id_for_host(build_id, b"") == sv["sid"])

pv = vectors["psk"]
gw = P.derive_psk(bytes.fromhex(pv["server_pub_hex"]), bytes.fromhex(pv["build_token_hex"]))
chk("psk 向量", gw.hex() == pv["psk_hex"])

for fr in vectors["frames"]:
    got = P.frame(bytes.fromhex(fr["payload_hex"]))
    if got.hex() != fr["framed_hex"]:
        chk("frame 向量 %s" % fr["payload_hex"][:16], False, got.hex())
        break
else:
    chk("frame 向量（%d 组）" % len(vectors["frames"]), True)
chk("magic 向量", (P.MAGIC + P.MAGIC).hex()[:len(vectors["magic_hex"])] == vectors["magic_hex"])

# 生成的 C# / Java 文件：头 + 每个消息名都在。
paths = {
    "python": os.path.join(ROOT, "yitian", "common", "protocol_gen.py"),
    "csharp": os.path.join(ROOT, "yitian", "server", "cs", "Generated", "YjProtoGen.cs"),
    "java": os.path.join(ROOT, "yitian", "android", "java", "yj", "ProtoGen.java"),
}
for label, path in paths.items():
    src = open(path, "r", encoding="utf-8").read()
    chk("%s 生成文件含 GENERATED 头" % label,
        "DO NOT EDIT - GENERATED FROM spec/protocol.json" in src)
    missing = [n for n in list(spec["message_types"]) + list(spec["task_status"])
               if (" %s = " % n) not in src and (" %s=" % n) not in src
               and ("const int %s" % n) not in src and ("final int %s" % n) not in src
               and ("%s = " % n) not in src]
    chk("%s 生成文件含全部消息/状态常量" % label, not missing, missing)

# Java 编译检查（有 javac 才跑）。
javac = shutil.which("javac")
if javac:
    tmp = tempfile.mkdtemp(prefix="yjjavac_")
    jdir = os.path.join(ROOT, "yitian", "android", "java", "yj")
    cp = subprocess.run([javac, "-encoding", "UTF-8", "-d", tmp,
                         os.path.join(jdir, "ProtoGen.java"),
                         os.path.join(jdir, "Crypto.java"),
                         os.path.join(jdir, "CryptoV4.java"),
                         os.path.join(jdir, "Proto.java")],
                        capture_output=True, text=True, encoding="utf-8", errors="replace",
                        timeout=120)
    chk("javac 编译 ProtoGen/Proto/Crypto", cp.returncode == 0, (cp.stdout + cp.stderr)[-400:])
else:
    print("SKIP javac 不可用：未做 Java 编译检查")

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
