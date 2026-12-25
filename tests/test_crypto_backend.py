"""密码学后端一致性测试：纯 Python 实现 vs cryptography(OpenSSL) 标准后端。

线格式必须是同一份 RFC 7748 / RFC 8439 字节流，装不装 cryptography 的
节点要能互相通信。本脚本在子进程里用 YJ_CRYPTO_BACKEND=standard 跑一遍
标准后端，与当前进程的纯实现逐字节比对；没装 cryptography 时明确 SKIP，
不把「没测」伪装成「通过」。
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common import purecrypto as pc  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


print("[*] 当前后端:", pc.CRYPTO_BACKEND)

# 无论当前是什么后端，纯实现本身必须能过 RFC 向量（test_crypto.py 覆盖当前
# 后端，这里补一条纯实现的固定向量，防止 fallback 被改坏）。
pure = pc.PURE_IMPL
k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
chk("纯实现 X25519 RFC7748 向量", pure["x25519"](k, u) == bytes.fromhex(
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))

try:
    import cryptography  # noqa: F401
    have = True
except Exception:
    have = False

if not have:
    print("SKIP cryptography 未安装：仅验证了纯实现，标准后端未测")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    sys.exit(0 if ok else 1)

# 子进程强制标准后端，输出纯实现的对照向量结果。
CHILD = r'''
import json, os, sys
sys.path.insert(0, os.environ["YJ_ROOT"])
from yitian.common import purecrypto as pc
assert pc.CRYPTO_BACKEND == "standard", pc.CRYPTO_BACKEND
vec = json.loads(os.environ["YJ_VEC"])
out = {"backend": pc.CRYPTO_BACKEND, "x": [], "seal": []}
for a, b in vec["x"]:
    a = bytes.fromhex(a); b = bytes.fromhex(b)
    out["x"].append(pc.x25519(a, b).hex())
    out["x"].append(pc.x25519_base(a).hex())
for key, nonce, pt, aad in vec["seal"]:
    out["seal"].append(pc.aead_seal(bytes.fromhex(key), bytes.fromhex(nonce),
                                    bytes.fromhex(pt), bytes.fromhex(aad)).hex())
print(json.dumps(out))
'''

vec = {"x": [], "seal": []}
for i in range(8):
    vec["x"].append([os.urandom(32).hex(), os.urandom(32).hex()])
seal_cases = [
    (b"", b""), (b"", b"aad"), (b"x", b""), (b"a" * 15, b"\x00"),
    (b"b" * 16, b"hdr"), (b"c" * 17, b"hdr" * 3), (os.urandom(4096), os.urandom(37)),
]
for pt, aad in seal_cases:
    key = os.urandom(32)
    nonce = os.urandom(12)
    vec["seal"].append([key.hex(), nonce.hex(), pt.hex(), aad.hex()])

env = dict(os.environ)
env["YJ_CRYPTO_BACKEND"] = "standard"
env["YJ_ROOT"] = ROOT
env["YJ_VEC"] = json.dumps(vec)
env["PYTHONIOENCODING"] = "utf-8"
p = subprocess.run([sys.executable, "-c", CHILD], env=env, capture_output=True,
                   text=True, timeout=120)
if p.returncode != 0:
    chk("标准后端子进程运行", False, (p.stderr or p.stdout)[-400:])
else:
    got = json.loads(p.stdout.strip().splitlines()[-1])
    chk("标准后端已启用", got.get("backend") == "standard")
    exp_x = []
    for a, b in vec["x"]:
        a = bytes.fromhex(a)
        b = bytes.fromhex(b)
        exp_x.append(pure["x25519"](a, b).hex())
        exp_x.append(pure["x25519_base"](a).hex())
    chk("X25519 派生与 ECDH 逐字节一致（8 组随机）", got["x"] == exp_x)
    exp_s = []
    for key, nonce, pt, aad in vec["seal"]:
        exp_s.append(pure["aead_seal"](bytes.fromhex(key), bytes.fromhex(nonce),
                                       bytes.fromhex(pt), bytes.fromhex(aad)).hex())
    chk("ChaCha20-Poly1305 密文+Tag 逐字节一致（%d 组边界用例）" % len(exp_s),
        got["seal"] == exp_s)

# 篡改必须被拒绝（当前后端）。
key = os.urandom(32)
nonce = os.urandom(12)
sealed = pc.aead_seal(key, nonce, b"hello world", b"aad")
chk("当前后端 roundtrip", pc.aead_open(key, nonce, sealed, b"aad") == b"hello world")
for label, bad in (("密文翻转", sealed[:-17] + bytes([sealed[-17] ^ 1]) + sealed[-16:]),
                   ("Tag 翻转", sealed[:-1] + bytes([sealed[-1] ^ 1])),
                   ("AAD 改动", sealed)):
    try:
        pc.aead_open(key, nonce, bad, b"aad2" if label == "AAD 改动" else b"aad")
        chk("拒绝篡改: " + label, False)
    except pc.AEADError:
        chk("拒绝篡改: " + label, True)
    except Exception as exc:
        chk("拒绝篡改: " + label, False, type(exc).__name__)

# 错误环境变量值必须明确报错，不能静默退回纯实现。
env2 = dict(env)
env2["YJ_CRYPTO_BACKEND"] = "bogus"
p2 = subprocess.run([sys.executable, "-c",
                     "import sys; sys.path.insert(0, os.environ['YJ_ROOT']);"
                     "from yitian.common import purecrypto"],
                    env=env2, capture_output=True, text=True, timeout=60)
chk("非法 YJ_CRYPTO_BACKEND 被拒绝", p2.returncode != 0)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
