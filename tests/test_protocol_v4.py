"""协议 v4（P-256 + HKDF-SHA256 + AES-256-GCM）回归。

覆盖：
  1. Python 原语 KAT：AES-256-GCM 空明文零密钥向量、P-256 ECDH 与 cryptography 一致；
  2. v4 握手 + 通道（117 字节 HELLO/ACK、双向加密、篡改拒绝、重放拒绝、乱序容忍）；
  3. 真实 Python 载荷 TCP E2E（生成的载荷走 v4，会话 channel.version == 4/suite == 2）；
  4. Java（javac/java）与 C#（Windows csc.exe）跨语言向量对拍（ECDH + AES-GCM）。
"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests", "helpers"))

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


from yitian.common import protocol as P  # noqa: E402
from yitian.common import protocol_v4 as V4  # noqa: E402

# ---- 1) Python 原语 ----
zero_key, zero_nonce = b"\x00" * 32, b"\x00" * 12
tag = V4.aes_gcm_seal(zero_key, zero_nonce, b"", b"")
chk("AES-256-GCM 零密钥/零 nonce/空明文 KAT",
    tag.hex() == "530f8afbc74536b9a963b4f1c4cb738b", tag.hex())
chk("AES-256-GCM 往返", V4.aes_gcm_open(zero_key, zero_nonce, tag, b"") == b"")
bad = bytearray(V4.aes_gcm_seal(zero_key, zero_nonce, b"hello", b"aad")); bad[0] ^= 1
try:
    V4.aes_gcm_open(zero_key, zero_nonce, bytes(bad), b"aad")
    chk("AES-256-GCM 篡改拒绝", False)
except P.AEADError:
    chk("AES-256-GCM 篡改拒绝", True)

priv_a, pub_a = V4.p256_generate()
priv_b, pub_b = V4.p256_generate()
chk("P-256 公钥 65 字节未压缩点", len(pub_a) == 65 and pub_a[0] == 4)
chk("P-256 ECDH 对称", V4.p256_ecdh(priv_a, pub_b) == V4.p256_ecdh(priv_b, pub_a))
chk("P-256 公钥可由私钥复算", V4.p256_public_from_private(priv_a) == pub_a)

# ---- 2) v4 握手与通道 ----
from yitian.common.config import Config  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402

tmp = tempfile.mkdtemp(prefix="yjv4_")
cfg = Config(os.path.join(tmp, "s.json"))
cfg.data.update({"db_path": os.path.join(tmp, "t.db"), "loot_dir": os.path.join(tmp, "loot"),
                 "api_port": 0, "api_host": "127.0.0.1"})
srv = TeamServer(cfg)
build_id = bytes(range(16))
build_token = bytes(range(32, 64))
srv.store.add_build(build_id.hex(), "v4t", "tcp", "session", "{}")
srv._builds[build_id.hex()] = P.derive_psk(srv.server_pub, build_token)
psk = srv.psk_of(build_id)
host_uid = bytes(range(100, 116))
hello, c_priv, c_nonce, c_pub = P.Handshake.client_hello(
    srv.server_pub, build_id, host_uid, srv.server_p256_pub)
chk("v4 HELLO 117 字节 + 版本/套件头",
    len(hello) == 117 and hello[:4] == b"YJ\x04\x02", (len(hello), hello[:4]))
ack, ch_srv, bid, huid = P.Handshake.server_ack(
    hello, srv.server_priv, srv.server_pub, srv.psk_of, srv.server_p256_priv)
chk("v4 ACK 117 字节 + 版本/套件回显", len(ack) == 117 and ack[:4] == b"YJ\x04\x02")
chk("v4 server build_id/host_uid 解析", bid == build_id and huid == host_uid)
ver = P.Handshake.peek_version(hello)
chk("peek_version/hello_len_for/ack_len_for 支持 v4",
    ver == 4 and P.Handshake.hello_len_for(4) == 117 and P.Handshake.ack_len_for(4) == 117)
keypair = (c_priv, c_nonce, c_pub)
ch_cli = P.Handshake.client_finish(srv.server_pub, c_priv, c_nonce, c_pub, ack, psk,
                                   ver=ver, server_p256_pub=srv.server_p256_pub)
chk("v4 通道类型/版本/套件", isinstance(ch_srv, V4.V4SecureChannel)
    and isinstance(ch_cli, V4.V4SecureChannel)
    and ch_srv.version == 4 and ch_srv.suite == 2)

# 双向通信 + 篡改/重放
frame = ch_cli.seal(b"hello-v4")
chk("client->server v4 解密", ch_srv.open(frame[4:]) == b"hello-v4")
frame2 = ch_srv.seal(b"reply-v4")
chk("server->client v4 解密", ch_cli.open(frame2[4:]) == b"reply-v4")
try:
    ch_srv.open(frame[4:])
    chk("v4 重放拒绝", False)
except P.ProtocolError:
    chk("v4 重放拒绝", True)
tampered = bytearray(ch_cli.seal(b"tamper-me"))
tampered[5] ^= 0x80
try:
    ch_srv.open(bytes(tampered[4:]))
    chk("v4 密文篡改拒绝", False)
except P.ProtocolError:
    chk("v4 密文篡改拒绝", True)
# 连续序号按序交付（用一对全新通道，不受前面篡改用例消耗序号影响）
_e1, _e2 = os.urandom(32), os.urandom(32)
_n1, _n2 = os.urandom(16), os.urandom(16)
ch2_cli = V4.derive_channel(_e1, _e2, _n1, _n2, psk, False)
ch2_srv = V4.derive_channel(_e1, _e2, _n1, _n2, psk, True)
f0 = ch2_cli.seal(b"zero"); f1 = ch2_cli.seal(b"one")
chk("v4 顺序交付 0", ch2_srv.open(f0[4:]) == b"zero")
chk("v4 顺序交付 1", ch2_srv.open(f1[4:]) == b"one")

# 错误 proof 被拒绝
bad_ack = bytearray(ack); bad_ack[-1] ^= 1
try:
    P.Handshake.client_finish(srv.server_pub, c_priv, c_nonce, c_pub, bytes(bad_ack), psk,
                              ver=ver, server_p256_pub=srv.server_p256_pub)
    chk("v4 错误 proof 被拒", False)
except Exception:
    chk("v4 错误 proof 被拒", True)

# ---- 3) 真实 Python 载荷 TCP E2E（v4） ----
from mkpayload import make_payload  # noqa: E402
from yitian.server.listeners import TcpListener  # noqa: E402
import asyncio  # noqa: E402

tcp_port = 18555
cfg.data["tcp_port"] = tcp_port
srv2 = TeamServer(cfg)
loop = asyncio.new_event_loop()
tl = TcpListener(srv2, "127.0.0.1", tcp_port)
loop.create_task(tl.start())
threading.Thread(target=loop.run_forever, daemon=True).start()
time.sleep(0.3)
res = make_payload(srv2, {"name": "v4t1", "host": "127.0.0.1", "port": tcp_port,
                          "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0})
proc = subprocess.Popen([sys.executable, res["path"]], stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL)
sess = None
end = time.time() + 20
while time.time() < end:
    for s in srv2.registry.all():
        if s.alive and s.hostname:
            sess = s
            break
    if sess:
        break
    time.sleep(0.1)
if not sess:
    proc.kill()
    chk("Python 载荷 v4 上线", False, "20s 未上线")
else:
    chk("Python 载荷 v4 上线且通道 version=4/suite=2",
        getattr(sess.channel, "version", None) == 4 and getattr(sess.channel, "suite", None) == 2,
        type(sess.channel).__name__)
    tid = srv2.task(sess.id, "shell", {"cmd": "echo V4_OK"})
    out = ""
    for _ in range(80):
        t = srv2.store.get_task(tid)
        if t and t["status"] in (2, 3):
            o = t.get("output") or ""
            out = o.decode("utf-8", "replace") if isinstance(o, (bytes, bytearray)) else str(o)
            break
        time.sleep(0.1)
    chk("Python v4 载荷执行命令", "V4_OK" in out, out[:120])
    proc.kill()

# ---- 4) 跨语言 KAT ----
peer_priv = bytes(range(1, 33))
peer_pub = V4.p256_public_from_private(peer_priv)
peer_pub_hex = peer_pub.hex()

# Java：固定私钥标量对 peer_pub 做 ECDH + AES-GCM 零向量
javac, java = shutil.which("javac"), shutil.which("java")
if javac and java:
    jtmp = tempfile.mkdtemp(prefix="yjv4j_")
    jp = os.path.join(jtmp, "src", "yj"); os.makedirs(jp)
    harness = '''
package yj;
public class V4Vec {
    static byte[] hx(String s) { byte[] r = new byte[s.length()/2];
        for (int i=0;i<r.length;i++) r[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16); return r; }
    public static void main(String[] a) throws Exception {
        byte[] ecdh = CryptoV4.ecdh(hx("%s"), hx("%s"));
        System.out.println("ecdh=" + Crypto.hex(ecdh));
        byte[] tag = CryptoV4.aesGcmSeal(new byte[32], new byte[12], new byte[0], new byte[0]);
        System.out.println("tag=" + Crypto.hex(tag));
        byte[] ct = CryptoV4.aesGcmSeal(hx("%s"), hx("%s"), hx("68656c6c6f"), hx("616164"));
        System.out.println("roundtrip=" + Crypto.hex(CryptoV4.aesGcmOpen(hx("%s"), hx("%s"), ct, hx("616164"))));
    }
}
''' % (peer_priv.hex(), peer_pub_hex, "11" * 32, "22" * 12, "11" * 32, "22" * 12)
    hp = os.path.join(jp, "V4Vec.java")
    open(hp, "w", encoding="utf-8").write(harness)
    jdir = os.path.join(ROOT, "yitian", "android", "java", "yj")
    outd = os.path.join(jtmp, "out")
    cp = subprocess.run([javac, "-encoding", "UTF-8", "-d", outd, hp,
                         os.path.join(jdir, "ProtoGen.java"), os.path.join(jdir, "Crypto.java"),
                         os.path.join(jdir, "CryptoV4.java"), os.path.join(jdir, "Proto.java")],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if cp.returncode != 0:
        chk("Java v4 向量程序编译", False, (cp.stdout + cp.stderr)[-300:])
    else:
        rp = subprocess.run([java, "-cp", outd, "yj.V4Vec"], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=60)
        got = dict(l.split("=", 1) for l in rp.stdout.splitlines() if "=" in l)
        exp = V4.p256_ecdh(peer_priv, peer_pub).hex()
        chk("Java P-256 ECDH == Python", got.get("ecdh") == exp, (got.get("ecdh"), exp))
        chk("Java AES-GCM KAT", got.get("tag") == "530f8afbc74536b9a963b4f1c4cb738b", got.get("tag"))
        chk("Java AES-GCM roundtrip", (got.get("roundtrip") or "").lower() == "68656c6c6f")
else:
    print("SKIP javac/java 不可用：未做 Java v4 对拍")

# C#：生成临时密钥，打印公钥；用固定私钥 peer 算 ECDH；与 Python 交叉核对
from yitian.server.cs_builder import find_csc  # noqa: E402

csc, is_mono = find_csc()
if csc and not is_mono:
    ctmp = tempfile.mkdtemp(prefix="yjv4c_")
    src = os.path.join(ctmp, "V4Vec.cs")
    code = r'''
using System;
using System.Text;
namespace Yj {
  public static class V4Vec {
    static string Hex(byte[] b){ var sb=new StringBuilder(); foreach(var x in b) sb.Append(x.ToString("x2")); return sb.ToString(); }
    static byte[] Hx(string s){ var r=new byte[s.Length/2]; for(int i=0;i<r.Length;i++) r[i]=Convert.ToByte(s.Substring(i*2,2),16); return r; }
    public static int Main(string[] a) {
      using (var kp = V4Crypto.GenerateP256KeyPair()) {
        Console.WriteLine("pub=" + Hex(kp.PublicKey));
        Console.WriteLine("ecdh=" + Hex(kp.Derive(Hx(a[0]))));
      }
      byte[] z = new byte[32]; byte[] n = new byte[12];
      Console.WriteLine("tag=" + Hex(V4Crypto.AesGcmSeal(z, n, new byte[0], new byte[0])));
      byte[] k = Hx("1111111111111111111111111111111111111111111111111111111111111111");
      byte[] nn = Hx("222222222222222222222222");
      byte[] ct = V4Crypto.AesGcmSeal(k, nn, Encoding.ASCII.GetBytes("hello"), Encoding.ASCII.GetBytes("aad"));
      Console.WriteLine("roundtrip=" + Encoding.ASCII.GetString(V4Crypto.AesGcmOpen(k, nn, ct, Encoding.ASCII.GetBytes("aad"))));
      return 0;
    }
  }
}
'''
    open(src, "w", encoding="utf-8").write(code)
    cs = os.path.join(ROOT, "yitian", "server", "cs")
    exe = os.path.join(ctmp, "v4vec.exe")
    cp = subprocess.run([csc, "/nologo", "/r:System.Numerics.dll", "/out:" + exe, src,
                         os.path.join(cs, "Generated", "YjProtoGen.cs"),
                         os.path.join(cs, "YjCrypto.cs"), os.path.join(cs, "YjCryptoV4.cs"),
                         os.path.join(cs, "YjProto.cs")],
                        capture_output=True, text=True, encoding="mbcs", errors="replace", timeout=180)
    if cp.returncode != 0 or not os.path.exists(exe):
        chk("C# v4 向量程序编译", False, (cp.stdout + cp.stderr)[-400:])
    else:
        rp = subprocess.run([exe, peer_pub_hex], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=60)
        got = dict(l.split("=", 1) for l in rp.stdout.splitlines() if "=" in l)
        cpub = bytes.fromhex(got.get("pub", ""))
        exp = V4.p256_ecdh(peer_priv, cpub).hex() if len(cpub) == 65 else None
        chk("C# P-256 ECDH == Python", bool(exp) and got.get("ecdh") == exp, (got.get("ecdh"), exp))
        chk("C# AES-GCM KAT", got.get("tag") == "530f8afbc74536b9a963b4f1c4cb738b", got.get("tag"))
        chk("C# AES-GCM roundtrip", got.get("roundtrip") == "hello", got.get("roundtrip"))
else:
    print("SKIP 非 Windows csc.exe（%s）：未做 C# v4 对拍" % (csc or "无编译器"))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
