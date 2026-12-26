"""三端黄金向量对拍：Java 与 C# 真实编译 + 运行，消费 spec/test_vectors.json。

Python 侧的对拍在 test_protocol_ssot.py；这里补其余两端：
  * Java：javac/java 编译 ProtoGen/Proto/Crypto + 一个临时 VecCheck，校验
    sid / sid3 / psk / frame / 长度常量；
  * C#：Windows 的 csc.exe 编译 YjProtoGen/YjCrypto/YjProto + 临时 VecMain，
    运行校验 sid / psk / 长度常量（C# 轨没有 sid3 派生函数）。
缺编译器的一端明确 SKIP，不伪装通过。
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


spec = json.load(open(os.path.join(ROOT, "spec", "protocol.json"), encoding="utf-8"))
V = json.load(open(os.path.join(ROOT, "spec", "test_vectors.json"), encoding="utf-8"))["vectors"]
sv, pv, fv = V["session"], V["psk"], V["frames"]

# ---------------------------------------------------------------- Java ----
javac, java = shutil.which("javac"), shutil.which("java")
if javac and java:
    tmp = tempfile.mkdtemp(prefix="yjvec_java_")
    pkg = os.path.join(tmp, "src", "yj")
    out = os.path.join(tmp, "out")
    os.makedirs(pkg)
    vec_java = r'''
package yj;

public class VecCheck {
    static byte[] hx(String s) {
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++)
            r[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return r;
    }
    static String hex(byte[] b) { return Crypto.hex(b); }
    public static void main(String[] a) {
        System.out.println("sid=" + Proto.sessionIdFor(hx("%(bid)s")));
        System.out.println("sid3=" + Proto.sessionIdFor(hx("%(bid)s"), hx("%(huid)s")));
        System.out.println("psk=" + hex(Proto.derivePsk(hx("%(spub)s"), hx("%(btok)s"))));
        System.out.println("frame_hello=" + hex(Proto.frame(hx("68656c6c6f"))));
        System.out.println("frame_empty=" + hex(Proto.frame(new byte[0])));
        System.out.println("lens=" + Proto.HELLO_LEN + "," + Proto.HELLO_LEN_V3 + ","
                           + Proto.ACK_LEN + "," + Proto.MAX_FRAME + "," + Proto.PROTO_VERSION
                           + "," + Proto.PROTO_VERSION_HOST);
    }
}
''' % {"bid": sv["build_id_hex"], "huid": sv["host_uid_hex"], "spub": pv["server_pub_hex"],
       "btok": pv["build_token_hex"]}
    with open(os.path.join(pkg, "VecCheck.java"), "w", encoding="utf-8") as fh:
        fh.write(vec_java)
    jdir = os.path.join(ROOT, "yitian", "android", "java", "yj")
    cp = subprocess.run(
        [javac, "-encoding", "UTF-8", "-d", out,
         os.path.join(pkg, "VecCheck.java"),
         os.path.join(jdir, "ProtoGen.java"), os.path.join(jdir, "Crypto.java"),
         os.path.join(jdir, "CryptoV4.java"), os.path.join(jdir, "Proto.java")],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if cp.returncode != 0:
        chk("Java 向量程序编译", False, (cp.stdout + cp.stderr)[-400:])
    else:
        rp = subprocess.run([java, "-cp", out, "yj.VecCheck"], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=60)
        if rp.returncode != 0:
            chk("Java 向量程序运行", False, (rp.stdout + rp.stderr)[-400:])
        else:
            got = dict(line.split("=", 1) for line in rp.stdout.splitlines() if "=" in line)
            chk("Java sid 向量", got.get("sid") == sv["sid"], got.get("sid"))
            chk("Java sid3 向量", got.get("sid3") == sv["sid3"], got.get("sid3"))
            chk("Java psk 向量", (got.get("psk") or "").lower() == pv["psk_hex"], got.get("psk"))
            hello_hex = [f["framed_hex"] for f in fv if f["payload_hex"] == "68656c6c6f"][0]
            empty_hex = [f["framed_hex"] for f in fv if f["payload_hex"] == ""][0]
            chk("Java frame(hello) 向量", (got.get("frame_hello") or "").lower() == hello_hex,
                got.get("frame_hello"))
            chk("Java frame(empty) 向量", (got.get("frame_empty") or "").lower() == empty_hex,
                got.get("frame_empty"))
            want = "%d,%d,%d,%d,%d,%d" % (spec["hello_len_v2"], spec["hello_len_v3"], spec["ack_len"],
                                          spec["max_frame"], spec["protocol_version"],
                                          spec["protocol_version_host"])
            chk("Java 长度/版本常量 == spec", got.get("lens") == want, got.get("lens"))
else:
    print("SKIP javac/java 不可用：未做 Java 黄金向量对拍")

# ---------------------------------------------------------------- C# ----
from yitian.server.cs_builder import find_csc  # noqa: E402

csc, is_mono = find_csc()
if csc and not is_mono:
    tmp = tempfile.mkdtemp(prefix="yjvec_cs_")
    src = os.path.join(tmp, "VecMain.cs")
    # 直接用 /r:System.Numerics.dll 编译 YjCrypto + YjProto + 生成的 YjProtoGen + 临时 Main。
    # 只读取 C# 的 public API，不执行载荷、不启动网络。
    code = r'''
using System;
using System.Text;
namespace Yj {
  public static class VecMain {
    static byte[] Hx(string s) {
      var r = new byte[s.Length / 2];
      for (int i = 0; i < r.Length; i++) r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
      return r;
    }
    static string Hex(byte[] b) {
      var sb = new StringBuilder();
      foreach (var x in b) sb.Append(x.ToString("x2"));
      return sb.ToString();
    }
    public static int Main() {
      Console.WriteLine("sid=" + Proto.SessionIdFor(Hx("%(bid)s")));
      Console.WriteLine("psk=" + Hex(Proto.DerivePsk(Hx("%(spub)s"), Hx("%(btok)s"))));
      Console.WriteLine("lens=" + Proto.HELLO_LEN + "," + Proto.HELLO_LEN_V3 + "," + Proto.ACK_LEN
                        + "," + ProtoGen.MAX_FRAME + "," + Proto.PROTO_VERSION + ","
                        + Proto.PROTO_VERSION_HOST + "," + Proto.MSG_RELAY + ","
                        + ProtoGen.TASK_DONE);
      return 0;
    }
  }
}
''' % {"bid": sv["build_id_hex"], "spub": pv["server_pub_hex"], "btok": pv["build_token_hex"]}
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(code)
    cs = os.path.join(ROOT, "yitian", "server", "cs")
    exe = os.path.join(tmp, "vec.exe")
    cp = subprocess.run(
        [csc, "/nologo", "/r:System.Numerics.dll", "/out:" + exe, src,
         os.path.join(cs, "Generated", "YjProtoGen.cs"),
                         os.path.join(cs, "YjCrypto.cs"), os.path.join(cs, "YjCryptoV4.cs"),
                         os.path.join(cs, "YjProto.cs")],
        capture_output=True, text=True, encoding="mbcs", errors="replace", timeout=180)
    if cp.returncode != 0 or not os.path.exists(exe):
        chk("C# 向量程序编译", False, (cp.stdout + cp.stderr)[-400:])
    else:
        rp = subprocess.run([exe], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=60)
        chk("C# 向量程序运行", rp.returncode == 0, (rp.stdout + rp.stderr)[-300:])
        got = dict(line.split("=", 1) for line in rp.stdout.splitlines() if "=" in line)
        chk("C# sid 向量", got.get("sid") == sv["sid"], got.get("sid"))
        chk("C# psk 向量", (got.get("psk") or "").lower() == pv["psk_hex"], got.get("psk"))
        want = "%d,%d,%d,%d,%d,%d,%d,%d" % (
            spec["hello_len_v2"], spec["hello_len_v3"], spec["ack_len"], spec["max_frame"],
            spec["protocol_version"], spec["protocol_version_host"],
            spec["message_types"]["MSG_RELAY"], spec["task_status"]["TASK_DONE"])
        chk("C# 长度/版本/消息/状态常量 == spec", got.get("lens") == want, got.get("lens"))
else:
    print("SKIP 非 Windows csc.exe（%s）：未做 C# 黄金向量对拍" % (csc or "无编译器"))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
