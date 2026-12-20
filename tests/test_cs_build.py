"""C# 载荷真实编译验证。

为什么不手工拼 csc 命令行：构建器会生成 YjConfig.cs（Cfg 类），
其中的 ServerPubB64 / BuildIdB64 / BuildTokenB64 都是构建期常量。
手工编译必然报 "Cfg 不存在"。必须走 build_cs 才能覆盖真实路径。

本脚本验证的是：v2 协议改动（PROTO_VERSION=2、INFO=yitian-v2-session、
FinishDerive 拌入 psk）在 C# 侧能否通过 csc 编译，并产出可用产物。
"""
import os
import sys
import shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.common.config import Config
from yitian.server.core import TeamServer
from yitian.server.cs_builder import build_cs, find_csc

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "_run_csbuild")
if os.path.isdir(RUN):
    shutil.rmtree(RUN, ignore_errors=True)
os.makedirs(RUN, exist_ok=True)

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and cond
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


csc, is_mono = find_csc()
chk("找到 csc", bool(csc), csc)
print("[*] compiler = %s (mono=%s)" % (csc, is_mono))

cfg = Config(os.path.join(RUN, "s.json"))
cfg.data.update({"db_path": os.path.join(RUN, "t.db"),
                 "loot_dir": os.path.join(RUN, "loot"),
                 "tcp_port": 18471, "api_port": 15071,
                 "api_host": "127.0.0.1", "debug": True})
cfg.save()

srv = TeamServer(cfg)

# 两个变体：不加密（快，验证纯源码编译）+ 加壳（验证内层 dll 路径）
for label, spec in (
    ("明文 exe", {"name": "cschk_plain", "host": "127.0.0.1", "port": 18471,
                  "transport": "tcp", "mode": "session",
                  "autopersist": False, "autohide": False,
                  "evasion": False, "auto_ops": False, "pack": False}),
    ("加壳 exe", {"name": "cschk_pack", "host": "127.0.0.1", "port": 18471,
                  "transport": "tcp", "mode": "session",
                  "autopersist": False, "autohide": False,
                  "evasion": False, "auto_ops": False, "pack": True}),
):
    try:
        res = build_cs(srv, spec)
        path = res.get("path") if isinstance(res, dict) else None
        size = os.path.getsize(path) if path and os.path.exists(path) else 0
        chk("%s 构建成功" % label, bool(path) and size > 0, res)
        if size:
            print("    -> %s  %.1f KB" % (os.path.basename(path), size / 1024.0))
            # 协议 v2 标记必须真的编进产物里。
            #
            # 注意搜 UTF-16LE 而不是 ASCII：C# 的字符串字面量在程序集
            # 元数据（#US 堆）里是 UTF-16 编码的，`Encoding.ASCII.GetBytes`
            # 是运行时才算出 ASCII 字节，所以磁盘上找不到 ASCII 形态。
            #
            # 加壳产物是**预期看不到**标记的：内层 dll 被 lzma 压缩 +
            # ChaCha20 加密后塞进 stub 资源，明文必然不出现。所以这里
            # 反过来断言 —— 明文版必现、加壳版必隐，后者同时证明了
            # 加密层真的生效（不是把原 dll 直接拼上去）。
            with open(path, "rb") as fh:
                blob = fh.read()
            marker = "yitian-v2-session".encode("utf-16-le")
            visible = marker in blob
            if spec.get("pack"):
                chk("%s 内层已加密（v2 标记不可见）" % label, not visible,
                    "加壳产物里仍能搜到明文 v2 标记，加密层没生效")
            else:
                chk("%s 含 v2 会话标记" % label, visible,
                    "产物里找不到 UTF-16 形态的 yitian-v2-session")
                # host_uid 相关代码必须真的编进去。这两处一旦被编译器
                # 裁掉（比如 ClientHello 重载没接上），载荷会静默退回 v2
                # 协议，同 NAT 多机又回到互相顶通道的老毛病上，
                # 而编译阶段一切正常、运行阶段看不出异常。
                chk("%s 含 MachineGuid 读取" % label,
                    "SOFTWARE\\Microsoft\\Cryptography".encode("utf-16-le") in blob,
                    "产物里找不到 MachineGuid 注册表路径")
                chk("%s 含 host_uid 上报" % label,
                    "host_uid".encode("utf-16-le") in blob,
                    "产物里找不到 host_uid 字段名")
                chk("%s 含 wipe 令牌前缀" % label,
                    "WIPE-".encode("utf-16-le") in blob,
                    "产物里找不到 WIPE- 令牌前缀")
    except Exception as exc:
        import traceback
        traceback.print_exc()
        chk("%s 构建成功" % label, False, "%s: %s" % (type(exc).__name__, exc))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
