# 只做编译验证，不产出载荷、不落盘到 payloads。
# 用途：改完 C# 立刻确认语法与跨文件符号引用没断，
# 比走完整构建（还要打包、加壳、写配置）快得多。
import base64
import os
import secrets
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from yitian.server import cs_builder  # noqa: E402

csc, mono = cs_builder.find_csc()
ref_dir = cs_builder.find_refs()
print("csc:", csc, "mono:", mono)
print("refs dir:", ref_dir)

# find_refs() 返回的是目录不是文件列表；没有官方引用集时退回本机
# .NET Framework 目录，Windows 上那条路径一定有。
if ref_dir:
    refs = [os.path.join(ref_dir, f) for f in cs_builder.REFS_NEEDED]
else:
    fw = os.path.dirname(csc)
    refs = [os.path.join(fw, f) for f in cs_builder.REFS_NEEDED]
print("refs:", len(refs), "个")

tmp = tempfile.mkdtemp(prefix="yjchk_")
cfg_path = os.path.join(tmp, "YjConfig.cs")
cfg_src = cs_builder.CONFIG_TMPL % {
    "host": '"127.0.0.1"',
    "port": 443,
    "transport": '"tcp"',
    "mode": '"tcp"',
    "sleep": 5,
    "jitter": 20,
    "server_pub": '"' + base64.b64encode(secrets.token_bytes(32)).decode() + '"',
    "build_id": '"' + base64.b64encode(secrets.token_bytes(16)).decode() + '"',
    "build_token": '"' + base64.b64encode(secrets.token_bytes(32)).decode() + '"',
    "uri_poll": '"/p"',
    "user_agent": '"Mozilla/5.0"',
    "kill_date": '""',
    "debug": "false",
    "autopersist": "false",
    "autohide": "false",
    "persist_method": '"auto"',
    "evasion": "false",
    "evasion_strict": "false",
    "auto_ops": "false",
    "auto_ops_level": '"off"',
}
with open(cfg_path, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(cfg_src)

CS = cs_builder.CS_DIR
# 文件列表不再手抄。上一版这里自己维护一份，加了 YjKernel.cs 之后
# 构建器里有、这里没有，编译报「不存在名称 Kernel」——查了半天是
# 检查脚本自己落后了。直接从构建器里抠源文件清单。
srcs = None
for attr in ("CS_SOURCES", "SOURCES", "SOURCE_FILES"):
    v = getattr(cs_builder, attr, None)
    if v:
        srcs = [os.path.join(CS, n) for n in v]
        break
if srcs is None:
    # 构建器没导出常量，就从源码里正则抠 os.path.join(CS_DIR, "X.cs")
    import io
    import re
    txt = io.open(os.path.join(ROOT, "yitian", "server", "cs_builder.py"),
                  encoding="utf-8").read()
    names = re.findall(r'os\.path\.join\(CS_DIR,\s*"([^"]+\.cs)"\)', txt)
    seen = []
    for n in names:
        if n not in seen:
            seen.append(n)
    srcs = [os.path.join(CS, n) for n in seen]
print("源文件:", len(srcs), "个")
srcs = srcs + [cfg_path]

missing = [p for p in srcs if not os.path.exists(p)]
if missing:
    print("缺文件:", missing)
    sys.exit(1)

out = os.path.join(tmp, "check.exe")
argv = [csc, "/nologo", "/target:winexe", "/optimize+", "/platform:anycpu",
        "/out:" + out]
for r in refs:
    argv.append("/r:" + r)
argv += srcs

p = subprocess.run(argv, capture_output=True, text=True, errors="replace")
print("exit:", p.returncode)
if p.stdout.strip():
    print(p.stdout[:8000])
if p.returncode == 0:
    print("OK 产物大小:", os.path.getsize(out))
