# -*- coding: utf-8 -*-
"""在 Linux 服务端安装微软官方 .NET Framework 引用程序集。

为什么需要这一步
    Linux 上没有 csc.exe，只能退到 Mono 的 mcs 编 C#。但 Mono 自带的
    mscorlib 是**超集**：多出一批真 .NET Framework 根本不存在的成员。
    最典型的是 String.Trim(char) —— Mono 有单字符重载，真 Framework 只有
    Trim(params char[])。

    mcs 选重载时优先「精确匹配」，于是产出
        callvirt instance string string::Trim(char)
    编译期零错误零警告，但这个 IL 拿到 Windows 上跑直接抛
        MissingMethodException: 找不到方法:"System.String System.String.Trim(Char)"
    实测表现：AutoReside() 一调用就 fatal，载荷永远上不了线。
    更坑的是它在 Linux 上跑 mono 完全正常 —— 本地测不出来。

    -sdk:4.0 拦不住（Mono 的 4.0-api 同样是超集，实测无效）。

解法
    用微软官方发布的引用程序集（只有签名、没有实现，就是给编译器看的
    「API 清单」）替换掉 Mono 的 mscorlib：
        mcs -nostdlib -r:<refs>/mscorlib.dll -r:<refs>/System.dll ...
    那套 dll 里 Trim 只有 char[] 重载，mcs 就只能绑到正确签名，
    超集 API 从源头漏不进来。

    程序集来源：nuget 包 Microsoft.NETFramework.ReferenceAssemblies.net48，
    这是微软官方发布的，内容与 Windows 上 .NET Framework 4.8 的
    reference assemblies 完全一致（就是 VS 里那个 4.8 引用程序集）。

用法
    # 在服务器上直接跑（cs_builder 报错时提示的就是这条）
    python3 tools/install_refs.py

    # 从本地通过 SSH 远程装（推荐，不用登服务器）
    python tools/install_refs.py --remote

    # 只看装没装
    python tools/install_refs.py --check

    # 装到自定义目录
    python3 tools/install_refs.py --dir /opt/mydir

安装位置
    /opt/yitian-refs/x/build/.NETFramework/v4.8
    与 yitian/server/cs_builder.py 的 REFS_CANDIDATES[0] 保持一致。
"""

import os
import sys

sys.stdout.reconfigure(encoding="utf-8")

REF_DIR = "/opt/yitian-refs"
NUPKG_URL = ("https://www.nuget.org/api/v2/package/"
             "Microsoft.NETFramework.ReferenceAssemblies.net48/1.0.3")

# 缺任何一个 mcs 都编不过，所以安装完逐个校验存在性 + 非空。
#
# 这份清单必须与 yitian/server/cs_builder.py 的 REFS_NEEDED 完全一致：
# 那边是真正传给 mcs 的 -r: 参数，这边是「装完能不能用」的验收标准。
# 多列一个构建用不到的 dll（例如 System.Runtime.dll —— 它在 net48 包里
# 位于 Facades/ 子目录，不在 v4.8 根目录）会让 --check 假报警，
# 操作员照着提示反复重装也修不好。
REQUIRED = ("mscorlib.dll", "System.dll", "System.Core.dll",
            "System.Numerics.dll", "System.Drawing.dll")

# 装完后应该落在哪 —— 与 cs_builder.REFS_CANDIDATES 对齐
EXPECT = REF_DIR + "/x/build/.NETFramework/v4.8"


def local_install(ref_dir=REF_DIR):
    """在 Linux 本机安装（在服务器上直接执行时走这条）。"""
    import shutil
    import urllib.request
    import zipfile

    if shutil.which("mcs") is None:
        raise SystemExit(
            "[!] 没找到 mcs。先装 Mono：\n"
            "    apt-get update && apt-get install -y mono-devel")

    os.makedirs(ref_dir, exist_ok=True)
    nupkg = os.path.join(ref_dir, "refs.nupkg")
    print("[1/3] 下载 %s" % NUPKG_URL)
    # nuget.org 有时对裸 urllib 返回 403，加个 UA 就正常
    req = urllib.request.Request(NUPKG_URL, headers={
        "User-Agent": "Mozilla/5.0 (compatible; yitian-installer/1.0)"})
    with urllib.request.urlopen(req, timeout=300) as r, open(nupkg, "wb") as fh:
        shutil.copyfileobj(r, fh)
    print("      -> %d 字节" % os.path.getsize(nupkg))
    if os.path.getsize(nupkg) < 1024 * 1024:
        raise SystemExit("[!] 包太小，多半是被重定向到错误页了，检查网络")

    print("[2/3] 解包")
    with zipfile.ZipFile(nupkg) as zf:
        zf.extractall(os.path.join(ref_dir, "x"))
    os.remove(nupkg)

    print("[3/3] 校验 %s" % EXPECT)
    return verify(EXPECT)


def verify(ref_dir=EXPECT):
    """校验引用程序集目录完整可用。返回目录路径，失败抛 SystemExit。"""
    if not os.path.isdir(ref_dir):
        raise SystemExit("[!] 目录不存在: %s" % ref_dir)
    miss = []
    for f in REQUIRED:
        p = os.path.join(ref_dir, f)
        if not os.path.exists(p) or os.path.getsize(p) < 1024:
            miss.append(f)
    if miss:
        raise SystemExit("[!] 缺少或损坏: %s\n    可用文件: %s"
                         % (", ".join(miss), ", ".join(sorted(
                             x for x in os.listdir(ref_dir) if x.endswith(".dll"))[:20])))
    print("[+] 引用程序集就绪: %s" % ref_dir)
    for f in REQUIRED:
        print("      %-24s %9d 字节" % (f, os.path.getsize(os.path.join(ref_dir, f))))
    return ref_dir


def remote_install():
    """从本地通过 SSH 在服务器上装。"""
    import paramiko

    host = os.environ.get("YJ_HOST", "")
    port = int(os.environ.get("YJ_SSH_PORT", "22"))
    user = os.environ.get("YJ_SSH_USER", "root")
    pwd = os.environ.get("YJ_SSH_PWD", "")
    if not host or not pwd:
        raise SystemExit("[配置缺失] 需要 YJ_HOST 与 YJ_SSH_PWD（可写进 .env）")

    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    print("[*] 连接 %s:%d ..." % (host, port))
    cli.connect(host, port=port, username=user, password=pwd, timeout=30,
                allow_agent=False, look_for_keys=False)

    def run(cmd, timeout=900):
        _i, o, e = cli.exec_command(cmd, timeout=timeout)
        out = o.read().decode("utf-8", "replace")
        err = e.read().decode("utf-8", "replace")
        return o.channel.recv_exit_status(), (out + err).strip()

    try:
        # 把本脚本自身传上去执行 —— 保证远端跑的逻辑与本地完全一致，
        # 不在 SSH 里拼一长串 python -c（引号会被 shell 吃掉）。
        me = os.path.abspath(__file__)
        sftp = cli.open_sftp()
        try:
            sftp.stat("/tmp")
        except IOError:
            pass
        sftp.put(me, "/tmp/yj_install_refs.py")
        sftp.close()
        rc, out = run("python3 /tmp/yj_install_refs.py")
        print(out)
        return rc == 0
    finally:
        cli.close()


def main():
    args = sys.argv[1:]
    if "--remote" in args:
        ok = remote_install()
        sys.exit(0 if ok else 1)

    ref_dir = REF_DIR
    if "--dir" in args:
        ref_dir = args[args.index("--dir") + 1]

    if "--check" in args:
        try:
            verify(os.path.join(ref_dir, "x/build/.NETFramework/v4.8"))
        except SystemExit as ex:
            print(str(ex))
            sys.exit(1)
        return

    local_install(ref_dir)


if __name__ == "__main__":
    main()
