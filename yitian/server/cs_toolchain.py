# -*- coding: utf-8 -*-
"""C# 工具链发现（1.1.2 自 cs_builder.py 拆出）：csc/mcs 与官方引用程序集定位。

cs_builder（编译）与 cs_packer（加壳再编译）都依赖本模块，避免二者互相 import 形成循环。
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))

CSC_CANDIDATES = [
    r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe",
    r"C:\Windows\Microsoft.NET\Framework64\v3.5\csc.exe",
    r"C:\Windows\Microsoft.NET\Framework\v3.5\csc.exe",
]


# 官方 .NET Framework 引用程序集目录。
#
# 必须有这个替代 mscorlib，不能直接用 Mono 自带的：Mono 的 mscorlib 是
# 超集，多出一批 .NET Framework 没有的成员。典型是 String.Trim(char)：
# mcs 编译时优先精确匹配，产出 `callvirt string::Trim(char)`，在 Windows
# 上运行时抛 MissingMethodException，载荷永远上不了线。
#
#   更隐蔽的是：编译期零错误零警告，问题只在运行时暴露，
#   且只在 Windows 上暴露（Linux 上跑 mono 反而正常）。
#
#   解法是用微软官方的引用程序集编译：那套 dll 里 Trim 只有 char[] 重载，
#   mcs 就只能绑到正确签名，从源头杜绝 Mono 超集泄漏。
#
# 部署方式：tools/install_refs.py 下载 nuget 包并解压到这里。
REFS_CANDIDATES = [
    "/opt/yitian-refs/x/build/.NETFramework/v4.8",
    "/opt/yitian-refs/x/build/.NETFramework/v4.7.2",
    os.path.join(os.path.dirname(HERE), "refs", "v4.8"),
]

# 编译时需要的引用程序集（缺一个就编不过）。
REFS_NEEDED = ("mscorlib.dll", "System.dll", "System.Core.dll",
               "System.Numerics.dll", "System.Drawing.dll")


def find_refs():
    """返回可用的官方引用程序集目录，没有则 None。"""
    for d in REFS_CANDIDATES:
        if all(os.path.exists(os.path.join(d, f)) for f in REFS_NEEDED):
            return d
    return None


def find_csc():
    """定位 C# 编译器。返回 (路径, 是否 mono)。

    Windows 用系统自带 csc.exe（.NET Framework 4.0+，随系统预装）。
    Linux 没有 csc.exe，改用 Mono 的 mcs，它同样能产出
    「PE32+ for MS Windows (GUI) Mono/.Net assembly」，也就是能在
    Windows 上直接双击运行的 exe。这是让网页端在 Linux 服务器上
    也能生成 C# 载荷的关键：不必把构建机绑定在某台 Windows 上。

    注意：用 mcs 时必须配合 find_refs() 返回的官方引用程序集，
    否则会踩 Mono 超集 API 的坑（见 REFS_CANDIDATES 注释）。
    """
    for p in CSC_CANDIDATES:
        if os.path.exists(p):
            return p, False
    import shutil as _sh
    mcs = _sh.which("mcs")
    if mcs:
        return mcs, True
    return None, False
