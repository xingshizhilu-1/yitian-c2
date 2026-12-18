# -*- coding: utf-8 -*-
r"""可移植的 Windows 快捷方式投递（MS-SHLLINK）。

要解决的问题
    生成的 lnk 必须能随文件夹一起发给别人，在任意目录解压后双击即可
    运行同目录里的真身 exe。任何写死打包者本机路径的方案都会失效。

踩过的坑（全部实测）
    1. WScript.Shell 的 TargetPath 一旦给相对路径，会被 IShellLink::SetPath
       按当前进程 cwd 立刻解析成绝对路径存进文件。搬到别的机器必然失效。

    2. 手写 lnk 时省掉 LinkTargetIDList 段 -> ShellExecute 返回 31
       (SE_ERR_NOASSOC)，资源管理器双击无反应。IDList 是强制的。

    3. IDList 里塞一个不存在的路径（哪怕只是临时目录）-> 同样返回 31。
       Shell 会先解析 IDList，解析失败就整个放弃，并不会回退到
       RelativePath。

    4. 只写 RelativePath + LinkInfo、不写 IDList，也不行，见第 2 条。

最终方案
    lnk 的目标是系统自带的 cmd.exe（IDList 与 LocalBasePath 都指向
    C:\Windows\System32\cmd.exe，所有 Windows 机器都有）。真身的启动
    命令放进 Arguments，用相对路径。

    实测：由 lnk 拉起的进程，初始工作目录就是 lnk 所在目录，
    因此 Arguments 里的相对路径能被正确解析。整包搬到任何位置都能跑。

    lnk 内部不含任何打包者本机的路径或用户名。
"""

import base64
import os
import struct
import subprocess
import tempfile
import uuid

_CLSID_SHELLLINK = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le

# LinkFlags
_HAS_LINK_TARGET_ID_LIST = 0x00000001
_HAS_LINK_INFO = 0x00000002
_HAS_NAME = 0x00000004
_HAS_RELATIVE_PATH = 0x00000008
_HAS_WORKING_DIR = 0x00000010
_HAS_ARGUMENTS = 0x00000020
_HAS_ICON_LOCATION = 0x00000040
_IS_UNICODE = 0x00000080

_FILE_ATTRIBUTE_ARCHIVE = 0x00000020
_SW_SHOWNORMAL = 1
_DRIVE_FIXED = 3

_IDL_CACHE = {}

# --------------------------------------------------------------- IDList --
# C:\Windows\System32\cmd.exe 的 LinkTargetIDList，从一台真实 Win10 机器上
# 用 WScript.Shell 生成标准 lnk 后原样抠出来（309 字节）。
#
# 固化 IDList 的原因：提取它唯一可靠的办法是先让 Windows 的 IShellLink
# 生成一个 lnk，再把 IDList 段抄出来，这需要 PowerShell + COM。
# 团队服务器部署在 Linux 上，不固化的话 iso / zip / lnk 三种形态在服务器
# 端全部报找不到 cmd.exe，功能等于废掉。
#
#   这串 IDList 只描述「C 盘 → Windows → System32 → cmd.exe」这条路径，
#   与具体机器无关（每台 Windows 都是这个布局），所有 Win7~Win11 通用。
#   固化之后 lnk 生成变成纯字节拼装，不依赖任何宿主环境。
#
# 兜底：在 Windows 上仍优先走 cmd_idlist() 现场提取，失败才用这份常量
# 万一将来微软改了 shell item 结构，现场提取能自动跟上。
_CMDLET_IDL_B64 = (
    "FAAfUOBP0CDqOmkQotgIACswMJ0ZAC9DOlwAAAAAAAAAAAAAAAAAAAAAAAAAVgAxAAAAAAAZXZqQ"
    "EABXaW5kb3dzAEAACQAEAO++h093SI5dc20uAAAA8GkDAAAAAwAAAAAAAAAAAAAAAAAAALIoGgFX"
    "AGkAbgBkAG8AdwBzAAAAFgBaADEAAAAAAIVdJEMwAFN5c3RlbTMyAABCAAkABADvvodPd0iOXTNs"
    "LgAAAOFxAwAAAAMAAAAAAAAAAAAAAAAAAADjP1AAUwB5AHMAdABlAG0AMwAyAAAAGABWADIAAGwE"
    "ACxbsyogAGNtZC5leGUAQAAJAAQA774sW7Mqjl2zZi4AAAB7GgcAAAACAAAAAACAAAAAAAAAAAAA"
    "EqIPAWMAbQBkAC4AZQB4AGUAAAAWAAAA"
)
_CMDLET_IDL = base64.b64decode(_CMDLET_IDL_B64)


def _system_cmd():
    """lnk 里要写入的 cmd.exe 绝对路径。

    固定成规范大小写而不是读 %SystemRoot%：这条路径只是写进 lnk 的字符串，
    永远不会被本进程打开，而 Windows 路径不区分大小写。固定之后同一份载荷
    在任何机器（Win7 的 C:\\Windows、某些机器的 C:\\WINDOWS、Linux 服务端）
    上生成的 lnk 字节完全一致，便于比对与复现。
    """
    return r"C:\Windows\System32\cmd.exe"


def _wscript_lnk(lnk_path, target, cwd):
    """借 WScript 生成一个标准 lnk，仅用于提取合法 IDList。"""
    ps = (
        "$ErrorActionPreference='Stop'\n"
        "$s = New-Object -ComObject WScript.Shell\n"
        "$l = $s.CreateShortcut('%s')\n"
        "$l.TargetPath = '%s'\n"
        "$l.WorkingDirectory = '%s'\n"
        "$l.Save()\n"
        "Write-Output 'OK'\n"
    ) % (lnk_path.replace("'", "''"), target.replace("'", "''"),
         cwd.replace("'", "''"))
    fd, p = tempfile.mkstemp(suffix=".ps1")
    os.close(fd)
    try:
        with open(p, "w", encoding="utf-8-sig", newline="\r\n") as fh:
            fh.write(ps)
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", p],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=0x08000000)
        if b"OK" not in r.stdout:
            raise RuntimeError("WScript 生成快捷方式失败: %s"
                               % r.stdout.decode("utf-8", "replace")[:300])
    finally:
        try:
            os.remove(p)
        except Exception:
            pass


def cmd_idlist():
    """取 cmd.exe 的合法 IDList。

    非 Windows 环境（团队服务器跑在 Linux 上）直接用固化的那份常量
    否则 iso / zip / lnk 三种投递形态在服务端全部不可用。
    """
    if "cmd" in _IDL_CACHE:
        return _IDL_CACHE["cmd"]

    if os.name != "nt":
        _IDL_CACHE["cmd"] = _CMDLET_IDL
        return _CMDLET_IDL

    cmd = _system_cmd()
    if not os.path.exists(cmd):
        _IDL_CACHE["cmd"] = _CMDLET_IDL
        return _CMDLET_IDL
    tmp = tempfile.mkdtemp(prefix="yj_idl_")
    lnk = os.path.join(tmp, "t.lnk")
    try:
        _wscript_lnk(lnk, cmd, os.path.dirname(cmd))
        with open(lnk, "rb") as fh:
            data = fh.read()
        flags = struct.unpack("<I", data[20:24])[0]
        if not (flags & _HAS_LINK_TARGET_ID_LIST):
            raise RuntimeError("WScript 产物缺少 IDList")
        size = struct.unpack("<H", data[0x4C:0x4E])[0]
        idl = data[0x4C + 2:0x4C + 2 + size]
        if not idl.endswith(b"\x00\x00"):
            raise RuntimeError("IDList 未以终止符结尾")
        _IDL_CACHE["cmd"] = idl
        return idl
    except Exception:
        # 现场提取失败（组策略禁 COM、无 PowerShell 等）→ 退回常量
        _IDL_CACHE["cmd"] = _CMDLET_IDL
        return _CMDLET_IDL
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------- 结构拼装 --
def _strdata(text):
    return struct.pack("<H", len(text)) + text.encode("utf-16-le")


def _header(flags, icon_index=0):
    h = struct.pack("<I", 0x4C) + _CLSID_SHELLLINK
    h += struct.pack("<II", flags, _FILE_ATTRIBUTE_ARCHIVE)
    h += struct.pack("<QQQ", 0, 0, 0)
    h += struct.pack("<Ii", 0, icon_index)
    h += struct.pack("<I", _SW_SHOWNORMAL)
    h += struct.pack("<HHI", 0, 0, 0)
    h += struct.pack("<I", 0)
    assert len(h) == 0x4C, len(h)
    return h


def _link_info(abs_target):
    """LinkInfo：VolumeID + 绝对 LocalBasePath（指向系统 cmd.exe）。

    注意 LocalBasePath 是 ANSI（系统代码页）字符串。Windows 上 `mbcs` 就是
    当前 ANSI 代码页；Linux 上没有 mbcs 编解码器，直接 encode 会抛
    LookupError。而这里的目标恒为 `C:\\Windows\\System32\\cmd.exe`，纯 ASCII，
    所以非 Windows 环境退回 latin-1（对 ASCII 逐字节等价）。
    """
    volume_id = struct.pack("<IIII", 17, _DRIVE_FIXED, 0, 0x10) + b"\x00"
    try:
        raw = abs_target.encode("mbcs")
    except (LookupError, UnicodeEncodeError):
        raw = abs_target.encode("latin-1", "replace")
    local_base = raw + b"\x00"
    common_suffix = b"\x00"
    hs = 0x1C
    vol_off = hs
    lbp_off = hs + len(volume_id)
    cps_off = lbp_off + len(local_base)
    size = cps_off + len(common_suffix)
    head = struct.pack("<IIIIIII", size, hs, 0x01, vol_off, lbp_off, 0, cps_off)
    return head + volume_id + local_base + common_suffix


def build_lnk(relative_exe, arguments="", description="", icon=None,
              icon_index=0, working_dir="", extra_args=""):
    """构造指向「系统 cmd.exe + 相对路径真身」的 lnk。

    relative_exe  相对 lnk 所在目录的真身路径，如 "_cache\\msedge_a1.exe"
    arguments     额外命令行参数（会拼在真身路径后面）
    icon          图标路径；留空则用 cmd.exe 默认图标（不好看，建议给）
    working_dir   留空即可，实测 lnk 拉起的进程 cwd 就是 lnk 所在目录
    """
    cmd = _system_cmd()
    idl = cmd_idlist()

    # /c start "" "<rel>" [args] ，start 让 cmd 立即返回，不留黑窗
    rel = relative_exe
    launch = '/c start "" "%s"' % rel
    if arguments:
        launch += " " + arguments
    if extra_args:
        launch += " " + extra_args

    flags = (_HAS_LINK_TARGET_ID_LIST | _HAS_LINK_INFO | _IS_UNICODE
             | _HAS_ARGUMENTS)
    if description:
        flags |= _HAS_NAME
    if working_dir:
        flags |= _HAS_WORKING_DIR
    if icon:
        flags |= _HAS_ICON_LOCATION

    out = _header(flags, icon_index)
    out += struct.pack("<H", len(idl)) + idl
    out += _link_info(cmd)

    # StringData 顺序固定：NAME -> RELATIVE_PATH -> WORKING_DIR
    #                    -> ARGUMENTS -> ICON_LOCATION
    if description:
        out += _strdata(description)
    if working_dir:
        out += _strdata(working_dir)
    out += _strdata(launch)
    if icon:
        out += _strdata(icon)
    return out


def write_lnk(lnk_path, relative_exe, **kw):
    data = build_lnk(relative_exe, **kw)
    os.makedirs(os.path.dirname(os.path.abspath(lnk_path)) or ".", exist_ok=True)
    with open(lnk_path, "wb") as fh:
        fh.write(data)
    return lnk_path


def read_target(lnk_path):
    """用 Shell COM 读回字段，仅供自检。"""
    ps = (
        "$ErrorActionPreference='Stop'\n"
        "$s = New-Object -ComObject WScript.Shell\n"
        "$r = $s.CreateShortcut('%s')\n"
        "Write-Output ('TARGET=' + $r.TargetPath)\n"
        "Write-Output ('ARGS=' + $r.Arguments)\n"
        "Write-Output ('ICON=' + $r.IconLocation)\n"
    ) % lnk_path.replace("'", "''")
    fd, p = tempfile.mkstemp(suffix=".ps1")
    os.close(fd)
    try:
        with open(p, "w", encoding="utf-8-sig", newline="\r\n") as fh:
            fh.write(ps)
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", p],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=0x08000000)
        return r.stdout.decode("utf-8", "replace").strip()
    finally:
        try:
            os.remove(p)
        except Exception:
            pass
