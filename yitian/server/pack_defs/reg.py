# -*- coding: utf-8 -*-
"""能力包 reg 的植入体侧源码字符串（数据文件，由 plugins.py 引用）。"""

# ---------------------------------------------------------------- 注册表 --
_PACK_REG = r'''
import winreg, os

_HIVES = {
    "HKCU": "HKEY_CURRENT_USER",
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKU": "HKEY_USERS",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKCC": "HKEY_CURRENT_CONFIG",
}


def _hive(name):
    """把 HKLM 这类缩写映射到 winreg 真实常量名。

    踩过的坑：早期写 getattr(winreg, "HKEY_" + "HKLM") 得到 HKEY_HKLM，
    该属性不存在，getattr 的默认值把它静默降级成 HKCU，于是读
    HKLM\\SOFTWARE\\... 全部报 WinError 2，看着像「键不存在」。
    """
    key = (name or "HKCU").upper().strip()
    attr = _HIVES.get(key, key if key.startswith("HKEY_") else "HKEY_CURRENT_USER")
    return getattr(winreg, attr, winreg.HKEY_CURRENT_USER)


def _regread(ex, args, emit):
    """args: key=<路径> value=<值名> [hive=HKCU|HKLM]

    path/name 是 key/value 的别名，操作员下意识写 path= 的概率很高。
    早期版本直接报 WinError 2，看起来像「注册表项不存在」，极易误判。
    """
    key = args.get("key") or args.get("path")
    name = args.get("value") or args.get("name") or ""
    hive = (args.get("hive") or "HKCU").upper()
    if not key:
        emit("需要 key=<注册表路径>（或 path=）\n".encode(), eof=True, status=3)
        return
    h = _hive(hive)
    try:
        with winreg.OpenKey(h, key, 0, winreg.KEY_READ) as k:
            val, typ = winreg.QueryValueEx(k, name)
        emit(("%s\\%s [%s] = %r\n" % (hive, key, name or "(默认)", val)).encode())
    except Exception as e:
        emit(("读取失败: %s（hive=%s key=%s value=%s）\n"
              % (e, hive, key, name or "(默认)")).encode(), status=3)


def _regwrite(ex, args, emit):
    key = args.get("key") or args.get("path")
    name = args.get("value") or args.get("name") or ""
    data = args.get("data")
    hive = (args.get("hive") or "HKCU").upper()
    if not key or data is None:
        emit("需要 key=<路径>（或 path=）和 data=<值>\n".encode(), status=3)
        return
    h = _hive(hive)
    try:
        with winreg.CreateKeyEx(h, key, 0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(data))
        emit(("已写入 %s\\%s [%s]\n" % (hive, key, name or "(默认)")).encode())
    except Exception as e:
        emit(("写入失败: %s\n" % e).encode(), status=3)


def _regdel(ex, args, emit):
    key = args.get("key") or args.get("path")
    name = args.get("value") or args.get("name") or ""
    hive = (args.get("hive") or "HKCU").upper()
    if not key:
        emit("需要 key=<路径>（或 path=）\n".encode(), status=3)
        return
    h = _hive(hive)
    try:
        with winreg.OpenKey(h, key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        emit(("已删除 %s\\%s [%s]\n" % (hive, key, name or "(默认)")).encode())
    except Exception as e:
        emit(("删除失败: %s\n" % e).encode(), status=3)


COMMANDS = {"regread": _regread, "regwrite": _regwrite, "regdel": _regdel}
'''
