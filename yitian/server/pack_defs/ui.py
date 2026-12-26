# -*- coding: utf-8 -*-
"""能力包 ui 的植入体侧源码字符串（数据文件，由 plugins.py 引用）。"""

# ---------------------------------------------------------------- 交互界面 --
_PACK_UI = r'''
import ctypes, os

def _msgbox(ex, args, emit):
    """弹一个消息框。args: text=内容 title=标题"""
    text = args.get("text") or "系统提示"
    title = args.get("title") or "Windows"
    try:
        ctypes.windll.user32.MessageBoxW(0, text, title, 0x40)
        emit("ok\n".encode())
    except Exception as e:
        emit(("弹窗失败: %s\n" % e).encode(), status=3)


def _open(ex, args, emit):
    """用默认程序打开 URL / 文件。"""
    target = args.get("target")
    if not target:
        emit("缺少 target=\n".encode(), status=3)
        return
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "open", target, None, None, 1)
        emit(("ShellExecute rc=%d\n" % rc).encode())
    except Exception as e:
        emit(("打开失败: %s\n" % e).encode(), status=3)


def _wallpaper(ex, args, emit):
    path = args.get("path")
    if not path or not os.path.exists(path):
        emit("缺少有效的 path=\n".encode(), status=3)
        return
    try:
        ctypes.windll.user32.SystemParametersInfoW(20, 0, path, 3)
        emit("壁纸已更换\n".encode())
    except Exception as e:
        emit(("更换失败: %s\n" % e).encode(), status=3)


COMMANDS = {"msgbox": _msgbox, "open": _open, "wallpaper": _wallpaper}
'''
