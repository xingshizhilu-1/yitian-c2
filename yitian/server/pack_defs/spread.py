# -*- coding: utf-8 -*-
"""能力包 spread 的植入体侧源码字符串（数据文件，由 plugins.py 引用）。"""

# ---------------------------------------------------------------- 横向传播 --
_PACK_SPREAD = r'''
"""传播能力包：薄封装，复用执行器内置的 spread 实现（避免重复实现）。"""

def _run(ex, args, emit, mode):
    a = dict(args or {})
    a["mode"] = mode
    ex._cmd_spread(a, emit)


def _lan(ex, args, emit):
    _run(ex, args, emit, "lan")


def _usb(ex, args, emit):
    _run(ex, args, emit, "usb")


def _smb(ex, args, emit):
    _run(ex, args, emit, "smb")


def _lateral(ex, args, emit):
    _run(ex, args, emit, "auto")


COMMANDS = {"lan": _lan, "usb": _usb, "smb": _smb, "lateral": _lateral}
'''
