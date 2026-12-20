# -*- coding: utf-8 -*-
"""产物体积记录。

控制台和说明书上写的「加壳约 156 KB」这类数字，以前是手写死的。
载荷每加一点功能就变大，数字没人跟着改，页面就一直骗人。

这里的做法：每次真正构建成功，把产物的真实字节数记到数据目录下的
sizes.json；前端读 /api/env 拿这些数字渲染。构建过什么就显示什么，
没构建过的形态显示「未构建」而不是编一个数出来。

为什么不直接写死一个「比较新」的数字：载荷体积取决于壳的压缩率、
csc 的优化程度、引用了哪些 BCL 程序集，同一个源码在 .NET 4.0 和
4.8 上编出来能差几十 KB。写死的数字永远追不上。

文件格式：{"cs": 159744, "cs_raw": 373760, "linux": 75431, "apk": 37259}
键是形态名，值是字节数。损坏或不存在时当作空字典，不影响构建。
"""
import json
import os
import threading

_LOCK = threading.Lock()

# 形态名 -> 前端展示用的中文标签
LABELS = {
    "cs": "C# 加壳",
    "cs_raw": "C# 裸编译",
    "linux": "Linux py",
    "apk": "Android APK",
}


def _path(cfg):
    """sizes.json 与 server.json 同目录，跟着 YJ_HOME 走。"""
    base = os.path.dirname(getattr(cfg, "path", "") or "") or "."
    return os.path.join(base, "sizes.json")


def load(cfg):
    """读已记录体积。任何异常都返回空字典——这只是个展示用的数字，
    坏了不该让构建或者页面挂掉。"""
    try:
        with open(_path(cfg), "r", encoding="utf-8") as fh:
            d = json.load(fh)
        if not isinstance(d, dict):
            return {}
        # 只认整数，防止手工编辑写进字符串把前端搞出 NaN
        return {k: int(v) for k, v in d.items() if isinstance(v, (int, float))}
    except Exception:
        return {}


def record(cfg, form, nbytes):
    """记下一个形态的产物体积。form 取 LABELS 的键。"""
    try:
        n = int(nbytes)
    except Exception:
        return
    if n <= 0:
        return
    with _LOCK:
        d = load(cfg)
        if d.get(form) == n:
            return          # 没变就不写盘，省一次 fsync
        d[form] = n
        try:
            p = _path(cfg)
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            tmp = p + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(d, fh, indent=2, sort_keys=True)
            os.replace(tmp, p)
        except Exception:
            # 记不下来就算了，构建本身是成功的，不能因为写展示数据失败就报错
            pass


def human(nbytes):
    """字节数转成人看的字符串，与前端那个 fmtSize 保持同一套进位。"""
    try:
        n = float(nbytes)
    except Exception:
        return ""
    if n < 1024:
        return "%d B" % int(n)
    if n < 1048576:
        return "%.1f KB" % (n / 1024.0)
    return "%.1f MB" % (n / 1048576.0)
