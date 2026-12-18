# -*- coding: utf-8 -*-
"""验证 /api/deliver 的路径收敛 _confine()。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.server.api import _confine  # noqa: E402


def main():
    base = tempfile.mkdtemp(prefix="yj_conf_")
    os.makedirs(os.path.join(base, "_bait"), exist_ok=True)
    good = os.path.join(base, "yj_ok.exe")
    open(good, "wb").write(b"MZ")

    cases = [
        # (输入, 期望是否为 None)
        ("yj_ok.exe", False),                 # 正常文件名
        (good, False),                        # 绝对路径但就在 base 内
        ("../../etc/passwd", None),           # 相对穿越 -> 被 basename 化后落在 base
        ("/etc/passwd", None),                # 绝对路径穿越
        ("C:\\Windows\\System32\\config\\SAM", None),
        ("..\\..\\windows\\win.ini", None),
        ("", None),
        ("   ", None),
        (None, None),
    ]
    bad = 0
    for raw, expect in cases:
        got = _confine(base, raw)
        # 关键断言：结果要么是 None，要么必须真在 base 目录内
        if got is not None:
            inside = (got == os.path.realpath(base) or
                      got.startswith(os.path.realpath(base) + os.sep))
            if not inside:
                print("[FAIL] 逃逸! %r -> %s" % (raw, got))
                bad += 1
                continue
        print("[ok] %-42r -> %s" % (raw, got))

    # 明确验证穿越被阻断：basename 化之后应落在 base 内且不等于 /etc/passwd
    for evil in ("/etc/passwd", "../../../etc/shadow",
                 "C:\\Windows\\win.ini"):
        got = _confine(base, evil)
        assert got is None or got.startswith(os.path.realpath(base) + os.sep), \
            "穿越未被阻断: %r -> %r" % (evil, got)
    print("\n[+] 所有穿越输入都被收敛到 base 内")

    # bait 子目录
    got = _confine(os.path.join(base, "_bait"), "/etc/passwd")
    assert got is None or got.startswith(os.path.realpath(base) + os.sep), got
    print("[+] bait 子目录同样收敛正确")

    print("\nRESULT: ALL PASS" if bad == 0 else "\nRESULT: %d FAIL" % bad)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
