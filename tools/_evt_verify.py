# -*- coding: utf-8 -*-
"""用修正后的 XPath 实测命中情况（从源码里读，不手抄）。"""
import io
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_ops():
    src = io.open(os.path.join(ROOT, "yitian", "implant", "ops.py"),
                  encoding="utf-8").read()
    blk = src.split("_EVT_TRIGGERS = {", 1)[1].split("\n}", 1)[0]
    out = []
    # 形如  "key": ("Channel",\n "*[XPath]",\n "desc", True),
    for m in re.finditer(
            r'"(\w+)":\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(True|False)',
            blk):
        out.append((m.group(1), m.group(2), m.group(3), m.group(4)))
    return out


def probe(channel, xpath):
    p = subprocess.run(
        ["wevtutil", "qe", channel, "/q:" + xpath, "/c:3", "/rd:true", "/f:text"],
        capture_output=True, text=True, errors="ignore", timeout=120)
    out = (p.stdout or "") + (p.stderr or "")
    if p.returncode != 0:
        low = out.lower()
        if "no events" in low or "找不到" in out or "0 events" in low:
            return 0, ""
        return -1, out.strip().splitlines()[0][:90] if out.strip() else "?"
    names = re.findall(r"Provider Name:\s*(.+)", out)
    eids = re.findall(r"Event ID:\s*(\d+)", out)
    return len(eids), ", ".join(sorted(set(n.strip() for n in names)))


def main():
    trig = load_ops()
    print("从源码读到 %d 条触发器\n" % len(trig))
    print("%-10s %-46s %s" % ("触发器", "通道", "命中"))
    print("-" * 100)
    bad = []
    for key, chan, xp, desc in trig:
        try:
            n, info = probe(chan, xp)
        except Exception as exc:
            print("%-10s %-46s 异常 %s" % (key, chan[:44], exc))
            bad.append(key)
            continue
        if n < 0:
            print("%-10s %-46s 通道不可用: %s" % (key, chan[:44], info))
            bad.append(key)
        elif n == 0:
            print("%-10s %-46s 0 条 <- 仍是摆设" % (key, chan[:44]))
            bad.append(key)
        else:
            print("%-10s %-46s %d 条  %s" % (key, chan[:44], n, info[:40]))
    print("")
    print("结论: %s" % ("全部可触发" if not bad else "仍有问题 -> " + ", ".join(bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
