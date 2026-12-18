# -*- coding: utf-8 -*-
"""控制台静态结构检查。

盯三件事：
  1. $("xxx") 引用的 id 是否都真实存在于 HTML
  2. 每个 .pane 是否都有对应页签，页签是否都有对应 pane
  3. div 标签是否配对、内联 JS 是否语法正确
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(ROOT, "yitian", "server", "console.html")


def main():
    src = open(HTML, encoding="utf-8").read()
    bad = []

    ids = set(re.findall(r'\bid="([^"]+)"', src))
    refs = set(re.findall(r'\$\("([^"]+)"\)', src))
    # 动态拼接的 id（如 id + "-sub"）没法静态查，排除带 + 的
    missing = sorted(r for r in refs if r not in ids)
    print("id 定义 %d 个，$() 引用 %d 个" % (len(ids), len(refs)))
    if missing:
        bad.append("引用了不存在的 id: %s" % missing)

    panes = set(re.findall(r'id="p-([a-z]+)"', src))
    tabs = set(re.findall(r'data-tab="([a-z]+)"', src))
    print("pane: %s" % sorted(panes))
    print("tab : %s" % sorted(tabs))
    if panes != tabs:
        bad.append("pane/tab 不一致: pane-only=%s tab-only=%s"
                   % (sorted(panes - tabs), sorted(tabs - panes)))

    # 默认只能有一个 pane 带 on
    on_panes = re.findall(r'class="pane on" id="p-([a-z]+)"', src)
    print("默认 pane: %s" % on_panes)
    if len(on_panes) != 1:
        bad.append("默认 on 的 pane 有 %d 个: %s" % (len(on_panes), on_panes))

    o = src.count("<div")
    c = src.count("</div>")
    print("div %d / %d" % (o, c))
    if o != c:
        bad.append("div 不配对: %d vs %d" % (o, c))

    # 抽出最后一个 <script> 块做 node --check
    blocks = re.findall(r"<script[^>]*>(.*?)</script>", src, re.S)
    js = max(blocks, key=len) if blocks else ""
    tmp = os.path.join(ROOT, "_chk.js")
    open(tmp, "w", encoding="utf-8").write(js)
    r = subprocess.run(["node", "--check", tmp], capture_output=True, text=True)
    os.remove(tmp)
    print("node --check: exit=%d" % r.returncode)
    if r.returncode != 0:
        bad.append("JS 语法错误: %s" % (r.stderr.strip()[:400]))

    # 残留引用：上一版总览的痕迹
    for dead in ("dash-hosts", "dash-events", "dash-ev-count", "k-alive",
                 "k-tasks", "k-builds", "k-loot", "dash-guide", "dash-build",
                 "data-dash-go", "renderDash(", "renderDashEvents", "setKpi("):
        if dead in src:
            bad.append("残留旧代码: %s" % dead)

    print("-" * 60)
    if bad:
        for b in bad:
            print("FAIL " + b)
        return 1
    print("PASS 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
