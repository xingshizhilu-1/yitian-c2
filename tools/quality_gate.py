#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""代码质量棘轮门禁（P2-6，纯标准库，存量冻结 + 增量卡严）。

规则（默认阈值）：
    * 单个 Python 函数/方法圈复杂度（McCabe 近似）<= 20；> 20 的存量函数
      必须登记在 tools/quality_baseline.json，且不允许比基线更高；
    * 单个 Python 文件 <= 500 行；> 500 行的存量文件登记基线，且不允许再增长。

用法：
    python tools/quality_gate.py                 # CI 门禁：不通过退出 1
    python tools/quality_gate.py --report        # 只打印统计
    python tools/quality_gate.py --update-baseline  # 维护者显式刷新基线（会提示 diff）

基线只允许通过显式提交来变化（可审计）；新代码不得新增超限函数或让大文件继续变大。
覆盖范围：yitian/ 下全部 .py（tools/、tests/ 不在产品代码门禁内）。
"""
import argparse
import ast
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "tools", "quality_baseline.json")
COMPLEXITY_MAX = 20
FILE_LINES_MAX = 500
SCAN_DIR = os.path.join(ROOT, "yitian")


def complexity(node):
    """McCabe 近似：1 + 分支/循环/异常/布尔运算/推导式条件 的数量。"""
    score = 1
    for sub in ast.walk(node):
        if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While,
                            ast.ExceptHandler, ast.IfExp, ast.Assert)):
            score += 1
        elif isinstance(sub, ast.BoolOp):
            score += max(0, len(sub.values) - 1)
        elif isinstance(sub, ast.comprehension):
            score += len(sub.ifs)
        elif isinstance(sub, getattr(ast, "match_case", ())):
            score += 1
    return score


def analyze_source(src, relpath):
    """返回 (函数复杂度列表 [(key, complexity)], 行数)。"""
    tree = ast.parse(src)
    funcs = []

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + ".")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # 只把最外层函数算一次：嵌套函数单独登记会重复计数
                funcs.append(("%s::%s%s" % (relpath, prefix, child.name), complexity(child)))
                walk(child, prefix + child.name + ".")
            else:
                walk(child, prefix)

    walk(tree, "")
    return funcs, len(src.splitlines())


def scan():
    funcs = {}
    files = {}
    for base, dirs, names in os.walk(SCAN_DIR):
        dirs[:] = [d for d in dirs if d not in ("__pycache__",)]
        for n in sorted(names):
            if not n.endswith(".py"):
                continue
            p = os.path.join(base, n)
            rel = os.path.relpath(p, ROOT).replace("\\", "/")
            with open(p, "r", encoding="utf-8") as fh:
                src = fh.read()
            fns, nlines = analyze_source(src, rel)
            for key, c in fns:
                funcs[key] = c
            files[rel] = nlines
    return funcs, files


def load_baseline():
    if not os.path.exists(BASELINE):
        return {"functions": {}, "files": {}}
    with open(BASELINE, "r", encoding="utf-8") as fh:
        d = json.load(fh)
    return {"functions": d.get("functions", {}), "files": d.get("files", {})}


def check_version_consistency():
    """校验版本号与关键文档口径一致（1.0.9 起纳入默认门禁）。"""
    errs = []

    def read(rel):
        p = os.path.join(ROOT, rel)
        try:
            with open(p, "r", encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            errs.append("缺少文档: %s" % rel)
            return ""

    init = read("yitian/__init__.py")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', init)
    ver = m.group(1) if m else None
    if not ver:
        return ["yitian/__init__.py 未找到 __version__"], None
    readme = read("README.md")
    if ("**版本 %s**" % ver) not in readme:
        errs.append("README.md 缺少 **版本 %s**" % ver)
    ch = read("CHANGELOG.md")
    m2 = re.search(r'^## (\d+\.\d+\.\d+)\s*$', ch, re.M)
    if not m2 or m2.group(1) != ver:
        errs.append("CHANGELOG.md 首个版本段是 %s，应为 %s"
                    % (m2.group(1) if m2 else "无", ver))
    sec = read("SECURITY.md")
    if ("当前 %s" % ver) not in sec:
        errs.append("SECURITY.md 未标注当前版本 %s" % ver)
    man = read("docs/manual.md")
    if ("当前版本：%s" % ver) not in man:
        errs.append("docs/manual.md 未标注 当前版本：%s" % ver)
    arch = read("docs/architecture.md")
    if "Accepted" not in arch:
        errs.append("docs/architecture.md 决策状态未标记 Accepted")
    for bad in ("待签字", "Proposed", "评审稿"):
        if bad in arch:
            errs.append("docs/architecture.md 仍有历史待决残留: %s" % bad)
    return errs, ver


def main(argv):
    ap = argparse.ArgumentParser(description="yitian 代码质量棘轮门禁")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--update-baseline", action="store_true")
    args = ap.parse_args(argv)

    ver_errs, ver = check_version_consistency()
    if ver_errs:
        print("[!] 版本/口径一致性校验失败（%d 项）：" % len(ver_errs))
        for e in ver_errs:
            print("    - " + e)
        return 1
    print("[*] 版本/口径一致性校验 OK（%s）" % ver)

    funcs, files = scan()
    hot_funcs = {k: v for k, v in funcs.items() if v > COMPLEXITY_MAX}
    big_files = {k: v for k, v in files.items() if v > FILE_LINES_MAX}
    print("[*] 扫描 %d 个文件；超复杂度阈值(>%d) 函数 %d 个；超行数阈值(>%d) 文件 %d 个"
          % (len(files), COMPLEXITY_MAX, len(hot_funcs), FILE_LINES_MAX, len(big_files)))

    if args.update_baseline:
        old = load_baseline()
        new = {"functions": dict(sorted(hot_funcs.items())),
               "files": dict(sorted(big_files.items()))}
        with open(BASELINE, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(new, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        added_f = sorted(set(new["functions"]) - set(old["functions"]))
        added_b = sorted(set(new["files"]) - set(old["files"]))
        print("[+] 基线已更新: %s（新增函数 %d、新增文件 %d）"
              % (os.path.relpath(BASELINE, ROOT), len(added_f), len(added_b)))
        for k in added_f[:20]:
            print("    + func", k, new["functions"][k])
        for k in added_b[:20]:
            print("    + file", k, new["files"][k])
        return 0

    if args.report:
        for k, v in sorted(hot_funcs.items(), key=lambda kv: -kv[1])[:15]:
            print("    func %4d  %s" % (v, k))
        for k, v in sorted(big_files.items(), key=lambda kv: -kv[1]):
            print("    file %5d  %s" % (v, k))
        return 0

    baseline = load_baseline()
    bad = []
    for k, v in sorted(hot_funcs.items()):
        if k not in baseline["functions"]:
            bad.append("新增超复杂度函数 %s=%d（上限 %d）：%s" % ("", v, COMPLEXITY_MAX, k))
        elif v > baseline["functions"][k]:
            bad.append("复杂度增长 %s: %d -> %d（基线 %d）"
                       % (k, baseline["functions"][k], v, baseline["functions"][k]))
    for k, v in sorted(big_files.items()):
        if k not in baseline["files"]:
            bad.append("新增超大文件 %s=%d 行（上限 %d）" % (k, v, FILE_LINES_MAX))
        elif v > baseline["files"][k]:
            bad.append("大文件继续增长 %s: %d -> %d 行（基线 %d）；请拆分而不是继续堆"
                       % (k, baseline["files"][k], v, baseline["files"][k]))
    if bad:
        print("[!] 质量门禁不通过（%d 项）：" % len(bad))
        for b in bad:
            print("    - " + b)
        print("修复：拆分/降低复杂度；不要直接刷新 baseline 绕过。")
        return 1
    print("quality gate OK（复杂度基线 %d 个函数 / 大文件基线 %d 个；均未增长，无新增违规）"
          % (len(baseline["functions"]), len(baseline["files"])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
