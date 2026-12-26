#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""分层架构门禁（1.1.2）。

检查 yitian 包的模块级依赖（函数内延迟 import 不视为模块加载期依赖）：
  1. common 不得依赖 server / implant（内核对上层零反向依赖）；
  2. implant 不得依赖 server（植入体可独立打包，不能反向引用服务端）；
  3. server 非 api 模块不得依赖 server.api（API 是适配层，域层不反向依赖）；
  4. implant 子模块不得依赖门面 agent（agent 只做组合与兼容导出）；
  5. 模块级 import 不得成环（允许函数内延迟 import 作为打破循环的手段）。
退出码 0 = 通过；1 = 有违规。
"""
import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "yitian")


def load_modules():
    mods = {}
    for base, dirs, files in os.walk(PKG):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for fn in files:
            if not fn.endswith(".py"):
                continue
            p = os.path.join(base, fn)
            rel = os.path.relpath(p, ROOT).replace("\\", "/")
            if rel.endswith("/__init__.py"):
                mod = rel[:-12].replace("/", ".")
            else:
                mod = rel[:-3].replace("/", ".")
            mods[mod] = p
    return mods


MODS = load_modules()


def resolve_imports(mod, path):
    tree = ast.parse(open(path, encoding="utf-8").read())
    out = set()
    for node in tree.body:  # 只看模块顶层（加载期）import
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in MODS:
                    out.add(a.name)
                elif a.name.startswith("yitian."):
                    pref = [m for m in MODS if a.name.startswith(m + ".")]
                    if pref:
                        out.add(max(pref, key=len))
        elif isinstance(node, ast.ImportFrom):
            is_pkg = mod in MODS and MODS[mod].endswith("__init__.py")
            pkg_parts = mod.split(".") if is_pkg else mod.split(".")[:-1]
            if node.level:
                up = node.level - 1
                base_parts = pkg_parts[:len(pkg_parts) - up] if up else pkg_parts
                full = ".".join(base_parts + ([node.module] if node.module else []))
            else:
                full = node.module or ""
            if node.module is not None:
                if full and full in MODS:
                    out.add(full)
                elif full.startswith("yitian."):
                    pref = [m for m in MODS if full.startswith(m + ".")]
                    if pref:
                        out.add(max(pref, key=len))
            # 别名可能本身是子模块（from . import protocol_v4 as _v4）
            for a in node.names:
                cand = (full + "." + a.name) if full else a.name
                if cand in MODS:
                    out.add(cand)
    out.discard(mod)
    return out


def find_cycles(edges):
    index = [0]
    stack = []
    on = set()
    idx = {}
    low = {}
    sccs = []

    def strong(v):
        idx[v] = low[v] = index[0]
        index[0] += 1
        stack.append(v)
        on.add(v)
        for w in edges.get(v, ()):
            if w not in idx:
                strong(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], idx[w])
        if low[v] == idx[v]:
            comp = []
            while True:
                w = stack.pop()
                on.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    sys.setrecursionlimit(10000)
    for v in edges:
        if v not in idx:
            strong(v)
    return sccs


def check():
    edges = {m: resolve_imports(m, p) for m, p in MODS.items()}
    bad = []
    for m, deps in sorted(edges.items()):
        for d in sorted(deps):
            if m.startswith("yitian.common.") and (d.startswith("yitian.server") or d.startswith("yitian.implant")):
                bad.append("内核对上层反向依赖: %s -> %s" % (m, d))
            if m.startswith("yitian.implant.") and d.startswith("yitian.server"):
                bad.append("植入体反向依赖服务端: %s -> %s" % (m, d))
            # Server 分层：common/domain/listeners/builders 不依赖适配层；api 与 cli 同属入口适配层，
            # CLI 允许复用 api 客户端（这是入口层内部依赖，不是域层反向依赖）。
            if m.startswith("yitian.server.") and not (m.startswith("yitian.server.api")
                                                       or m.startswith("yitian.server.cli")) \
                    and d.startswith("yitian.server.api"):
                bad.append("服务端域层反向依赖 API 适配层: %s -> %s" % (m, d))
            if m.startswith("yitian.implant.") and m != "yitian.implant.agent" \
                    and d == "yitian.implant.agent":
                bad.append("implant 子模块反向依赖门面 agent: %s -> %s" % (m, d))
    for comp in find_cycles(edges):
        bad.append("模块级循环依赖: " + " <-> ".join(comp))
    return edges, bad


def main():
    edges, bad = check()
    if bad:
        print("[!] 架构边界检查不通过（%d 项）：" % len(bad))
        for b in bad:
            print("    - " + b)
        return 1
    print("arch check OK（%d 个模块；分层依赖方向正确、模块级无循环依赖）" % len(MODS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
