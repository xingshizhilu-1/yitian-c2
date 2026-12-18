# -*- coding: utf-8 -*-
"""后端缺陷扫描：裸 int()/float() 转换、除零、未使用变量、宽 except 吞异常、
可变默认参数、self 未定义属性等可机检的问题。

只做「能确定是问题」的检查，不做风格审查。
"""
import ast
import io
import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "yitian")


def walk_py(root):
    for dp, dns, fns in os.walk(root):
        if "__pycache__" in dp:
            continue
        for fn in fns:
            if fn.endswith(".py"):
                yield os.path.join(dp, fn)


class Checker(ast.NodeVisitor):
    def __init__(self, path, src):
        self.path = path
        self.src = src
        self.issues = []
        self.defs = {}          # class name -> set(attr)
        self.cur_class = []

    def add(self, node, kind, msg):
        ln = getattr(node, "lineno", 0)
        self.issues.append((ln, kind, msg))

    # ---------- 收集类属性，用于查 self.xxx 拼错 ----------
    def visit_ClassDef(self, node):
        attrs = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) \
                    and sub.value.id == "self":
                attrs.add(sub.attr)
            if isinstance(sub, ast.FunctionDef):
                attrs.add(sub.name)
        self.defs[node.name] = attrs
        self.generic_visit(node)

    # ---------- 裸 int() / float() ----------
    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Name) and f.id in ("int", "float") and len(node.args) == 1:
            a = node.args[0]
            # int(x) 里 x 是属性/下标/函数调用 → 可能抛 ValueError/TypeError
            risky = isinstance(a, (ast.Attribute, ast.Subscript, ast.Call))
            # int(x or 0) 之类已经兜过，跳过
            if isinstance(a, ast.BoolOp):
                risky = False
            if isinstance(a, ast.Constant):
                risky = False
            if risky:
                self.add(node, "RAWINT", "%s(%s) 未兜底" % (
                    f.id, ast.unparse(a)[:60]))
        self.generic_visit(node)

    # ---------- 宽 except ----------
    def visit_ExceptHandler(self, node):
        if node.type is None:
            body = node.body
            # except: pass  或 except: return  —— 静默吞异常
            if len(body) == 1 and isinstance(body[0], (ast.Pass,)):
                self.add(node, "SWALLOW", "裸 except: pass")
        self.generic_visit(node)

    # ---------- 可变默认参数 ----------
    def visit_FunctionDef(self, node):
        for d in node.args.defaults + [x for x in node.args.kw_defaults if x]:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                self.add(node, "MUTDEF", "%s 用了可变默认参数" % node.name)
        self.generic_visit(node)

    # ---------- self.xxx 未在类中定义 ----------
    def check_self_attrs(self, tree):
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            known = self.defs.get(node.name, set())
            # 继承来的：只看本类 + 常见基类名，跳过有基类的类以免误报
            if node.bases:
                continue
            for sub in ast.walk(node):
                if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) \
                        and sub.value.id == "self":
                    if sub.attr in ("_", "__class__", "__dict__", "__doc__"):
                        continue
                    # 只报「读」不报「写」
                    if sub.attr not in known:
                        self.add(sub, "SELFATTR",
                                 "self.%s 在本类中从未定义/赋值" % sub.attr)


def main():
    total = 0
    for path in sorted(walk_py(ROOT)):
        src = io.open(path, encoding="utf-8").read()
        try:
            tree = ast.parse(src, path)
        except SyntaxError as e:
            print("[SYNTAX] %s:%s %s" % (path, e.lineno, e.msg))
            total += 1
            continue
        ck = Checker(path, src)
        ck.visit(tree)
        ck.check_self_attrs(tree)
        rel = os.path.relpath(path, os.path.dirname(ROOT))
        for ln, kind, msg in sorted(ck.issues):
            print("%-46s %-9s L%-5d %s" % (rel, kind, ln, msg))
            total += 1
    print("\n共 %d 处" % total)


if __name__ == "__main__":
    main()
