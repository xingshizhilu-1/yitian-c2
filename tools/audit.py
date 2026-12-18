"""静态审计：找未定义名、未使用导入、可疑模式。

不依赖第三方库，只用 ast + symtable。目标是把「读代码读漏」的风险降到最低。
"""
import ast
import builtins
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP = {"_out", "__pycache__", ".git", "node_modules", "_android", "_usbtest", "loadtest"}

BUILTINS = set(dir(builtins))


def iter_py():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for fn in filenames:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


class Scope:
    def __init__(self, kind, parent):
        self.kind = kind
        self.parent = parent
        self.names = set()
        self.globals = set()

    def add(self, n):
        self.names.add(n)

    def has(self, n):
        s = self
        while s:
            if n in s.names:
                return True
            s = s.parent
        return False


def check_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        src = fh.read()
    try:
        tree = ast.parse(src, path)
    except SyntaxError as ex:
        return ["SYNTAX %s:%s %s" % (path, ex.lineno, ex.msg)], [], []

    imports = {}      # name -> lineno
    used = set()
    allnames = set()
    undefined = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                nm = a.asname or a.name.split(".")[0]
                imports[nm] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.name == "*":
                    continue
                nm = a.asname or a.name
                imports[nm] = node.lineno
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load):
                used.add(node.id)
            else:
                allnames.add(node.id)
        elif isinstance(node, ast.Attribute):
            pass
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            allnames.add(node.name)
        elif isinstance(node, ast.arg):
            allnames.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            allnames.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for n in node.names:
                allnames.add(n)
        elif isinstance(node, ast.alias):
            pass

    # 递归收集所有被赋值的名字（含 for 目标、with as、comprehension）
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            allnames.add(node.id)
        if isinstance(node, ast.ExceptHandler) and node.name:
            allnames.add(node.name)
        if isinstance(node, ast.Attribute):
            pass

    # 未使用导入：名字从未以 Load 形式出现，且模块里没有 __all__ 引用
    has_all = "__all__" in src
    unused = []
    for nm, ln in imports.items():
        if nm in used:
            continue
        if has_all and ("'%s'" % nm) in src:
            continue
        unused.append("%s:%d %s" % (os.path.relpath(path, ROOT), ln, nm))

    # 未定义名：Load 但从未 Store/def/arg/import/builtin
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            n = node.id
            if n in allnames or n in imports or n in BUILTINS:
                continue
            undefined.append("%s:%d %s" % (os.path.relpath(path, ROOT), node.lineno, n))

    # 可疑模式
    suspicious = []
    for node in ast.walk(tree):
        # 裸 except: 后面什么都不做
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                suspicious.append("%s:%d bare-except-pass" % (os.path.relpath(path, ROOT), node.lineno))
        # 可变默认参数
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.args.defaults + [x for x in node.args.kw_defaults if x]:
                if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                    suspicious.append("%s:%d mutable-default %s" % (
                        os.path.relpath(path, ROOT), node.lineno, node.name))
        # == None / != None
        if isinstance(node, ast.Compare):
            for op, comp in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and comp.value is None:
                    suspicious.append("%s:%d none-compare" % (os.path.relpath(path, ROOT), node.lineno))
        # open() 未用 with（粗略：调用 open 且不在 with 的 items 里）
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open":
            suspicious.append("%s:%d open-call" % (os.path.relpath(path, ROOT), node.lineno))
        # except 里 return None 吞掉异常后继续用变量
        # f-string 里用 == 比较
        # time.sleep 在 async def 里
        if isinstance(node, ast.AsyncFunctionDef):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    if sub.func.attr in ("sleep",) and isinstance(sub.func.value, ast.Name) and sub.func.value.id == "time":
                        suspicious.append("%s:%d time.sleep-in-async" % (os.path.relpath(path, ROOT), sub.lineno))

    return [], unused, undefined, suspicious


def main():
    all_unused, all_undef, all_susp = [], [], []
    for p in iter_py():
        r = check_file(p)
        if len(r) == 3 and r[0]:
            print("\n".join(r[0]))
            continue
        _, unused, undef, susp = r
        all_unused += unused
        all_undef += undef
        all_susp += susp

    print("=== 未定义名 (%d) ===" % len(all_undef))
    for x in all_undef:
        print("  " + x)
    print("=== 未使用导入 (%d) ===" % len(all_unused))
    for x in all_unused:
        print("  " + x)
    print("=== 可疑模式 (%d) ===" % len(all_susp))
    for x in all_susp:
        print("  " + x)


if __name__ == "__main__":
    main()
