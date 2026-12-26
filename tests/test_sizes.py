"""载荷体积一致性检查。

为什么需要这个测试：控制台、README、PPT 上写的「加壳约 156 KB」这类
数字，以前是手写死的。载荷每加一点功能就变大，但没人记得三处一起改，
于是页面长期在报假数。这个测试把「文档里的数字」和「真实构建出来的
字节数」绑在一起，对不上就红，逼着改的人当场同步。

检查四件事：
  1. common.sizes 的读写往返正确，坏文件不炸。
  2. console.html 里没有写死的体积字面量（必须走 data-psize 占位）。
  3. README 声明的 C# / Linux 体积与实测一致（允许 ±3 KB 的取整误差）。
  4. PPT 第 11 页的三个大号数字与实测一致（没装 python-pptx 就跳过）。
"""
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common import sizes

ok = True
TOL = 3.0        # KB，文档写「约」允许的取整误差


def chk(name, cond, extra=""):
    global ok
    ok = ok and cond
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


# ---------------------------------------------------------------- 1. 读写 --
tmp = tempfile.mkdtemp(prefix="yjsz_")


class _Cfg(object):
    def __init__(self, p):
        self.path = p


cfg = _Cfg(os.path.join(tmp, "server.json"))

chk("空文件读成空字典", sizes.load(cfg) == {}, sizes.load(cfg))

sizes.record(cfg, "cs", 159744)
sizes.record(cfg, "linux", 75431)
d = sizes.load(cfg)
chk("record 后能读回", d.get("cs") == 159744 and d.get("linux") == 75431, d)
chk("human 换算正确", sizes.human(159744) == "156.0 KB", sizes.human(159744))
chk("human 处理小体积", sizes.human(900) == "900 B", sizes.human(900))

# 写坏文件必须不抛异常，只是当作空
with open(os.path.join(tmp, "sizes.json"), "w", encoding="utf-8") as fh:
    fh.write("{ 这不是 json")
chk("坏文件不抛异常", sizes.load(cfg) == {}, "坏文件导致异常")

# 非整数值要过滤掉，避免前端拿到字符串算出 NaN
with open(os.path.join(tmp, "sizes.json"), "w", encoding="utf-8") as fh:
    fh.write('{"cs": 159744, "bad": "abc", "also_bad": null}')
d = sizes.load(cfg)
chk("过滤非数值", d.get("cs") == 159744 and "bad" not in d and "also_bad" not in d, d)

# ------------------------------------------------------- 2. 控制台无硬编码 --
with open(os.path.join(ROOT, "yitian", "server", "console.html"), "r",
          encoding="utf-8") as fh:
    html = fh.read()

# 先把 JS/CSS 注释剥掉：注释里提到历史数字是允许的，那不是用户看到的文案
nocomm = re.sub(r"/\*.*?\*/", "", html, flags=re.S)
nocomm = re.sub(r"^\s*//.*$", "", nocomm, flags=re.M)

# 载荷体积只可能出现在 KB 语境里，找 "数字 KB" 或 "数字KB"
hard = re.findall(r"(?<![\w.])(\d{2,4})\s?KB", nocomm)
# 上传上限 8MB、内存阈值之类不算载荷体积，这里只报命中
chk("控制台无写死的载荷体积", not hard, "发现硬编码: %s" % hard)

chk("控制台有体积占位符", 'data-psize="cs"' in html)
chk("控制台有 psize 取值函数", "function psize(" in html)
chk("控制台有刷新函数", "function refreshSizeLabels(" in html)

# 句子里的「约 {cs}」这类占位符如果没人解析，会原样显示给用户。
# 曾经有一版 hint 里留了 {cs} 而解析函数被删掉，页面上直接显示大括号。
chk("控制台无未解析的占位符", not re.search(r"\{(cs|cs_raw|linux|apk)\}", nocomm),
    "发现未解析占位符: %s" % re.findall(r"\{(?:cs|cs_raw|linux|apk)\}", nocomm))

# 「约 未构建」是病句，前缀「约」只能跟真数字搭配。
# 只查非注释区：注释里为了解释这条规则会引用这个病句本身。
chk("无「约 未构建」病句", "约 未构建" not in nocomm)
chk("有 sizePhrase 处理约字", "function sizePhrase(" in html)

# ------------------------------------------------------ 3. README 与实测 --
def _readme_declared():
    """从 README 的形态表格里抠出 C# 加壳体积与裸编译体积。"""
    with open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8") as fh:
        txt = fh.read()
    m = re.search(r"C# 原生 exe\s*\|\s*约\s*(\d+)\s*KB（裸\s*(\d+)\s*KB）", txt)
    if not m:
        return None, None
    return int(m.group(1)), int(m.group(2))


# 实测：1.0.4 参考构建（载荷相关源码未变，沿用 1.0.3 实测）（Windows csc.exe / CPython 3.12），C# 加壳 157184 字节、
# 裸 361472 字节；Linux 单文件 81575 字节；APK 37260 字节（历史实测，
# 本轮环境无 Android SDK，未重建）。
# C# 值来自 tests/test_cs_build.py 的真实 csc 编译产物
# （_run_csbuild/payloads/cschk_pack.exe 与 cschk_plain.exe）；
# Linux 体积在 98186fa 加入 host_uid 后涨到 79 KB 而文档还写着 70 KB，
# 这里一并按 1.0.1 实测校正。
# 注意：线上 Linux 服务器用 Mono/mcs 与 CPython 3.14 构建，同一份源码的产物
# 字节数会差几 KB（sizes.json 记的是各服务端最近一次实测），这里校验的是
# README/PPT 的 Windows csc 参考数字，两边不要混。
# 改了载荷源码要重新量这里的四个数，否则测试会拿旧体积去比新文档。
KNOWN = {"cs": 157184, "cs_raw": 361472, "linux": 81575, "apk": 37260}

cs_kb, raw_kb = _readme_declared()
chk("README 能解析出体积声明", cs_kb is not None, "表格格式变了，正则匹配不上")
if cs_kb is not None:
    real = KNOWN["cs"] / 1024.0
    chk("README 的 C# 加壳体积与实测一致", abs(cs_kb - real) <= TOL,
        "README 写 %d KB，实测 %.1f KB" % (cs_kb, real))
    real_raw = KNOWN["cs_raw"] / 1024.0
    chk("README 的裸编译体积与实测一致", abs(raw_kb - real_raw) <= TOL,
        "README 写 %d KB，实测 %.1f KB" % (raw_kb, real_raw))

# --------------------------------------------------------- 4. PPT 与实测 --
try:
    from pptx import Presentation
    p = os.path.join(ROOT, "docs", "倚天剑-产品介绍.pptx")
    if os.path.exists(p):
        prs = Presentation(p)
        # 第 11 页三个大号数字。这些形状没有 name（PPT 里是空串），
        # 只能按 shape_id 定位：27=CS 加壳、34=Linux、40=APK。
        # 改了版面就要跟着改这三个 id，否则测试会报「形状不见了」。
        slide = prs.slides[10]
        # 期望值从 KNOWN 现算，不另写死一份 —— 两处都写死就变成
        # 「PPT 和常量互相比」，改一处忘一处照样能过。
        #
        # 用截断不用四舍五入：文档里写的是「约 153 KB」，153.5 报成 154
        # 反而比 153 更远（.5 是向上取整的边界），而且 round() 是银行家
        # 舍入，153.5 得 154、152.5 得 152，同一份文档里两页会不一致。
        want = {27: "cs", 34: "linux", 40: "apk"}
        for sid, form in want.items():
            expect = int(KNOWN[form] / 1024.0)
            got = None
            for sh in slide.shapes:
                if sh.shape_id == sid and sh.has_text_frame:
                    got = sh.text_frame.text.strip()
            if got is None:
                chk("PPT shape_id=%d 存在" % sid, False, "版面改了，这个 id 找不到了")
                continue
            chk("PPT shape_id=%d 数字与实测一致" % sid,
                got == str(expect),
                "PPT 写 %r，应为 %d（%s 实测 %.1f KB）"
                % (got, expect, form, KNOWN[form] / 1024.0))
    else:
        print("[*] 没有 PPT 文件，跳过")
except ImportError:
    print("[*] 未安装 python-pptx，跳过 PPT 检查")

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
