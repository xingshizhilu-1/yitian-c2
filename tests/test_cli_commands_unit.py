"""cli_commands 单元测试（1.1.0）：纯辅助函数 + argparse --help 构建路径。"""
import contextlib
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.server import cli, cli_commands as cc  # noqa: E402
from yitian.server import delivery  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


m = cc._mask_secret("SuperSecretToken123456")
chk("_mask_secret 不泄露全文", "SuperSecretToken123456" not in m and "*" in m, m)
chk("_mask_secret 保留首尾", m.startswith("Su") and m.endswith("56"), m)
chk("delivery_kinds 覆盖 delivery.KINDS",
    len(cc.delivery_kinds()) >= len(delivery.KINDS), len(cc.delivery_kinds()))
chk("_human 单位换算",
    cc._human(512) == "512 B" and cc._human(1536) == "1.5 KB"
    and cc._human(1024 * 1024 * 3) == "3.0 MB", (cc._human(1536), cc._human(3 * 1048576)))
buf = io.StringIO()
code = 0
try:
    with contextlib.redirect_stdout(buf):
        cli.main(["--help"])
except SystemExit as exc:
    code = exc.code or 0
out = buf.getvalue()
chk("cli.main --help 正常退出并打印用法",
    code == 0 and "serve" in out and "sessions" in out and "deliver" in out,
    (code, out[:80]))
chk("旧导入符号 cli.cmd_serve / cli.cmd_gen 保持",
    callable(getattr(cli, "cmd_serve", None)) and callable(getattr(cli, "cmd_gen", None)))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
