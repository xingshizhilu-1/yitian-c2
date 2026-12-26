"""delivery 包单元测试（1.1.0）：全部 19 种外壳都能用假 exe 生成非空产物。"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.server import delivery  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


tmp = tempfile.mkdtemp(prefix="yjdel_")
exe = os.path.join(tmp, "payload.exe")
with open(exe, "wb") as fh:
    fh.write(b"MZ" + b"\x90" * 4096 + b"YITIAN_DELIVERY_TEST")

chk("KINDS 19 种", len(delivery.KINDS) == 19, len(delivery.KINDS))
chk("GROUPS 覆盖全部 kind",
    set(k for _, items in delivery.GROUPS for k, _, _ in items) == set(delivery.KINDS))
for kind in sorted(delivery.KINDS):
    out = os.path.join(tmp, "out_" + kind)
    try:
        res = delivery.deliver(exe, out, kind=kind)
        art = res.get("artifact")
        chk("deliver kind=%s 产物存在且非空" % kind,
            bool(art) and os.path.isfile(art) and os.path.getsize(art) > 0,
            (res.keys(), art))
    except Exception as exc:
        chk("deliver kind=%s" % kind, False, "%s: %s" % (type(exc).__name__, exc))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
