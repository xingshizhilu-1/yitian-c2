# -*- coding: utf-8 -*-
"""测试用 Python 植入体工厂。

Windows 生产轨已经是 C# 原生 exe，但协议栈、P2P 中继、DNS 隧道、SOCKS
这些**服务端**逻辑仍然只有 Python 植入体能跑（C# 轨不支持 dns 传输，
也不适合在 CI 里反复编译）。所以测试需要一个能直接 `python xxx.pyz`
起来的 Python 植入体。

这里只做最小的一件事：把 yitian 包打成内存 zipapp 落盘。不含加壳、
不含 exe 封装 —— 测试要的是能跑通协议，不是产物形态。

用法与原来的 build_implant 一致：
    res = make_payload(srv, {...})
    subprocess.Popen([sys.executable, res["path"]])
"""

import hashlib
import io
import os
import zipfile

from yitian.common.config import BuildSpec

MAIN_PY = '''# -*- coding: utf-8 -*-
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from yitian.implant.agent import main
from yitian.implant._config import CFG

if __name__ == "__main__":
    main(CFG)
'''

CONFIG_PY = '''# -*- coding: utf-8 -*-
"""构建期注入的配置。"""
CFG = %s
'''

# 与 yitian/implant/agent.py 实际读取的键一一对应，缺一个就会在
# 握手 / 轮询阶段回落成默认值，测试看起来"上线了"但行为不对。
_FILES = ("yitian/__init__.py", "yitian/common/__init__.py",
          "yitian/common/purecrypto.py", "yitian/common/codec.py",
          "yitian/common/protocol.py", "yitian/common/protocol_gen.py",
          "yitian/common/protocol_v4.py", "yitian/common/endpoints.py", "yitian/common/secprod.py",
          "yitian/common/config.py",
          "yitian/implant/__init__.py", "yitian/implant/agent.py",
          "yitian/implant/runtime.py", "yitian/implant/endpoints.py", "yitian/implant/residency.py", "yitian/implant/rhythm.py", "yitian/implant/state.py", "yitian/implant/hotcfg.py", "yitian/implant/hotupdate.py", "yitian/implant/relay_parent.py", "yitian/implant/term.py", "yitian/implant/xfer.py", "yitian/implant/envprobe.py", "yitian/implant/mesh.py", "yitian/implant/watchdog.py", "yitian/implant/post.py", "yitian/implant/proc.py", "yitian/implant/transports.py", "yitian/implant/executor.py",
          "yitian/implant/identity.py", "yitian/implant/agent_core.py",
          "yitian/implant/ops.py", "yitian/implant/ops_common.py", "yitian/implant/ops_persist.py", "yitian/implant/ops_win.py",
          "yitian/implant/ops_lifecycle.py", "yitian/implant/ops_linux.py",
          "yitian/implant/ops_hide.py", "yitian/implant/ops_spread.py")


def _to_int(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return lo if n < lo else (hi if n > hi else n)


def _pkg_root():
    here = os.path.dirname(os.path.abspath(__file__))          # .../tests/helpers
    return os.path.dirname(os.path.dirname(here))              # 项目根


def make_payload(server, spec_dict):
    """生成一个可直接用当前解释器运行的 .pyz 植入体。"""
    import base64

    kw = {k: v for k, v in spec_dict.items()
          if k in ("name", "host", "port", "transport", "mode", "sleep",
                   "jitter", "uri_poll", "uri_result", "user_agent",
                   "dns_domain", "resolver", "resolver_port", "parent", "kill_date", "debug", "endpoints",
                   "build_token", "autopersist", "autohide",
                   "persist_method", "relay_port", "mesh", "build_id", "rhythm")}
    if isinstance(kw.get("build_id"), str):
        kw["build_id"] = bytes.fromhex(kw["build_id"])
    if isinstance(kw.get("build_token"), str):
        kw["build_token"] = bytes.fromhex(kw["build_token"])
    # 测试一律关掉自动驻留 / 自隐藏：这两个动作会往真实用户目录写东西
    # （~/.yj_persist.json、隐藏副本、自启项），跑完测试不清理会污染本机。
    kw.setdefault("autopersist", False)
    kw.setdefault("autohide", False)
    spec = BuildSpec(server_pub=server.server_pub, **kw)

    cfg = {
        "host": spec.host,
        "port": spec.port,
        "transport": spec.transport,
        "mode": spec.mode,
        "sleep": spec.sleep,
        "jitter": spec.jitter,
        "server_pub": base64.b64encode(spec.server_pub).decode(),
        "server_p256_pub": base64.b64encode(server.server_p256_pub).decode(),
        "endpoints": getattr(spec, "endpoints", []),
        "build_id": base64.b64encode(spec.build_id).decode(),
        "build_token": base64.b64encode(spec.build_token).decode(),
        "uri_poll": spec.uri_poll,
        "uri_result": spec.uri_result,
        "user_agent": spec.user_agent,
        "dns_domain": spec.dns_domain,
        "resolver": spec_dict.get("resolver") or spec.host,
        "resolver_port": _to_int(spec_dict.get("resolver_port"), 53, 1, 65535),
        "relay_port": _to_int(spec_dict.get("relay_port"), 0, 0, 65535),
        "parent": spec.parent,
        "relay_port": _to_int(spec_dict.get("relay_port"), 0, 0, 65535),
        "mesh": getattr(spec, "mesh", {"mode": "off"}),
        "rhythm": getattr(spec, "rhythm", {}),
        "kill_date": spec.kill_date,
        "debug": spec.debug,
        "packed": False,
        "autopersist": spec.autopersist,
        "autohide": spec.autohide,
        "persist_method": spec.persist_method,
        "lite": False,
    }

    root = _pkg_root()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel in _FILES:
            src = os.path.join(root, rel.replace("/", os.sep))
            if os.path.exists(src):
                zf.write(src, rel)
        zf.writestr("yitian/implant/_config.py", CONFIG_PY % repr(cfg))
        zf.writestr("__main__.py", MAIN_PY)

    raw = buf.getvalue()
    out_dir = os.path.join(os.path.dirname(server.cfg.path), "payloads")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, spec.name + ".pyz")
    with open(out_path, "wb") as fh:
        fh.write(raw)

    server.register_build(spec.build_id, spec.build_token, {
        "name": spec.name, "transport": spec.transport, "mode": spec.mode,
        "host": spec.host, "port": spec.port,
        "build_token": spec.build_token.hex(),
    })

    return {
        "name": spec.name,
        "path": out_path,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "build_id": spec.build_id.hex(),
        "build_token": spec.build_token.hex(),
        "transport": spec.transport,
        "mode": spec.mode,
        "lang": "pyz",
        "packed": False,
        "pack_meta": {},
    }
