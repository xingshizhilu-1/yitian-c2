# -*- coding: utf-8 -*-
"""CLI 新功能适配：构建 JSON 字段、update/profile 子命令。"""
import json
import time

from .cli_common import ApiClient
from ..common.config import Config


def apply_gen_extra(spec, args):
    for key in ("endpoints", "rhythm", "mesh"):
        raw = (getattr(args, key, "") or "").strip()
        if raw:
            val = json.loads(raw)
            spec[key] = val
            if key == "mesh" and isinstance(val, dict) and val.get("relay_port"):
                spec["relay_port"] = int(val["relay_port"])
    if getattr(args, "evasion", None) is not None:
        spec["evasion"] = args.evasion == "on"
    if getattr(args, "auto_ops", None) is not None:
        spec["auto_ops"] = args.auto_ops == "on"
    if getattr(args, "auto_ops_level", None):
        spec["auto_ops_level"] = args.auto_ops_level


def cmd_profile(args):
    cfg = Config().load()
    j = ApiClient(cfg).call("/api/sessions/%s/profile" % args.session)
    print(json.dumps(j, ensure_ascii=False, indent=2))
    return 0


def cmd_update(args):
    cfg = Config().load()
    cli = ApiClient(cfg)
    body = {"session": args.session, "payload_name": args.payload,
            "inband": bool(args.inband)}
    if args.url_base:
        body["url_base"] = args.url_base
    j = cli.call("/api/update", "POST", body)
    uid = j.get("update_id", "")
    print("update_id=%s ticket=%s" % (uid, j.get("ticket_path", "")))
    end = time.time() + max(1, args.timeout)
    while uid and time.time() < end:
        st = cli.call("/api/update/" + uid)
        if st.get("status") == "done":
            print("done")
            return 0
        if st.get("status") == "failed":
            print("failed: %s" % st.get("error", ""))
            return 1
        time.sleep(0.5)
    print("still running / timeout")
    return 1
