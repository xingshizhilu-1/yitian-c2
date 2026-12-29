# -*- coding: utf-8 -*-
"""CLI 新功能适配：构建 JSON 字段、update/profile 子命令。"""
import json
import os
import time
import urllib.parse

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
    body = {"session": args.session, "inband": bool(args.inband)}
    if args.payload:
        body["payload_name"] = args.payload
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


def cmd_config(args):
    cfg = Config().load()
    cli = ApiClient(cfg)
    base = "/api/sessions/%s/config" % args.session
    patch = {}
    if args.sleep is not None:
        patch["sleep"] = args.sleep
    if args.jitter is not None:
        patch["jitter"] = args.jitter
    if getattr(args, "kill_date", None) is not None:
        patch["kill_date"] = args.kill_date
    for key, attr in (("rhythm", "rhythm"), ("endpoints", "endpoints"),
                      ("relay_parents", "relay_parents")):
        raw = getattr(args, attr, "") or ""
        if raw.strip():
            patch[key] = json.loads(raw)
    if args.wake:
        j = cli.call("/api/sessions/%s/wake" % args.session, "POST", {})
    elif patch or getattr(args, "force_reconnect", False):
        j = cli.call(base, "PATCH", {
            "patch": patch,
            "force_reconnect": bool(getattr(args, "force_reconnect", False))})
    else:
        j = cli.call(base)
    print(json.dumps(j, ensure_ascii=False, indent=2))
    return 0


def cmd_xfer(args):
    cfg = Config().load()
    cli = ApiClient(cfg)
    if args.direction == "get":
        body = {"session": args.session, "path": args.remote, "enc": args.enc}
        save_name = ""
        if args.local:
            save_name = os.path.basename(args.local.rstrip("/\\"))
            if save_name:
                body["name"] = save_name
        j = cli.call("/api/xfer/get", "POST", body)
    else:
        j = cli.call("/api/xfer/put", "POST", {
            "session": args.session, "local_path": args.local, "remote_path": args.remote,
            "enc": args.enc})
    uid = j.get("xfer_id", "")
    print("xfer_id=%s" % uid)
    end = time.time() + max(1, args.timeout)
    while uid and time.time() < end:
        x = cli.call("/api/xfer/" + uid)
        print("%s %s/%s%s" % (x.get("state"), x.get("offset"), x.get("size"),
                              (" -> " + x["saved_path"]) if x.get("saved_path") else ""))
        if x.get("state") in ("done", "failed", "cancelled"):
            if x.get("state") == "done" and args.direction == "get" and args.local:
                name = save_name or os.path.basename(x.get("saved_path") or args.remote)
                dest = args.local
                if os.path.isdir(dest):
                    dest = os.path.join(dest, name)
                cli.download("/api/loot/" + urllib.parse.quote(name), dest)
                print("saved locally -> %s" % dest)
            return 0 if x.get("state") == "done" else 1
        time.sleep(0.5)
    return 1


def cmd_term(args):
    cfg = Config().load()
    cli = ApiClient(cfg)
    if args.action == "open":
        j = cli.call("/api/term/open", "POST", {
            "session": args.session, "shell": args.shell, "cols": 100, "rows": 30})
    elif args.action == "input":
        import base64
        data = base64.b64encode((args.data + "\n").encode("utf-8")).decode("ascii")
        j = cli.call("/api/term/input", "POST", {"stream": args.session, "data_b64": data})
    elif args.action == "close":
        j = cli.call("/api/term/close", "POST", {"stream": args.session})
    elif args.action == "status":
        j = cli.call("/api/term/" + urllib.parse.quote(args.session))
    else:
        j = cli.call("/api/term" + ("?session=" + urllib.parse.quote(args.session)
                                    if args.session else ""))
    print(json.dumps(j, ensure_ascii=False, indent=2))
    return 0


def cmd_desk(args):
    cfg = Config().load()
    cli = ApiClient(cfg)
    if args.action == "open":
        j = cli.call("/api/desk/open", "POST", {
            "session": args.session, "fps": args.fps, "quality": args.quality,
            "max_width": args.width, "input": args.input})
    elif args.action == "input":
        events = json.loads(args.events)
        j = cli.call("/api/desk/input", "POST", {"stream": args.session, "events": events})
    elif args.action == "tune":
        body = {"stream": args.session}
        if args.fps is not None: body["fps"] = args.fps
        if args.quality is not None: body["quality"] = args.quality
        if args.width is not None: body["max_width"] = args.width
        j = cli.call("/api/desk/tune", "POST", body)
    elif args.action == "close":
        j = cli.call("/api/desk/close", "POST", {"stream": args.session})
    else:
        j = cli.call("/api/desk/" + args.session)
        if isinstance(j.get("data"), str) and len(j["data"]) > 500:
            j["data"] = "<base64 %d bytes>" % len(j["data"])
    print(json.dumps(j, ensure_ascii=False, indent=2))
    return 0
