# -*- coding: utf-8 -*-
"""F1 Python 热更新：验签下载、校验、备份、原子替换自身并重启。"""
import base64
import hashlib
import hmac
import os
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from ..common.purecrypto import hkdf_sha256
from . import ops
from .hotcfg import send_event

_INBAND = {}
_INBAND_LOCK = threading.Lock()


def _status(agent, uid, stage, err=""):
    send_event(agent, {"event": "update_status", "update_id": uid,
                       "stage": stage, "err": err or ""})


def updated_from_marker():
    """系统d 重启路径：从目标目录标记读取 updated_from；普通路径优先环境变量。"""
    uid = os.environ.get("YJ_UPDATED_FROM", "")
    if uid:
        return uid
    try:
        target = ops.update_target()
        p = os.path.join(os.path.dirname(target), ".yj_updated_from")
        if os.path.isfile(p):
            with open(p, "r", encoding="utf-8") as fh:
                uid = fh.read().strip()
            try:
                os.remove(p)
            except Exception:
                pass
            return uid
    except Exception:
        pass
    return ""


def _sign_text(m):
    try:
        size = int(m.get("size", 0))
    except Exception:
        size = 0
    return ("%s|%s|%s|%s|%s|%s|%s" % (
        m.get("update_id", ""), m.get("target_build_id", ""), m.get("lang", ""),
        m.get("platform", ""), m.get("arch", ""), m.get("sha256", ""), size)).encode("utf-8")


def verify_manifest(psk, m):
    key = hkdf_sha256(psk, b"", b"yitian-update-v1", 32)
    expect = hmac.new(key, _sign_text(m), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect, str(m.get("sig") or "").lower())


def _validate(agent, m):
    if not isinstance(m, dict):
        return "bad_manifest"
    try:
        my_build = base64.b64decode(agent.cfg.get("build_id", "")).hex()
    except Exception:
        my_build = ""
    if str(m.get("target_build_id") or "").lower() != my_build:
        return "target_mismatch"
    lang = str(m.get("lang") or "").lower()
    plat = str(m.get("platform") or "").lower()
    if lang not in ("linux", "py") or plat not in ("linux", "windows"):
        return "lang_mismatch"
    if str(m.get("arch") or "") not in ("x64", "x86", "arm64", "any"):
        return "arch_mismatch"
    if not verify_manifest(agent.psk, m):
        return "bad_signature"
    return ""


def _download(url, tmp, size):
    ctx = ssl.create_default_context()
    # C2 更新端点与传输通道一样常用自签证书；完整性由 manifest HMAC
    # 与文件 sha256 强校验，不依赖 TLS 证书链。
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    err = ""
    for attempt in range(4):
        try:
            have = os.path.getsize(tmp) if os.path.isfile(tmp) else 0
            if have > size:
                os.remove(tmp)
                have = 0
            if have == size and size > 0:
                return ""
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
                "Cache-Control": "no-cache"})
            if have > 0:
                req.add_header("Range", "bytes=%d-" % have)
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                code = getattr(r, "status", 200)
                mode = "ab" if have > 0 and code == 206 else "wb"
                with open(tmp, mode) as fh:
                    while True:
                        b = r.read(65536)
                        if not b:
                            break
                        fh.write(b)
            if os.path.getsize(tmp) == size:
                return ""
            err = "incomplete"
        except Exception as exc:
            err = "%s: %s" % (type(exc).__name__, exc)
        if attempt < 3:
            time.sleep((1, 3, 5)[attempt])
    return err or "download_failed"


def _sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def _release_lock():
    try:
        from . import identity
        h = identity._LOCK_HANDLE[0]
        if h is None:
            return
        if os.name == "nt":
            import ctypes
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
        else:
            h.close()
        identity._LOCK_HANDLE[0] = None
    except Exception:
        pass


def _spawn_new(target, uid):
    env = dict(os.environ)
    env["YJ_UPDATED_FROM"] = uid
    argv = [target] if getattr(sys, "frozen", False) else [sys.executable, target]
    kw = {"env": env, "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
          "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    else:
        kw["start_new_session"] = True
    p = subprocess.Popen(argv, **kw)
    return p.pid


def _systemd_parent():
    """仅当确实由 systemd 直接拉起时才走 exit 让服务管理器重启。"""
    try:
        from . import identity
        if not identity._supervised():
            return False
        ppid = 1
        try:
            for line in open("/proc/self/status", "r", errors="replace"):
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                    break
            with open("/proc/%d/comm" % ppid, "r", errors="replace") as fh:
                return fh.read().strip() in ("systemd", "init")
        except Exception:
            return False
    except Exception:
        return False


def _apply(agent, uid, tmp):
    target = ops.update_target()
    if not target or not os.path.isfile(target):
        return "unknown_target"
    bak = target + ".yjbak"
    _status(agent, uid, "applying")
    try:
        shutil.copy2(target, bak)
        if os.name != "nt":
            os.chmod(tmp, stat.S_IMODE(os.stat(target).st_mode))
        os.replace(tmp, target)
    except Exception as exc:
        return "replace: %s" % exc
    _status(agent, uid, "restarting")
    try:
        time.sleep(0.05)
    except Exception:
        pass
    _release_lock()
    if _systemd_parent():
        try:
            with open(os.path.join(os.path.dirname(target), ".yj_updated_from"), "w", encoding="utf-8") as fh:
                fh.write(uid)
        except Exception:
            pass
        os._exit(1)
    try:
        _spawn_new(target, uid)
    except Exception as exc:
        try:
            shutil.copy2(bak, target)
        except Exception:
            pass
        return "restart: %s" % exc
    time.sleep(0.3)
    os._exit(0)


def _verify_apply(agent, uid, m, tmp):
    _status(agent, uid, "verifying")
    bad = ""
    try:
        if os.path.getsize(tmp) != int(m.get("size") or 0):
            bad = "size_mismatch"
        elif _sha_file(tmp) != str(m.get("sha256") or "").lower():
            bad = "sha256_mismatch"
        elif not verify_manifest(agent.psk, m):
            bad = "bad_signature"
    except Exception as exc:
        bad = "verify: %s" % exc
    if bad:
        try:
            os.remove(tmp)
        except Exception:
            pass
        _status(agent, uid, "verify_failed", bad)
        return
    err = _apply(agent, uid, tmp)
    if err:
        _status(agent, uid, "failed", err)


def _run(agent, uid, m, url_base):
    target = ops.update_target()
    if not target or not os.path.isfile(target):
        _status(agent, uid, "failed", "unknown target")
        return
    tmp = os.path.join(os.path.dirname(target), ".yj_upd_%s.part" % uid)
    _status(agent, uid, "downloading")
    err = _download(url_base.rstrip("/") + str(m.get("ticket_path") or ""), tmp, int(m.get("size") or 0))
    if err:
        _status(agent, uid, "failed", err)
        return
    _verify_apply(agent, uid, m, tmp)


def handle_update_chunk(agent, body):
    if not isinstance(body, dict):
        return
    uid = str(body.get("update_id") or "")
    with _INBAND_LOCK:
        st = _INBAND.get(uid)
    if st is None:
        return
    try:
        seq = int(body.get("seq", -1))
        if seq == 0 and st["seq"] != 0:
            # 服务端重发/重建下载：丢弃半截数据，从 seq 0 重新开始。
            st["fh"].seek(0)
            st["fh"].truncate(0)
            st["seq"] = 0
        if seq != st["seq"]:
            raise ValueError("seq mismatch")
        data = body.get("data") or b""
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("data type")
        st["fh"].write(bytes(data))
        st["seq"] += 1
    except Exception as exc:
        with _INBAND_LOCK:
            _INBAND.pop(uid, None)
        try:
            st["fh"].close()
            os.remove(st["tmp"])
        except Exception:
            pass
        _status(agent, uid, "failed", "inband: %s" % exc)
        return
    if not body.get("last"):
        return
    try:
        st["fh"].flush()
        st["fh"].close()
    except Exception:
        pass
    with _INBAND_LOCK:
        _INBAND.pop(uid, None)
    threading.Thread(target=_verify_apply, args=(agent, uid, st["m"], st["tmp"]), daemon=True).start()


def handle_update(agent, body):
    m = body.get("manifest") if isinstance(body, dict) else None
    if not isinstance(m, dict):
        return
    uid = str(m.get("update_id") or "")
    reason = _validate(agent, m)
    if reason:
        _status(agent, uid, "rejected" if reason.find("signature") < 0 else "verify_failed", reason)
        return
    base = str(body.get("url_base") or "").strip()
    inband = bool(body.get("inband"))
    if inband:
        target = ops.update_target()
        if not target or not os.path.isfile(target):
            _status(agent, uid, "failed", "unknown target")
            return
        tmp = os.path.join(os.path.dirname(target), ".yj_upd_%s.part" % uid)
        try:
            with _INBAND_LOCK:
                old = _INBAND.pop(uid, None)
            if old is not None:
                try:
                    old["fh"].close()
                    os.remove(old["tmp"])
                except Exception:
                    pass
            fh = open(tmp, "wb")
            with _INBAND_LOCK:
                _INBAND[uid] = {"m": m, "tmp": tmp, "fh": fh, "seq": 0}
            _status(agent, uid, "downloading")
        except Exception as exc:
            _status(agent, uid, "failed", "inband init: %s" % exc)
        return
    if not base.startswith(("http://", "https://")):
        _status(agent, uid, "rejected", "bad url_base")
        return
    threading.Thread(target=_run, args=(agent, uid, m, base), daemon=True).start()
