# -*- coding: utf-8 -*-
"""运行期配置覆盖的本地持久化（F9）：HMAC-SHA256 完整性保护 + 原子写。"""
import base64
import hashlib
import hmac
import json
import os

from ..common.purecrypto import hkdf_sha256

INFO = b"yitian-state-v1"


def _key(psk):
    return hkdf_sha256(psk, b"", INFO, 32)


def _tag(build_id_b64):
    try:
        raw = base64.b64decode(build_id_b64 or "")
    except Exception:
        raw = b""
    return hashlib.sha256(raw).hexdigest()[:10]


def state_path(build_id_b64):
    tag = _tag(build_id_b64)
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "Yj", tag[:8], "state.dat")
    home = os.path.expanduser("~")
    cache = os.path.join(home, ".cache", "fontconfig")
    if os.path.isdir(cache):
        return os.path.join(cache, ".fc-cache-%s.state" % tag)
    return os.path.join(home, ".yj_state_%s.json" % tag)


def _mac(key, obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def load_state(psk, build_id_b64, path=None):
    p = path or state_path(build_id_b64)
    try:
        with open(p, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        if not isinstance(d, dict) or d.get("v") != 1 or not isinstance(d.get("patch"), dict):
            return {}
        mac = d.pop("mac", "")
        if not hmac.compare_digest(_mac(_key(psk), d), str(mac)):
            return {}
        out = dict(d.get("patch") or {})
        if "last_seq" in d:
            out["_last_seq"] = d.get("last_seq")
        return out
    except Exception:
        return {}


def save_state(psk, build_id_b64, seq, patch, path=None, last_seq=None):
    p = path or state_path(build_id_b64)
    try:
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        d = {"v": 1, "seq": int(seq), "patch": dict(patch or {})}
        if last_seq is not None:
            d["last_seq"] = int(last_seq)
        d["mac"] = _mac(_key(psk), d)
        tmp = p + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(d, fh, ensure_ascii=False)
        os.replace(tmp, p)
        return True
    except Exception:
        return False
