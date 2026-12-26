# -*- coding: utf-8 -*-
"""F7 环境画像采集（Linux / Windows Python 植入体，尽力而为，失败给空/默认）。"""
import ctypes
import getpass
import locale
import os
import platform
import shutil
import socket
import subprocess
import time

from ..common import secprod


def _read(path, limit=4096):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except Exception:
        return ""


def _arch():
    m = (platform.machine() or "").lower()
    return {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64",
            "arm64": "arm64", "i386": "x86", "i686": "x86"}.get(m, m or "any")


def _procs():
    out = []
    try:
        if os.name != "nt":
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    c = _read("/proc/%s/comm" % pid, 256).strip()
                    if c:
                        out.append(c)
                if len(out) >= 256:
                    break
            return out
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                           timeout=4, creationflags=flags)
        for row in r.stdout.decode("utf-8", "replace").splitlines():
            if row.startswith('"'):
                out.append(row.split('"')[1])
            if len(out) >= 256:
                break
    except Exception:
        pass
    return out


def _uptime():
    if os.name != "nt":
        try:
            return float(_read("/proc/uptime", 128).split()[0])
        except Exception:
            return 0.0
    try:
        return ctypes.windll.kernel32.GetTickCount64() / 1000.0
    except Exception:
        return 0.0


def _mem_mb():
    if os.name != "nt":
        for line in _read("/proc/meminfo").splitlines():
            if line.startswith("MemTotal:"):
                try:
                    return int(line.split()[1]) // 1024
                except Exception:
                    return 0
        return 0
    try:
        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        st = MS()
        st.dwLength = ctypes.sizeof(st)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
        return int(st.ullTotalPhys // (1024 * 1024))
    except Exception:
        return 0


def _idle_s():
    if os.name != "nt":
        return None
    try:
        class LI(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint32)]
        li = LI()
        li.cbSize = ctypes.sizeof(li)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(li)):
            return max(0.0, (ctypes.windll.kernel32.GetTickCount() - li.dwTime) / 1000.0)
    except Exception:
        pass
    return None


def _is_admin():
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _vm_signs():
    signs = []
    for path in ("/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor",
                 "/sys/class/dmi/id/bios_vendor"):
        s = _read(path, 256).lower()
        if s and any(x in s for x in ("vmware", "virtualbox", "qemu", "kvm", "xen", "hyper-v")):
            signs.append(s.strip()[:60])
    return signs


def _is_debugged():
    if os.name == "nt":
        return False
    for line in _read("/proc/self/status").splitlines():
        if line.startswith("TracerPid:"):
            try:
                return int(line.split()[1]) != 0
            except Exception:
                return False
    return False


def _disk_mb():
    try:
        return int(shutil.disk_usage(os.path.abspath(os.sep)).free // (1024 * 1024))
    except Exception:
        return 0


def _lang():
    try:
        return (locale.getlocale()[0] or "").replace("_", "-")
    except Exception:
        return ""


def collect():
    try:
        sysname = platform.system() or "Unknown"
        host = socket.gethostname()
        procs = _procs()
        uptime = _uptime()
        admin = _is_admin()
        vm_signs = _vm_signs()
        dbg = _is_debugged()
        domain = os.environ.get("USERDOMAIN", "")
        return {
            "os": sysname, "os_version": platform.version() or platform.release(), "arch": _arch(),
            "is_admin": admin, "is_domain": False, "domain": domain,
            "integrity": "system" if admin and os.name != "nt" else ("high" if admin else "medium"),
            "uptime_s": uptime, "boot_time": int(time.time() - uptime),
            "cpu_count": os.cpu_count() or 0, "mem_mb": _mem_mb(), "disk_free_mb": _disk_mb(),
            "battery": {"present": False, "on_ac": True},
            "user": {"name": getpass.getuser(), "idle_s": _idle_s(), "session": "console"},
            "locale": {"lang": _lang(), "tz_offset_min": int(-time.timezone // 60)},
            "vm": {"is_vm": bool(vm_signs), "signs": vm_signs},
            "debugger": {"present": dbg, "signs": ["TracerPid"] if dbg else []},
            "security_products": secprod.match_products(procs), "processes": procs[:256],
            "domain_joined": bool(domain and domain != host),
            "hostname": host, "parent_process": "", "lang": "py",
        }
    except Exception:
        return {"os": platform.system() or "Unknown", "os_version": "", "arch": _arch(),
                "is_admin": False, "vm": {"is_vm": False, "signs": []},
                "debugger": {"present": False, "signs": []},
                "security_products": [], "processes": [], "lang": "py"}
