# -*- coding: utf-8 -*-
"""能力包 net 的植入体侧源码字符串（数据文件，由 plugins.py 引用）。"""

# ---------------------------------------------------------------- 网络侦察 --
_PACK_NET = r'''
import socket, subprocess, os, struct

def _scan(ex, args, emit):
    """并发扫端口。args: host=IP 或 cidr=1.2.3.0/24，ports=22,80,443"""
    import threading
    host = args.get("host") or ""
    ports = args.get("ports") or "21,22,23,80,135,139,443,445,1433,3306,3389,5985,8080"
    plist = [int(p) for p in str(ports).split(",") if p.strip().isdigit()]
    timeout = float(args.get("timeout") or 0.5)

    targets = []
    if host:
        targets = [host]
    else:
        cidr = args.get("cidr") or ""
        if "/" not in cidr:
            # 自动取本机网段
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
            finally:
                s.close()
            base = ip.rsplit(".", 1)[0]
            targets = ["%s.%d" % (base, i) for i in range(1, 255)]
        else:
            net, bits = cidr.split("/")
            bits = int(bits)
            n = struct.unpack(">I", socket.inet_aton(net))[0]
            mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
            start = n & mask
            count = 1 << (32 - bits)
            for i in range(1, min(count - 1, 1024)):
                targets.append(socket.inet_ntoa(struct.pack(">I", start + i)))

    results = []
    lock = threading.Lock()

    def probe(ip):
        opened = []
        for p in plist:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                if s.connect_ex((ip, p)) == 0:
                    opened.append(p)
            except Exception:
                pass
            finally:
                s.close()
        if opened:
            with lock:
                results.append((ip, opened))

    threads = []
    for ip in targets:
        t = threading.Thread(target=probe, args=(ip,), daemon=True)
        t.start()
        threads.append(t)
        if len(threads) >= 64:
            for x in threads:
                x.join(timeout=timeout * len(plist) + 2)
            threads = []
    for x in threads:
        x.join(timeout=timeout * len(plist) + 2)

    lines = ["扫描 %d 个目标，端口 %s" % (len(targets), ports), ""]
    for ip, ps in sorted(results):
        lines.append("%-15s  %s" % (ip, ",".join(str(p) for p in ps)))
    if len(lines) == 2:
        lines.append("无存活目标")
    emit(("\n".join(lines) + "\n").encode())


def _arp(ex, args, emit):
    try:
        out = subprocess.check_output(["arp", "-a"], stderr=subprocess.STDOUT)
        emit(out)
    except Exception as e:
        emit(("arp 失败: %s\n" % e).encode(), status=3)


def _netstat(ex, args, emit):
    try:
        out = subprocess.check_output(["netstat", "-ano"], stderr=subprocess.STDOUT)
        emit(out)
    except Exception as e:
        emit(("netstat 失败: %s\n" % e).encode(), status=3)


def _route(ex, args, emit):
    try:
        out = subprocess.check_output(["route", "print"], stderr=subprocess.STDOUT)
        emit(out)
    except Exception as e:
        emit(("route 失败: %s\n" % e).encode(), status=3)


COMMANDS = {"portscan": _scan, "arp": _arp, "netstat": _netstat, "route": _route}
'''
