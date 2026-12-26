# -*- coding: utf-8 -*-
"""F6 mesh：静态候选 + UDP 发现 + REGISTER relay 能力。"""
import base64
import hashlib
import hmac
import os
import socket
import struct
import threading
import time

from ..common.protocol import derive_psk
from ..common.purecrypto import hkdf_sha256


def _local_addrs():
    out = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in out and not ip.startswith("127."):
                out.append(ip)
    except Exception:
        pass
    return out[:8]


def relay_info(cfg):
    port = int(cfg.get("relay_port") or 0)
    mesh = cfg.get("mesh") if isinstance(cfg.get("mesh"), dict) else {}
    return {"port": port, "addrs": _local_addrs() if port else [], "load": 0,
            "max_children": int(mesh.get("max_children") or 16),
            "max_hops": int(mesh.get("max_hops") or 3), "can_relay": port > 0}


def discovery_tag(psk):
    key = hkdf_sha256(psk, b"", b"yitian-relay-v1", 32)
    return hmac.new(key, b"probe", hashlib.sha256).digest()[:8]


def parse_packet(data, tag):
    if not isinstance(data, (bytes, bytearray)) or len(data) < 20:
        return None
    if bytes(data[4:12]) != tag:
        return None
    if data[:4] == b"YJR1":
        return {"kind": "probe", "nonce": bytes(data[12:20])}
    if data[:4] == b"YJA1" and len(data) >= 24:
        port, load, maxc = struct.unpack("!HBB", bytes(data[20:24]))
        return {"kind": "reply", "nonce": bytes(data[12:20]), "port": port,
                "load": load, "max_children": maxc}
    return None


class MeshDiscovery:
    def __init__(self, psk, cfg, load_fn=None):
        self.tag = discovery_tag(psk)
        self.cfg = cfg
        self.port = int((cfg.get("mesh") or {}).get("discovery", {}).get("port", 37020) or 37020)
        self.relay_port = int(cfg.get("relay_port") or 0)
        self.mesh = cfg.get("mesh") or {}
        self.load_fn = load_fn or (lambda: 0)
        self.stop_event = threading.Event()

    def _reply(self, nonce, addr):
        load = max(0, min(255, int(self.load_fn())))
        maxc = max(1, min(255, int(self.mesh.get("max_children") or 16)))
        return b"YJA1" + self.tag + nonce + struct.pack("!HBB", self.relay_port, load, maxc)

    def _broadcast(self, sock, issued):
        nonce = os.urandom(8)
        issued.add(nonce)
        try:
            sock.sendto(b"YJR1" + self.tag + nonce, ("255.255.255.255", self.port))
        except Exception:
            pass

    def _handle(self, sock, msg, addr, issued, own, found):
        if msg["kind"] == "probe":
            if self.relay_port > 0:
                try:
                    sock.sendto(self._reply(msg["nonce"], addr), addr)
                except Exception:
                    pass
        elif msg["kind"] == "reply" and msg["nonce"] in issued:
            if addr[0] not in own and msg["port"] > 0 and msg["port"] != self.relay_port:
                found[(addr[0], msg["port"])] = msg["load"]

    def collect(self, timeout=None):
        mesh = self.mesh
        disc = mesh.get("discovery") or {}
        timeout = float(timeout if timeout is not None else disc.get("timeout_s", 15))
        interval = max(0.2, float(disc.get("interval_s", 3)))
        deadline = time.time() + timeout
        found = {}
        issued = set()
        own = set(_local_addrs()) | {"127.0.0.1"}
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("", self.port))
        except Exception:
            return []
        try:
            next_send = 0.0
            while time.time() < deadline:
                now = time.time()
                if now >= next_send and mesh.get("mode") != "off":
                    self._broadcast(s, issued)
                    next_send = now + interval
                s.settimeout(max(0.05, min(0.5, deadline - time.time())))
                try:
                    data, addr = s.recvfrom(512)
                except socket.timeout:
                    continue
                except Exception:
                    break
                msg = parse_packet(data, self.tag)
                if not msg:
                    continue
                self._handle(s, msg, addr, issued, own, found)
        finally:
            try:
                s.close()
            except Exception:
                pass
        return [{"host": h, "port": p} for (h, p), _ in
                sorted(found.items(), key=lambda kv: (kv[1], kv[0][0], kv[0][1]))]

    def serve_forever(self, on_found):
        """常驻发现：监听应答/探测，周期性广播，发现新候选时回调。"""
        mesh = self.mesh
        disc = mesh.get("discovery") or {}
        interval = max(0.5, float(disc.get("interval_s", 3)))
        own = set(_local_addrs()) | {"127.0.0.1"}
        found = {}
        issued = set()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("", self.port))
            next_send = 0.0
            while not self.stop_event.is_set():
                now = time.time()
                if now >= next_send and mesh.get("mode") != "off":
                    self._broadcast(sock, issued)
                    next_send = now + interval
                sock.settimeout(max(0.05, min(0.5, next_send - time.time())))
                try:
                    data, addr = sock.recvfrom(512)
                except socket.timeout:
                    continue
                except Exception:
                    break
                msg = parse_packet(data, self.tag)
                if not msg:
                    continue
                before = len(found)
                self._handle(sock, msg, addr, issued, own, found)
                if len(found) != before:
                    cands = [{"host": h, "port": p} for (h, p), _ in
                             sorted(found.items(), key=lambda kv: (kv[1], kv[0][0], kv[0][1]))]
                    try:
                        on_found(cands)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def start_discovery(agent):
    cfg = agent.cfg
    mesh = cfg.get("mesh") if isinstance(cfg.get("mesh"), dict) else {}
    disc = mesh.get("discovery") or {}
    if not disc.get("enabled") or mesh.get("mode", "off") == "off":
        return
    if cfg.get("_mesh_disc_started"):
        return
    cfg["_mesh_disc_started"] = True
    d = MeshDiscovery(agent.psk, cfg, load_fn=lambda: len(getattr(agent.executor, "streams", {})))

    def on_found(cands):
        cfg["_mesh_discovered"] = cands
        pool = getattr(agent, "endpoint_pool", None)
        if pool is not None:
            pool.update(augment_endpoints(cfg, discovered=cands))

    threading.Thread(target=d.serve_forever, args=(on_found,), daemon=True, name="yj-mesh-disc").start()


def _endpoint(cfg, c, idx):
    ep = {"id": "mesh-%d" % idx, "priority": 60 + idx, "transport": "tcp",
          "mode": "session", "host": c["host"], "port": int(c["port"]),
          "uri_poll": cfg.get("uri_poll", "/api/v1/status"),
          "user_agent": cfg.get("user_agent", ""), "dns_domain": "", "resolver": "",
          "resolver_port": 0}
    return ep


def _collect_candidates(cfg, mesh, mode, discovered):
    raw = list(mesh.get("parent_candidates") or [])
    if discovered is None and (mesh.get("discovery") or {}).get("enabled") and (
            mode == "relay_only" or mesh.get("prefer_relay")):
        try:
            psk = derive_psk(base64.b64decode(cfg["server_pub"]), base64.b64decode(cfg["build_token"]))
            tmo = min(float((mesh.get("discovery") or {}).get("timeout_s", 15)), 3.0)
            discovered = MeshDiscovery(psk, cfg).collect(tmo)
        except Exception:
            discovered = []
    return raw + list(discovered or [])


def augment_endpoints(cfg, discovered=None):
    eps = [dict(e) for e in (cfg.get("endpoints") or []) if isinstance(e, dict)]
    mesh = cfg.get("mesh") if isinstance(cfg.get("mesh"), dict) else {}
    mode = str(mesh.get("mode") or "off")
    if mode not in ("auto", "relay_only"):
        return eps
    own_port = int(cfg.get("relay_port") or 0)
    seen = set((e.get("host"), int(e.get("port") or 0)) for e in eps)
    cands = []
    for c in _collect_candidates(cfg, mesh, mode, discovered):
        if not isinstance(c, dict):
            continue
        key = (str(c.get("host") or ""), int(c.get("port") or 0))
        if not key[0] or key[1] <= 0 or key in seen or key[1] == own_port:
            continue
        seen.add(key)
        cands.append(_endpoint(cfg, {"host": key[0], "port": key[1]}, len(cands)))
        if len(cands) >= 16:
            break
    if mode == "relay_only":
        return cands
    if mesh.get("prefer_relay"):
        return cands + eps
    return eps + cands
