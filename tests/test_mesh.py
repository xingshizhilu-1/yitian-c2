# -*- coding: utf-8 -*-
"""F6 P2P mesh：静态候选、三节点多跳 S←A←B←C、拓扑 API、父故障切换。"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests", "helpers"))

from yitian.common.config import Config, normalize_mesh  # noqa: E402
from yitian.implant.mesh import augment_endpoints  # noqa: E402
from yitian.implant.mesh import MeshDiscovery, discovery_tag, parse_packet  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402
from yitian.server.cs_builder import build_cs, find_csc  # noqa: E402
from yitian.server.listeners import TcpListener  # noqa: E402

ok = True
failures = []


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    if not cond:
        failures.append(name)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_for(fn, timeout=25, interval=0.15):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception:
            pass
        time.sleep(interval)
    return last


mesh = normalize_mesh({"mode": "relay_only", "parent_candidates": [
    {"host": "10.0.0.5", "port": 39001}, {"host": "10.0.0.5", "port": 39001}], "max_hops": 2})
chk("normalize_mesh 去重候选并夹紧跳数", len(mesh["parent_candidates"]) == 1 and mesh["max_hops"] == 2, mesh)
eps = augment_endpoints({"endpoints": [{"id": "c2", "host": "1.2.3.4", "port": 4444, "transport": "tcp"}],
                         "relay_port": 39002, "mesh": {"mode": "relay_only", "parent_candidates": [
                             {"host": "10.0.0.5", "port": 39001}]}})
chk("relay_only 丢弃直连端点，只保留静态候选父",
    len(eps) == 1 and eps[0]["port"] == 39001 and eps[0]["id"] == "mesh-0", eps)
eps2 = augment_endpoints({"endpoints": [{"id": "c2", "host": "1.2.3.4", "port": 4444, "transport": "tcp"}],
                          "mesh": {"mode": "auto", "parent_candidates": [{"host": "10.0.0.5", "port": 39001}]}})
chk("auto 直连优先、候选父兜底", [e["id"] for e in eps2] == ["c2", "mesh-0"], eps2)
psk_t = os.urandom(32)
tag_t = discovery_tag(psk_t)
nonce_t = b"12345678"
chk("发现报文 YJR1 解析/错标签拒绝", parse_packet(b"YJR1" + tag_t + nonce_t, tag_t)["kind"] == "probe"
    and parse_packet(b"YJR1" + bytes(8) + nonce_t, tag_t) is None)
md = MeshDiscovery(psk_t, {"relay_port": 39001, "mesh": {"max_children": 16}})
rep = b"YJA1" + tag_t + nonce_t + b"\x98\x59\x02\x10"
pr = parse_packet(rep, tag_t)
chk("发现应答 YJA1 含 port/load/max_children", pr["port"] == 39001 and pr["load"] == 2 and pr["max_children"] == 16, pr)
chk("本节点应答格式与解析闭环", parse_packet(md._reply(nonce_t, ("1.2.3.4", 1)), tag_t)["port"] == 39001)
disc_py = free_udp_port()
psk_responder = os.urandom(32)
md_serv = MeshDiscovery(psk_responder, {"relay_port": 39876, "mesh": {
    "mode": "relay_only", "max_children": 7, "discovery": {"port": disc_py, "interval_s": 60}}})
threading.Thread(target=md_serv.serve_forever, args=(lambda c: None,), daemon=True).start()
time.sleep(0.25)
us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us.settimeout(3)
us.sendto(b"YJR1" + md_serv.tag + b"abcdefgh", ("127.0.0.1", disc_py))
ur = None
try:
    ud, _ = us.recvfrom(256)
    ur = parse_packet(ud, md_serv.tag)
finally:
    us.close(); md_serv.stop_event.set()
chk("Python UDP 发现 responder 真实收包/应答", ur and ur["kind"] == "reply"
    and ur["port"] == 39876 and ur["max_children"] == 7, ur)

TMP = tempfile.mkdtemp(prefix="yjmesh_")
TCP_PORT = free_port()
API_PORT = free_port()
RA, RB, RC = free_port(), free_port(), free_port()
TOKEN = "MESH_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": os.path.join(TMP, "loot"),
                 "tcp_port": TCP_PORT, "api_port": API_PORT, "api_host": "127.0.0.1", "debug": False})
cfg.data["api_token"] = TOKEN
cfg.save()
srv = TeamServer(cfg)
import asyncio  # noqa: E402
loop = asyncio.new_event_loop()
tl = TcpListener(srv, "127.0.0.1", TCP_PORT)
loop.create_task(tl.start())
loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
loop_thread.start()
api = OperatorAPI(srv)
api.start()
time.sleep(0.5)
BASE = "http://127.0.0.1:%d" % API_PORT
PROCS = []


def api_get(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def start(name, rp, port, mesh_cfg):
    from mkpayload import make_payload
    res = make_payload(srv, {"name": name, "host": "127.0.0.1", "port": port,
                             "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
                             "debug": True, "autopersist": False, "autohide": False,
                             "relay_port": rp, "mesh": mesh_cfg})
    p = subprocess.Popen([sys.executable, res["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(p)
    return p


try:
    pa = start("meshA", RA, TCP_PORT, {"mode": "off", "max_hops": 4, "max_children": 16})
    sa = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == pa.pid and s.parent_id == ""), None), 20)
    chk("节点 A 直连服务端上线", bool(sa))
    if not sa:
        raise RuntimeError("A not online")
    pb = start("meshB", RB, TCP_PORT, {"mode": "relay_only", "max_hops": 4, "max_children": 16,
                                         "parent_candidates": [{"host": "127.0.0.1", "port": RA}]})
    sb = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == pb.pid and s.parent_id == sa.id), None), 20)
    chk("节点 B 自动选父 A（relay 上线）", bool(sb) and sb.transport == "relay", sb.info() if sb else "未上线")
    if not sb:
        raise RuntimeError("B not online")
    pc = start("meshC", RC, TCP_PORT + 1, {"mode": "relay_only", "max_hops": 4, "max_children": 16,
                                             "parent_candidates": [{"host": "127.0.0.1", "port": RB}, {"host": "127.0.0.1", "port": RA}]})
    sc = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == pc.pid and s.parent_id == sb.id), None), 20)
    chk("节点 C 自动选父 B（多跳 relay 上线）", bool(sc) and sc.transport == "relay", sc.info() if sc else "未上线")
    if sc:
        chk("三层链 relay_depth 正确（A=0/B=1/C=2）",
            int((sc.meta or {}).get("relay_depth") or 0) == 2, (sc.meta or {}).get("relay_depth"))
        tid = srv.task(sc.id, "shell", {"cmd": "echo MESH_C_OK"})
        rec = wait_for(lambda: (lambda t: t if t and t.get("status") in (2, 3) else None)(srv.store.get_task(tid)), 15, 0.1)
        out = (rec or {}).get("output") or b""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        chk("经 C 多跳执行 shell 回显成功", "MESH_C_OK" in out, out[:160])
    st, topo = api_get("/api/topology")
    ids = {sa.id, sb.id} | ({sc.id} if sc else set())
    edges = {(e["parent"], e["child"]) for e in topo.get("edges", [])} if st == 200 else set()
    chk("GET /api/topology 返回 A→B→C 拓扑", st == 200 and (sa.id, sb.id) in edges
        and (sc is not None and (sb.id, sc.id) in edges), topo)
    st, cand = api_get("/api/sessions/%s/relay_candidates" % sa.id)
    chk("GET relay_candidates 返回同 build 可中继节点", st == 200 and any(
        c.get("session_id") == sa.id and c.get("relay_port") == RA for c in cand.get("candidates", [])), cand)
    if sc:
        pb.kill()
        try:
            pb.wait(timeout=3)
        except Exception:
            pass
        s2 = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == pc.pid
                                    and s.parent_id == sa.id), None), 30, 0.25)
        chk("中间父 B 掉线后 C 自动切换候选父 A", bool(s2))
    # 父故障后端点池调度到第二候选（纯调度验证；真实断线检测由载荷心跳负责）。
    from yitian.implant.endpoints import EndpointPool
    pool = EndpointPool(augment_endpoints({"endpoints": [], "relay_port": 0,
                                           "mesh": {"mode": "relay_only", "parent_candidates": [
                                               {"host": "127.0.0.1", "port": RB},
                                               {"host": "127.0.0.1", "port": RA}]}}))
    first = pool.select()
    pool.success(first)
    pool.failure(first)
    nxt = pool.select()
    chk("父故障后候选池自动改选下一个父", first["cfg"]["port"] == RB and nxt["cfg"]["port"] == RA,
        (first["cfg"].get("port"), nxt["cfg"].get("port") if nxt else None))
    if os.name == "nt" and find_csc()[0]:
        da, db, discp = free_port(), free_port(), free_udp_port()
        base = {"host": "127.0.0.1", "port": TCP_PORT, "transport": "tcp", "mode": "session",
                "sleep": 1, "jitter": 0, "debug": False, "autopersist": False, "autohide": False,
                "evasion": False, "auto_ops": False, "pack": False, "console": False}
        ca = build_cs(srv, dict(base, name="meshca", relay_port=da, mesh={
            "mode": "auto", "max_hops": 3, "max_children": 16,
            "discovery": {"enabled": True, "port": discp, "interval_s": 1, "timeout_s": 3}}))
        pa2 = subprocess.Popen([ca["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        PROCS.append(pa2)
        sa2 = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == pa2.pid), None), 40)
        chk("C# 节点 A 直连上线并上报 relay", bool(sa2) and (sa2.meta or {}).get("relay", {}).get("port") == da,
            (sa2.meta or {}).get("relay") if sa2 else "未上线")
        if sa2:
            # 真实 UDP 探测 C# responder
            upsk = srv.psk_of(bytes.fromhex(ca["build_id"]))
            utag = discovery_tag(upsk)
            us2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us2.settimeout(3)
            us2.sendto(b"YJR1" + utag + b"12345678", ("127.0.0.1", discp))
            ur2 = None
            try:
                ud2, _ = us2.recvfrom(256)
                ur2 = parse_packet(ud2, utag)
            finally:
                us2.close()
            chk("C# UDP 发现 responder 真实收包/应答", ur2 and ur2["kind"] == "reply"
                and ur2["port"] == da and ur2["max_children"] == 16 and ur2["load"] == 0, ur2)
            cb = build_cs(srv, dict(base, name="meshcb", relay_port=db,
                                    mesh={"mode": "relay_only", "max_hops": 3,
                                          "parent_candidates": [{"host": "127.0.0.1", "port": da}]}))
            pb2 = subprocess.Popen([cb["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            PROCS.append(pb2)
            sb2 = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == pb2.pid
                                         and s.parent_id == sa2.id), None), 40)
            chk("C# 节点 B 经候选父 A relay 上线", bool(sb2) and sb2.transport == "relay",
                sb2.info() if sb2 else "未上线")
            if sb2:
                tid = srv.task(sb2.id, "shell", {"cmd": "echo MESH_CS_OK"})
                rec = wait_for(lambda: (lambda t: t if t and t.get("status") in (2, 3) else None)(srv.store.get_task(tid)), 15, 0.1)
                out = ((rec or {}).get("output") or b"")
                if isinstance(out, bytes):
                    out = out.decode("utf-8", "replace")
                chk("C# mesh 子节点经 relay 执行 shell 成功", "MESH_CS_OK" in out, out[:160])
finally:
    for p in PROCS:
        try:
            if p.poll() is None:
                p.kill()
        except Exception:
            pass
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/IM", "meshca.exe"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            subprocess.run(["taskkill", "/F", "/T", "/IM", "meshcb.exe"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except Exception:
            pass
    try:
        api.stop()
    except Exception:
        pass
    try:
        loop.call_soon_threadsafe(loop.stop)
        loop_thread.join(timeout=2)
        pending = asyncio.all_tasks(loop)
        for t in pending:
            t.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()
    except Exception:
        pass
    shutil.rmtree(TMP, ignore_errors=True)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES " + repr(failures))
sys.exit(0 if ok else 1)
