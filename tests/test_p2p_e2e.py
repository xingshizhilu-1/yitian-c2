"""P2P 级联中继端到端测试。

拓扑
    server  <--TCP--  parent          (parent 直连服务端)
    server  <--RELAY-- parent <--TCP-- child   (child 只能连 parent)

child 生成时 host/port 指向 parent 的中继监听端口（relay_port），
parent 生成时带 relay_port=9101，启动后监听 9101。
"""
import os
import sys
import time
import subprocess

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "helpers"))

from yitian.common.config import Config
from yitian.server.core import TeamServer
from mkpayload import make_payload
from yitian.server.listeners import TcpListener

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "_run_p2p2")
os.makedirs(RUN, exist_ok=True)

SRV_PORT = 18444
RELAY_PORT = 19101

cfg = Config(os.path.join(RUN, "s.json"))
cfg.data.update({"db_path": os.path.join(RUN, "t.db"),
                 "loot_dir": os.path.join(RUN, "loot"),
                 "tcp_port": SRV_PORT, "debug": True})
cfg.save()

srv = TeamServer(cfg)
import asyncio
loop = asyncio.new_event_loop()
tl = TcpListener(srv, "127.0.0.1", SRV_PORT)
loop.create_task(tl.start())
import threading
threading.Thread(target=loop.run_forever, daemon=True).start()
time.sleep(0.5)
print("[*] TCP listener 127.0.0.1:%d" % SRV_PORT)

parent_res = make_payload(srv, {
    "name": "p2p_parent", "host": "127.0.0.1", "port": SRV_PORT,
    "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
    "relay_port": RELAY_PORT, "debug": True})
parent = subprocess.Popen([sys.executable, parent_res["path"]],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
print("[*] parent payload: %s" % parent_res["path"])

def wait_parent(timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        # 必须筛 alive：服务端启动会把 DB 里上次运行留下的会话装回
        # registry，它们 hostname 和 transport 都和新载荷一样，只是
        # alive=False。不筛就会命中历史记录，任务发给死会话。
        for s in srv.registry.all():
            if s.hostname and s.transport == "tcp" and s.alive:
                return s
        time.sleep(0.2)
    return None

psess = wait_parent()
if not psess:
    print("[!] parent 未上线")
    print(parent.communicate(timeout=2)[1].decode("utf-8", "replace")[:2000])
    raise SystemExit(1)
print("[+] parent 上线: %s (%s)" % (psess.id, psess.hostname))

# child 指向 parent 的中继端口
child_res = make_payload(srv, {
    "name": "p2p_child", "host": "127.0.0.1", "port": RELAY_PORT,
    "transport": "tcp", "mode": "session", "sleep": 1, "jitter": 0,
    "debug": True})
child = subprocess.Popen([sys.executable, child_res["path"]],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
print("[*] child payload: %s" % child_res["path"])

def wait_child(timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        for s in srv.registry.all():
            if s.transport == "relay" and s.hostname and s.alive:
                return s
        time.sleep(0.3)
    return None

fail = 0
try:
    csess = wait_child()
    if not csess:
        print("[!] child 未通过中继上线")
        for p, tag in ((parent, "parent"), (child, "child")):
            try:
                out, err = p.communicate(timeout=1)
            except Exception:
                p.kill()
                out, err = b"", b""
            print("--- %s stderr ---" % tag)
            print(err.decode("utf-8", "replace")[:1500])
        fail += 1
    else:
        print("[+] child 经中继上线: %s parent=%s" % (csess.id, csess.parent_id))
        if csess.parent_id != psess.id:
            print("[!] parent_id 不匹配")
            fail += 1

        def wait_task(tid, timeout=20):
            end = time.time() + timeout
            while time.time() < end:
                t = srv.store.get_task(tid)
                if t and t.get("status") in (2, 3):
                    return t
                time.sleep(0.3)
            return srv.store.get_task(tid)

        tid = srv.task(csess.id, "shell", {"cmd": "echo P2P_RELAY_OK"})
        t = wait_task(tid)
        out = t.get("output") or b""
        if isinstance(out, str):
            out = out.encode()
        txt = out.decode("utf-8", "replace").strip()
        print("[1] 中继 shell: %r" % txt)
        if "P2P_RELAY_OK" not in txt:
            fail += 1

        tid = srv.task(csess.id, "sysinfo", {})
        t = wait_task(tid)
        out = t.get("output") or b""
        if isinstance(out, str):
            out = out.encode()
        if b"hostname" not in out:
            print("[!] 中继 sysinfo 失败: %r" % out[:200])
            fail += 1
        else:
            print("[2] 中继 sysinfo: OK")

finally:
    for p in (child, parent):
        try:
            p.kill()
        except Exception:
            pass
    loop.call_soon_threadsafe(loop.stop)

print()
print("RESULT:", "ALL PASS" if fail == 0 else "%d FAILURES" % fail)
sys.exit(1 if fail else 0)
