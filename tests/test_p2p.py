"""P2P 级联中继测试。

拓扑
    operator  --TCP-->  server
    parent    --TCP-->  server        (直接可达)
    child     --TCP-->  parent:9001   (仅能连到 parent)

child 的 TCP 连接由 parent 转发到 server：parent 收到子连接后，
把字节流封进 MSG_RELAY 信封上行，server 解出后交给 child 会话处理。
"""
import os
import sys
import time
import socket
import threading
import subprocess

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "helpers"))

from yitian.common.config import Config
from yitian.server.core import TeamServer
from mkpayload import make_payload
from yitian.server.listeners import TcpListener

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "_run_p2p")
os.makedirs(RUN, exist_ok=True)

cfg = Config(os.path.join(RUN, "s.json"))
cfg.data.update({"db_path": os.path.join(RUN, "t.db"),
                 "loot_dir": os.path.join(RUN, "loot"),
                 "tcp_port": 18443, "debug": True})
cfg.save()

srv = TeamServer(cfg)

import asyncio
loop = asyncio.new_event_loop()
tl = TcpListener(srv, "127.0.0.1", cfg.tcp_port)
loop.create_task(tl.start())
threading.Thread(target=loop.run_forever, daemon=True).start()
time.sleep(0.5)
print("[*] TCP listener 127.0.0.1:%d" % cfg.tcp_port)

# parent：能直连 server
p_res = make_payload(srv, {"name": "p_parent", "host": "127.0.0.1",
                           "port": cfg.tcp_port, "transport": "tcp",
                           "mode": "session", "sleep": 1, "jitter": 0,
                           "debug": True})
parent = subprocess.Popen([sys.executable, p_res["path"]],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def wait_sess(name_hint, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        for s in srv.registry.all():
            if s.hostname and s.transport == "tcp":
                return s
        time.sleep(0.2)
    return None

psess = wait_sess("parent")
if not psess:
    print("[!] parent 未上线")
    print(parent.communicate(timeout=2)[1].decode("utf-8", "replace")[:2000])
    raise SystemExit(1)
print("[+] parent 上线: %s" % psess.id)

# child：监听在 parent 侧不可用，改为让 parent 起一个转发端口不可行，
# 因此这里直接验证 MSG_RELAY 信封的编解码与 server 侧路由正确性。
from yitian.common.protocol import (MSG_RELAY, MSG_PING, MSG_PONG, envelope,
                                    parse_envelope)
from yitian.server.registry import Session

# 构造一个虚拟 child 会话，父为 psess
child = Session("child_test_0001")
child.build_id = "deadbeefdeadbeef"
child.parent_id = psess.id
child.transport = "tcp"
child.alive = True
srv.registry.add(child)
print("[*] 注册虚拟 child 会话 %s，父=%s" % (child.id, psess.id))

# 模拟 parent 把一个内层 PING 封进 RELAY 发给 server
inner = envelope(MSG_PING, {"ts": 12345})
outer = envelope(MSG_RELAY, {"child": child.id, "inner": inner})
resp = srv.handle(psess, parse_envelope(outer))
print("[*] RELAY 响应条数: %d" % len(resp))

fail = 0
if not resp:
    print("[!] RELAY 无响应")
    fail += 1
else:
    env = parse_envelope(resp[0])
    if env.get("t") != MSG_RELAY:
        print("[!] 响应类型错误: %r" % env.get("t"))
        fail += 1
    else:
        sub = parse_envelope(env["b"]["inner"])
        print("[+] 内层响应类型: %r (期望 PONG=%d)" % (sub.get("t"), MSG_PONG))
        if sub.get("t") != MSG_PONG:
            fail += 1
        if env["b"].get("child") != child.id:
            print("[!] child 字段不匹配")
            fail += 1

# 再验证：指向不存在的 child 时返回 ERROR
bad = envelope(MSG_RELAY, {"child": "nope", "inner": inner})
resp2 = srv.handle(psess, parse_envelope(bad))
if resp2 and parse_envelope(resp2[0]).get("t") == 9:
    print("[+] 无效 child 正确返回 ERROR")
else:
    print("[!] 无效 child 未返回 ERROR")
    fail += 1

parent.kill()


def _shutdown():
    """优雅关停事件循环。

    直接 loop.stop() 会在解释器退出时留下 pending 的 accept / _handle 任务，
    Python 会打印 "Task was destroyed but it is pending!" —— 看起来像失败，
    实际只是测试收尾不干净。这里先把所有任务 cancel 掉并等它们真正结束，
    再停循环。
    """
    async def _do():
        tasks = [t for t in asyncio.all_tasks()
                 if t is not asyncio.current_task()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        loop.stop()

    loop.create_task(_do())


loop.call_soon_threadsafe(_shutdown)
time.sleep(0.3)

print()
print("RESULT:", "ALL PASS" if fail == 0 else "%d FAILURES" % fail)
sys.exit(1 if fail else 0)
