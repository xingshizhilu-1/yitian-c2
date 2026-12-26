"""P0-3 残余验证：HTTP 有界并发（BoundedSemaphore）拒绝与归还。

把 request_cap 调到 2，两个慢请求占满槽位后：
  * 第 3 个连接应被立即关闭（无任何响应字节），且不新增处理线程；
  * 两个占槽请求完成后槽位必须归还（异常/正常路径都走 finally）；
  * 归还后新请求可以成功处理。
"""
import socket
import threading
import time
import sys
import os
from http.server import BaseHTTPRequestHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.server.api import _ExclusiveHTTPServer  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


gate = threading.Event()
seen = []
seen_lock = threading.Lock()


class SlowHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def do_GET(self):
        with seen_lock:
            seen.append(threading.current_thread().name)
        gate.wait(8)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass


class Tiny(_ExclusiveHTTPServer):
    request_cap = 2
    daemon_threads = True


httpd = Tiny(("127.0.0.1", 0), SlowHandler)
port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()
time.sleep(0.3)


def open_get():
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
    return s


s1 = open_get()
s2 = open_get()
for _ in range(60):
    if len(seen) >= 2:
        break
    time.sleep(0.05)
time.sleep(0.15)
chk("两个慢请求已进入处理并占满槽位",
    len(seen) >= 2 and httpd._req_slots._value == 0,
    "seen=%d slots=%d" % (len(seen), httpd._req_slots._value))

t0 = time.time()
s3 = socket.create_connection(("127.0.0.1", port), timeout=3)
s3.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
s3.settimeout(2.0)
try:
    data = s3.recv(1024)
except Exception:
    data = b""
dt = time.time() - t0
chk("第 3 个连接被立即拒绝（无响应字节）", data == b"" and dt < 1.5, (data[:20], round(dt, 2)))
s3.close()
time.sleep(0.2)
chk("被拒绝的连接没有新增处理线程", len(seen) == 2, len(seen))

# 放行两个慢请求，读完整响应
gate.set()
all_ok = True
for i, s in enumerate((s1, s2)):
    s.settimeout(4)
    buf = b""
    while True:
        try:
            chunk = s.recv(4096)
        except Exception:
            break
        if not chunk:
            break
        buf += chunk
    s.close()
    if not (b"200" in buf and buf.endswith(b"ok")):
        all_ok = False
        print("    连接 %d 响应异常: %r" % (i + 1, buf[:80]))
chk("占槽的两个请求均拿到 200/ok", all_ok)

for _ in range(80):
    if httpd._req_slots._value == 2:
        break
    time.sleep(0.05)
chk("处理完成后槽位归还", httpd._req_slots._value == 2, httpd._req_slots._value)

# 归还后新请求可成功
s4 = open_get()
s4.settimeout(4)
buf = b""
while True:
    try:
        chunk = s4.recv(4096)
    except Exception:
        break
    if not chunk:
        break
    buf += chunk
s4.close()
chk("归还后新连接可成功处理", b"200" in buf and buf.endswith(b"ok"), buf[:60])
chk("最终槽位恢复满额 2", httpd._req_slots._value == 2, httpd._req_slots._value)

httpd.shutdown()
httpd.server_close()
print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
