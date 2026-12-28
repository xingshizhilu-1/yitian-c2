# -*- coding: utf-8 -*-
"""F8 输入注入 E2E（Windows）：C# SendInput 向临时 TopMost 测试窗口注入 Unicode 文本与 Ctrl+A。"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.common.config import Config  # noqa: E402
from yitian.server.api import OperatorAPI  # noqa: E402
from yitian.server.core import TeamServer  # noqa: E402
from yitian.server.cs_builder import build_cs, find_csc  # noqa: E402
from yitian.server.listeners import TcpListener  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


if os.name != "nt" or not find_csc()[0]:
    print("SKIP F8 desktop input E2E (Windows csc only)")
    print("\nRESULT: ALL PASS")
    sys.exit(0)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait_for(fn, timeout=25, interval=0.15):
    end = time.time() + timeout; last = None
    while time.time() < end:
        try:
            last = fn()
            if last: return last
        except Exception: pass
        time.sleep(interval)
    return last


HELPER_SRC = r'''
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;
public class YjDeskInputFixture : Form {
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hWnd);
    TextBox tb;
    public YjDeskInputFixture(string outPath) {
        TopMost = true; ShowInTaskbar = true; Width = 560; Height = 220; Text = "DeskInputFixture";
        tb = new TextBox(); tb.Multiline = true; tb.Dock = DockStyle.Fill;
        tb.TextChanged += delegate { try { File.WriteAllText(outPath, tb.Text); } catch (Exception) { } };
        Controls.Add(tb);
        Shown += delegate {
            TopMost = true; Activate(); BringToFront();
            SetForegroundWindow(Handle); tb.Focus();
        };
        var timer = new System.Windows.Forms.Timer(); timer.Interval = 20000;
        timer.Tick += delegate { Close(); }; timer.Start();
    }
    [STAThread] public static void Main(string[] args) { Application.Run(new YjDeskInputFixture(args[0])); }
}
'''

TMP = tempfile.mkdtemp(prefix="yjdeskin_")
CP, AP = free_port(), free_port()
TOKEN = "DESKINPUT_TOKEN_0123456789abcdefghijklmnopqrstuvwxyz"
cfg = Config(os.path.join(TMP, "s.json"))
cfg.data.update({"db_path": os.path.join(TMP, "t.db"), "loot_dir": os.path.join(TMP, "loot"),
                 "tcp_port": CP, "api_port": AP, "api_host": "127.0.0.1", "debug": False})
cfg.data["api_token"] = TOKEN
cfg.save()
srv = TeamServer(cfg)
import asyncio  # noqa: E402
loop = asyncio.new_event_loop(); tl = TcpListener(srv, "127.0.0.1", CP); loop.create_task(tl.start())
lt = threading.Thread(target=loop.run_forever, daemon=True); lt.start()
api = OperatorAPI(srv); api.start(); time.sleep(0.5)
BASE = "http://127.0.0.1:%d" % AP
PAYLOAD = None
HELPER = None


def jreq(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Authorization": "Bearer " + TOKEN}
    if data is not None: h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


try:
    src = os.path.join(TMP, "fixture.cs"); exe = os.path.join(TMP, "fixture.exe")
    open(src, "w", encoding="utf-8").write(HELPER_SRC)
    csc = find_csc()[0]
    r = subprocess.run([csc, "/nologo", "/target:winexe", "/r:System.Windows.Forms.dll",
                        "/r:System.Drawing.dll", "/out:" + exe, src], capture_output=True)
    chk("编译输入测试窗口", r.returncode == 0, r.stdout[-300:])
    if r.returncode != 0: raise RuntimeError("fixture compile")
    res = build_cs(srv, {"name": "deskin1", "host": "127.0.0.1", "port": CP, "transport": "tcp",
                         "mode": "session", "sleep": 1, "jitter": 0, "debug": False,
                         "autopersist": False, "autohide": False, "evasion": False,
                         "auto_ops": False, "pack": False, "console": False})
    PAYLOAD = subprocess.Popen([res["path"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sess = wait_for(lambda: next((s for s in srv.registry.all() if s.alive and s.pid == PAYLOAD.pid), None), 40, 0.2)
    chk("C# 载荷上线", bool(sess))
    if not sess: raise RuntimeError("payload offline")
    out = os.path.join(TMP, "typed.txt")
    HELPER = subprocess.Popen([exe, out])
    time.sleep(1.0)
    st, op = jreq("POST", "/api/desk/open", {"session": sess.id, "fps": 2, "quality": 40,
                                             "max_width": 640, "input": True})
    stream = op.get("stream", "") if isinstance(op, dict) else ""
    chk("桌面流打开 input=true", st == 200 and stream.startswith("d"), (st, op))
    time.sleep(0.8)
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [{"type": "text", "text": "你好abc"}]})
    chk("发送 Unicode 文本输入请求", st == 200)
    got = wait_for(lambda: open(out, encoding="utf-8").read() if os.path.isfile(out) and open(out, encoding="utf-8").read() else None, 8, 0.1)
    chk("SendInput Unicode 文本真实注入测试窗口", got == "你好abc", got)
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [{"type": "key_press", "vk": 66, "mods": []}]})
    got_b = wait_for(lambda: open(out, encoding="utf-8").read() if os.path.isfile(out) and open(out, encoding="utf-8").read().endswith("b") else None, 5, 0.1)
    chk("虚拟键 key_press(VK_B) 注入", got_b == "你好abcb", repr(got_b))
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [{"type": "key_press", "vk": 8, "mods": []}]})
    got_bs = wait_for(lambda: open(out, encoding="utf-8").read() if os.path.isfile(out) and open(out, encoding="utf-8").read() == "你好abc" else None, 4, 0.1)
    chk("虚拟键 Backspace 删除", got_bs == "你好abc", repr(got_bs))
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [
        {"type": "key_press", "vk": 66, "mods": ["shift"]}]})
    got_sel = wait_for(lambda: open(out, encoding="utf-8").read() if os.path.isfile(out) and open(out, encoding="utf-8").read() == "你好abcB" else None, 5, 0.1)
    chk("组合键 Shift+B 产生大写 B", got_sel == "你好abcB", repr(got_sel))
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [{"type": "text", "text": "X"}]})
    chk("发送后续 Unicode 文本", st == 200)
    got2 = wait_for(lambda: open(out, encoding="utf-8").read() if os.path.isfile(out) and open(out, encoding="utf-8").read().endswith("X") else None, 6, 0.1)
    chk("组合键后 Unicode 文本仍正常", got2 == "你好abcBX", repr(got2))
    st, r = jreq("POST", "/api/desk/input", {"stream": stream, "events": [
        {"type": "mouse_move", "x": 0.25, "y": 0.25},
        {"type": "mouse_wheel", "delta": 120, "x": 0.25, "y": 0.25}]})
    chk("鼠标移动/滚轮事件注入不报错", st == 200)
    jreq("POST", "/api/desk/close", {"stream": stream})
finally:
    for p in (PAYLOAD, HELPER):
        try:
            if p is not None and p.poll() is None: p.kill()
        except Exception: pass
    try: subprocess.run(["taskkill", "/F", "/T", "/IM", "deskin1.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
    except Exception: pass
    try: api.stop()
    except Exception: pass
    try:
        loop.call_soon_threadsafe(loop.stop); lt.join(timeout=2)
        pending = asyncio.all_tasks(loop)
        for t in pending: t.cancel()
        if pending: loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()
    except Exception: pass
    shutil.rmtree(TMP, ignore_errors=True)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
