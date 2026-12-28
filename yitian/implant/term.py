# -*- coding: utf-8 -*-
"""F4 交互式终端（Python 植入体）：POSIX PTY / Windows 重定向管道。

复用 MSG_STREAM：open/status/data/close；输入/窗口/信号由 TermManager 分派。
"""
import os
import shutil
import signal
import struct
import subprocess
import threading
import time

from ..common.protocol import MSG_STREAM, envelope


class TermSession:
    def __init__(self, manager, sid, body):
        self.manager = manager
        self.agent = manager.agent
        self.sid = sid
        self.lock = threading.Lock()
        self.cond = threading.Condition()
        self.queue = []
        self.alive = False
        self.finished = False
        self.exit_code = -1
        self.seq = 0
        self.pid = 0
        self.master_fd = -1
        self.proc = None
        self.shell = str(body.get("shell") or ("cmd" if os.name == "nt" else "bash"))[:120]
        self.cwd = str(body.get("cwd") or "")[:1000]
        self.cols = _clamp(body.get("cols"), 120, 20, 500)
        self.rows = _clamp(body.get("rows"), 30, 5, 200)
        env = body.get("env") if isinstance(body.get("env"), dict) else {}
        self.env = {str(k): str(v) for k, v in env.items() if isinstance(k, str) and v is not None}
        self.send_lock = threading.Lock()

    def _send_frame(self, body):
        try:
            tr = self.agent.transport
            env = envelope(MSG_STREAM, body)
            if hasattr(tr, "send_frame"):
                tr.send_frame(env)
            else:
                tr.roundtrip(env)
        except Exception:
            pass

    def _send_data(self, chunk):
        with self.lock:
            self.seq += 1
            seq = self.seq
        self._send_frame({"stream": self.sid, "data": chunk, "seq": seq})

    def _send_status(self, ok, err=""):
        try:
            self.agent._send_stream_status(self.sid, ok, err)
        except Exception:
            pass

    def _queue(self, chunk):
        if not chunk:
            return
        with self.cond:
            self.queue.append(chunk)
            self.cond.notify_all()

    def start(self):
        try:
            with self.lock:
                self.alive = True
            threading.Thread(target=self._sender, name="yj-term-send", daemon=True).start()
            if os.name == "nt":
                self._start_pipe()
            else:
                self._start_pty()
            self._send_status(True)
        except Exception as exc:
            self._send_status(False, "%s: %s" % (type(exc).__name__, exc))
            self._finish(-1)

    def _find_shell(self):
        cands = []
        if self.shell and self.shell.lower() not in ("cmd", "cmd.exe", "powershell", "powershell.exe"):
            cands.append(self.shell)
        cands += [os.environ.get("SHELL", ""), "bash", "sh", "/bin/sh"]
        for c in cands:
            if not c:
                continue
            p = shutil.which(c)
            if p:
                return p
        return "/bin/sh"

    def _start_pty(self):
        import fcntl
        import pty
        import termios
        shell = self._find_shell()
        cwd = os.path.expanduser(self.cwd) if self.cwd else ""
        if cwd and not os.path.isdir(cwd):
            cwd = ""
        env = dict(os.environ)
        env.update(self.env)
        env["TERM"] = "xterm-256color"
        pid, fd = pty.fork()
        if pid == 0:
            try:
                if cwd:
                    os.chdir(cwd)
                os.execvpe(shell, [shell, "-i"], env)
            except Exception:
                pass
            os._exit(127)
        self.pid = pid
        self.master_fd = fd
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", self.rows, self.cols, 0, 0))
        except Exception:
            pass
        threading.Thread(target=self._read_posix, name="yj-term-rd", daemon=True).start()

    def _read_posix(self):
        import select
        fd = self.master_fd
        code = -1
        try:
            while not self.finished:
                try:
                    r, _, _ = select.select([fd], [], [], 0.2)
                except Exception:
                    break
                if not r:
                    continue
                try:
                    data = os.read(fd, 16384)
                except OSError:
                    break
                if not data:
                    break
                self._queue(data)
        finally:
            try:
                _, st = os.waitpid(self.pid, 0)
                if hasattr(os, "waitstatus_to_exitcode"):
                    code = os.waitstatus_to_exitcode(st)
                elif os.WIFEXITED(st):
                    code = os.WEXITSTATUS(st)
                elif os.WIFSIGNALED(st):
                    code = -os.WTERMSIG(st)
            except Exception:
                pass
            self._finish(code)

    def _start_pipe(self):
        env = dict(os.environ)
        env.update(self.env)
        shell = self.shell.strip()
        low = shell.lower()
        if low in ("powershell", "powershell.exe"):
            argv = [shutil.which("powershell.exe") or "powershell.exe",
                    "-NoLogo", "-NoProfile"]
        elif low in ("pwsh", "pwsh.exe"):
            argv = [shutil.which("pwsh.exe") or shutil.which("pwsh") or "pwsh.exe",
                    "-NoLogo", "-NoProfile"]
        elif low in ("bash", "bash.exe"):
            argv = [shutil.which("bash.exe") or shutil.which("bash") or "bash.exe"]
        elif low in ("", "cmd", "cmd.exe"):
            argv = [os.environ.get("COMSPEC") or "cmd.exe"]
        else:
            argv = [shutil.which(shell) or shell]
        cwd = os.path.expanduser(self.cwd) if self.cwd else None
        if cwd and not os.path.isdir(cwd):
            cwd = None
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, bufsize=0, cwd=cwd, env=env,
                                     creationflags=flags)
        self.pid = self.proc.pid
        threading.Thread(target=self._read_pipe, name="yj-term-rd", daemon=True).start()

    def _read_pipe(self):
        code = -1
        try:
            fd = self.proc.stdout.fileno()
            while not self.finished:
                try:
                    data = os.read(fd, 16384)
                except OSError:
                    break
                if not data:
                    break
                self._queue(data)
        finally:
            try:
                code = self.proc.wait(timeout=5)
            except Exception:
                pass
            self._finish(code)

    def _sender(self):
        while True:
            batch = b""
            with self.cond:
                while not self.queue and not self.finished:
                    self.cond.wait(timeout=0.5)
                if not self.queue and self.finished:
                    break
                if len(self.queue) == 1:
                    self.cond.wait(timeout=0.025)
                while self.queue:
                    head = self.queue[0]
                    if batch and len(batch) + len(head) > 16384:
                        break
                    self.queue.pop(0)
                    batch += head
                    if len(batch) >= 16384:
                        break
            if batch:
                self._send_data(batch)
        with self.lock:
            code = self.exit_code
        self._send_frame({"stream": self.sid, "close": True, "code": code})

    def _close_fd(self):
        fd = self.master_fd
        self.master_fd = -1
        if fd >= 0:
            try:
                os.close(fd)
            except Exception:
                pass
        if self.proc is not None:
            for fh in (self.proc.stdin, self.proc.stdout):
                try:
                    if fh:
                        fh.close()
                except Exception:
                    pass

    def _finish(self, code):
        with self.lock:
            if self.finished:
                return
            self.finished = True
            self.alive = False
            self.exit_code = code
        self._close_fd()
        self.manager.remove(self.sid, self)
        with self.cond:
            self.cond.notify_all()

    def write(self, data):
        if not data:
            return
        with self.send_lock:
            if os.name == "nt":
                p = self.proc
                if p is None or p.stdin is None:
                    return
                try:
                    p.stdin.write(data)
                    p.stdin.flush()
                except Exception:
                    pass
            else:
                fd = self.master_fd
                if fd < 0:
                    return
                try:
                    os.write(fd, data)
                except OSError:
                    pass

    def resize(self, cols, rows):
        with self.lock:
            self.cols = _clamp(cols, self.cols, 20, 500)
            self.rows = _clamp(rows, self.rows, 5, 200)
            c, r, fd = self.cols, self.rows, self.master_fd
        if os.name != "nt" and fd >= 0:
            try:
                import fcntl
                import termios
                fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))
            except Exception:
                pass

    def signal(self, sig):
        sig = str(sig or "").upper()
        if sig == "INT":
            self.write(b"\x03")
            return
        if sig == "EOF":
            self.write(b"\x04")
            return
        if sig not in ("TERM", "KILL"):
            return
        if os.name == "nt":
            self.close()
            return
        try:
            os.killpg(os.getpgid(self.pid), signal.SIGTERM if sig == "TERM" else signal.SIGKILL)
        except Exception:
            try:
                os.kill(self.pid, signal.SIGTERM if sig == "TERM" else signal.SIGKILL)
            except Exception:
                pass

    def close(self):
        with self.lock:
            if self.finished:
                return
            self.alive = False
        if os.name == "nt":
            if self.proc is not None:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        else:
            try:
                os.killpg(os.getpgid(self.pid), signal.SIGKILL)
            except Exception:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except Exception:
                    pass
        self._finish(-1)

    def handle(self, body):
        data = body.get("data")
        if data:
            if not isinstance(data, (bytes, bytearray)):
                data = str(data).encode("utf-8", "replace")
            self.write(bytes(data))
        action = body.get("action")
        if action == "resize":
            self.resize(body.get("cols"), body.get("rows"))
        elif action == "signal":
            self.signal(body.get("sig"))
        if body.get("close"):
            self.close()


def _clamp(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


class TermManager:
    def __init__(self, agent):
        self.agent = agent
        self.terms = {}
        self.lock = threading.Lock()

    def open(self, sid, body):
        t = TermSession(self, sid, body)
        with self.lock:
            self.terms[sid] = t
        t.start()

    def remove(self, sid, term):
        with self.lock:
            if self.terms.get(sid) is term:
                self.terms.pop(sid, None)

    def handle(self, sid, body):
        with self.lock:
            t = self.terms.get(sid)
        if t is None:
            return False
        t.handle(body)
        return True

    def close_all(self):
        with self.lock:
            items = list(self.terms.values())
            self.terms.clear()
        for t in items:
            try:
                t.close()
            except Exception:
                pass
