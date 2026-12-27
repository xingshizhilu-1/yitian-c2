// F4 交互式终端（Phase 1）：重定向原始 stdio 字节的持久 shell 流。
// 复用 MSG_STREAM：open/status/data/close + 输入/窗口/信号。C# 5 / .NET 4.0。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

namespace Yj
{
    public partial class Agent
    {
        sealed class TermStream
        {
            public readonly string Id;
            public readonly Process Proc;
            public readonly object Lock = new object();
            public readonly object QLock = new object();
            public readonly Queue<byte[]> OutQ = new Queue<byte[]>();
            public readonly object ILock = new object();
            public readonly Queue<byte[]> InQ = new Queue<byte[]>();
            public bool InputOpen = true;
            public volatile bool FinishRequested = false;
            public bool ProcessDone = false;
            public int ReaderCount = 2;
            public int ExitCode = -1;
            public long Seq = 0;

            public TermStream(string id, Process proc)
            {
                Id = id;
                Proc = proc;
            }

            public void PulseSender()
            {
                lock (QLock) { Monitor.PulseAll(QLock); }
            }
            public void PulseInput() { lock (ILock) { Monitor.PulseAll(ILock); } }
        }

        readonly object _termsLock = new object();
        readonly Dictionary<string, TermStream> _terms = new Dictionary<string, TermStream>();

        static string TermStr(Dictionary<string, object> body, string key)
        {
            object v;
            if (body != null && body.TryGetValue(key, out v) && v != null)
                return Convert.ToString(v);
            return "";
        }

        void SendTermFrame(Dictionary<string, object> body)
        {
            try
            {
                byte[] env = Proto.Envelope(Proto.MSG_STREAM, body, 0);
                if (Tr is TcpTransport) ((TcpTransport)Tr).SendFrame(env);
                else if (Tr != null) Tr.Roundtrip(env);
            }
            catch (Exception ex) { Log("term send: " + ex.Message); }
        }

        void SendTermStatus(string sid, bool ok, string err)
        {
            var b = new Dictionary<string, object>();
            b["stream"] = sid;
            b["status"] = ok ? "ok" : "fail";
            if (!ok) b["err"] = err ?? "terminal open failed";
            SendTermFrame(b);
        }

        void SendTermClose(string sid, int code)
        {
            var b = new Dictionary<string, object>();
            b["stream"] = sid;
            b["close"] = true;
            b["code"] = (long)code;
            SendTermFrame(b);
        }

        void SendTermData(TermStream ts, byte[] data)
        {
            if (data == null || data.Length == 0) return;
            long seq;
            lock (ts.Lock) { ts.Seq++; seq = ts.Seq; }
            var b = new Dictionary<string, object>();
            b["stream"] = ts.Id;
            b["data"] = data;
            b["seq"] = seq;
            SendTermFrame(b);
        }

        static string TermResolveShell(string shell, out string args)
        {
            string s = (shell ?? "").Trim();
            string low = s.ToLowerInvariant();
            args = "";
            if (low.Length == 0 || low == "cmd" || low == "cmd.exe")
            {
                string comspec = Environment.GetEnvironmentVariable("COMSPEC");
                args = "/Q /K chcp 65001>nul";
                return string.IsNullOrEmpty(comspec) ? "cmd.exe" : comspec;
            }
            if (low == "powershell" || low == "powershell.exe")
            {
                args = "-NoLogo -NoProfile -NoExit -Command -";
                return "powershell.exe";
            }
            if (low == "pwsh" || low == "pwsh.exe")
            {
                args = "-NoLogo -NoProfile -NoExit -Command -";
                return "pwsh.exe";
            }
            return s;
        }

        void OpenTerm(string sid, Dictionary<string, object> body)
        {
            Process proc = null;
            try
            {
                lock (_termsLock)
                {
                    if (_terms.ContainsKey(sid))
                    {
                        SendTermStatus(sid, false, "duplicate stream id");
                        return;
                    }
                }
                string args;
                string file = TermResolveShell(TermStr(body, "shell"), out args);
                string cwd = TermStr(body, "cwd").Trim();
                var psi = new ProcessStartInfo();
                psi.FileName = file;
                psi.Arguments = args;
                psi.UseShellExecute = false;
                psi.RedirectStandardInput = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                psi.StandardOutputEncoding = Encoding.UTF8;
                psi.StandardErrorEncoding = Encoding.UTF8;
                if (cwd.Length > 0)
                {
                    try { if (Directory.Exists(cwd)) psi.WorkingDirectory = cwd; }
                    catch (Exception) { }
                }
                object envObj;
                if (body != null && body.TryGetValue("env", out envObj))
                {
                    var env = envObj as Dictionary<string, object>;
                    if (env != null)
                    {
                        foreach (KeyValuePair<string, object> kv in env)
                        {
                            if (string.IsNullOrEmpty(kv.Key) || kv.Value == null) continue;
                            try { psi.EnvironmentVariables[kv.Key] = Convert.ToString(kv.Value); }
                            catch (Exception) { }
                        }
                    }
                }
                proc = Process.Start(psi);
                if (proc == null) throw new Exception("process not started");
                var ts = new TermStream(sid, proc);
                lock (_termsLock) { _terms[sid] = ts; }
                var sender = Evasion.Bg(delegate () { PumpTermSender(ts); }, "yj-ts");
                sender.Start();
                var writer = Evasion.Bg(delegate () { PumpTermWriter(ts); }, "yj-ti");
                writer.Start();
                SendTermStatus(sid, true, "");
                var ro = Evasion.Bg(delegate () { PumpTermReader(ts, proc.StandardOutput.BaseStream); }, "yj-to");
                var re = Evasion.Bg(delegate () { PumpTermReader(ts, proc.StandardError.BaseStream); }, "yj-te");
                var we = Evasion.Bg(delegate () { WaitTermExit(ts); }, "yj-tw");
                ro.Start();
                re.Start();
                we.Start();
                Log("term open " + sid + " shell=" + file);
            }
            catch (Exception ex)
            {
                try { if (proc != null) { proc.Kill(); proc.Dispose(); } } catch (Exception) { }
                string msg = ex.GetType().Name + ": " + ex.Message;
                Log("term open " + sid + " failed: " + msg);
                SendTermStatus(sid, false, msg);
            }
        }

        void PumpTermReader(TermStream ts, Stream src)
        {
            byte[] buf = new byte[16384];
            try
            {
                while (true)
                {
                    int n = src.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    byte[] chunk = new byte[n];
                    Buffer.BlockCopy(buf, 0, chunk, 0, n);
                    lock (ts.QLock)
                    {
                        ts.OutQ.Enqueue(chunk);
                        Monitor.PulseAll(ts.QLock);
                    }
                }
            }
            catch (Exception) { }
            lock (ts.Lock)
            {
                if (ts.ReaderCount > 0) ts.ReaderCount--;
            }
            TryFinishTerm(ts);
        }

        void WaitTermExit(TermStream ts)
        {
            int code = -1;
            try
            {
                ts.Proc.WaitForExit();
                code = ts.Proc.ExitCode;
            }
            catch (Exception) { }
            lock (ts.Lock)
            {
                ts.ExitCode = code;
                ts.ProcessDone = true;
            }
            TryFinishTerm(ts);
        }

        void TryFinishTerm(TermStream ts)
        {
            bool finish = false;
            lock (ts.Lock)
            {
                if (!ts.FinishRequested && ts.ProcessDone && ts.ReaderCount <= 0)
                {
                    ts.FinishRequested = true;
                    ts.InputOpen = false;
                    finish = true;
                }
            }
            if (finish)
            {
                ts.PulseInput();
                RemoveTerm(ts);
                ts.PulseSender();
            }
        }

        void PumpTermSender(TermStream ts)
        {
            while (true)
            {
                byte[] batch = null;
                lock (ts.QLock)
                {
                    while (ts.OutQ.Count == 0 && !ts.FinishRequested)
                        Monitor.Wait(ts.QLock);
                    if (ts.OutQ.Count == 0 && ts.FinishRequested) break;
                    // 首个块到达后等 25ms 合并高频小块；已有积压时连续发送。
                    if (ts.OutQ.Count == 1) Monitor.Wait(ts.QLock, 25);
                    using (var ms = new MemoryStream())
                    {
                        while (ts.OutQ.Count > 0)
                        {
                            byte[] head = ts.OutQ.Peek();
                            if (ms.Length > 0 && ms.Length + head.Length > 16384) break;
                            ts.OutQ.Dequeue();
                            ms.Write(head, 0, head.Length);
                            if (ms.Length >= 16384) break;
                        }
                        if (ms.Length > 0) batch = ms.ToArray();
                    }
                }
                if (batch != null) SendTermData(ts, batch);
            }
            int code;
            lock (ts.Lock) code = ts.ExitCode;
            SendTermClose(ts.Id, code);
            try { ts.Proc.Dispose(); } catch (Exception) { }
        }

        void RemoveTerm(TermStream ts)
        {
            lock (_termsLock)
            {
                TermStream cur;
                if (_terms.TryGetValue(ts.Id, out cur) && object.ReferenceEquals(cur, ts))
                    _terms.Remove(ts.Id);
            }
        }

        void WriteTerm(TermStream ts, byte[] data)
        {
            if (data == null || data.Length == 0) return;
            lock (ts.ILock)
            {
                if (!ts.InputOpen) return;
                ts.InQ.Enqueue(data);
                Monitor.PulseAll(ts.ILock);
            }
        }

        void PumpTermWriter(TermStream ts)
        {
            while (true)
            {
                byte[] data = null;
                lock (ts.ILock)
                {
                    while (ts.InQ.Count == 0 && ts.InputOpen && !ts.FinishRequested)
                        Monitor.Wait(ts.ILock, 500);
                    if (ts.InQ.Count > 0) data = ts.InQ.Dequeue();
                    else if (!ts.InputOpen || ts.FinishRequested) break;
                }
                if (data == null) continue;
                try
                {
                    Stream stdin = ts.Proc.StandardInput.BaseStream;
                    stdin.Write(data, 0, data.Length);
                    stdin.Flush();
                }
                catch (Exception) { lock (ts.ILock) ts.InputOpen = false; break; }
            }
            try { ts.Proc.StandardInput.Close(); } catch (Exception) { }
        }

        static void KillTermTree(Process proc)
        {
            if (proc == null) return;
            int pid = 0;
            try { if (!proc.HasExited) pid = proc.Id; } catch (Exception) { }
            if (pid > 0)
            {
                try
                {
                    var psi = new ProcessStartInfo("taskkill", "/F /T /PID " + pid);
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    var k = Process.Start(psi);
                    if (k != null)
                    {
                        try { k.WaitForExit(2000); } catch (Exception) { }
                        try { k.Dispose(); } catch (Exception) { }
                    }
                }
                catch (Exception) { }
            }
            try { if (!proc.HasExited) proc.Kill(); } catch (Exception) { }
        }

        void CloseTermOperator(TermStream ts)
        {
            bool finish = false;
            lock (ts.Lock)
            {
                if (!ts.FinishRequested)
                {
                    ts.FinishRequested = true;
                    ts.InputOpen = false;
                    finish = true;
                }
            }
            if (!finish) return;
            ts.PulseInput();
            KillTermTree(ts.Proc);
            RemoveTerm(ts);
            ts.PulseSender();
        }

        bool HandleTermInput(string sid, Dictionary<string, object> body)
        {
            TermStream ts;
            lock (_termsLock)
            {
                if (!_terms.TryGetValue(sid, out ts)) return false;
            }
            byte[] data = body.ContainsKey("data") ? body["data"] as byte[] : null;
            if (data != null && data.Length > 0) WriteTerm(ts, data);
            string action = TermStr(body, "action");
            if (action == "resize")
            {
                // Phase 1 重定向管道没有 TTY winsize；接口保持兼容，升级 ConPTY 后生效。
            }
            else if (action == "signal")
            {
                string sig = TermStr(body, "sig").ToUpperInvariant();
                if (sig == "INT") WriteTerm(ts, new byte[] { 3 });
                else if (sig == "EOF") WriteTerm(ts, new byte[] { 4 });
                else if (sig == "TERM" || sig == "KILL") CloseTermOperator(ts);
            }
            bool close = false;
            if (body.ContainsKey("close"))
                try { close = Convert.ToBoolean(body["close"]); } catch (Exception) { }
            if (close) CloseTermOperator(ts);
            return true;
        }

        /// <summary>连接断开/进程退出前清理全部终端子进程树与泵线程。</summary>
        internal void TerminateAllTerms()
        {
            List<TermStream> list;
            lock (_termsLock)
            {
                list = new List<TermStream>(_terms.Values);
                _terms.Clear();
            }
            foreach (TermStream ts in list)
            {
                bool finish = false;
                lock (ts.Lock)
                {
                    if (!ts.FinishRequested) { ts.FinishRequested = true; finish = true; }
                    ts.InputOpen = false;
                }
                if (finish)
                {
                    ts.PulseInput();
                    KillTermTree(ts.Proc);
                    ts.PulseSender();
                }
            }
        }
    }
}
