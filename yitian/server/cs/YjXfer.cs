// F5 分块传输（C# 5 / .NET 4.0）：get 发送 / put 接收，gzip 逐块压缩、CRC32、ack、续传。
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Threading;

namespace Yj
{
    public partial class Agent
    {
        sealed class XferTask
        {
            public string Id;
            public string Dir;
            public string Path;
            public string Name;
            public int ChunkSize = 65536;
            public string Enc = "gzip";
            public int RateKbps;
            public long Size;
            public string Sha256 = "";
            public long NextOffset;
            public long Seq;
            public string State = "opening";
            public string Error = "";
            public string TempPath = "";
            public string StatePath = "";
            public FileStream Fh;
            public readonly object Cv = new object();
            public string SigKind = null;
            public Dictionary<string, object> SigData = null;
        }

        readonly object _xfersLock = new object();
        readonly Dictionary<string, XferTask> _xfers = new Dictionary<string, XferTask>();
        static readonly uint[] XferCrcTable = XferMakeCrcTable();

        static uint[] XferMakeCrcTable()
        {
            uint[] t = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int k = 0; k < 8; k++)
                    c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                t[i] = c;
            }
            return t;
        }

        static uint XferCrc32(byte[] data)
        {
            uint c = 0xFFFFFFFFu;
            for (int i = 0; i < data.Length; i++)
                c = XferCrcTable[(c ^ data[i]) & 0xFF] ^ (c >> 8);
            return c ^ 0xFFFFFFFFu;
        }

        static byte[] XferGzip(byte[] raw)
        {
            using (var ms = new MemoryStream())
            {
                using (var gz = new GZipStream(ms, CompressionMode.Compress, true))
                    gz.Write(raw, 0, raw.Length);
                return ms.ToArray();
            }
        }

        static byte[] XferGunzip(byte[] wire)
        {
            using (var input = new MemoryStream(wire))
            using (var gz = new GZipStream(input, CompressionMode.Decompress))
            using (var outp = new MemoryStream())
            {
                byte[] buf = new byte[8192];
                int n;
                while ((n = gz.Read(buf, 0, buf.Length)) > 0) outp.Write(buf, 0, n);
                return outp.ToArray();
            }
        }

        static string XferFileSha(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                return Util.Hex(sha.ComputeHash(fs));
            }
        }

        void XferNotify(XferTask x, string kind, Dictionary<string, object> data)
        {
            lock (x.Cv)
            {
                x.SigKind = kind;
                x.SigData = data ?? new Dictionary<string, object>();
                Monitor.PulseAll(x.Cv);
            }
        }

        string XferWaitSignal(XferTask x, int timeoutMs, out Dictionary<string, object> data)
        {
            data = null;
            lock (x.Cv)
            {
                if (x.SigKind == null && x.State != "done" && x.State != "failed" && x.State != "cancelled")
                    Monitor.Wait(x.Cv, timeoutMs);
                if (x.SigKind == null) return null;
                string k = x.SigKind;
                data = x.SigData ?? new Dictionary<string, object>();
                x.SigKind = null;
                x.SigData = null;
                return k;
            }
        }

        static long XferLong(Dictionary<string, object> d, string k, long def)
        {
            object v;
            if (d == null || !d.TryGetValue(k, out v) || v == null) return def;
            try { return Convert.ToInt64(v); } catch (Exception) { return def; }
        }

        void XferSendRaw(string xid, Dictionary<string, object> body)
        {
            body["stream"] = xid;
            body["xfer_id"] = xid;
            try
            {
                byte[] env = Proto.Envelope(Proto.MSG_STREAM, body, 0);
                if (Tr is TcpTransport) ((TcpTransport)Tr).SendFrame(env);
                else if (Tr != null) Tr.Roundtrip(env);
            }
            catch (Exception ex) { Log("xfer send: " + ex.Message); }
        }

        void OpenXfer(string sid, Dictionary<string, object> body)
        {
            string dir = TermStr(body, "dir");
            var x = new XferTask();
            x.Id = sid;
            x.Dir = dir == "put" ? "put" : "get";
            x.Path = TermStr(body, "path");
            x.Name = TermStr(body, "name");
            if (x.Name.Length == 0) x.Name = Path.GetFileName(x.Path.Replace('\\', '/'));
            try { x.ChunkSize = Math.Max(4096, Math.Min(1048576, Convert.ToInt32(body.ContainsKey("chunk_size") ? body["chunk_size"] : 65536))); }
            catch (Exception) { x.ChunkSize = 65536; }
            string enc = TermStr(body, "enc").ToLowerInvariant();
            x.Enc = (enc == "raw") ? "raw" : "gzip";
            try { x.RateKbps = Math.Max(0, body.ContainsKey("rate_kbps") ? Convert.ToInt32(body["rate_kbps"]) : 0); }
            catch (Exception) { x.RateKbps = 0; }
            try { x.Size = body.ContainsKey("size") ? Convert.ToInt64(body["size"]) : 0; }
            catch (Exception) { x.Size = 0; }
            lock (_xfersLock) { _xfers[sid] = x; }
            if (x.Dir == "get")
            {
                var t = Evasion.Bg(delegate () { XferRunGet(x); }, "yj-xg");
                t.Start();
            }
            Log("xfer open " + sid + " dir=" + x.Dir + " path=" + x.Path);
        }

        void XferSaveState(XferTask x)
        {
            if (string.IsNullOrEmpty(x.StatePath)) return;
            try
            {
                var d = new Dictionary<string, object>();
                d["xfer_id"] = x.Id; d["next_offset"] = x.NextOffset;
                d["size"] = x.Size; d["sha256"] = x.Sha256;
                File.WriteAllText(x.StatePath, MiniJson.Stringify(d), new System.Text.UTF8Encoding(false));
            }
            catch (Exception) { }
        }

        void XferRemove(XferTask x)
        {
            lock (_xfersLock)
            {
                XferTask cur;
                if (_xfers.TryGetValue(x.Id, out cur) && object.ReferenceEquals(cur, x))
                    _xfers.Remove(x.Id);
            }
        }

        void XferRunGet(XferTask x)
        {
            FileStream fs = null;
            try
            {
                fs = new FileStream(x.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                x.Size = fs.Length;
                x.Sha256 = XferFileSha(x.Path);
                x.State = "waiting_resume";
                var meta = new Dictionary<string, object>();
                meta["action"] = "meta"; meta["dir"] = "get"; meta["name"] = x.Name;
                meta["path"] = x.Path; meta["size"] = x.Size; meta["sha256"] = x.Sha256;
                meta["chunk_size"] = (long)x.ChunkSize; meta["enc"] = x.Enc;
                XferSendRaw(x.Id, meta);
                long offset = XferWaitFirstResume(x, meta);
                if (offset < 0) return;
                x.State = "sending";
                byte[] buf = new byte[x.ChunkSize];
                while (x.State != "cancelled" && x.State != "failed" && x.State != "done" && offset < x.Size)
                {
                    fs.Seek(offset, SeekOrigin.Begin);
                    int want = (int)Math.Min((long)buf.Length, x.Size - offset);
                    int n = 0;
                    while (n < want)
                    {
                        int r = fs.Read(buf, n, want - n);
                        if (r <= 0) break;
                        n += r;
                    }
                    if (n <= 0) throw new Exception("source truncated");
                    byte[] raw = new byte[n];
                    Buffer.BlockCopy(buf, 0, raw, 0, n);
                    long wireLen;
                    Dictionary<string, object> chunk = XferMakeChunk(x, raw, offset, out wireLen);
                    DateTime started = DateTime.UtcNow;
                    int retries = 0;
                    bool advanced = false;
                    while (x.State != "cancelled" && x.State != "failed" && x.State != "done")
                    {
                        XferSendRaw(x.Id, chunk);
                        Dictionary<string, object> data;
                        string kind = XferWaitSignal(x, 2000, out data);
                        if (kind == "ack" || kind == "resume")
                        {
                            long nxt = XferLong(data, "next_offset", offset + raw.Length);
                            if (nxt > offset)
                            {
                                offset = Math.Min(x.Size, nxt);
                                x.NextOffset = offset;
                                x.Seq++;
                                advanced = true;
                                break;
                            }
                            continue;
                        }
                        if (kind == "done")
                        {
                            object okv;
                            bool ok = data.TryGetValue("ok", out okv) && Convert.ToBoolean(okv);
                            if (!ok) { x.State = "failed"; x.Error = TermStr(data, "err"); XferRemove(x); return; }
                            x.State = "done"; XferRemove(x);
                            return;
                        }
                        retries++;
                        if (retries > 20) { x.State = "failed"; x.Error = "chunk ack timeout"; XferRemove(x); return; }
                    }
                    if (!advanced) return;
                    if (x.RateKbps > 0)
                    {
                        double need = wireLen * 8.0 / (x.RateKbps * 1000.0);
                        double elapsed = (DateTime.UtcNow - started).TotalSeconds;
                        if (need > elapsed) Thread.Sleep((int)((need - elapsed) * 1000));
                    }
                }
                XferWaitDone(x);
            }
            catch (Exception ex)
            {
                x.State = "failed"; x.Error = ex.GetType().Name + ": " + ex.Message;
                var bad = new Dictionary<string, object>();
                bad["action"] = "done"; bad["ok"] = false; bad["err"] = x.Error;
                XferSendRaw(x.Id, bad);
                XferRemove(x);
            }
            finally { try { if (fs != null) fs.Dispose(); } catch (Exception) { } }
        }

        long XferWaitFirstResume(XferTask x, Dictionary<string, object> meta)
        {
            int retries = 0;
            while (x.State != "cancelled" && x.State != "failed" && x.State != "done")
            {
                Dictionary<string, object> data;
                string kind = XferWaitSignal(x, 2000, out data);
                if (kind == "resume" || kind == "ack")
                    return Math.Max(0, Math.Min(x.Size, XferLong(data, "next_offset", 0)));
                if (kind == "done")
                {
                    object okv;
                    bool ok = data.TryGetValue("ok", out okv) && Convert.ToBoolean(okv);
                    if (!ok) { x.State = "failed"; x.Error = TermStr(data, "err"); XferRemove(x); return -1; }
                }
                retries++;
                if (retries > 45) { x.State = "failed"; x.Error = "waiting resume timeout"; XferRemove(x); return -1; }
                if (retries % 3 == 0) XferSendRaw(x.Id, meta);
            }
            return -1;
        }

        Dictionary<string, object> XferMakeChunk(XferTask x, byte[] raw, long offset, out long wireLen)
        {
            byte[] wire = raw;
            string enc = "r";
            if (x.Enc == "gzip")
            {
                byte[] packed = XferGzip(raw);
                if (packed.Length < raw.Length) { wire = packed; enc = "z"; }
            }
            wireLen = wire.Length;
            var body = new Dictionary<string, object>();
            body["action"] = "chunk"; body["seq"] = x.Seq; body["offset"] = offset;
            body["raw_len"] = (long)raw.Length; body["enc"] = enc;
            body["crc32"] = (long)XferCrc32(raw); body["data"] = wire;
            return body;
        }

        void XferWaitDone(XferTask x)
        {
            int retries = 0;
            while (x.State != "cancelled" && x.State != "failed" && x.State != "done")
            {
                var end = new Dictionary<string, object>();
                end["action"] = "end";
                XferSendRaw(x.Id, end);
                Dictionary<string, object> data;
                string kind = XferWaitSignal(x, 2000, out data);
                if (kind == "done")
                {
                    object okv;
                    bool ok = data.TryGetValue("ok", out okv) && Convert.ToBoolean(okv);
                    if (ok) { x.State = "done"; x.Error = ""; x.NextOffset = x.Size; XferRemove(x); return; }
                    x.State = "failed"; x.Error = TermStr(data, "err"); XferRemove(x);
                    return;
                }
                retries++;
                if (retries > 20) { x.State = "failed"; x.Error = "done timeout"; XferRemove(x); return; }
            }
        }

        void XferCloseFh(XferTask x, bool keepTemp)
        {
            if (x.Fh != null)
            {
                try { x.Fh.Dispose(); } catch (Exception) { }
                x.Fh = null;
            }
            if (!keepTemp)
            {
                try { if (!string.IsNullOrEmpty(x.TempPath) && File.Exists(x.TempPath)) File.Delete(x.TempPath); } catch (Exception) { }
                try { if (!string.IsNullOrEmpty(x.StatePath) && File.Exists(x.StatePath)) File.Delete(x.StatePath); } catch (Exception) { }
            }
        }

        void XferPutFail(XferTask x, string err)
        {
            x.State = "failed"; x.Error = err;
            var d = new Dictionary<string, object>();
            d["action"] = "done"; d["ok"] = false; d["err"] = err; d["next_offset"] = x.NextOffset;
            XferSendRaw(x.Id, d);
            XferCloseFh(x, false);
            XferRemove(x);
        }

        void XferOnPutMeta(XferTask x, Dictionary<string, object> body)
        {
            if (x.Fh != null) return;
            try
            {
                x.Size = Math.Max(0, XferLong(body, "size", 0));
                x.Sha256 = TermStr(body, "sha256").ToLowerInvariant();
                if (x.Sha256.Length != 64) { XferPutFail(x, "bad_meta"); return; }
                try { x.ChunkSize = Math.Max(4096, Math.Min(1048576, Convert.ToInt32(body["chunk_size"]))); }
                catch (Exception) { }
                x.TempPath = x.Path + ".yjpart." + x.Id;
                x.StatePath = x.TempPath + ".json";
                string parent = Path.GetDirectoryName(x.Path);
                if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                x.Fh = new FileStream(x.TempPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
                if (x.Fh.Length > x.Size) x.Fh.SetLength(0);
                x.Fh.Seek(0, SeekOrigin.End);
                x.NextOffset = x.Fh.Position;
                x.State = "receiving";
                XferSaveState(x);
                var resume = new Dictionary<string, object>();
                resume["action"] = "resume"; resume["next_offset"] = x.NextOffset;
                XferSendRaw(x.Id, resume);
            }
            catch (Exception ex) { XferPutFail(x, ex.GetType().Name + ": " + ex.Message); }
        }

        void XferOnPutChunk(XferTask x, Dictionary<string, object> body)
        {
            if (x.State != "receiving" || x.Fh == null) return;
            long offset = XferLong(body, "offset", -1);
            long seq = XferLong(body, "seq", 0);
            long rawLen = XferLong(body, "raw_len", -1);
            long crc = XferLong(body, "crc32", -1) & 0xFFFFFFFFL;
            string enc = TermStr(body, "enc");
            byte[] wire = body.ContainsKey("data") ? body["data"] as byte[] : null;
            if (offset < x.NextOffset)
            {
                var ack0 = new Dictionary<string, object>();
                ack0["action"] = "ack"; ack0["seq"] = seq; ack0["next_offset"] = x.NextOffset;
                XferSendRaw(x.Id, ack0);
                return;
            }
            if (offset != x.NextOffset || (enc != "r" && enc != "z") || wire == null)
            {
                XferPutFail(x, "offset"); return;
            }
            byte[] raw;
            try { raw = enc == "z" ? XferGunzip(wire) : wire; }
            catch (Exception) { XferPutFail(x, "gzip"); return; }
            if (raw.Length != rawLen || XferCrc32(raw) != (uint)crc)
            {
                XferPutFail(x, "crc"); return;
            }
            try
            {
                x.Fh.Seek(offset, SeekOrigin.Begin);
                x.Fh.Write(raw, 0, raw.Length);
                x.Fh.Flush();
            }
            catch (Exception) { XferPutFail(x, "io"); return; }
            x.NextOffset += raw.Length;
            XferSaveState(x);
            var ack = new Dictionary<string, object>();
            ack["action"] = "ack"; ack["seq"] = seq; ack["next_offset"] = x.NextOffset;
            XferSendRaw(x.Id, ack);
        }

        void XferFinishPut(XferTask x)
        {
            if (x.State != "receiving") return;
            try
            {
                x.Fh.Flush();
                x.Fh.Dispose();
                x.Fh = null;
                long size = new FileInfo(x.TempPath).Length;
                if (size != x.Size) { XferPutFail(x, "size_mismatch"); return; }
                if (XferFileSha(x.TempPath) != x.Sha256) { XferPutFail(x, "sha_mismatch"); return; }
                if (File.Exists(x.Path)) File.Delete(x.Path);
                File.Move(x.TempPath, x.Path);
                x.State = "done"; x.Error = "";
                try { if (File.Exists(x.StatePath)) File.Delete(x.StatePath); } catch (Exception) { }
                var done = new Dictionary<string, object>();
                done["action"] = "done"; done["ok"] = true;
                XferSendRaw(x.Id, done);
                XferRemove(x);
            }
            catch (Exception ex) { XferPutFail(x, ex.GetType().Name + ": " + ex.Message); }
        }

        void XferCancel(XferTask x)
        {
            x.State = "cancelled";
            XferNotify(x, "cancel", null);
            if (x.Dir == "put") XferCloseFh(x, false);
            XferRemove(x);
        }

        bool HandleXferInput(string sid, Dictionary<string, object> body)
        {
            XferTask x;
            lock (_xfersLock)
            {
                if (!_xfers.TryGetValue(sid, out x)) return false;
            }
            string action = TermStr(body, "action");
            if (action == "cancel") { XferCancel(x); return true; }
            if (x.Dir == "put")
            {
                if (action == "meta") XferOnPutMeta(x, body);
                else if (action == "chunk") XferOnPutChunk(x, body);
                else if (action == "end") XferFinishPut(x);
                else if (action == "done")
                {
                    object okv;
                    bool ok = body.TryGetValue("ok", out okv) && Convert.ToBoolean(okv);
                    if (!ok) { x.State = "failed"; x.Error = TermStr(body, "err"); XferCloseFh(x, false); XferRemove(x); }
                }
            }
            else
            {
                if (action == "ack" || action == "resume" || action == "done")
                    XferNotify(x, action, body);
            }
            return true;
        }

        /// <summary>重连后由 PUT 接收方重发 resume；GET 发送方等服务端 resume。</summary>
        void XferOnConnected()
        {
            List<XferTask> tasks;
            lock (_xfersLock) { tasks = new List<XferTask>(_xfers.Values); }
            foreach (XferTask x in tasks)
            {
                if (x.Dir == "put" && x.State == "receiving" && x.Fh != null)
                {
                    var r = new Dictionary<string, object>();
                    r["action"] = "resume"; r["next_offset"] = x.NextOffset;
                    XferSendRaw(x.Id, r);
                }
            }
        }
    }
}
