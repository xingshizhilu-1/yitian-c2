// F1 热更新（C# 载荷）：验签、下载、sha256 校验、备份、.new 中继替换并重启。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;

namespace Yj
{
    public partial class Agent
    {
        void UpdateStatus(string uid, string stage, string err)
        {
            var b = new Dictionary<string, object>();
            b["event"] = "update_status";
            b["update_id"] = uid;
            b["stage"] = stage;
            b["err"] = err ?? "";
            SendEvent(b);
        }

        static string UpdateManifestText(Dictionary<string, object> m)
        {
            long size = 0;
            object sv;
            if (m.TryGetValue("size", out sv) && sv != null)
                try { size = Convert.ToInt64(sv); } catch (Exception) { }
            return (TermStr(m, "update_id") + "|" + TermStr(m, "target_build_id") + "|" +
                    TermStr(m, "lang") + "|" + TermStr(m, "platform") + "|" +
                    TermStr(m, "arch") + "|" + TermStr(m, "sha256") + "|" +
                    size.ToString(CultureInfo.InvariantCulture));
        }

        bool UpdateVerifySig(Dictionary<string, object> m)
        {
            try
            {
                byte[] psk = _pskCache;
                if (psk == null)
                    psk = Proto.DerivePsk(Convert.FromBase64String(Cfg.ServerPubB64),
                                          Convert.FromBase64String(Cfg.BuildTokenB64));
                byte[] key = Crypt.HkdfSha256(psk, new byte[0],
                    Encoding.UTF8.GetBytes("yitian-update-v1"), 32);
                string expect = Util.Hex(Crypt.HmacSha256(key,
                    Encoding.UTF8.GetBytes(UpdateManifestText(m))));
                string got = TermStr(m, "sig").ToLowerInvariant();
                return Crypt.Eq(Encoding.ASCII.GetBytes(expect), Encoding.ASCII.GetBytes(got));
            }
            catch (Exception) { return false; }
        }

        bool UpdateDownload(string url, string temp, long size, out string err)
        {
            err = "";
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try
                {
                    ServicePointManager.ServerCertificateValidationCallback =
                        delegate { return true; };
                    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                    long have = File.Exists(temp) ? new FileInfo(temp).Length : 0;
                    if (have > size) { File.Delete(temp); have = 0; }
                    if (have == size && size > 0) return true;
                    var req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "GET";
                    req.Timeout = 15000;
                    req.ReadWriteTimeout = 15000;
                    req.UserAgent = string.IsNullOrEmpty(Cfg.UserAgent) ? "YitianUpdater" : Cfg.UserAgent;
                    if (have > 0) req.AddRange(have);
                    using (var resp = (HttpWebResponse)req.GetResponse())
                    using (var rs = resp.GetResponseStream())
                    {
                        int st = (int)resp.StatusCode;
                        FileMode mode = (have > 0 && st == 206) ? FileMode.Append : FileMode.Create;
                        using (var fs = new FileStream(temp, mode, FileAccess.Write, FileShare.None))
                        {
                            byte[] buf = new byte[65536];
                            int n;
                            while ((n = rs.Read(buf, 0, buf.Length)) > 0)
                                fs.Write(buf, 0, n);
                            fs.Flush();
                        }
                    }
                    if (new FileInfo(temp).Length >= size) return true;
                    err = "incomplete download";
                }
                catch (Exception ex) { err = ex.GetType().Name + ": " + ex.Message; }
                if (attempt < 3) Thread.Sleep(attempt == 0 ? 1000 : (attempt == 1 ? 3000 : 5000));
            }
            return false;
        }

        void HandleUpdateCommand(Dictionary<string, object> body)
        {
            string uid = "";
            try
            {
                object mo;
                if (!body.TryGetValue("manifest", out mo)) return;
                var m = mo as Dictionary<string, object>;
                if (m == null) return;
                uid = TermStr(m, "update_id");
                string target = TermStr(m, "target_build_id").ToLowerInvariant();
                string myBuild = Util.Hex(Convert.FromBase64String(Cfg.BuildIdB64)).ToLowerInvariant();
                string lang = TermStr(m, "lang"), plat = TermStr(m, "platform"), arch = TermStr(m, "arch");
                string myArch = Environment.Is64BitProcess ? "x64" : "x86";
                if (target != myBuild || lang != "cs" || plat != "windows" ||
                    (arch != myArch && arch != "any"))
                {
                    UpdateStatus(uid, "rejected", "target mismatch");
                    return;
                }
                string urlBase = TermStr(body, "url_base").TrimEnd('/');
                string ticket = TermStr(m, "ticket_path");
                if (urlBase.Length == 0 || ticket.Length == 0 || uid.Length == 0)
                {
                    UpdateStatus(uid, "rejected", "manifest missing url/ticket");
                    return;
                }
                UpdateStatus(uid, "verifying", "");
                long size = 0;
                object sv;
                if (m.TryGetValue("size", out sv)) try { size = Convert.ToInt64(sv); } catch (Exception) { }
                string sha = TermStr(m, "sha256").ToLowerInvariant();
                if (!UpdateVerifySig(m))
                {
                    UpdateStatus(uid, "verify_failed", "bad signature");
                    return;
                }
                string self = Executor.PersistTarget();
                if (string.IsNullOrEmpty(self) || !File.Exists(self)) self = Util.SelfPath();
                if (string.IsNullOrEmpty(self))
                {
                    UpdateStatus(uid, "failed", "unknown self path");
                    return;
                }
                string dir = Path.GetDirectoryName(self);
                string temp = Path.Combine(dir, ".yj_upd_" + uid + ".part");
                UpdateStatus(uid, "downloading", "");
                string derr;
                if (!UpdateDownload(urlBase + ticket, temp, size, out derr))
                {
                    UpdateStatus(uid, "failed", "download: " + derr);
                    return;
                }
                UpdateStatus(uid, "verifying", "");
                bool bad = false;
                string reason = "";
                if (!File.Exists(temp) || new FileInfo(temp).Length != size) { bad = true; reason = "size mismatch"; }
                if (!bad && XferFileSha(temp).ToLowerInvariant() != sha) { bad = true; reason = "sha256 mismatch"; }
                if (bad)
                {
                    try { File.Delete(temp); } catch (Exception) { }
                    UpdateStatus(uid, "verify_failed", reason);
                    return;
                }
                UpdateStatus(uid, "applying", "");
                string newPath = self + ".new";
                string bak = self + ".yjbak";
                try
                {
                    if (File.Exists(newPath)) File.Delete(newPath);
                    File.Copy(temp, newPath, true);
                    File.Delete(temp);
                    if (File.Exists(self)) File.Copy(self, bak, true);
                    string upArgs = "/update \"" + self + "\" " +
                        Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture) +
                        " \"" + uid + "\"";
                    var psi = new ProcessStartInfo(newPath, upArgs);
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.WorkingDirectory = dir;
                    Process starter = Process.Start(psi);
                    if (starter == null) throw new Exception("update bootstrap did not start");
                    UpdateStatus(uid, "restarting", "");
                    try { Program.DisarmWatchdog(); } catch (Exception) { }
                    try { if (Program.Instance != null) Program.Instance.ReleaseMutex(); } catch (Exception) { }
                    Thread.Sleep(150);
                    Environment.Exit(0);
                }
                catch (Exception ex)
                {
                    try { if (File.Exists(newPath)) File.Delete(newPath); } catch (Exception) { }
                    UpdateStatus(uid, "failed", "apply: " + ex.Message);
                }
            }
            catch (Exception ex) { Log("update failed: " + ex); }
        }
    }
}
