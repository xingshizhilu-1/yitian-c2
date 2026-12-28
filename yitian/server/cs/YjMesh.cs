// F6 C# mesh：静态候选父接入 EndpointPool；作为父节点监听并转发 MSG_RELAY；REGISTER 上报 relay。
using System;
using System.Collections;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Yj
{
    public partial class Agent
    {
        readonly object _meshLock = new object();
        readonly Dictionary<string, TcpClient> _meshChildren = new Dictionary<string, TcpClient>();
        List<Endpoint> _meshRuntime = new List<Endpoint>();
        List<Endpoint> _meshBaseEps = new List<Endpoint>();
        readonly List<Endpoint> _meshDiscovered = new List<Endpoint>();
        bool _meshDiscoveryStarted = false;
        int _meshActive = 0;
        bool _meshStarted = false;
        TcpListener _meshListener = null;

        static HashSet<string> MeshOwnHosts()
        {
            var h = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            h.Add("127.0.0.1"); h.Add("localhost"); h.Add(Environment.MachineName);
            try
            {
                foreach (IPAddress ip in Dns.GetHostAddresses(Dns.GetHostName()))
                    h.Add(ip.ToString());
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                        h.Add(ua.Address.ToString());
            }
            catch (Exception) { }
            return h;
        }

        bool MeshIsOwn(string host, int port)
        {
            return port == Cfg.RelayPort && MeshOwnHosts().Contains((host ?? "").Trim());
        }

        List<Endpoint> ApplyMeshEndpoints(List<Endpoint> eps)
        {
            var baseEps = new List<Endpoint>(eps ?? new List<Endpoint>());
            lock (_meshLock) _meshBaseEps = new List<Endpoint>(baseEps);
            string mode = Cfg.MeshMode ?? "off";
            if (mode != "auto" && mode != "relay_only") return baseEps;
            var seen = new HashSet<string>();
            var ownHosts = MeshOwnHosts();
            foreach (Endpoint e in baseEps) seen.Add((e.Host ?? "") + ":" + e.Port);
            var cands = new List<Endpoint>();
            if (Cfg.MeshParentCandidates != null)
            {
                foreach (string[] row in Cfg.MeshParentCandidates)
                {
                    if (row == null || row.Length < 2) continue;
                    string host = (row[0] ?? "").Trim();
                    int port = 0;
                    int.TryParse(row[1], out port);
                    if (host.Length == 0 || port <= 0 || port > 65535 ||
                        (port == Cfg.RelayPort && ownHosts.Contains(host))) continue;
                    string key = host + ":" + port;
                    if (!seen.Add(key)) continue;
                    var e = new Endpoint();
                    e.Id = "mesh-" + cands.Count;
                    e.Priority = 60 + cands.Count;
                    e.Transport = "tcp"; e.Mode = "session"; e.Host = host; e.Port = port;
                    e.UriPoll = string.IsNullOrEmpty(Cfg.UriPoll) ? "/api/v1/status" : Cfg.UriPoll;
                    e.UserAgent = Cfg.UserAgent ?? "";
                    cands.Add(e);
                    if (cands.Count >= 16) break;
                }
            }
            lock (_meshLock)
            {
                foreach (Endpoint re in _meshRuntime)
                {
                    string key = (re.Host ?? "") + ":" + re.Port;
                    if (MeshIsOwn(re.Host, re.Port)) continue;
                    if (!seen.Add(key)) continue;
                    cands.Add(re.Clone());
                    if (cands.Count >= 16) break;
                }
                foreach (Endpoint de in _meshDiscovered)
                {
                    string key = (de.Host ?? "") + ":" + de.Port;
                    if (MeshIsOwn(de.Host, de.Port)) continue;
                    if (!seen.Add(key)) continue;
                    cands.Add(de.Clone());
                    if (cands.Count >= 16) break;
                }
            }
            if (mode == "relay_only") return cands;
            if (Cfg.MeshPreferRelay)
            {
                cands.AddRange(baseEps);
                return cands;
            }
            baseEps.AddRange(cands);
            return baseEps;
        }

        void RefreshMeshDiscovered()
        {
            List<Endpoint> copy;
            lock (_meshLock) copy = new List<Endpoint>(_meshBaseEps);
            try { EpPool.Update(ApplyMeshEndpoints(copy)); } catch (Exception) { }
        }

        void StartMeshDiscovery()
        {
            if (!Cfg.MeshDiscoveryEnabled || Cfg.MeshMode == "off") return;
            lock (_meshLock)
            {
                if (_meshDiscoveryStarted) return;
                _meshDiscoveryStarted = true;
            }
            var th = Evasion.Bg(delegate () { MeshDiscoveryLoop(); }, null);
            th.IsBackground = true;
            th.Start();
        }

        static string MeshHex(byte[] b)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
            return sb.ToString();
        }

        void MeshDiscoveryLoop()
        {
            UdpClient udp = null;
            try
            {
                if (_pskCache == null) return;
                byte[] key = Crypt.HkdfSha256(_pskCache, new byte[0],
                    Encoding.UTF8.GetBytes("yitian-relay-v1"), 32);
                byte[] full = Crypt.HmacSha256(key, Encoding.UTF8.GetBytes("probe"));
                byte[] tag = new byte[8];
                Buffer.BlockCopy(full, 0, tag, 0, 8);
                udp = new UdpClient();
                udp.Client.ExclusiveAddressUse = false;
                udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                udp.EnableBroadcast = true;
                udp.Client.Bind(new IPEndPoint(IPAddress.Any, Cfg.MeshDiscoveryPort));
                udp.Client.ReceiveTimeout = 300;
                var issued = new HashSet<string>();
                DateTime next = DateTime.UtcNow;
                while (Running)
                {
                    if (DateTime.UtcNow >= next)
                    {
                        byte[] nonce = new byte[8];
                        new Random().NextBytes(nonce);
                        lock (issued)
                        {
                            issued.Add(MeshHex(nonce));
                            if (issued.Count > 128) issued.Clear();
                        }
                        byte[] pkt = new byte[20];
                        Buffer.BlockCopy(Encoding.ASCII.GetBytes("YJR1"), 0, pkt, 0, 4);
                        Buffer.BlockCopy(tag, 0, pkt, 4, 8);
                        Buffer.BlockCopy(nonce, 0, pkt, 12, 8);
                        try { udp.Send(pkt, pkt.Length, new IPEndPoint(IPAddress.Broadcast, Cfg.MeshDiscoveryPort)); }
                        catch (Exception) { }
                        next = DateTime.UtcNow.AddMilliseconds(Math.Max(500, Cfg.MeshDiscoveryIntervalMs));
                    }
                    try
                    {
                        var remote = new IPEndPoint(IPAddress.Any, 0);
                        byte[] data = udp.Receive(ref remote);
                        HandleMeshDiscoveryPacket(udp, data, remote, tag, issued);
                    }
                    catch (SocketException) { }
                    catch (Exception) { }
                }
            }
            catch (Exception ex) { Log("mesh discovery: " + ex.Message); }
            finally { try { if (udp != null) udp.Close(); } catch (Exception) { } }
        }

        void HandleMeshDiscoveryPacket(UdpClient udp, byte[] data, IPEndPoint remote,
                                       byte[] tag, HashSet<string> issued)
        {
            if (data == null || data.Length < 20) return;
            for (int i = 0; i < 8; i++) if (data[4 + i] != tag[i]) return;
            string kind = Encoding.ASCII.GetString(data, 0, 4);
            byte[] nonce = new byte[8];
            Buffer.BlockCopy(data, 12, nonce, 0, 8);
            if (kind == "YJR1")
            {
                if (Cfg.RelayPort <= 0) return;
                byte[] rep = new byte[24];
                Buffer.BlockCopy(Encoding.ASCII.GetBytes("YJA1"), 0, rep, 0, 4);
                Buffer.BlockCopy(tag, 0, rep, 4, 8);
                Buffer.BlockCopy(nonce, 0, rep, 12, 8);
                rep[20] = (byte)((Cfg.RelayPort >> 8) & 0xFF);
                rep[21] = (byte)(Cfg.RelayPort & 0xFF);
                rep[22] = (byte)Math.Max(0, Math.Min(255, _meshActive));
                rep[23] = (byte)Math.Max(1, Math.Min(255, Cfg.MeshMaxChildren));
                try { udp.Send(rep, rep.Length, remote); } catch (Exception) { }
                return;
            }
            if (kind != "YJA1" || data.Length < 24) return;
            lock (issued) if (!issued.Contains(MeshHex(nonce))) return;
            int port = (data[20] << 8) | data[21];
            string host = remote.Address.ToString();
            if (port <= 0 || MeshIsOwn(host, port)) return;
            bool changed = false;
            lock (_meshLock)
            {
                bool exists = false;
                foreach (Endpoint e in _meshDiscovered)
                    if (e.Host == host && e.Port == port) { exists = true; break; }
                if (!exists && _meshDiscovered.Count < 16)
                {
                    var e = new Endpoint();
                    e.Id = "mesh-d-" + _meshDiscovered.Count;
                    e.Priority = 65 + _meshDiscovered.Count;
                    e.Transport = "tcp"; e.Mode = "session"; e.Host = host; e.Port = port;
                    e.UriPoll = string.IsNullOrEmpty(Cfg.UriPoll) ? "/api/v1/status" : Cfg.UriPoll;
                    e.UserAgent = Cfg.UserAgent ?? "";
                    _meshDiscovered.Add(e);
                    changed = true;
                }
            }
            if (changed) RefreshMeshDiscovered();
        }

        void SetMeshRuntimeParents(object raw)
        {
            var outl = new List<Endpoint>();
            IList items = raw as IList;
            if (items != null)
            {
                int n = Math.Min(items.Count, 16);
                for (int i = 0; i < n; i++)
                {
                    Dictionary<string, object> d = items[i] as Dictionary<string, object>;
                    if (d == null) continue;
                    string host = TermStr(d, "host");
                    long port = 0;
                    object pv;
                    if (d.TryGetValue("port", out pv)) RuntimeStore.TryLong(pv, out port);
                    if (host.Length == 0 || port < 1 || port > 65535) continue;
                    var e = new Endpoint();
                    e.Id = "mesh-r-" + outl.Count;
                    e.Priority = 70 + outl.Count;
                    e.Transport = "tcp"; e.Mode = "session"; e.Host = host; e.Port = (int)port;
                    e.UriPoll = string.IsNullOrEmpty(Cfg.UriPoll) ? "/api/v1/status" : Cfg.UriPoll;
                    e.UserAgent = Cfg.UserAgent ?? "";
                    outl.Add(e);
                }
            }
            lock (_meshLock) _meshRuntime = outl;
        }

        Dictionary<string, object> MeshRelayInfo()
        {
            var d = new Dictionary<string, object>();
            var addrs = new List<object>();
            if (Cfg.RelayPort > 0)
            {
                try
                {
                    foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        if (ni.OperationalStatus != OperationalStatus.Up) continue;
                        foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                        {
                            if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                            string s = ua.Address.ToString();
                            if (!s.StartsWith("127.") && !addrs.Contains(s)) addrs.Add(s);
                        }
                    }
                }
                catch (Exception) { }
            }
            d["port"] = (long)Cfg.RelayPort;
            d["addrs"] = addrs;
            d["load"] = (long)_meshActive;
            d["max_children"] = (long)Cfg.MeshMaxChildren;
            d["max_hops"] = (long)Cfg.MeshMaxHops;
            d["can_relay"] = Cfg.RelayPort > 0 && (Tr is TcpTransport);
            return d;
        }

        void StartMeshRelay()
        {
            if (Cfg.RelayPort <= 0 || !(Tr is TcpTransport)) return;
            lock (_meshLock)
            {
                if (_meshStarted) return;
                _meshStarted = true;
            }
            var th = Evasion.Bg(delegate ()
            {
                TcpListener listener = null;
                try
                {
                    listener = new TcpListener(IPAddress.Any, Cfg.RelayPort);
                    listener.Start();
                    _meshListener = listener;
                    Log("mesh relay listen :" + Cfg.RelayPort);
                }
                catch (Exception ex)
                {
                    Log("mesh relay listen failed: " + ex.Message);
                    lock (_meshLock) _meshStarted = false;
                    return;
                }
                while (Running && object.ReferenceEquals(_meshListener, listener))
                {
                    TcpClient c = null;
                    try { c = listener.AcceptTcpClient(); }
                    catch (Exception)
                    {
                        lock (_meshLock) _meshStarted = false;
                        break;
                    }
                    string rid = "r" + Guid.NewGuid().ToString("N").Substring(0, 8);
                    bool full = false;
                    lock (_meshLock)
                    {
                        if (_meshActive >= Cfg.MeshMaxChildren) full = true;
                        else
                        {
                            _meshChildren[rid] = c;
                            _meshActive++;
                        }
                    }
                    if (full) { try { c.Close(); } catch (Exception) { } continue; }
                    TcpClient cap = c;
                    var rt = Evasion.Bg(delegate () { MeshChildReader(rid, cap); }, null);
                    rt.IsBackground = true;
                    rt.Start();
                }
            }, null);
            th.IsBackground = true;
            th.Start();
        }

        void MeshSend(Dictionary<string, object> body)
        {
            TcpTransport tcp = Tr as TcpTransport;
            if (tcp == null) return;
            tcp.SendFrame(Proto.Envelope(Proto.MSG_RELAY, body, 0));
        }

        void MeshChildReader(string rid, TcpClient client)
        {
            try
            {
                NetworkStream ns = client.GetStream();
                var open = new Dictionary<string, object>();
                open["rid"] = rid; open["action"] = "open";
                MeshSend(open);
                byte[] buf = new byte[16384];
                while (Running)
                {
                    int n = ns.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    byte[] data = new byte[n];
                    Buffer.BlockCopy(buf, 0, data, 0, n);
                    var d = new Dictionary<string, object>();
                    d["rid"] = rid; d["action"] = "data"; d["data"] = data;
                    MeshSend(d);
                }
            }
            catch (Exception) { }
            try
            {
                var cl = new Dictionary<string, object>();
                cl["rid"] = rid; cl["action"] = "close";
                MeshSend(cl);
            }
            catch (Exception) { }
            MeshDropChild(rid);
        }

        void MeshDropChild(string rid)
        {
            TcpClient c = null;
            lock (_meshLock)
            {
                if (_meshChildren.TryGetValue(rid, out c))
                {
                    _meshChildren.Remove(rid);
                    if (_meshActive > 0) _meshActive--;
                }
            }
            if (c != null) { try { c.Close(); } catch (Exception) { } }
        }

        void HandleMeshRelay(Dictionary<string, object> body)
        {
            string rid = TermStr(body, "rid");
            string act = TermStr(body, "action");
            TcpClient c = null;
            lock (_meshLock) _meshChildren.TryGetValue(rid, out c);
            if (c == null) return;
            if (act == "data")
            {
                try
                {
                    byte[] data = body.ContainsKey("data") ? body["data"] as byte[] : null;
                    if (data != null && data.Length > 0) c.GetStream().Write(data, 0, data.Length);
                }
                catch (Exception) { MeshDropChild(rid); }
            }
            else if (act == "close") MeshDropChild(rid);
        }

        void CloseMeshRelayChildren()
        {
            List<string> rids;
            lock (_meshLock) rids = new List<string>(_meshChildren.Keys);
            foreach (string rid in rids) MeshDropChild(rid);
        }
    }
}
