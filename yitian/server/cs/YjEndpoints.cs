// 多 C2 端点配置与冷却状态机（F2）。服务端端点的 cfg 字段与 Python
// common/endpoints.py 对齐；C# 轨只实现 tcp/http/https（无 DNS）。
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;

namespace Yj
{
    public class Endpoint
    {
        public string Id = "e1";
        public int Priority = 10;
        public string Transport = "tcp";
        public string Mode = "session";
        public string Host = "127.0.0.1";
        public int Port = 8443;
        public string UriPoll = "/api/v1/status";
        public string UserAgent = "";
        public string DnsDomain = "";
        public string Resolver = "";
        public int ResolverPort = 0;
        public bool Enabled = true;

        public Endpoint Clone()
        {
            var e = new Endpoint();
            e.Id = Id; e.Priority = Priority; e.Transport = Transport; e.Mode = Mode;
            e.Host = Host; e.Port = Port; e.UriPoll = UriPoll; e.UserAgent = UserAgent;
            e.DnsDomain = DnsDomain; e.Resolver = Resolver; e.ResolverPort = ResolverPort;
            e.Enabled = Enabled;
            return e;
        }

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>();
            d["id"] = Id;
            d["priority"] = (long)Priority;
            d["transport"] = Transport;
            d["mode"] = Mode;
            d["host"] = Host;
            d["port"] = (long)Port;
            d["uri_poll"] = UriPoll;
            d["user_agent"] = UserAgent;
            d["dns_domain"] = DnsDomain;
            d["resolver"] = Resolver;
            d["resolver_port"] = (long)ResolverPort;
            d["enabled"] = Enabled;
            return d;
        }
    }

    public static class EndpointConfig
    {
        public static bool IsSupportedTransport(string t)
        {
            return t == "tcp" || t == "http" || t == "https";
        }

        public static bool IsSupportedMode(string m)
        {
            return m == "session" || m == "beacon";
        }

        public static List<Endpoint> FromEmbedded(string[][] rows)
        {
            var list = new List<Endpoint>();
            if (rows != null)
            {
                foreach (string[] row in rows)
                {
                    if (row == null || row.Length < 11) continue;
                    var e = new Endpoint();
                    e.Id = TrimId(row[0], "e" + (list.Count + 1));
                    e.Priority = ParsePriority(row[1], (list.Count + 1) * 10);
                    e.Transport = (row[2] ?? "tcp").Trim().ToLowerInvariant();
                    e.Mode = (row[3] ?? "session").Trim().ToLowerInvariant();
                    e.Host = (row[4] ?? "").Trim();
                    e.Port = ParsePort(row[5], 0);
                    e.UriPoll = string.IsNullOrEmpty(row[6]) ? "/api/v1/status" : row[6];
                    e.UserAgent = row[7] ?? "";
                    e.DnsDomain = row[8] ?? "";
                    e.Resolver = row[9] ?? "";
                    e.ResolverPort = ParsePort(row[10], 0);
                    e.Enabled = true;
                    list.Add(e);
                }
            }
            list = Normalize(list);
            if (list.Count == 0)
            {
                var e = new Endpoint();
                e.Id = "e1";
                e.Priority = 10;
                e.Transport = string.IsNullOrEmpty(Cfg.Transport_) ? "tcp" : Cfg.Transport_;
                e.Mode = string.IsNullOrEmpty(Cfg.Mode) ? "session" : Cfg.Mode;
                e.Host = Cfg.Host;
                e.Port = Cfg.Port;
                e.UriPoll = string.IsNullOrEmpty(Cfg.UriPoll) ? "/api/v1/status" : Cfg.UriPoll;
                e.UserAgent = Cfg.UserAgent ?? "";
                list.Add(e);
            }
            return list;
        }

        /// <summary>把热配置里的 endpoints 列表规范化成 Endpoint；无合法项时返回空列表。</summary>
        public static List<Endpoint> FromRawList(object raw)
        {
            var outl = new List<Endpoint>();
            IList items = raw as IList;
            if (items == null) return outl;
            int n = Math.Min(items.Count, 16);
            for (int i = 0; i < n; i++)
            {
                Dictionary<string, object> item = items[i] as Dictionary<string, object>;
                if (item == null) continue;

                string t = Str(item, "transport", "tcp").Trim().ToLowerInvariant();
                string m = Str(item, "mode", "session").Trim().ToLowerInvariant();
                string host = Str(item, "host", "127.0.0.1").Trim();
                int port = ParsePort(ObjStr(item, "port"), 0);
                if (!ObjContains(item, "port")) port = 1;
                bool enabled = Bool(item, "enabled", true);
                if (!IsSupportedTransport(t) || !IsSupportedMode(m) || host.Length == 0 ||
                    port < 1 || port > 65535 || !enabled) continue;

                var e = new Endpoint();
                e.Id = TrimId(Str(item, "id", ""), "e" + (i + 1));
                int defPrio = (i + 1) * 10;
                e.Priority = ObjContains(item, "priority") ? ParsePriority(ObjStr(item, "priority"), 0) : defPrio;
                e.Transport = t;
                e.Mode = m;
                e.Host = host;
                e.Port = port;
                e.UriPoll = NonEmpty(ObjStr(item, "uri_poll"), "/api/v1/status");
                e.UserAgent = Str(item, "user_agent", "");
                e.DnsDomain = Str(item, "dns_domain", "");
                e.Resolver = Str(item, "resolver", "");
                e.ResolverPort = ObjContains(item, "resolver_port") ? ParsePort(ObjStr(item, "resolver_port"), 0) : 0;
                e.Enabled = true;

                bool dup = false;
                foreach (Endpoint x in outl) if (x.Id == e.Id) { dup = true; break; }
                if (!dup) outl.Add(e);
            }
            return Normalize(outl);
        }

        public static List<Endpoint> Normalize(List<Endpoint> raw)
        {
            var outl = new List<Endpoint>();
            if (raw == null) return outl;
            var seen = new HashSet<string>();
            foreach (Endpoint e in raw)
            {
                if (e == null) continue;
                Endpoint x = e.Clone();
                x.Transport = (x.Transport ?? "").Trim().ToLowerInvariant();
                x.Mode = (x.Mode ?? "").Trim().ToLowerInvariant();
                x.Host = (x.Host ?? "").Trim();
                x.Id = TrimId(x.Id, "e" + (outl.Count + 1));
                if (!x.Enabled || !IsSupportedTransport(x.Transport) || !IsSupportedMode(x.Mode) ||
                    x.Host.Length == 0 || x.Port < 1 || x.Port > 65535) continue;
                if (seen.Contains(x.Id)) continue;
                seen.Add(x.Id);
                outl.Add(x);
                if (outl.Count >= 16) break;
            }
            // 按 priority 升序，同优先级保持原序（插入排序，稳定）。
            for (int i = 1; i < outl.Count; i++)
            {
                Endpoint key = outl[i];
                int j = i - 1;
                while (j >= 0 && outl[j].Priority > key.Priority)
                {
                    outl[j + 1] = outl[j];
                    j--;
                }
                outl[j + 1] = key;
            }
            return outl;
        }

        static bool ObjContains(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v);
        }

        static object Obj(Dictionary<string, object> d, string k)
        {
            object v;
            if (d.TryGetValue(k, out v)) return v;
            return null;
        }

        static string ObjStr(Dictionary<string, object> d, string k)
        {
            object v = Obj(d, k);
            return v == null ? null : Convert.ToString(v, CultureInfo.InvariantCulture);
        }

        static string Str(Dictionary<string, object> d, string k, string def)
        {
            object v = Obj(d, k);
            if (v == null) return def;
            return Convert.ToString(v, CultureInfo.InvariantCulture);
        }

        static string NonEmpty(string v, string def)
        {
            return string.IsNullOrEmpty(v) ? def : v;
        }

        static bool Bool(Dictionary<string, object> d, string k, bool def)
        {
            object v = Obj(d, k);
            if (v == null) return def;
            if (v is bool) return (bool)v;
            try { return Convert.ToDouble(v, CultureInfo.InvariantCulture) != 0; }
            catch (Exception) { return def; }
        }

        static int ParsePriority(string s, int def)
        {
            if (string.IsNullOrEmpty(s)) return def;
            int v;
            if (int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v)) return v;
            return def;
        }

        static int ParsePort(string s, int def)
        {
            if (string.IsNullOrEmpty(s)) return def;
            int v;
            if (int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v)) return v;
            return def;
        }

        static string TrimId(string s, string def)
        {
            if (string.IsNullOrEmpty(s)) s = def;
            if (s.Length > 32) s = s.Substring(0, 32);
            return s;
        }
    }

    public class EndpointSlot
    {
        public Endpoint Cfg;
        public int FailCount;
        public double Until;
        public bool Healthy;
        public int Index;
    }

    public class EndpointPool
    {
        readonly object _lock = new object();
        List<EndpointSlot> _slots = new List<EndpointSlot>();
        readonly Func<double> _clock;
        public EndpointSlot Current;

        public EndpointPool(List<Endpoint> endpoints) : this(endpoints, null) { }

        public EndpointPool(List<Endpoint> endpoints, Func<double> clock)
        {
            _clock = clock != null ? clock : NowUnix;
            Init(endpoints);
        }

        static double NowUnix()
        {
            return (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        void Init(List<Endpoint> endpoints)
        {
            var slots = new List<EndpointSlot>();
            if (endpoints != null)
            {
                int idx = 0;
                foreach (Endpoint e in endpoints)
                {
                    var s = new EndpointSlot();
                    s.Cfg = e.Clone();
                    s.Index = idx++;
                    slots.Add(s);
                }
            }
            lock (_lock)
            {
                _slots = slots;
                Current = null;
            }
        }

        public void Update(List<Endpoint> endpoints)
        {
            Init(endpoints);
        }

        public EndpointSlot Select()
        {
            lock (_lock)
            {
                double now = _clock();
                foreach (EndpointSlot s in _slots)
                {
                    if (s.Healthy && s.Until <= now) { Current = s; return s; }
                }
                foreach (EndpointSlot s in _slots)
                {
                    if (s.Until <= now) { Current = s; return s; }
                }
                Current = null;
                return null;
            }
        }

        public EndpointSlot Find(string id)
        {
            lock (_lock)
            {
                foreach (EndpointSlot s in _slots)
                    if (s.Cfg.Id == id) return s;
                return null;
            }
        }

        public double WaitSeconds()
        {
            lock (_lock)
            {
                if (_slots.Count == 0) return 30.0;
                double now = _clock();
                double min = double.MaxValue;
                foreach (EndpointSlot s in _slots) if (s.Until < min) min = s.Until;
                double w = min - now;
                if (w < 1.0) w = 1.0;
                return w;
            }
        }

        public void Success(string id)
        {
            lock (_lock)
            {
                foreach (EndpointSlot s in _slots)
                {
                    if (s.Cfg.Id != id) continue;
                    s.Healthy = true;
                    s.FailCount = 0;
                    s.Until = 0.0;
                    return;
                }
            }
        }

        /// <summary>记录一次失败并设置冷却；返回该端点累计失败次数。</summary>
        public int Failure(string id)
        {
            lock (_lock)
            {
                foreach (EndpointSlot s in _slots)
                {
                    if (s.Cfg.Id != id) continue;
                    s.Healthy = false;
                    s.FailCount++;
                    double cd = 2.0 * Math.Pow(2.0, s.FailCount - 1);
                    if (cd > 300.0) cd = 300.0;
                    s.Until = _clock() + cd;
                    return s.FailCount;
                }
                return 0;
            }
        }

        public void MakeReady(string id)
        {
            lock (_lock)
            {
                foreach (EndpointSlot s in _slots)
                {
                    if (s.Cfg.Id != id) continue;
                    s.Until = 0.0;
                    return;
                }
            }
        }
    }
}
