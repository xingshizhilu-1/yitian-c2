// 自适应节律引擎（F3）。纯计算 + 可注入随机源，默认配置与旧
// sleep * (1 + U(0, jitter%)) 完全一致。C# 5 / .NET 4.0 语法。
using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Yj
{
    public class Rhythm
    {
        public int Sleep;
        public int Jitter;
        public string JitterMode = "upper";

        public bool IdleBackoffEnabled;
        public int IdleBackoffAfter = 3;
        public double IdleBackoffFactor = 1.6;
        public int IdleBackoffMaxSleep = 600;

        public bool ActiveHoursEnabled;
        public int ActiveTzOffsetMin;
        readonly List<int[]> _ranges = new List<int[]>();
        readonly List<string[]> _rangeText = new List<string[]>();
        readonly List<int> _weekdays = new List<int>();
        public int OffSleep = 1800;

        public double StartupMin;
        public double StartupMax;

        public bool UserGateEnabled;
        public string UserGateMode = "slow_when_active";
        public double UserGateActiveFactor = 2.0;
        public double UserGateIdleAfterS = 60.0;

        public bool PowerGateEnabled;
        public double PowerGateOnBatteryFactor = 1.5;

        readonly Func<double> _rand;
        readonly Func<double> _clock;
        readonly object _randLock = new object();

        // USER32/KERNEL32 动态探测失败时按「不启用门控」处理。
        [StructLayout(LayoutKind.Sequential)]
        struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
        [StructLayout(LayoutKind.Sequential)]
        struct SYSTEM_POWER_STATUS
        {
            public byte ACLineStatus;
            public byte BatteryFlag;
            public byte BatteryLifePercent;
            public byte SystemStatusFlag;
            public uint BatteryLifeTime;
            public uint BatteryFullLifeTime;
        }
        [DllImport("user32.dll")]
        static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
        [DllImport("kernel32.dll")]
        static extern uint GetTickCount();
        [DllImport("kernel32.dll")]
        static extern bool GetSystemPowerStatus(ref SYSTEM_POWER_STATUS sps);

        public Rhythm(int baseSleep, int baseJitter) : this(baseSleep, baseJitter, null, null, null) { }

        public Rhythm(int baseSleep, int baseJitter, Dictionary<string, object> block)
            : this(baseSleep, baseJitter, block, null, null) { }

        public Rhythm(int baseSleep, int baseJitter, Dictionary<string, object> block,
                      Func<double> rand, Func<double> clock)
        {
            _rand = rand != null ? rand : MakeDefaultRandom();
            _clock = clock;
            if (block == null) block = new Dictionary<string, object>();

            Sleep = ClampInt(ReadInt(block, "sleep", ClampInt(baseSleep, 1, 86400, 5)), 1, 86400, 5);
            Jitter = ClampInt(ReadInt(block, "jitter", ClampInt(baseJitter, 0, 90, 20)), 0, 90, 20);

            string mode = ReadString(block, "jitter_mode", "upper");
            if (mode != "upper" && mode != "two_sided" && mode != "gaussian") mode = "upper";
            JitterMode = mode;

            Dictionary<string, object> ib = Sub(block, "idle_backoff");
            IdleBackoffEnabled = ReadBool(ib, "enabled", false);
            IdleBackoffAfter = Math.Max(1, ReadInt(ib, "after", 3));
            IdleBackoffFactor = ClampDouble(ReadDouble(ib, "factor", 1.6), 1.0, 4.0, 1.6);
            IdleBackoffMaxSleep = Math.Max(Sleep, Math.Min(86400, ReadInt(ib, "max_sleep", 600)));

            Dictionary<string, object> ah = Sub(block, "active_hours");
            ActiveHoursEnabled = ReadBool(ah, "enabled", false);
            ActiveTzOffsetMin = ReadInt(ah, "tz_offset_min", 0);
            OffSleep = Math.Max(Sleep, Math.Min(86400, ReadInt(ah, "off_sleep", 1800)));
            object rangesObj;
            if (ah.TryGetValue("ranges", out rangesObj))
            {
                IList ranges = rangesObj as IList;
                if (ranges != null)
                {
                    foreach (object item in ranges)
                    {
                        IList pair = item as IList;
                        if (pair == null || pair.Count != 2) continue;
                        _ranges.Add(new int[] { ParseHhmm(pair[0], 0), ParseHhmm(pair[1], 1440) });
                        _rangeText.Add(new string[] {
                            pair[0] == null ? "00:00" : Convert.ToString(pair[0]),
                            pair[1] == null ? "24:00" : Convert.ToString(pair[1]) });
                    }
                }
            }
            object daysObj;
            bool daysExplicit = ah.TryGetValue("weekdays", out daysObj);
            IList days = daysObj as IList;
            if (daysExplicit && days != null && days.Count > 0)
            {
                foreach (object d in days)
                {
                    if (d == null || d is bool) continue;
                    try
                    {
                        double dv = Convert.ToDouble(d);
                        if (dv != Math.Truncate(dv)) continue;
                        int di = (int)dv;
                        if (di >= 1 && di <= 7) _weekdays.Add(di);
                    }
                    catch (Exception) { }
                }
            }
            else
            {
                for (int d = 1; d <= 7; d++) _weekdays.Add(d);
            }

            Dictionary<string, object> sd = Sub(block, "startup_delay");
            StartupMin = Math.Max(0.0, ReadDouble(sd, "min", 0));
            StartupMax = Math.Max(0.0, ReadDouble(sd, "max", 0));

            Dictionary<string, object> ug = Sub(block, "user_gate");
            UserGateEnabled = ReadBool(ug, "enabled", false);
            UserGateMode = ReadString(ug, "mode", "slow_when_active");
            UserGateActiveFactor = ClampDouble(ReadDouble(ug, "active_factor", 2.0), 1.0, 4.0, 2.0);
            UserGateIdleAfterS = Math.Max(0.0, ReadDouble(ug, "idle_after_s", 60));

            Dictionary<string, object> pg = Sub(block, "power_gate");
            PowerGateEnabled = ReadBool(pg, "enabled", false);
            PowerGateOnBatteryFactor = ClampDouble(ReadDouble(pg, "on_battery_factor", 1.5), 1.0, 4.0, 1.5);
        }

        static Func<double> MakeDefaultRandom()
        {
            Random r = new Random();
            return delegate () { return r.NextDouble(); };
        }

        static Dictionary<string, object> Sub(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v))
            {
                Dictionary<string, object> sub = v as Dictionary<string, object>;
                if (sub != null) return sub;
            }
            return new Dictionary<string, object>();
        }

        static object Get(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v)) return v;
            return null;
        }

        public static double ToDouble(object v, double def)
        {
            if (v == null || v is bool) return def;
            try
            {
                if (v is double) { double x = (double)v; return double.IsNaN(x) || double.IsInfinity(x) ? def : x; }
                if (v is float) { float x = (float)v; return float.IsNaN(x) || float.IsInfinity(x) ? def : (double)x; }
                if (v is string) { double x; if (double.TryParse((string)v, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out x)) return x; return def; }
                return Convert.ToDouble(v, System.Globalization.CultureInfo.InvariantCulture);
            }
            catch (Exception) { return def; }
        }

        static double ReadDouble(Dictionary<string, object> d, string key, double def)
        {
            return ToDouble(Get(d, key), def);
        }

        static int ReadInt(Dictionary<string, object> d, string key, int def)
        {
            object v = Get(d, key);
            if (v == null || v is bool) return def;
            double x = ToDouble(v, double.NaN);
            if (double.IsNaN(x) || double.IsInfinity(x)) return def;
            double t = Math.Truncate(x);
            if (t > int.MaxValue) return int.MaxValue;
            if (t < int.MinValue) return int.MinValue;
            return (int)t;
        }

        static string ReadString(Dictionary<string, object> d, string key, string def)
        {
            object v = Get(d, key);
            return v == null ? def : Convert.ToString(v);
        }

        static bool ReadBool(Dictionary<string, object> d, string key, bool def)
        {
            object v = Get(d, key);
            if (v is bool) return (bool)v;
            if (v == null) return def;
            try { return Convert.ToDouble(v, System.Globalization.CultureInfo.InvariantCulture) != 0; }
            catch (Exception) { return def; }
        }

        static int ClampInt(int v, int lo, int hi, int def)
        {
            if (v < lo || v > hi) return v < lo ? lo : hi;
            return v;
        }

        static double ClampDouble(double v, double lo, double hi, double def)
        {
            if (double.IsNaN(v) || double.IsInfinity(v)) return def;
            if (v < lo) return lo;
            if (v > hi) return hi;
            return v;
        }

        static int ParseHhmm(object o, int def)
        {
            string s = o == null ? "" : Convert.ToString(o);
            int p = s.IndexOf(':');
            if (p < 0) return def;
            int h, m;
            if (!int.TryParse(s.Substring(0, p), out h)) return def;
            if (!int.TryParse(s.Substring(p + 1), out m)) return def;
            return h * 60 + m;
        }

        double Rand01()
        {
            lock (_randLock)
            {
                double v = _rand();
                if (double.IsNaN(v) || v <= 0.0) return 0.0;
                if (v >= 1.0) return 0.9999999999999999;
                return v;
            }
        }

        public void Update(int? sleep, int? jitter)
        {
            if (sleep.HasValue) Sleep = ClampInt(sleep.Value, 1, 86400, Sleep);
            if (jitter.HasValue) Jitter = ClampInt(jitter.Value, 0, 90, Jitter);
        }

        public Dictionary<string, object> Snapshot()
        {
            var d = new Dictionary<string, object>();
            d["sleep"] = (long)Sleep;
            d["jitter"] = (long)Jitter;
            d["jitter_mode"] = JitterMode;
            return d;
        }

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>();
            d["sleep"] = (long)Sleep;
            d["jitter"] = (long)Jitter;
            d["jitter_mode"] = JitterMode;

            var ib = new Dictionary<string, object>();
            ib["enabled"] = IdleBackoffEnabled;
            ib["after"] = (long)IdleBackoffAfter;
            ib["factor"] = IdleBackoffFactor;
            ib["max_sleep"] = (long)IdleBackoffMaxSleep;
            d["idle_backoff"] = ib;

            var ah = new Dictionary<string, object>();
            ah["enabled"] = ActiveHoursEnabled;
            ah["tz_offset_min"] = (long)ActiveTzOffsetMin;
            var ranges = new List<object>();
            foreach (string[] r in _rangeText)
            {
                var pair = new List<object>();
                pair.Add(r[0]);
                pair.Add(r[1]);
                ranges.Add(pair);
            }
            ah["ranges"] = ranges;
            var days = new List<object>();
            foreach (int wd in _weekdays) days.Add((long)wd);
            ah["weekdays"] = days;
            ah["off_sleep"] = (long)OffSleep;
            d["active_hours"] = ah;

            var sd = new Dictionary<string, object>();
            sd["min"] = StartupMin;
            sd["max"] = StartupMax;
            d["startup_delay"] = sd;

            var ug = new Dictionary<string, object>();
            ug["enabled"] = UserGateEnabled;
            ug["mode"] = UserGateMode;
            ug["active_factor"] = UserGateActiveFactor;
            ug["idle_after_s"] = UserGateIdleAfterS;
            d["user_gate"] = ug;

            var pg = new Dictionary<string, object>();
            pg["enabled"] = PowerGateEnabled;
            pg["on_battery_factor"] = PowerGateOnBatteryFactor;
            d["power_gate"] = pg;
            return d;
        }

        public double StartupDelay()
        {
            double lo = Math.Min(StartupMin, StartupMax);
            double hi = Math.Max(StartupMin, StartupMax);
            if (hi <= 0) return 0.0;
            return lo + (hi - lo) * Rand01();
        }

        public bool IsActive(double nowUnix)
        {
            if (!ActiveHoursEnabled) return true;
            DateTime dt;
            try
            {
                dt = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)
                    .AddSeconds(nowUnix + ActiveTzOffsetMin * 60.0);
            }
            catch (Exception) { return true; }
            int dow = dt.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)dt.DayOfWeek;
            if (_weekdays.Count > 0 && !_weekdays.Contains(dow)) return false;
            if (_ranges.Count == 0) return true;
            int cur = dt.Hour * 60 + dt.Minute;
            foreach (int[] r in _ranges)
            {
                int start = r[0], end = r[1];
                if (start <= end)
                {
                    if (start <= cur && cur < end) return true;
                }
                else
                {
                    if (cur >= start || cur < end) return true;
                }
            }
            return false;
        }

        public double Delay(int idleCount, double? nowUnix, double? userIdleS, bool onBattery)
        {
            double baseSleep = (double)Sleep;
            double jpct = Jitter / 100.0;
            double d;
            if (JitterMode == "two_sided")
            {
                d = baseSleep * (1 + (Rand01() * 2 - 1) * jpct);
            }
            else if (JitterMode == "gaussian")
            {
                double u1 = Rand01();
                if (u1 < 1e-12) u1 = 1e-12;
                double u2 = Rand01();
                double z = Math.Sqrt(-2.0 * Math.Log(u1)) * Math.Cos(2.0 * Math.PI * u2);
                double g = z * (jpct / 2.0);
                if (g > jpct) g = jpct;
                if (g < -jpct) g = -jpct;
                d = baseSleep * (1 + g);
            }
            else
            {
                d = baseSleep * (1 + Rand01() * jpct);
            }

            if (IdleBackoffEnabled && idleCount >= IdleBackoffAfter)
            {
                int k = Math.Max(0, idleCount - IdleBackoffAfter + 1);
                double backed = d * Math.Pow(IdleBackoffFactor, k);
                if (backed > IdleBackoffMaxSleep) backed = IdleBackoffMaxSleep;
                d = backed;
            }

            double now = nowUnix.HasValue ? nowUnix.Value : NowUnix();
            if (!IsActive(now))
            {
                double off = OffSleep * (1 + Rand01() * jpct);
                if (off > d) d = off;
            }
            if (UserGateEnabled && UserGateMode == "slow_when_active" && userIdleS.HasValue &&
                userIdleS.Value < UserGateIdleAfterS)
                d *= UserGateActiveFactor;
            if (PowerGateEnabled && onBattery) d *= PowerGateOnBatteryFactor;

            if (double.IsNaN(d)) d = 0.5;
            if (d < 0.5) d = 0.5;
            if (d > 86400.0) d = 86400.0;
            return d;
        }

        double NowUnix()
        {
            if (_clock != null) return _clock();
            return (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        public double NextDelay(int idleCount)
        {
            double? uidle = null;
            if (UserGateEnabled && UserGateMode == "slow_when_active")
            {
                double probe = ProbeUserIdleSeconds();
                if (!double.IsNaN(probe)) uidle = probe;
            }
            bool battery = false;
            if (PowerGateEnabled) battery = ProbeOnBattery();
            return Delay(idleCount, null, uidle, battery);
        }

        /// <summary>看门狗/读超时用的保守上界：不抓到一次随机峰值也不会误杀长睡。</summary>
        public double MaxDelayBoundSeconds()
        {
            double jpct = Jitter / 100.0;
            double d = Math.Max(Sleep * (1 + jpct), 0.5);
            if (IdleBackoffEnabled) d = Math.Max(d, IdleBackoffMaxSleep);
            if (ActiveHoursEnabled) d = Math.Max(d, OffSleep * (1 + jpct));
            if (UserGateEnabled) d *= UserGateActiveFactor;
            if (PowerGateEnabled) d *= PowerGateOnBatteryFactor;
            if (d > 86400.0) d = 86400.0;
            if (d < 0.5) d = 0.5;
            return d;
        }

        static double ProbeUserIdleSeconds()
        {
            try
            {
                LASTINPUTINFO li = new LASTINPUTINFO();
                li.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
                if (!GetLastInputInfo(ref li)) return double.NaN;
                uint elapsed = unchecked(GetTickCount() - li.dwTime);
                return elapsed / 1000.0;
            }
            catch (Exception) { return double.NaN; }
        }

        static bool ProbeOnBattery()
        {
            try
            {
                SYSTEM_POWER_STATUS sp = new SYSTEM_POWER_STATUS();
                if (!GetSystemPowerStatus(ref sp)) return false;
                if (sp.ACLineStatus == 255) return false;
                return sp.ACLineStatus == 0;
            }
            catch (Exception) { return false; }
        }
    }
}
