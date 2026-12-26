// 轻量 JSON 解析/序列化（F9 状态文件）。.NET 4.0 没有 System.Text.Json，
// 这里只实现 JSON 子集：对象/数组/字符串/数字/布尔/null，够状态文件与
// 标准配置使用；canonical 输出与 Python json.dumps(sort_keys=True,
// separators=(",", ":"), ensure_ascii=False) 对齐，MAC 才能跨端验证。
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Yj
{
    public static class MiniJson
    {
        public static object Parse(string s)
        {
            if (s == null) throw new FormatException("json null");
            int i = 0;
            object v = ParseValue(s, ref i, 0);
            SkipWs(s, ref i);
            if (i != s.Length) throw new FormatException("json trailing data");
            return v;
        }

        static void SkipWs(string s, ref int i)
        {
            while (i < s.Length)
            {
                char c = s[i];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { i++; continue; }
                break;
            }
        }

        static object ParseValue(string s, ref int i, int depth)
        {
            if (depth > 48) throw new FormatException("json too deep");
            SkipWs(s, ref i);
            if (i >= s.Length) throw new FormatException("json truncated");
            char c = s[i];
            if (c == '{') return ParseObject(s, ref i, depth + 1);
            if (c == '[') return ParseArray(s, ref i, depth + 1);
            if (c == '"') return ParseString(s, ref i);
            if (c == 't')
            {
                Expect(s, ref i, "true");
                return true;
            }
            if (c == 'f')
            {
                Expect(s, ref i, "false");
                return false;
            }
            if (c == 'n')
            {
                Expect(s, ref i, "null");
                return null;
            }
            return ParseNumber(s, ref i);
        }

        static void Expect(string s, ref int i, string lit)
        {
            if (i + lit.Length > s.Length || string.CompareOrdinal(s, i, lit, 0, lit.Length) != 0)
                throw new FormatException("json token");
            i += lit.Length;
        }

        static Dictionary<string, object> ParseObject(string s, ref int i, int depth)
        {
            var d = new Dictionary<string, object>();
            i++;
            SkipWs(s, ref i);
            if (i < s.Length && s[i] == '}') { i++; return d; }
            while (true)
            {
                SkipWs(s, ref i);
                if (i >= s.Length || s[i] != '"') throw new FormatException("json object key");
                string key = ParseString(s, ref i);
                SkipWs(s, ref i);
                if (i >= s.Length || s[i] != ':') throw new FormatException("json colon");
                i++;
                object val = ParseValue(s, ref i, depth);
                d[key] = val;
                SkipWs(s, ref i);
                if (i >= s.Length) throw new FormatException("json object end");
                if (s[i] == ',') { i++; continue; }
                if (s[i] == '}') { i++; return d; }
                throw new FormatException("json object separator");
            }
        }

        static List<object> ParseArray(string s, ref int i, int depth)
        {
            var a = new List<object>();
            i++;
            SkipWs(s, ref i);
            if (i < s.Length && s[i] == ']') { i++; return a; }
            while (true)
            {
                a.Add(ParseValue(s, ref i, depth));
                SkipWs(s, ref i);
                if (i >= s.Length) throw new FormatException("json array end");
                if (s[i] == ',') { i++; continue; }
                if (s[i] == ']') { i++; return a; }
                throw new FormatException("json array separator");
            }
        }

        static string ParseString(string s, ref int i)
        {
            if (s[i] != '"') throw new FormatException("json string");
            i++;
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw new FormatException("json control char");
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw new FormatException("json escape");
                char e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) throw new FormatException("json \\u");
                        int code;
                        if (!int.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                            throw new FormatException("json \\u hex");
                        sb.Append((char)code);
                        i += 4;
                        break;
                    default: throw new FormatException("json escape char");
                }
            }
            throw new FormatException("json string end");
        }

        static object ParseNumber(string s, ref int i)
        {
            int start = i;
            if (i < s.Length && s[i] == '-') i++;
            int digits = 0;
            while (i < s.Length && s[i] >= '0' && s[i] <= '9') { i++; digits++; }
            if (digits == 0) throw new FormatException("json number");
            bool isFloat = false;
            if (i < s.Length && s[i] == '.')
            {
                isFloat = true;
                i++;
                int frac = 0;
                while (i < s.Length && s[i] >= '0' && s[i] <= '9') { i++; frac++; }
                if (frac == 0) throw new FormatException("json fraction");
            }
            if (i < s.Length && (s[i] == 'e' || s[i] == 'E'))
            {
                isFloat = true;
                i++;
                if (i < s.Length && (s[i] == '+' || s[i] == '-')) i++;
                int exp = 0;
                while (i < s.Length && s[i] >= '0' && s[i] <= '9') { i++; exp++; }
                if (exp == 0) throw new FormatException("json exponent");
            }
            string tok = s.Substring(start, i - start);
            if (!isFloat)
            {
                long lv;
                if (long.TryParse(tok, NumberStyles.Integer, CultureInfo.InvariantCulture, out lv)) return lv;
            }
            double dv;
            if (!double.TryParse(tok, NumberStyles.Float, CultureInfo.InvariantCulture, out dv))
                throw new FormatException("json number value");
            return dv;
        }

        static string FormatDouble(double d)
        {
            if (double.IsNaN(d) || double.IsInfinity(d)) throw new FormatException("json non-finite");
            string s = d.ToString("R", CultureInfo.InvariantCulture);
            s = s.Replace("E", "e");
            if (s.IndexOf('.') < 0 && s.IndexOf('e') < 0) s += ".0";
            return s;
        }

        static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        static void Write(StringBuilder sb, object obj, bool canonical)
        {
            if (obj == null) { sb.Append("null"); return; }
            if (obj is bool) { sb.Append((bool)obj ? "true" : "false"); return; }
            if (obj is string) { WriteString(sb, (string)obj); return; }
            if (obj is sbyte || obj is byte || obj is short || obj is ushort ||
                obj is int || obj is uint || obj is long || obj is ulong)
            {
                sb.Append(Convert.ToString(obj, CultureInfo.InvariantCulture));
                return;
            }
            if (obj is double) { sb.Append(FormatDouble((double)obj)); return; }
            if (obj is float) { sb.Append(FormatDouble((double)(float)obj)); return; }
            IDictionary<string, object> dict = obj as IDictionary<string, object>;
            if (dict != null)
            {
                var ks = new List<string>();
                foreach (KeyValuePair<string, object> kv in dict) ks.Add(kv.Key);
                if (canonical) ks.Sort(StringComparer.Ordinal);
                sb.Append('{');
                for (int i = 0; i < ks.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteString(sb, ks[i]);
                    sb.Append(':');
                    Write(sb, dict[ks[i]], canonical);
                }
                sb.Append('}');
                return;
            }
            IList list = obj as IList;
            if (list != null)
            {
                sb.Append('[');
                for (int i = 0; i < list.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    Write(sb, list[i], canonical);
                }
                sb.Append(']');
                return;
            }
            throw new FormatException("json unsupported type " + obj.GetType().Name);
        }

        public static string Stringify(object obj)
        {
            var sb = new StringBuilder();
            Write(sb, obj, false);
            return sb.ToString();
        }

        public static string StringifyCanonical(object obj)
        {
            var sb = new StringBuilder();
            Write(sb, obj, true);
            return sb.ToString();
        }
    }

    /// <summary>F9 本地状态文件：HMAC-SHA256 保护 + 原子替换。</summary>
    public static class RuntimeStore
    {
        static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);

        public static string StatePath(string buildIdB64)
        {
            byte[] raw = new byte[0];
            try { raw = Convert.FromBase64String(buildIdB64 ?? ""); } catch (Exception) { }
            string tag = Util.Hex(Crypt.Sha256(raw));
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (string.IsNullOrEmpty(appData)) appData = Path.GetTempPath();
            return Path.Combine(Path.Combine(Path.Combine(appData, "Yj"), tag.Substring(0, 8)), "state.dat");
        }

        public static byte[] StateKey(byte[] psk)
        {
            byte[] info = Encoding.UTF8.GetBytes("yitian-state-v1");
            return Crypt.HkdfSha256(psk, new byte[0], info, 32);
        }

        public static Dictionary<string, object> Load(byte[] psk, string buildIdB64, out long seq)
        {
            seq = 0;
            try
            {
                string path = StatePath(buildIdB64);
                if (!File.Exists(path)) return null;
                string text = File.ReadAllText(path, Encoding.UTF8);
                Dictionary<string, object> d = MiniJson.Parse(text) as Dictionary<string, object>;
                if (d == null) return null;
                long v = 0;
                object vObj;
                if (!d.TryGetValue("v", out vObj) || !TryLong(vObj, out v)) return null;
                if (v != 1) return null;
                object patchObj;
                if (!d.TryGetValue("patch", out patchObj)) return null;
                Dictionary<string, object> patch = patchObj as Dictionary<string, object>;
                if (patch == null) return null;
                object macObj;
                if (!d.TryGetValue("mac", out macObj) || !(macObj is string)) return null;
                string mac = (string)macObj;
                object seqObj;
                if (d.TryGetValue("seq", out seqObj)) TryLong(seqObj, out seq);
                d.Remove("mac");
                string canon = MiniJson.StringifyCanonical(d);
                string expect = Util.Hex(Crypt.HmacSha256(StateKey(psk), Utf8NoBom.GetBytes(canon)));
                if (!Crypt.Eq(Encoding.ASCII.GetBytes(expect), Encoding.ASCII.GetBytes(mac.ToLowerInvariant())))
                    return null;
                return patch;
            }
            catch (Exception) { return null; }
        }

        public static bool Save(byte[] psk, string buildIdB64, long seq, Dictionary<string, object> patch)
        {
            string tmp = null;
            try
            {
                string path = StatePath(buildIdB64);
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                var d = new Dictionary<string, object>();
                d["v"] = 1L;
                d["seq"] = seq;
                d["patch"] = patch ?? new Dictionary<string, object>();
                string canon = MiniJson.StringifyCanonical(d);
                d["mac"] = Util.Hex(Crypt.HmacSha256(StateKey(psk), Utf8NoBom.GetBytes(canon)));
                string text = MiniJson.Stringify(d);
                tmp = path + ".tmp." + System.Diagnostics.Process.GetCurrentProcess().Id;
                File.WriteAllText(tmp, text, Utf8NoBom);
                if (File.Exists(path))
                {
                    try { File.Replace(tmp, path, null); }
                    catch (Exception) { File.Copy(tmp, path, true); File.Delete(tmp); }
                }
                else
                {
                    File.Move(tmp, path);
                }
                return true;
            }
            catch (Exception)
            {
                try { if (tmp != null && File.Exists(tmp)) File.Delete(tmp); } catch (Exception) { }
                return false;
            }
        }

        public static bool TryLong(object v, out long n)
        {
            n = 0;
            if (v == null || v is bool) return false;
            try
            {
                if (v is long) { n = (long)v; return true; }
                if (v is int) { n = (int)v; return true; }
                double d = Convert.ToDouble(v, CultureInfo.InvariantCulture);
                if (double.IsNaN(d) || double.IsInfinity(d) || d != Math.Truncate(d)) return false;
                if (d > long.MaxValue || d < long.MinValue) return false;
                n = (long)d;
                return true;
            }
            catch (Exception) { return false; }
        }
    }
}
