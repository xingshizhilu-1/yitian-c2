// F8 实时桌面：C# 截屏 JPEG 帧流 + SendInput 鼠标键盘注入。
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace Yj
{
    public partial class Agent
    {
        sealed class DeskStream
        {
            public string Id;
            public double Fps = 2;
            public int Quality = 60;
            public int MaxWidth = 1280;
            public int Monitor = 0;
            public bool Input = true;
            public Rectangle Capture = new Rectangle(0, 0, 1, 1);
            public volatile bool Running = true;
            public readonly AutoResetEvent Wake = new AutoResetEvent(false);
            public Thread Worker;
        }

        readonly object _deskLock = new object();
        readonly Dictionary<string, DeskStream> _desks = new Dictionary<string, DeskStream>();

        void DeskSend(Dictionary<string, object> body)
        {
            TcpTransport tcp = Tr as TcpTransport;
            if (tcp == null) return;
            bool closeFlag = body.ContainsKey("close") && body["close"] is bool && (bool)body["close"];
            if (body.ContainsKey("data") && body["data"] is byte[])
            {
                body["b64"] = Convert.ToBase64String((byte[])body["data"]);
                body.Remove("data");
            }
            var wrap = new Dictionary<string, object>();
            wrap["stream"] = TermStr(body, "stream");
            wrap["data"] = Encoding.UTF8.GetBytes(MiniJson.Stringify(body));
            if (closeFlag) wrap["close"] = true;
            tcp.SendFrame(Proto.Envelope(Proto.MSG_STREAM, wrap, 0));
        }

        static int DeskInt(Dictionary<string, object> b, string k, int def, int lo, int hi)
        {
            object v;
            if (!b.TryGetValue(k, out v)) return def;
            try { return Math.Max(lo, Math.Min(hi, Convert.ToInt32(v))); }
            catch (Exception) { return def; }
        }

        static double DeskDouble(Dictionary<string, object> b, string k, double def, double lo, double hi)
        {
            object v;
            if (!b.TryGetValue(k, out v)) return def;
            try { return Math.Max(lo, Math.Min(hi, Convert.ToDouble(v))); }
            catch (Exception) { return def; }
        }

        void OpenDesk(string sid, Dictionary<string, object> body)
        {
            CloseAllDesks();
            var d = new DeskStream();
            d.Id = sid;
            d.Fps = DeskDouble(body, "fps", 2, 0.2, 10);
            d.Quality = DeskInt(body, "quality", 60, 30, 90);
            d.MaxWidth = DeskInt(body, "max_width", 1280, 320, 3840);
            d.Monitor = DeskInt(body, "monitor", 0, -1, 15);
            object iv;
            d.Input = !body.TryGetValue("input", out iv) || (iv is bool ? (bool)iv : Convert.ToBoolean(iv));
            lock (_deskLock) _desks[sid] = d;
            d.Worker = new Thread(delegate () { DeskLoop(d); });
            d.Worker.IsBackground = true;
            d.Worker.Start();
        }

        void DeskLoop(DeskStream d)
        {
            bool opened = false;
            try
            {
                var monitors = new List<object>();
                Screen[] screens = Screen.AllScreens;
                for (int i = 0; i < screens.Length; i++)
                {
                    var m = new Dictionary<string, object>();
                    Rectangle r = screens[i].Bounds;
                    m["index"] = (long)i; m["x"] = (long)r.X; m["y"] = (long)r.Y;
                    m["w"] = (long)r.Width; m["h"] = (long)r.Height;
                    m["primary"] = screens[i].Primary;
                    monitors.Add(m);
                }
                Rectangle vr = SystemInformation.VirtualScreen;
                var vi = new Dictionary<string, object>();
                vi["x"] = (long)vr.X; vi["y"] = (long)vr.Y; vi["w"] = (long)vr.Width; vi["h"] = (long)vr.Height;
                var info = new Dictionary<string, object>();
                info["stream"] = d.Id; info["action"] = "info"; info["monitors"] = monitors; info["virtual"] = vi;
                DeskSend(info);
                long seq = 0;
                while (d.Running)
                {
                    Rectangle b = vr;
                    if (d.Monitor >= 0 && screens.Length > 0)
                        b = screens[Math.Min(d.Monitor, screens.Length - 1)].Bounds;
                    d.Capture = b;
                    int sw = Math.Max(1, b.Width), sh = Math.Max(1, b.Height);
                    int dw = Math.Min(sw, d.MaxWidth);
                    int dh = Math.Max(1, (int)Math.Round(sh * (dw / (double)sw)));
                    byte[] jpg;
                    using (var src = new Bitmap(sw, sh, PixelFormat.Format24bppRgb))
                    {
                        using (Graphics g = Graphics.FromImage(src))
                            g.CopyFromScreen(b.Location, Point.Empty, new Size(sw, sh), CopyPixelOperation.SourceCopy);
                        using (var dst = new Bitmap(dw, dh, PixelFormat.Format24bppRgb))
                        {
                            using (Graphics g = Graphics.FromImage(dst))
                            {
                                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                                g.DrawImage(src, 0, 0, dw, dh);
                            }
                            jpg = DeskJpeg(dst, d.Quality);
                        }
                    }
                    if (!opened)
                    {
                        opened = true;
                        var ok = new Dictionary<string, object>();
                        ok["stream"] = d.Id; ok["status"] = "ok";
                        DeskSend(ok);
                    }
                    seq++;
                    var fr = new Dictionary<string, object>();
                    fr["stream"] = d.Id; fr["action"] = "frame"; fr["seq"] = seq;
                    fr["ts"] = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalMilliseconds;
                    fr["w"] = (long)dw; fr["h"] = (long)dh; fr["format"] = "jpeg"; fr["data"] = jpg;
                    DeskSend(fr);
                    int wait = Math.Max(10, (int)(1000.0 / Math.Max(0.2, d.Fps)));
                    d.Wake.WaitOne(wait);
                }
            }
            catch (Exception ex)
            {
                if (!opened)
                {
                    var bad = new Dictionary<string, object>();
                    bad["stream"] = d.Id; bad["status"] = "fail"; bad["err"] = ex.GetType().Name + ": " + ex.Message;
                    DeskSend(bad);
                }
            }
            finally
            {
                d.Running = false;
                lock (_deskLock)
                {
                    DeskStream cur;
                    if (_desks.TryGetValue(d.Id, out cur) && object.ReferenceEquals(cur, d)) _desks.Remove(d.Id);
                }
                var cl = new Dictionary<string, object>();
                cl["stream"] = d.Id; cl["close"] = true; cl["code"] = 0;
                DeskSend(cl);
            }
        }

        static byte[] DeskJpeg(Bitmap bmp, int quality)
        {
            ImageCodecInfo enc = null;
            foreach (ImageCodecInfo c in ImageCodecInfo.GetImageEncoders())
                if (c.MimeType == "image/jpeg") { enc = c; break; }
            using (var ms = new MemoryStream())
            {
                if (enc == null) bmp.Save(ms, ImageFormat.Jpeg);
                else
                {
                    using (var ps = new EncoderParameters(1))
                    {
                        ps.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
                        bmp.Save(ms, enc, ps);
                    }
                }
                return ms.ToArray();
            }
        }

        bool HandleDeskInput(string sid, Dictionary<string, object> body)
        {
            DeskStream d;
            lock (_deskLock) _desks.TryGetValue(sid, out d);
            if (d == null) return false;
            string act = TermStr(body, "action");
            if (act == "tune")
            {
                d.Fps = DeskDouble(body, "fps", d.Fps, 0.2, 10);
                d.Quality = DeskInt(body, "quality", d.Quality, 30, 90);
                d.MaxWidth = DeskInt(body, "max_width", d.MaxWidth, 320, 3840);
                d.Wake.Set();
            }
            else if (act == "close")
            {
                d.Running = false; d.Wake.Set();
            }
            else if (act == "input" && d.Input)
            {
                object ev;
                if (body.TryGetValue("events", out ev)) DeskInject.Apply(ev as System.Collections.IList, d.Capture);
            }
            else if (body.ContainsKey("close"))
            {
                d.Running = false; d.Wake.Set();
            }
            return true;
        }

        void CloseAllDesks()
        {
            List<DeskStream> list;
            lock (_deskLock) list = new List<DeskStream>(_desks.Values);
            foreach (DeskStream d in list) { d.Running = false; d.Wake.Set(); }
        }
    }

    public static class DeskInject
    {
        [StructLayout(LayoutKind.Sequential)]
        struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }
        [StructLayout(LayoutKind.Sequential)]
        struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }
        [StructLayout(LayoutKind.Explicit)]
        struct INPUT
        {
            [FieldOffset(0)] public uint type;
            [FieldOffset(8)] public MOUSEINPUT mi;
            [FieldOffset(8)] public KEYBDINPUT ki;
        }
        [DllImport("user32.dll", SetLastError = true)]
        static extern uint SendInput(uint n, INPUT[] inputs, int size);
        [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
        [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint mapType);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);

        const uint MOVE = 0x0001, ABS = 0x8000, LEFTDOWN = 0x0002, LEFTUP = 0x0004;
        const uint RIGHTDOWN = 0x0008, RIGHTUP = 0x0010, MIDDLEDOWN = 0x0020, MIDDLEUP = 0x0040, WHEEL = 0x0800;
        const uint KEYUP = 0x0002, Unicode = 0x0004, Extended = 0x0001;

        static void Mouse(uint flags, int dx, int dy, uint data)
        {
            var inp = new INPUT[1];
            inp[0].type = 0; inp[0].mi.dx = dx; inp[0].mi.dy = dy;
            inp[0].mi.mouseData = data; inp[0].mi.dwFlags = flags;
            SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
        }

        static void Key(ushort vk, bool down)
        {
            var inp = new INPUT[1];
            inp[0].type = 1; inp[0].ki.wVk = vk;
            uint sc = MapVirtualKey(vk, 0);
            inp[0].ki.wScan = (ushort)sc;
            uint f = down ? 0 : KEYUP;
            if (vk == 0x25 || vk == 0x26 || vk == 0x27 || vk == 0x28 ||
                vk == 0x21 || vk == 0x22 || vk == 0x23 || vk == 0x24 ||
                vk == 0x2D || vk == 0x2E || vk == 0x5B) f |= Extended;
            inp[0].ki.dwFlags = f;
            SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
        }

        static ushort ModVk(string m)
        {
            switch ((m ?? "").ToLowerInvariant())
            {
                case "ctrl": return 0x11; case "alt": return 0x12;
                case "shift": return 0x10; case "win": return 0x5B;
                default: return 0;
            }
        }

        static void MoveNormalized(double x, double y, int vx, int vy, int vw, int vh)
        {
            vw = Math.Max(1, vw); vh = Math.Max(1, vh);
            int sx = vx + (int)Math.Round(x * vw), sy = vy + (int)Math.Round(y * vh);
            SetCursorPos(sx, sy);
            int nx = (int)Math.Round((sx - vx) * 65535.0 / Math.Max(1, vw - 1));
            int ny = (int)Math.Round((sy - vy) * 65535.0 / Math.Max(1, vh - 1));
            Mouse(MOVE | ABS, nx, ny, 0);
        }

        static double D(Dictionary<string, object> e, string k, double def)
        {
            object v; if (!e.TryGetValue(k, out v)) return def;
            try { return Convert.ToDouble(v); } catch (Exception) { return def; }
        }

        static void Mods(Dictionary<string, object> e, bool down)
        {
            object mo; if (!e.TryGetValue("mods", out mo)) return;
            var list = mo as System.Collections.IList; if (list == null) return;
            foreach (object m in list) { ushort vk = ModVk(Convert.ToString(m)); if (vk != 0) Key(vk, down); }
        }

        public static void Apply(System.Collections.IList events, Rectangle capture)
        {
            if (events == null) return;
            int vx = capture.X, vy = capture.Y, vw = capture.Width, vh = capture.Height;
            foreach (object item in events)
            {
                var e = item as Dictionary<string, object>;
                if (e == null) continue;
                string type = Convert.ToString(e.ContainsKey("type") ? e["type"] : "");
                if (type == "mouse_move") MoveNormalized(D(e, "x", 0), D(e, "y", 0), vx, vy, vw, vh);
                else if (type == "mouse_click")
                {
                    MoveNormalized(D(e, "x", 0), D(e, "y", 0), vx, vy, vw, vh);
                    string btn = Convert.ToString(e.ContainsKey("button") ? e["button"] : "left");
                    uint dn = btn == "right" ? RIGHTDOWN : (btn == "middle" ? MIDDLEDOWN : LEFTDOWN);
                    uint up = btn == "right" ? RIGHTUP : (btn == "middle" ? MIDDLEUP : LEFTUP);
                    Mouse(dn, 0, 0, 0); Mouse(up, 0, 0, 0);
                }
                else if (type == "mouse_button")
                {
                    string btn = Convert.ToString(e.ContainsKey("button") ? e["button"] : "left");
                    bool down = !e.ContainsKey("down") || Convert.ToBoolean(e["down"]);
                    uint f = btn == "right" ? (down ? RIGHTDOWN : RIGHTUP) :
                             (btn == "middle" ? (down ? MIDDLEDOWN : MIDDLEUP) : (down ? LEFTDOWN : LEFTUP));
                    Mouse(f, 0, 0, 0);
                }
                else if (type == "mouse_wheel")
                {
                    MoveNormalized(D(e, "x", 0), D(e, "y", 0), vx, vy, vw, vh);
                    Mouse(WHEEL, 0, 0, unchecked((uint)(int)D(e, "delta", -120)));
                }
                else if (type == "key")
                {
                    bool down = !e.ContainsKey("down") || Convert.ToBoolean(e["down"]);
                    ushort vk = (ushort)D(e, "vk", 0);
                    Mods(e, down); Key(vk, down); if (!down) Mods(e, false);
                }
                else if (type == "key_press")
                {
                    ushort vk = (ushort)D(e, "vk", 0);
                    Mods(e, true); Key(vk, true); Key(vk, false); Mods(e, false);
                }
                else if (type == "text")
                {
                    string s = Convert.ToString(e.ContainsKey("text") ? e["text"] : "");
                    foreach (char ch in s)
                    {
                        var inp = new INPUT[2];
                        inp[0].type = 1; inp[0].ki.wVk = 0; inp[0].ki.wScan = ch; inp[0].ki.dwFlags = Unicode;
                        inp[1].type = 1; inp[1].ki.wVk = 0; inp[1].ki.wScan = ch; inp[1].ki.dwFlags = Unicode | KEYUP;
                        SendInput(2, inp, Marshal.SizeOf(typeof(INPUT)));
                    }
                }
            }
        }
    }
}
