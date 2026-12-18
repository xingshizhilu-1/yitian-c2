// 验证 IsResideDir 的路径归一修复。
//
// 背景：原实现用裸字符串做 StartsWith + Substring + 等值比较，只要传入路径的
// 斜杠形态与 %APPDATA% 的返回形态不同（正斜杠 / 尾部分隔符 / 未展开的 . 与 ..），
// alreadyHidden 就恒为 false，autohide 于是每轮都判定「还没隐藏」，再迁移一次、
// 再拉起一个新副本，形成无限自迁移——进程永远没有一个稳定世代，表现为不上线。
//
// 这里把修复后的判定逻辑单独抽出来，用各种形态的输入对拍，确认都能正确认出
// 「已在驻留目录」。
using System;
using System.IO;

class ResideCheck
{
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

    // 与 YjAgent.cs 中的实现逐字一致
    static bool IsResideDir(string dir)
    {
        try
        {
            if (string.IsNullOrEmpty(dir)) return false;
            string norm = Path.GetFullPath(dir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (string.IsNullOrEmpty(root)) return false;
            root = Path.GetFullPath(root)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (root.Length == 0) return false;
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

    // 修复前的旧实现，用来对拍出「差异确实存在」
    static bool IsResideDirOld(string dir)
    {
        try
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (!dir.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return false;
            string rel = dir.Substring(root.Length).TrimStart('\\');
            for (int i = 0; i < ResideDirs.Length; i++)
                if (string.Equals(rel, ResideDirs[i], StringComparison.OrdinalIgnoreCase)) return true;
        }
        catch (Exception) { }
        return false;
    }

    static int fail = 0;
    static void Chk(string name, bool cond)
    {
        Console.WriteLine((cond ? "PASS " : "FAIL ") + name);
        if (!cond) fail++;
    }

    static void Main()
    {
        string root = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string target = @"Microsoft\Windows\PrinterShortcuts";

        // 1) 标准反斜杠形态：新旧实现都应认出
        string std = Path.Combine(root, target);
        Chk("标准反斜杠形态", IsResideDir(std));
        Chk("标准反斜杠形态(旧实现也对)", IsResideDirOld(std));

        // 2) 正斜杠形态：旧实现必然漏判，这是无限自迁移的直接触发条件
        string fwd = std.Replace('\\', '/');
        Chk("正斜杠形态(新实现认出)", IsResideDir(fwd));
        Chk("正斜杠形态(旧实现漏判 -> 复现了 bug)", !IsResideDirOld(fwd));

        // 3) 尾部反斜杠
        Chk("尾部反斜杠(新实现认出)", IsResideDir(std + "\\"));
        Chk("尾部反斜杠(旧实现漏判)", !IsResideDirOld(std + "\\"));

        // 4) 尾部正斜杠
        Chk("尾部正斜杠(新实现认出)", IsResideDir(fwd + "/"));
        Chk("尾部正斜杠(旧实现漏判)", !IsResideDirOld(fwd + "/"));

        // 5) 混用斜杠
        string mixed = root.Replace('\\', '/') + "\\" + target.Replace('\\', '/');
        Chk("混用斜杠(新实现认出)", IsResideDir(mixed));

        // 6) 含 . 段
        Chk("含 . 段(新实现认出)", IsResideDir(Path.Combine(root, ".", target)));

        // 7) 含 .. 段。回退一层再回到同一目录，GetFullPath 展开后应等于标准形态。
        //    注意构造：必须是 "...\PrinterShortcuts\..\PrinterShortcuts"，
        //    展开后落在同一目录；写成 "...\Windows\..\Windows\..." 这种
        //    展开后是另一条路径，本来就该判 false。
        Chk("含 .. 段(新实现认出)",
            IsResideDir(Path.Combine(root, @"Microsoft\Windows\PrinterShortcuts",
                                     "..", "PrinterShortcuts")));

        // 8) 不该误认：同名前缀但不是子目录
        Chk("同名前缀目录不误认", !IsResideDir(root + "2\\" + target));

        // 9) 不该误认：根目录本身
        Chk("APPDATA 根本身不误认", !IsResideDir(root));

        // 10) 不该误认：不在候选表里的目录
        Chk("非驻留目录不误认", !IsResideDir(Path.Combine(root, "SomeOtherDir")));

        // 11) 空值
        Chk("空字符串不误认", !IsResideDir(""));
        Chk("null 不误认", !IsResideDir(null));

        // 12) 大小写
        Chk("大小写不敏感", IsResideDir(std.ToUpperInvariant()));

        // 13) 全部 9 个候选目录逐一确认
        for (int i = 0; i < ResideDirs.Length; i++)
        {
            bool a = IsResideDir(Path.Combine(root, ResideDirs[i]));
            bool b = IsResideDir(Path.Combine(root, ResideDirs[i]).Replace('\\', '/') + "/");
            Chk("候选[" + i + "] 反斜杠", a);
            Chk("候选[" + i + "] 正斜杠+尾分隔", b);
        }

        Console.WriteLine("\nRESULT: " + (fail == 0 ? "ALL PASS" : (fail + " FAILED")));
        Environment.Exit(fail == 0 ? 0 : 1);
    }
}
