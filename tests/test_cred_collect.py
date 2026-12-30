# -*- coding: utf-8 -*-
"""本地凭据采集（OpenVPN / SSH / 邮箱 / 凭据文件）与横向辅助单元测试。"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from yitian.server import plugins  # noqa: E402
from yitian.implant import ops_spread  # noqa: E402
from yitian.implant import post  # noqa: E402

ok = True


def chk(name, cond, extra=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(extra)) if not cond else ""))


PACK_SRC = plugins.get("cred")["src"]
chk("cred 跨模块拼接源码可编译", bool(PACK_SRC) and compile(PACK_SRC, "<cred>", "exec") is not None)
ns = {"__name__": "yj_pack_cred", "__builtins__": __builtins__}
exec(compile(PACK_SRC, "<cred>", "exec"), ns)

TMP = tempfile.mkdtemp(prefix="yjcred_")
old_env = {k: os.environ.get(k) for k in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME")}
try:
    os.environ["USERPROFILE"] = TMP
    os.environ["HOME"] = TMP
    appdata = os.path.join(TMP, "AppData", "Roaming")
    os.environ["APPDATA"] = appdata
    os.environ["LOCALAPPDATA"] = os.path.join(TMP, "AppData", "Local")

    # --- OpenVPN：inline 账号密码 + 外部 auth-user-pass + remote ---
    vpn_dir = (os.path.join(appdata, "OpenVPN", "config") if os.name == "nt"
               else os.path.join(TMP, ".config", "openvpn"))
    os.makedirs(vpn_dir, exist_ok=True)
    with open(os.path.join(vpn_dir, "corp.ovpn"), "w", encoding="utf-8") as fh:
        fh.write("client\nremote vpn.corp.example 1194 udp\nproto udp\n"
                 "<auth-user-pass>\nalice\nS3cret!\n</auth-user-pass>\n")
    with open(os.path.join(vpn_dir, "second.ovpn"), "w", encoding="utf-8") as fh:
        fh.write("client\nremote 10.0.0.8 443 tcp\nproto tcp\n"
                 "auth-user-pass auth.txt\n")
    with open(os.path.join(vpn_dir, "auth.txt"), "w", encoding="utf-8") as fh:
        fh.write("bob\nPassw0rd#2\n")
    vpn = ns["_collect_vpn"]()
    by_name = {os.path.basename(e["config"]): e for e in vpn["openvpn"]}
    chk("OpenVPN inline 账号密码解析",
        by_name.get("corp.ovpn", {}).get("username") == "alice"
        and by_name.get("corp.ovpn", {}).get("password") == "S3cret!"
        and "vpn.corp.example:1194" in by_name.get("corp.ovpn", {}).get("remotes", []),
        by_name.get("corp.ovpn"))
    chk("OpenVPN 外部 auth-user-pass 解析",
        by_name.get("second.ovpn", {}).get("username") == "bob"
        and by_name.get("second.ovpn", {}).get("password") == "Passw0rd#2",
        by_name.get("second.ovpn"))
    chk("OpenVPN 配置和 auth 文件落盘",
        any(os.path.isfile(x) for x in by_name.get("second.ovpn", {}).get("staged", [])),
        by_name.get("second.ovpn", {}).get("staged"))

    # --- OpenSSH：私钥内容 + config 解析 ---
    ssh_dir = os.path.join(TMP, ".ssh")
    os.makedirs(ssh_dir, exist_ok=True)
    with open(os.path.join(ssh_dir, "id_ed25519"), "w", encoding="utf-8") as fh:
        fh.write("-----BEGIN " + "OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END " +
                 "OPENSSH PRIVATE KEY-----\n")
    with open(os.path.join(ssh_dir, "config"), "w", encoding="utf-8") as fh:
        fh.write("Host prod\n  HostName 10.1.2.3\n  User deploy\n  Port 2222\n  IdentityFile ~/.ssh/id_ed25519\n")
    ssh = ns["_collect_ssh"]()
    keys = {e["name"]: e for e in ssh["ssh"]}
    chk("OpenSSH 私钥内容读取", "FAKEKEY" in keys.get("id_ed25519", {}).get("content", ""), keys.get("id_ed25519"))
    chk("OpenSSH config 解析主机",
        any(h.get("host") == "prod" and h.get("hostname") == "10.1.2.3" and h.get("user") == "deploy"
            for h in ssh["hosts"]), ssh["hosts"])

    # --- Thunderbird：prefs + logins.json + 文件落盘 ---
    tbp = os.path.join(appdata, "Thunderbird", "Profiles", "abcd.default")
    os.makedirs(tbp, exist_ok=True)
    with open(os.path.join(tbp, "prefs.js"), "w", encoding="utf-8") as fh:
        fh.write('user_pref("mail.server.server1.hostname", "imap.corp.example");\n'
                 'user_pref("mail.server.server1.userName", "alice@corp.example");\n'
                 'user_pref("mail.identity.id1.useremail", "alice@corp.example");\n')
    with open(os.path.join(tbp, "logins.json"), "w", encoding="utf-8") as fh:
        json.dump({"logins": [{"hostname": "imap.corp.example", "username": "alice@corp.example",
                               "encryptedPassword": "xxx"}]}, fh)
    with open(os.path.join(tbp, "key4.db"), "wb") as fh:
        fh.write(b"not-a-real-db")
    mail = ns["_collect_email"]()
    tbs = mail.get("thunderbird") or []
    chk("Thunderbird 账号配置解析",
        bool(tbs) and any("imap.corp.example" in str(x) for x in tbs[0]["accounts"]), tbs[:1])
    chk("Thunderbird logins.json 识别", bool(tbs) and len(tbs[0]["logins"]) == 1, tbs[:1])
    chk("Thunderbird 密码库文件落盘",
        bool(tbs) and any(os.path.isfile(x) for x in tbs[0]["files"]), tbs[:1])

    # --- 本地凭据文件 ---
    with open(os.path.join(TMP, ".git-credentials"), "w", encoding="utf-8") as fh:
        fh.write("https://alice:ghp_fake@github.com\n")
    sec = ns["_collect_secrets"]()
    git_entries = [e for e in sec["files"] if e.get("path", "").endswith(".git-credentials")]
    chk("本地凭据文件内容读取", bool(git_entries) and "ghp_fake" in git_entries[0].get("content", ""),
        git_entries)

    # --- CREDALL 聚合 ---
    out = []
    ns["_credall"](None, {}, lambda data, eof=False, status=0: out.append(data))
    parsed = json.loads(b"".join(out).decode("utf-8"))
    chk("credall 聚合输出四类", all(k in parsed for k in ("vpn", "ssh", "email", "secrets")), list(parsed))

    # --- 插件命令表 / v2 can ---
    cred = plugins.get("cred") or {}
    chk("cred 能力包登记新命令",
        all(c in cred.get("cmds", []) for c in ("vpn", "sshkeys", "email", "secrets", "credall",
                                                "mailtest", "sshcheck")),
        cred.get("cmds"))
    from yitian.server.api.common import _v2_cs_cmds, _v2_py_cmds  # noqa: E402
    pc = _v2_py_cmds()
    cc = _v2_cs_cmds()
    chk("v2 能力清单包含新命令",
        all(x in pc for x in ("vpn", "sshkeys", "email", "secrets", "credall",
                              "mailtest", "sshcheck", "lateral"))
        and all(x in cc for x in ("vpn", "sshkeys", "email", "secrets",
                                  "credall", "mailtest", "sshcheck", "lateral")),
        (sorted(pc)[:5], len(cc)))

    # --- post.loot thunderbird 选项不崩溃 ---
    txt = post.loot(what="thunderbird")
    chk("loot thunderbird 分支可执行", ("Thunderbird" in txt or "仅 Windows" in txt), txt[:100])
finally:
    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    shutil.rmtree(TMP, ignore_errors=True)

# --- 传播辅助：CIDR 解析与凭据解析 ---
try:
    ip, seg, hosts = ops_spread._scan_targets("10.9.8.0/30", 10)
    chk("CIDR 目标解析", hosts == ["10.9.8.1", "10.9.8.2"] and "/30" in seg, (hosts, seg))
except Exception as exc:
    chk("CIDR 目标解析", False, repr(exc))
pairs = ops_spread._cred_pairs("Administrator:P@ss; CORP\\bob:pw2\nbadline", "", True)
chk("凭据列表解析", pairs[0] == ("", "") and ("Administrator", "P@ss") in pairs
    and ("CORP\\bob", "pw2") in pairs, pairs)

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
