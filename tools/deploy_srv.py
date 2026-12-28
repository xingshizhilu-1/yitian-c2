# -*- coding: utf-8 -*-
"""把倚天剑部署到远程 Linux 服务器（systemd 托管，幂等可重复执行）。

用法:
    python tools/deploy_srv.py            # 全量部署（上传+配置+重启）
    python tools/deploy_srv.py --status   # 只看状态，不动任何东西
    python tools/deploy_srv.py --logs     # 拉最近 80 行日志

设计要点:
  * 只上传 yitian/ 包 + tools/install_refs.py（服务端纯标准库，不需要 pip install）
  * 配置写在 /root/.yitian/server.json，token 复用远端已有值，不会每次重置
  * 端口刻意避开 80/443/8899/54999（那些是既有业务与 sshd）
  * 18443(TCP 传输)、18080(HTTP 传输) 对公网开放；
    1080(SOCKS) 绑 0.0.0.0，但**强制要求用户名密码认证**（RFC 1929），
    操作员在浏览器/curl 里直接填 IP + 账号密码即可，不需要 SSH 隧道。
    账号密码首次启动自动生成并持久化到 server.json，重启不变。
  * 5000(控制台+API) 不对公网开放。浏览器走 https://<YJ_DOMAIN>，
    Caddy 终结 TLS 后反代到宿主机 172.18.0.1:5000。
    iptables 只放行 172.18.0.0/16 到该端口，公网直连落到链尾 DROP。
    服务本身仍绑 0.0.0.0——绑回环的话容器内的 Caddy 根本连不上。
  * 对外端口选冷门高位值：8443/8080 是 HTTPS-Alt / HTTP-Alt，扫描器第一批就探
"""

import io
import json
import os
import secrets
import sys
import tarfile
import time

import paramiko

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _env import Ssh  # noqa: E402

# 凭据不再硬编码：从 YJ_HOST / YJ_SSH_PORT / YJ_SSH_USER / YJ_SSH_PWD 读取，
# 或写进项目根 .env（已被 .gitignore 排除）。缺失时 _env.need() 直接退出，
# 不给默认值 —— 默认值被误用会往错误的机器上推代码。
_ssh = Ssh()
HOST = _ssh.host
PORT = _ssh.port
USER = _ssh.user
PWD = _ssh.pwd

REMOTE_DIR = "/opt/yitian"
SERVICE = "yitian"
UNIT_PATH = "/etc/systemd/system/yitian.service"
CFG_DIR = "/root/.yitian"
CFG_PATH = CFG_DIR + "/server.json"

# 对外端口刻意选冷门高位端口。
# 8443/8080 分别是 HTTPS-Alt 与 HTTP-Alt，是全网扫描器第一批探测的端口；
# 一个陌生的高位端口反而更不起眼。改这两个值后必须重新部署 + 重新生成载荷，
# 因为载荷里的 Cfg.Port 是编译期常量。
TCP_PORT = 18443
HTTP_PORT = 18080
API_PORT = 5000
SOCKS_PORT = 1080

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

UNIT_TMPL = """[Unit]
Description=Yitian Team Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={dir}
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
UMask=0077
ExecStart=/usr/bin/python3 -m yitian.server.cli serve --tcp {tcp} --http {http} --api {api} --socks {socks} --socks-bind 0.0.0.0
Restart=always
RestartSec=5
LimitNOFILE=65535
StandardOutput=append:/var/log/yitian.log
StandardError=append:/var/log/yitian.log

[Install]
WantedBy=multi-user.target
"""


def build_unit():
    """渲染 systemd unit。"""
    return UNIT_TMPL.format(dir=REMOTE_DIR, tcp=TCP_PORT, http=HTTP_PORT,
                            api=API_PORT, socks=SOCKS_PORT)


def connect():
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(HOST, port=PORT, username=USER, password=PWD, timeout=30,
                allow_agent=False, look_for_keys=False)
    return cli


def run(cli, cmd, timeout=180, quiet=False):
    """执行远端命令，返回 (rc, stdout, stderr)。"""
    _in, out, err = cli.exec_command(cmd, timeout=timeout)
    o = out.read().decode("utf-8", "replace")
    e = err.read().decode("utf-8", "replace")
    rc = out.channel.recv_exit_status()
    if not quiet:
        body = (o.strip() or "").splitlines()
        for line in body[:40]:
            print("    " + line)
        if e.strip():
            for line in e.strip().splitlines()[:15]:
                print("    [err] " + line)
    return rc, o, e


def sftp_put(cli, local, remote):
    s = cli.open_sftp()
    try:
        d = os.path.dirname(remote)
        try:
            s.stat(d)
        except IOError:
            s.mkdir(d)
        s.put(local, remote)
    finally:
        s.close()


def make_tar():
    """打包 yitian 包 + 服务端需要的运维脚本，排除 __pycache__ / *.pyc。

    为什么要带上 tools/install_refs.py：
      Linux 上没有 csc.exe，C# 构建走 Mono 的 mcs，而 mcs 必须配微软官方
      的 .NET Framework 引用程序集（Mono 自带的 mscorlib 是超集，编出来的
      IL 在 Windows 上会抛 MissingMethodException，见 cs_builder 注释）。
      cs_builder 报错时提示的就是 `python3 tools/install_refs.py` ——
      这个文件必须在服务器上真的存在，否则操作员照着提示敲只会得到
      「No such file or directory」，等于报错信息在骗人。
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        pkg = os.path.join(ROOT, "yitian")
        for base, dirs, files in os.walk(pkg):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for f in files:
                if f.endswith(".pyc"):
                    continue
                full = os.path.join(base, f)
                rel = os.path.relpath(full, ROOT).replace("\\", "/")
                tf.add(full, arcname=rel)
        # 只带这一个运维脚本，不是整个 tools/ ——
        # 那里面全是本地调试用的 _*.py，服务器上既用不到也会污染部署目录。
        extra = os.path.join(ROOT, "tools", "install_refs.py")
        if os.path.exists(extra):
            tf.add(extra, arcname="tools/install_refs.py")
    return buf.getvalue()


def remote_config(cli):
    """读远端已有配置，保留 api_token / api_password（避免每次部署换密码）。"""
    rc, o, _ = run(cli, "cat %s 2>/dev/null" % CFG_PATH, quiet=True)
    try:
        cfg = json.loads(o) if o.strip() else {}
    except Exception:
        cfg = {}
    token = cfg.get("api_token") or secrets.token_urlsafe(32)
    pwd = cfg.get("api_password") or secrets.token_urlsafe(18)
    # SOCKS 账号密码也必须沿用远端已有值。
    # 之前这里没保留，导致每次部署 server.json 被整体重写、_socks_pass 丢失，
    # cli 启动时发现为空就重新随机生成 —— 操作员浏览器里存好的代理密码
    # 悄悄失效，表现为「昨天还好好的跳板今天突然认证失败」。
    # 密码只该在**首次**部署时生成一次，之后永不改动。
    socks_user = cfg.get("_socks_user") or "yj"
    socks_pass = cfg.get("_socks_pass") or secrets.token_urlsafe(12).rstrip("=")
    cfg.update({
        "server_name": "yitian",
        "bind_host": "0.0.0.0",
        "tcp_port": TCP_PORT,
        "http_port": HTTP_PORT,
        "https_port": 0,
        "dns_port": 53,
        # 控制台监听 0.0.0.0，但公网不可达——防火墙只放行反代网段。
        #
        # 这里不能填 "127.0.0.1"。Caddy 跑在 deploy_default 网桥里，
        # 它访问宿主机走的是 172.18.0.1（网桥在宿主机侧的地址），
        # 而 127.0.0.1 在容器内指向容器自己。绑回环等于让反代彻底连不上，
        # 控制台会当场 502。
        #
        # 所以防线放在 iptables：AITRADER_INPUT 里只放行 172.18.0.0/16
        # 到 5000，公网直连落到链尾的 DROP。浏览器一律走
        # https://<YJ_DOMAIN>（Caddy 终结 TLS 后反代到这里）。
        # 这条规则在下面的 [6/7] 步骤里维护，重新部署不会把它抹掉。
        "api_host": "0.0.0.0",
        "api_port": API_PORT,
        "api_token": token,
        "api_password": pwd,
        "public_url": (("https://" + os.environ["YJ_DOMAIN"].strip())
                       if os.environ.get("YJ_DOMAIN") else ""),
        "db_path": CFG_DIR + "/yitian.db",
        "loot_dir": CFG_DIR + "/loot",
        "tls_cert": "",
        "tls_key": "",
        "default_sleep": 5,
        "default_jitter": 20,
        "max_sessions": 512,
        "http_uri_poll": "/api/v1/status",
        "http_uri_result": "/api/v1/metrics",
        "http_user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/124.0 Safari/537.36"),
        # SOCKS5 认证凭据（cli 侧 --socks-bind 0.0.0.0 时强制启用）。
        # 必须写进配置，否则 cli 每次重启都会重新随机生成，操作员已配好的
        # 浏览器代理立刻失效。
        "_socks_user": socks_user,
        "_socks_pass": socks_pass,
        "_socks_port": SOCKS_PORT,
        "_socks_bind": "0.0.0.0",
    })
    return cfg


def show_status(cli):
    print("\n===== 服务状态 =====")
    run(cli, "systemctl is-active %s; systemctl is-enabled %s" % (SERVICE, SERVICE), quiet=False)
    print("\n===== 监听端口 =====")
    run(cli, "ss -lntp 2>/dev/null | grep -E ':(%d|%d|%d|%d) ' || echo '(无监听)'"
        % (TCP_PORT, HTTP_PORT, API_PORT, SOCKS_PORT))
    print("\n===== 进程 =====")
    run(cli, "ps -eo pid,etime,rss,cmd | grep -E 'yitian.server.cli' | grep -v grep || echo '(未运行)'")
    print("\n===== 本机探活 =====")
    # 注意：curl 的 -w 模板里有 %{http_code}，不能和 Python 的 % 格式化混用
    # （会抛 "unsupported format character '{'"）。这里用拼接而不是 %。
    run(cli, "curl -s -o /dev/null -w 'api_ping=%{http_code}\\n' "
             "--max-time 5 http://127.0.0.1:" + str(API_PORT) + "/api/ping || echo 'api 不通'")
    run(cli, "timeout 5 bash -c '</dev/tcp/127.0.0.1/" + str(TCP_PORT) +
             "' && echo tcp_open=yes || echo tcp_open=no")
    print("\n===== 日志尾部 =====")
    run(cli, "tail -n 15 /var/log/yitian.log 2>/dev/null || echo '(无日志)'")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""

    print("[*] 连接 %s:%d ..." % (HOST, PORT))
    cli = connect()
    print("[+] 登录成功")

    if mode == "--status":
        show_status(cli)
        cli.close()
        return
    if mode == "--logs":
        run(cli, "tail -n 80 /var/log/yitian.log 2>/dev/null || echo '(无日志)'")
        cli.close()
        return

    # ---------------------------------------------------------------- 1 环境 --
    print("\n[1/7] 环境检查")
    rc, o, _ = run(cli, "python3 -V; nproc; free -m | awk 'NR==2{print $2\"MB\"}'; df -h /opt | tail -1",
                   quiet=True)
    print("    " + o.strip().replace("\n", " | "))
    if "Python 3." not in o:
        raise SystemExit("[!] 远端没有 python3")

    # ---------------------------------------------------------------- 2 上传 --
    print("\n[2/7] 打包并上传 yitian 包")
    blob = make_tar()
    print("    压缩包 %d 字节" % len(blob))
    tmp = os.path.join(ROOT, "_out", "_deploy.tar.gz")
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    with open(tmp, "wb") as fh:
        fh.write(blob)
    sftp_put(cli, tmp, "/tmp/yitian.tar.gz")
    print("    已上传 -> /tmp/yitian.tar.gz")

    # ---------------------------------------------------------------- 3 解包 --
    print("\n[3/7] 解包到 %s" % REMOTE_DIR)
    # 只替换包目录，保留 .yitian 数据（db / loot）不受影响
    run(cli, "mkdir -p %s && rm -rf %s/yitian.old && "
             "( [ -d %s/yitian ] && mv %s/yitian %s/yitian.old || true ) && "
             "tar -xzf /tmp/yitian.tar.gz -C %s && rm -f /tmp/yitian.tar.gz"
        % (REMOTE_DIR, REMOTE_DIR, REMOTE_DIR, REMOTE_DIR, REMOTE_DIR, REMOTE_DIR))

    # ---------------------------------------------------------------- 4 配置 --
    print("\n[4/7] 写配置 %s" % CFG_PATH)
    cfg = remote_config(cli)
    run(cli, "mkdir -p %s/loot && chmod 700 %s" % (CFG_DIR, CFG_DIR))
    payload = json.dumps(cfg, indent=2, ensure_ascii=False)
    sftp = cli.open_sftp()
    with sftp.open(CFG_PATH, "w") as fh:
        fh.write(payload)
    sftp.close()
    # 日志里有历史轮次写下的凭据吗？1.0.2 起启动日志已脱敏；这里再把
    # 日志文件权限收紧到 600，和 UMask=0077 一起兜底。
    run(cli, "chmod 600 %s && (touch /var/log/yitian.log && chmod 600 /var/log/yitian.log) "
             "&& echo config-ok" % CFG_PATH)

    # ---------------------------------------------------------------- 5 服务 --
    print("\n[5/7] 安装 systemd unit")
    sftp = cli.open_sftp()
    with sftp.open(UNIT_PATH, "w") as fh:
        fh.write(build_unit())
    sftp.close()
    run(cli, "chmod 644 %s && systemctl daemon-reload && "
             "systemctl enable %s >/dev/null 2>&1 && echo unit-ok" % (UNIT_PATH, SERVICE))

    # ---------------------------------------------------------------- 6 防火墙 --
    print("\n[6/7] 防火墙放行 %d/%d/%d/%d"
          % (TCP_PORT, HTTP_PORT, API_PORT, SOCKS_PORT))
    # 已有 AITRADER_INPUT 自定义链，先看它是否 DROP，再决定往哪插规则。
    # 注意：本服务端的 INPUT 链在 AITRADER_INPUT 之前逐条 ACCEPT，
    # 而 AITRADER_INPUT 末尾是 DROP，所以规则必须插在 INPUT 链（不能插进自定义链）。
    rc, o, _ = run(cli, "iptables -S 2>/dev/null | head -20", quiet=True)
    print("    " + (o.strip().replace("\n", "\n    ") or "(iptables 不可用)"))
    # 换端口后旧规则会一直留着，等于把废弃端口继续对外暴露。
    # 这里顺手删掉本框架历史上用过的端口，只删精确匹配的 ACCEPT 规则。
    for old in (8443, 8080):
        if old in (TCP_PORT, HTTP_PORT):
            continue
        run(cli, "while iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null; do "
                 "iptables -D INPUT -p tcp --dport %d -j ACCEPT; done" % (old, old),
            quiet=True)
    # SOCKS_PORT 必须一起放行：cli 侧用的是 --socks-bind 0.0.0.0，
    # 服务确实监听了公网，但 iptables 没这条规则的话，外网握手到 SYN
    # 就断，操作员在浏览器里只会看到「代理连接失败」，而服务器上
    # `ss -lntp` 明明显示 LISTEN 0.0.0.0:1080 —— 这种「监听正常但连不上」
    # 是最难自查的一类故障，必须在部署阶段就补齐。
    #
    # API_PORT 单独处理，不给全放行。控制台走 Caddy 反代
    # （https://<YJ_DOMAIN>），反代流量从 docker 网桥进宿主机，源地址是
    # Caddy 容器在网桥上的 IP，不是 127.0.0.1。
    #
    # 这里必须用 /32 精确到那个容器，不能放整个网段。实测该网段上还挂着
    # 另一个项目的容器（quant-web 172.18.0.2），放 /16 等于让它也能连
    # 控制台——同机不同项目的横向暴露，没有任何必要。
    #
    # 代价是容器重建后 IP 会变，规则失配时控制台 502。这个失败是显性的
    # （页面打不开），重新部署一次就自动修好，不会静默泄露。
    for p in (TCP_PORT, HTTP_PORT, SOCKS_PORT):
        run(cli, "iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || "
                 "iptables -I INPUT -p tcp --dport %d -j ACCEPT" % (p, p), quiet=True)

    # 解析 Caddy 容器在反代网桥上的地址。
    # 取的是 .NetworkSettings.Networks 里各网络的 IP，优先 deploy_default；
    # 容器重启后 IP 可能变化，所以每次部署都重新读，不缓存。
    rc, caddy_ip, _ = run(
        cli, "docker inspect deploy-caddy-1 -f "
             "'{{range $k,$v := .NetworkSettings.Networks}}"
             "{{$k}}={{$v.IPAddress}} {{end}}' 2>/dev/null", quiet=True)
    caddy_ip = (caddy_ip or "").strip()
    proxy_src = ""
    for token in caddy_ip.split():
        if "=" in token:
            net, addr = token.split("=", 1)
            if net == "deploy_default" and addr:
                proxy_src = addr
                break
    if not proxy_src:
        # 兜底：取任意一个非空地址
        for token in caddy_ip.split():
            if "=" in token:
                addr = token.split("=", 1)[1]
                if addr:
                    proxy_src = addr
                    break

    if proxy_src:
        src = proxy_src + "/32"
        # 先清掉历史遗留的宽规则（/16），再插 /32。
        # 顺序上先插后删：中间任何时刻至少有一条放行在，不会断服。
        run(cli, "iptables -C AITRADER_INPUT -s %s -p tcp --dport %d -j ACCEPT "
                 "2>/dev/null || iptables -I AITRADER_INPUT 4 -s %s -p tcp "
                 "--dport %d -j ACCEPT" % (src, API_PORT, src, API_PORT), quiet=True)
        run(cli, "while iptables -C AITRADER_INPUT -s 172.18.0.0/16 -p tcp "
                 "--dport %d -j ACCEPT 2>/dev/null; do "
                 "iptables -D AITRADER_INPUT -s 172.18.0.0/16 -p tcp "
                 "--dport %d -j ACCEPT; done" % (API_PORT, API_PORT), quiet=True)
        print("    控制台仅放行 %s（Caddy 容器）" % src)
    else:
        print("    [!] 未解析到 Caddy 容器地址，跳过 %d 的放行配置" % API_PORT)

    # 删掉 INPUT 链里历史上遗留的 5000 全放行
    run(cli, "while iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null; do "
             "iptables -D INPUT -p tcp --dport %d -j ACCEPT; done" % (API_PORT, API_PORT),
        quiet=True)

    run(cli, "command -v iptables-save >/dev/null && (mkdir -p /etc/iptables && "
             "iptables-save > /etc/iptables/rules.v4) || true", quiet=True)

    # 光 iptables-save 只是把规则写进文件，**开机没人去 load 就等于没存**。
    # 这台机器没装 netfilter-persistent（apt 装 iptables-persistent 会在
    # 安装时弹交互式 debconf 提问，非交互 SSH 里直接卡死），所以自己装一个
    # 最小 oneshot unit 调 iptables-restore。幂等：已存在就只 enable 不覆盖。
    restore_unit = (
        "[Unit]\n"
        "Description=Restore iptables rules (yitian)\n"
        "Before=network-pre.target\n"
        "Wants=network-pre.target\n"
        "DefaultDependencies=no\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/sbin/iptables-restore /etc/iptables/rules.v4\n"
        "RemainAfterExit=yes\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    sftp = cli.open_sftp()
    try:
        sftp.stat("/etc/systemd/system/iptables-restore.service")
    except IOError:
        with sftp.open("/etc/systemd/system/iptables-restore.service", "w") as fh:
            fh.write(restore_unit)
        print("    已创建 iptables-restore.service（开机自动恢复规则）")
    sftp.close()
    run(cli, "systemctl daemon-reload && "
             "systemctl enable iptables-restore.service >/dev/null 2>&1 && "
             "echo restore-unit-ok", quiet=True)
    print("    规则已就位（旧端口 %s 已清理）" % ", ".join(
        str(x) for x in (8443, 8080) if x not in (TCP_PORT, HTTP_PORT)))

    # ---------------------------------------------------------------- 7 启动 --
    print("\n[7/7] 重启服务")
    run(cli, "systemctl restart %s" % SERVICE)
    time.sleep(4)
    show_status(cli)

    # ---------------------------------------------------------------- 外网 --
    print("\n===== 公网可达性（从本机直连）=====")
    import socket
    for p in (TCP_PORT, HTTP_PORT):
        s = socket.socket()
        s.settimeout(6)
        try:
            s.connect((HOST, p))
            print("    %s:%d  可连接" % (HOST, p))
        except Exception as exc:
            print("    %s:%d  连不上 (%s)" % (HOST, p, exc))
        finally:
            s.close()
    # 5000 期望是连不上。能连上说明 iptables 放行没生效，
    # 控制台又裸奔在公网上了，必须在这里报出来。
    s = socket.socket()
    s.settimeout(6)
    try:
        s.connect((HOST, API_PORT))
        print("    %s:%d  【异常】仍可连接，公网暴露未关闭" % (HOST, API_PORT))
    except Exception:
        print("    %s:%d  已关闭（符合预期，仅经反代访问）" % (HOST, API_PORT))
    finally:
        s.close()

    print("\n" + "=" * 62)
    print("控制台:")
    print("  https://%s/console" % (os.environ.get("YJ_DOMAIN") or "<你的域名>"))
    # 默认脱敏。部署日志经常被贴进聊天、issue、截图，明文口令一旦出去
    # 就等于永久泄露——而这里的口令能直接登控制台下发命令。
    # 需要完整值时显式加 --show-secrets，或去服务器上读
    # /opt/yitian/server.json 的 api_password / api_token。
    if "--show-secrets" in sys.argv:
        print("  登录密码: %s" % cfg["api_password"])
        print("  API token: %s" % cfg["api_token"])
    else:
        print("  登录密码: %s" % _mask(cfg["api_password"]))
        print("  API token: %s" % _mask(cfg["api_token"]))
        print("  （完整值加 --show-secrets，或读远端 server.json）")
    print("=" * 62)
    cli.close()


def _mask(v):
    """只露首尾各 4 位，够肉眼确认「是不是同一个」，不够拿去登录。"""
    v = v or ""
    if len(v) <= 10:
        return "*" * len(v)
    return v[:4] + "*" * (len(v) - 8) + v[-4:]


if __name__ == "__main__":
    main()
