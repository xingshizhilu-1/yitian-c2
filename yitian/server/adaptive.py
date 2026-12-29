# -*- coding: utf-8 -*-
"""环境画像分类、对抗建议与 REGISTER/ACK 接线。"""
import json

from ..common import secprod

_RISK_LABELS = {"low": "低", "medium": "中", "high": "高"}
_PLATFORM_LABELS = {"windows": "Windows", "linux": "Linux",
                    "android": "Android", "unknown": "未知平台"}
_OP_TEXT = {
    "unhook": "用户态脱钩 EDR 钩子，降低 ntdll 调用被拦截的概率",
    "mask": "对敏感模块与内存做隐藏处理，避免枚举暴露载荷",
    "pebmask": "隐藏 PEB 模块链表特征，减少内存扫描命中",
    "syscall": "关键调用改走直接系统调用，绕过用户态钩子",
    "amsi": "对 AMSI 做静音处理，避免脚本文本被扫描",
    "etw": "对 ETW 关键事件源做静音，减少行为遥测",
}


def _bool(v):
    return bool(v) if not isinstance(v, str) else v.strip().lower() in ("1", "true", "yes")


def _num(v):
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _os_tags(env):
    tags = []
    osname = str(env.get("os") or "").lower()
    ver = str(env.get("os_version") or "")
    if "win" in osname:
        tags.append("win11" if ver.startswith("10.0.2") else "win10")
    elif "linux" in osname:
        tags.append("linux")
    elif "android" in osname:
        tags.append("android")
    tags.append("admin" if _bool(env.get("is_admin")) else "non_admin")
    domain = str(env.get("domain") or "")
    host = str(env.get("hostname") or "")
    if (_bool(env.get("is_domain")) or _bool(env.get("domain_joined"))
            or (domain and domain.lower() != host.lower())):
        tags.append("domain")
    return tags


def _product_tags(env, tags):
    products = env.get("security_products") if isinstance(env.get("security_products"), list) else []
    procs = env.get("processes") if isinstance(env.get("processes"), list) else []
    if not products and procs:
        products = secprod.match_products(procs)
    for p in products:
        if not isinstance(p, dict):
            continue
        kind = str(p.get("kind") or "av").lower()
        tag = "%s:%s" % ("edr" if kind == "edr" else "av", secprod.product_slug(p.get("name")))
        if tag not in tags:
            tags.append(tag)


def _sandbox_hits(env):
    sand = 0
    uptime = _num(env.get("uptime_s"))
    if 0 < uptime < 600:
        sand += 1
    disk = _num(env.get("disk_free_mb"))
    if 0 < disk < 40 * 1024:
        sand += 1
    cpus = int(_num(env.get("cpu_count")))
    if 0 < cpus <= 2:
        sand += 1
    mem = _num(env.get("mem_mb"))
    if 0 < mem <= 2048:
        sand += 1
    user = env.get("user") if isinstance(env.get("user"), dict) else {}
    low = (str(env.get("hostname") or "") + " " + str(user.get("name") or "")).lower()
    if any(x in low for x in ("sandbox", "malware", "analysis")):
        sand += 2
    return sand


def classify(env):
    env = env if isinstance(env, dict) else {}
    tags = _os_tags(env)
    _product_tags(env, tags)
    vm = env.get("vm") if isinstance(env.get("vm"), dict) else {}
    if _bool(vm.get("is_vm")):
        tags.append("vm")
    dbg = env.get("debugger") if isinstance(env.get("debugger"), dict) else {}
    if _bool(dbg.get("present")):
        tags.append("debugger")
    if _sandbox_hits(env) >= 2:
        tags.append("sandbox")
    user = env.get("user") if isinstance(env.get("user"), dict) else {}
    idle = user.get("idle_s")
    if idle is not None and 0 <= _num(idle) < 60:
        tags.append("user_active")
    return tags


def _platform_of(lang, env, tags):
    lang = str(lang or "").lower()
    osname = str((env or {}).get("os") or "").lower()
    if "android" in (tags or []) or lang in ("apk", "android", "java") or "android" in osname:
        return "android"
    if "linux" in (tags or []) or lang in ("linux", "py", "python") or "linux" in osname:
        return "linux"
    if lang in ("cs", "csharp", "dotnet") or "win" in osname:
        return "windows"
    return "unknown"


def _risk_for(tags, sandbox, edrs, avs):
    risky_env = "vm" in tags or "debugger" in tags
    if sandbox or risky_env or edrs:
        return "high"
    if avs or "domain" in tags:
        return "medium"
    return "low"


def _risk_score(tags, sandbox, edrs, avs):
    score = 0
    if sandbox:
        score += 55
    if "vm" in tags:
        score += 30
    if "debugger" in tags:
        score += 35
    if edrs:
        score += min(35, 25 + 4 * len(edrs))
    if avs:
        score += min(18, 12 + 2 * len(avs))
    if "domain" in tags:
        score += 5
    if "user_active" in tags:
        score += 4
    if "admin" in tags:
        score += 2
    return max(0, min(100, score))


def _ops_for(edrs, avs, risk, sandbox):
    if sandbox:
        return []
    ops = ["unhook", "mask", "pebmask", "syscall"] if edrs else []
    if avs:
        ops += ["amsi", "etw"]
        if risk == "high" and "unhook" not in ops:
            ops.insert(0, "unhook")
    return ops


def _persist_for(platform, sandbox):
    if sandbox:
        return []
    if platform == "android":
        return ["persist"]
    if platform == "linux":
        return ["cron"]
    return ["run"]


def _notes_for(tags, edrs, avs, sandbox, ops, platform):
    notes = []
    if sandbox:
        notes.append("沙箱特征：只上报，不落地驻留/不执行重型对抗")
    if edrs:
        notes.append("检测到 EDR：优先用户态轻量脱钩/内存隐藏，谨慎操作")
    if avs:
        notes.append("检测到 AV：补 AMSI/ETW 静音，不默认关闭实时保护")
    if "non_admin" in tags:
        notes.append("非管理员：只建议用户级 Run/Startup，不尝试服务/高权限计划任务")
    if "user_active" in tags:
        notes.append("用户活跃：建议降低轮询频率（联动节律 user_gate）")
    if platform == "android":
        notes.append("Android 持久化依赖系统自启动/电池白名单，需人工允许一次")
    if not ops and not sandbox:
        notes.append("无明显安全产品：最轻上线，不做额外对抗")
    return "；".join(notes) if notes else "按建议轻量运行"


def _finding(level, title, detail):
    return {"level": level, "title": title, "detail": detail}


def _product_findings(tags, edrs, avs):
    out = []
    if edrs:
        out.append(_finding("high", "EDR 行为监控", "发现 %d 个 EDR：%s，需用户态降噪并分步验证"
                            % (len(edrs), "、".join(t.split(":", 1)[-1] for t in edrs))))
    else:
        out.append(_finding("info", "EDR", "未发现 EDR 产品"))
    if avs:
        out.append(_finding("medium", "AV 实时防护", "发现 %d 个 AV：%s，AMSI/ETW 可能被监控"
                            % (len(avs), "、".join(t.split(":", 1)[-1] for t in avs))))
    else:
        out.append(_finding("info", "AV", "未发现 AV 产品"))
    return out


def _env_findings(tags, env, platform, sandbox, score):
    out = []
    osname = str(env.get("os") or "?")
    ver = str(env.get("os_version") or "")
    arch = str(env.get("arch") or "?")
    out.append(_finding("info", "操作系统", "%s %s / %s（%s）"
                        % (_PLATFORM_LABELS.get(platform, platform), osname, ver, arch)))
    domain = str(env.get("domain") or "")
    if "domain" in tags:
        out.append(_finding("medium", "域环境", "主机加入域 %s，可能受 GPO/EDR 集中管控" % (domain or "未知")))
    else:
        out.append(_finding("info", "域环境", "非域环境（独立主机）"))
    if "admin" in tags:
        out.append(_finding("info", "权限", "管理员 / root 权限，可做服务级持久化"))
    else:
        out.append(_finding("medium", "权限", "普通用户权限，仅建议用户级持久化"))
    return out


def _threat_findings(tags, env, sandbox, score):
    out = []
    vm = env.get("vm") if isinstance(env.get("vm"), dict) else {}
    if "vm" in tags:
        signs = vm.get("signs") or []
        out.append(_finding("high", "虚拟机特征", "疑似 VM：%s" % ("、".join(map(str, signs)) or "规则命中")))
    else:
        out.append(_finding("info", "虚拟机特征", "未发现虚拟化特征"))
    dbg = env.get("debugger") if isinstance(env.get("debugger"), dict) else {}
    if "debugger" in tags:
        signs = dbg.get("signs") or []
        out.append(_finding("high", "调试器在线", "检测到调试/分析工具：%s"
                            % ("、".join(map(str, signs)) or "规则命中")))
    else:
        out.append(_finding("info", "调试器", "未发现调试器"))
    if sandbox:
        hits = _sandbox_hits(env)
        out.append(_finding("high", "沙箱启发", "命中 %d 项沙箱特征（运行时长/磁盘/CPU/内存/主机名）" % hits))
    else:
        out.append(_finding("info", "沙箱启发", "未命中沙箱特征"))
    user = env.get("user") if isinstance(env.get("user"), dict) else {}
    idle = user.get("idle_s")
    if "user_active" in tags:
        out.append(_finding("low", "用户活跃", "用户空闲 %s 秒，交互频繁，建议降低轮询频率" % idle))
    else:
        out.append(_finding("info", "用户活跃", "用户当前空闲或未上报"))
    return out


def _findings(tags, env, platform, edrs, avs, sandbox, score):
    env = env if isinstance(env, dict) else {}
    items = _env_findings(tags, env, platform, sandbox, score)
    items += _product_findings(tags, edrs, avs)
    items += _threat_findings(tags, env, sandbox, score)
    labels = {"low": "低风险环境", "medium": "中风险环境", "high": "高风险环境"}
    level = "high" if score >= 60 else ("medium" if score >= 25 else "low")
    items.append(_finding(level, "综合判断", "评分 %d/100：%s"
                          % (score, labels["high" if score >= 60 else ("medium" if score >= 25 else "low")])))
    if env.get("_synthetic"):
        items.append(_finding("medium", "数据来源", "仅来自会话元数据，缺少载荷补采；建议下发 profile 命令重新采集"))
    return items


def _rec(level, title, detail):
    return {"level": level, "title": title, "detail": detail}


def _recs_android(tags, edrs, avs, sandbox):
    out = [
        _rec("high", "华为/EMUI 应用启动管理",
             "关闭自动管理，允许自启动、关联启动与后台活动；这些是厂商系统权限，APK 无法静默修改"),
        _rec("medium", "电池优化白名单", "将应用加入电池优化白名单，避免系统休眠时清理 Alarm/JobScheduler"),
        _rec("medium", "通知与截图权限", "授予通知、悬浮窗与截图相关权限，截图/录屏命令依赖用户授权"),
        _rec("low", "文件写入位置", "使用应用专属外部目录，避免直接写 /sdcard 根目录受 scoped storage 限制"),
        _rec("low", "持久化自检", "下发 persist 命令检查 AlarmManager / JobScheduler 是否被系统清理"),
    ]
    if edrs or avs:
        out.append(_rec("high", "移动端安全软件", "检测到安全管家/EDR：降低唤醒频率，避免固定周期扫描特征"))
    return out


def _recs_linux(tags, edrs, avs, sandbox, ops):
    if "non_admin" in tags:
        out = [_rec("medium", "仅用户级持久化", "无 root：cron -> systemd --user -> shellrc 三级，不写系统目录")]
    else:
        out = [_rec("high", "持久化优先级", "优先 cron，其次 systemd --user 与 shellrc，避免服务级痕迹")]
    out.append(_rec("low", "轮询节律", "按节律 user_gate 调整 sleep/jitter，保持轻量"))
    if edrs or avs:
        out.append(_rec("high", "EDR/AV 降噪", "先降噪再操作，避免大文件读写与异常子进程"))
    if ops:
        out.append(_rec("medium", "对抗项", "按 ops_plan 顺序执行：" + " → ".join(ops)))
    return out


def _recs_windows(tags, edrs, avs, sandbox, ops, env):
    out = []
    if ops:
        out.append(_rec("high", "对抗顺序", "按 ops_plan 顺序执行：" + " → ".join(ops)))
        for op in ops:
            if _OP_TEXT.get(op):
                out.append(_rec("medium", op, _OP_TEXT[op]))
    else:
        out.append(_rec("low", "保持轻量", "未发现安全产品：不做额外对抗，减少暴露面"))
    if "non_admin" in tags:
        out.append(_rec("medium", "用户级持久化", "非管理员：只使用 Run/Startup 用户级持久化，不尝试服务/高权限计划任务"))
    if edrs:
        out.append(_rec("high", "分步验证", "EDR 在场：先单点验证再全量，避免触发行为链告警"))
    if avs:
        out.append(_rec("medium", "AMSI/ETW", "补 AMSI/ETW 静音，不直接关闭实时保护以免触发自保"))
    if "user_active" in tags:
        out.append(_rec("low", "用户活跃", "降低轮询频率（联动节律 user_gate），避开交互时段"))
    return out


def _recommendations(tags, platform, edrs, avs, sandbox, ops, env):
    out = []
    if sandbox:
        out.append(_rec("high", "沙箱策略", "仅上报，不落地持久化，不执行重型对抗；缩短驻留并清理痕迹"))
    if "vm" in tags:
        out.append(_rec("high", "虚拟机策略", "避免硬件指纹与持久化痕迹，操作后清理临时文件"))
    if "debugger" in tags:
        out.append(_rec("high", "调试器策略", "避免硬碰硬的反调试探测，缩短驻留窗口"))
    if platform == "android":
        out += _recs_android(tags, edrs, avs, sandbox)
    elif platform == "linux":
        out += _recs_linux(tags, edrs, avs, sandbox, ops)
    elif platform == "windows":
        out += _recs_windows(tags, edrs, avs, sandbox, ops, env)
    else:
        out.append(_rec("medium", "补采环境", "平台未知：先下发 profile 重新采集环境画像"))
    if "user_active" in tags and platform != "windows":
        out.append(_rec("low", "用户活跃", "降低轮询频率（联动节律 user_gate），避开交互时段"))
    if (env or {}).get("_synthetic"):
        out.append(_rec("medium", "低置信度", "环境来自会话元数据兜底；下发 profile 命令可获取更准确的端口/进程/安全产品信息"))
    return out


def advise(tags, lang="cs", env=None):
    tags = set(tags or [])
    env = env if isinstance(env, dict) else {}
    edrs = [t for t in tags if t.startswith("edr:")]
    avs = [t for t in tags if t.startswith("av:")]
    sandbox = "sandbox" in tags
    platform = _platform_of(lang, env, tags)
    risk = _risk_for(tags, sandbox, edrs, avs)
    score = _risk_score(tags, sandbox, edrs, avs)
    ops = _ops_for(edrs, avs, risk, sandbox) if platform == "windows" else []
    persist = _persist_for(platform, sandbox)
    summary = _notes_for(tags, edrs, avs, sandbox, ops, platform)
    return {
        "risk": risk,
        "risk_label": _RISK_LABELS.get(risk, "低"),
        "score": score,
        "platform": platform,
        "confidence": "low" if env.get("_synthetic") else "high",
        "summary": summary,
        "findings": _findings(tags, env, platform, edrs, avs, sandbox, score),
        "recommendations": _recommendations(tags, platform, edrs, avs, sandbox, ops, env),
        "ops_plan": ops,
        "persistence": persist,
        "notes": summary,
    }


def apply_register(sess, body):
    env = body.get("env") if isinstance(body, dict) else None
    if not isinstance(env, dict):
        raw = body.get("env_json") if isinstance(body, dict) else None
        if raw:
            try:
                env = json.loads(raw)
            except Exception:
                env = None
    if not isinstance(env, dict):
        return False
    meta = dict(sess.meta or {})
    tags = classify(env)
    lang = str(env.get("lang") or ("cs" if "win" in str(env.get("os", "")).lower() else "linux")).lower()
    meta["env"] = env
    meta["tags"] = tags
    meta["advice"] = advise(tags, lang, env)
    sess.meta = meta
    return True


def profile_for(sess):
    """按当前会话实时生成画像与建议；老载荷缺 env 时用会话字段兜底。"""
    meta = sess.meta or {}
    env = meta.get("env") if isinstance(meta.get("env"), dict) else None
    if not env:
        lang_meta = str(meta.get("lang") or meta.get("track") or "").lower()
        env = {"os": getattr(sess, "os", "") or "", "os_version": "",
               "arch": getattr(sess, "arch", "") or "",
               "hostname": getattr(sess, "hostname", "") or "",
               "user": {"name": getattr(sess, "username", "") or ""},
               "is_admin": False, "lang": lang_meta, "_synthetic": True}
    tags = classify(env)
    lang = str(env.get("lang") or meta.get("lang") or "").lower()
    advice = advise(tags, lang, env)
    return {"env": env, "tags": tags, "advice": advice,
            "platform": advice.get("platform"),
            "profile_source": "session_meta" if env.get("_synthetic") else "payload"}


def augment_register_ack(sess, ack):
    try:
        if "adaptive" not in sess.caps():
            return
        advice = (sess.meta or {}).get("advice") or {}
        if isinstance(advice, dict) and isinstance(advice.get("ops_plan"), list):
            ack["ops_plan"] = list(advice["ops_plan"])
            ack["persist_plan"] = list(advice.get("persistence") or [])
    except Exception:
        pass
