# -*- coding: utf-8 -*-
"""F7 安全产品进程特征小表（大小写不敏感，按进程名匹配）。"""

PRODUCTS = [
    {"name": "Microsoft Defender", "kind": "av", "vendor": "microsoft",
     "procs": ("msmpeng.exe", "mpdefendercore.exe", "mssense.exe", "windefend")},
    {"name": "360", "kind": "av", "vendor": "qihoo",
     "procs": ("zhudongfangyu.exe", "360tray.exe", "360sd.exe")},
    {"name": "Huorong", "kind": "av", "vendor": "huorong",
     "procs": ("hipstray.exe", "hipsdaemon.exe", "wsctrl.exe")},
    {"name": "Tencent PC Manager", "kind": "av", "vendor": "tencent",
     "procs": ("qqpctray.exe", "qqpcrtp.exe")},
    {"name": "Kaspersky", "kind": "av", "vendor": "kaspersky",
     "procs": ("avp.exe", "avpui.exe")},
    {"name": "CrowdStrike Falcon", "kind": "edr", "vendor": "crowdstrike",
     "procs": ("csfalconservice.exe", "csfalconcontainer.exe")},
    {"name": "SentinelOne", "kind": "edr", "vendor": "sentinelone",
     "procs": ("sentinelagent.exe", "sentinelone.exe")},
    {"name": "Elastic Endpoint", "kind": "edr", "vendor": "elastic",
     "procs": ("elastic-endpoint.exe",)},
    {"name": "Cortex XDR", "kind": "edr", "vendor": "paloalto",
     "procs": ("cortex-xdr-payload.exe", "cyserver.exe")},
    {"name": "ClamAV", "kind": "av", "vendor": "clamav",
     "procs": ("clamonacc.exe", "clamd.exe", "freshclam.exe")},
    {"name": "Wazuh", "kind": "edr", "vendor": "wazuh",
     "procs": ("wazuh-agentd.exe", "wazuh-agent", "wazuh-execd")},
    {"name": "osquery", "kind": "edr", "vendor": "osquery",
     "procs": ("osqueryd.exe", "osqueryd", "osqueryi")},
]


def match_products(process_names, service_names=None):
    names = {str(x).strip().lower() for x in (process_names or []) if str(x).strip()}
    svcs = {str(x).strip().lower() for x in (service_names or []) if str(x).strip()}
    all_names = names | svcs
    out = []
    for p in PRODUCTS:
        hits = [x for x in p["procs"] if x.lower() in all_names]
        if hits:
            out.append({"name": p["name"], "kind": p["kind"], "running": True,
                        "vendor": p["vendor"], "sources": hits})
    return out


def product_slug(name):
    s = str(name or "").lower()
    if "defender" in s or "microsoft" in s:
        return "defender"
    if "crowdstrike" in s or "falcon" in s:
        return "crowdstrike"
    if "sentinelone" in s or "sentinel" in s:
        return "sentinelone"
    if "elastic" in s:
        return "elastic"
    if "cortex" in s or "palo" in s:
        return "cortex"
    if "360" in s or "qihoo" in s:
        return "360"
    if "huorong" in s or "火绒" in s:
        return "huorong"
    if "kaspersky" in s:
        return "kaspersky"
    if "wazuh" in s:
        return "wazuh"
    if "clam" in s:
        return "clamav"
    return "".join(ch if ch.isalnum() else "_" for ch in s)[:24] or "unknown"
