# -*- coding: utf-8 -*-
"""结构化日志（JSON Lines）+ 独立审计日志 + 全局脱敏（P1-5）。

设计要点
    * 启动期的 `print("[*] ...")` 保持原样（部署验收依赖 `加密后端` 等关键词）；
      结构化日志是额外的运行期通道，不是替换。
    * `logs/server.jsonl`：所有 `yitian.*` logger 的 JSON Lines（访问日志、
      连接拒绝告警、内部错误），5MB×3 轮转，权限 600。
    * `logs/audit.log`：管理面审计（登录、任务、构建、文件传输、配置变更），
      字段固定：ts/actor/source_ip/action/target/result/trace_id/detail。
    * 全局脱敏：敏感键值模式 + 注册的字面量密钥（API token / 密码 / SOCKS
      密码），在 Formatter 输出前统一 mask；不依赖各处手写脱敏。
    * 未调用 `configure_logging(cfg)` 时（单元测试直接构造 TeamServer），
      logger 带 NullHandler 不落盘、audit 为 no-op，不污染测试环境。
    * `YJ_LOG_STDOUT=1` 或配置 `log_stdout=true` 时同时把 JSON 打到 stdout
      （容器 / SIEM 采集用）。`log_dir` 可改日志目录，默认在数据目录下 `logs/`。
"""
import json
import logging
import logging.handlers
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone

_SECRETS: set = set()
_SECRETS_LOCK = threading.Lock()
_CONFIGURED = False
_LOG_DIR = ""

_STD_ATTRS = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys()) | {
    "message", "asctime", "taskName",
}
# 未初始化前用 NullHandler 兜底：单元测试里偶然触发的 warning 不打到 stderr。
logging.getLogger("yitian").addHandler(logging.NullHandler())

# 键值形态的敏感字段：token / password / secret / authorization / cookie ...
_KV_RE = re.compile(
    r'(?i)("?(?:api_token|api_password|access_token|refresh_token|_socks_pass|'
    r'authorization|cookie|password|passwd|secret|token|pwd)"?\s*[:=]\s*"?)([^"\'\s,;&}]+)')
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_GH_RE = re.compile(r"gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")
_PRIVKEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def register_secret(value):
    """登记一个字面量密钥（如 API token / 密码），之后所有日志输出都会将其替换为 ***。"""
    if isinstance(value, str):
        v = value.strip()
        if len(v) >= 6:
            with _SECRETS_LOCK:
                _SECRETS.add(v)


def clear_secrets():
    with _SECRETS_LOCK:
        _SECRETS.clear()


def mask_text(text):
    """对任意日志文本做脱敏（保留结构，仅替换敏感值）。"""
    if not isinstance(text, str):
        text = str(text)
    for sec in sorted(_SECRETS, key=len, reverse=True):
        if sec and sec in text:
            text = text.replace(sec, "***")
    text = _BEARER_RE.sub("Bearer ***", text)
    text = _KV_RE.sub(lambda m: m.group(1) + "***", text)
    text = _GH_RE.sub("***", text)
    text = _PRIVKEY_RE.sub("***PRIVATE KEY BLOCK REDACTED***", text)
    return text


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _JsonFormatter(logging.Formatter):
    """统一 JSON 行格式：运行日志与审计日志共用，输出前一律过 mask_text。"""

    def format(self, record):
        audit = getattr(record, "audit", None)
        if isinstance(audit, dict):
            rec = {"ts": _utc_now(), "level": record.levelname, "event_type": "audit"}
            rec.update(audit)
            rec.setdefault("trace_id", "")
            rec.setdefault("message", rec.get("action", "audit"))
        else:
            extras = {}
            for k, v in record.__dict__.items():
                if k in _STD_ATTRS or k.startswith("_"):
                    continue
                if isinstance(v, (str, int, float, bool, type(None), list, dict)):
                    extras[k] = v
            rec = {
                "ts": _utc_now(),
                "level": record.levelname,
                "logger": record.name,
                "event_type": extras.pop("event_type", "log"),
                "message": record.getMessage(),
                "trace_id": extras.pop("trace_id", ""),
                "session_id": extras.pop("session_id", ""),
                "duration_ms": extras.pop("duration_ms", None),
            }
            rec.update(extras)
        line = json.dumps(rec, ensure_ascii=False, default=str)
        return mask_text(line)


class _SecureRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """轮转文件权限收紧到 600（新建/轮转后的新文件都生效）。"""

    def _open(self):
        fh = logging.handlers.RotatingFileHandler._open(self)
        try:
            os.chmod(self.baseFilename, 0o600)
        except OSError:
            pass
        return fh


def log_dir_of(cfg):
    d = (cfg.get("log_dir") if hasattr(cfg, "get") else "") or ""
    if not d:
        base = os.path.dirname(os.path.abspath(getattr(cfg, "path", "") or "."))
        d = os.path.join(base, "logs")
    return d


def _make_file_handler(path, level=logging.INFO):
    h = _SecureRotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=3,
                                   encoding="utf-8")
    h.setFormatter(_JsonFormatter())
    h.setLevel(level)
    return h


def _reset_handler(logger):
    for h in list(logger.handlers):
        logger.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass


def configure_logging(cfg, secrets_list=None):
    """初始化结构化日志与审计日志；幂等，可重复调用（旧 handler 先关闭）。"""
    global _CONFIGURED, _LOG_DIR
    log_dir = log_dir_of(cfg)
    os.makedirs(log_dir, exist_ok=True)
    try:
        os.chmod(log_dir, 0o700)
    except OSError:
        pass
    _LOG_DIR = log_dir

    root_logger = logging.getLogger("yitian")
    audit_logger = logging.getLogger("yitian.audit")
    _reset_handler(root_logger)
    _reset_handler(audit_logger)
    root_logger.setLevel(logging.INFO)
    root_logger.propagate = False
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False

    root_logger.addHandler(_make_file_handler(os.path.join(log_dir, "server.jsonl")))
    audit_logger.addHandler(_make_file_handler(os.path.join(log_dir, "audit.log")))

    stdout_on = str(os.environ.get("YJ_LOG_STDOUT") or "").strip().lower() in ("1", "true", "yes")
    if stdout_on or (hasattr(cfg, "get") and cfg.get("log_stdout")):
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(_JsonFormatter())
        sh.setLevel(logging.INFO)
        root_logger.addHandler(sh)
        audit_logger.addHandler(sh)

    for s in (secrets_list or []):
        register_secret(s)
    _CONFIGURED = True
    return log_dir


def is_configured():
    return _CONFIGURED


def get_logger(name="yitian"):
    return logging.getLogger(name if name.startswith("yitian") else "yitian." + name)


def new_trace_id():
    return secrets.token_hex(8)


def audit(action, actor="", source_ip="", target="", result="SUCCESS",
          detail=None, trace_id=""):
    """写一条管理面审计记录（未初始化日志系统时为 no-op）。"""
    lg = logging.getLogger("yitian.audit")
    if not lg.handlers:
        return
    lg.info("audit", extra={"audit": {
        "ts": _utc_now(),
        "actor": str(actor or "")[:80],
        "source_ip": str(source_ip or ""),
        "action": str(action or ""),
        "target": str(target or "")[:240],
        "result": str(result or ""),
        "trace_id": str(trace_id or ""),
        "detail": detail if isinstance(detail, dict) else {},
        "message": str(action or "audit"),
    }})


def main():  # pragma: no cover - 手工冒烟：python -m yitian.server.logs
    class _C(object):
        path = os.path.join(os.environ.get("TEMP", "/tmp"), "yj_logs_demo", "server.json")
        def get(self, k, d=None):
            return None
    d = configure_logging(_C(), ["SUPER_SECRET_TOKEN_123"])
    get_logger("yitian.demo").info("demo token=SUPER_SECRET_TOKEN_123 password=hunter2",
                                   extra={"event_type": "demo", "trace_id": "t1"})
    audit("demo.action", actor="operator", source_ip="127.0.0.1", target="x",
          result="SUCCESS", detail={"k": "v"}, trace_id="t1")
    print("wrote", d)


if __name__ == "__main__":  # pragma: no cover
    main()
