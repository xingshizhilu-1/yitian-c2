# -*- coding: utf-8 -*-
"""稳定错误码（P1-5 / 补齐 P0-5 顺延项）。

API 错误响应保持原字段 `{"error": "..."}` 不变（旧前端/脚本继续可用），
新增 `error_code`（稳定机器可读）与 `trace_id`（串起访问日志 / 审计日志 /
500 异常日志）。错误码由 HTTP 状态 + 错误文案类别推导，避免改动 80 多处
路由里的 `h._send(...)` 调用点。
"""


class ErrorCode(object):
    AUTH_REQUIRED = "ERR_AUTH_REQUIRED"
    AUTH_INVALID = "ERR_AUTH_INVALID"
    AUTH_LOCKED = "ERR_AUTH_LOCKED"
    FORBIDDEN = "ERR_FORBIDDEN"
    NOT_FOUND = "ERR_NOT_FOUND"
    PATH_FORBIDDEN = "ERR_PATH_FORBIDDEN"
    BAD_REQUEST = "ERR_BAD_REQUEST"
    BODY_INVALID = "ERR_BODY_INVALID"
    BODY_TOO_LARGE = "ERR_BODY_TOO_LARGE"
    METHOD_NOT_ALLOWED = "ERR_METHOD_NOT_ALLOWED"
    RATE_LIMITED = "ERR_RATE_LIMITED"
    CONFLICT = "ERR_CONFLICT"
    INTERNAL = "ERR_INTERNAL"
    UNKNOWN = "ERR_UNKNOWN"


def classify_error(status, message=""):
    """按 HTTP 状态码与错误文案归类到稳定错误码。"""
    msg = str(message or "")
    try:
        status = int(status)
    except Exception:
        status = 500
    if status == 401:
        if ("认证失败" in msg) or ("口令" in msg) or ("密码" in msg):
            return ErrorCode.AUTH_INVALID
        return ErrorCode.AUTH_REQUIRED
    if status == 429:
        if ("失败次数" in msg) or ("登录" in msg):
            return ErrorCode.AUTH_LOCKED
        return ErrorCode.RATE_LIMITED
    if status == 403:
        return ErrorCode.FORBIDDEN
    if status == 404:
        if ("非法路径" in msg) or ("穿越" in msg) or ("越界" in msg):
            return ErrorCode.PATH_FORBIDDEN
        return ErrorCode.NOT_FOUND
    if status == 405:
        return ErrorCode.METHOD_NOT_ALLOWED
    if status == 413:
        return ErrorCode.BODY_TOO_LARGE
    if status == 409:
        return ErrorCode.CONFLICT
    if status == 400:
        if any(k in msg for k in ("JSON", "请求体", "Content-Length", "data_b64", "长度")):
            return ErrorCode.BODY_INVALID
        return ErrorCode.BAD_REQUEST
    if status == 416:
        return ErrorCode.BAD_REQUEST
    if status >= 500:
        return ErrorCode.INTERNAL
    return ErrorCode.UNKNOWN
