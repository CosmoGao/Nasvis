"""统一退出码。异常消息只能包含可公开的诊断。"""

from enum import IntEnum


class Exit(IntEnum):
    OK = 0
    SERVICE = 1
    CONFIG = 2
    PERMISSION = 3
    SAFETY = 4
    NETWORK = 5
    CONFLICT = 6
    INTERRUPTED = 130


class Failure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def remote_failure(status, detail):
    """只提取可识别的错误语义，不回显可能包含凭据的远端正文。"""
    text = str(detail).lower()
    if "risk_circuit_open" in text:
        return Failure(Exit.CONFLICT, "risk_circuit_open，等待冷却后再检查")
    if "upstream_auth_expired" in text:
        return Failure(Exit.CONFLICT, "upstream_auth_expired，请在服务端续期")
    if status in (409, 429) or "conflict" in text:
        return Failure(Exit.CONFLICT, "限流或状态冲突，请稍后重新核实")
    if status in (401, 403, -32001, -32003) or any(
        tag in text for tag in ("insufficient_scope", "admin_session_required")
    ):
        return Failure(Exit.PERMISSION, "认证失败或权限不足，请核对授权范围")
    if not isinstance(status, int):
        return Failure(Exit.SERVICE, "上游返回未知错误")
    return Failure(Exit.SERVICE, f"上游请求失败，状态码 {status}")
