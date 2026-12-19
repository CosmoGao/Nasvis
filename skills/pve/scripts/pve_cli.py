#!/usr/bin/env python3
# AUTO-GENERATED — DO NOT EDIT DIRECTLY
# Source SHA-256: 0986afe1f451f5372c2b53b106bfa5091bb291c2908b6a36cec0e2d76845b0e1
from __future__ import annotations

# ---- errors.py ----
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

# ---- redact.py ----
"""所有对外输出共用同一脱敏器。"""

import json
import re
from urllib.parse import quote, quote_plus

MASK = "[REDACTED]"
SENSITIVE = re.compile(
    r"(?i)(?:(?:^|[-_])key$|api[-_]?key|private[-_]?key|access[-_]?key|password|passwd|pwd|"
    r"authorization|credential|secret|token|cookie|session[-_]?id|^env(?:ironment)?$)"
)
# 分号分隔同一头里的多对值。先遮蔽到行尾，避免通用规则只匹配第一段。
COOKIE_HEADER = re.compile(r"""(?i)(?<![\w-])[\w-]*cookie["']?[ \t]*[:=][^\r\n]*""")
AUTH_VALUE = re.compile(
    r"""(?ix)
    \b(?:bearer|basic)\s+[^\s"',}]+ | \bpveapitoken\s*=\s*[^\s"',}]+ |
    \bdk_live_[\w.-]+ | \beyJ[\w-]+\.[\w-]+\.[\w-]+ |
    https?://[^/\s]+@ |
    (?<![\w-])[\w-]*(?:api[-_]?key|password|passwd|pwd|authorization|secret|token|cookie|session[-_]?id|(?:[-_]|\b)key)
    ["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\n,;&}]+)
    """
)


class Redactor:
    def __init__(self):
        self.values = set()

    def register(self, value):
        if value:
            self.values.update((value, quote(value, safe=""), quote_plus(value)))

    def text(self, value):
        for secret in sorted(self.values, key=len, reverse=True):
            value = value.replace(secret, MASK)
        value = COOKIE_HEADER.sub(MASK, value)
        return AUTH_VALUE.sub(MASK, value)

    def clean(self, value):
        if isinstance(value, dict):
            return {
                self.text(key): MASK if SENSITIVE.search(key) else self.clean(v) for key, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.clean(v) for v in value]
        if isinstance(value, str):
            # MCP 的 text 内容常常又是一层 JSON。
            if value.lstrip().startswith(("{", "[")):
                try:
                    decoded = json.loads(value)
                except ValueError:
                    pass
                else:
                    return json.dumps(self.clean(decoded), ensure_ascii=False)
            return self.text(value)
        return value

# ---- config.py ----
"""受保护的配置链。只从显式白名单读取，不污染进程环境。"""

import math
import os
import re
import shlex
import stat
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit



@dataclass(frozen=True)
class ConfigSpec:
    service: str
    prefix: str
    auth: str = "API_KEY"
    aliases: dict = field(default_factory=dict)
    options: tuple = ()
    split_token: bool = False

    def names(self, profile):
        base = self.prefix + "_"
        marker = profile.upper() + "_" if profile else ""
        fields = ("URL", self.auth, "TLS_VERIFY", "CA_CERT") + self.options
        if self.split_token:
            fields += ("TOKEN_ID", "TOKEN_SECRET")
        names = {}
        for key in fields:
            canonical = base + marker + key
            # 别名仅用于默认站点，避免把兼容前缀误认为同名 profile。
            aliases = self.aliases.get(key, ()) if not profile else ()
            if profile and any(canonical in group for group in self.aliases.values()):
                raise Failure(Exit.CONFIG, "profile 与默认站点别名冲突")
            names[key] = (canonical, *aliases)
        names.update(timeout=("NASVIS_TIMEOUT",), ca=("NASVIS_CA_CERT",))
        return names


@dataclass
class Config:
    url: str
    key: str = field(repr=False)
    sources: dict
    options: dict
    verify: bool
    ca: str
    timeout: float


def config_dir(env, platform):
    if env.get("NASVIS_CONFIG_DIR"):
        directory = Path(env["NASVIS_CONFIG_DIR"])
        if not directory.is_absolute():
            raise Failure(Exit.CONFIG, "配置目录须使用绝对路径")
        return directory
    if platform == "nt":
        if env.get("APPDATA"):
            return Path(env["APPDATA"]) / "nasvis"
        if env.get("USERPROFILE"):
            return Path(env["USERPROFILE"]) / ".config" / "nasvis"
    return Path.home() / ".config" / "nasvis"


def read_env(path, allowed, warn, required=False):
    try:
        if path.is_symlink():
            raise Failure(Exit.CONFIG, "配置文件不允许符号链接")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with open(path, encoding="utf-8-sig", opener=lambda p, _: os.open(p, flags)) as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode):
                raise Failure(Exit.CONFIG, "配置必须是普通文件")
            if os.name == "nt":
                warn("Windows 请检查配置文件 ACL，仅允许当前用户访问")
            elif meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600:
                raise Failure(Exit.CONFIG, "请检查配置文件属主并执行 chmod 600")
            values = {}
            for line in stream:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                key, sep, raw = re.sub(r"^export\s+", "", line).partition("=")
                key = key.strip()
                if not sep or not re.fullmatch(r"[A-Za-z_]\w*", key):
                    raise ValueError
                if key not in allowed:
                    continue
                if "$(" in raw or chr(96) in raw or "\0" in raw or key in values:
                    raise ValueError
                lexer = shlex.shlex(raw, posix=True)
                lexer.whitespace_split = True
                lexer.escape = ""
                parts = list(lexer)
                if len(parts) > 1:
                    raise ValueError
                values[key] = parts[0] if parts else ""
            return values
    except FileNotFoundError:
        if not required:
            return {}
    except (OSError, ValueError):
        pass
    raise Failure(Exit.CONFIG, "无法安全读取配置，请检查文件及 KEY=VALUE 语法")


def service_url(value):
    try:
        parts = urlsplit(value)
        if (
            parts.scheme in ("http", "https")
            and parts.hostname
            and not parts.username
            and not any(c in value for c in "@?#\\")
            and not re.search(r"[\s\x00-\x1f]", value)
            and parts.port != 0
        ):
            return value.rstrip("/")
    except ValueError:
        pass
    raise Failure(Exit.CONFIG, "请配置有效的服务 URL，不含凭据、参数或片段")


def site_values(layers, spec):
    """先确定地址，再检查凭据归属。只对同一站点按字段取优先值。"""
    addresses = {label: service_url(layer["URL"]) for label, layer in layers if "URL" in layer}
    owner = next(iter(addresses), None)
    url = addresses.get(owner)
    defaults = {value for label, value in addresses.items() if label != "env-file"}
    unbound = url is not None and defaults != {url}
    values, sources = {}, {}
    for label, layer in layers:
        address = addresses.get(label)
        if spec.auth in layer and spec.auth not in values:
            # 无地址的高优先级凭据可覆盖唯一的默认站点，但不能被显式文件重定向。
            if address is None and ("URL" in values or unbound):
                raise Failure(Exit.CONFIG, "无法确定凭据归属，请在同一来源指定地址和凭据")
            if address is not None and address != url:
                raise Failure(Exit.CONFIG, "地址与凭据来源不匹配，请同时指定同站点凭据")
        # 不继承其他站点的 TLS、CA 或端点选项。多地址时也不能猜测无地址层的归属。
        if address is not None and address != url:
            continue
        for key, value in layer.items():
            if address is None and (unbound or "URL" in values) and key not in ("timeout", "ca"):
                continue
            if key not in values:
                values[key], sources[key] = value, label
    return values, sources


def load_config(spec, args, redactor, warn):
    profile = args.profile
    if profile is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_]{0,63}", profile):
        raise Failure(Exit.CONFIG, "profile 只能使用字母、数字和下划线")
    names = spec.names(profile)
    allowed = {name for group in names.values() for name in group}
    directory = config_dir(os.environ, os.name)
    layers = []

    def collect(label, data, mapping):
        layer = {}
        if len({service_url(data[k]) for k in mapping["URL"] if k in data}) > 1:
            raise Failure(Exit.CONFIG, "同一来源存在多个站点地址，请检查服务别名")
        for key, candidates in mapping.items():
            for name in candidates:
                if name in data:
                    layer[key] = data[name]
                    break
        if spec.split_token and spec.auth not in layer and {"TOKEN_ID", "TOKEN_SECRET"} & layer.keys():
            if not layer.get("TOKEN_ID") or not layer.get("TOKEN_SECRET"):
                raise Failure(Exit.CONFIG, "需在同一来源配置完整的 Token 组合")
            layer[spec.auth] = layer["TOKEN_ID"] + "=" + layer["TOKEN_SECRET"]
        if spec.auth in layer:
            redactor.register(layer[spec.auth])
            if spec.split_token:
                redactor.register(layer[spec.auth].partition("=")[2])
        layers.append((label, layer))

    environment = names.copy()
    if args.key_env is not None:
        if args.key_env not in names[spec.auth] or not os.environ.get(args.key_env):
            raise Failure(Exit.CONFIG, "请指定本服务和站点已设置的密钥环境变量名")
        environment[spec.auth] = (args.key_env,)
    collect("environment", os.environ, environment)
    if args.env_file is not None:
        collect("env-file", read_env(Path(args.env_file), allowed, warn, True), names)
    if profile:
        dedicated = spec.names(None)
        path = directory / f"{spec.service}.{profile}.env"
        keys = {name for group in dedicated.values() for name in group}
        collect("profile", read_env(path, keys, warn), dedicated)
    for label, filename in (("service", spec.service + ".env"), ("global", "env")):
        collect(label, read_env(directory / filename, allowed, warn), names)

    values, sources = site_values(layers, spec)
    if args.key_env is not None:
        sources[spec.auth] = "key-env"
    key = values.get(spec.auth)
    if not key or re.search(r"[\r\n\x00]", key):
        raise Failure(Exit.CONFIG, "缺少有效凭据，请检查所选站点的 " + names[spec.auth][0])
    if args.url is None:
        url = service_url(values.get("URL", ""))
    else:
        url = service_url(args.url)
        if ("URL" in values and url != service_url(values["URL"])) or (
            "URL" not in values and (profile or sources[spec.auth] not in ("environment", "key-env"))
        ):
            raise Failure(Exit.CONFIG, "禁止将已有凭据发送到其他站点，请单独配置 profile")
        sources["URL"] = "cli"
    try:
        timeout = float(args.timeout if args.timeout is not None else values.get("timeout", 15))
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError
    except ValueError:
        raise Failure(Exit.CONFIG, "超时须为正数") from None
    tls = values.get("TLS_VERIFY", "true").lower()
    if tls not in ("true", "false", "1", "0"):
        raise Failure(Exit.CONFIG, "TLS_VERIFY 需使用布尔值")
    verify = not args.insecure and tls in ("true", "1")
    if not verify:
        warn("已显式关闭 TLS 校验，请优先使用 --ca-cert")
    ca = args.ca_cert or values.get("CA_CERT") or values.get("ca")
    options = {k: values[k] for k in spec.options if k in values}
    sources["auth"] = sources.pop(spec.auth)
    return Config(url, key, sources, options, verify, ca, timeout)

# ---- http_client.py ----
"""标准库 HTTP 客户端。仅在明确的只读路径重试。"""

import json
import random
import ssl
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener



class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def retry_delay(header, attempt):
    if header:
        try:
            if header.strip().isdigit():
                return min(30, int(header))
            date = parsedate_to_datetime(header)
            return min(30, max(0, (date - datetime.now(timezone.utc)).total_seconds()))
        except (ValueError, TypeError, OverflowError):
            pass
    return random.uniform(0, min(20, 1.5 * 2**attempt))


def decode_json(response, *, object_pairs_hook=None):
    content = response.read()
    return json.loads(content, object_pairs_hook=object_pairs_hook) if content else None


class HttpClient:
    def __init__(self, config, headers, warn):
        self.config = config
        self.headers = headers
        self.warn = warn
        try:
            context = ssl.create_default_context(cafile=config.ca)
        except (OSError, ValueError):
            raise Failure(Exit.CONFIG, "无法加载 CA 证书") from None
        if not config.verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def request(self, method, path, data=None, *, headers=None, decode=decode_json, readonly=False, rpc=None):
        if not path.startswith("/") or path.startswith("//") or "\\" in path:
            raise Failure(Exit.SAFETY, "只允许本站相对路径")
        request = Request(
            self.config.url + path, data=data, method=method, headers={**self.headers, **(headers or {})}
        )
        safe = readonly and (method == "GET" or (method == "POST" and rpc in ("initialize", "tools/list")))
        transient = limited = 0
        while True:
            retry_after = None
            try:
                with self.opener.open(request, timeout=self.config.timeout) as response:
                    return decode(response)
            except HTTPError as exc:
                with exc:
                    status = exc.code
                    retry_after = exc.headers.get("Retry-After")
                    try:
                        detail = exc.read().decode("utf-8", errors="replace")
                    except (OSError, HTTPException):
                        raise Failure(Exit.NETWORK, "错误响应中断") from None
                failure = remote_failure(status, detail)
                if "risk_circuit_open" in detail.lower() or "upstream_auth_expired" in detail.lower():
                    raise failure from None
            except (OSError, HTTPException) as exc:
                if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
                    raise Failure(Exit.NETWORK, "TLS 证书校验失败，请检查 CA") from None
                status = None
                failure = Failure(Exit.NETWORK, "网络异常，请检查 DNS、代理、TLS 与超时")
            except ValueError:
                raise Failure(Exit.SERVICE, "响应格式错误") from None
            if safe and status == 429 and limited < 4:
                attempt = limited
                limited += 1
            elif safe and status in (None, 502, 503, 504) and transient < 2:
                attempt = transient
                transient += 1
            else:
                raise failure
            delay = retry_delay(retry_after, attempt)
            self.warn(f"只读请求暂时失败，{delay:.2f} 秒后重试")
            time.sleep(delay)

# ---- guards.py ----
"""先由本地白名单分级，核验操作参数和确认目标后才能接触网络。"""

from dataclasses import dataclass, field



@dataclass(frozen=True)
class Operation:
    level: str
    schema: dict = field(default_factory=dict)
    target: tuple = ()
    impact: str = ""


def reject_secrets(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if SENSITIVE.search(key):
                raise Failure(Exit.SAFETY, "禁止通过操作参数传入凭据")
            reject_secrets(item)
    elif isinstance(value, list):
        for item in value:
            reject_secrets(item)
    elif isinstance(value, str) and AUTH_VALUE.search(value):
        raise Failure(Exit.SAFETY, "禁止通过操作参数传入凭据")


def authorize(name, operation, arguments, options, bridge=False):
    if not operation or operation.level not in ("L0", "L1", "L2"):
        raise Failure(Exit.SAFETY, "未知或禁用的操作，请联系管理员")
    if not isinstance(arguments, dict):
        raise Failure(Exit.CONFIG, "操作参数必须是 JSON 对象")
    reject_secrets(arguments)
    required = operation.schema.get("required", ())
    if any(k not in arguments for k in required):
        raise Failure(Exit.CONFIG, "缺少必要参数，请查看 describe")
    properties = operation.schema.get("properties", {})
    if operation.schema.get("additionalProperties") is False and arguments.keys() - properties.keys():
        raise Failure(Exit.CONFIG, "存在未声明的参数")
    types = {
        "string": (str,),
        "integer": (int,),
        "boolean": (bool,),
        "number": (int, float),
        "object": (dict,),
        "array": (list,),
        "null": (type(None),),
    }
    for key in arguments.keys() & properties.keys():
        rule = properties[key]
        expected = rule.get("type")
        if isinstance(expected, str) and expected in types and type(arguments[key]) not in types[expected]:
            raise Failure(Exit.CONFIG, "参数类型不符合操作声明")
        if "enum" in rule and arguments[key] not in rule["enum"]:
            raise Failure(Exit.CONFIG, "参数不在允许的枚举中")
    parts = []
    for key in operation.target:
        value = arguments.get(key)
        if type(value) not in (str, int) or not str(value).strip() or "/" in str(value):
            raise Failure(Exit.CONFIG, "必须指定唯一明确的目标")
        parts.append(str(value))
    target = "/".join(parts)
    if operation.level == "L2":
        if not target:
            raise Failure(Exit.SAFETY, "未声明确认目标，禁止执行")
        if not options.dry_run and (bridge or options.confirm != target):
            raise Failure(
                Exit.SAFETY,
                f"{name} 影响 {target}，{operation.impact}。"
                "请先预览并二次确认，通过 CLI 指定匹配的 --confirm",
            )
    return {
        "dry_run": options.dry_run,
        "operation": name,
        "level": operation.level,
        "target": target,
        "impact": operation.impact,
        "arguments": arguments,
    }

# ---- mcp_client.py ----
"""Streamable HTTP 会话和 JSON-RPC 帧。"""

import json
from itertools import chain



def mcp_object(pairs):
    """每层对象都在同名字段覆盖前停止，不回显上游字段或值。"""
    result = {}
    for key, value in pairs:
        if key in result:
            raise Failure(Exit.SAFETY, "MCP 响应含重复字段，已停止，请核实上游结果")
        result[key] = value
    return result


def sse_result(response, request_id):
    data = []
    # 流末可能没有空行，最后一个事件也须核对响应身份。
    for raw in chain(response, (b"\n",)):
        line = raw.decode("utf-8").rstrip("\r\n")
        if line.startswith("data:") and line[5:].strip():
            data.append(line[5:].lstrip(" "))
        elif not line and data:
            message = json.loads("\n".join(data), object_pairs_hook=mcp_object)
            if isinstance(message, dict) and message.get("id") == request_id and "method" not in message:
                return message
            data.clear()
    raise Failure(Exit.SERVICE, "未收到对应的 SSE 响应")


class McpClient:
    def __init__(self, http, path, redactor):
        self.http = http
        self.path = path
        self.redactor = redactor
        self._initialized = False
        self.session_id = None
        self.version = "2025-06-18"
        self.counter = 0
        self.server = {}

    def headers(self):
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self._initialized:
            headers["MCP-Protocol-Version"] = self.version
        return headers

    def _post(self, method, params, notify=False):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.counter += 1
            message["id"] = self.counter

        def decode(response):
            if method == "initialize":
                self.session_id = response.headers.get("Mcp-Session-Id")
                self.redactor.register(self.session_id)
            if notify:
                return None
            if response.headers.get_content_type() == "text/event-stream":
                return sse_result(response, message["id"])
            return decode_json(response, object_pairs_hook=mcp_object)

        response = self.http.request(
            "POST",
            self.path,
            json.dumps(message).encode("utf-8"),
            headers=self.headers(),
            readonly=method in ("initialize", "tools/list"),
            rpc=method,
            decode=decode,
        )
        if notify:
            return None
        if (
            not isinstance(response, dict)
            or response.get("jsonrpc") != "2.0"
            or response.get("id") != message["id"]
        ):
            raise Failure(Exit.SERVICE, "JSON-RPC 响应无效")
        if "error" in response:
            error = response["error"]
            raise remote_failure(error.get("code"), error)
        result = response.get("result")
        if not isinstance(result, dict):
            raise Failure(Exit.SERVICE, "缺少 MCP 结果")
        if result.get("isError"):
            raise remote_failure(1, result)
        return response

    def initialize(self):
        if not self._initialized:
            result = self._post(
                "initialize",
                {
                    "protocolVersion": self.version,
                    "capabilities": {},
                    "clientInfo": {"name": "nasvis", "version": "0.1.0"},
                },
            )["result"]
            if not isinstance(result.get("protocolVersion"), str):
                raise Failure(Exit.SERVICE, "无效的 MCP 版本")
            self.version = result["protocolVersion"]
            self.server = result
            self._initialized = True
            try:
                self._post("notifications/initialized", {}, notify=True)
            except Exception:
                self._initialized = False
                raise
        return self.server

    def tools(self):
        self.initialize()
        params, items, seen = {}, [], set()
        while True:
            page = self._post("tools/list", params)["result"]
            if not isinstance(page.get("tools"), list) or not all(
                isinstance(item, dict) and isinstance(item.get("name"), str) for item in page["tools"]
            ):
                raise Failure(Exit.SERVICE, "无效的 MCP 工具列表")
            items.extend(page["tools"])
            cursor = page.get("nextCursor")
            if not cursor:
                return items
            if cursor in seen:
                raise Failure(Exit.SERVICE, "工具分页游标重复")
            seen.add(cursor)
            params = {"cursor": cursor}

    def call(self, name, arguments, raw=False):
        self.initialize()
        packet = self._post("tools/call", {"name": name, "arguments": arguments})
        return packet if raw else packet["result"]

    def close(self):
        if self.session_id:
            try:
                self.http.request("DELETE", self.path, headers=self.headers(), decode=lambda _: None)
            except Failure:
                self.http.warn("MCP 会话清理失败，请核实会话状态")
        self.session_id = None
        self._initialized = False

# ---- cli_base.py ----
"""统一入口。服务只声明配置、白名单及协议适配。"""

import argparse
import json
import os
import platform
import sys
from typing import ClassVar


VERSION = "0.1.0"
CONTRACT = "nasvis-cli/v1"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse 默认消息可能包含完整的 argv。
        raise Failure(Exit.CONFIG, "参数无效，请使用 --help 检查命令和选项")


def parse_arguments(text):
    try:
        value = json.loads(text)
    except ValueError:
        raise Failure(Exit.CONFIG, "参数 JSON 无效") from None
    if not isinstance(value, dict):
        raise Failure(Exit.CONFIG, "请提供 JSON 对象")
    return value


class Service:
    """每个服务定义 spec 和 operations。MCP 另设 mcp_path，REST 覆写 inspect 和 execute。"""

    mcp_path = None
    operations: ClassVar[dict] = {}

    def __init__(self):
        self._reset_invocation()

    def _reset_invocation(self):
        self.args = None
        self.redactor = Redactor()
        self.config = self.http = self.mcp = None

    def warn(self, message):
        print(self.redactor.text(str(message)), file=sys.stderr)

    def emit(self, value, compact=False):
        kwargs = {"separators": (",", ":")} if compact else {"indent": 2}
        print(
            json.dumps(self.redactor.clean(value), ensure_ascii=False, allow_nan=False, **kwargs), flush=True
        )

    def parse(self, argv):
        common = Parser(add_help=False, allow_abbrev=False)
        for flag in ("url", "profile", "env-file", "key-env", "timeout", "ca-cert", "confirm"):
            common.add_argument("--" + flag)
        for flag in ("compact", "raw", "insecure", "dry-run"):
            common.add_argument("--" + flag, action="store_true")
        options, rest = common.parse_known_args(argv)
        parser = Parser(prog=self.spec.service, parents=[common], allow_abbrev=False)
        commands = parser.add_subparsers(dest="command", required=True)
        for name in ("version", "info"):
            commands.add_parser(name)
        commands.add_parser("doctor").add_argument("--remote", action="store_true")
        commands.add_parser("describe").add_argument("target")
        listing = commands.add_parser("tools" if self.mcp_path else "ops")
        listing.add_argument("--filter", default="")
        listing.add_argument("--level", choices=("L0", "L1", "L2"))
        listing.add_argument("--json", action="store_true")
        if self.mcp_path:
            commands.add_parser("stdio")
            call = commands.add_parser("call")
            call.add_argument("tool")
            call.add_argument("arguments", nargs="?", default="{}")
        self.add_commands(commands)
        return parser.parse_args(rest, namespace=options)

    def add_commands(self, commands):
        """用 commands.add_parser 添加服务专属的子命令。"""

    def resolve(self, args):
        """将快捷命令映射为与通用调用完全一致的操作名和参数。"""
        return args.tool, parse_arguments(args.arguments)

    def headers(self):
        return {"Authorization": "Bearer " + self.config.key}

    def connect(self):
        if self.config is None:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        if self.http is None:
            self.http = HttpClient(self.config, self.headers(), self.warn)
            if self.mcp_path:
                self.mcp = McpClient(self.http, self.mcp_path, self.redactor)

    def catalog(self):
        entries = [{"name": k, "inputSchema": op.schema} for k, op in self.operations.items()]
        if self.mcp_path:
            self.connect()
            entries = self.mcp.tools()
        return [
            {**item, "level": self.operations[item["name"]].level}
            for item in entries
            if item["name"] in self.operations and self.operations[item["name"]].level in ("L0", "L1", "L2")
        ]

    def inspect(self):
        if not self.mcp:
            raise Failure(Exit.CONFIG, "请实现服务的只读探测")
        server = self.mcp.initialize()
        return {
            "server_version": server.get("serverInfo", {}).get("version"),
            "auth_scope": server.get("auth_scope"),
            "tool_count": len(self.catalog()),
        }

    def info(self):
        self.connect()
        result = self.inspect()
        return {
            "service": self.spec.service,
            "profile": self.args.profile,
            "url": self.config.url,
            "config_source": self.config.sources,
            "protocol": "MCP" if self.mcp else "REST",
            **result,
        }

    def doctor(self):
        checks, remediation = [], []
        code = Exit.OK
        step = "config"
        try:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            checks.extend(
                [
                    {"name": "config", "ok": True, "sources": self.config.sources},
                    {
                        "name": "permissions",
                        "ok": True,
                        "policy": "ACL" if sys.platform == "win32" else "0600",
                    },
                    {"name": "url", "ok": True, "url": self.config.url},
                ]
            )
            step = "tls"
            self.connect()
            checks.append({"name": step, "ok": True, "verify": self.config.verify})
            step = "connection"
            info = self.info()
            checks.append({"name": step, "ok": True, "protocol": info["protocol"]})
            checks.append({"name": "auth", "ok": True, "scope": info.get("auth_scope")})
            checks.append({"name": "version", "ok": True, "version": info.get("server_version")})
            self.extra_checks(checks, remediation)
        except Failure as exc:
            code = exc.code
            checks.append({"name": step, "ok": False, "code": code})
            remediation.append(str(exc))
            self.warn(exc)
        self.emit({"checks": checks, "remediation": remediation}, self.args.compact)
        return code

    def extra_checks(self, checks, remediation):
        """按服务补充最低版本、依赖和授权检查。"""

    def policy(self, name, arguments):
        """含子动作的工具须按实际参数收紧分级。"""
        return self.operations.get(name)

    def execute(self, name, arguments, operation):
        return self.mcp.call(name, arguments, raw=self.args.raw)

    def dispatch(self, name, arguments, bridge=False):
        operation = self.policy(name, arguments)
        plan = authorize(name, operation, arguments, self.args, bridge)
        if self.args.dry_run:
            if self.config is None:
                self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            plan.update(url=self.config.url, profile=self.args.profile)
            return plan
        self.connect()
        return self.execute(name, arguments, operation)

    def bridge_result(self, method, params):
        if method == "initialize":
            return {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.spec.service, "version": VERSION},
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": self.catalog()}
        if method == "tools/call":
            result = self.dispatch(params["name"], params.get("arguments", {}), bridge=True)
            if self.args.dry_run:
                return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}
            return result
        raise Failure(Exit.SAFETY, "桥接仅支持工具发现与受控调用")

    def bridge(self):
        if self.args.raw:
            raise Failure(Exit.CONFIG, "stdio 仅支持标准 JSON-RPC 输出")
        for line in sys.stdin:
            reply = {"jsonrpc": "2.0", "id": None}
            try:
                request = json.loads(line)
                if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                    raise ValueError
                if "id" not in request:
                    continue
                if type(request["id"]) not in (str, int):
                    raise ValueError
                reply["id"] = request["id"]
                reply["result"] = self.bridge_result(request["method"], request.get("params", {}))
            except Failure as exc:
                reply["error"] = {"code": -32000 - exc.code, "message": str(exc)}
            except (ValueError, KeyError, TypeError, AttributeError):
                reply["error"] = {"code": -32600, "message": "无效请求"}
            self.emit(reply, compact=True)

    def run(self):
        args = self.args
        if args.command == "version":
            return {"version": VERSION, "contract": CONTRACT, "python": platform.python_version()}
        if args.command == "info":
            return self.info()
        if args.command in ("tools", "ops"):
            return [
                item
                for item in self.catalog()
                if (not args.level or item["level"] == args.level)
                and args.filter.lower() in item["name"].lower()
            ]
        if args.command == "describe":
            for item in self.catalog():
                if item["name"] == args.target:
                    return item
            raise Failure(Exit.CONFIG, "未发现该工具或操作")
        return self.dispatch(*self.resolve(args))

    def main(self, argv=None):
        # 同一进程可多次调用 main；每轮只在本轮内复用连接和会话。
        self._reset_invocation()
        try:
            if argv is None:
                for stream in (sys.stdin, sys.stdout, sys.stderr):
                    if hasattr(stream, "reconfigure"):
                        stream.reconfigure(encoding="utf-8")
            self.args = self.parse(argv)
            # 闸门拦截和离线预览也要保护进程中的本服务凭据。
            names = self.spec.names(self.args.profile)
            for field in (self.spec.auth, "TOKEN_SECRET"):
                for key in names.get(field, ()):
                    self.redactor.register(os.environ.get(key))
            if self.args.command == "doctor":
                return self.doctor()
            if self.args.command == "stdio":
                self.bridge()
            else:
                self.emit(self.run(), self.args.compact)
            return Exit.OK
        except Failure as exc:
            self.warn(exc)
            return exc.code
        except KeyboardInterrupt:
            return Exit.INTERRUPTED
        except Exception:  # noqa: BLE001 - 未预期异常可能含凭据，禁止向终端透传
            self.warn("执行失败，请检查服务响应格式及运行环境")
            return Exit.SERVICE
        finally:
            if self.mcp:
                self.mcp.close()

# ---- pve.py ----
"""Proxmox VE 7/8 的受控 REST 客户端。"""

import json
import math
import re
import time
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import quote, urlencode, urlsplit


SKILL = "pve"
API_ROOT = "/api2/json"
GUEST = "/nodes/{node}/{kind}/{vmid}"
NODE_PATTERN = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
# 节点、进程号、进程启动时刻、任务启动时刻、任务类型、对象和发起者。
# 长时间运行的节点上，进程启动时刻可达九位十六进制。非实例任务的对象可以为空。
UPID_PATTERN = (
    rf"UPID:({NODE_PATTERN}):"
    r"[0-9a-fA-F]{8}:[0-9a-fA-F]{8,9}:[0-9a-fA-F]{8}:"
    r"([A-Za-z0-9_.+-]+):([A-Za-z0-9_.@!+-]*):[A-Za-z0-9_.@!+-]+:"
)
PVE_FIELDS = {
    "node": {"type": "string", "pattern": NODE_PATTERN},
    "kind": {"type": "string", "enum": ["qemu", "lxc"], "default": "qemu"},
    "vmid": {"type": "string", "pattern": r"[1-9][0-9]{2,8}"},
    "snapname": {"type": "string", "pattern": r"[A-Za-z][A-Za-z0-9_-]{0,39}"},
    "upid": {"type": "string", "pattern": UPID_PATTERN, "maxLength": 512},
    "type": {"type": "string", "enum": ["vm", "storage", "node"]},
    "start": {"type": "integer", "minimum": 0, "maximum": 2**31 - 1},
    "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    level: str = "L0"
    impact: str = ""
    params: tuple = ()

    @property
    def fields(self):
        return re.findall(r"{(\w+)}", self.path)

    def operation(self):
        fields = self.fields
        required = fields.copy()
        target = ()
        if self.method != "GET":
            target = ("node", "vmid")
            if "snapname" in fields:
                target = ("snapname",)
            elif "snapname" in self.params:
                required.append("snapname")
                target += ("snapname",)
        properties = {k: PVE_FIELDS[k] for k in fields + list(self.params)}
        schema = {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        }
        return Operation(self.level, schema, target, self.impact)


PVE_ROUTES = {
    "server-version": Route("GET", "/version"),
    "permissions": Route("GET", "/access/permissions"),
    "nodes": Route("GET", "/nodes"),
    "node-status": Route("GET", "/nodes/{node}/status"),
    "cluster-status": Route("GET", "/cluster/status"),
    "resources": Route("GET", "/cluster/resources", params=("type",)),
    "vms": Route("GET", "/nodes/{node}/qemu"),
    "lxcs": Route("GET", "/nodes/{node}/lxc"),
    "vm-status": Route("GET", GUEST + "/status/current"),
    "vm-config": Route("GET", GUEST + "/config"),
    "storages": Route("GET", "/nodes/{node}/storage"),
    "snapshots": Route("GET", GUEST + "/snapshot"),
    "tasks": Route("GET", "/nodes/{node}/tasks"),
    "task-status": Route("GET", "/nodes/{node}/tasks/{upid}/status"),
    "task-log": Route("GET", "/nodes/{node}/tasks/{upid}/log", params=("start", "limit")),
    "snapshot-create": Route("POST", GUEST + "/snapshot", "L1", "创建快照，占用存储", ("snapname",)),
    "vm-start": Route("POST", GUEST + "/status/start", "L1", "启动实例，消耗资源"),
    "vm-shutdown": Route("POST", GUEST + "/status/shutdown", "L1", "优雅关机，服务下线"),
    "vm-reboot": Route("POST", GUEST + "/status/reboot", "L1", "重启中断服务，可能应用待定配置"),
    "vm-stop": Route("POST", GUEST + "/status/stop", "L2", "硬停止可能丢失未落盘数据"),
    "vm-reset": Route("POST", "/nodes/{node}/qemu/{vmid}/status/reset", "L2", "硬重置可能损坏数据"),
    "snapshot-rollback": Route("POST", GUEST + "/snapshot/{snapname}/rollback", "L2", "覆盖快照后的变化"),
    "snapshot-delete": Route("DELETE", GUEST + "/snapshot/{snapname}", "L2", "永久删除恢复点"),
}


def api_operation(method, path, text):
    """仅从完整匹配的本地模板重建请求，参数不能覆盖路径中的对象。"""

    def unique_params(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError
        return dict(pairs)

    if path.startswith(API_ROOT + "/"):
        path = path[len(API_ROOT) :]
    for name, route in PVE_ROUTES.items():
        if route.method != method:
            continue
        pattern = re.sub(r"{(\w+)}", r"(?P<\1>[^/]+)", route.path)
        match = re.fullmatch(pattern, path)
        if match and match.groupdict().get("kind", "qemu") in PVE_FIELDS["kind"]["enum"]:
            try:
                params = json.loads(text, object_pairs_hook=unique_params)
            except ValueError:
                raise Failure(Exit.CONFIG, "请提供无重名字段的 JSON 对象") from None
            if not isinstance(params, dict) or params.keys() - set(route.params):
                raise Failure(Exit.SAFETY, "该路由不允许这些参数，请检查 describe")
            return name, {**match.groupdict(), **params}
    raise Failure(Exit.SAFETY, "方法或路径不在 PVE 白名单中，请检查 ops")


def task_identity(node, upid, code=Exit.SERVICE):
    if isinstance(upid, str) and len(upid) <= PVE_FIELDS["upid"]["maxLength"]:
        match = re.fullmatch(UPID_PATTERN, upid)
        if match and match[1] == node:
            return match[2], match[3]
    raise Failure(code, "UPID 格式或节点不符，请用 tasks 复核，勿重复提交")


def check_submission(name, arguments, upid):
    worker, target = task_identity(arguments["node"], upid)
    prefix = "vz" if arguments.get("kind") == "lxc" else "qm"
    suffix = {
        "snapshot-create": "snapshot",
        "snapshot-rollback": "rollback",
        "snapshot-delete": "delsnapshot",
    }.get(name, name.removeprefix("vm-"))
    # HA 管理的实例由集群代执行，硬停止与优雅关机均可能返回 hastop。
    ha = {"vm-start": "hastart", "vm-stop": "hastop", "vm-shutdown": "hastop"}
    if target != arguments["vmid"] or worker not in (prefix + suffix, ha.get(name)):
        raise Failure(Exit.SERVICE, "UPID 的对象或动作不符，请用 tasks 复核，勿重复提交")


def check_task_status(arguments, state):
    worker, target = task_identity(arguments["node"], arguments["upid"])
    if (
        not isinstance(state, dict)
        or state.get("upid") != arguments["upid"]
        or state.get("node") != arguments["node"]
        or state.get("type") != worker
        or type(state.get("id")) not in (str, int)
        or str(state["id"]) != target
    ):
        raise Failure(Exit.SERVICE, "任务身份缺失或不符，请用 tasks 复核，勿重复提交")


class PveService(Service):
    spec = ConfigSpec(SKILL, "PVE", auth="API_TOKEN", split_token=True)
    operations: ClassVar[dict] = {name: route.operation() for name, route in PVE_ROUTES.items()}

    def catalog(self):
        entries = super().catalog()
        for item in entries:
            route = PVE_ROUTES[item["name"]]
            op = self.operations[item["name"]]
            item.update(
                method=route.method, path=route.path, params=route.params, target=op.target, impact=op.impact
            )
        return entries

    def add_commands(self, commands):
        for name, route in PVE_ROUTES.items():
            parser = commands.add_parser(
                name, allow_abbrev=False, description=route.method + " " + route.path
            )
            for key in route.fields:
                if key == "kind":
                    parser.add_argument(
                        "--type", dest="kind", choices=PVE_FIELDS[key]["enum"], default="qemu"
                    )
                elif name in ("vms", "lxcs"):
                    parser.add_argument("node", nargs="?", help="省略时筛选集群资源")
                else:
                    parser.add_argument(key)
            for key in route.params:
                if key == "snapname":
                    parser.add_argument(key)
                elif key == "type":
                    parser.add_argument("--type", choices=PVE_FIELDS[key]["enum"])
                else:
                    parser.add_argument("--" + key, type=int)
            if route.method != "GET" or name == "task-status":
                self.wait_options(parser)
        api = commands.add_parser("api", allow_abbrev=False, help="按 ops 白名单调用 REST 接口")
        api.add_argument("method")
        api.add_argument("path")
        api.add_argument("params", nargs="?", default="{}", help="允许的查询或表单参数，JSON 对象")
        self.wait_options(api)

    @staticmethod
    def wait_options(parser):
        parser.add_argument("--wait", action="store_true", help="等待任务停止并检查退出状态")
        parser.add_argument("--wait-timeout", type=float, help="等待秒数，默认 300")

    def resolve(self, args):
        name = args.command
        if name == "api":
            return api_operation(args.method, args.path, args.params)
        if name in ("vms", "lxcs") and args.node is None:
            return "resources", {"type": "vm"}
        keys = self.operations[name].schema["properties"]
        return name, {key: getattr(args, key) for key in keys if getattr(args, key) is not None}

    def policy(self, name, arguments):
        op = super().policy(name, arguments)
        if not op:
            return None
        for key, value in arguments.items():
            rule = PVE_FIELDS.get(key, {})
            if "pattern" in rule and (not isinstance(value, str) or not re.fullmatch(rule["pattern"], value)):
                raise Failure(Exit.CONFIG, "目标格式无效，请检查 " + key)
            if "minimum" in rule and (
                type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]
            ):
                raise Failure(Exit.CONFIG, "分页参数越界")
        if arguments.get("snapname") == "current":
            raise Failure(Exit.SAFETY, "禁止使用当前状态占位名 current")
        if "upid" in arguments:
            task_identity(arguments.get("node"), arguments["upid"], Exit.CONFIG)
        if getattr(self.args, "wait", False) and op.level == "L0" and name != "task-status":
            raise Failure(Exit.CONFIG, "仅变更或任务状态支持 --wait")
        seconds = getattr(self.args, "wait_timeout", None)
        if seconds is not None and (not self.args.wait or not math.isfinite(seconds) or seconds <= 0):
            raise Failure(Exit.CONFIG, "--wait-timeout 须与 --wait 同用且为正数")
        return op

    def headers(self):
        url = urlsplit(self.config.url)
        if url.path not in ("", API_ROOT) or (
            url.scheme != "https" and url.hostname not in ("127.0.0.1", "::1")
        ):
            raise Failure(Exit.CONFIG, "PVE_URL 须为 HTTPS 服务根地址或 /api2/json 地址")
        if not re.fullmatch(r"[\w.+-]+@[\w.-]+![\w.-]+=[\w.-]+", self.config.key, re.ASCII):
            raise Failure(Exit.CONFIG, "请检查 PVE_API_TOKEN 的用户、域、令牌 ID 和密钥格式")
        return {"Authorization": "PVEAPIToken=" + self.config.key}

    def connect(self):
        try:
            super().connect()
        except Failure as exc:
            if "CA" in str(exc):
                raise Failure(exc.code, "请将受信任的 PVE 根证书 PEM 文件路径配置到 PVE_CA_CERT") from None
            raise

    def request(self, name, arguments, *, polling=False):
        route = PVE_ROUTES[name]
        prefix = "" if self.config.url.endswith(API_ROOT) else API_ROOT
        path = prefix + route.path.format(**{k: quote(arguments[k], safe="") for k in route.fields})
        params = urlencode({k: arguments[k] for k in route.params if k in arguments})
        if route.method == "GET" and params:
            path += "?" + params
        body = params.encode("ascii") if route.method == "POST" else None
        try:
            response = self.http.request(
                route.method, path, body, readonly=route.method == "GET" and not polling
            )
        except Failure as exc:
            if exc.code == Exit.PERMISSION:
                raise Failure(
                    exc.code, "请核对令牌有效期及用户与令牌的 ACL 交集，查阅 minimal-role.md"
                ) from None
            if "CA" in str(exc):
                raise Failure(exc.code, "请核对主机名并将可信集群根证书导出到 PVE_CA_CERT") from None
            raise
        if not isinstance(response, dict) or response.get("data") is None or response.get("errors"):
            raise Failure(Exit.SERVICE, "PVE 返回错误或缺少 data，请复核任务和服务状态，勿重复提交")
        if name == "task-status":
            check_task_status(arguments, response["data"])
        return response

    def inspect(self):
        version = self.request("server-version", {})["data"]
        number = version.get("version") if isinstance(version, dict) else None
        if not isinstance(number, str) or not re.fullmatch(r"[78]\.[0-9]+(?:[.-][0-9]+)*", number):
            raise Failure(Exit.CONFIG, "请核对服务版本，本客户端面向 Proxmox VE 7.x 和 8.x")
        scope = self.request("permissions", {})["data"]
        if not isinstance(scope, dict) or any(not isinstance(group, dict) for group in scope.values()):
            raise Failure(Exit.SERVICE, "无法解析 PVE 权限映射")
        # 权限值为是否向下传播，0 同样表示当前路径有该权限。
        if self.args.command == "doctor" and not any(
            {"Sys.Audit", "VM.Audit", "Datastore.Audit"} & group.keys() for group in scope.values()
        ):
            raise Failure(Exit.PERMISSION, "未发现审计权限，请按 minimal-role.md 核对用户和令牌的 ACL")
        return {"server_version": number, "auth_scope": scope, "op_count": len(self.operations)}

    def execute(self, name, arguments, operation):
        if name == "task-status" and self.args.wait:
            return self.wait_task(arguments["node"], arguments["upid"])
        response = self.request(name, arguments)
        data = response["data"]
        if operation.level != "L0":
            check_submission(name, arguments, data)
            if self.args.wait:
                return self.wait_task(arguments["node"], data)
            return response if self.args.raw else {"upid": data, "status": "submitted"}
        if name == "resources" and self.args.command in ("vms", "lxcs"):
            kind = "qemu" if self.args.command == "vms" else "lxc"
            response["data"] = [row for row in data if row.get("type") == kind]
        if name == "vm-config" and isinstance(data, dict):
            for key in ("args", "sshkeys", "lxc", "description"):
                if key in data:
                    data[key] = MASK
        return response if self.args.raw else response["data"]

    def wait_task(self, node, upid):
        deadline = time.monotonic() + (self.args.wait_timeout or 300)
        timeout = self.config.timeout
        self.warn(f"跟踪任务 {upid}，中断或超时后请用 task-status 复核，勿重复提交")
        try:
            while time.monotonic() < deadline:
                # 单次读取也受剩余预算限制，轮询时禁止公共层额外退避。
                self.config.timeout = min(timeout, max(0.001, deadline - time.monotonic()))
                response = self.request("task-status", {"node": node, "upid": upid}, polling=True)
                state = response["data"]
                if time.monotonic() >= deadline:
                    break
                if state.get("status") == "stopped":
                    if state.get("exitstatus") != "OK":
                        raise Failure(Exit.SERVICE, "任务未成功，请查 task-log")
                    return response if self.args.raw else state
                if state.get("status") != "running":
                    raise Failure(Exit.SERVICE, "无法识别任务状态")
                time.sleep(min(1, max(0, deadline - time.monotonic())))
        finally:
            self.config.timeout = timeout
        raise Failure(Exit.NETWORK, "等待任务超时，任务可能仍在运行")


if __name__ == "__main__":
    raise SystemExit(PveService().main())
