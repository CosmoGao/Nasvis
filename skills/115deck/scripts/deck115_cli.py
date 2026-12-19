#!/usr/bin/env python3
# AUTO-GENERATED — DO NOT EDIT DIRECTLY
# Source SHA-256: 6f199293ab6a4610a11db8b95fc56f7782656caefb6209cc6e6ecfeb7b9d9727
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

# ---- deck115.py ----
"""115Deck 分级 Key 专用客户端。仅访问公开健康检查和无状态 MCP。"""

import argparse
import hashlib
import json
import re
from urllib.parse import urlsplit


SKILL = "115deck"
STATUS = "deck_get_status"
DOWNLOAD = "deck_create_download_task"
OFFLINE = "deck_submit_offline_task"
DEPLOY = (
    "请按 https://github.com/CosmoGao/115deck 部署或备份后升级至 v0.3.0+，"
    "在 WebUI 设置中签发 read API Key（触发任务才需 operate），"
    "在同一站点配置 DECK115_URL 和 DECK115_API_KEY。"
)

# 只声明允许的字段。即使服务新增了工具、参数或改变了注解，也不能扩大权限。
BOOLEANS = {
    "only_dirs",
    "include_jobs",
    "include_acknowledged",
    "fixable",
    "include_quota",
    "include_remote",
    "verify_sha1",
    "use_cache",
}
RANGES = {
    "offset": (0, None),
    "limit": (1, 200),
    "page": (1, None),
    "page_size": (1, 200),
    "recent_runs_limit": (0, 50),
    "max_depth": (1, 5),
    "min_size": (0, None),
    "ext_limit": (1, 100),
    "remote_page": (1, None),
    "expected_size": (0, None),
    "concurrency": (1, 4),
    "rate_limit_kbps": (0, None),
}
ENUMS = {
    "type": "conflict naming_blocked all",
    "section": "all overview duplicates top_dirs types temperature",
    "category": "matched local_only remote_only conflict_sha1 moved_or_renamed",
    "severity": "error warning",
    "source_type": "local remote_snapshot",
    "mode": "auto export_dir paged_bfs",
    "conflict_policy": "skip_and_record rename_with_suffix",
}
DOWNLOAD_KEYS = {
    "file": ["account_id", "pick_code", "file_name"],
    "dir": ["account_id", "remote_cid"],
    "compare_remote_only": ["compare_run_id"],
}


def deck_field(key):
    if key in BOOLEANS:
        return {"type": "boolean"}
    if key in RANGES:
        low, high = RANGES[key]
        return {"type": "integer", "minimum": low, "maximum": high or 2**63 - 1}
    if key in ENUMS:
        return {"type": "string", "enum": ENUMS[key].split()}
    if key in ("exclude_rules", "urls", "item_ids"):
        item = {"type": "integer", "minimum": 1} if key == "item_ids" else {"type": "string"}
        return {"type": "array", "items": item}
    return {"type": "string"}


def deck_operation(fields="", required="", impact="", target=()):
    props = {key: deck_field(key) for key in fields.split()}
    schema = {
        "type": "object",
        "properties": props,
        "required": required.split(),
        "additionalProperties": False,
    }
    if "pick_code" in props:
        props["source_type"]["enum"] = list(DOWNLOAD_KEYS)
        schema["oneOf"] = [
            {"properties": {"source_type": {"const": mode}}, "required": keys}
            for mode, keys in DOWNLOAD_KEYS.items()
        ]
    if "mode" in props:
        props["page_size"].update(minimum=50, maximum=1150)
    if "include_quota" in props:
        props["page_size"]["maximum"] = 100
    if "task_id" in props or "section" in props:
        props["limit"]["maximum"] = 100
    return Operation("L1" if impact else "L0", schema, target, impact or "只读查询")


DECK_OPERATIONS = {
    STATUS: deck_operation(),
    "deck_list_accounts": deck_operation(),
    "deck_list_remote_dirs": deck_operation("account_id cid offset limit only_dirs", "account_id"),
    "deck_get_sync_summary": deck_operation("include_jobs recent_runs_limit"),
    "deck_list_sync_issues": deck_operation("job_id type include_acknowledged page page_size"),
    "deck_get_insights_summary": deck_operation("account_id"),
    "deck_get_storage_insights": deck_operation(
        "account_id root_cid section parent_cid max_depth limit min_size search page page_size ext_limit",
        "account_id",
    ),
    "deck_get_compare_report": deck_operation(
        "run_id account_id status category search min_size page page_size limit"
    ),
    "deck_get_naming_audit": deck_operation(
        "run_id account_id source_type status severity rule_code fixable search page page_size limit"
    ),
    "deck_list_download_tasks": deck_operation("task_id account_id status search page page_size limit"),
    "deck_list_offline_tasks": deck_operation(
        "account_id status include_quota include_remote remote_page page page_size"
    ),
    "deck_trigger_sync": deck_operation(
        "job_id", "job_id", "启动一次增量同步，可能新增云端文件并占用配额", ("job_id",)
    ),
    "deck_start_snapshot": deck_operation(
        "account_id root_cid root_path_display mode page_size",
        "account_id",
        "扫描云端子树并写入元数据快照，注意请求量",
        ("account_id", "root_cid"),
    ),
    "deck_start_compare": deck_operation(
        "account_id snapshot_id sync_job_id local_root remote_cid remote_path_display verify_sha1 exclude_rules",
        "account_id",
        "启动只读源与快照比对，可能产生大量磁盘读取",
        ("account_id",),
    ),
    "deck_start_naming_audit": deck_operation(
        "source_type account_id snapshot_id sync_job_id local_root remote_cid remote_path_display exclude_rules",
        "source_type",
        "启动命名体检并记录结果，不改名",
        ("source_type",),
    ),
    DOWNLOAD: deck_operation(
        "source_type account_id name pick_code file_id file_name remote_path expected_size expected_sha1 "
        "remote_cid remote_path_display use_cache compare_run_id item_ids dest_subdir conflict_policy "
        "concurrency rate_limit_kbps",
        "source_type",
        "提交补全任务，仅写隔离下载卷，先核对体量和卷余量",
        ("source_type",),
    ),
    OFFLINE: deck_operation(
        "account_id url urls target_cid target_path_display",
        "account_id",
        "新增云端离线任务，先核对链接、目标目录、配额和云端余量",
        ("account_id", "target_cid"),
    ),
}

# 快捷命令、MCP 工具、位置参数。其余字段作为同名长选项。
DECK_COMMANDS = {
    "status": (STATUS, None),
    "accounts": ("deck_list_accounts", None),
    "dirs": ("deck_list_remote_dirs", "account_id"),
    "sync-summary": ("deck_get_sync_summary", None),
    "sync-issues": ("deck_list_sync_issues", None),
    "insights": ("deck_get_insights_summary", None),
    "storage": ("deck_get_storage_insights", "account_id"),
    "compare": ("deck_get_compare_report", "run_id"),
    "naming": ("deck_get_naming_audit", "run_id"),
    "downloads": ("deck_list_download_tasks", None),
    "offline": ("deck_list_offline_tasks", None),
    "sync-trigger": ("deck_trigger_sync", "job_id"),
    "snapshot-start": ("deck_start_snapshot", "account_id"),
    "compare-start": ("deck_start_compare", "account_id"),
    "naming-start": ("deck_start_naming_audit", "source_type"),
    "download-create": (DOWNLOAD, "source_type"),
    "offline-submit": (OFFLINE, "account_id"),
}


def deck_version(value):
    if isinstance(value, str):
        match = re.fullmatch(r"[vV]?(\d{1,8}\.\d{1,8}\.\d{1,8})(?:\+[a-zA-Z0-9.-]+)?", value)
        if match and tuple(map(int, match[1].split("."))) >= (0, 3, 0):
            return match[1]
    raise Failure(Exit.CONFIG, "115Deck 版本过低或无法核实，最低要求正式版 v0.3.0。")


def deck_health(data):
    db, lock = data.get("db"), data.get("lock")
    if (
        data.get("status") != "ok"
        or not isinstance(db, dict)
        or db.get("status") != "ok"
        or str(db.get("journal_mode")).lower() != "wal"
        or not isinstance(lock, dict)
        or lock.get("held") is not True
        or lock.get("status") != "ok"
    ):
        raise Failure(Exit.SERVICE, "请核实 115Deck 服务、SQLite WAL 和 flock 独占锁状态")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def deck_payload(result):
    """v0.3 将对象放在唯一的文本块中，拒绝重复键和相互矛盾的结果。"""
    content = result.get("content")
    try:
        if not isinstance(content, list) or len(content) != 1 or content[0]["type"] != "text":
            raise ValueError
        payload = json.loads(content[0]["text"], object_pairs_hook=unique_object)
        if not isinstance(payload, dict):
            raise TypeError
        if result.get("structuredContent", payload) != payload:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        return None
    return payload


DECK_CONFLICTS = {
    "upstream_rate_limited": "上游限流，请暂停请求并等待限流解除",
    "job_already_running": "同步任务已在运行，请先用 sync-summary 核实已有任务",
    "snapshot_already_running": "快照任务已在运行，请先用 insights 核实已有任务",
}


def deck_check_conflict(packet):
    """在公共 MCP 层收起错误正文前，仅按结构化错误码分类。"""
    result, error = packet.get("result"), packet.get("error")
    if isinstance(error, dict) and error.get("code") == -32603:
        detail = error.get("data")
    elif "error" not in packet and isinstance(result, dict) and result.get("isError") is True:
        detail = (deck_payload(result) or {}).get("error")
    else:
        return
    code = detail.get("code") if isinstance(detail, dict) else None
    if isinstance(code, str) and code in DECK_CONFLICTS:
        raise Failure(Exit.CONFLICT, f"{code}，{DECK_CONFLICTS[code]}")


class DeckHttp(HttpClient):
    """健康探测不携带凭据，拒绝意外会话和有歧义的协议帧。"""

    def request(self, method, path, data=None, **kwargs):
        original = kwargs.get("decode")

        def decode(response):
            if response.headers.get("Mcp-Session-Id") is not None:
                raise Failure(Exit.SERVICE, "115Deck 只允许无状态 MCP")
            if original and response.headers.get_content_type() == "text/event-stream":
                return original(response)
            body = response.read()
            if body:
                return json.loads(body, object_pairs_hook=unique_object)
            return None

        kwargs["decode"] = decode
        packet = super().request(method, path, data, **kwargs)
        if (
            kwargs.get("rpc") == "tools/call"
            and isinstance(packet, dict)
            and packet.get("jsonrpc") == "2.0"
            and packet.get("id") == json.loads(data)["id"]
        ):
            deck_check_conflict(packet)
        return packet


class DeckMcp(McpClient):
    def _post(self, method, params, notify=False):
        try:
            return super()._post(method, params, notify)
        except Failure as exc:
            if "upstream_auth_expired" in str(exc):
                raise Failure(Exit.CONFLICT, "upstream_auth_expired，请在 115Deck WebUI 扫码续期") from None
            raise


class DeckRedactor(Redactor):
    site = None

    def text(self, value):
        if value != self.site and value != DEPLOY:
            value = re.sub(r"(?i)(?:(?:https?|ftp|ed2k|thunder)://|magnet:\?)[^\s]+", MASK, value)
        return super().text(value)

    def clean(self, value):
        if isinstance(value, dict):
            value = {
                k: MASK
                if k.lower()
                in ("pick_code", "remote_pick_code", "local_root", "raw_url", "source_url", "urls", "app_id")
                and not isinstance(v, dict)
                else v
                for k, v in value.items()
            }
        return super().clean(value)


def deck_schema(schema, operation):
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise Failure(Exit.SERVICE, "无效的 MCP 对象 Schema")
    properties, required = schema.get("properties", {}), schema.get("required", [])
    if (
        not isinstance(properties, dict)
        or not isinstance(required, list)
        or not all(isinstance(k, str) and k in properties for k in required)
        or not all(isinstance(rule, dict) for rule in properties.values())
        or any(
            rule.get("type") != operation.schema["properties"][key]["type"]
            for key, rule in properties.items()
            if key in operation.schema["properties"]
        )
        or any(not isinstance(rule.get("enum", []), list) for rule in properties.values())
        or ("oneOf" in schema and schema["oneOf"] != operation.schema.get("oneOf"))
        or set(required) - operation.schema["properties"].keys()
        or set(operation.schema["required"]) - properties.keys()
    ):
        raise Failure(Exit.SERVICE, "工具 Schema 与 115Deck 契约不兼容")
    return schema


def deck_validate(schema, arguments):
    """公共闸门处理顶层类型和枚举，这里检查 v0.3 的范围、数组和下载分支。"""

    def check(rule, value):
        if isinstance(value, str) and (not value or value.strip() != value or not value.isprintable()):
            raise Failure(Exit.CONFIG, "请清除空值、首尾空白和控制字符")
        if type(value) is int and not rule.get("minimum", 0) <= value <= rule.get("maximum", 2**63 - 1):
            raise Failure(Exit.CONFIG, "整数超出允许范围")
        if isinstance(value, list):
            item = rule.get("items", {})
            expected = {"integer": int, "string": str}.get(item.get("type"))
            if not value or not expected or any(type(v) is not expected for v in value):
                raise Failure(Exit.CONFIG, "数组内容或类型无效")
            for v in value:
                check(item, v)

    for key, value in arguments.items():
        if key not in schema.get("properties", {}):
            raise Failure(Exit.CONFIG, "服务未声明该参数")
        check(schema["properties"][key], value)
    if "oneOf" in schema and not set(DOWNLOAD_KEYS[arguments["source_type"]]) <= arguments.keys():
        raise Failure(Exit.CONFIG, "请核对下载来源与对应的必填参数")


def deck_path(path):
    parts = path.split("/")
    if any(c in path for c in "\\:%") or any(p in ("", ".", "..") or p.strip() != p for p in parts):
        raise Failure(Exit.SAFETY, "路径必须是隔离卷内明确的相对路径，禁止越界")


def deck_constraints(name, args):
    for key, value in args.items():
        if (key.endswith(("_cid", "_id")) or key == "cid") and (
            not re.fullmatch(r"[\w.-]+", value) or value in (".", "..")
        ):
            raise Failure(Exit.CONFIG, "请指定单个明确的对象标识")
    if (
        name == "deck_list_offline_tasks"
        and (args.get("include_quota") or args.get("include_remote"))
        and not args.get("account_id")
    ):
        raise Failure(Exit.CONFIG, "远端查询需指定 account_id")
    if name == "deck_start_compare" or (name == "deck_start_naming_audit" and args["source_type"] == "local"):
        if ("local_root" in args) == ("sync_job_id" in args):
            raise Failure(Exit.CONFIG, "请指定 sync_job_id 或只读 local_root，二选一")
        if "local_root" in args:
            if not args["local_root"].startswith("/sources/"):
                raise Failure(Exit.SAFETY, "仅允许 /sources 下的只读挂载")
            deck_path(args["local_root"][len("/sources/") :])
    elif name == "deck_start_naming_audit" and (
        not args.get("account_id") or "local_root" in args or "sync_job_id" in args
    ):
        raise Failure(Exit.CONFIG, "远端体检须指定账号，不接受本地源")
    if name == DOWNLOAD:
        if "file_name" in args and "/" in args["file_name"]:
            raise Failure(Exit.SAFETY, "文件名不能包含路径")
        for key in ("dest_subdir", "file_name", "remote_path"):
            if key in args:
                deck_path(args[key])
        if "expected_sha1" in args and not re.fullmatch("[a-fA-F0-9]{40}", args["expected_sha1"]):
            raise Failure(Exit.CONFIG, "请核对文件摘要格式")
        if args["source_type"] != "compare_remote_only" and ("item_ids" in args or "compare_run_id" in args):
            raise Failure(Exit.CONFIG, "仅按比对结果下载时可指定比对批次及条目")
    if name == OFFLINE:
        if ("url" in args) == ("urls" in args):
            raise Failure(Exit.CONFIG, "请指定 url 或 urls，二选一")
        links = args.get("urls", [args.get("url")])
        if len(links) > 50:
            raise Failure(Exit.CONFIG, "每次最多 50 条离线链接")
        for link in links:
            if len(link.encode()) > 4096 or not re.fullmatch(
                r"(?i)(?:(?:https?|ftp|ed2k|thunder)://|magnet:\?)\S+", link
            ):
                raise Failure(Exit.CONFIG, "离线链接协议或长度无效")
            if link.lower().startswith(("http:", "https:", "ftp:")):
                try:
                    parts = urlsplit(link)
                    if not parts.hostname or "@" in parts.netloc:
                        raise ValueError
                except ValueError:
                    raise Failure(Exit.SAFETY, "拒绝不明目标或含身份信息的链接") from None


class DeckService(Service):
    spec = ConfigSpec(
        "115deck",
        "DECK115",
        aliases={
            "URL": ("NASVIS_115DECK_URL",),
            "API_KEY": ("NASVIS_115DECK_API_KEY",),
        },
    )
    operations = DECK_OPERATIONS
    mcp_path = "/api/v1/mcp"

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = DeckRedactor()

    def parse(self, argv):
        # 批量核对信息只在客户端使用，不能混入发给上游的工具参数。
        parser = Parser(add_help=False, allow_abbrev=False)
        for flag in ("batch-count", "batch-bytes", "free-bytes"):
            parser.add_argument("--" + flag, type=int)
        figures, rest = parser.parse_known_args(argv)
        self.figures = vars(figures)
        return super().parse(rest)

    def add_commands(self, commands):
        for cmd, (tool, positional) in DECK_COMMANDS.items():
            parser = commands.add_parser(cmd, allow_abbrev=False)
            if tool in (DOWNLOAD, OFFLINE):
                parser.epilog = "批量核对使用 --batch-count 文件数 --batch-bytes 体积 --free-bytes 空间余量"
            schema = self.operations[tool].schema
            for key, rule in schema["properties"].items():
                if key == positional:
                    parser.add_argument(key, **({} if key in schema["required"] else {"nargs": "?"}))
                    continue
                if key == "url":
                    continue  # --url 是公共服务地址，离线链接用可重复的 --link。
                option = "--link" if key == "urls" else "--" + key.replace("_", "-")
                options = {"dest": key, "default": None}
                if rule["type"] == "integer":
                    options["type"] = int
                if rule["type"] == "boolean":
                    options["action"] = argparse.BooleanOptionalAction
                if rule["type"] == "array":
                    options.update(action="append", type=int if key == "item_ids" else str)
                parser.add_argument(option, **options)

    def resolve(self, args):
        if args.command == "call":
            return super().resolve(args)
        tool, _ = DECK_COMMANDS[args.command]
        keys = self.operations[tool].schema["properties"]
        return tool, {key: vars(args)[key] for key in keys if key != "url" and vars(args)[key] is not None}

    def connect(self):
        if self.http is not None:
            return
        if self.config is None:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        self.redactor.site = self.config.url
        http = DeckHttp(self.config, {}, self.warn)
        health = http.request("GET", "/api/v1/health", readonly=True)
        if not isinstance(health, dict):
            raise Failure(Exit.SERVICE, "未收到有效的 115Deck 健康信息")
        self.version = deck_version(health.get("version")) if "version" in health else None
        deck_health(health)
        http.headers = self.headers()
        self.http = http
        self.mcp = DeckMcp(http, self.mcp_path, self.redactor)
        self.mcp.version = "2025-03-26"

    def discover(self):
        self.connect()
        hello = self.mcp.initialize()
        peer, caps = hello.get("serverInfo"), hello.get("capabilities")
        if (
            self.mcp.version not in ("2025-03-26", "2024-11-05")
            or not isinstance(peer, dict)
            or peer.get("name") != SKILL
            or not isinstance(caps, dict)
            or not isinstance(caps.get("tools"), dict)
        ):
            raise Failure(Exit.SERVICE, "请核实 115Deck MCP 握手、协议和工具支持")
        version = deck_version(peer.get("version"))
        if self.version and version != self.version:
            raise Failure(Exit.CONFIG, "健康端点和 MCP 版本不一致，请核对代理与部署")
        tools = {}
        for item in self.mcp.tools():
            name = item["name"]
            if name not in self.operations:
                continue
            if name in tools:
                raise Failure(Exit.SERVICE, "MCP 工具重复")
            op = self.operations[name]
            tools[name] = {
                "name": name,
                "level": op.level,
                "description": op.impact,
                "inputSchema": deck_schema(item.get("inputSchema"), op),
                "localSchema": op.schema,
            }
        if STATUS not in tools:
            raise Failure(Exit.PERMISSION, "缺少状态查询权限，无法核实 Key 能力")

        # v0.3 的握手没有 scope。只读状态返回实际主体，不能用工具数或注解代替。
        packet = self.mcp.call(STATUS, {}, raw=True)
        status = deck_payload(packet["result"])
        if status is None:
            raise Failure(Exit.SERVICE, "无法核实唯一的 115Deck 状态结果")
        if deck_version(status.get("version")) != version:
            raise Failure(Exit.CONFIG, "115Deck 状态与握手版本不一致")
        deck_health(status)
        auth = status.get("auth")
        if (
            not isinstance(auth, dict)
            or auth.get("kind") != "api_key"
            or auth.get("is_admin") is not False
            or auth.get("scopes") not in (["read"], ["read", "operate"], ["operate", "read"])
        ):
            raise Failure(Exit.PERMISSION, "无法确认分级 API Key 的 read 或 operate 权限")
        scope = "operate" if "operate" in auth["scopes"] else "read"
        if scope == "read":
            tools = {k: v for k, v in tools.items() if v["level"] == "L0"}
        self.status_packet = packet
        self.storage = status.get("download_storage")
        self.scope = scope
        self.version = version
        return tools

    def catalog(self):
        return list(self.discover().values())

    def inspect(self):
        tools = self.discover()
        return {
            "server_version": self.version,
            "auth_scope": self.scope,
            "tool_count": len(tools),
            "protocol_version": self.mcp.version,
            "stateful": False,
            "tools": list(tools),
        }

    def doctor(self):
        checks, remediation = [], []
        code, step = Exit.OK, "config"
        try:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            self.redactor.site = self.config.url
            checks.append({"name": step, "ok": True, "sources": self.config.sources, "url": self.config.url})
            step = "health"
            self.connect()
            checks.append(
                {"name": step, "ok": True, "wal": True, "flock": True, "tls_verify": self.config.verify}
            )
            step = "mcp"
            info = self.inspect()
            checks.extend(
                [
                    {"name": step, "ok": True, "protocol": self.mcp.version, "stateful": False},
                    {"name": "version", "ok": True, "version": self.version},
                    {"name": "auth", "ok": True, "scope": self.scope},
                ]
            )
            step = "tools"
            missing = [
                k
                for k, v in self.operations.items()
                if (self.scope == "operate" or v.level == "L0") and k not in info["tools"]
            ]
            checks.append({"name": step, "ok": not missing, "count": info["tool_count"], "missing": missing})
            if missing:
                code = Exit.PERMISSION
                remediation.append("部分基线工具不可见，请检查服务模块和 Key 权限")
        except Failure as exc:
            code = exc.code
            checks.append({"name": step, "ok": False, "code": code})
            remediation.append(str(exc))
            if code in (Exit.CONFIG, Exit.SERVICE, Exit.NETWORK, Exit.PERMISSION):
                remediation.append(DEPLOY)
            self.warn(exc)
        self.emit({"checks": checks, "remediation": remediation}, self.args.compact)
        return code

    def plan_transfer(self, plan):
        args = plan["arguments"]
        is_download = plan["operation"] == DOWNLOAD
        count = len(args.get("urls", []))
        bulk = args["source_type"] != "file" if is_download else count > 1
        if is_download:
            plan["target"] += "/" + args.get("compare_run_id", args.get("account_id", ""))
            if "remote_cid" in args:
                plan["target"] += "/" + args["remote_cid"]
        if not bulk and not any(n is not None for n in self.figures.values()):
            return
        # v0.3 只报告挂载隔离和可写性，不报告剩余字节。绑定核实值、站点和完整参数。
        figures = self.figures
        ready = (
            all(n is not None and n > 0 for n in figures.values())
            and figures["batch_count"] >= max(count, len(args.get("item_ids", [])))
            and figures["free_bytes"] >= figures["batch_bytes"]
        )
        plan["capacity"] = {**figures, "sufficient": ready}
        plan["requires_confirmation"] = True

    def confirm_target(self, plan, bridge):
        name, args = plan["operation"], plan["arguments"]
        if name in (DOWNLOAD, OFFLINE):
            self.plan_transfer(plan)
        if name in ("deck_start_compare", "deck_start_naming_audit", DOWNLOAD, OFFLINE):
            material = [self.config.url, self.args.profile, name, args, self.figures]
            digest = hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()[:20]
            plan["target"] += "/" + digest
        if self.args.dry_run:
            return
        if plan.get("requires_confirmation") and (
            bridge or not plan["capacity"]["sufficient"] or not self.args.confirm
        ):
            raise Failure(
                Exit.SAFETY,
                "批量任务须在独立 CLI 核实 --batch-count、--batch-bytes 和 --free-bytes，"
                "预览后获授权并指定匹配的 --confirm",
            )
        if self.args.confirm is not None and self.args.confirm != plan["target"]:
            raise Failure(Exit.SAFETY, "确认值与预览目标不符")

    def dispatch(self, name, arguments, bridge=False):
        op = self.policy(name, arguments)
        if isinstance(arguments, dict):
            if name == "deck_start_snapshot":
                arguments = {"root_cid": "0", **arguments}
            if name == OFFLINE:
                arguments = {"target_cid": "0", **arguments}
        plan = authorize(name, op, arguments, self.args, bridge)
        deck_validate(op.schema, arguments)
        deck_constraints(name, arguments)
        if self.config is None:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        self.redactor.site = self.config.url
        for link in arguments.get("urls", []):
            self.redactor.register(link)
        self.redactor.register(arguments.get("url"))
        if op.level == "L1":
            self.confirm_target(plan, bridge)
        if self.args.dry_run:
            plan.update(url=self.config.url, profile=self.args.profile)
            return plan
        return self.execute(name, arguments, op)

    def check_submission(self, result, expected):
        # MCP 正常返回只说明请求已处理，受理与否以逐条提交统计为准。
        payload = deck_payload(result) or {}
        submitted, failed = payload.get("submitted_count"), payload.get("failed_count")
        advice = "请用 offline 逐项复核，禁止整批重发"
        if (
            type(submitted) is not int
            or type(failed) is not int
            or min(submitted, failed) < 0
            or submitted + failed != expected
        ):
            raise Failure(Exit.SERVICE, f"无法核实离线任务受理数量，{advice}")
        if submitted == 0:
            raise Failure(Exit.SERVICE, f"离线任务全部被拒绝，失败 {failed} 项。{advice}")
        if failed:
            self.warn(f"离线任务部分受理，已受理 {submitted} 项，失败 {failed} 项。{advice}")

    def execute(self, name, arguments, operation):
        # 长连接也重新读取实际授权，避免同一进程沿用旧的 operate 或下载卷状态。
        tools = self.discover()
        if name not in tools:
            raise Failure(Exit.PERMISSION, "当前 Key 不可调用该工具，触发任务需 operate 且工具可见")
        schema = tools[name]["inputSchema"]
        authorize(name, Operation("L0", schema), arguments, self.args)
        deck_validate(schema, arguments)
        if name == STATUS:
            return self.status_packet if self.args.raw else self.status_packet["result"]
        if name == DOWNLOAD and (
            not isinstance(self.storage, dict)
            or self.storage.get("mount_status") != "rw"
            or not all(self.storage.get(k) is True for k in ("configured", "isolated", "enabled"))
        ):
            raise Failure(Exit.SAFETY, "未核实独立且可写的 /downloads 卷，停止补全下载")
        if operation.level == "L1":
            self.warn(operation.impact)
        response = super().execute(name, arguments, operation)
        if name == OFFLINE:
            expected = len(arguments["urls"]) if "urls" in arguments else 1
            self.check_submission(response["result"] if self.args.raw else response, expected)
        return response


if __name__ == "__main__":
    raise SystemExit(DeckService().main())
