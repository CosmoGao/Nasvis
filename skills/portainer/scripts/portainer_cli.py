#!/usr/bin/env python3
# AUTO-GENERATED — DO NOT EDIT DIRECTLY
# Source SHA-256: 8881a1b0d456d0da0b5f55a50aad06a34117f15e5b9c6eb2cecb34e406b442a4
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

# ---- portainer.py ----
"""Portainer 2.x 与 Docker 代理。仅开放静态路由，响应按用途选取字段。"""

import hashlib
import json
import re
from dataclasses import dataclass
from posixpath import normpath
from typing import ClassVar
from urllib.parse import urlencode, urlsplit


SKILL = "portainer"
DOCKER = "/api/endpoints/{endpoint}/docker"
CONTAINER = DOCKER + "/containers/{cid}"
STACK = "/api/stacks/{stack_id}"
OBJECT_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}"
IMAGE_REF = re.compile(
    r"(?:[a-z0-9.-]+(?::[0-9]+)?/)?(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*"
    r"(?::(?P<tag>[\w][\w.-]{0,127}))?(?P<digest>@sha256:[0-9a-f]{64})?",
    re.ASCII,
)
RESTART = r"no|always|unless-stopped|on-failure(?::[1-9][0-9]*)?"


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    level: str = "L0"
    impact: str = "只读"
    options: tuple = ()


ROUTES = {
    "endpoints": Route("GET", "/api/endpoints"),
    "containers": Route("GET", DOCKER + "/containers/json", options=("running", "filter")),
    "container-inspect": Route("GET", CONTAINER + "/json"),
    "container-logs": Route("GET", CONTAINER + "/logs", options=("tail", "since")),
    "container-stats": Route("GET", CONTAINER + "/stats"),
    "stacks": Route("GET", "/api/stacks"),
    "stack-file": Route("GET", STACK + "/file"),
    "images": Route("GET", DOCKER + "/images/json"),
    "volumes": Route("GET", DOCKER + "/volumes"),
    "networks": Route("GET", DOCKER + "/networks"),
    "container-start": Route("POST", CONTAINER + "/start", "L1", "启动现有容器"),
    "container-stop": Route("POST", CONTAINER + "/stop", "L1", "停止容器，服务中断"),
    "container-restart": Route("POST", CONTAINER + "/restart", "L1", "重启容器，服务短时中断"),
    "stack-start": Route("POST", STACK + "/start", "L1", "启动整组服务，可能下载缺失镜像"),
    "stack-stop": Route("POST", STACK + "/stop", "L1", "停止整组服务"),
    "stack-redeploy": Route(
        "PUT",
        STACK,
        "L1",
        "更新配置并重新部署，可能重建容器和下载缺失镜像",
        ("image", "restart_policy", "revision"),
    ),
    "container-remove": Route("DELETE", CONTAINER, "L2", "删除已停容器及可写层，保留卷"),
    "stack-delete": Route("DELETE", STACK, "L2", "删除 Stack 及其服务，请先备份配置与数据"),
    "volume-remove": Route("DELETE", DOCKER + "/volumes/{volume}", "L2", "卷内数据不可恢复"),
    "image-prune": Route("POST", DOCKER + "/images/prune", "L2", "清理端点上全部悬空镜像，可能失去回滚镜像"),
}
FIELDS = {
    "endpoint": {"type": "integer", "minimum": 1, "description": "端点 ID，默认读取 PORTAINER_ENDPOINT_ID"},
    "cid": {"type": "string", "pattern": "^" + OBJECT_NAME + "$", "description": "写入须完整 ID 或精确名称"},
    "stack_id": {"type": "integer", "minimum": 1},
    "volume": {"type": "string", "pattern": "^" + OBJECT_NAME + "$"},
    "scope": {"type": "string", "enum": ["dangling"]},
    "running": {"type": "boolean"},
    "filter": {"type": "string", "pattern": "^" + OBJECT_NAME + "$", "description": "按容器名称片段筛选"},
    "tail": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
    "since": {"type": "integer", "minimum": 0, "description": "Unix 时间戳（秒）"},
    "image": {"type": "string", "description": "服务名=带版本标签或摘要的镜像"},
    "restart_policy": {"type": "string", "description": "服务名=重启策略，修改已有字段"},
    "revision": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "执行时传入预览的 revision"},
}


def portainer_operation(name, route):
    target = () if name == "endpoints" else ("endpoint",)
    if name == "image-prune":
        target += ("scope",)
    target += tuple(key for key in ("cid", "stack_id", "volume") if "{" + key + "}" in route.path)
    return Operation(
        route.level,
        {
            "type": "object",
            "required": list(target),
            "properties": {key: FIELDS[key] for key in target + route.options},
            "additionalProperties": False,
        },
        target,
        route.impact,
    )


def public_fields(record, *keys):
    # 未知嵌套字段（如标签、挂载源目录或凭据）不进入输出。
    return {k: record[k] for k in keys if k in record and type(record[k]) in (int, str, bool, float)}


def resource_id(value):
    if not re.fullmatch("[1-9][0-9]{0,9}", str(value)):
        raise Failure(Exit.CONFIG, "请用 --endpoint 或配置指定端点，端点与 Stack ID 必须为正整数")
    return int(value)


def read_logs(response, redactor):
    """限制总量，跨网络分段和帧拼接后才解码、脱敏，截断时不输出残片。"""
    limit = 2 * 1024 * 1024
    raw = bytearray()
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        raw.extend(chunk)
        if len(raw) > limit:
            raise Failure(Exit.SERVICE, "日志超过 2 MiB，请缩小 --tail 或 --since 范围")
    if raw and (
        raw[0] in (0, 1, 2)
        or response.headers.get_content_type() == "application/vnd.docker.multiplexed-stream"
    ):
        data = bytearray()
        streams = (bytearray(), bytearray())
        last = None
        interleaved = False
        pos = 0
        while pos < len(raw):
            header = raw[pos : pos + 8]
            if len(header) != 8 or header[0] not in (0, 1, 2) or header[1:4] != bytes(3):
                raise Failure(Exit.SERVICE, "Docker 日志帧头无效")
            pos += 8
            end = pos + int.from_bytes(header[4:], "big")
            if end > len(raw):
                raise Failure(Exit.SERVICE, "Docker 日志帧不完整")
            # Docker 将 0 也写入 stdout。另一条流的换行不能结束当前流的敏感字段。
            channel = int(header[0] == 2)
            if end > pos:
                if last != channel and data and not data.endswith(b"\n"):
                    interleaved = True
                chunk = raw[pos:end]
                streams[channel].extend(chunk)
                data.extend(chunk)
                last = channel
            pos = end
        # 逐流检查交错片段，同时保留按到达顺序跨帧、跨流分割的凭据检查。
        # 中途切流时无法将脱敏后的字符安全映射回原字节范围，遇敏感内容整段隐藏。
        if all(streams):
            for stream in streams:
                text = clean_log_text(stream)
                if log_summary(text, interleaved=interleaved) is None:
                    return MASK
                if interleaved and redactor.text(text) != text:
                    return MASK
        raw = data
    result = log_summary(clean_log_text(raw))
    return MASK if result is None else result


def clean_log_text(data):
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", data.decode("utf-8", errors="replace"))


LOG_SENSITIVE = re.compile(
    r"key|secret|token|pass|pwd|cookie|dsn|auth|credential|session|bearer|basic\s|"
    r"connection.?string|://[^/\s]*@|\benv(?:ironment)?\b|[?&]\w+=|口令|密码|密钥|令牌",
    re.IGNORECASE,
)


def log_summary(text, *, interleaved=False):
    """不能确认敏感值的结束位置时返回 None，调用方须隐藏整段。"""
    # 凭据可能包含空格、引号、换行，宁可隐藏整行。PEM 及多行敏感值不返回片段。
    if "-----BEGIN " in text:
        return None
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if LOG_SENSITIVE.search(line):
            if (
                interleaved
                or re.search(r"[:=]\s*(?:[|>{\[#]|$)", line)
                or line.rstrip().endswith("\\")
                or (index + 1 < len(lines) and lines[index + 1].startswith((" ", "\t")))
                or line.count('"') % 2
                or line.count("'") % 2
            ):
                return None
            lines[index] = MASK
    return "\n".join(lines)


def unsafe_compose():
    raise Failure(Exit.SAFETY, "Stack 配置超出可验证范围，禁止特权、主机挂载或未核实的部署，请人工检查")


def check_image(image):
    match = IMAGE_REF.fullmatch(image)
    if not match or (not match["digest"] and (match["tag"] or "latest").lower() == "latest"):
        raise Failure(Exit.SAFETY, "必须明确镜像版本或摘要，禁止 latest、隐式标签与动态镜像")


def literal(value):
    """仅接受单行字面量，不解释锚点、转义或多行结构。"""
    if re.fullmatch(r"'[^']*'", value) or re.fullmatch(r'"[^"\\]*"', value):
        return value[1:-1]
    if not re.fullmatch(r"[a-zA-Z0-9_./$][a-zA-Z0-9_.:/@+={}%$-]*", value):
        unsafe_compose()
    return value


def compose_fields(content):
    """只识别可逐行核对的 Compose 子集。保留原行位置，更新时不重写无关配置。"""
    services, volumes, used = {}, set(), set()
    section = service = field = None
    top = set()
    for index, raw in enumerate(content.split("\n")):
        line = raw.removesuffix("\r")
        if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", line):
            unsafe_compose()
        line = line.rstrip(" ")
        if not line or line.lstrip(" ").startswith("#"):
            continue
        item = line.lstrip(" ")
        indent = len(line) - len(item)
        key, sep, value = item.partition(":")
        value = value.lstrip(" ")
        if not indent:
            if not sep or key in top or key not in ("version", "services", "volumes"):
                unsafe_compose()
            if key == "version":
                if not re.fullmatch(r"[23](?:\.[0-9]+)?", literal(value)):
                    unsafe_compose()
            elif value:
                unsafe_compose()
            section, service, field = key, None, None
            top.add(key)
        elif indent == 2 and section in ("services", "volumes"):
            if not sep or not re.fullmatch(OBJECT_NAME, key):
                unsafe_compose()
            if section == "volumes":
                if value not in ("", "{}") or key in volumes:
                    unsafe_compose()
                volumes.add(key)
                continue
            if value or key in services:
                unsafe_compose()
            service = services[key] = {}
            field = None
        elif indent == 4 and service is not None:
            if not sep or key in service:
                unsafe_compose()
            field = key
            if key in ("environment", "ports", "volumes", "depends_on"):
                if value:
                    unsafe_compose()
                service[key] = []
                continue
            scalar = literal(value)
            if key == "image":
                check_image(scalar)
            elif key == "restart":
                if not re.fullmatch(RESTART, scalar):
                    unsafe_compose()
            elif key == "container_name":
                if not re.fullmatch(OBJECT_NAME, scalar):
                    unsafe_compose()
            elif key == "privileged" and scalar == "false":
                pass
            elif key != "pull_policy" or scalar not in ("never", "missing", "if_not_present"):
                unsafe_compose()
            service[key] = (index, scalar)
        elif indent == 6 and field in ("environment", "ports", "volumes", "depends_on"):
            if item.startswith("- "):
                entry = literal(item[2:])
                if field == "volumes":
                    mount = re.fullmatch(r"(" + OBJECT_NAME + r"):/[\w./-]+(?::(?:ro|rw))?", entry)
                    if not mount:
                        unsafe_compose()
                    used.add(mount[1])
                else:
                    patterns = {
                        "ports": r"[0-9:]+(?:/tcp|/udp)?",
                        "depends_on": OBJECT_NAME,
                        "environment": r"[a-zA-Z_]\w*=.*",
                    }
                    if not re.fullmatch(patterns[field], entry):
                        unsafe_compose()
            elif field == "environment" and sep and re.fullmatch(r"[a-zA-Z_]\w*", key):
                literal(value)
            else:
                unsafe_compose()
            service[field].append(index)
        else:
            unsafe_compose()
    if not services or not used <= volumes or any("image" not in spec for spec in services.values()):
        unsafe_compose()
    return services, used


def stack_summary(content):
    # 不回显源文件，未知 YAML 中的嵌套、行内凭据和命令行无法可靠脱敏。
    summary = {"content": MASK, "lines": len(content.splitlines())}
    try:
        services, _ = compose_fields(content)
    except Failure:
        return {**summary, "supported": False}
    return {
        **summary,
        "supported": True,
        "services": {
            service: {
                "image": spec["image"][1],
                "restart": spec.get("restart", (None, None))[1],
                "fields": sorted(spec),
                "environment_count": len(spec.get("environment", ())),
                "mount_count": len(spec.get("volumes", ())),
            }
            for service, spec in services.items()
        },
    }


def deployment(content, args):
    services, _ = compose_fields(content)
    lines = content.split("\n")
    changes = []
    for option, field in (("image", "image"), ("restart_policy", "restart")):
        if option not in args:
            continue
        service, value = args[option].split("=", 1)
        if field not in services.get(service, {}):
            raise Failure(Exit.CONFIG, "服务或待修改字段不存在，请检查 stack-file")
        index, original = services[service][field]
        if original != value:
            changes.append({"service": service, "field": field, "before": original, "after": value})
            lines[index] = f'    {field}: "{value}"' + ("\r" if lines[index].endswith("\r") else "")
    result = "\n".join(lines)
    updated, volumes = compose_fields(result)
    return (
        result,
        volumes,
        {
            "changes": changes,
            "images": {name: spec["image"][1] for name, spec in updated.items()},
            "pull_image": False,
            "prune": False,
            "preserve_environment": True,
        },
    )


def unsafe_volume():
    raise Failure(Exit.SAFETY, "无法确认卷为无额外挂载选项的本地卷，已停止操作，请人工核验来源")


def check_host_path(source):
    if not isinstance(source, str):
        unsafe_volume()
    path = re.sub(r"^[a-zA-Z]:", "", source.replace("\\", "/"))
    if not path.startswith("/") or not normpath(path).strip("/"):
        raise Failure(Exit.SAFETY, "禁止挂载宿主机根目录或无法识别的挂载")


def container_volumes(record):
    """分别核对 Docker 的运行时挂载、结构化配置和短语法。按实际卷名去重。"""
    host = record["HostConfig"]
    names = set()
    for spec in host.get("Binds") or []:
        if re.match(r"^[A-Za-z]:[\\/]", spec):
            check_host_path(spec[2:].partition(":")[0])
            if spec[2] == "\\":
                continue
        source = spec.partition(":")[0]
        if re.fullmatch(OBJECT_NAME, source):
            names.add(source)
        else:
            check_host_path(source)
    for runtime, mounts in ((True, record.get("Mounts")), (False, host.get("Mounts"))):
        for mount in mounts or []:
            if (mount.get("VolumeOptions") or {}).get("DriverConfig"):
                unsafe_volume()
            kind = mount.get("Type")
            if kind == "volume":
                if mount.get("Driver", "local") != "local":
                    unsafe_volume()
                name = mount.get("Name" if runtime else "Source")
                if not isinstance(name, str) or not re.fullmatch(OBJECT_NAME, name):
                    unsafe_volume()
                names.add(name)
                if runtime and mount.get("Source"):
                    check_host_path(mount["Source"])
            elif kind == "bind":
                check_host_path(mount.get("Source"))
            elif kind != "tmpfs" or mount.get("Source"):
                unsafe_volume()
    return names


class Portainer(Service):
    spec = ConfigSpec(SKILL, "PORTAINER", options=("ENDPOINT_ID",))
    operations: ClassVar[dict] = {name: portainer_operation(name, route) for name, route in ROUTES.items()}

    def add_commands(self, commands):
        for name, op in self.operations.items():
            parser = commands.add_parser(name, help=op.impact, allow_abbrev=False)
            for key, field in op.schema["properties"].items():
                if key == "scope":
                    continue
                if key != "endpoint" and key in op.target:
                    parser.add_argument(key)
                    continue
                kwargs = {"help": field.get("description")}
                if field["type"] == "boolean":
                    kwargs["action"] = "store_true"
                elif key in ("tail", "since"):
                    kwargs["type"] = int
                parser.add_argument("--" + key.replace("_", "-"), **kwargs)

    def catalog(self):
        return [
            {
                **item,
                "method": ROUTES[item["name"]].method,
                "path": ROUTES[item["name"]].path,
                "impact": self.operations[item["name"]].impact,
                "target": self.operations[item["name"]].target,
            }
            for item in super().catalog()
        ]

    def headers(self):
        return {"X-API-Key": self.config.key}

    def resolve(self, args):
        fields = self.operations[args.command].schema["properties"]
        values = {k: getattr(args, k) for k in fields if getattr(args, k, None) is not None}
        if "stack_id" in values:
            values["stack_id"] = resource_id(values["stack_id"])
        if "scope" in fields:
            values["scope"] = "dangling"
        if "endpoint" in fields:
            self.config = load_config(self.spec, args, self.redactor, self.warn)
            values["endpoint"] = resource_id(values.get("endpoint", self.config.options.get("ENDPOINT_ID")))
        return args.command, values

    def policy(self, name, arguments):
        op = super().policy(name, arguments)
        if not op or not isinstance(arguments, dict):
            return op
        for key, field in op.schema["properties"].items():
            if key not in arguments:
                continue
            value = arguments[key]
            if "pattern" in field and (
                not isinstance(value, str) or not re.fullmatch(field["pattern"], value)
            ):
                raise Failure(Exit.SAFETY, "对象或筛选参数无效，禁止自定义路径")
            if field["type"] == "integer" and (
                type(value) is not int or not field["minimum"] <= value <= field.get("maximum", 9999999999)
            ):
                raise Failure(Exit.CONFIG, "参数超出允许范围，请检查 describe")
            if key in ("image", "restart_policy"):
                service, _, setting = value.partition("=")
                if not re.fullmatch(OBJECT_NAME, service) or not setting:
                    raise Failure(Exit.CONFIG, "请使用 服务名=值 指定变更")
                if key == "image":
                    check_image(setting)
                elif not re.fullmatch(RESTART, setting):
                    raise Failure(Exit.CONFIG, "重启策略无效")
        return op

    def connect(self):
        super().connect()
        base = urlsplit(self.config.url).path
        if base and (not re.fullmatch(r"(?:/[\w-]+)+", base) or "api" in base.lower().split("/")):
            raise Failure(Exit.CONFIG, "请提供站点基址，去除 /api 和特殊路径")

    def visible(self, endpoint=None):
        items = self.http.request("GET", "/api/endpoints", readonly=True)
        if not isinstance(items, list):
            raise Failure(Exit.SERVICE, "端点列表格式错误")
        if not items:
            raise Failure(Exit.PERMISSION, "没有可见端点，请申请指定端点的读取权限")
        if endpoint is not None:
            matches = [e for e in items if type(e.get("Id")) is int and e["Id"] == endpoint]
            if len(matches) != 1:
                raise Failure(Exit.SAFETY, "指定端点不可见或不唯一，请核对 endpoints 和授权")
            selected = matches[0]
            engine = selected.get("ContainerEngine")
            if selected.get("Type") not in (1, 2, 4) or engine not in (None, "", "docker"):
                raise Failure(Exit.SAFETY, "请核实 Docker 端点类型")
            if selected.get("Status") != 1:
                raise Failure(Exit.CONFLICT, "端点不在线，请先检查端点状态")
        return [public_fields(e, "Id", "Name", "Type", "Status") for e in items]

    def inspect(self):
        status = self.http.request("GET", "/api/system/status", readonly=True)
        version = status.get("Version")
        if not isinstance(version, str) or not re.fullmatch(r"2\.\d+\.\d+[-+.\w]*", version):
            raise Failure(Exit.CONFIG, "请核对站点和 Portainer 2.x 版本")
        default = self.config.options.get("ENDPOINT_ID")
        self.endpoint = resource_id(default) if default is not None else None
        items = self.visible(self.endpoint)
        return {
            "server_version": version,
            "auth_scope": "可列出授权端点，写权限未探测",
            "endpoint_count": len(items),
            "default_endpoint": self.endpoint,
            "op_count": len(ROUTES),
        }

    def extra_checks(self, checks, remediation):
        checks.append({"name": "endpoints", "ok": True, "default_endpoint": self.endpoint})
        if self.endpoint is None:
            remediation.append("未配置默认端点，使用 endpoints 核对后显式传 --endpoint")
            return
        version = self.http.request("GET", DOCKER.format(endpoint=self.endpoint) + "/version", readonly=True)
        if not isinstance(version, dict) or not version.get("Version"):
            raise Failure(Exit.SERVICE, "请检查 Docker 代理的版本读取权限")
        checks.append({"name": "docker_version_read", "ok": True})

    def dispatch(self, name, arguments, bridge=False):
        result = super().dispatch(name, arguments, bridge)
        if self.args.dry_run:
            route = ROUTES[name]
            result.update(method=route.method, path=route.path.format(**arguments))
            if name in ("stack-redeploy", "stack-start"):
                self.connect()
                self.visible(arguments["endpoint"])
                _, plan = self.prepare_stack(name, arguments)
                result.update(plan)
        return result

    def stack(self, args):
        stack = self.http.request("GET", STACK.format(**args), readonly=True)
        for key, value in (("Id", args["stack_id"]), ("EndpointId", args["endpoint"])):
            if type(stack.get(key)) is not int or stack[key] != value:
                raise Failure(Exit.SAFETY, "Stack 或所属端点与目标不符")
        return stack

    def stack_file(self, args):
        data = self.http.request("GET", STACK.format(**args) + "/file", readonly=True)
        content = data.get("StackFileContent")
        if not isinstance(content, str) or not content.strip():
            raise Failure(Exit.SERVICE, "未收到 Stack 配置")
        return content

    def verify_volume(self, endpoint, name, project=None, key=None):
        # Docker 的 local 驱动也能通过 Options 绑定宿主目录。仅凭挂载点无法判断来源。
        if not re.fullmatch(OBJECT_NAME, name):
            unsafe_volume()
        path = DOCKER.format(endpoint=endpoint) + "/volumes/" + name
        volume = self.http.request("GET", path, readonly=True)
        if (
            not isinstance(volume, dict)
            or volume.get("Name") != name
            or volume.get("Driver") != "local"
            or volume.get("Scope", "local") != "local"
            or "Options" not in volume
            or volume["Options"] not in (None, {})
        ):
            unsafe_volume()
        if "Mountpoint" in volume:
            check_host_path(volume["Mountpoint"])
        if project is not None:
            labels = volume.get("Labels") or {}
            if (
                labels.get("com.docker.compose.project") != project
                or labels.get("com.docker.compose.volume") != key
            ):
                unsafe_volume()
        return name, volume.get("CreatedAt")

    def prepare_stack(self, name, args):
        stack = self.stack(args)
        if stack.get("Type") not in (1, 2):
            raise Failure(Exit.SAFETY, "只允许操作 Docker Stack")
        if name not in ("stack-start", "stack-redeploy"):
            return None, {}
        if stack.get("Type") != 2 or any(
            stack.get(key) for key in ("GitConfig", "AdditionalFiles", "AutoUpdate", "FromAppTemplate")
        ):
            raise Failure(Exit.SAFETY, "仅允许独立、单文件的 Compose Stack 启动与重部署")
        # 缺失或被上游遮蔽的环境不能当成空值覆盖。拒绝可能改变部署来源的控制变量。
        if "Env" not in stack or (stack["Env"] is not None and not isinstance(stack["Env"], list)):
            unsafe_compose()
        env = stack["Env"] or []
        for item in env:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("value"), str)
            ):
                unsafe_compose()
            if (
                item["name"].upper().startswith(("COMPOSE_", "DOCKER_"))
                or item["value"] == MASK
                or re.fullmatch(r"\*+", item["value"])
            ):
                unsafe_compose()
        content = self.stack_file(args)
        result, keys, plan = deployment(content, args)
        # 仅支持默认项目名和卷名，拒绝依赖名称归一化的猜测。预览和执行都重新查询。
        volumes = []
        if keys:
            project = stack.get("Name")
            if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
                unsafe_volume()
            for key in sorted(keys):
                volumes.append(self.verify_volume(args["endpoint"], f"{project}_{key}", project, key))
        if name == "stack-start":
            return None, {"images": plan["images"]}
        # 绑定站点、对象、上游配置和拟提交内容。确认后任一项变化都要重新预览。
        payload = {
            "StackFileContent": result,
            "Env": env,
            "Prune": False,
            "PullImage": False,
            "RepullImageAndRedeploy": False,
        }
        baseline = [
            self.config.url,
            args["endpoint"],
            args["stack_id"],
            stack.get("UpdateDate"),
            volumes,
            content,
            payload,
        ]
        revision = hashlib.sha256(json.dumps(baseline, sort_keys=True).encode()).hexdigest()
        if not self.args.dry_run and args.get("revision") != revision:
            raise Failure(Exit.CONFLICT, "缺少或不匹配的 --revision，请重新 --dry-run 核对配置和镜像变化")
        return payload, {**plan, "revision": revision}

    def pin_container(self, name, args):
        record = self.http.request("GET", CONTAINER.format(**args) + "/json", readonly=True)
        cid = record.get("Id", "")
        if not re.fullmatch(r"[0-9a-f]{64}", cid) or args["cid"] not in (
            cid,
            record.get("Name", "").lstrip("/"),
        ):
            raise Failure(Exit.SAFETY, "容器不匹配，写入请使用完整 ID 或精确名称")
        host = record.get("HostConfig") or {}
        if name in ("container-start", "container-restart"):
            if host.get("Privileged") is not False or host.get("VolumesFrom"):
                raise Failure(Exit.SAFETY, "禁止特权容器或无法核实的继承挂载")
            for volume in sorted(container_volumes(record)):
                self.verify_volume(args["endpoint"], volume)
        if name in ("container-stop", "container-restart") and host.get("AutoRemove"):
            raise Failure(Exit.SAFETY, "自动删除容器可能丢失数据，请人工处理")
        return {**args, "cid": cid}

    def execute(self, name, arguments, operation):
        if name == "endpoints":
            return self.visible()
        endpoint = arguments["endpoint"]
        self.visible(endpoint)
        route = ROUTES[name]
        if route.method == "GET":
            return self.read_resource(name, arguments, route.path.format(**arguments))

        query, payload = {}, None
        if "cid" in arguments:
            arguments = self.pin_container(name, arguments)
            if name == "container-remove":
                query.update(v="false", force="false")
        elif "stack_id" in arguments:
            payload, _ = self.prepare_stack(name, arguments)
            query["endpointId"] = endpoint
        elif name == "volume-remove":
            volume = self.http.request("GET", route.path.format(**arguments), readonly=True)
            if volume.get("Name") != arguments["volume"]:
                raise Failure(Exit.SAFETY, "卷名称不匹配，请重新检查")
            query["force"] = "false"
        elif name == "image-prune":
            query["filters"] = json.dumps({"dangling": ["true"]})
        path = route.path.format(**arguments)
        if query:
            path += "?" + urlencode(query)
        # 写入只发一次。上游成功响应也可能含环境、路径或会话，不透传。
        self.http.request(
            route.method,
            path,
            json.dumps(payload).encode() if payload else None,
            headers={"Content-Type": "application/json"} if payload else {},
            decode=lambda response: response.read(),
        )
        return {
            "operation": name,
            "target": "/".join(str(arguments[k]) for k in operation.target),
            "accepted": True,
            "verification": "请用 L0 复查实际状态、健康和影响后记录审计",
        }

    def read_resource(self, name, args, path):
        query = {}
        if name == "stack-file":
            self.stack(args)
            return stack_summary(self.stack_file(args))
        if name == "container-logs":
            query.update(stdout=1, stderr=1, follow=0, tail=args.get("tail", 100), since=args.get("since", 0))
            text = self.http.request(
                "GET",
                path + "?" + urlencode(query),
                decode=lambda response: read_logs(response, self.redactor),
                readonly=True,
            )
            return {"logs": text}
        if name == "container-stats":
            query["stream"] = "false"
        elif name == "containers":
            query["all"] = 0 if args.get("running") else 1
            if "filter" in args:
                query["filters"] = json.dumps({"name": [re.escape(args["filter"])]})
        elif name == "stacks":
            # Portainer 按 EndpointID 筛 Compose，按 SwarmID 筛 Swarm。
            info = self.http.request("GET", DOCKER.format(**args) + "/info", readonly=True)
            swarm = info.get("Swarm") or {}
            cluster = (swarm.get("Cluster") or {}).get("ID")
            filters = {"EndpointID": args["endpoint"]}
            if cluster:
                filters["SwarmID"] = cluster
            # 工作节点可能没有集群 ID。此时从当前 Key 可见的集合中本地筛选，避免静默漏列。
            if cluster or swarm.get("LocalNodeState") == "inactive":
                query["filters"] = json.dumps(filters)
        if query:
            path += "?" + urlencode(query)
        data = self.http.request("GET", path, readonly=True)
        if name == "container-inspect":
            return {
                **public_fields(data, "Id", "Name", "Created", "RestartCount"),
                "Config": {**public_fields(data["Config"], "Image", "Tty"), "Env": MASK},
                "State": public_fields(
                    data["State"], "Status", "Running", "ExitCode", "StartedAt", "FinishedAt"
                ),
                "Health": public_fields(data["State"].get("Health", {}), "Status", "FailingStreak"),
                "HostConfig": public_fields(data.get("HostConfig", {}), "Privileged", "AutoRemove"),
            }
        if name == "container-stats":
            cpu = data["cpu_stats"]
            return {
                **public_fields(data, "id", "name", "read"),
                "cpu": {
                    **public_fields(cpu, "online_cpus", "system_cpu_usage"),
                    **public_fields(cpu["cpu_usage"], "total_usage"),
                },
                "memory": public_fields(data["memory_stats"], "usage", "limit", "max_usage"),
                "pids": public_fields(data.get("pids_stats", {}), "current", "limit"),
            }
        if name == "containers":
            return [
                {
                    **public_fields(item, "Id", "Image", "State", "Status", "Created"),
                    "Names": [n for n in item.get("Names", []) if isinstance(n, str)],
                }
                for item in data
            ]
        if name == "images":
            return [
                {
                    **public_fields(item, "Id", "Size", "Created"),
                    "RepoTags": [tag for tag in item.get("RepoTags") or [] if isinstance(tag, str)],
                }
                for item in data
            ]
        if name == "networks":
            return [public_fields(item, "Id", "Name", "Driver", "Scope", "Internal") for item in data]
        if name == "volumes":
            return [
                public_fields(item, "Name", "Driver", "Scope", "CreatedAt") for item in data["Volumes"] or []
            ]
        if name == "stacks":
            return [
                public_fields(item, "Id", "Name", "Type", "EndpointId", "Status", "UpdateDate")
                for item in data
                if type(item.get("EndpointId")) is int
                and item["EndpointId"] == args["endpoint"]
                and item.get("Type") in (1, 2)
            ]
        raise Failure(Exit.SAFETY, "未开放该操作")


if __name__ == "__main__":
    raise SystemExit(Portainer().main())
