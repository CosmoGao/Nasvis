#!/usr/bin/env python3
# AUTO-GENERATED — DO NOT EDIT DIRECTLY
# Source SHA-256: a46e1414c2534e09f58fa277422763b8ba85baf39afdbecea73a1f8de8e8e74a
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

# ---- moviepilot_mcp.py ----
"""MoviePilot v3。只允许固定的 MCP 操作及其参数子集。"""

import json
import re
import sys
from urllib.parse import quote, urlsplit


SKILL = "moviepilot-mcp"
PROTOCOL = "2025-11-25"
API = "moviepilot_api"
MEDIA = "mediaserver_operation"
DOWNLOAD = "downloader_operation"
DATABASE = "database_operation"
LOG = "read_log"
REPORT = "query_doctor_report"
SELECTORS = {API: "operation_id", MEDIA: "action", DOWNLOAD: "action", DATABASE: "action"}


class MoviePilotRedactor(Redactor):
    """日志里也可能出现其他用户的个人 MCP 密钥。"""

    def text(self, value):
        return re.sub(r"mpm_[\w.-]+", MASK, super().text(value), flags=re.ASCII)


def obj(required=(), **fields):
    return {"type": "object", "required": list(required), "properties": fields, "additionalProperties": False}


def literal(value):
    return {"type": "string", "const": value}


def check_fields(value, schema):
    """仅解释下方本地声明用到的规则，远端 Schema 不能放宽它们。"""
    kind = schema["type"]
    if (
        type(value)
        is not {"object": dict, "string": str, "integer": int, "boolean": bool, "array": list}[kind]
    ):
        raise Failure(Exit.CONFIG, "参数类型错误，请查看 describe")
    if kind == "object":
        if value.keys() - schema["properties"].keys():
            raise Failure(Exit.SAFETY, "禁止透传未列入白名单的参数")
        if not set(schema["required"]) <= value.keys():
            raise Failure(Exit.CONFIG, "缺少必要参数，请查看 describe")
        for key, child in value.items():
            check_fields(child, schema["properties"][key])
    elif kind == "array":
        for child in value:
            check_fields(child, schema["items"])
    elif kind == "integer":
        if value < schema.get("minimum", 0) or value > schema.get("maximum", value):
            raise Failure(Exit.CONFIG, "数字超出范围")
    elif kind == "string" and (
        not value.strip() or value != value.strip() or re.search(r"[\x00-\x1f\x7f]", value)
    ):
        raise Failure(Exit.CONFIG, "参数不能为空或含控制字符、首尾空白")
    if ("const" in schema and value != schema["const"]) or ("enum" in schema and value not in schema["enum"]):
        raise Failure(Exit.SAFETY, "禁止的参数值，请查看 describe")


TEXT = {"type": "string"}
BOOL = {"type": "boolean"}
NUMBER = {"type": "integer", "minimum": 0}
POSITIVE = {"type": "integer", "minimum": 1}
LIMIT = {**POSITIVE, "maximum": 200}
PAGE = {"page": POSITIVE, "count": LIMIT}
IDENTITY = {"media_source": TEXT, "media_id": TEXT}
ITEM = obj(
    ("storage", "path", "type"), storage=TEXT, path=TEXT, type=literal("file"), fileid=TEXT, drive_id=TEXT
)
SUBSCRIPTION = dict(
    name=TEXT,
    type=TEXT,
    year=TEXT,
    season=NUMBER,
    search_interval=POSITIVE,
    quality=TEXT,
    resolution=TEXT,
    **IDENTITY,
)


def api_op(name, level, impact="", required=(), **fields):
    schema = obj(("operation_id", *required), operation_id=literal(name), **fields)
    return Operation(level, schema, impact=impact)


def native(action, level, args, impact="", **instance):
    required = ("action",) if level == "L0" and not args["required"] else ("action", "arguments", *instance)
    return Operation(level, obj(required, action=literal(action), arguments=args, **instance), impact=impact)


# 同一个工具可以跨级。发现、预览、桥接和直调均按这里的分支判定。
RULES = {
    API: {
        "storage.settings": api_op(
            "storage.settings", "L0", query=obj(**PAGE, directory_type=TEXT, storage_type=TEXT, name=TEXT)
        ),
        "storage.list": api_op(
            "storage.list",
            "L0",
            required=("body",),
            query=obj(**PAGE, keyword=TEXT),
            body=obj(
                ("path",),
                path=TEXT,
                storage=TEXT,
                fileid=TEXT,
                drive_id=TEXT,
                type={**TEXT, "enum": ["dir", "file"]},
            ),
        ),
        "transfer.history": api_op("transfer.history", "L0", query=obj(**PAGE, title=TEXT, status=BOOL)),
        "transfer.queue": api_op("transfer.queue", "L0", query=obj(**PAGE)),
        "media.search": api_op(
            "media.search",
            "L0",
            required=("query",),
            query=obj(
                ("title",), title=TEXT, type=TEXT, **PAGE, media_source={"type": "array", "items": TEXT}
            ),
        ),
        "subscription.list": api_op("subscription.list", "L0", query=obj(**PAGE)),
        "subscription.add": api_op(
            "subscription.add",
            "L1",
            "创建订阅，可能触发下载",
            ("body",),
            body=obj(("media_source", "media_id", "type"), **SUBSCRIPTION),
        ),
        "subscription.update": api_op(
            "subscription.update",
            "L1",
            "更新单条订阅",
            ("body",),
            body=obj(("id",), id=POSITIVE, **SUBSCRIPTION),
        ),
        "media.scrape": api_op(
            "media.scrape",
            "L1",
            "刷新文件元数据",
            ("path_params", "body"),
            path_params=obj(("storage",), storage=TEXT),
            body=ITEM,
            query=obj(type_name=TEXT, **IDENTITY),
        ),
        "transfer.file": api_op(
            "transfer.file",
            "L1",
            "先校验归位预览，成功后才可复制",
            ("body",),
            body=obj(
                ("fileitem", "preview"),
                fileitem=ITEM,
                preview=BOOL,
                transfer_type=literal("copy"),
                scrape=BOOL,
                season=NUMBER,
                type_name=TEXT,
                target_storage=TEXT,
                target_path=TEXT,
                **IDENTITY,
            ),
        ),
        "transfer.history.delete": api_op(
            "transfer.history.delete",
            "L2",
            "删除归位历史",
            ("body",),
            body=obj(("id",), id=POSITIVE),
            query=obj(deletesrc=BOOL, deletedest=BOOL),
        ),
        "storage.delete": api_op("storage.delete", "L2", "永久删除存储文件", ("body",), body=ITEM),
    },
    MEDIA: {
        "instances.list": native("instances.list", "L0", obj()),
        "libraries.list": native("libraries.list", "L0", obj(hidden=BOOL), server=TEXT),
        "library.scan": native("library.scan", "L1", obj(), "扫描指定媒体服务器的媒体库", server=TEXT),
    },
    DOWNLOAD: {
        "instances.list": native("instances.list", "L0", obj()),
        "tasks.list": native(
            "tasks.list", "L0", obj(task_id=TEXT, status=TEXT, offset=NUMBER, limit=LIMIT), client=TEXT
        ),
        "tasks.start": native("tasks.start", "L1", obj(("task_id",), task_id=TEXT), "启动下载", client=TEXT),
        "tasks.stop": native("tasks.stop", "L1", obj(("task_id",), task_id=TEXT), "暂停下载", client=TEXT),
        "tasks.delete": native(
            "tasks.delete",
            "L2",
            obj(("task_id",), task_id=TEXT, delete_files=BOOL),
            "删除下载任务",
            client=TEXT,
        ),
    },
    DATABASE: {
        "tables": native("tables", "L0", obj()),
        "schema": native("schema", "L0", obj(("table_name",), table_name=TEXT)),
        "query": native("query", "L0", obj(("sql",), sql=TEXT, limit=LIMIT, write={**BOOL, "const": False})),
        "write": native("write", "L2", obj(("sql",), sql=TEXT), "直接修改单条订阅，须先备份"),
    },
    LOG: {
        LOG: Operation(
            "L0", obj(("logfile",), logfile=literal("moviepilot.log"), tail=LIMIT, keyword=TEXT, level=TEXT)
        )
    },
    REPORT: {REPORT: Operation("L0", obj())},
}


# 限定到显式的媒体列。不接受 SQL 文件、注释、引号标识符、嵌套查询或任意函数。
COLUMNS = {
    "transferhistory": "id title year type date status src dest mode media_source media_id",
    "downloadhistory": "id title year type date path torrent_site media_source media_id",
    "subscribe": "id name type year season state search_interval media_source media_id",
}
SQL_ID = r"[a-z_][a-z_0-9]*"
SQL_READ = re.compile(
    rf"select +(?P<fields>count\( *\* *\)(?: +as +{SQL_ID})?|{SQL_ID}(?: *, *{SQL_ID})*)"
    rf" +from +(?P<table>{SQL_ID})"
    rf"(?: +where +(?P<where>{SQL_ID}) *(?:=|!=|<>|>=|<=|>|<) *(?:[0-9]+|'[\w .-]+'))?"
    rf"(?: +order +by +(?P<order>{SQL_ID})(?: +(?:asc|desc))?)?"
    r"(?: +limit +(?P<limit>[1-9][0-9]{0,2}))? *;?",
    re.IGNORECASE | re.ASCII,
)
SQL_WRITE = re.compile(
    r"update +subscribe +set +(?:state *= *'(?-i:[NRS])'|search_interval *= *[1-9][0-9]{0,2})"
    r" +where +id *= *[1-9][0-9]* *;?",
    re.IGNORECASE | re.ASCII,
)


def check_database(action, params, write):
    if action == "write":
        if not write or not SQL_WRITE.fullmatch(params["sql"]):
            raise Failure(Exit.SAFETY, "写入仅支持 --write 和按 id 修正单条订阅，请先核对备份")
    elif action == "schema" and params["table_name"] not in COLUMNS:
        raise Failure(Exit.SAFETY, "只允许查询媒体业务表结构")
    elif action == "query":
        sql = params["sql"]
        if re.fullmatch(r"select +1 *;?", sql, re.IGNORECASE | re.ASCII):
            return
        match = SQL_READ.fullmatch(sql)
        if match and int(match["limit"] or 100) <= 200:
            columns = COLUMNS.get(match["table"].lower(), "").split()
            fields = match["fields"].lower()
            names = [] if fields.startswith("count(") else re.split(" *, *", fields)
            names.extend(match[k].lower() for k in ("where", "order") if match[k])
            if columns and set(names) <= set(columns):
                return
        raise Failure(Exit.SAFETY, "默认只读，仅允许受限媒体 SELECT 单条查询，请查看操作参考")


def check_path(path):
    if (
        not path.startswith("/")
        or path == "/"
        or re.search(r"[\\*?\[\]]", path)
        or any(part in ("", ".", "..") for part in path.split("/")[1:])
    ):
        raise Failure(Exit.SAFETY, "需使用从服务查得的单一完整路径，禁止根目录、通配符和路径跳转")


def target_label(*parts):
    return ":".join(quote(str(part), safe="") for part in parts)


def target_and_impact(action, args, impact):
    """确认值同时标识目标和删除范围，不接受调用方自行填入的确认字段。"""
    query, body = args.get("query", {}), args.get("body", {})
    inner = args.get("arguments", {})
    if action == "transfer.history.delete":
        flags = [s for s in ("src", "dest") if query.get("delete" + s)]
        if flags:
            impact += "，同时永久删除" + "和".join("源文件" if s == "src" else "目标文件" for s in flags)
        return target_label("history", body["id"], *flags), impact
    if action == "tasks.delete":
        files = inner.get("delete_files", False)
        if files:
            impact += "及任务数据文件"
        return target_label(args["client"], inner["task_id"], "files" if files else "task"), impact
    if action == "write":
        return "DB-WRITE", impact
    if action in ("storage.delete", "transfer.file", "media.scrape"):
        item = body.get("fileitem", body)
        check_path(item["path"])
        if action == "media.scrape" and item["storage"] != args["path_params"]["storage"]:
            raise Failure(Exit.SAFETY, "存储标识不一致")
        if "target_path" in body:
            check_path(body["target_path"])
        parts = ["storage", item["storage"], item["path"]]
        for key in ("drive_id", "fileid"):
            if key in item:
                parts.extend((key, item[key]))
        return target_label(*parts), impact
    if action in ("tasks.start", "tasks.stop"):
        return target_label(args["client"], inner["task_id"]), impact
    if action == "library.scan":
        return target_label(args["server"]), impact
    if action == "subscription.add":
        return target_label(body["media_source"], body["media_id"]), impact
    if action == "subscription.update":
        if len(body) == 1:
            raise Failure(Exit.CONFIG, "请指定要更新的字段")
        return target_label("subscription", body["id"]), impact
    return "", impact


def tool_values(result):
    values = []
    if "structuredContent" in result:
        values.append(result["structuredContent"])
    for block in result.get("content", []):
        if block.get("type") == "text":
            try:
                values.append(json.loads(block["text"], object_pairs_hook=mcp_object))
            except json.JSONDecodeError:
                values.append(block["text"])
    return values


def check_permission(value):
    if isinstance(value, dict):
        if value.get("status_code") in (401, 403) or value.get("code") in (401, 403):
            raise Failure(Exit.PERMISSION, "MoviePilot 拒绝访问，请核对身份和操作权限")
        value = str(value.get("error", "")) + str(value.get("message", ""))
    if isinstance(value, str) and re.search(
        r"permission|forbidden|unauthorized|operation_unavailable|权限|未授权|已禁用(?:写操作|敏感读取)",
        value,
        re.IGNORECASE,
    ):
        raise Failure(Exit.PERMISSION, "操作不可用，请核对 MCP 权限及服务版本")


class MoviePilotHttp(HttpClient):
    """在公共 MCP 客户端丢弃 isError 详情前识别 MoviePilot 的只读拒绝。"""

    def request(self, *args, **kwargs):
        packet = super().request(*args, **kwargs)
        if kwargs.get("rpc") == "tools/call" and isinstance(packet, dict):
            result = packet.get("result")
            if isinstance(result, dict) and result.get("isError"):
                for value in tool_values(result):
                    check_permission(value)
        return packet


def business_result(result):
    """HTTP 和 MCP 均成功后，仍需识别文本块内的业务拒绝和不确定回执。"""
    values = tool_values(result)
    if not values:
        raise Failure(Exit.SERVICE, "缺少工具结果，请只读复核")
    for value in values:
        if not isinstance(value, dict):
            continue
        if value.get("success") is False or value.get("error"):
            check_permission(value)
            detail = str(value.get("error", "")) + str(value.get("message", ""))
            if "invalid_input" in detail:
                raise Failure(Exit.CONFIG, "参数不符合服务端 Schema，请查看 describe")
            raise remote_failure(value.get("code", 1), value)
        if value.get("execution_outcome") in ("unknown", "replayed", "failed"):
            raise Failure(Exit.SERVICE, "本次执行未确认成功，请只读复核，禁止重放")
    return values


def require_file(expected, actual):
    if not isinstance(actual, dict) or any(actual.get(k) != v for k, v in expected.items()):
        raise Failure(Exit.SAFETY, "服务端文件身份与请求不符，已停止")


def require_listing(values, file):
    """按完整文件名查询父目录，任何缺失、重名、截断或非文件结果都不得触发删除。"""
    for value in values:
        if (
            not isinstance(value, dict)
            or value.get("success") is not True
            or value.get("tool_result_truncated")
        ):
            raise Failure(Exit.SAFETY, "无法核实完整的存储列表")
        data = value.get("data")
        collection = value.get("collection", {})
        if not isinstance(data, list) or len(data) != 1 or not isinstance(collection, dict):
            raise Failure(Exit.SAFETY, "无法定位唯一文件，已停止删除")
        for counts in (value, collection):
            for key in ("total_count", "result_count"):
                if key in counts and (type(counts[key]) is not int or counts[key] != 1):
                    raise Failure(Exit.SAFETY, "存储列表计数不明确，已停止删除")
        require_file(file, data[0])


def check_destination(item, body):
    target, directory = item.get("target"), item.get("target_dir")
    if not isinstance(target, str) or (directory is not None and not isinstance(directory, str)):
        raise Failure(Exit.SAFETY, "无法核实归位目标路径")
    check_path(target)
    if directory is not None:
        check_path(directory)
        if not target.startswith(directory + "/"):
            raise Failure(Exit.SAFETY, "预览目标文件与目录不一致")
    root = body.get("target_path")
    if root and (
        not target.startswith(root + "/")
        or not directory
        or (directory != root and not directory.startswith(root + "/"))
    ):
        raise Failure(Exit.SAFETY, "预览目标超出指定目录或缺少目录信息")
    if "target_storage" in body and item.get("target_storage") != body["target_storage"]:
        raise Failure(Exit.SAFETY, "无法核实指定的目标存储")


def require_preview(values, body):
    source = body["fileitem"]
    for value in values:
        if (
            not isinstance(value, dict)
            or value.get("success") is not True
            or value.get("execution_outcome") not in (None, "success", "succeeded")
            or value.get("tool_result_truncated")
        ):
            raise Failure(Exit.SAFETY, "归位预览不完整，已停止")
        data = value.get("data")
        summary = data.get("summary") if isinstance(data, dict) else None
        items = data.get("items") if isinstance(data, dict) else None
        expected = {"total": 1, "success": 1, "failed": 0}
        if (
            not isinstance(summary, dict)
            or any(type(summary.get(k)) is not int or summary[k] != n for k, n in expected.items())
            or not isinstance(items, list)
            or len(items) != 1
            or not isinstance(items[0], dict)
        ):
            raise Failure(Exit.SAFETY, "未获得单项成功预览，已停止")
        item = items[0]
        if (
            item.get("source") != source["path"]
            or item.get("source_storage") != source["storage"]
            or item.get("success") is not True
            or item.get("error")
            or item.get("failure_stage")
            or item.get("overwrite_skipped", False) is not False
            or item.get("state") in ("skipped", "failed", "conflict")
        ):
            raise Failure(Exit.SAFETY, "未获得与源文件匹配的单项成功预览，已停止")
        if item.get("source_item") is not None or "fileid" in source or "drive_id" in source:
            require_file(source, item.get("source_item"))
        for key in ("media_source", "media_id", "season", "type_name", "transfer_type", "scrape"):
            if key in body and key in item and item[key] != body[key]:
                raise Failure(Exit.SAFETY, "归位预览与请求参数不一致")
        if "type_name" in body and item.get("type") is not None:
            labels = {"电影": "movie", "电视剧": "tv", "音乐": "music"}
            expected_type = body["type_name"].lower()
            actual_type = str(item["type"]).lower()
            if labels.get(expected_type, expected_type) != labels.get(actual_type, actual_type):
                raise Failure(Exit.SAFETY, "预览媒体类型与请求不一致")
        check_destination(item, body)


def visible_actions(tool, schema):
    """取实时 oneOf 和本地可用操作的交集，兼容只返回枚举的紧凑目录。"""
    selector = SELECTORS.get(tool)
    if not selector:
        return {tool: schema}
    choices = schema.get("properties", {}).get(selector, {}).get("enum")
    if choices is not None and (
        not isinstance(choices, list) or not all(isinstance(k, str) for k in choices)
    ):
        raise Failure(Exit.SERVICE, "上游操作枚举无效")
    if "oneOf" in schema:
        branches = {}
        for branch in schema["oneOf"]:
            name = branch["properties"][selector]["const"]
            if name in branches:
                raise Failure(Exit.SERVICE, "上游操作声明重复")
            if choices is None or name in choices:
                branches[name] = branch
        return branches
    if not isinstance(choices, list):
        raise Failure(Exit.SERVICE, "工具缺少操作 Schema，请检查 MoviePilot v3 接口")
    return {name: obj((selector,), **{selector: literal(name)}) for name in choices}


def branch_schema(branch, definitions):
    """只带回分支引用的定义，避免把全部上游模型塞进单项说明。"""
    pending, used = [branch], {}
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            ref = item.get("$ref", "")
            if ref.startswith("#/$defs/"):
                key = ref[8:]
                if key not in used:
                    used[key] = definitions[key]
                    pending.append(used[key])
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return {**branch, "$defs": used}


def effect(name, level):
    if level == "L2":
        return "destructive_write"
    if level == "L0":
        return "safe_read"
    return "reversible_write" if name.startswith(("subscription.", "tasks.")) else "external_side_effect"


class MoviePilot(Service):
    mcp_path = "/api/v1/mcp"
    spec = ConfigSpec(
        SKILL,
        "MP",
        aliases={
            "URL": ("MOVIEPILOT_MCP_URL", "MP_MCP_URL", "MOVIEPILOT_URL"),
            "API_KEY": ("MOVIEPILOT_MCP_KEY", "MOVIEPILOT_API_KEY"),
        },
    )

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = MoviePilotRedactor()

    def parse(self, argv):
        args = sys.argv[1:] if argv is None else argv
        if any(a.partition("=")[0] in ("--show-secrets", "--show_secrets") for a in args):
            raise Failure(Exit.SAFETY, "禁止显示密钥")
        # Python 3.9/3.10 不接受两个位置参数之间的选项（第二个参数为可选 JSON）。
        # 保留子命令的选项校验和帮助，仅统一排列顺序。
        flags = Parser(add_help=False, allow_abbrev=False)
        flags.add_argument("--client")
        flags.add_argument("--server")
        flags.add_argument("--write", action="store_true")
        options, rest = flags.parse_known_args(args)
        for key in ("client", "server"):
            if getattr(options, key) is not None:
                rest.append("--" + key + "=" + getattr(options, key))
        if options.write:
            rest.append("--write")
        return super().parse(rest)

    def headers(self):
        return {**super().headers(), "X-API-KEY": self.config.key}

    def connect(self):
        if not self.http:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            path = urlsplit(self.config.url).path
            for suffix in (self.mcp_path, "/api/v1"):
                if path.endswith(suffix):
                    self.config.url = self.config.url[: -len(suffix)]
                    break
            self.http = MoviePilotHttp(self.config, self.headers(), self.warn)
            self.mcp = McpClient(self.http, self.mcp_path, self.redactor)
            self.mcp.version = PROTOCOL

    def ensure_protocol(self):
        self.mcp.initialize()
        if self.mcp.version not in (PROTOCOL, "2025-06-18", "2024-11-05"):
            raise Failure(Exit.SERVICE, "服务返回不支持的 MCP 协议版本，请核对 MoviePilot v3")

    def doctor(self):
        checks, remediation = [], []
        code = Exit.OK
        step = "config"
        try:
            self.connect()
            checks.extend(
                [
                    {"name": "config", "ok": True, "sources": self.config.sources},
                    {"name": "url", "ok": True, "url": self.config.url},
                    {"name": "tls", "ok": True, "verify": self.config.verify},
                ]
            )
            if self.args.remote:
                step = "connection"
                info = self.inspect()
                checks.append({"name": step, "ok": True, **info})
                step = REPORT
                report = self.dispatch(REPORT, {})
                checks.append({"name": step, "ok": True, "result": report})
        except Failure as exc:
            code = exc.code
            checks.append({"name": step, "ok": False, "code": code})
            remediation.extend([str(exc), "核对 MoviePilot v3 地址、MP_API_KEY、TLS 和工具可见权限"])
            self.warn(exc)
        self.emit({"checks": checks, "remediation": remediation}, self.args.compact)
        return code

    def add_commands(self, commands):
        ops = commands.add_parser("ops")
        for name in ("prefix", "search", "effect", "filter"):
            ops.add_argument("--" + name, default="")
        ops.add_argument("--level", choices=("L0", "L1", "L2"))
        ops.add_argument("--json", action="store_true")
        for command in ("directories", "history", "queue", "search", "ls"):
            parser = commands.add_parser(command)
            parser.add_argument("--page", type=int, default=1)
            parser.add_argument("--count", type=int, default=20)
            if command == "ls":
                parser.add_argument("path")
                parser.add_argument("--storage", default="local")
            elif command == "search":
                parser.add_argument("title")
        commands.add_parser("libraries").add_argument("--server")
        logs = commands.add_parser("logs")
        logs.add_argument("--tail", type=int, default=50)
        logs.add_argument("--keyword")
        logs.add_argument("--level")
        commands.add_parser("db-tables")
        db = commands.add_parser("db", allow_abbrev=False)
        db.add_argument("sql")
        db.add_argument("--limit", type=int)
        for parser in (db, commands.choices["call"]):
            parser.allow_abbrev = False
            parser.add_argument("--write", action="store_true")
        api = commands.add_parser("api", allow_abbrev=False)
        api.add_argument("operation")
        api.add_argument("payload", nargs="?", default="{}")
        for option in ("query", "body", "path-params"):
            api.add_argument("--" + option)
        for command, instance in (("mediaserver", "server"), ("downloader", "client")):
            parser = commands.add_parser(command, allow_abbrev=False)
            parser.add_argument("action")
            parser.add_argument("payload", nargs="?", default="{}")
            parser.add_argument("--" + instance)

    def resolve(self, args):
        command = args.command
        if command == "call":
            return super().resolve(args)
        if command == "api":
            params = parse_arguments(args.payload)
            if "operation_id" in params:
                raise Failure(Exit.SAFETY, "不可覆盖操作名")
            for field in ("path_params", "query", "body"):
                if getattr(args, field) is not None:
                    if field in params:
                        raise Failure(Exit.CONFIG, "重复的参数组")
                    params[field] = parse_arguments(getattr(args, field))
            return API, {"operation_id": args.operation, **params}
        if command == "logs":
            params = {"logfile": "moviepilot.log", "tail": args.tail}
            for key in ("level", "keyword"):
                if getattr(args, key) is not None:
                    params[key] = getattr(args, key)
            return LOG, params
        if command == "db-tables":
            return DATABASE, {"action": "tables", "arguments": {}}
        if command == "db":
            inner = {"sql": args.sql}
            if not args.write or args.limit is not None:
                inner["limit"] = 100 if args.limit is None else args.limit
            return DATABASE, {"action": "write" if args.write else "query", "arguments": inner}
        if command in ("mediaserver", "libraries", "downloader"):
            tool, instance = (DOWNLOAD, "client") if command == "downloader" else (MEDIA, "server")
            params = {
                "action": getattr(args, "action", "libraries.list"),
                "arguments": parse_arguments(getattr(args, "payload", "{}")),
            }
            if getattr(args, instance) is not None:
                params[instance] = getattr(args, instance)
            return tool, params
        op = {
            "directories": "storage.settings",
            "history": "transfer.history",
            "queue": "transfer.queue",
            "ls": "storage.list",
            "search": "media.search",
        }[command]
        params = {"operation_id": op, "query": {"page": args.page, "count": args.count}}
        if command == "ls":
            params["body"] = {"path": args.path, "storage": args.storage}
        elif command == "search":
            params["query"]["title"] = args.title
        return API, params

    def discover(self):
        self.connect()
        self.ensure_protocol()
        for tool in self.mcp.tools():
            name = tool["name"]
            if name not in RULES:
                continue
            try:
                schema = tool["inputSchema"]
                if not isinstance(schema, dict):
                    raise TypeError
                branches = visible_actions(name, schema)
                actions = {key: op for key, op in RULES[name].items() if key in branches}
                if actions:
                    yield name, actions, branches, schema.get("$defs", {})
            except (KeyError, AttributeError, TypeError):
                raise Failure(Exit.SERVICE, "上游工具 Schema 格式无效") from None

    def catalog(self):
        tools = []
        for name, actions, _, _ in self.discover():
            level = self.args.level if self.args.command == "tools" else None
            levels = {k: op.level for k, op in actions.items() if not level or op.level == level}
            if levels:
                schemas = [actions[k].schema for k in levels]
                tools.append(
                    {
                        "name": name,
                        "level": max(levels.values()),
                        "levels": levels,
                        "inputSchema": schemas[0]
                        if len(schemas) == 1
                        else {"type": "object", "oneOf": schemas},
                    }
                )
        return tools

    def run(self):
        args = self.args
        if args.command == "ops":
            result = []
            for tool, actions, branches, _ in self.discover():
                if tool == API:
                    for key, op in actions.items():
                        description = branches[key].get("description", "")
                        kind = effect(key, op.level)
                        if (
                            key.startswith(args.prefix)
                            and args.filter.lower() in key.lower()
                            and args.search.lower() in (key + " " + description).lower()
                            and (not args.level or args.level == op.level)
                            and (not args.effect or args.effect == kind)
                        ):
                            result.append(
                                {"name": key, "level": op.level, "effect": kind, "description": description}
                            )
            return result
        if args.command == "describe" and args.target not in RULES:
            for name, actions, branches, definitions in self.discover():
                for key, op in actions.items():
                    if args.target in (key, name + "." + key):
                        return {
                            "name": key,
                            "tool": name,
                            "level": op.level,
                            "impact": op.impact,
                            "inputSchema": op.schema,
                            "upstream": branch_schema(branches[key], definitions),
                        }
            raise Failure(Exit.CONFIG, "未发现允许的操作")
        return super().run()

    def bridge_result(self, method, params):
        result = super().bridge_result(method, params)
        if method == "initialize" and params.get("protocolVersion") == PROTOCOL:
            result["protocolVersion"] = PROTOCOL
        return result

    def dispatch(self, name, arguments, bridge=False):
        if not isinstance(arguments, dict) or not isinstance(name, str):
            raise Failure(Exit.CONFIG, "需提供工具名和 JSON 对象")
        selector = SELECTORS.get(name)
        action = arguments.get(selector) if selector else name
        if not isinstance(action, str) or action not in RULES.get(name, {}):
            raise Failure(Exit.SAFETY, "未知或禁用的工具或操作")
        rule = RULES[name][action]
        reject_secrets(arguments)
        check_fields(arguments, rule.schema)
        write = getattr(self.args, "write", False)
        if write and (name != DATABASE or action != "write"):
            raise Failure(Exit.SAFETY, "--write 仅用于数据库写操作")
        if name == DATABASE:
            check_database(action, arguments.get("arguments", {}), write)
        if name == DOWNLOAD and action in ("tasks.start", "tasks.stop", "tasks.delete"):
            task = arguments["arguments"]["task_id"]
            if task.lower() == "all" or not re.fullmatch(r"[\w.-]+", task):
                raise Failure(Exit.SAFETY, "必须指定单个下载任务标识")
        if name == API:
            for group in (arguments.get("body", {}), arguments.get("query", {})):
                if ("media_source" in group) != ("media_id" in group) and action != "media.search":
                    raise Failure(Exit.CONFIG, "媒体来源和媒体标识须成对传入")
            if action == "transfer.file":
                arguments = {**arguments, "body": {**arguments["body"], "transfer_type": "copy"}}

        # 确认目标只能由通过校验的业务参数派生，绝不把本地控制字段发往服务端。
        target, impact = target_and_impact(action, arguments, rule.impact)
        level = rule.level
        if action == "transfer.file" and arguments["body"]["preview"]:
            level, impact = "L0", "仅请求服务端归位预览"
        operation = Operation(level, target=("target",) if target else (), impact=impact)
        self.connect()  # 只加载本地配置和 TLS 上下文，首次 MCP 调用才发起握手。
        plan = authorize(action, operation, {"target": target}, self.args, bridge)
        if self.args.dry_run:
            plan.update(tool=name, arguments=arguments, url=self.config.url, profile=self.args.profile)
            return plan
        return self.execute(name, arguments, operation)

    def execute(self, name, arguments, operation):
        self.ensure_protocol()
        if name == API and arguments["operation_id"] == "storage.delete":
            file = arguments["body"]
            parent, _, filename = file["path"].rpartition("/")
            folder = {"type": "dir", "storage": file["storage"], "path": parent or "/"}
            if "drive_id" in file:
                folder["drive_id"] = file["drive_id"]
            lookup = {"operation_id": "storage.list", "body": folder, "query": {"keyword": filename}}
            require_listing(business_result(self.mcp.call(API, lookup)), file)
        if name == API and arguments["operation_id"] == "transfer.file" and operation.level == "L1":
            preview = {**arguments, "body": {**arguments["body"], "preview": True}}
            result = self.mcp.call(API, preview)
            require_preview(business_result(result), preview["body"])
        response = super().execute(name, arguments, operation)
        result = response["result"] if self.args.raw else response
        business_result(result)
        return response


if __name__ == "__main__":
    raise SystemExit(MoviePilot().main())
