#!/usr/bin/env python3
# AUTO-GENERATED — DO NOT EDIT DIRECTLY
# Source SHA-256: ae088399c6c08f817d657d1f3148d0800cc1781e0137c5b16e195edfbb27b2d2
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

# ---- rollbook.py ----
"""Rollbook 清册。查询、提案与直接写入共用目标校验和写后复核。"""

import ipaddress
import json
import re
import shutil
import sys
from copy import deepcopy
from dataclasses import replace
from itertools import chain
from urllib.parse import urlsplit


SKILL = "rollbook"
UPSTREAM = "https://github.com/CosmoGao/rollbook"
PROTOCOL = "2025-03-26"
RULES = "rollbook://rules"
SCOPES = ("read", "propose", "write")
TEXT = {"type": "string"}
OBJECT = {"type": "object"}
REV = {"type": "integer", "minimum": 1}
BASE = {"type": "integer", "enum": [0]}
# v0.15.0 只在入参侧转换别名。相同的 kind 在不同资产类型下含义不同。
NOTE_KINDS = {"operations": "运维笔记", "incident": "故障", "decision": "决策", "todo": "待办"}
KINDS = [*NOTE_KINDS.values(), *NOTE_KINDS]
ASSET_ALIASES = {
    "status": {"active": "在用", "inactive": "停用", "planned": "计划中"},
    "source": {"manual": "人工", "auto_discovery": "自动发现"},
    "confidence": {"low": "低", "medium": "中", "high": "高"},
}
FIELD_ALIASES = {
    ("location", "kind"): {"site": "站点", "room": "房间", "rack": "机柜", "desk": "桌面"},
    ("host", "kind"): {
        "physical": "物理机",
        "nas": "NAS",
        "vm": "虚拟机",
        "virtual": "虚拟机",
        "lxc": "LXC",
        "container": "容器",
        "network_device": "网络设备",
        "smart_tv": "智能电视",
        "game_console": "游戏机",
        "media_player": "机顶盒与播放器",
        "audio_device": "音箱与音频设备",
        "camera_doorbell": "摄像头与门铃",
        "printer_scanner": "打印与扫描设备",
        "smart_home_hub": "智能家居中枢与网关",
        "appliance": "家电",
        "sensor_controller": "传感器与控制器",
        "other_device": "其他设备",
    },
    ("endpoint", "kind"): {
        "direct": "内网直连",
        "reverse_proxy": "反向代理",
        "cloudflare_tunnel": "Cloudflare Tunnel",
        "navigation_card": "导航页卡片",
    },
    ("note", "kind"): NOTE_KINDS,
    ("host", "net_role"): {
        "modem": "光猫",
        "main_router": "主路由",
        "secondary_router": "旁路由",
        "switch": "交换机",
        "ap": "AP",
    },
    ("ip", "assign"): {"static": "静态", "dhcp_reservation": "DHCP保留", "dynamic": "动态"},
    ("uplink", "public_ipv4"): {
        "none_or_cgnat": "无或CGNAT",
        "dynamic_public": "动态公网",
        "static_public": "固定公网",
        "unverified": "待核实",
    },
}
# 创建提案存储待审批的完整对象。未提交的可选字段和审计字段会带上零值。
CREATE_DEFAULTS = {
    "aliases": None,
    "tags": None,
    "status": "",
    "source": "",
    "confidence": "",
    "rev": 0,
    "created_by": "",
    "updated_by": "",
    "created_at": "0001-01-01T00:00:00Z",
    "updated_at": "0001-01-01T00:00:00Z",
}
ASSET_ID = re.compile(r"[a-z]+:[\w.-]+(?::[\w.-]+)*")
SECRET_MARKER = re.compile(r"(?i)rbk_[\w-]+|(?:cookie|credentials?)[\"']?\s*[:=][^\r\n]*")
SHORTCUTS = {
    "search": "search",
    "get": "get_asset",
    "service": "get_service",
    "site": "get_site",
    "host": "list_by_host",
    "network": "list_by_network",
    "topology": "topology",
    "changes": "get_changes",
    "outdated": "list_outdated",
    "rules": "rules",
    "propose-create": "propose_change",
    "propose-change": "propose_change",
    "propose-delete": "propose_change",
    "note": "record_note",
    "verify": "mark_verified",
    "create": "create",
    "update": "update",
}
ID_TYPES = {
    "get_service": ("service",),
    "get_site": ("location",),
    "list_by_host": ("host",),
    "list_by_network": ("network",),
    "topology": ("service", "host"),
}


def rollbook_op(fields=None, required=(), level="L0", impact="只读查询"):
    schema = {
        "type": "object",
        "properties": fields or {},
        "required": list(required),
        "additionalProperties": False,
    }
    return Operation(level, schema, ("id",) if "id" in required else (), impact)


EXISTING = {"id": TEXT, "rev": REV, "reason": TEXT}
NEW = {"object": OBJECT, "base_rev": BASE, "reason": TEXT}
PROPOSALS = {
    "create": rollbook_op(
        {**NEW, "action": {"enum": ["create"]}}, (*NEW, "action"), "L1", "创建提案，待网页审批"
    ),
    "update": rollbook_op(
        {**EXISTING, "patch": OBJECT, "action": {"enum": ["update"]}},
        (*EXISTING, "patch"),
        "L1",
        "修改提案，待网页审批",
    ),
    "delete": rollbook_op(
        {**EXISTING, "action": {"enum": ["delete"]}, "patch": {"enum": [{}]}},
        (*EXISTING, "action"),
        "L2",
        "删除提案，网页批准后删除资产，请核查引用和恢复点",
    ),
}
OPERATIONS = {
    "search": rollbook_op({"q": TEXT}, ("q",)),
    **{name: rollbook_op({"id": TEXT}, ("id",)) for name in ("get_asset", *ID_TYPES)},
    "topology": rollbook_op(
        {
            "id": TEXT,
            "depth": {"type": "integer", "enum": [0, 1, 2]},
            "view": {"type": "string", "enum": ["graph", "access"]},
        },
        ("id",),
    ),
    "get_changes": rollbook_op({"object_id": TEXT, "state": TEXT}),
    "list_outdated": rollbook_op(),
    "rules": rollbook_op(),
    "propose_change": Operation(
        "L1",
        {"type": "object", "oneOf": [op.schema for op in PROPOSALS.values()]},
        impact="创建和修改提案 L1，删除提案 L2，均需网页审批",
    ),
    "record_note": rollbook_op(
        {**EXISTING, "kind": {"type": "string", "enum": KINDS}, "body_md": TEXT},
        (*EXISTING, "kind", "body_md"),
        "L1",
        "立即追加笔记并增加目标修订号",
    ),
    "mark_verified": rollbook_op(EXISTING, EXISTING, "L1", "写入核实时间和核实人并增加修订号"),
    "create": rollbook_op(NEW, NEW, "L2", "直接创建资产，优先使用 propose-create"),
    "update": rollbook_op(
        {**EXISTING, "patch": OBJECT}, (*EXISTING, "patch"), "L2", "直接修改资产，优先使用 propose-change"
    ),
}


def unique_fields(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise Failure(Exit.SAFETY, "拒绝含重复字段的 JSON")
    return value


def read_object(text):
    try:
        data = json.loads(text, object_pairs_hook=unique_fields)
        if isinstance(data, dict):
            json.dumps(data, allow_nan=False)
            return data
    except ValueError:
        pass
    raise Failure(Exit.CONFIG, "请提供有效 JSON 对象")


def check_asset(value, create):
    allowed = {"name", "fields", "status", "source", "confidence", "aliases", "tags"}
    if create:
        allowed.update(("id", "type"))
        if not {"id", "type", "name", "fields"} <= value.keys() or not isinstance(value["id"], str):
            raise Failure(Exit.CONFIG, "创建须指定 object.id、type、name 和 fields")
        if value["type"] != value["id"].partition(":")[0]:
            raise Failure(Exit.CONFIG, "资产类型与 ID 不匹配")
    if not value or value.keys() - allowed:
        raise Failure(Exit.CONFIG, "请仅提供非空业务数据，不能指定修订号或审计字段")
    for key, item in value.items():
        if key == "fields":
            if (
                not isinstance(item, dict)
                or (not create and not item)
                or item.keys() & {"generated", "rev", "base_rev", "id", "verified_at", "verified_by"}
            ):
                raise Failure(Exit.CONFIG, "fields 必须是有效的业务字段对象")
        elif key in ("aliases", "tags"):
            if not isinstance(item, list) or not all(isinstance(v, str) for v in item):
                raise Failure(Exit.CONFIG, "别名和标签须为字符串数组")
        elif not isinstance(item, str) or not item.strip():
            raise Failure(Exit.CONFIG, "资产字段须为非空字符串")


def schema_matches(value, schema):
    """只处理发布版工具使用的 Schema 子集，含按资产类型选择的创建分支。"""
    types = {"string": str, "integer": int, "object": dict, "array": list, "boolean": bool}
    if not isinstance(schema, dict) or ("type" in schema and type(value) is not types.get(schema["type"])):
        return False
    if "enum" in schema and value not in schema["enum"] or "const" in schema and value != schema["const"]:
        return False
    if "oneOf" in schema and sum(schema_matches(value, s) for s in schema["oneOf"]) != 1:
        return False
    if "anyOf" in schema and not any(schema_matches(value, s) for s in schema["anyOf"]):
        return False
    if isinstance(value, list):
        return all(schema_matches(v, schema.get("items", {})) for v in value)
    if isinstance(value, dict):
        props = schema.get("properties", {})
        if set(schema.get("required", [])) - value.keys():
            return False
        if schema.get("additionalProperties") is False and value.keys() - props.keys():
            return False
        return all(schema_matches(v, props[k]) for k, v in value.items() if k in props)
    return True


class RollbookRedactor(Redactor):
    def text(self, value):
        return super().text(SECRET_MARKER.sub(MASK, value))


class AssetMissing(Failure):
    """仅精确的 not_found 工具错误可以证明新 ID 尚不存在。"""


def rollbook_packet(response, request_id):
    if response.headers.get_content_type() != "text/event-stream":
        return json.loads(response.read(), object_pairs_hook=unique_fields)
    # SSE 和 JSON 都在首次解码拦截重复字段，尤其是身份、错误码和修订号。
    lines = []
    for raw in chain(response, (b"\n",)):
        line = raw.decode("utf-8").rstrip("\r\n")
        if line.startswith("data:"):
            lines.append(line[5:].lstrip(" "))
        elif not line and lines:
            event = json.loads("\n".join(lines), object_pairs_hook=unique_fields)
            if isinstance(event, dict) and event.get("id") == request_id and "method" not in event:
                return event
            lines.clear()
    raise Failure(Exit.SERVICE, "未找到对应的 MCP 响应")


class RollbookHttp(HttpClient):
    def request(self, method, path, data=None, *, rpc=None, **options):
        # 在公共层丢弃错误正文前，识别 Rollbook 通过 HTTP 200 返回的业务码。
        if rpc == "tools/call":
            request_id = json.loads(data)["id"]

            def decode_packet(response):
                packet = rollbook_packet(response, request_id)
                if (
                    not isinstance(packet, dict)
                    or packet.get("jsonrpc") != "2.0"
                    or type(packet.get("id")) is not int
                    or packet["id"] != request_id
                ):
                    raise Failure(Exit.SERVICE, "无效的 Rollbook 响应")
                result = packet.get("result", {})
                if isinstance(result, dict) and "isError" in result and type(result["isError"]) is not bool:
                    raise Failure(Exit.SERVICE, "工具响应缺少有效状态")
                if "error" not in packet and isinstance(result, dict) and result.get("isError") is True:
                    detail = result.get("structuredContent", {})
                    code = detail.get("code") if isinstance(detail, dict) else None
                    if result.get("code", code) != code and code:
                        raise Failure(Exit.SERVICE, "工具错误码不一致")
                    code = code or result.get("code")
                    if code in ("forbidden", "unauthorized", "insufficient_scope"):
                        raise Failure(Exit.PERMISSION, "Key 权限不足或已失效，请核对 Agent 接入")
                    if (
                        code == "not_found"
                        and isinstance(detail, dict)
                        and detail.get("code") == code
                        and not (detail.keys() & {"id", "rev", "type"})
                    ):
                        raise AssetMissing(Exit.SERVICE, "未找到指定资产")
                if isinstance(result, dict) and not result.get("isError"):
                    record = result.get("structuredContent")
                    if result.get("code") or (
                        isinstance(record, dict)
                        and (record.get("code") or record.get("error") or record.get("success") is False)
                    ):
                        raise Failure(Exit.SERVICE, "工具状态与内容不一致")
                return packet

            options["decode"] = decode_packet
        return super().request(method, path, data, rpc=rpc, **options)


def release_version(value):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:\+[\w.-]+)?", str(value))
    if not match or tuple(map(int, match.groups())) < (0, 15, 0):
        raise Failure(Exit.CONFIG, "请部署或升级至 Rollbook v0.15.0+ 正式版")
    return tuple(map(int, match.groups()))


class RollbookService(Service):
    spec = ConfigSpec(
        SKILL, "ROLLBOOK", auth="KEY", aliases={"KEY": ("ROLLBOOK_API_KEY",)}, options=("SCOPE",)
    )
    mcp_path = "/mcp"
    operations = OPERATIONS

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = RollbookRedactor()
        self.tools_by_name = None
        self.scope = self.limit = None

    def add_commands(self, commands):
        for cmd, name in SHORTCUTS.items():
            parser = commands.add_parser(cmd, allow_abbrev=False)
            if cmd == "search":
                parser.add_argument("q")
            elif cmd == "changes":
                parser.add_argument("--pending", dest="state", action="store_const", const="待确认")
                parser.add_argument("--object-id")
            elif cmd in ("create", "propose-create"):
                parser.add_argument("object", type=read_object)
            elif cmd not in ("rules", "outdated"):
                parser.add_argument("id")
            if cmd == "topology":
                parser.add_argument("--depth", type=int)
                parser.add_argument("--view")
            if cmd in ("propose-change", "update"):
                parser.add_argument("patch", type=read_object)
            if cmd == "note":
                parser.add_argument("body_md")
                parser.add_argument("--kind", default="运维笔记")
            if self.operations[name].level != "L0":
                parser.add_argument("--reason", required=True)
                if cmd not in ("create", "propose-create"):
                    parser.add_argument("--rev", type=int, required=True)

    def resolve(self, args):
        if args.command == "call":
            return args.tool, read_object(args.arguments)
        name = SHORTCUTS[args.command]
        fields = (
            "q",
            "id",
            "depth",
            "view",
            "object_id",
            "state",
            "object",
            "patch",
            "kind",
            "body_md",
            "rev",
            "reason",
        )
        values = {k: vars(args)[k] for k in fields if vars(args).get(k) is not None}
        if "object" in values:
            values["base_rev"] = 0
        if name == "propose_change":
            values["action"] = {
                "propose-create": "create",
                "propose-change": "update",
                "propose-delete": "delete",
            }[args.command]
        return name, values

    def configure(self):
        if self.config is None:
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            if urlsplit(self.config.url).path.endswith(self.mcp_path):
                self.config.url = self.config.url.removesuffix(self.mcp_path)
        self.limit = self.config.options.get("SCOPE")
        if self.limit is not None and self.limit not in SCOPES:
            raise Failure(Exit.CONFIG, "ROLLBOOK_SCOPE 只允许 read、propose 或 write")

    def connect(self):
        self.configure()
        if self.mcp is None:
            self.http = RollbookHttp(self.config, self.headers(), self.warn)
            self.mcp = McpClient(self.http, self.mcp_path, self.redactor)
            self.mcp.version = PROTOCOL
        hello = self.mcp.initialize()
        info = hello.get("serverInfo", {})
        capabilities = hello.get("capabilities")
        if (
            self.mcp.version != PROTOCOL
            or not isinstance(info, dict)
            or info.get("name") != SKILL
            or not isinstance(capabilities, dict)
            or not isinstance(capabilities.get("tools"), dict)
        ):
            raise Failure(Exit.SERVICE, "请核实 Rollbook MCP 服务名、协议版本和工具能力")
        release_version(info.get("version"))
        self.scope = hello.get("auth_scope")
        if self.scope is not None and self.scope not in SCOPES:
            raise Failure(Exit.PERMISSION, "无法识别上游声明的 Key 权限")

    def catalog(self):
        self.connect()
        if self.tools_by_name is None:
            tools = {}
            for item in self.mcp.tools():
                name = item["name"]
                if name not in self.operations or name == "rules":
                    continue
                schema = item.get("inputSchema")
                if (
                    name in tools
                    or not isinstance(schema, dict)
                    or schema.get("type") != "object"
                    or not isinstance(schema.get("properties"), dict)
                    or not isinstance(schema.get("required", []), list)
                    or not all(
                        isinstance(k, str) and k in schema["properties"] for k in schema.get("required", [])
                    )
                    or not all(isinstance(v, dict) for v in schema["properties"].values())
                ):
                    raise Failure(Exit.SERVICE, "工具重复或上游 Schema 无效")
                op = self.operations[name]
                tools[name] = {
                    "name": name,
                    "level": op.level,
                    "description": op.impact,
                    "inputSchema": schema,
                    "localSchema": op.schema,
                }
                if name == "propose_change":
                    tools[name]["actionLevels"] = {k: v.level for k, v in PROPOSALS.items()}
                    # 不让按 L2 过滤的用户漏看删除提案。
                    if getattr(self.args, "level", None) == "L2":
                        tools[name]["level"] = "L2"
            if not tools:
                raise Failure(Exit.PERMISSION, "未发现可用的 Rollbook 工具")
            self.tools_by_name = tools
        return list(self.tools_by_name.values())

    def rules(self):
        packet = self.mcp._post("resources/read", {"uri": RULES})
        contents = packet["result"].get("contents")
        if (
            not isinstance(contents, list)
            or len(contents) != 1
            or not isinstance(contents[0], dict)
            or contents[0].get("uri") != RULES
            or not isinstance(contents[0].get("text"), str)
            or not contents[0]["text"].strip()
        ):
            raise Failure(Exit.SERVICE, "未能读取 Rollbook 规则")
        return packet

    def inspect(self):
        self.catalog()
        self.rules()
        return {
            "server_version": self.mcp.server["serverInfo"]["version"],
            "auth_scope": self.scope or "unknown",
            "verified_read": True,
            "local_limit": self.limit,
            "tool_count": len(self.tools_by_name),
            "protocol_version": self.mcp.version,
            "stateful": bool(self.mcp.session_id),
        }

    def doctor(self):
        # 本机只探测命令是否在 PATH 中，不运行未知程序或读取其他客户端配置。
        checks = [{"name": "official_cli", "available": bool(shutil.which("rollbook")), "required": False}]
        remediation = []
        step = "config"
        code = Exit.OK
        try:
            self.configure()
            checks.append(
                {
                    "name": step,
                    "ok": True,
                    "sources": self.config.sources,
                    "url": self.config.url,
                    "tls_verify": self.config.verify,
                }
            )
            step = "version"
            public = HttpClient(self.config, {}, self.warn).request("GET", "/api/version", readonly=True)
            version = release_version(public.get("version") if isinstance(public, dict) else None)
            checks.append({"name": step, "ok": True, "version": public["version"]})
            step = "mcp"
            info = self.inspect()
            if release_version(info["server_version"]) != version:
                raise Failure(Exit.CONFIG, "版本端点与 MCP 版本不一致，请检查反向代理")
            checks.append({"name": step, "ok": True, **info})
            if not self.scope:
                remediation.append("已验证读取规则。上游未声明 Key 等级，请在「Agent 接入」核对写权限")
        except Failure as exc:
            code = exc.code
            checks.append({"name": step, "ok": False, "code": code})
            remediation.extend(
                [
                    str(exc),
                    f"按 {UPSTREAM} 部署 v0.15.0+，在「Agent 接入」签发最小权限 Key",
                    "配置 ROLLBOOK_URL 和 ROLLBOOK_KEY 后重试。无需安装 Go CLI",
                ]
            )
            self.warn(exc)
        self.emit({"checks": checks, "remediation": remediation}, self.args.compact)
        return code

    def bridge(self):
        # 公共桥接用标准解码器，无法在字典覆盖前检查重复的 action、id、rev。
        if self.args.raw:
            raise Failure(Exit.CONFIG, "stdio 仅支持标准 JSON-RPC 输出")
        for line in sys.stdin:
            reply = {"jsonrpc": "2.0", "id": None}
            try:
                request = read_object(line)
                if request.get("jsonrpc") != "2.0":
                    raise ValueError
                if "id" not in request:
                    continue
                if type(request["id"]) not in (str, int):
                    raise ValueError
                reply["id"] = request["id"]
                params = request.get("params", {})
                reply["result"] = self.bridge_result(request["method"], params)
            except Failure as exc:
                reply["error"] = {"code": -32000 - exc.code, "message": str(exc)}
            except (ValueError, KeyError, TypeError, AttributeError):
                reply["error"] = {"code": -32600, "message": "无效请求"}
            self.emit(reply, compact=True)

    def policy(self, name, arguments):
        op = super().policy(name, arguments)
        if name == "propose_change" and isinstance(arguments, dict):
            action = arguments.get("action", "update")
            if not isinstance(action, str) or action not in PROPOSALS:
                raise Failure(Exit.SAFETY, "不允许此提案动作")
            if action == "delete" and (
                arguments.keys() - PROPOSALS[action].schema["properties"].keys()
                or arguments.get("patch", {}) != {}
            ):
                raise Failure(Exit.SAFETY, "删除提案不得夹带其他操作")
            op = PROPOSALS[action]
        return op

    def dispatch(self, name, arguments, bridge=False):
        op = self.policy(name, arguments)
        if not op or not isinstance(arguments, dict):
            raise Failure(Exit.SAFETY, "仅允许白名单工具及对象参数")
        self.configure()
        reject_secrets(arguments)
        encoded = json.dumps(arguments, ensure_ascii=False)
        if SECRET_MARKER.search(encoded) or any(v in encoded for v in self.redactor.values):
            raise Failure(Exit.SAFETY, "拒绝在参数中传递凭据")
        # 创建的确认目标只能来自 object.id，不允许另一个顶层 ID 改写它。
        checked = arguments
        if "object" in op.schema["properties"]:
            asset = arguments.get("object")
            if not isinstance(asset, dict):
                raise Failure(Exit.CONFIG, "创建须提供资产对象")
            check_asset(asset, True)
            if "id" in arguments and (name != "propose_change" or arguments["id"] != asset["id"]):
                raise Failure(Exit.SAFETY, "创建目标与资产 ID 不一致")
            checked = {**arguments, "id": asset["id"]}
            schema = {**op.schema, "properties": {**op.schema["properties"], "id": TEXT}}
            op = replace(op, target=("id",), schema=schema)
        for key in ("id", "object_id"):
            if key in checked:
                value = checked[key]
                if not isinstance(value, str) or not ASSET_ID.fullmatch(value):
                    raise Failure(Exit.CONFIG, "请指定唯一的 type:名称 形式资产 ID")
                kind = value.partition(":")[0]
                if name in ID_TYPES and kind not in ID_TYPES[name]:
                    raise Failure(Exit.CONFIG, "资产 ID 与查询类型不一致")
                if op.level != "L0" and kind in ("change", "context", "note"):
                    raise Failure(Exit.SAFETY, "不允许直接修改审计、上下文或笔记对象")
        plan = authorize(name, op, checked, self.args, bridge)
        if "patch" in arguments and arguments.get("action") != "delete":
            check_asset(arguments["patch"], False)
        if "rev" in arguments and not 1 <= arguments["rev"] < 2**63:
            raise Failure(Exit.CONFIG, "请提供刚读取的正整数 rev")
        if any(isinstance(v, str) and not v.strip() for v in arguments.values()):
            raise Failure(Exit.CONFIG, "参数不可为空白")
        reason = arguments.get("reason", "").strip()
        if op.level != "L0" and (
            len(reason) < 4 or reason.lower() in ("update", "test", "修改资产", "replace_me")
        ):
            raise Failure(Exit.CONFIG, "reason 须描述具体事实依据")
        if op.level == "L1" and self.args.confirm is not None and self.args.confirm != plan["target"]:
            raise Failure(Exit.SAFETY, "确认值与目标不一致")
        if self.args.dry_run:
            return {**plan, "arguments": arguments, "url": self.config.url, "profile": self.args.profile}
        self.connect()
        return self.execute(name, arguments, op)

    def require_access(self, name):
        if name not in self.tools_by_name:
            raise Failure(Exit.PERMISSION, "服务未提供此工具，请核对版本和 Key 权限")
        if self.operations[name].level == "L0":
            return
        required = "propose" if name in ("propose_change", "record_note") else "write"
        for scope in (self.scope, self.limit):
            if scope and SCOPES.index(scope) < SCOPES.index(required):
                raise Failure(Exit.PERMISSION, f"当前权限不足，操作需要 {required}，请核实 Key 和本地限制")
        # v0.15 的 create 在提议级 Key 下会另建一条提案，不能把它当作权限探针。
        if name == "create" and not self.scope and self.limit != "write":
            raise Failure(
                Exit.PERMISSION, "请优先用 propose-create。直接创建前请核实 Key 并声明 ROLLBOOK_SCOPE=write"
            )

    def check_call(self, name, arguments):
        self.require_access(name)
        schema = self.tools_by_name[name]["inputSchema"]
        if "kind" in arguments.get("patch", {}).get("fields", {}) and release_version(
            self.mcp.server["serverInfo"]["version"]
        ) == (0, 15, 0):
            catalog = self.tools_by_name.get("propose_change", self.tools_by_name.get("create", {}))
            objects = catalog.get("inputSchema", {}).get("properties", {}).get("object", {})
            schema = typed_patch_schema(schema, objects, arguments["id"].partition(":")[0])
        if arguments.keys() - schema["properties"].keys() or not schema_matches(arguments, schema):
            raise Failure(Exit.CONFIG, "参数与上游 Schema 不匹配，请重新查看 describe")

    def asset(self, target):
        args = {"id": target}
        self.check_call("get_asset", args)
        record = self.mcp.call("get_asset", args).get("structuredContent")
        if (
            not isinstance(record, dict)
            or record.get("id") != target
            or record.get("type") != target.partition(":")[0]
            or type(record.get("rev")) is not int
            or record["rev"] < 1
        ):
            raise Failure(Exit.SERVICE, "无法核实资产 ID、类型或修订号")
        return record

    def preflight(self, target, arguments):
        if "object" in arguments:
            try:
                self.asset(target)
            except AssetMissing:
                return
            raise Failure(Exit.CONFLICT, "新 ID 已存在，停止创建，请核实清册")
        current = self.asset(target)
        if current["rev"] != arguments["rev"]:
            raise Failure(Exit.CONFLICT, "rev 与清册不符，重新读取并核对差异后再决定")

    def verify_diff(self, target, action, arguments, diff):
        if isinstance(diff, str):
            diff = stored_json(diff)
        if not isinstance(diff, dict):
            raise Failure(Exit.SERVICE, "提案缺少有效差异")
        expected = expected_change(target, arguments)
        if action == "create":
            for key, default in CREATE_DEFAULTS.items():
                if key in diff and key not in expected:
                    expected[key] = default
            # v0.15.0 会补全 IP 所属网段。显式指定的网段仍须严格相等。
            fields = expected["fields"]
            if (
                target.startswith("ip:")
                and "network_id" not in fields
                and isinstance(diff.get("fields"), dict)
            ):
                network = diff["fields"].get("network_id")
                if (
                    not isinstance(network, str)
                    or not network.startswith("network:")
                    or not ASSET_ID.fullmatch(network)
                ):
                    raise Failure(Exit.SERVICE, "提案缺少自动匹配的网段")
                record = self.asset(network)
                try:
                    if ipaddress.ip_address(fields["address"]) not in ipaddress.ip_network(
                        record["fields"]["cidr"]
                    ):
                        raise ValueError
                except (KeyError, TypeError, ValueError):
                    raise Failure(Exit.SERVICE, "提案中的自动匹配网段与请求地址不符") from None
                fields["network_id"] = network
        if not same_json(diff, expected):
            raise Failure(Exit.SERVICE, "提案实际差异与请求不符")

    def verify_write(self, name, target, arguments, receipt):
        if not isinstance(receipt, dict) or not isinstance(receipt.get("id"), str):
            raise Failure(Exit.SERVICE, "缺少写入回执")
        identity = receipt["id"]
        base = arguments.get("rev", 0)
        if name == "propose_change" or (name == "create" and receipt.get("state") == "待确认"):
            action = arguments.get("action", "create" if name == "create" else "update")
            asset_type = target.partition(":")[0]
            if not ASSET_ID.fullmatch(identity) or not identity.startswith("change:"):
                raise Failure(Exit.SERVICE, "缺少有效提案号")
            if (
                receipt.keys() - {"id", "state", "action"}
                or receipt.get("state", "待确认") != "待确认"
                or receipt.get("action", action) != action
            ):
                raise Failure(Exit.SERVICE, "提案回执与待确认动作不符")
            change = self.asset(identity).get("fields", {})
            if (
                not isinstance(change, dict)
                or change.get("object_id") != target
                or change.get("action") != action
                or type(change.get("base_rev")) is not int
                or change["base_rev"] != base
                or change.get("state") != "待确认"
                or change.get("object_type", asset_type) != asset_type
                or change.get("reason", arguments["reason"]) != arguments["reason"]
            ):
                raise Failure(Exit.SERVICE, "提案目标、修订、依据或审批状态不符")
            self.verify_diff(target, action, arguments, change.get("diff_json"))
            return {"target": target, "change_id": identity, "state": "待确认", "applied": False}
        if "state" in receipt and receipt["state"] != "已生效":
            raise Failure(Exit.SERVICE, "上游未确认写入已生效")
        if name == "record_note":
            if not ASSET_ID.fullmatch(identity) or not identity.startswith("note:"):
                raise Failure(Exit.SERVICE, "缺少有效笔记号")
            fields = self.asset(identity).get("fields", {})
            if (
                not isinstance(fields, dict)
                or fields.get("target_id") != target
                or fields.get("body_md") != arguments["body_md"]
                or fields.get("kind") != canonical_value(arguments["kind"], NOTE_KINDS)
            ):
                raise Failure(Exit.SERVICE, "笔记与请求不符")
        elif (
            identity != target
            or type(receipt.get("rev")) is not int
            or receipt["rev"] != base + 1
            or receipt.get("type") != target.partition(":")[0]
        ):
            raise Failure(Exit.SERVICE, "写入回执目标或修订号不符")
        current = self.asset(target)
        if current["rev"] != base + 1:
            raise Failure(Exit.CONFLICT, "复查时资产修订号已变化")
        if name == "mark_verified" and (
            not current.get("verified_at") or current["verified_at"] != receipt.get("verified_at")
        ):
            raise Failure(Exit.SERVICE, "核实时间与回执不符")
        if name in ("create", "update"):
            expected = expected_change(target, arguments)
            for record in (receipt, current):
                if not matches_asset(record, expected):
                    raise Failure(Exit.SERVICE, "回执或回读的资产字段与请求不符")
        return {"target": target, "id": identity, "state": "已生效", "applied": True, "rev": current["rev"]}

    def execute(self, name, arguments, operation):
        if name == "rules":
            packet = self.rules()
            if self.args.command == "stdio":
                return {"content": [{"type": "text", "text": packet["result"]["contents"][0]["text"]}]}
            return packet if self.args.raw else packet["result"]
        self.catalog()
        target = arguments.get("id")
        wire = dict(arguments)
        if "object" in wire:
            target = wire["object"]["id"]
        if name == "propose_change":
            # 发布版 Schema 对创建也要求 id，对删除也要求 patch。两者均从已校验的参数构造。
            wire["id"] = target
            if wire.get("action") == "delete":
                wire["patch"] = {}
        self.check_call(name, wire)
        if operation.level == "L0":
            return super().execute(name, wire, operation)
        self.preflight(target, arguments)
        self.warn(operation.impact)
        try:
            packet = self.mcp.call(name, wire, raw=True)
            receipt = write_receipt(packet["result"])
            audit = self.verify_write(name, target, arguments, receipt)
        except Failure:
            self.warn("未能确认结果，请先查 changes 与目标现状，勿自动重放")
            raise
        if name == "create" and not audit["applied"]:
            raise Failure(
                Exit.PERMISSION, f"上游只生成待确认提案 {audit['change_id']}，未直接创建，请勿重复提交"
            )
        if self.args.raw:
            self.warn(audit["state"])
            return packet
        result = packet["result"]
        return {
            **result,
            "audit": audit,
            "content": [{"type": "text", "text": json.dumps(audit, ensure_ascii=False)}],
        }


def typed_patch_schema(schema, objects, asset_type):
    # v0.15.0 把各类型的同名字段合入 patch，kind 可能被另一类资产的整组枚举覆盖。
    # 只识别已知的完整枚举，且必须在本次发现的 object 分支中核实目标类型的声明。
    try:
        kind = schema["properties"]["patch"]["properties"]["fields"]["properties"]["kind"]
        enum = kind.get("enum")
        if kind.get("type") != "string" or not isinstance(enum, list):
            return schema
        known = {
            typ: set(mapping) | set(mapping.values())
            for (typ, field), mapping in FIELD_ALIASES.items()
            if field == "kind"
        }
        if set(enum) not in known.values() or set(enum) == known.get(asset_type):
            return schema
        branches = [
            b["properties"] for b in objects["oneOf"] if b["properties"]["type"]["const"] == asset_type
        ]
        if len(branches) != 1:
            return schema
        specific = branches[0]["fields"]["properties"]["kind"]
        if (
            specific.get("type") != "string"
            or set(specific.get("enum", ())) != known.get(asset_type, set())
            or specific.keys() - {"type", "description", "enum"}
        ):
            return schema
    except (AttributeError, KeyError, TypeError):
        return schema
    checked = deepcopy(schema)
    rule = checked["properties"]["patch"]["properties"]["fields"]["properties"]["kind"]
    if "enum" in specific:
        rule["enum"] = specific["enum"]
    else:
        del rule["enum"]
    return checked


def canonical_value(value, aliases):
    return aliases.get(value.lower(), value) if isinstance(value, str) else value


def expected_change(target, arguments):
    asset_type = target.partition(":")[0]
    requested = arguments.get("object", arguments.get("patch", {}))
    expected = {k: canonical_value(v, ASSET_ALIASES.get(k, {})) for k, v in requested.items()}
    if "fields" in requested:
        expected["fields"] = {
            k: canonical_value(v, FIELD_ALIASES.get((asset_type, k), {}))
            for k, v in requested["fields"].items()
        }
    return expected


def same_json(actual, expected):
    # Python 的 True == 1，不能据此确认修订或嵌套字段。
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, dict):
        return actual.keys() == expected.keys() and all(same_json(actual[k], v) for k, v in expected.items())
    if isinstance(actual, list):
        return len(actual) == len(expected) and all(same_json(a, b) for a, b in zip(actual, expected))
    return actual == expected


def stored_json(text):
    try:
        return json.loads(text, object_pairs_hook=unique_fields)
    except (ValueError, Failure):
        raise Failure(Exit.SERVICE, "无法核实上游返回的 JSON 字段") from None


def write_receipt(result):
    receipt = result.get("structuredContent")
    # v0.15.0 在文本中也返回同一份 JSON。原始输出不能带出另一份相互矛盾的回执。
    if "content" in result:
        items = result["content"]
        if (
            not isinstance(items, list)
            or len(items) != 1
            or not isinstance(items[0], dict)
            or items[0].get("type") != "text"
            or not isinstance(items[0].get("text"), str)
            or not same_json(stored_json(items[0]["text"]), receipt)
        ):
            raise Failure(Exit.SERVICE, "写入文本与结构化回执不符")
    return receipt


def matches_asset(record, expected):
    for key, value in expected.items():
        if key != "fields":
            if key not in record or not same_json(record[key], value):
                return False
            continue
        fields = record.get("fields")
        if not isinstance(fields, dict) or value.keys() - fields.keys():
            return False
        for field, requested in value.items():
            actual = fields[field]
            # 资产回读时，数据库中的 JSON 业务字段可为序列化文本。
            if field.endswith("_json") and isinstance(actual, str) and isinstance(requested, (list, dict)):
                actual = stored_json(actual)
            if not same_json(actual, requested):
                return False
    return True


if __name__ == "__main__":
    raise SystemExit(RollbookService().main())
