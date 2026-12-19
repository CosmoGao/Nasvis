#!/usr/bin/env python3
# AUTO-GENERATED — DO NOT EDIT DIRECTLY
# Source SHA-256: 662e8b0f227ac0fbdde5f8dfa75aae7a417fe58e03d3a368029651aeeeabe619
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

# ---- qnap_mcp.py ----
"""QNAP MCP 的本地操作范围与 HBS 任务预检。"""

import json
import re
from dataclasses import replace
from itertools import chain
from urllib.parse import quote, urlsplit


SKILL = "qnap-mcp"

# 只开放明确的工具和参数。服务端注解、描述及新增工具都不能扩大这个集合。
TEXT = {"type": "string"}
FLAG = {"type": "boolean"}
NUMBER = {"type": "integer"}
PAGE = {"limit": NUMBER, "offset": NUMBER}
JOB = {"job_id": TEXT}
JOB_FIELDS = {"source_path": TEXT, "destination_path": TEXT, "account_id": TEXT, "delete_extra_files": FLAG}
SCAN_IMPACT = "扫描会增加磁盘 I/O 与 CPU 负载，请避开备份和业务高峰"
SYNC_IMPACT = "会改变同步范围，delete_extra_files 可能删除目标端额外文件，请核实恢复点"


def qnap_op(fields=None, required=(), *, level="L0", target=(), impact=""):
    schema = {
        "type": "object",
        "properties": fields or {},
        "required": list(required),
        "additionalProperties": False,
    }
    return Operation(level, schema, target, impact)


def job_change(create):
    if create:
        fields = {"job_name": TEXT, **JOB_FIELDS}
        required = ("job_name", "source_path", "destination_path")
    else:
        fields = {**JOB, **JOB_FIELDS}
        required = ("job_id",)
    return qnap_op(fields, required, level="L2", target=required[:1], impact=SYNC_IMPACT)


SHORTCUTS = {
    "storages": "list_storages",
    "disks": "list_disks",
    "shares": "list_shared_folder",
    "sysinfo": "get_system_info",
    "hbs-jobs": "hbs_list_jobs",
    "hbs-accounts": "hbs_list_accounts",
    "files": "list_files",
    "logs": "list_event_logs",
    "apps": "appcenter_list_apps",
    "security-report": "get_securitycenter_report",
}

QNAP_OPERATIONS = {
    **{
        name: qnap_op()
        for name in (
            "list_storages",
            "get_system_info",
            "get_system_server_name",
            "query_load_avg",
            "query_top_processes",
            "check_firmware_update",
            "appcenter_list_apps",
            "list_power_schedule",
            "hbs_list_accounts",
            "list_online_users",
            "get_log_config",
            "get_securitycenter_report",
            "get_security_policy_detail",
            "securitycheckup_scan_report",
            "malware_scan_report",
            "antivirus_scan_report",
            "list_photo_facets",
        )
    },
    **{
        name: qnap_op(PAGE)
        for name in (
            "list_event_logs",
            "list_access_logs",
            "get_qvr_logs",
            "list_users",
            "list_groups",
            "list_file_tasks",
            "list_albums",
            "list_photos",
        )
    },
    "list_disks": qnap_op({"include_health": FLAG, "include_attributes": FLAG}),
    "get_pool_usage_history": qnap_op({"pool_id": TEXT}, ("pool_id",)),
    "get_qts_volume_usage_history": qnap_op({"volume_id": TEXT}, ("volume_id",)),
    "list_shared_folder": qnap_op({"detailed": FLAG}),
    "get_shared_folder": qnap_op({"name": TEXT}, ("name",)),
    "get_shared_folder_permission_acl": qnap_op({"name": TEXT}, ("name",)),
    "get_shared_folder_permission_details": qnap_op({"name": TEXT}, ("name",)),
    "get_subfolder_permission_acl": qnap_op({"path": TEXT}, ("path",)),
    "list_files": qnap_op({"path": TEXT, **PAGE}, ("path",)),
    "search_files": qnap_op({"path": TEXT, "keyword": TEXT, **PAGE}, ("keyword",)),
    "hbs_list_jobs": qnap_op({"type": TEXT, "resolve_accounts": FLAG}),
    "hbs_get_job": qnap_op(JOB, ("job_id",)),
    "hbs_get_job_history": qnap_op({**JOB, **PAGE}, ("job_id",)),
    "hbs_list_logs": qnap_op({**JOB, **PAGE}),
    "hbs_browse_folders": qnap_op({"account_id": TEXT, "path": TEXT}, ("account_id",)),
    "hbs_start_job": qnap_op(
        JOB,
        ("job_id",),
        level="L1",
        target=("job_id",),
        impact="启动将增加磁盘 I/O 和网络负载，按现有任务配置重新定级",
    ),
    "hbs_stop_job": qnap_op(
        JOB,
        ("job_id",),
        level="L1",
        target=("job_id",),
        impact="中止当前传输，需复查未完成文件",
    ),
    "securitycheckup_scan": qnap_op(level="L1", impact=SCAN_IMPACT),
    "malware_scan": qnap_op(level="L1", impact=SCAN_IMPACT),
    "hbs_create_backup_job": job_change(True),
    "hbs_create_sync_job": job_change(True),
    "hbs_modify_job": job_change(False),
    "generate_share_link": qnap_op(
        {"path": TEXT, "expiry_days": NUMBER},
        ("path",),
        level="L2",
        target=("path",),
        impact="外链会扩大文件访问范围，请核对有效期和撤销方式",
    ),
    "set_security_policy": qnap_op(
        {"policy": {"type": "string", "enum": ["auto_block", "network_access_protection"]}, "enabled": FLAG},
        ("policy", "enabled"),
        level="L2",
        target=("policy",),
        impact="安全策略可影响网络访问，请先确认备用管理通道和恢复办法",
    ),
}


def unsafe_job():
    return Failure(Exit.SAFETY, "无法核实 HBS 任务目标或删改配置，已停止。请只读检查 hbs_get_job")


def qnap_object(pairs):
    # 先检查原始键值对，避免同名字段覆盖前面的删改策略。
    record = dict(pairs)
    if len(record) != len(pairs):
        raise Failure(Exit.SAFETY, "MCP 工具响应含重复字段，已停止，请核实上游结果")
    return record


def decode_qnap_call(response, request_id):
    """工具响应在首次解码时检查每层对象，包括 SSE 事件内的 structuredContent。"""
    if response.headers.get_content_type() != "text/event-stream":
        return json.loads(response.read(), object_pairs_hook=qnap_object)

    # 拼接同一事件的多行 data，流结束时也检查最后一个未带空行的事件。
    data = []
    for raw in chain(response, (b"\n",)):
        line = raw.decode("utf-8").rstrip("\r\n")
        if line.startswith("data:") and line[5:].strip():
            data.append(line[5:].lstrip(" "))
        elif not line and data:
            message = json.loads("\n".join(data), object_pairs_hook=qnap_object)
            if isinstance(message, dict) and message.get("id") == request_id and "method" not in message:
                return message
            data.clear()
    raise Failure(Exit.SERVICE, "未收到对应的 SSE 工具响应")


class QnapHttpClient(HttpClient):
    def request(self, method, path, data=None, *, rpc=None, **options):
        # 只替换 tools/call 解码，握手、会话、错误处理和重试规则仍由公共客户端负责。
        if rpc == "tools/call":
            request_id = json.loads(data)["id"]
            options["decode"] = lambda response: decode_qnap_call(response, request_id)
        return super().request(method, path, data, rpc=rpc, **options)


class QnapRedactor(Redactor):
    # Cookie 可包含多对分号分隔的值。保留日志前缀和后续行，遮蔽本行剩余内容。
    private_field = re.compile(r"""(?i)(?<![\w-])[\w-]*(?:cookie|credentials?)["']?[ \t]*[:=][^\r\n]*""")

    def text(self, value):
        return super().text(self.private_field.sub(MASK, value))


def deletion_flags(record, job_id):
    if (
        not isinstance(record, dict)
        or record.get("success", True) is not True
        or record.get("ok", True) is not True
        or record.get("error")
        or record.get("isError")
        or record.get("status") in ("error", "failed")
    ):
        raise unsafe_job()
    if record.get("job_id", job_id) != job_id or record.get("id", job_id) != job_id:
        raise unsafe_job()
    for key, value in record.items():
        if key == "delete_extra_files":
            if type(value) is not bool:
                raise unsafe_job()
            yield value
        elif key in (
            "data",
            "result",
            "job",
            "config",
            "options",
            "settings",
            "sync",
            "sync_options",
            "policy",
        ):
            yield from deletion_flags(value, job_id)
        elif isinstance(value, (dict, list)) or (
            value is not False and re.search("delete|remove|overwrite|purge", key, re.IGNORECASE)
        ):
            # 不从未知子树推断当前配置，也不忽略未识别的删改开关。
            raise unsafe_job()


def job_risk(result, job_id):
    """只从单任务的明确配置判断风险。缺字段、格式不明或多份结果矛盾均停止。"""
    records = []
    if "structuredContent" in result:
        records.append(result["structuredContent"])
    content = result.get("content", [])
    if not isinstance(content, list) or len(content) > 1:
        raise unsafe_job()
    for item in content:
        if not isinstance(item, dict) or item.get("type") != "text":
            raise unsafe_job()
        try:
            records.append(json.loads(item.get("text"), object_pairs_hook=qnap_object))
        except (ValueError, TypeError):
            raise unsafe_job() from None

    decisions = [set(deletion_flags(record, job_id)) for record in records]
    if not decisions or any(len(values) != 1 or values != decisions[0] for values in decisions):
        raise unsafe_job()
    return True in decisions[0]


class QnapService(Service):
    spec = ConfigSpec(
        "qnap",
        "QNAP",
        aliases={
            "URL": ("QNAP_MCP_URL",),
            "API_KEY": ("QNAP_MCP_API_KEY", "QNAP_MCP_KEY"),
        },
    )
    mcp_path = "/mcp"
    operations = QNAP_OPERATIONS

    def _reset_invocation(self):
        super()._reset_invocation()
        self.redactor = QnapRedactor()

    def add_commands(self, commands):
        for name in SHORTCUTS:
            parser = commands.add_parser(name, allow_abbrev=False)
            if name == "disks":
                parser.add_argument("--health", action="store_true", dest="include_health")
                parser.add_argument("--attrs", action="store_true", dest="include_attributes")
            elif name == "shares":
                parser.add_argument("--detailed", action="store_true")
            elif name == "hbs-jobs":
                parser.add_argument("--type")
                parser.add_argument("--resolve-accounts", action="store_true")
            elif name == "files":
                parser.add_argument("path")
            elif name == "logs":
                parser.add_argument("--kind", choices=("event", "access"), default="event")
            if name in ("files", "logs"):
                parser.add_argument("--limit", type=int, default=50)
                parser.add_argument("--offset", type=int, default=0)

    def resolve(self, args):
        if args.command == "call":
            return super().resolve(args)
        name = SHORTCUTS[args.command]
        if args.command == "logs" and args.kind == "access":
            name = "list_access_logs"
        keys = self.operations[name].schema["properties"]
        return name, {key: vars(args)[key] for key in keys if vars(args)[key] is not None}

    def connect(self):
        if self.mcp is None:
            if self.config is None:
                self.config = load_config(self.spec, self.args, self.redactor, self.warn)
            self.http = QnapHttpClient(self.config, self.headers(), self.warn)
            self.mcp = McpClient(self.http, self.mcp_path, self.redactor)
            self._tools = None
            # 同时接收服务根地址与已经带 /mcp 的端点，保留反向代理前缀。
            if urlsplit(self.config.url).path.endswith(self.mcp_path):
                self.config.url = self.config.url.removesuffix(self.mcp_path)
            self.mcp.version = "2025-03-26"
        self.mcp.initialize()
        if not self.mcp.session_id or self.mcp.version not in ("2025-03-26", "2025-06-18"):
            raise Failure(Exit.SERVICE, "请检查 QNAP MCP 协议版本与有状态会话支持")

    def catalog(self):
        self.connect()
        if self._tools is None:
            tools = {}
            for item in super().catalog():
                name = item["name"]
                schema = item.get("inputSchema")
                if (
                    name in tools
                    or not isinstance(schema, dict)
                    or schema.get("type", "object") != "object"
                    or not isinstance(schema.get("properties", {}), dict)
                    or not isinstance(schema.get("required", []), list)
                    or not all(isinstance(k, str) for k in schema.get("required", []))
                    or not all(isinstance(rule, dict) for rule in schema.get("properties", {}).values())
                ):
                    raise Failure(Exit.SERVICE, "MCP 工具重复或参数 Schema 无效")
                operation = self.operations[name]
                tools[name] = {
                    "name": name,
                    "level": operation.level,
                    "inputSchema": schema,
                    "localSchema": operation.schema,
                    "description": operation.impact or "只读查询",
                }
            self._tools = tools
        return list(self._tools.values())

    def inspect(self):
        info = super().inspect()
        if not info["tool_count"]:
            raise Failure(Exit.PERMISSION, "没有可用的已知工具，请核对 MCP 模块和 Key 的最小授权")
        return {**info, "protocol_version": self.mcp.version, "stateful": True}

    def extra_checks(self, checks, remediation):
        checks.append({"name": "stateful_mcp", "ok": True, "tools": len(self._tools)})

    def policy(self, name, arguments):
        operation = super().policy(name, arguments)
        if not operation or not isinstance(arguments, dict):
            return operation
        for key, value in arguments.items():
            if isinstance(value, str):
                if not value.strip() or value != value.strip() or not value.isprintable():
                    raise Failure(Exit.CONFIG, "参数不可为空或包含控制字符、首尾空白")
                if key in ("job_id", "job_name", "policy", "account_id") and (
                    not re.fullmatch(r"[\w.-]+", value) or value in (".", "..")
                ):
                    raise Failure(Exit.CONFIG, "请指定单个明确的对象标识")
                if (
                    key.endswith("path")
                    and operation.level == "L2"
                    and (
                        set(value.removeprefix("/").split("/")) & {"", ".", ".."}
                        or any(c in value for c in "\\*?[]%")
                    )
                ):
                    raise Failure(Exit.CONFIG, "拒绝根目录、通配符或不明确的路径")
            if type(value) is int and (
                (key == "limit" and not 1 <= value <= 500)
                or (key == "offset" and value < 0)
                or (key == "expiry_days" and value < 1)
            ):
                raise Failure(Exit.CONFIG, "请核对页大小、偏移量和有效期")
        if name == "hbs_modify_job" and not arguments.keys() & JOB_FIELDS.keys():
            raise Failure(Exit.CONFIG, "请指定要修改的任务字段")
        return operation

    def dispatch(self, name, arguments, bridge=False):
        operation = self.policy(name, arguments)
        # 确认失败时公共闸门会指出目标，须先将文件中的凭据注册到脱敏器。
        if operation and self.config is None and (operation.level == "L2" or self.args.dry_run):
            self.config = load_config(self.spec, self.args, self.redactor, self.warn)
        # 公共确认值用 / 分隔多个对象。只编码外链的确认值，保留原始路径用于预览和请求。
        checked = arguments
        if (
            name == "generate_share_link"
            and isinstance(arguments, dict)
            and isinstance(arguments.get("path"), str)
        ):
            reject_secrets(arguments)
            checked = {**arguments, "path": quote(arguments["path"], safe="")}
        plan = authorize(name, operation, checked, self.args, bridge)
        if name == "hbs_start_job":
            # 即使仅预览也必须读取配置。每次启动都重新获取，不复用上次或桥接缓存的风险判断。
            result = self.execute("hbs_get_job", arguments, self.operations["hbs_get_job"])
            if job_risk(result["result"] if self.args.raw else result, arguments["job_id"]):
                operation = replace(operation, level="L2", impact=operation.impact + "。" + SYNC_IMPACT)
                plan = authorize(name, operation, arguments, self.args, bridge)
        if self.args.dry_run:
            plan.update(url=self.config.url, profile=self.args.profile, arguments=arguments)
            return plan
        if operation.level == "L1" and self.args.confirm is not None and self.args.confirm != plan["target"]:
            raise Failure(Exit.SAFETY, "确认值与预览目标不符")
        return self.execute(name, arguments, operation)

    def execute(self, name, arguments, operation):
        self.catalog()
        if name not in self._tools:
            raise Failure(Exit.PERMISSION, "当前 Key 不可见该工具，请核实模块和授权范围")
        schema = self._tools[name]["inputSchema"]
        # 服务的 Schema 只能进一步限制本地允许的参数，不能授权新字段。
        if operation.level != "L0" and arguments.keys() - schema.get("properties", {}).keys():
            raise Failure(Exit.CONFIG, "服务未声明全部变更参数，请核实 describe")
        authorize(name, Operation("L0", schema), arguments, self.args)
        if operation.level != "L0":
            self.warn(operation.impact)
        result = super().execute(name, arguments, operation)
        if name == "generate_share_link":
            # 外链本身就是访问凭据，连同文本、二维码和原始包中的链接一并隐藏。
            safe = {"content": [{"type": "text", "text": "请在管理端核实外链，链接已隐藏 " + MASK}]}
            return {"jsonrpc": "2.0", "id": result["id"], "result": safe} if self.args.raw else safe
        return result


if __name__ == "__main__":
    raise SystemExit(QnapService().main())
