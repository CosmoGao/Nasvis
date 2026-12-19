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

from nasvis_common.cli_base import Service
from nasvis_common.config import ConfigSpec, load_config
from nasvis_common.errors import Exit, Failure
from nasvis_common.guards import Operation, authorize, reject_secrets
from nasvis_common.http_client import HttpClient
from nasvis_common.mcp_client import McpClient
from nasvis_common.redact import MASK, Redactor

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
